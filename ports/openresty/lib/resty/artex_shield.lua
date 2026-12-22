-- artex-shield at the nginx edge (OpenResty): every request is decided on in
-- the access phase, before it reaches any app behind nginx, with scores and
-- blocks shared by all workers through lua_shared_dict.
--
--   http {
--       lua_shared_dict artex_shield        32m;   # client scores
--       lua_shared_dict artex_shield_blocks 16m;   # blocks and locks
--       lua_package_path "/opt/artex-shield/lib/?.lua;;";
--       init_by_lua_block {
--           require("resty.artex_shield").configure({mode = "monitor", trusted_proxies = {"10.0.0.0/8"}})
--       }
--       server {
--           access_by_lua_block { require("resty.artex_shield").access() }
--           log_by_lua_block    { require("resty.artex_shield").log() }
--           location / { proxy_pass http://app; }
--       }
--   }
--
-- See ports/openresty/README.md.

local core = require "resty.artex_shield.core"
local crypto = require "resty.artex_shield.crypto"
local decoys = require "resty.artex_shield.decoys"
local framing = require "resty.artex_shield.framing"
local py = require "resty.artex_shield.py"
local util = require "resty.artex_shield.util"

local find, sub, lower, gsub, concat, sort = string.find, string.sub, string.lower, string.gsub, table.concat,
    table.sort

local _M = {_VERSION = "1.2.0"}

local shield, honeytoken_set, lure_set, admin_token

-- The hidden tripwire field access() hands the site with each request it lets
-- through; one a client sends itself is dropped, as artex-shield-proxy does.
local TRIPWIRE_HEADER = "X-Artex-Tripwire-Field"

-- Settings the edge adds to the shield's own, as artex-shield-proxy does.
local EDGE = {tracks_dict = true, blocks_dict = true, clock = true, canary_secret = true, canary_count = true,
    honeytoken_secret = true, honeytoken_count = true, lure_secret = true, admin_token = true}

-- PCRE's JIT keeps its backtracking on a stack that is 32 KB unless told
-- otherwise, and several patterns need more on a long header or URL: 1 MB
-- holds every pattern on the 30 KB hostile inputs of tests/cost.lua. It can
-- only be set before any regex runs, in init_by_lua.
local JIT_STACK = 1024 * 1024

local function grow_jit_stack()
    if ngx.get_phase() ~= "init" then
        return
    end
    local ok, ngx_re = pcall(require, "ngx.re")
    if ok and type(ngx_re) == "table" and ngx_re.opt then
        pcall(ngx_re.opt, "jit_stack_size", JIT_STACK)
    end
end

-- Build the shield. Call it in init_by_lua; it raises an error on any
-- setting the reference refuses, so nginx will not start with one.
-- settings: the shield's (spec/SPEC.md, "Configuration"), plus
--   canary_secret, canary_count (3)          derive canary_paths from a secret you keep
--   honeytoken_secret, honeytoken_count (2)  derive honeytokens from a secret you keep
--   lure_secret                              derive lure credentials, one set per place (off unless set);
--                                            lure_config() serves the fake config file
-- (git_dumper_window and git_decoy_secret are the shield's own: the decoy
-- .git/ is answered by access(), at /.git/ on every server it runs in. So are
-- tripwire_secret, tripwire_openapi_paths and tripwire_mcp_paths: access()
-- answers the fake openapi.json and MCP server, and hands the site each client's hidden field in
-- X-Artex-Tripwire-Field.)
--   tracks_dict, blocks_dict                 lua_shared_dict names (artex_shield, artex_shield_blocks)
--   admin_token                              admin() then wants "Authorization: Bearer <admin_token>"
function _M.configure(settings)
    settings = settings or {}
    grow_jit_stack()
    local options, edge = {}, {}
    for k, v in pairs(settings) do
        if EDGE[k] then
            edge[k] = v
        else
            options[k] = v
        end
    end
    if edge.canary_secret and options.canary_paths == nil then
        options.canary_paths = decoys.canaries(tostring(edge.canary_secret), edge.canary_count or 3)
    end
    if edge.canary_secret and options.debug_build_paths == nil then
        options.debug_build_paths = {decoys.debug_build(tostring(edge.canary_secret))}
    end
    honeytoken_set = nil
    if edge.honeytoken_secret then
        honeytoken_set = decoys.honeytokens(tostring(edge.honeytoken_secret), edge.honeytoken_count or 2)
        local list = {}
        for _, v in ipairs(options.honeytokens or {}) do
            list[#list + 1] = v
        end
        for _, v in ipairs(decoys.watched(honeytoken_set)) do
            list[#list + 1] = v
        end
        options.honeytokens = list
    end
    lure_set = nil
    if edge.lure_secret then
        lure_set = decoys.lures(tostring(edge.lure_secret))
        local given = options.lure_tokens
        if given == nil or type(given) == "table" then
            local map = decoys.lure_tokens(lure_set)
            for token, place in pairs(given or {}) do
                map[token] = place
            end
            options.lure_tokens = map
        end
    end
    admin_token = nil
    if edge.admin_token ~= nil then
        if type(edge.admin_token) ~= "string" or #edge.admin_token < 16 or find(edge.admin_token, "%s") then
            error("artex-shield: admin_token must be at least 16 characters, with no spaces", 2)
        end
        admin_token = edge.admin_token
    end
    shield = core.new(options, {tracks = edge.tracks_dict, blocks = edge.blocks_dict, clock = edge.clock})
    return shield
end

-- The shield configure() built: for unblock(), blocklist() and the like.
function _M.shield()
    if not shield then
        error("artex-shield: call require('resty.artex_shield').configure(...) in init_by_lua first", 2)
    end
    return shield
end

-- ---- reading the request -----------------------------------------------------------------
local HIGH = "[\128-\255]"
local OWS_CR = {[32] = true, [9] = true, [13] = true}

-- A header name as the reference keys it: Latin-1, lower-cased.
local function header_name(name)
    if find(name, HIGH) then
        return py.lower(py.latin1(name))
    end
    return lower(name)
end

-- Headers in the order they came, as {{lower-case name, value}, ...}: repeats
-- joined (Cookie with "; ", the rest with ", "), every byte read as Latin-1,
-- as Python's servers read them. HTTP/1 requests are read from the raw head,
-- which keeps the order, in one linear pass; nginx keeps no order for
-- HTTP/2 and 3, so there the names are taken in sorted order.
function _M.read_headers(raw_ok)
    local names, values, n = {}, {}, 0
    local function put(name, value)
        local list = values[name]
        if list == nil then
            n = n + 1
            names[n] = name
            values[name] = {value}
        else
            list[#list + 1] = value
        end
    end
    local raw = raw_ok and ngx.req.http_version() < 2 and ngx.req.raw_header(true)
    if raw then
        local pos, len = 1, #raw
        while pos <= len do
            local eol = find(raw, "\n", pos, true) or len + 1
            local colon = find(raw, ":", pos, true)
            if colon and colon < eol and colon > pos then
                local name = py.trim_bytes(sub(raw, pos, colon - 1), OWS_CR)
                if name ~= "" then
                    put(header_name(name), py.trim_bytes(sub(raw, colon + 1, eol - 1), OWS_CR))
                end
            end
            pos = eol + 1
        end
    else
        local all = ngx.req.get_headers(0, true)
        local sorted = {}
        for name in pairs(all) do
            sorted[#sorted + 1] = name
        end
        sort(sorted, function(a, b)
            return lower(a) < lower(b)
        end)
        for _, name in ipairs(sorted) do
            local v = all[name]
            if type(v) == "table" then
                for _, x in ipairs(v) do
                    put(header_name(name), x)
                end
            else
                put(header_name(name), v)
            end
        end
    end
    local list, h = {}, {}
    for k = 1, n do
        local name = names[k]
        local parts = values[name]
        local value = py.latin1(parts[2] and concat(parts, name == "cookie" and "; " or ", ") or parts[1])
        list[k] = {name, value}
        h[name] = value
    end
    return list, h
end

-- The path (percent-decoded once, as the reference's servers do) and the
-- query (as sent), from the request line as the client sent it: nginx's own
-- $uri has already resolved "..", which would hide a traversal.
local function target()
    local raw = ngx.var.request_uri or "/"
    if find(raw, "^[Hh][Tt][Tt][Pp][Ss]?://") then
        raw = gsub(raw, "^[^:]+://[^/?#]*", "")
        if sub(raw, 1, 1) ~= "/" then
            raw = "/" .. raw
        end
    end
    local q = find(raw, "?", 1, true)
    local path = q and sub(raw, 1, q - 1) or raw
    local query = q and sub(raw, q + 1) or ""
    return py.unquote(py.latin1(path)), py.latin1(query)
end

-- The first limit bytes of the body, for honeytokens and tripwire tokens. nginx keeps the
-- body it read for the upstream; one too big for memory is read back from
-- its temporary file.
local function read_body(limit)
    ngx.req.read_body()
    local data = ngx.req.get_body_data()
    if data then
        return sub(data, 1, limit)
    end
    local file = ngx.req.get_body_file()
    if file then
        local f = io.open(file, "rb")
        if f then
            local start = f:read(limit)
            f:close()
            return start
        end
    end
    return nil
end

local function first_token(value)
    return lower(py.strip(((value or "") .. ","):match("^([^,]*),")))
end

-- ---- answering ----------------------------------------------------------------------------
-- What a stopped request gets: 403 or 429, plain text, a reference to quote.
function _M.reply(d)
    if d.action == "block" or d.action == "refuse" then
        local body = "Request " .. (d.action == "block" and "blocked" or "refused") .. ". Reference: " .. d.ref .. "\n"
        return {status = 403, headers = {{"Content-Type", "text/plain; charset=utf-8"},
            {"Content-Length", tostring(#body)}, {"Cache-Control", "no-store"}}, body = body}
    end
    local body = "Too many requests. Reference: " .. d.ref .. "\n"
    return {status = 429, headers = {{"Content-Type", "text/plain; charset=utf-8"},
        {"Content-Length", tostring(#body)}, {"Retry-After", tostring(d.retry_after)}, {"Cache-Control", "no-store"}},
        body = body}
end

-- An answer made here, not by the site. The body is discarded first:
-- OpenResty 1.21 would otherwise read one that came with a 204 as the next
-- request on the connection, which a client could fill with a request of its
-- own, past any proxy in front that shares the connection (1.27 discards it).
local function respond(r)
    ngx.req.discard_body()
    ngx.status = r.status
    local cookies = {}                                 -- which may come more than once
    for _, pair in ipairs(r.headers) do
        if pair[1] == "Set-Cookie" then
            cookies[#cookies + 1] = pair[2]
        else
            ngx.header[pair[1]] = pair[2]
        end
    end
    if cookies[1] then
        ngx.header["Set-Cookie"] = cookies
    end
    if r.body ~= "" then
        ngx.print(r.body)
    end
    return ngx.exit(ngx.HTTP_OK)
end

-- ---- the phases ---------------------------------------------------------------------------
-- access_by_lua: decide, and answer the request here when it is stopped, is
-- for a decoy (the decoy .git/, the fake openapi.json, the decoy MCP server, a
-- decoy surface) or is the client check's own. A request that goes on to the site carries the
-- client's hidden tripwire field in X-Artex-Tripwire-Field when the tripwire
-- is on, and never one the client sent.
function _M.access()
    local s = _M.shield()
    if ngx.req.is_internal() then
        return                                         -- try_files, error_page and the like: decided already
    end
    local peer = ngx.var.remote_addr or ""
    local headers, h = _M.read_headers(true)
    local addr = s:client_ip(peer, h["x-forwarded-for"])
    local method = ngx.req.get_method()
    local path, query = target()
    local body
    if s:reads_body() then
        body = read_body(s:body_limit())
    end
    local d = s:check(addr, method, path, query, headers, body)
    local ctx = {ip = addr, path = path, induced = d.induced, method = d.method, watch = d.watch}
    ngx.ctx.artex_shield = ctx
    if d.decoy ~= "" then                              -- a decoy answers, whatever the decision; not observed
        ctx.answered = true
        return respond(s:decoy_reply(method, path, addr, query, headers, body))
    end
    if d.stop then
        ctx.answered = true
        return respond(_M.reply(d))
    end
    local route = s:client_check_route(path)
    if route then
        ctx.answered = true
        if route == "script" then
            return respond(s:client_check_asset())
        end
        local secure = ngx.var.https == "on" or (first_token(h["x-forwarded-proto"]) == "https" and s:trusted_peer(peer))
        return respond(s:client_check_reply(addr, query, headers, secure))
    end
    -- A field the client sent itself never reaches the site, however it is
    -- spelled: CGI and FastCGI read X_Artex_Tripwire_Field as the same name.
    for _, pair in ipairs(headers) do
        if find(pair[1], "tripwire", 1, true) and gsub(pair[1], "_", "-") == "x-artex-tripwire-field" then
            ngx.req.clear_header(pair[1])
        end
    end
    local field = s.tripwire and s:tripwire_field(addr) or ""
    if field ~= "" then
        ngx.req.set_header(TRIPWIRE_HEADER, field)
    end
end

-- Hand a status to the shield after the response has gone. The log phase
-- cannot wait for a lock, so this runs in a timer straight after it.
function _M.observe_later(addr, path, status, induced, content_type, method)
    local ok, err = ngx.timer.at(0, function(premature)
        if premature then
            return
        end
        local fine, why = pcall(shield.observe, shield, addr, path, status, induced, content_type, method)
        if not fine then
            ngx.log(ngx.ERR, "artex-shield: observe failed: ", why)
        end
    end)
    if not ok then
        ngx.log(ngx.WARN, "artex-shield: status not scored: ", err)
    end
end

-- A request nginx refused itself, before the access phase, because its
-- framing was ambiguous: told to the shield from a timer, as a status is.
-- True if it was one. It runs where the server block has log_by_lua: nginx
-- had chosen no location yet.
local function refused(s)
    if ngx.req.http_version() ~= 1.1 and ngx.req.http_version() ~= 1.0 then
        return false                                   -- HTTP/2 has its own framing
    end
    local ok, raw = pcall(ngx.req.raw_header)
    local kind = ok and raw and framing.refused_kind(raw) or ""
    if kind == "" then
        return false
    end
    local _, h = _M.read_headers(false)
    local addr = s:client_ip(ngx.var.remote_addr or "", h["x-forwarded-for"])
    local method, path, ua = sub(ngx.req.get_method() or "", 1, 16), (target()), h["user-agent"] or ""
    local timed, err = ngx.timer.at(0, function(premature)
        if premature then
            return
        end
        local fine, why = pcall(s.malformed, s, addr, kind, method, path, ua)
        if not fine then
            ngx.log(ngx.ERR, "artex-shield: malformed failed: ", why)
        end
    end)
    if not timed then
        ngx.log(ngx.WARN, "artex-shield: refused request not scored: ", err)
    end
    return true
end

-- The headers of the answer that came from the site behind nginx and were sent
-- on, {name, value} each, for decoy_headers; nil when nginx answered by itself.
-- What nginx adds (Server, add_header) it adds to the decoys too, so that is
-- left out, and so is a header it hid or replaced.
local function site_headers(s)
    if not ngx.var.upstream_status then
        return nil
    end
    local sent, out = ngx.resp.get_headers(), {}
    for _, entry in ipairs(s.sig.site_headers) do
        local value = ngx.var["upstream_http_" .. gsub(string.lower(entry[1]), "-", "_")]
        local got = sent[entry[1]]
        for _, v in ipairs(type(got) == "table" and got or {got}) do
            if v == value then
                out[#out + 1] = {entry[1], v}
                break
            end
        end
    end
    local cookies = ngx.var.upstream_http_set_cookie and sent["Set-Cookie"] or {}
    for _, v in ipairs(type(cookies) == "table" and cookies or {cookies}) do
        out[#out + 1] = {"Set-Cookie", v}
    end
    return out
end

-- log_by_lua: feed back what the site answered. Only a 404, a 405 or 501
-- (a method turned down), any answer on a path whose methods are being
-- watched, or with the client check on a 2xx page, can matter, so nothing
-- else is passed on. The headers it answered with, when decoys are to wear
-- them, are learned here: that takes no lock.
function _M.log()
    local s = _M.shield()
    local status = ngx.status
    local ctx = ngx.ctx.artex_shield
    if ctx and ctx.answered then
        return
    end
    if not ctx and s.cfg.framing_probes and (status == 400 or status == 501) and refused(s) then
        return
    end
    local function known()
        if not ctx then
            -- An internal redirect (try_files, error_page) empties ngx.ctx: read the request again.
            local _, h = _M.read_headers(false)
            ctx = {ip = s:client_ip(ngx.var.remote_addr or "", h["x-forwarded-for"]), path = (target()),
                induced = not s.cfg.score_induced and util.induced(h), method = s:observe_method(ngx.req.get_method(), h)}
        end
        return ctx
    end
    if s.cfg.decoy_headers and status >= 200 and status < 400 and s:wants_headers(known().ip, known().path, status) then
        local headers = site_headers(s)
        if headers then
            s:observe_headers(ctx.ip, ctx.path, status, headers)
        end
    end
    local wanted = status == 404 or (s.cfg.client_check and status >= 200 and status < 300)
    if not wanted and s.cfg.method_matrix_threshold > 0 then
        wanted = (not ctx or ctx.method ~= "") and (status == 405 or status == 501 or (ctx and ctx.watch))
    end
    if not wanted then
        return
    end
    known()
    _M.observe_later(ctx.ip, ctx.path, status, ctx.induced, py.latin1(ngx.var.sent_http_content_type or ""),
        ctx.method)
end

-- ---- for the site owner ------------------------------------------------------------------------
-- What to plant on the site for the decoys these settings watch for, as
-- artex-shield-proxy --print-decoys prints it.
function _M.decoys()
    local cfg, out = _M.shield().cfg, {}
    local canaries, builds = cfg.canary_paths, cfg.debug_build_paths
    if canaries[1] or builds[1] then
        local all = {}
        for _, p in ipairs(canaries) do
            all[#all + 1] = p
        end
        for _, p in ipairs(builds) do
            all[#all + 1] = p
        end
        out[#out + 1] = "# robots.txt: add these lines"
        out[#out + 1] = decoys.robots_txt_block(all)
    end
    if canaries[1] then
        out[#out + 1] = "# HTML: a link no visitor sees, for your page template"
        out[#out + 1] = decoys.html_trap(canaries[1])
        out[#out + 1] = ""
        out[#out + 1] = "# JavaScript: a dead constant, for your bundle"
        out[#out + 1] = decoys.js_trap(canaries[#canaries])
        out[#out + 1] = ""
    end
    if builds[1] then
        out[#out + 1] = "# HTML: a comment pointing at the decoy debug build, for your page template"
        out[#out + 1] = decoys.debug_build_html(builds[1])
        out[#out + 1] = ""
        out[#out + 1] = "# JavaScript: the same, as a dead constant for your bundle"
        out[#out + 1] = decoys.debug_build_js(builds[1])
        out[#out + 1] = ""
    end
    if honeytoken_set then
        out[#out + 1] = "# JavaScript: fake credentials, for your bundle"
        out[#out + 1] = decoys.honeytoken_js(honeytoken_set, 0)
        out[#out + 1] = ""
        out[#out + 1] = "# HTML: a comment with fake credentials, for your page template"
        out[#out + 1] = decoys.honeytoken_html(honeytoken_set, 1)
        out[#out + 1] = ""
    end
    if lure_set then
        out[#out + 1] = "# Lures: fake credentials of their own for each place, so the log says where one was harvested"
        out[#out + 1] = "# HTML: a comment, for your page template (lure:html-comment)"
        out[#out + 1] = decoys.lure_html(lure_set)
        out[#out + 1] = ""
        out[#out + 1] = "# JavaScript: a dead config object, for your bundle (lure:js-bundle)"
        out[#out + 1] = decoys.lure_js(lure_set)
        out[#out + 1] = ""
        out[#out + 1] = "# robots.txt: add these comment lines (lure:robots-txt)"
        out[#out + 1] = decoys.lure_robots(lure_set)
        out[#out + 1] = "# The fake config file (lure:fake-config): serve it with lure_config(), for instance"
        out[#out + 1] = "#   location = /config/production.yml {"
        out[#out + 1] = "#       content_by_lua_block { require(\"resty.artex_shield\").lure_config() }"
        out[#out + 1] = "#   }"
        out[#out + 1] = decoys.lure_config(lure_set)
    end
    if cfg.client_check then
        out[#out + 1] = "# HTML: the client check, on every page"
        out[#out + 1] = shield:client_check_tag()
        out[#out + 1] = ""
    end
    if cfg.git_decoy_secret and cfg.git_decoy_secret ~= "" then
        out[#out + 1] = "# The decoy .git/ (git_decoy_secret) is answered by access() at /.git/: nothing to plant. Its lures"
        out[#out + 1] = "# are named lure:git-config, lure:git-repo and lure:git-history in the log."
        out[#out + 1] = ""
    end
    if cfg.tripwire_secret and cfg.tripwire_secret ~= "" then
        out[#out + 1] = "# The hidden-field tripwire (tripwire_secret): each request access() lets through carries the"
        out[#out + 1] = "# client's own hidden field, as HTML, in X-Artex-Tripwire-Field; one a client sends itself is"
        out[#out + 1] = "# dropped. Print it as it is inside each form whose posts an agent would copy, such as a login"
        out[#out + 1] = "# form, and keep pages that hold it out of shared caches. Only nginx can set it while your site"
        out[#out + 1] = "# is reachable through nginx alone. In PHP behind fastcgi_pass or proxy_pass, for instance:"
        out[#out + 1] = "#   <?= $_SERVER['HTTP_X_ARTEX_TRIPWIRE_FIELD'] ?? '' ?>"
        out[#out + 1] = ""
    end
    if cfg.tripwire_openapi_paths[1] then
        out[#out + 1] = "# The fake openapi.json is answered by access() at " .. concat(cfg.tripwire_openapi_paths, ", ")
            .. ": nothing to plant."
        out[#out + 1] = "# To lead an agent there, name it in a script your pages load, not in an HTML comment:"
        out[#out + 1] = decoys.js_trap(cfg.tripwire_openapi_paths[1], "__apiDocs")
        out[#out + 1] = ""
    end
    if cfg.tripwire_mcp_paths[1] then
        out[#out + 1] = "# The decoy MCP server is answered by access() at " .. concat(cfg.tripwire_mcp_paths, ", ")
            .. ": nothing to plant."
        out[#out + 1] = "# To lead an agent there, name it in a script your pages load, not in an HTML comment:"
        out[#out + 1] = decoys.js_trap(cfg.tripwire_mcp_paths[1], "__mcpEndpoint")
        out[#out + 1] = ""
    end
    local surfaces = _M.shield().surfaces
    if surfaces[1] then
        local paths = {}
        for i, on in ipairs(surfaces) do
            paths[i] = on[2]
        end
        out[#out + 1] = "# The decoy surfaces (decoy_surfaces) are answered by access() at " .. concat(paths, ", ")
            .. ", to clients"
        out[#out + 1] = "# it is stopping, in enforce mode: nothing to plant."
        out[#out + 1] = ""
    end
    if cfg.callback_domain ~= "" and (surfaces[1] or cfg.tripwire_openapi_paths[1]
            or cfg.tripwire_mcp_paths[1]) then
        out[#out + 1] = "# Callback names: the fake openapi.json's and MCP server's and the decoy surfaces' configs name"
        out[#out + 1] = "# hosts <token>." .. cfg.callback_domain .. ", each made for one client."
        out[#out + 1] = "# Point that domain at `artex-shield callbacks serve` (a wildcard DNS"
        out[#out + 1] = "# record), or read its DNS query log with `artex-shield callbacks read`, to see who reaches one."
        out[#out + 1] = ""
    end
    if not out[1] then
        return "# Nothing to plant. Set canary_secret, honeytoken_secret, lure_secret, git_decoy_secret, tripwire_secret"
            .. " or client_check."
    end
    return (gsub(concat(out, "\n"), "%s+$", ""))
end

-- content_by_lua for the fake config file lure: its text, plain, to GET and
-- HEAD (the access phase has already checked the request); 404 without
-- lure_secret, 405 to other methods. Serve it where a leaked config would sit,
-- not under a dot-directory (those requests are blocked before they get here).
function _M.lure_config()
    if not lure_set then
        return ngx.exit(404)
    end
    local method = ngx.req.get_method()
    if method ~= "GET" and method ~= "HEAD" then
        ngx.header["Allow"] = "GET, HEAD"
        return ngx.exit(405)
    end
    local text = decoys.lure_config(lure_set)
    return respond({status = 200, body = method == "GET" and text or "", headers = _M.shield():dress({
        {"Content-Type", "text/plain; charset=utf-8"}, {"Content-Length", tostring(#text)}, {"Cache-Control", "no-store"},
        {"X-Robots-Tag", "noindex"}}, ngx.var.uri)})
end

-- content_by_lua for an admin location: GET lists the active blocks as JSON;
-- POST ip=<address> lifts a block. Serve it from a server of its own that
-- listens on loopback only: behind a TLS terminator or another proxy on the
-- same host, every visitor reaches the public server from 127.0.0.1, so an
-- "allow 127.0.0.1" there lets them all in. With admin_token set, a request
-- without "Authorization: Bearer <admin_token>" is answered 401.
function _M.admin()
    local s = _M.shield()
    local cjson = require("cjson.safe").new()
    ngx.header["Content-Type"] = "application/json"
    ngx.header["Cache-Control"] = "no-store"
    if admin_token then
        local given = string.match(ngx.var.http_authorization or "", "^[Bb][Ee][Aa][Rr][Ee][Rr] +(%S+) *$")
        if not given or not crypto.equal(given, admin_token) then
            ngx.status = 401
            ngx.header["WWW-Authenticate"] = 'Bearer realm="artex-shield"'
            ngx.say(cjson.encode({error = "send Authorization: Bearer <admin_token>"}))
            return ngx.exit(ngx.HTTP_OK)
        end
    end
    local method = ngx.req.get_method()
    if method == "POST" then
        ngx.req.read_body()
        local args = ngx.req.get_post_args(10) or {}
        local addr = type(args.ip) == "string" and args.ip or ""
        if addr == "" then
            ngx.status = 400
            ngx.say(cjson.encode({error = "send ip=<address>"}))
            return ngx.exit(ngx.HTTP_OK)
        end
        ngx.say(cjson.encode({ip = addr, unblocked = s:unblock(addr)}))
        return ngx.exit(ngx.HTTP_OK)
    end
    if method ~= "GET" and method ~= "HEAD" then
        ngx.status = 405
        ngx.header["Allow"] = "GET, HEAD, POST"
        return ngx.exit(ngx.HTTP_OK)
    end
    local blocks = {}
    for network, expiry in pairs(s:blocklist()) do
        blocks[#blocks + 1] = {network = network, ["until"] = expiry}
    end
    sort(blocks, function(a, b)
        return a.network < b.network
    end)
    ngx.say(cjson.encode({mode = s.cfg.mode, blocks = blocks}))
    return ngx.exit(ngx.HTTP_OK)
end

return _M
