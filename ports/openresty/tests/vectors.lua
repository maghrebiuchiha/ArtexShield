-- The OpenResty shield against spec/vectors.json, every case the Python
-- reference passes, replayed as spec/SPEC.md says a runner must, with state
-- in lua_shared_dicts as in nginx.
--
--   resty --shdict 'artex_shield 64m' --shdict 'artex_shield_blocks 8m' -I lib tests/vectors.lua
--   (ARTEX_SPEC=dir names another spec/ directory)

local t = require "check"
local cjson = require("cjson.safe").new()
local ojson = require "ordered_json"     -- keeps header order, which cjson loses
local chain = require "resty.artex_shield.chain"
local client_check = require "resty.artex_shield.client_check"
local config = require "resty.artex_shield.config"
local core = require "resty.artex_shield.core"
local decoys = require "resty.artex_shield.decoys"
local framing = require "resty.artex_shield.framing"
local ip = require "resty.artex_shield.ip"
local signatures = require "resty.artex_shield.signatures"

local spec = os.getenv("ARTEX_SPEC") or (t.here() .. "/../../../spec")
local data = ojson.decode(t.read(spec .. "/vectors.json"))
local NULL = cjson.null
local TOLERANCE = 1e-6

local function null(v)
    return v == nil or v == NULL
end

local function options(cfg, t0)
    local out = {on_event = function() end}
    for k, v in pairs(null(cfg) and {} or cfg) do
        if k == "engagements" then
            local list = {}
            for i, e in ipairs(v) do
                list[i] = {reference = e.reference, cidrs = e.cidrs, start = t0 + e.start, ["end"] = t0 + e["end"]}
            end
            out[k] = list
        else
            out[k] = v
        end
    end
    return out
end

local function body(r)
    if not null(r.body_base64) then
        return ngx.decode_base64(r.body_base64)
    end
    return not null(r.body) and r.body or nil
end

local function fill(template, i)
    if type(template) == "string" then
        return (template:gsub("{i}", tostring(i)))
    end
    if type(template) == "table" then
        local out = {}
        for k, v in pairs(template) do
            out[k] = fill(v, i)
        end
        return ojson.carry(template, out)
    end
    return template
end

local function fresh()
    for _, name in ipairs({"artex_shield", "artex_shield_blocks"}) do
        ngx.shared[name]:flush_all()
        ngx.shared[name]:flush_expired()
    end
end

local Runner = {}
Runner.__index = Runner

local function runner(case, t0)
    fresh()
    local self = setmetatable({case = case, t0 = t0, now = t0, failures = {}}, Runner)
    self.shield = core.new(options(case.config, t0), {clock = function()
        return self.now
    end})
    self.shield.seed = function()                              -- what decoy_headers draws new values from
        return string.rep("\0", 16)
    end
    return self
end

function Runner:fail(where, message)
    self.failures[#self.failures + 1] = self.case.id .. " step " .. where .. ": " .. message
end

function Runner:compare(where, got, want, full, method)
    local hits = {}
    for k, v in ipairs(got.hits) do
        hits[k] = v
    end
    table.sort(hits)
    if got.action ~= want.action then
        self:fail(where, "action " .. got.action .. ", expected " .. want.action .. " (hits " .. table.concat(hits, ",") .. ")")
    end
    if not t.equal(hits, want.hits) then
        self:fail(where, "hits " .. t.show(hits) .. ", expected " .. t.show(want.hits))
    end
    if full and math.abs(got.score - want.score) > TOLERANCE then
        self:fail(where, "score " .. string.format("%.17g", got.score) .. ", expected " .. want.score)
    end
    if full and not null(want.retry_after) and got.retry_after ~= want.retry_after then
        self:fail(where, "retry_after " .. got.retry_after .. ", expected " .. want.retry_after)
    end
    -- The method observe() is to get: the request's own unless the file says otherwise.
    local want_method = want.method == nil and string.upper(method or "GET") or want.method
    if full and got.method ~= want_method then
        self:fail(where, "method " .. tostring(got.method) .. ", expected " .. tostring(want_method))
    end
    -- Who answers: the decoy .git/, or the site.
    local want_decoy = null(want.decoy) and "" or want.decoy
    if got.decoy ~= want_decoy then
        self:fail(where, "decoy " .. tostring(got.decoy) .. ", expected " .. want_decoy)
    end
end

function Runner:step(where, step, expect, full)
    local s = self.shield
    if not null(step.request) then
        local r = step.request
        local method, query = null(r.method) and "GET" or r.method, null(r.query) and "" or r.query
        local headers = null(r.headers) and {} or ojson.pairs_of(r.headers)
        local d = s:check(r.ip, method, r.path, query, headers, body(r))
        if not null(expect) then
            self:compare(where, d, expect, full, method)
            -- What a decoy surface answers, byte for byte.
            if not null(expect.reply) then
                local reply = s:decoy_reply(method, r.path, r.ip, query, headers, body(r))
                local got = {status = reply.status, headers = reply.headers, body = reply.body}
                local want = {status = expect.reply.status, headers = expect.reply.headers, body = expect.reply.body}
                if not t.equal(got, want) then
                    self:fail(where, "the surface answered " .. t.show(got) .. ", expected " .. t.show(want))
                end
            end
        end
    elseif not null(step.observe) then
        local o = step.observe
        s:observe(o.ip, o.path, o.status, o.induced == true, null(o.content_type) and "" or o.content_type,
            null(o.method) and "" or o.method)
    elseif not null(step.client_check) then
        local c = step.client_check
        local r = s:client_check_reply(c.ip, c.query, null(c.headers) and {} or c.headers, c.secure == true)
        local got = {status = r.status, headers = r.headers}
        if not t.equal(got, step.expect) then
            self:fail(where, "client check answered " .. t.show(got) .. ", expected " .. t.show(step.expect))
        end
    elseif not null(step.answered) then
        local a = step.answered
        s:observe_headers(a.ip, a.path, a.status, a.headers)
    elseif not null(step.malformed) then
        local m = step.malformed
        s:malformed(m.ip, m.kind, not null(m.method) and m.method or "", not null(m.path) and m.path or "",
            not null(m.user_agent) and m.user_agent or "")
    elseif step.unblock ~= nil then
        local got = s:unblock(step.unblock)
        if got ~= step.expect then
            self:fail(where, "unblock returned " .. tostring(got) .. ", expected " .. tostring(step.expect))
        end
    elseif step.expect_blocklist ~= nil then
        local got = {}
        for network in pairs(s:blocklist()) do
            got[#got + 1] = network
        end
        table.sort(got)
        if not t.equal(got, step.expect_blocklist) then
            self:fail(where, "blocklist " .. t.show(got) .. ", expected " .. t.show(step.expect_blocklist))
        end
    else
        local keys = {}
        for k in pairs(step) do
            keys[#keys + 1] = k
        end
        self:fail(where, "unknown step " .. table.concat(keys, ","))
    end
end

function Runner:run()
    for n, step in ipairs(self.case.steps) do
        local at = tostring(n - 1)
        if not null(step["repeat"]) then
            local now = self.t0 + step.at
            local started, iteration = false, 0
            for _, run in ipairs(step.expect) do
                for k = 0, run.times - 1 do
                    local final = k == run.times - 1
                    for j, template in ipairs(step.steps) do
                        if started then
                            now = now + step.dt[j]
                        end
                        started = true
                        self.now = now
                        local want = (final and run.last or run.each)[j]
                        self:step(at .. " (repeat " .. iteration .. ", part " .. (j - 1) .. ")",
                            fill(template, step.i_from + iteration), want, final)
                    end
                    iteration = iteration + 1
                end
            end
            if iteration ~= step["repeat"] then
                self:fail(at, "repeat block runs " .. iteration .. " times, declares " .. step["repeat"])
            end
        else
            self.now = self.t0 + step.at
            self:step(at, step, step.expect, true)
        end
    end
    return self.failures
end

t.check("what the decoy MCP server answers", function()
    t.truthy(#data.mcp_replies > 40)
    for _, c in ipairs(data.mcp_replies) do
        local r = decoys.mcp_reply(c.method, ngx.decode_base64(c.body_base64), c.token, c.callback_domain)
        t.same({c.status, c.headers, c.body}, {r.status, r.headers, r.body}, c.body_base64)
    end
end)

t.check("the headers decoys wear: shapes, samples, and what they become", function()
    local given = data.decoy_headers
    for _, c in ipairs(given.masks) do
        t.same(c.mask, decoys.header_mask(c.value), c.value)
    end
    for _, c in ipairs(given.samples) do
        t.same(c.sample, decoys.header_sample(c.headers))
    end
    for _, c in ipairs(given.worn) do
        t.same(c.common, decoys.site_headers(c.samples))
        local seed = c.seed:gsub("%x%x", function(x)
            return string.char(tonumber(x, 16))
        end)
        t.same(c.expect, decoys.dress(c.headers, c.common, seed, c.path), c.path)
    end
end)

t.check("the kind of ambiguity in each request head", function()
    t.truthy(#data.framing_kinds > 50)
    for _, c in ipairs(data.framing_kinds) do
        local raw = ngx.decode_base64(c.head_base64)
        t.same(c.kind, framing.framing_kind(raw), raw)
    end
    -- What nginx leaves of a head it would not read to the end.
    local start = "POST / HTTP/1.1\r\nHost: x\r\n"
    for raw, kind in pairs({[start .. "Content-Length: 56\n\n"] = "header", [start .. "Accept: a\n\n"] = "",
            ["POST / HTTP/1.1\r\nContent-Length: 5\r\nHost: a/b\n\n"] = "",
            [start .. "Content-Length: 3\r\nContent-Length: 46\n\n"] = "cl-cl",
            [start .. "Content-Length: 3\r\n\r\n"] = "", [""] = "", ["\n\n"] = ""}) do
        t.same(kind, framing.refused_kind(raw), raw)
    end
end)

t.check("the file is the version this runner reads", function()
    t.same({2, 1800000000}, {data.version, data.t0})
end)

t.check("every case, state in lua_shared_dicts", function()
    local failures, steps = {}, 0
    for _, case in ipairs(data.cases) do
        local r = runner(case, data.t0)
        for _, f in ipairs(r:run()) do
            failures[#failures + 1] = f
        end
    end
    local shown = {}
    for k = 1, math.min(25, #failures) do
        shown[k] = failures[k]
    end
    t.same({}, shown, #failures .. " failures in " .. #data.cases .. " cases")
end)

t.check("client addresses", function()
    for _, item in ipairs(data.client_ip) do
        fresh()
        local s = core.new({trusted_proxies = item.trusted_proxies, on_event = function() end})
        t.same(item.expect, s:client_ip(item.remote, not null(item.forwarded_for) and item.forwarded_for or nil),
            t.show(item))
    end
end)

t.check("client check routes", function()
    for _, item in ipairs(data.client_check_routes) do
        fresh()
        local s = core.new(options(item.config, data.t0))
        local want = not null(item.expect) and item.expect or nil
        t.same(want, s:client_check_route(item.path), t.show(item))
    end
end)

t.check("configs the reference refuses are refused", function()
    for _, item in ipairs(data.config_errors) do
        local ok = pcall(config.make, options(item.config, data.t0))
        t.truthy(not ok, "accepted " .. t.show(item.config))
    end
end)

t.check("callback domains: the name kept, or refused", function()
    for _, item in ipairs(data.callback_domains) do
        local domain = decoys.callback_domain(item.given)
        if item.error then
            t.truthy(domain == nil, "accepted " .. t.show({item.given}))
        else
            t.same(item.domain, domain, t.show({item.given}))
        end
    end
end)

t.check("canary and honeytoken derivations", function()
    for _, item in ipairs(data.canaries) do
        t.same(item.paths, decoys.canaries(item.secret, item.count))
    end
    for _, item in ipairs(data.honeytokens) do
        local tokens = decoys.honeytokens(item.secret, item.count)
        t.same({item.api_keys, item.users, item.passwords}, {tokens.api_keys, tokens.users, tokens.passwords})
    end
    for _, item in ipairs(data.debug_builds) do
        local p = decoys.debug_build(item.secret)
        t.same({item.path, item.robots, item.html, item.js},
            {p, decoys.robots_txt_block({p}), decoys.debug_build_html(p), decoys.debug_build_js(p)})
    end
    for _, item in ipairs(data.lures) do
        local lures = decoys.lures(item.secret, item.places)
        local got = {}
        for place, l in pairs(lures) do
            got[place] = {api_key = l.api_key, user = l.user, password = l.password}
        end
        t.same({item.lures, item.tokens}, {got, decoys.lure_tokens(lures)})
        if item.html then
            t.same({item.html, item.js, item.robots, item.config},
                {decoys.lure_html(lures), decoys.lure_js(lures), decoys.lure_robots(lures), decoys.lure_config(lures)})
        end
    end
end)

t.check("the decoy .git/, byte for byte, and its answers", function()
    for _, item in ipairs(data.git_decoys) do
        local decoy = decoys.git_decoy(item.secret)
        local files, lures = {}, {}
        for rel, bytes in pairs(decoy.files) do
            files[rel] = ngx.encode_base64(bytes)
        end
        t.same(item.files, files, item.secret)
        for place, l in pairs(decoy.lures) do
            lures[place] = {api_key = l.api_key, user = l.user, password = l.password}
        end
        t.same({item.lures, item.tokens}, {lures, decoys.lure_tokens(decoy.lures)})
    end
    local replies = data.git_decoy_replies
    for _, run in ipairs({{key = "replies", secret = replies.secret}, {key = "replies_off"}}) do
        local s = core.new({git_decoy_secret = run.secret})
        for _, item in ipairs(replies[run.key]) do
            local r = s:decoy_reply(item.method, item.path)
            t.same({item.status, item.headers, item.body_base64}, {r.status, r.headers, ngx.encode_base64(r.body)},
                item.method .. " " .. item.path)
        end
    end
end)

t.check("tripwire tokens, the hidden field and the fake openapi.json", function()
    local w = data.tripwires
    for _, item in ipairs(w.tokens) do
        t.same(item.token, decoys.tripwire_token(item.secret, item.place, item.ip, item.when), t.show(item))
    end
    for _, item in ipairs(w.reads) do
        t.same(null(item.expect) and "none" or item.expect, decoys.read_tripwire(item.secret, item.token) or "none",
            item.token)
    end
    for _, item in ipairs(w.fields) do
        if item.error then
            t.truthy(not pcall(decoys.tripwire_field, w.token, item.name), "accepted " .. t.show({item.name}))
        else
            t.same(item.field, decoys.tripwire_field(w.token, item.name))
        end
    end
    t.same(w.openapi, decoys.tripwire_openapi(w.token))
    t.same(w.openapi_callback.openapi, decoys.tripwire_openapi(w.token, w.openapi_callback.domain))
    local sh = w.shield
    fresh()
    local s = core.new(options(sh.config, data.t0), {clock = function()
        return data.t0 + sh.at
    end})
    for _, item in ipairs(sh.fields) do
        t.same(item.field, s:tripwire_field(item.ip), item.ip)
    end
    for _, item in ipairs(sh.replies) do
        local r = s:decoy_reply(item.method, item.path, item.ip)
        t.same({item.status, item.headers, item.body}, {r.status, r.headers, r.body}, t.show(item))
    end
end)

t.check("a decoy surface's event keeps what a signed-in client sent: printable ASCII, 1024 characters or bytes", function()
    -- The same request as the reference's tests/test_decoy_surfaces.py.
    fresh()
    local secret, addr, now, events = "tripwire-secret-0123", "203.0.113.90", data.t0, {}
    local s = core.new({mode = "enforce", tripwire_secret = secret, decoy_surfaces = {"admin", "api", "backup"},
        on_event = function(e)
            events[#events + 1] = e
        end}, {clock = function()
            return now
        end})
    s:check(addr, "GET", "/", "", {{"User-Agent", "sqlmap/1.8.4#stable"}})
    now = now + 1
    local d = s:check(addr, "POST", "/admin/users", "a=%00\195\169", {{"Content-Type", "application/x-www-form-urlencoded"},
        {"Cookie", "ops_session=" .. decoys.tripwire_token(secret, "admin", addr, data.t0)}},
        "name=\0\27[31m\255" .. string.rep("x", 2000))
    local e = events[#events]
    t.same({"admin", "decoy", "a=%00.", "name=..[31m." .. string.rep("x", 1012)}, {d.decoy, e.action, e.query, e.body})
end)

-- Whether lines follow one another in one chain, as spec/SPEC.md "Event chain" says.
local function linked(lines, secret, id)
    local prev = data.event_chain.zero
    for k, line in ipairs(lines) do
        local e = cjson.decode(line)
        if not e or e.seq ~= k - 1 or e.prev ~= prev or not e.chain:find("^[0-9a-f]+$") or #e.chain ~= 16
                or e.chain ~= (id or cjson.decode(lines[1]).chain)
                or not line:find(',"chain":"[0-9a-f]+","seq":%d+,"prev":"[0-9a-f]+"}$') then
            return false
        end
        prev = chain.link(line, secret)
    end
    return true
end

t.check("event chain: links, the reference's chain read back, and this port's own lines", function()
    t.same(chain.ZERO, data.event_chain.zero)
    for _, item in ipairs(data.event_chain.links) do
        t.same(item.link, chain.link(item.text, item.secret), t.show(item))
    end
    local ref = data.event_chain.chain
    local rest = {}
    for i = 2, #ref.lines do
        rest[#rest + 1] = ref.lines[i]
    end
    t.same({true, false, false}, {linked(ref.lines, ref.secret, ref.id), linked(rest, ref.secret),
        linked(ref.lines, "")})
    t.truthy(not pcall(config.make, {event_chain_secret = "chain-key"}), "a secret without the chain is refused")
    local scanner = {{"User-Agent", "sqlmap/1.8.4#stable \195\169\240\159\148\145"}}
    for _, secret in ipairs({"", "chain-key"}) do
        fresh()
        local lines, seen = {}, {}
        local s = core.new({mode = "enforce", event_chain = true, event_chain_secret = secret,
            on_event = function(e, line)
                lines[#lines + 1] = line
                seen[#seen + 1] = e
            end}, {clock = function()
                return data.t0
            end})
        for _, addr in ipairs({"203.0.113.60", "198.51.100.61", "2001:db8::61"}) do
            s:check(addr, "GET", "/", "", scanner)
        end
        t.same(3, #lines)
        t.truthy(linked(lines, secret), t.show(lines))
        t.same({seen[3].seq, seen[3].chain}, {2, cjson.decode(lines[1]).chain})          -- on the hook's event too
    end
    -- Written to nginx's error log: a line longer than nginx keeps is shortened before it is sealed.
    fresh()
    local written, real = {}, ngx.log
    ngx.log = function(level, ...)
        if level == ngx.WARN then
            written[#written + 1] = table.concat({...})
        end
    end
    local ok, err = pcall(function()
        local s = core.new({mode = "enforce", event_chain = true}, {clock = function()
            return data.t0
        end})
        s:check("203.0.113.62", "GET", "/", "", scanner)
        s:check("203.0.113.63", "GET", "/" .. string.rep("\1", 512), "", {{"User-Agent", "sqlmap/" .. string.rep("\"", 300)}})
        s:check("203.0.113.64", "GET", "/", "", scanner)
    end)
    ngx.log = real
    assert(ok, err)
    t.same(3, #written)
    local lines = {}
    for i, w in ipairs(written) do
        t.same("artex-shield: ", w:sub(1, 14))
        lines[i] = w:sub(15)
    end
    t.truthy(linked(lines, ""), "the error-log lines link")
    local cut = cjson.decode(lines[2])
    t.truthy(#lines[2] <= 3800 and cut.cut == true and #cut.path <= 256, #lines[2])
    t.same(nil, cjson.decode(lines[1]).cut)
    local plain = core.new({})
    t.same({nil, nil}, {plain.chain, plain.chain_pid})
end)

t.check("campaign events: who linked whom, when each client was first seen and its token given", function()
    -- The same requests as the reference's tests/test_campaigns.py (Events).
    fresh()
    local secret, x, y, now, events = "tripwire-secret-0123", "203.0.113.80", "198.51.100.81", data.t0, {}
    local function browser(extra)
        local h = {{"User-Agent", "Mozilla/5.0 Chrome/131.0.0.0"}, {"Accept", "*/*"}, {"Accept-Language", "en-US"}}
        if extra then
            h[#h + 1] = extra
        end
        return h
    end
    local s = core.new({mode = "enforce", tripwire_secret = secret, campaign_window = 86400,
        on_event = function(e)
            events[#events + 1] = e
        end}, {clock = function()
            return now
        end})
    s:check(x, "GET", "/login", "", browser())
    now = now + 40
    s:check(y, "GET", "/", "", browser())
    now = now + 20
    s:check(y, "GET", "/login", "", browser({"X-State", decoys.tripwire_token(secret, "form", x, data.t0 + 5)}))
    local got = {}
    for i, e in ipairs(events) do
        got[i] = {e.action, e.ip, e.first or "none", e.issued or "none"}
    end
    t.same({{"block", y, "2027-01-15T08:00:40+00:00", "2027-01-15T08:00:05+00:00"},
        {"block", x, "2027-01-15T08:00:00+00:00", "none"}}, got)
    t.same("campaign:c-" .. x, events[1].hits[#events[1].hits])
    local e = events[2]
    t.same({{"campaign:c-" .. x, "campaign:linked-by=" .. y}, "-", "-", "", "-", 100},
        {e.hits, e.method, e.path, e.ua, e.ref, e.score})
    now = now + 1
    s:check("192.0.2.82", "GET", "/", "", browser({"X-State", decoys.tripwire_token(secret, "form", "192.0.2.83", now)}))
    t.same({"192.0.2.83", "none"}, {events[#events].ip, events[#events].first or "none"})     -- never seen
    t.same(true, s:unblock(x))
    local d = ngx.shared.artex_shield
    t.same({"nil", y}, {tostring(d:get("cm:" .. x)), d:get("cg:c-" .. x):match("|([^|]*)$")})
end)

t.check("the client check script", function()
    t.same((data.client_check_script:gsub("PATH", '"/_artex/check"')), client_check.script("/_artex/check"))
end)

t.check("every pattern reads the probe texts as Python does", function()
    local sig = signatures.get()
    local tbl = {}
    for _, r in ipairs(sig.hard_ua) do tbl["hard_ua:" .. r[3]] = r[1] end
    for _, r in ipairs(sig.soft_ua) do tbl["soft_ua:" .. r[3]] = r[1] end
    for _, r in ipairs(sig.payloads) do tbl["payloads:" .. r[2]] = r[1] end
    for _, r in ipairs(sig.oob) do tbl["oob:" .. r[2]] = r[1] end
    for _, name in ipairs({"assessment_ua", "browser_ua", "crawler_ua", "sensitive_paths", "missing_sensitive",
                           "recon_paths", "cache_buster_name", "search_path", "serialized_artifact",
                           "artifact_listing", "tripwire_token", "aws_signature", "s3_host"}) do
        tbl[name] = sig[name]
    end
    local wrong, texts = {}, data.pattern_probes.texts
    for name, want in pairs(data.pattern_probes.matches) do
        t.truthy(tbl[name], "a pattern named " .. name)
        for i, text in ipairs(texts) do
            local got = signatures.search(tbl[name], text) and "1" or "0"
            if got ~= want:sub(i, i) then
                wrong[#wrong + 1] = name .. " on " .. t.show({text}) .. ": " .. got .. ", Python " .. want:sub(i, i)
            end
        end
    end
    table.sort(wrong)
    t.same({}, wrong)
end)

t.check("patterns.lua is spec/patterns.json (python ports/openresty/build.py)", function()
    t.same(cjson.decode(t.read(spec .. "/patterns.json")), require "resty.artex_shield.patterns")
end)

t.check("addresses are read and written as Python's ipaddress does", function()
    local cases = {{"2001:db8:6:002::1", "2001:db8:6:2::/64"}, {"::ffff:1.2.3.4", "1.2.3.4"}, {"1.2.3.4", "1.2.3.4"},
        {"fe80::1%eth0", "fe80::/64"}, {"2001:0:0:1::1", "2001:0:0:1::/64"}, {"::1", "::/64"}, {"01.2.3.4", "invalid"},
        {"1:2:3:4:5:6:7:8", "1:2:3:4::/64"}, {"1::2:3:4:5:6:7", "1:0:2:3::/64"}, {"::", "::/64"}, {"1.2.3", "invalid"},
        {"1:2:3:4:5:6:1.2.3.4", "1:2:3:4::/64"}, {":1:2::", "invalid"}, {"1:::2", "invalid"}}
    for _, c in ipairs(cases) do
        t.same(c[2], ip.track_key(c[1]), c[1])
    end
    t.same("2001:db8:5::/56", ip.wider("2001:db8:5:ff::/64"))
    t.same("2001:db8:5::/48", ip.wider("2001:db8:5::/56"))
    t.same(nil, ip.wider("2001:db8::/48"))
    t.same("10.0.0.0/8", ip.format_network(ip.network("10.1.2.3/255.0.0.0")))
    local kids = ip.children("2001:db8:5:100::/56")
    t.same({256, "2001:db8:5:100::/64", "2001:db8:5:1ff::/64"}, {#kids, kids[1], kids[256]})
    for _, kid in ipairs(kids) do
        t.same("2001:db8:5:100::/56", ip.wider(kid), kid)
    end
end)

os.exit(t.report())
