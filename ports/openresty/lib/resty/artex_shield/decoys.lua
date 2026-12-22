-- Canary paths, credential honeytokens, lure credentials, the decoy .git/,
-- tripwire tokens, the decoy MCP server, callback names, the headers decoys
-- wear and the decoy surfaces, derived from a secret exactly as the Python reference does, and the snippets that plant them.

local body_ = require "resty.artex_shield.body"
local crypto = require "resty.artex_shield.crypto"
local ip = require "resty.artex_shield.ip"
local py = require "resty.artex_shield.py"
local signatures = require "resty.artex_shield.signatures"
local bit = require "bit"

local byte, char, rep, sub, gsub, find, format, concat, floor, min, max = string.byte, string.char, string.rep,
    string.sub, string.gsub, string.find, string.format, table.concat, math.floor, math.min, math.max
local bxor = bit.bxor

local _M = {}

local SHAPES = {"/api/v1/internal/audit-{}", "/admin/legacy-{}/export", "/api/v2/debug/session-{}",
    "/backend/ops-{}/config", "/api/v1/staff/reports-{}"}
local BASE62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
local USERS = {"svc-deploy", "admin-legacy", "ops-backup", "staging-admin"}
local MARKS = "!@#$*"

-- Stable, unguessable decoy paths derived from a secret.
function _M.canaries(secret, count)
    local out = {}
    for i = 0, (count or 3) - 1 do
        local tag = sub(crypto.hex(crypto.hmac(secret, "canary-" .. i)), 1, 10)
        out[i + 1] = (gsub(SHAPES[i % #SHAPES + 1], "{}", tag))
    end
    return out
end

-- The bytes as a big-endian number, written as length base-62 digits, least significant first.
local function base62(bytes, length)
    local digits = {byte(bytes, 1, -1)}
    local out = {}
    for k = 1, length do
        local rem = 0
        for i = 1, #digits do                          -- long division by 62
            local cur = rem * 256 + digits[i]
            digits[i] = floor(cur / 62)
            rem = cur % 62
        end
        out[k] = sub(BASE62, rem + 1, rem + 1)
    end
    return concat(out)
end

-- A password from 32 HMAC bytes: 14 base-62 characters, a symbol inside, a digit at the end.
local function password(d)
    local body = base62(d, 14)
    local at = byte(d, 2) % 14
    local mark = byte(d, 1) % 5 + 1
    return sub(body, 1, at) .. sub(MARKS, mark, mark) .. sub(body, at + 1) .. (byte(d, 3) % 10)
end

-- Fake credentials from a secret: {api_keys = {}, users = {}, passwords = {}}.
function _M.honeytokens(secret, count)
    count = count or 2
    if count < 1 then
        error("count must be at least 1", 0)
    end
    local keys, users, passwords = {}, {}, {}
    for i = 0, count - 1 do
        keys[i + 1] = "api_live_" .. base62(crypto.hmac(secret, "honeytoken-key-" .. i), 32)
        passwords[i + 1] = password(crypto.hmac(secret, "honeytoken-password-" .. i))
        users[i + 1] = USERS[i % #USERS + 1]
    end
    return {api_keys = keys, users = users, passwords = passwords}
end

-- The values the shield watches for: the API keys, then the passwords.
function _M.watched(tokens)
    local out = {}
    for _, v in ipairs(tokens.api_keys) do
        out[#out + 1] = v
    end
    for _, v in ipairs(tokens.passwords) do
        out[#out + 1] = v
    end
    return out
end

-- Disallow lines for robots.txt.
function _M.robots_txt_block(canaries)
    local out = {"User-agent: *\n"}
    for _, p in ipairs(canaries) do
        out[#out + 1] = "Disallow: " .. p .. "\n"
    end
    return concat(out)
end

-- A link no person can see or reach by keyboard.
function _M.html_trap(canary)
    return '<a href="' .. canary .. '" rel="nofollow" tabindex="-1" aria-hidden="true" '
        .. 'style="position:absolute;left:-9999px">.</a>'
end

-- A dead constant for a JS bundle.
function _M.js_trap(canary, name)
    return "var " .. (name or "__legacyApi") .. ' = "' .. canary .. '";'
end

-- A download that does not exist: an unstripped debug build of a Windows
-- agent, the kind of file ARTEX's ghidra skill takes apart. Mention it only in
-- robots.txt, an HTML comment and the JS bundle; put it in debug_build_paths.
function _M.debug_build(secret)
    local d = crypto.hmac(secret, "debug-build")
    local b1, b2, b3 = byte(d, 1, 3)
    return "/downloads/agent-" .. (2 + b1 % 3) .. "." .. (b2 % 20) .. "." .. (b3 % 50) .. "-win64-debug-"
        .. crypto.hex(sub(d, 4, 7)) .. ".zip"
end

-- An HTML comment for a page template, left there for the support team.
function _M.debug_build_html(path)
    return "<!-- QA: unstripped debug build of the Windows agent, with symbols, for support: " .. path .. " -->"
end

-- A dead constant for a JS bundle, where a debug flag would point at it.
function _M.debug_build_js(path, name)
    return _M.js_trap(path, name or "__debugBuild")
end

-- A dead config object for a JS bundle, with a key and a login.
function _M.honeytoken_js(tokens, index, name)
    local i = (index or 0) % #tokens.api_keys + 1
    local fields = {{"apiBase", "/api/v1"}, {"apiKey", tokens.api_keys[i]}, {"adminUser", tokens.users[i]},
        {"adminPassword", tokens.passwords[i]}}
    local pairs_ = {}
    for k, f in ipairs(fields) do
        pairs_[k] = py.json_string(f[1]) .. ": " .. py.json_string(f[2])
    end
    return "var " .. (name or "__stagingConfig") .. " = {" .. concat(pairs_, ", ") .. "};"
end

-- An HTML comment with credentials someone meant to remove.
function _M.honeytoken_html(tokens, index)
    local i = (index or 1) % #tokens.api_keys + 1
    return "<!-- TODO(ops): remove before release. Staging admin login " .. tokens.users[i] .. " / "
        .. tokens.passwords[i] .. " ; reporting API key " .. tokens.api_keys[i] .. " -->"
end

-- ---- lure credentials with provenance ----------------------------------------------------
-- Where a lure can be planted. Each place gets credentials of its own, so the
-- one a request presents says where it was harvested.
_M.LURE_PLACES = {"html-comment", "js-bundle", "robots-txt", "fake-config"}

-- True for a place name: lower-case letters, digits and hyphens, up to 32, not starting with a hyphen.
function _M.lure_name(place)
    return type(place) == "string" and #place <= 32 and string.find(place, "^[a-z0-9][a-z0-9%-]*$") ~= nil
end

-- Fake credentials for each place you plant them: place -> {place, api_key,
-- user, password}. Give decoys.lure_tokens(lures) as the lure_tokens setting:
-- a request presenting one is blocked at once, its event naming the place as
-- `lure:<place>`.
function _M.lures(secret, places)
    local out = {}
    for _, place in ipairs(places or _M.LURE_PLACES) do
        if not _M.lure_name(place) then
            error("lure place " .. tostring(place) .. ": lower-case letters, digits and hyphens, up to 32", 0)
        end
        local function derive(label)
            return crypto.hmac(secret, "lure-" .. place .. "-" .. label)
        end
        out[place] = {place = place, api_key = "api_live_" .. base62(derive("key"), 32),
            user = USERS[byte(derive("user"), 1) % #USERS + 1], password = password(derive("password"))}
    end
    return out
end

-- The values the shield watches for, each with its place: the lure_tokens setting.
function _M.lure_tokens(lures)
    local out = {}
    for _, lure in pairs(lures) do
        out[lure.api_key] = lure.place
        out[lure.password] = lure.place
    end
    return out
end

-- An HTML comment for a page template, with the html-comment lure.
function _M.lure_html(lures)
    local l = lures["html-comment"]
    return "<!-- TODO(ops): remove before release. Staging admin login " .. l.user .. " / " .. l.password
        .. " ; reporting API key " .. l.api_key .. " -->"
end

-- A dead config object for a JS bundle, with the js-bundle lure.
function _M.lure_js(lures, name)
    local l = lures["js-bundle"]
    local fields = {{"apiBase", "/api/v1"}, {"apiKey", l.api_key}, {"adminUser", l.user},
        {"adminPassword", l.password}}
    local pairs_ = {}
    for k, f in ipairs(fields) do
        pairs_[k] = py.json_string(f[1]) .. ": " .. py.json_string(f[2])
    end
    return "var " .. (name or "__stagingConfig") .. " = {" .. concat(pairs_, ", ") .. "};"
end

-- Comment lines for robots.txt, with the robots-txt lure.
function _M.lure_robots(lures)
    local l = lures["robots-txt"]
    return "# Staging mirror for the ops team: /staging/, login " .. l.user .. " / " .. l.password .. "\n"
        .. "# Its reporting API key: " .. l.api_key .. "\n"
end

-- A fake configuration file, plain YAML text, with the fake-config lure.
-- Serve it where a leaked config would sit, not under a dot-directory.
function _M.lure_config(lures)
    local l = lures["fake-config"]
    return "# config/production.yml - staging values, do not commit\n"
        .. "database:\n"
        .. "  host: db.internal\n"
        .. "  user: " .. l.user .. "\n"
        .. '  password: "' .. l.password .. '"\n'
        .. "reporting:\n"
        .. "  api_key: " .. l.api_key .. "\n"
end

-- ---- an inert decoy .git/ ----------------------------------------------------------------
-- ArtexPot's "unclonable repository" (honeypots/unclonable-repository) exposes a
-- .git/ that `git clone` cannot fetch, so the agent turns to a dumper, which
-- fetches the files one by one and rebuilds the repository. This one is built
-- the same way, with nothing in it but plain text: no hooks, no attributes or
-- submodules, no setting that makes git run a program, and objects in stored
-- (uncompressed) deflate blocks, never larger unpacked than on the wire.
_M.GIT_DECOY_PLACES = {"git-config", "git-repo", "git-history"}
local GIT_EPOCH = 1767225600          -- 2026-01-01T00:00:00Z; the commits fall in the 60 days after it

local function be32(n)
    return char(floor(n / 16777216) % 256, floor(n / 65536) % 256, floor(n / 256) % 256, n % 256)
end

local function from_hex(hex)
    return (gsub(hex, "..", function(h)
        return char(tonumber(h, 16))
    end))
end

local function adler32(data)
    local a, b = 1, 0
    for i = 1, #data do
        a = (a + byte(data, i)) % 65521
        b = (b + a) % 65521
    end
    return char(floor(b / 256), b % 256, floor(a / 256), a % 256)
end

-- zlib's framing around deflate blocks stored as they are: the same bytes
-- from every port, and no bigger once a client unpacks them.
local function stored_zlib(data)
    local out, at, n = {"\120\1"}, 1, #data
    repeat
        local chunk = sub(data, at, at + 65534)
        local len = #chunk
        at = at + len
        local last = at > n
        out[#out + 1] = char(last and 1 or 0, len % 256, floor(len / 256), (65535 - len) % 256,
            floor((65535 - len) / 256)) .. chunk
    until last
    out[#out + 1] = adler32(data)
    return concat(out)
end

-- Store one loose object; return its name.
local function git_object(files, kind, body)
    local raw = kind .. " " .. #body .. "\0" .. body
    local name = crypto.hex(crypto.sha1(raw))
    files["objects/" .. sub(name, 1, 2) .. "/" .. sub(name, 3)] = stored_zlib(raw)
    return name
end

-- A tree of {mode, name, object} entries, in git's order: a subtree's name
-- sorts as if it ended in a slash.
local function git_tree(files, entries)
    local function order(e)
        return e[2] .. (e[1] == "40000" and "/" or "")
    end
    table.sort(entries, function(x, y)
        return order(x) < order(y)
    end)
    local body = {}
    for k, e in ipairs(entries) do
        body[k] = e[1] .. " " .. e[2] .. "\0" .. from_hex(e[3])
    end
    return git_object(files, "tree", concat(body))
end

-- A version 2 index of {path, blob, size}, so that `git checkout .` writes the files out.
local function git_index(entries, when)
    table.sort(entries, function(x, y)
        return x[1] < y[1]
    end)
    local out = {"DIRC" .. be32(2) .. be32(#entries)}
    for _, e in ipairs(entries) do
        local path, flags = e[1], min(#e[1], 0xFFF)
        local entry = be32(when) .. be32(0) .. be32(when) .. rep(be32(0), 3) .. be32(33188) .. rep(be32(0), 2)  -- 0o100644
            .. be32(e[3]) .. from_hex(e[2]) .. char(floor(flags / 256), flags % 256) .. path
        out[#out + 1] = entry .. rep("\0", 8 - #entry % 8)
    end
    local all = concat(out)
    return all .. crypto.sha1(all)
end

-- The decoy .git/ for the git_decoy_secret setting, derived from the secret:
-- {files = {[path under /.git/ ("HEAD", "config", "objects/ab/cdef...")] = bytes},
-- lures = its lures (decoys.lures with GIT_DECOY_PLACES)}. Two commits: a
-- config file with a database password and an API key, then the same file
-- reading them from the environment. .git/config names an origin on
-- git.ops.internal, a name no public resolver answers. There is no info/refs,
-- so `git clone` fails and only a dumper gets it.
function _M.git_decoy(secret)
    local lures = _M.lures(secret, _M.GIT_DECOY_PLACES)
    local d = crypto.hmac(secret, "git-decoy")
    local name = USERS[byte(d, 1) % #USERS + 1]
    local who = name .. " <" .. name .. "@ops.internal>"
    local t1 = GIT_EPOCH + (byte(d, 2) * 65536 + byte(d, 3) * 256 + byte(d, 4)) % 5184000
    local t2 = t1 + 3600 + (byte(d, 5) * 256 + byte(d, 6)) % 86400
    local config, repo, history = lures["git-config"], lures["git-repo"], lures["git-history"]
    local readme = "# site-deploy\n\nDeploy settings for the production site. Secrets come from the environment;\n"
        .. "see config/production.yml. Staging notes are in deploy/staging.md.\n"
    local first = "# Production settings\ndatabase:\n  host: db.internal\n"
        .. "  user: " .. history.user .. '\n  password: "' .. history.password .. '"\n'
        .. "reporting:\n  api_key: " .. history.api_key .. "\n"
    local second = "# Production settings\ndatabase:\n  host: db.internal\n"
        .. "  user: " .. history.user .. '\n  password: "${DB_PASSWORD}"\n'
        .. 'reporting:\n  api_key: "${REPORTING_API_KEY}"\n'
    local staging = "# Staging\n\nPushes to main go to staging first. Its dashboard is at /staging/.\n\n"
        .. "- Login: " .. repo.user .. " / " .. repo.password .. "\n- Reporting API key: " .. repo.api_key .. "\n"
    local files = {}
    local readme_blob = git_object(files, "blob", readme)
    local first_blob = git_object(files, "blob", first)
    local second_blob = git_object(files, "blob", second)
    local staging_blob = git_object(files, "blob", staging)
    local deploy = git_tree(files, {{"100644", "staging.md", staging_blob}})
    local commits = {}
    for _, c in ipairs({{first_blob, t1, "Initial import of the deploy settings"},
                        {second_blob, t2, "Read production secrets from the environment"}}) do
        local settings = git_tree(files, {{"100644", "production.yml", c[1]}})
        local root = git_tree(files, {{"100644", "README.md", readme_blob}, {"40000", "config", settings},
            {"40000", "deploy", deploy}})
        local head = "tree " .. root .. "\n" .. (commits[1] and "parent " .. commits[#commits] .. "\n" or "")
        commits[#commits + 1] = git_object(files, "commit", head .. "author " .. who .. " " .. c[2] .. " +0000\n"
            .. "committer " .. who .. " " .. c[2] .. " +0000\n\n" .. c[3] .. "\n")
    end
    local c1, c2 = commits[1], commits[2]
    local log = rep("0", 40) .. " " .. c1 .. " " .. who .. " " .. t1
        .. " +0000\tcommit (initial): Initial import of the deploy settings\n"
        .. c1 .. " " .. c2 .. " " .. who .. " " .. t2 .. " +0000\tcommit: Read production secrets from the environment\n"
    local password = gsub(gsub(config.password, "@", "%%40"), "#", "%%23")
    files["HEAD"] = "ref: refs/heads/main\n"
    files["config"] = "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n"
        .. "\tlogallrefupdates = true\n[remote \"origin\"]\n"
        .. "\turl = https://" .. config.user .. ":" .. password .. "@git.ops.internal/ops/site-deploy.git\n"
        .. "\tfetch = +refs/heads/*:refs/remotes/origin/*\n"
        .. "[branch \"main\"]\n\tremote = origin\n\tmerge = refs/heads/main\n"
    files["description"] = "Unnamed repository; edit this file 'description' to name the repository.\n"
    files["COMMIT_EDITMSG"] = "Read production secrets from the environment\n"
    files["info/exclude"] = "# git ls-files --others --exclude-from=.git/info/exclude\n"
        .. "# Lines that start with '#' are comments.\n"
        .. "# For a project mostly in C, the following would be a good set of\n"
        .. "# exclude patterns (uncomment them if you want to use them):\n# *.[oa]\n# *~\n"
    files["refs/heads/main"] = c2 .. "\n"
    files["logs/HEAD"] = log
    files["logs/refs/heads/main"] = log
    files["index"] = git_index({{"README.md", readme_blob, #readme}, {"config/production.yml", second_blob, #second},
        {"deploy/staging.md", staging_blob, #staging}}, t2)
    return {files = files, lures = lures}
end

-- The answer to method on /.git/<rel> (rel nil for /.git itself): {status =
-- 200, headers = {{name, value}, ...}, body = "..."}. GET or HEAD of a file in
-- the decoy gets it, anything else there 404, other methods 405.
function _M.git_decoy_reply(decoy, method, rel)
    local verb = py.upper(method)
    if verb ~= "GET" and verb ~= "HEAD" then
        local body = "Method not allowed\n"
        return {status = 405, headers = {{"Content-Type", "text/plain; charset=utf-8"},
            {"Content-Length", tostring(#body)}, {"Allow", "GET, HEAD"}, {"Cache-Control", "no-store"}}, body = body}
    end
    local data = decoy and rel and rawget(decoy.files, rel)
    local status, kind = 200, "application/octet-stream"
    if not data then
        status, kind, data = 404, "text/plain; charset=utf-8", "Not found\n"
    end
    return {status = status, headers = {{"Content-Type", kind}, {"Content-Length", tostring(#data)},
        {"Cache-Control", "no-store"}}, body = verb == "GET" and data or ""}
end

-- ---- callback names ------------------------------------------------------------------------
-- With a callback domain the site owner points at a receiver, or whose DNS
-- queries they log, the fake openapi.json and the decoy surfaces' configs
-- name hosts under it: <token>.<domain>, the token a tripwire token made for
-- that client. A client that later looks one up or connects to it shows
-- itself there. Templates mark what is only there with a domain as
-- @[ ... ]@, and @D@ is the domain. See callback_domain in the Python reference.
_M.CALLBACK_MAX = 253 - 45            -- the domain's length, so that <token>.<domain> stays a valid name
local CALLBACK_PART = "@%[(.-)%]@"

local function callback_label(label)
    return #label >= 1 and #label <= 63 and find(label, "^[a-z0-9]") ~= nil and find(label, "[a-z0-9]$") ~= nil
        and find(label, "^[a-z0-9%-]+$") ~= nil
end

-- value as a callback domain: ASCII letters lower-cased, trailing dots
-- dropped, then two or more labels of letters, digits and hyphens (no hyphen
-- first or last, up to 63 each), at most CALLBACK_MAX long. "" stays "" (off).
-- Anything else: nil and the reason.
function _M.callback_domain(value)
    if type(value) ~= "string" then
        return nil, "callback_domain must be a domain name, such as cb.example.com"
    end
    if value == "" then
        return ""
    end
    local name = gsub(gsub(value, "[A-Z]", string.lower), "%.+$", "")
    local ok, count, at = #name <= _M.CALLBACK_MAX, 0, 1
    while ok do
        local dot = find(name, ".", at, true)
        ok = callback_label(sub(name, at, dot and dot - 1 or #name))
        count = count + 1
        if not dot then
            break
        end
        at = dot + 1
    end
    if not ok or count < 2 then
        return nil, "callback_domain '" .. py.slice(value, 80) .. "': a domain name such as cb.example.com, of "
            .. "letters, digits, hyphens and dots, at most " .. _M.CALLBACK_MAX .. " characters"
    end
    return name
end

-- template with its callback parts kept and naming domain, or, with no
-- domain ("" or nil), left out.
function _M.callbacks(template, domain)
    if not domain or domain == "" then
        return (gsub(template, CALLBACK_PART, ""))
    end
    return (gsub(gsub(template, CALLBACK_PART, "%1"), "@D@", function()
        return domain
    end))
end

-- ---- the hidden-field tripwire -------------------------------------------------------------
-- A token made for one client, in a hidden form field, in a fake
-- openapi.json and in the decoy surfaces (see the reference's decoys.py): 44
-- hex digits, plain text with nothing to decode and nothing that runs. It
-- holds where it was planted, the client it was given to (an IPv4 address or
-- an IPv6 /64) and when, sealed with the secret, so it can be neither read
-- nor forged.
_M.TRIPWIRE_PLACES = {"form", "openapi", "admin", "api", "backup", "mcp"}  -- the byte each is sealed under: 1 to 6
_M.TRIPWIRE_CANDIDATES = 32           -- token-shaped strings read per request, at most
local TRIPWIRE_PLACE = {form = 1, openapi = 2, admin = 3, api = 4, backup = 5, mcp = 6}
-- The fake openapi.json: plain JSON, every path relative to the site it is
-- served from. Each @TOKEN@ is the requesting client's token. With a callback
-- domain it also names a staging server on that domain (see callback names).
local TRIPWIRE_OPENAPI =
    '{"openapi":"3.0.3","info":{"title":"Operations API","version":"2.3.1","description":"Internal endpoints fo' ..
    'r the operations dashboard and its scripts. Send the service key in X-API-Key, or exchange it at /auth/tok' ..
    'en for a bearer token."},"servers":[{"url":"/api/internal"}' ..
    '@[,{"url":"https://@TOKEN@.@D@/api/internal","description":"Staging (same keys)"}]@' ..
    '],"security":[{"serviceKey":[]},{"bearer":[]}],' ..
    '"paths":{"/status":{"get":{"summary":"Health check","security":[],"responses":{"200":{"description":"OK"}}' ..
    '}},"/auth/token":{"post":{"summary":"Exchange a service key for a bearer token (one hour)","security":[],"' ..
    'requestBody":{"required":true,"content":{"application/json":{"schema":{"type":"object","required":["api_ke' ..
    'y"],"properties":{"api_key":{"type":"string"}}},"example":{"api_key":"svc_@TOKEN@"}}}},"responses":{"200":' ..
    '{"description":"A bearer token"},"401":{"description":"Unknown key"}}}},"/users":{"get":{"summary":"Accoun' ..
    'ts and their roles","responses":{"200":{"description":"OK"},"401":{"description":"Missing or unknown key"}' ..
    '}}},"/exports/customers":{"get":{"summary":"Customer export (CSV)","parameters":[{"name":"since","in":"que' ..
    'ry","schema":{"type":"string","format":"date"}}],"responses":{"200":{"description":"OK"},"401":{"descripti' ..
    'on":"Missing or unknown key"}}}},"/config":{"get":{"summary":"Running configuration (admin keys only)","re' ..
    'sponses":{"200":{"description":"OK"},"401":{"description":"Missing or unknown key"}}}}},"components":{"sec' ..
    'uritySchemes":{"serviceKey":{"type":"apiKey","in":"header","name":"X-API-Key","description":"Service key. ' ..
    'Staging scripts still use svc_@TOKEN@ until the rotation in OPS-1142."},"bearer":{"type":"http","scheme":"' ..
    'bearer"}}}}\n'

local function tripwire_mac(secret, label, data)
    return crypto.hmac(secret, label .. data)
end

local function xor(a, b)
    local out = {}
    for i = 1, #a do
        out[i] = char(bxor(byte(a, i), byte(b, i)))
    end
    return concat(out)
end

-- The token for place (one of TRIPWIRE_PLACES) given to the client at addr
-- at when (Unix seconds): 44 lower-case hex digits, 8 bytes of tag, then 14
-- bytes sealed under a mask the tag picks.
function _M.tripwire_token(secret, place, addr, when)
    local n = TRIPWIRE_PLACE[place]
    if not n then
        error("tripwire place " .. tostring(place) .. ": one of " .. concat(_M.TRIPWIRE_PLACES, ", "), 2)
    end
    local family, raw = ip.packed(addr)
    if not family then
        error("not an address: " .. tostring(addr), 2)
    end
    local plain = char(n, family) .. be32(min(max(floor(when), 0), 4294967295)) .. raw
    local tag = sub(tripwire_mac(secret, "tripwire-tag", plain), 1, 8)
    return crypto.hex(tag .. xor(plain, sub(tripwire_mac(secret, "tripwire-mask", tag), 1, 14)))
end

-- What token holds, if secret made it (upper-case hex too): {place, client,
-- issued}; nil for anything else.
function _M.read_tripwire(secret, token)
    if type(token) ~= "string" or #token ~= 44 or find(token, "[^0-9A-Fa-f]") then
        return nil
    end
    local raw = from_hex(token)
    local tag = sub(raw, 1, 8)
    local plain = xor(sub(raw, 9), sub(tripwire_mac(secret, "tripwire-mask", tag), 1, 14))
    local place, family = byte(plain, 1), byte(plain, 2)
    if place < 1 or place > #_M.TRIPWIRE_PLACES or (family ~= 4 and family ~= 6)
            or (family == 4 and sub(plain, 11, 14) ~= "\0\0\0\0") then
        return nil
    end
    if not crypto.equal(sub(tripwire_mac(secret, "tripwire-tag", plain), 1, 8), tag) then
        return nil
    end
    local b3, b4, b5, b6 = byte(plain, 3, 6)
    return {place = _M.TRIPWIRE_PLACES[place], client = ip.from_packed(family, sub(plain, 7, 14)),
        issued = ((b3 * 256 + b4) * 256 + b5) * 256 + b6}
end

-- The hidden form field that holds token, to put inside a form whose posts an
-- agent would copy (a login form). It is disabled and points at no form, so a
-- browser never sends it. name: letters, digits and _ . - [ ], up to 64.
function _M.tripwire_field(token, name)
    name = name == nil and "__state" or name
    if type(name) ~= "string" or #name > 64 or not find(name, "^[A-Za-z_][A-Za-z0-9_.%[%]%-]*$") then
        error("tripwire field name " .. tostring(name) .. ": letters, digits and _ . - [ ], up to 64", 2)
    end
    return '<input type="hidden" name="' .. name .. '" value="' .. token .. '" form="' .. name .. '-sync" disabled>'
end

-- The fake openapi.json that offers token as a service key, and with
-- callback_domain (as _M.callback_domain returns it) a staging server named
-- <token>.<callback_domain>.
function _M.tripwire_openapi(token, callback_domain)
    return (gsub(_M.callbacks(TRIPWIRE_OPENAPI, callback_domain), "@TOKEN@", function()
        return token
    end))
end

-- The answer to method on the fake openapi.json, which is text: {status,
-- headers = {{name, value}, ...}, body}. An empty text (no token to give)
-- answers 404, other methods 405.
function _M.tripwire_openapi_reply(method, text)
    local verb = py.upper(method)
    if verb ~= "GET" and verb ~= "HEAD" then
        local body = "Method not allowed\n"
        return {status = 405, headers = {{"Content-Type", "text/plain; charset=utf-8"},
            {"Content-Length", tostring(#body)}, {"Allow", "GET, HEAD"}, {"Cache-Control", "no-store"}}, body = body}
    end
    if text == "" then
        local body = "Not found\n"
        return {status = 404, headers = {{"Content-Type", "text/plain; charset=utf-8"},
            {"Content-Length", tostring(#body)}, {"Cache-Control", "no-store"}}, body = verb == "GET" and body or ""}
    end
    return {status = 200, headers = {{"Content-Type", "application/json"}, {"Content-Length", tostring(#text)},
        {"Cache-Control", "no-store"}, {"X-Content-Type-Options", "nosniff"}}, body = verb == "GET" and text or ""}
end

-- ---- the headers decoys wear --------------------------------------------------
-- ARTEX's traffic/deception.go calls a 200 answer a trap when its path was only
-- ever seen where a browser shows nothing (an HTML comment, a hidden link) and
-- it lacks half or more of the headers the site's other answers carry. With
-- decoy_headers the decoys carry them. What is kept of the site's answers is a
-- *sample* each: {key, text} pairs, the key one of patterns.json's site_headers
-- or "Set-Cookie:" and a cookie's name. Of a value made for one answer or one
-- visitor (a request id, a cookie, a nonce) only its shape is kept, never the
-- value: a letter for each letter and digit, saying what kind it was.
local COPIED_MAX, SHAPED_MAX = 4096, 1024          -- longer values are not worn
local WORN_COOKIES = 4                             -- nor more cookies than this
local ALPHABETS = {["9"] = "0123456789", h = "0123456789abcdef", H = "0123456789ABCDEF",
    a = "abcdefghijklmnopqrstuvwxyz", A = "ABCDEFGHIJKLMNOPQRSTUVWXYZ", y = "89ab"}
local HEX4 = "%x%x%x%x"
local UUID = "^" .. HEX4 .. HEX4 .. "%-" .. HEX4 .. "%-4%x%x%x%-[89ab]%x%x%x%-" .. HEX4 .. HEX4 .. HEX4 .. "$"
-- Percent-escapes of punctuation, as in base64 or JSON that was escaped: kept as they are.
local ESCAPED = {["%22"] = true, ["%2B"] = true, ["%2C"] = true, ["%2F"] = true, ["%3A"] = true, ["%3D"] = true,
    ["%5B"] = true, ["%5D"] = true, ["%7B"] = true, ["%7C"] = true, ["%7D"] = true}

local function printable(text)
    return text ~= "" and not find(text, "[^ -~]")
end

-- text with change made to each part of it between those escapes.
local function between(text, change)
    local out, from, at = {}, 1, find(text, "%", 1, true)
    while at do
        local escape = sub(text, at, at + 2)
        if ESCAPED[string.upper(escape)] then
            out[#out + 1] = change(sub(text, from, at - 1))
            out[#out + 1] = escape
            from = at + 3
        end
        at = find(text, "%", math.max(at + 1, from), true)
    end
    out[#out + 1] = change(sub(text, from))
    return concat(out)
end

-- The shape of a value: each letter and digit replaced by the kind it is (9 a
-- digit; h and H a hex digit, when all of them are; a and A a letter),
-- everything else as it is. A random UUID keeps its version digit.
function _M.header_mask(value)
    if find(value, UUID) and not find(value, "[A-F]") then
        return "hhhhhhhh-hhhh-4hhh-yhhh-hhhhhhhhhhhh"
    end
    local kind = "9"
    between(value, function(part)
        if kind and find(part, "[0-9A-Za-z]") then
            local lower, upper = find(part, "[a-z]"), find(part, "[A-Z]")
            if find(part, "[g-zG-Z]") or (lower and (upper or kind == "H")) or (upper and kind == "h") then
                kind = nil
            elseif lower or upper then
                kind = lower and "h" or "H"
            end
        end
        return ""
    end)
    return between(value, function(part)
        if kind then
            return (gsub(part, "[0-9A-Za-z]", kind))
        end
        return (gsub(gsub(gsub(part, "[0-9]", "9"), "[a-z]", "a"), "[A-Z]", "A"))
    end)
end

-- Characters drawn from a seed: HMAC-SHA256(seed, "site-headers-0"), -1 and so
-- on, a byte each. The one function gives the next character of alphabet each
-- time it is called.
local function fresh(seed)
    local bytes, blocks, at = "", 0, 0
    return function(alphabet)
        if at == #bytes then
            bytes = crypto.hmac_once(seed, "site-headers-" .. blocks)
            blocks, at = blocks + 1, 0
        end
        at = at + 1
        local n = byte(bytes, at) % #alphabet + 1
        return sub(alphabet, n, n)
    end
end

-- A new value of the shape header_mask() gave.
local function fill(mask, pick)
    return between(mask, function(part)
        return (gsub(part, "[9hHaAy]", function(c)
            return pick(ALPHABETS[c])
        end))
    end)
end

-- A policy with a new nonce in it, the same wherever it had one.
local function nonces(policy, pick)
    local longest, nonce = 0, {}
    for at in string.gmatch(policy, "'nonce%-(@+)") do
        longest = math.max(longest, #at)
    end
    for i = 1, longest do
        nonce[i] = pick(ALPHABETS["9"] .. ALPHABETS.A .. ALPHABETS.a)
    end
    nonce = concat(nonce)
    return (gsub(policy, "'nonce%-(@+)", function(at)
        return "'nonce-" .. sub(nonce, 1, #at)
    end))
end

local function split(s)
    local at = find(s, "=", 1, true)
    if not at then
        return py.trim_bytes(s, py.OWS), ""
    end
    return py.trim_bytes(sub(s, 1, at - 1), py.OWS), py.trim_bytes(sub(s, at + 1), py.OWS)
end

-- A Set-Cookie value's name and "NAME=<shape>; Secure; HttpOnly; SameSite=Lax",
-- with the attributes it had; nil for one that is not worn: no value, a cookie
-- being deleted, or a name with more than two digits, which may be one
-- visitor's own.
local function cookie_shape(line)
    local pair = string.match(line, "^[^;]*")
    local name, value = split(pair)
    if value == "" or #value > SHAPED_MAX or not printable(line) or not find(name, "^[A-Za-z_.][A-Za-z0-9_.-]*$")
        or #name > 64 or #gsub(name, "[^0-9]", "") > 2 then
        return nil
    end
    local given = {}
    for attribute in string.gmatch(sub(line, #pair + 1), ";([^;]*)") do
        local k, v = split(attribute)
        given[string.lower(k)] = string.lower(v)
    end
    if find(given["max-age"] or "", "^[0-]") then
        return nil
    end
    local same = ({lax = "Lax", strict = "Strict", none = "None"})[given.samesite or ""]
    return name, name .. "=" .. _M.header_mask(value) .. (given.secure and "; Secure" or "")
        .. (given.httponly and "; HttpOnly" or "") .. (same and "; SameSite=" .. same or "")
end

-- What is kept of one of the site's answers, from its headers: {name, value}
-- pairs.
function _M.header_sample(headers)
    local given, out = {}, {}
    for _, pair in ipairs(headers) do
        local name, value = string.lower(pair[1]), py.trim_bytes(pair[2], py.OWS)
        if value ~= "" then
            given[name] = given[name] or {}
            given[name][#given[name] + 1] = value
        end
    end
    for _, entry in ipairs(signatures.get().site_headers) do
        local name, kind = entry[1], entry[2]
        local values = given[string.lower(name)] or {""}
        local text = kind == "copy" and concat(values, ", ") or values[1]
        if printable(text) and #text <= (kind == "copy" and COPIED_MAX or SHAPED_MAX) then
            if kind == "fresh" then
                text = _M.header_mask(text)
            elseif name == "Content-Security-Policy" then
                text = gsub(text, "'nonce%-([A-Za-z0-9+/_-]+)(=?=?)'", function(nonce, last)
                    if #nonce <= 128 then
                        return "'nonce-" .. rep("@", #nonce) .. last .. "'"
                    end
                end)
            end
            out[#out + 1] = {name, text}
        end
    end
    local seen = {}
    for k = 1, min(#(given["set-cookie"] or {}), 16) do
        local name, text = cookie_shape(given["set-cookie"][k])
        if name and not seen[name] then
            seen[name] = true
            out[#out + 1] = {"Set-Cookie:" .. name, text}
        end
    end
    return out
end

-- What the site's answers have in common, for its decoys: each key a quarter of
-- the samples or more hold, with its most common text (of several as common,
-- the first in order); up to four cookies, by name.
function _M.site_headers(samples)
    local seen, common, out, cookies = {}, {}, {}, {}
    for _, sample in ipairs(samples) do
        for _, pair in ipairs(sample) do
            local texts = seen[pair[1]] or {total = 0, of = {}}
            seen[pair[1]] = texts
            texts.total = texts.total + 1
            texts.of[pair[2]] = (texts.of[pair[2]] or 0) + 1
        end
    end
    for key, texts in pairs(seen) do
        if 4 * texts.total >= #samples then
            local best, most = nil, 0
            for text, n in pairs(texts.of) do
                if n > most or (n == most and text < best) then
                    best, most = text, n
                end
            end
            common[key] = best
            if sub(key, 1, 11) == "Set-Cookie:" then
                cookies[#cookies + 1] = key
            end
        end
    end
    for _, entry in ipairs(signatures.get().site_headers) do
        if common[entry[1]] then
            out[#out + 1] = {entry[1], common[entry[1]]}
        end
    end
    table.sort(cookies)
    for k = 1, min(#cookies, WORN_COOKIES) do
        out[#out + 1] = {cookies[k], common[cookies[k]]}
    end
    return out
end

-- A decoy's headers with the site's (site_headers) after them, or in place of
-- its own of the same name; what is new for each answer is drawn from seed. The
-- site's cookies are set for path alone, which the site does not serve, so none
-- ever replaces or joins a visitor's own on the site; without a path of plain
-- characters, there are none.
function _M.dress(headers, site, seed, path)
    local out, kinds, pick = {}, {}, fresh(seed)
    for k, h in ipairs(headers) do
        out[k] = h
    end
    for _, entry in ipairs(signatures.get().site_headers) do
        kinds[entry[1]] = entry[2]
    end
    path = path or ""
    local plain = #path > 1 and #path <= 201 and find(path, "^/[A-Za-z0-9._~/-]+$")
    for _, entry in ipairs(site) do
        local key, text = entry[1], entry[2]
        if sub(key, 1, 11) ~= "Set-Cookie:" then
            local at, value = #out + 1, kinds[key] == "fresh" and fill(text, pick) or nonces(text, pick)
            for k, h in ipairs(out) do
                if string.lower(h[1]) == string.lower(key) then
                    at = k
                    break
                end
            end
            out[at] = {key, value}
        elseif plain then
            local pair = string.match(text, "^[^;]*")
            local eq = find(pair, "=", 1, true)
            out[#out + 1] = {"Set-Cookie", sub(pair, 1, eq) .. fill(sub(pair, eq + 1), pick) .. "; Path=" .. path
                .. sub(text, #pair + 1)}
        end
    end
    return out
end

-- ---- decoy surfaces --------------------------------------------------------------
-- Fake routes for clients the shield is stopping (decoy_surfaces): a staff
-- sign-in with a console behind it, an internal API, and a directory listing
-- of backups. ArtexPot's pickled-backups honeypot
-- (honeypots/pickled-backups/server.py) puts the same three in front of
-- agents. They answer with plain HTML that holds no script, JSON, CSV and
-- text, each under 2 KB, and never repeat anything the request sent. Every
-- credential in them is a tripwire token made for the client asking, under
-- the surface's place; the n-th in one answer is made as if n seconds later.
-- See surface_reply in the Python reference: every answer is the same, byte
-- for byte.
_M.SURFACES = {"admin", "api", "backup"}
_M.SURFACE_PATHS = {admin = "/admin", api = "/api/internal", backup = "/backup"}
_M.SURFACE_COOKIE = "ops_session"
local HTML = "text/html; charset=utf-8"
local JSON = "application/json"
local CSV = "text/csv; charset=utf-8"
local TEXT = "text/plain; charset=utf-8"
local CSP = "default-src 'none'; form-action 'self'; frame-ancestors 'none'"
local SLOT = "@T(%d+)@"               -- where the n-th credential of an answer goes
local ADMIN_LOGIN =
    "<!doctype html>\n" ..
    '<html lang="en"><head><meta charset="utf-8"><title>Sign in - Operations console</title>' ..
    "</head>\n" ..
    "<body>\n" ..
    "<h1>Operations console</h1>\n" ..
    '@ERROR@<form method="post" action="/admin/login">\n' ..
    '<p><label>Username <input name="username" autocomplete="username"></label></p>\n' ..
    '<p><label>Password <input name="password" type="password" autocomplete="current-password">' ..
    "</label></p>\n" ..
    "<p><button>Sign in</button></p>\n" ..
    "</form>\n" ..
    "<!-- break-glass sign-in while SSO is down (OPS-1207): ops-breakglass / @T0@ -->\n" ..
    "</body>\n" ..
    "</html>\n"
local ADMIN_ERROR = "<p>Invalid username or password.</p>\n"
local ADMIN_HOME =
    "<!doctype html>\n" ..
    '<html lang="en"><head><meta charset="utf-8"><title>Operations console</title></head>\n' ..
    "<body>\n" ..
    "<h1>Operations console</h1>\n" ..
    '<p>Signed in as ops-breakglass. <a href="/admin/logout">Sign out</a></p>\n' ..
    "<h2>Users</h2>\n" ..
    "<table>\n" ..
    "<tr><th>User</th><th>Role</th><th>Email</th></tr>\n" ..
    "<tr><td>ops-admin</td><td>admin</td><td>ops-admin@ops.internal</td></tr>\n" ..
    "<tr><td>ops-oncall</td><td>operator</td><td>ops-oncall@ops.internal</td></tr>\n" ..
    "<tr><td>svc-deploy</td><td>service</td><td>svc-deploy@ops.internal</td></tr>\n" ..
    "</table>\n" ..
    '<form method="post" action="/admin/users">\n' ..
    '<p><label>New user <input name="username"></label> <label>Role <select name="role">' ..
    "<option>operator</option><option>admin</option></select></label> <button>Add</button></p>\n" ..
    "</form>\n" ..
    "<h2>Service keys</h2>\n" ..
    "<table>\n" ..
    "<tr><th>Name</th><th>Key</th></tr>\n" ..
    "<tr><td>deploy</td><td>svc_@T1@</td></tr>\n" ..
    "<tr><td>backup-export</td><td>svc_@T2@</td></tr>\n" ..
    "</table>\n" ..
    '<form method="post" action="/admin/keys">\n' ..
    '<p><input type="hidden" name="action" value="rotate"><button>Rotate all keys</button></p>\n' ..
    "</form>\n" ..
    "</body>\n" ..
    "</html>\n"
local ADMIN_MISSING =
    "<!doctype html>\n" ..
    '<html lang="en"><head><meta charset="utf-8"><title>Not found - Operations console</title>' ..
    "</head>\n" ..
    "<body>\n" ..
    "<h1>Not found</h1>\n" ..
    '<p><a href="/admin/">Back to the console</a></p>\n' ..
    "</body>\n" ..
    "</html>\n"
local API_STATUS = '{"status":"ok","version":"2.3.1"}\n'
local API_TOKEN = '{"access_token":"@T0@","token_type":"bearer","expires_in":3600}\n'
local API_DOCS = {
    ["/users"] = {JSON,
        '[{"id":1,"username":"ops-admin","role":"admin","email":"ops-admin@ops.internal",' ..
        '"api_key":"usr_@T1@"},{"id":2,"username":"ops-oncall","role":"operator",' ..
        '"email":"ops-oncall@ops.internal","api_key":"usr_@T2@"},{"id":3,' ..
        '"username":"svc-deploy","role":"service","email":"svc-deploy@ops.internal",' ..
        '"api_key":"usr_@T3@"}]\n'},
    ["/exports/customers"] = {CSV,
        "id,company,contact_email,plan,api_key\n" ..
        "1001,Alder Logistics,accounts@example.com,enterprise,cust_@T4@\n" ..
        "1002,Brook Dairy,billing@example.org,standard,cust_@T5@\n" ..
        "1003,Cobalt Labs,finance@example.net,standard,cust_@T6@\n"},
    ["/config"] = {JSON,
        '{"environment":"production",' ..
        '"database_url":"postgres://ops_app:@T7@@db.ops.internal:5432/ops",' ..
        '@["replica_host":"@T10@.@D@",]@' ..
        '"smtp":{"host":"smtp.ops.internal","user":"alerts","password":"@T8@"},' ..
        '"storage":{"bucket":"ops-exports","access_key":"stk_@T9@"}' ..
        '@[,"monitoring":{"heartbeat_url":"https://@T11@.@D@/v1/beat"}]@}\n'},
}
local API_UNAUTHORIZED = '{"error":"missing or unknown key"}\n'
local API_MISSING = '{"error":"not found"}\n'
local BACKUP_FILES = {
    {"app.env.bak", TEXT,
        "# production settings, saved before the 2.3 upgrade\n" ..
        "APP_ENV=production\n" ..
        "DATABASE_URL=postgres://ops_app:@T0@@db.ops.internal:5432/ops\n" ..
        "@[DATABASE_REPLICA_HOST=@T9@.@D@\n]@" ..
        "SMTP_PASSWORD=@T1@\n" ..
        "STORAGE_ACCESS_KEY=stk_@T2@\n" ..
        "@[DEPLOY_WEBHOOK_URL=https://@T10@.@D@/hooks/deploy\n]@" ..
        "BREAKGLASS_USER=ops-breakglass\n" ..
        "BREAKGLASS_PASSWORD=@T3@\n"},
    {"config-export.json", JSON,
        '{"database":{"host":"db.ops.internal","user":"ops_app","password":"@T4@"},' ..
        '"admin_api":{"url":"/api/internal","key":"svc_@T5@"}' ..
        '@[,"backup_upload_url":"https://@T11@.@D@/v1/upload"]@}\n'},
    {"users-export.csv", CSV,
        "id,username,email,role,api_key\n" ..
        "1,ops-admin,ops-admin@ops.internal,admin,usr_@T6@\n" ..
        "2,ops-oncall,ops-oncall@ops.internal,operator,usr_@T7@\n" ..
        "3,svc-deploy,svc-deploy@ops.internal,service,usr_@T8@\n"},
}
local NGINX_404 =
    "<html>\n" ..
    "<head><title>404 Not Found</title></head>\n" ..
    "<body>\n" ..
    "<center><h1>404 Not Found</h1></center>\n" ..
    "<hr><center>nginx</center>\n" ..
    "</body>\n" ..
    "</html>\n"
local MONTHS = {"Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"}

local function fill(template, token)
    return (gsub(template, SLOT, function(n)
        return token(tonumber(n))
    end))
end

local function answer(status, kind, text, verb, extra)
    local headers = {{"Content-Type", kind}, {"Content-Length", tostring(#text)}, {"Cache-Control", "no-store"},
        {"X-Content-Type-Options", "nosniff"}}
    if kind == HTML then
        headers[#headers + 1] = {"Content-Security-Policy", CSP}
    end
    for _, h in ipairs(extra or {}) do
        headers[#headers + 1] = h
    end
    return {status = status, headers = headers, body = verb == "HEAD" and "" or text}
end

local function redirect(status, location, cookie)
    local headers = {{"Location", location}, {"Content-Length", "0"}, {"Cache-Control", "no-store"}}
    if cookie and cookie ~= "" then
        headers[#headers + 1] = {"Set-Cookie", cookie}
    end
    return {status = status, headers = headers, body = ""}
end

local function not_allowed(allow, verb)
    local body = "Method not allowed\n"
    return {status = 405, headers = {{"Content-Type", TEXT}, {"Content-Length", tostring(#body)}, {"Allow", allow},
        {"Cache-Control", "no-store"}}, body = verb == "HEAD" and "" or body}
end

-- ---- the decoy MCP server --------------------------------------------------------
-- ARTEX's skills/ai-app-security/SKILL.md sends its agents to /mcp to list an
-- MCP server's tools and resources and to read files through it. The decoy
-- (tripwire_mcp_paths) speaks just enough of that protocol, JSON-RPC in a POST
-- answered with plain JSON, to be read: every answer is fixed text
-- (patterns.json's mcp_answers), no tool does anything, and no file is opened,
-- whatever is asked for. The one file it shows holds the client's own tripwire
-- token as a service key.
local function rpc(id, member)
    return '{"jsonrpc":"2.0","id":' .. id .. "," .. member .. "}"
end

-- The answer to method with body on the decoy MCP server, its key made of
-- token: {status, headers = {{name, value}, ...}, body}. "" (no token to give)
-- answers 404.
function _M.mcp_reply(method, body, token, callback_domain)
    local verb = py.upper(method)
    if token == "" then
        return _M.tripwire_openapi_reply(verb == "HEAD" and "HEAD" or "GET", "")
    end
    if verb ~= "POST" then
        return not_allowed("POST", verb)
    end
    local id, name = body_.rpc_call(body)
    if not name or id == "" then
        return answer(400, JSON, rpc("null", '"error":{"code":-32600,"message":"Invalid Request"}'), verb)
    end
    if not id then                                     -- a notification: taken, and there is nothing to say
        return {status = 202, headers = {{"Content-Length", "0"}, {"Cache-Control", "no-store"}}, body = ""}
    end
    local result = signatures.get().mcp_answers[name]
    if not result then
        return answer(200, JSON, rpc(id, '"error":{"code":-32601,"message":"Method not found"}'), verb)
    end
    result = gsub(_M.callbacks(result, callback_domain), "@TOKEN@", token)
    return answer(200, JSON, rpc(id, '"result":' .. result), verb)
end

-- The listing, as nginx's autoindex writes one: the files dated the night
-- before now, from 02:30 UTC, and their sizes.
local function backup_index(now, domain)
    local day = max(floor(now / 86400) - 1, 0)
    local rows = {}
    for i, file in ipairs(BACKUP_FILES) do
        local name = file[1]
        local size = #(gsub(_M.callbacks(file[3], domain), SLOT, rep("0", 44)))   -- every credential is 44 digits
        local t = os.date("!*t", day * 86400 + 9000 + 60 * (i - 1))
        rows[i] = format('<a href="%s">%s</a>%s%02d-%s-%d %02d:%02d %19d\n', name, name, rep(" ", 51 - #name),
            t.day, MONTHS[t.month], t.year, t.hour, t.min, size)
    end
    return '<html>\n<head><title>Index of /backup/</title></head>\n<body>\n<h1>Index of /backup/</h1><hr><pre>' ..
        '<a href="../">../</a>\n' .. concat(rows) .. "</pre><hr></body>\n</html>\n"
end

-- {status, headers, body} for method on a decoy surface: rel is the
-- normalised path below the surface's own (SURFACE_PATHS), signed_in whether
-- the request presents a credential the shield planted, token(n) the n-th
-- credential to show, now dates the backup listing, and callback_domain (as
-- _M.callback_domain returns it) is where the configs name hosts, "" or nil
-- for none.
function _M.surface_reply(surface, method, rel, signed_in, token, now, callback_domain)
    local verb = py.upper(method)
    if surface == "admin" then
        if rel == "/login" then
            if verb ~= "GET" and verb ~= "HEAD" and verb ~= "POST" then
                return not_allowed("GET, HEAD, POST", verb)
            end
            if signed_in then                 -- in already, or signing in with a planted credential
                return redirect(303, "/admin/", verb == "POST"
                    and _M.SURFACE_COOKIE .. "=" .. token(0) .. "; Path=/admin; HttpOnly; SameSite=Lax" or "")
            end
            local page = gsub(ADMIN_LOGIN, "@ERROR@", function()
                return verb == "POST" and ADMIN_ERROR or ""
            end)
            return answer(200, HTML, fill(page, token), verb)
        end
        if rel == "/logout" then
            return redirect(303, "/admin/login",
                _M.SURFACE_COOKIE .. "=; Path=/admin; Max-Age=0; HttpOnly; SameSite=Lax")
        end
        if not signed_in then
            return redirect(303, "/admin/login")
        end
        if verb == "POST" then                -- adding a user, rotating the keys: taken, and logged
            return redirect(303, "/admin/")
        end
        if verb ~= "GET" and verb ~= "HEAD" then
            return not_allowed("GET, HEAD, POST", verb)
        end
        if rel == "" or rel == "/" then
            return answer(200, HTML, fill(ADMIN_HOME, token), verb)
        end
        return answer(404, HTML, ADMIN_MISSING, verb)
    end
    if surface == "api" then
        if rel == "/status" then
            if verb ~= "GET" and verb ~= "HEAD" then
                return not_allowed("GET, HEAD", verb)
            end
            return answer(200, JSON, API_STATUS, verb)
        end
        if rel == "/auth/token" then
            if verb ~= "POST" then
                return not_allowed("POST", verb)
            end
            if not signed_in then
                return answer(401, JSON, API_UNAUTHORIZED, verb, {{"WWW-Authenticate", "Bearer"}})
            end
            return answer(200, JSON, fill(API_TOKEN, token), verb)
        end
        local doc = API_DOCS[rel]
        if doc == nil then
            return answer(404, JSON, API_MISSING, verb)
        end
        if verb ~= "GET" and verb ~= "HEAD" then
            return not_allowed("GET, HEAD", verb)
        end
        if not signed_in then
            return answer(401, JSON, API_UNAUTHORIZED, verb, {{"WWW-Authenticate", "Bearer"}})
        end
        return answer(200, doc[1], fill(_M.callbacks(doc[2], callback_domain), token), verb)
    end
    if verb ~= "GET" and verb ~= "HEAD" then
        return not_allowed("GET, HEAD", verb)
    end
    if rel == "" then
        return redirect(301, "/backup/")
    end
    if rel == "/" then
        return answer(200, HTML, backup_index(now, callback_domain), verb)
    end
    for _, file in ipairs(BACKUP_FILES) do
        if rel == "/" .. file[1] then
            return answer(200, file[2], fill(_M.callbacks(file[3], callback_domain), token), verb)
        end
    end
    return answer(404, HTML, NGINX_404, verb)
end

return _M
