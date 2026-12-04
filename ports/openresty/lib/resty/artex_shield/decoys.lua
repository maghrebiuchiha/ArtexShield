-- Canary paths, credential honeytokens, lure credentials, the decoy .git/ and
-- tripwire tokens, derived from a secret exactly as the Python reference does,
-- and the snippets that plant them.

local crypto = require "resty.artex_shield.crypto"
local ip = require "resty.artex_shield.ip"
local py = require "resty.artex_shield.py"
local bit = require "bit"

local byte, char, rep, sub, gsub, find, concat, floor, min, max = string.byte, string.char, string.rep, string.sub,
    string.gsub, string.find, table.concat, math.floor, math.min, math.max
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

-- ---- the hidden-field tripwire -------------------------------------------------------------
-- A token made for one client, in a hidden form field and in a fake
-- openapi.json (see the reference's decoys.py): 44 hex digits, plain text
-- with nothing to decode and nothing that runs. It holds where it was
-- planted, the client it was given to (an IPv4 address or an IPv6 /64) and
-- when, sealed with the secret, so it can be neither read nor forged.
_M.TRIPWIRE_PLACES = {"form", "openapi"}
_M.TRIPWIRE_CANDIDATES = 32           -- token-shaped strings read per request, at most
local TRIPWIRE_PLACE = {form = 1, openapi = 2}
-- The fake openapi.json: plain JSON, every path relative to the site it is
-- served from. Each @TOKEN@ is the requesting client's token.
local TRIPWIRE_OPENAPI =
    '{"openapi":"3.0.3","info":{"title":"Operations API","version":"2.3.1","description":"Internal endpoints fo' ..
    'r the operations dashboard and its scripts. Send the service key in X-API-Key, or exchange it at /auth/tok' ..
    'en for a bearer token."},"servers":[{"url":"/api/internal"}],"security":[{"serviceKey":[]},{"bearer":[]}],' ..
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

-- The token for place ("form" or "openapi") given to the client at addr at
-- when (Unix seconds): 44 lower-case hex digits, 8 bytes of tag, then 14
-- bytes sealed under a mask the tag picks.
function _M.tripwire_token(secret, place, addr, when)
    local n = TRIPWIRE_PLACE[place]
    if not n then
        error("tripwire place " .. tostring(place) .. ": one of form, openapi", 2)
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

-- The fake openapi.json that offers token as a service key.
function _M.tripwire_openapi(token)
    return (gsub(TRIPWIRE_OPENAPI, "@TOKEN@", function()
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

return _M
