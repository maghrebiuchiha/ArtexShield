-- Canary paths and credential honeytokens, derived from a secret exactly as
-- the Python reference does, and the snippets that plant them.

local crypto = require "resty.artex_shield.crypto"
local py = require "resty.artex_shield.py"

local byte, sub, gsub, concat, floor = string.byte, string.sub, string.gsub, table.concat, math.floor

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

return _M
