-- Paths, decoding and the "did a page make the browser send this" test, as util.py does them.

local py = require "resty.artex_shield.py"

local find, sub, gsub, concat = string.find, string.sub, string.gsub, table.concat
local byte, char = string.byte, string.char

local _M = {}

-- Undo up to two layers of URL encoding (with + as a space).
function _M.decode(text)
    for _ = 1, 2 do
        local nxt = py.unquote_plus(text)
        if nxt == text then
            break
        end
        text = nxt
    end
    return text
end

local function collapse(p)
    return (gsub(p, "//+", "/"))
end

-- The path as the shield compares it: percent-decoded, // collapsed, rooted.
function _M.norm_path(path)
    local p = collapse(py.unquote(path == "" and "/" or path))
    return sub(p, 1, 1) == "/" and p or "/" .. p
end

local function json_repr(v)
    if type(v) == "string" then
        return py.json_string(v)
    end
    return tostring(v)
end

-- Validated path prefixes with trailing slashes dropped, or nil and an error.
function _M.prefixes(entries, field)
    if type(entries) == "string" then
        return nil, field .. " must be a list of paths, not one string"
    end
    if type(entries) ~= "table" then
        return nil, field .. " must be a list of paths"
    end
    local out = {}
    for k, entry in ipairs(entries) do
        if type(entry) ~= "string" or sub(entry, 1, 1) ~= "/" or gsub(entry, "/", "") == "" then
            return nil, field .. ": " .. json_repr(entry) .. " must start with '/' and name a path below it"
        end
        out[k] = py.rtrim_bytes(collapse(entry), py.SLASH)
    end
    return out
end

local DOT = {[46] = true}
local ASCII_LOWER = {}
for b = 65, 90 do
    ASCII_LOWER[string.char(b)] = string.char(b + 32)
end

-- Letters A-Z in lower case, and nothing else.
local function ascii_lower(s)
    return (gsub(s, "[A-Z]", ASCII_LOWER))
end
_M.ascii_lower = ascii_lower

-- Validated host names (letters, digits, hyphens and dots, as in s3.example.com), in lower case and without a
-- trailing dot, or nil and an error.
function _M.hosts(entries, field)
    if type(entries) == "string" then
        return nil, field .. " must be a list of host names, not one string"
    end
    if type(entries) ~= "table" then
        return nil, field .. " must be a list of host names"
    end
    local out = {}
    for k, entry in ipairs(entries) do
        local name = type(entry) == "string" and py.rtrim_bytes(ascii_lower(entry), DOT) or ""
        if name == "" or #name > 253 or find(name, "[^a-z0-9%.%-]") or sub(name, 1, 1) == "."
                or find(name, "..", 1, true) then
            return nil, field .. ": " .. json_repr(entry) .. " must be a host name, such as s3.example.com"
        end
        out[k] = name
    end
    return out
end

-- Is the name a Host header holds one of names, or below one ("s3.example.com" covers
-- "bucket.s3.example.com")? Its port and a trailing dot are left out, letters compared in ASCII lower case.
function _M.host_under(host, names)
    if not names[1] then
        return false
    end
    local name = py.trim_bytes(host, py.OWS)
    local colon = find(name, ":", 1, true)
    if colon then
        name = sub(name, 1, colon - 1)
    end
    name = ascii_lower(py.rtrim_bytes(name, DOT))
    for _, n in ipairs(names) do
        if name == n or sub(name, -(#n + 1)) == "." .. n then
            return true
        end
    end
    return false
end

-- Is this path segment a step up, as some server reads it? "..", and also
-- "..;param" (Tomcat, Jetty and Spring drop the parameter), ".." cut short by
-- a NUL, and dots and spaces after it, which some servers trim away.
local function climbs(segment)
    for _, stop in ipairs({";", "\0"}) do
        local cut = find(segment, stop, 1, true)
        if cut then
            segment = sub(segment, 1, cut - 1)
        end
    end
    return sub(segment, 1, 2) == ".." and not find(segment, "[^. ]")
end

local function segments_climb(p)
    local text = gsub(_M.decode(p), "\\", "/")
    for segment in (text .. "/"):gmatch("([^/]*)/") do
        if climbs(segment) then
            return true
        end
    end
    return false
end

-- path is one of list or below one, by whole segments, never when it climbs (see climbs).
function _M.under(path, list)
    if not list[1] then
        return false
    end
    local p = collapse(path == "" and "/" or path)
    if segments_climb(p) then
        return false
    end
    for _, prefix in ipairs(list) do
        if p == prefix or sub(p, 1, #prefix + 1) == prefix .. "/" then
            return true
        end
    end
    return false
end

-- Lower-case extension of the last path segment, without the dot.
function _M.extension(path)
    local name = py.after_last(path, "/")
    local ext, dot = py.after_last(name, ".")
    return dot and py.lower(ext) or ""
end

local EMBEDDED_NOT = {[""] = true, document = true, empty = true, websocket = true}

-- Did a web page, not the person, make the browser send this request? h: lower-case names.
function _M.induced(h)
    local site = py.lower(py.strip(h["sec-fetch-site"] or ""))
    if site == "cross-site" or site == "same-site" then
        return true
    end
    if site == "same-origin" then
        return not EMBEDDED_NOT[py.lower(py.strip(h["sec-fetch-dest"] or ""))]
    end
    if site ~= "" then
        return false
    end
    local host = py.lower(py.strip(h["host"] or ""))
    if host == "" then
        return false
    end
    -- Browsers send Origin with a form a page posts, also over plain HTTP where there are no Sec-Fetch-*
    -- headers and the page can withhold the Referer: "null" from an opaque origin, else the page's own.
    local sent = py.lower(py.strip(h["origin"] or ""))
    if sent == "null" then
        return true
    end
    for _, header in ipairs({sent, h["referer"] or ""}) do
        if header ~= "" then
            local origin = py.netloc(py.strip(header))
            if not origin then
                return false
            end
            origin = py.lower((py.after_last(origin, "@")))
            if origin ~= "" and origin ~= host then
                return true
            end
        end
    end
    return false
end

-- Did a page of this site send it: a link followed, a form, the site's own
-- script? Sec-Fetch-Site: same-origin, or without it a Referer from the same host.
function _M.own_page(h)
    local site = py.lower(py.strip(h["sec-fetch-site"] or ""))
    if site ~= "" then
        return site == "same-origin"
    end
    local referer = h["referer"] or ""
    local host = py.lower(py.strip(h["host"] or ""))
    if referer == "" or host == "" then
        return false
    end
    local origin = py.netloc(py.strip(referer))
    if not origin then
        return false
    end
    return py.lower((py.after_last(origin, "@"))) == host
end

-- The distinct query parameter names, decoded as the payload scan decodes
-- them, in the order they came: at most 64.
function _M.param_names(query)
    local names, seen, start = {}, {}, 1
    while start <= #query + 1 do
        local amp = find(query, "&", start, true) or #query + 1
        local pair = sub(query, start, amp - 1)
        if pair ~= "" then
            local eq = find(pair, "=", 1, true)
            local name = _M.decode(eq and sub(pair, 1, eq - 1) or pair)
            if name ~= "" and not seen[name] then
                seen[name] = true
                names[#names + 1] = name
                if #names == 64 then
                    break
                end
            end
        end
        start = amp + 1
    end
    return names
end

-- UNION/**/SELECT with comments turned into spaces; MySQL's /*!50000 ... */
-- keeps its contents. nil when there is nothing to strip.
function _M.strip_sql_comments(text)
    if not find(text, "/*", 1, true) then
        return nil
    end
    local out, n, i = {}, 0, 1
    while true do
        local a = find(text, "/*", i, true)
        if not a then
            n = n + 1
            out[n] = sub(text, i)
            break
        end
        n = n + 1
        out[n] = sub(text, i, a - 1) .. " "
        local b = find(text, "*/", a + 2, true)
        if not b then
            break
        end
        if sub(text, a + 2, a + 2) == "!" then
            n = n + 1
            out[n] = gsub(sub(text, a + 3, b - 1), "^[0-9]+", "") .. " "
        end
        i = b + 2
    end
    return concat(out)
end

-- The ASCII code of the fullwidth character at byte i of text, or nil: U+3000
-- (E3 80 80) is a space, and U+FF01 to U+FF5E (EF BC 81 to EF BD 9E) are "!" to "~".
local function fullwidth(text, i)
    local a, b, c = byte(text, i, i + 2)
    if a == 239 and b == 188 and c and c >= 129 and c <= 191 then
        return c - 96
    elseif a == 239 and b == 189 and c and c >= 128 and c <= 158 then
        return c - 32
    elseif a == 227 and b == 128 and c == 128 then
        return 32
    end
end

local PROSE = {}
for c in (" !(),:;?~"):gmatch(".") do
    PROSE[byte(c)] = true
end

-- text with fullwidth characters as the ASCII ones they stand for, as an app
-- reads them that brings text to one form; but a run of nothing but the marks
-- Chinese and Japanese prose is typed with (PROSE) stays.
function _M.halfwidth(text)
    local out, n, copied, at = {}, 0, 1, 1
    while true do
        local start = find(text, "[\227\239]", at)
        if not start then
            break
        end
        local run, k, stop, more = {}, 0, start, false
        local code = fullwidth(text, stop)
        while code do
            k = k + 1
            run[k] = char(code)
            more = more or not PROSE[code]
            stop = stop + 3
            code = fullwidth(text, stop)
        end
        if more then
            out[n + 1] = sub(text, copied, start - 1)
            out[n + 2] = concat(run)
            n, copied = n + 2, stop
        end
        at = k > 0 and stop or start + 1
    end
    if n == 0 then
        return text
    end
    out[n + 1] = sub(text, copied)
    return concat(out)
end

-- The decoded path, then each decoded query name and value, joined by NUL.
-- With SQL comments in it, the same twice more, the comments as spaces: taken
-- over the whole (a comment can run from one value into the next), and in each
-- part alone (a "/*" in one value hides nothing of the next). With fullwidth
-- characters in it, all of these again with the ASCII they stand for.
function _M.url_texts(path, query)
    local parts, n = {_M.decode(path)}, 1
    for pair in (query .. "&"):gmatch("([^&]*)&") do
        if pair ~= "" then
            local eq = find(pair, "=", 1, true)
            parts[n + 1] = _M.decode(eq and sub(pair, 1, eq - 1) or pair)
            parts[n + 2] = _M.decode(eq and sub(pair, eq + 1) or "")
            n = n + 2
        end
    end
    local texts, came = {}, concat(parts, "\0")
    for round = 1, 2 do
        local text = came
        if round == 2 then
            for k, part in ipairs(parts) do
                parts[k] = _M.halfwidth(part)
            end
            text = concat(parts, "\0")
            if text == came then
                break
            end
        end
        texts[#texts + 1] = text
        local whole = _M.strip_sql_comments(text)
        if whole then
            local bare = {}
            for k, part in ipairs(parts) do
                bare[k] = _M.strip_sql_comments(part) or part
            end
            local each = concat(bare, "\0")
            texts[#texts + 1] = whole
            if each ~= whole then
                texts[#texts + 1] = each
            end
        end
    end
    return texts
end

-- Split a query string into name -> value (the last one wins), undecoded.
function _M.params(query)
    local out = {}
    for pair in (query .. "&"):gmatch("([^&]*)&") do
        if pair ~= "" then
            local eq = find(pair, "=", 1, true)
            out[eq and sub(pair, 1, eq - 1) or pair] = eq and sub(pair, eq + 1) or ""
        end
    end
    return out
end

return _M
