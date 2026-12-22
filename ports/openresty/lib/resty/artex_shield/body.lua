-- What a request body says, as the app behind the shield would read it, for
-- payload matching (inspect_body): the port of the Python reference's body.py.
-- The charset is undone, then the escapes, then each field is read on its own
-- and repeated ones joined as well. Nothing here fails on a broken or cut-off
-- body: it reads what is there. Texts are UTF-8.

local py = require "resty.artex_shield.py"
local signatures = require "resty.artex_shield.signatures"
local util = require "resty.artex_shield.util"

local find, sub, gsub, byte, char, concat = string.find, string.sub, string.gsub, string.byte, string.char, table.concat

local BLANK = {[32] = true, [9] = true, [13] = true, [10] = true}
local CR = {[13] = true}
local REPLACEMENT = "\239\191\189"
local ESCAPES = {b = "\b", f = "\f", n = "\n", r = "\r", t = "\t"}

local _M = {}

local function strip(s)
    return py.trim_bytes(s, BLANK)
end

-- `form-data; name="a"` as "form-data", {name = "a"}: names in lower case,
-- the first of a repeated one kept, a ";" inside quotes part of the value.
function _M.header_params(value)
    local cut = find(value, ";", 1, true)
    local base = cut and sub(value, 1, cut - 1) or value
    local rest = cut and sub(value, cut + 1) or ""
    local n, params, i = #rest, {}, 1
    while i <= n do
        local eq = find(rest, "=", i, true)
        if not eq then
            break
        end
        while true do                                -- words with no value come before it
            local semi = find(rest, ";", i, true)
            if not semi or semi > eq then
                break
            end
            i = semi + 1
        end
        local name = py.lower(strip(sub(rest, i, eq - 1)))
        i = find(rest, "[^ \t\r\n]", eq + 1) or n + 1
        local text, stop
        if sub(rest, i, i) == '"' then
            i = i + 1
            local out = {}
            while i <= n do
                local at = find(rest, '["\\]', i)
                if not at then
                    out[#out + 1] = sub(rest, i)
                    i = n + 1
                    break
                end
                out[#out + 1] = sub(rest, i, at - 1)
                i = at
                if sub(rest, at, at) == '"' then
                    break
                end
                local follows = sub(rest, at + 1, at + 1)
                if follows == '"' or follows == "\\" then
                    out[#out + 1] = follows
                    i = at + 2
                else
                    out[#out + 1] = "\\"
                    i = at + 1
                end
            end
            text = concat(out)
            stop = find(rest, ";", i, true)
        else
            stop = find(rest, ";", i, true)
            text = strip(sub(rest, i, stop and stop - 1 or n))
        end
        if name ~= "" and params[name] == nil then
            params[name] = text
        end
        if not stop then
            break
        end
        i = stop + 1
    end
    return py.lower(strip(base)), params
end

local function utf16(data, order)
    local out, k, i, even = {}, 0, 1, #data - #data % 2
    local hi = order == "be" and 0 or 1              -- which byte of a pair is which
    local lo = 1 - hi
    while i <= even do
        local u = byte(data, i + hi) * 256 + byte(data, i + lo)
        i = i + 2
        if u >= 0xD800 and u < 0xDC00 and i <= even then
            local low = byte(data, i + hi) * 256 + byte(data, i + lo)
            if low >= 0xDC00 and low < 0xE000 then
                u = 0x10000 + (u - 0xD800) * 0x400 + low - 0xDC00
                i = i + 2
            end
        end
        k = k + 1
        out[k] = u >= 0xD800 and u < 0xE000 and REPLACEMENT or py.encode(u)
    end
    if even < #data then
        out[k + 1] = REPLACEMENT
    end
    return concat(out)
end

-- data as text: as UTF-8 always, and as the charset named, or UTF-16 told by
-- its byte order mark or a zero byte in the first two.
function _M.readings(data, charset)
    local sig = signatures.get()
    local out = {py.utf8(data)}
    local name = sig.body_charsets[(gsub(py.lower(charset), "[^a-z0-9]", ""))]
    if name and sig.ebcdic[name] then
        out[2] = (gsub(data, ".", sig.ebcdic[name]))
        return out
    end
    local a, b = byte(data, 1, 2)
    local orders
    if (a == 0xFF and b == 0xFE) or (a == 0xFE and b == 0xFF) then
        orders = {a == 0xFF and "le" or "be"}
        data = sub(data, 3)
    elseif name == "utf-16" then
        orders = {"be", "le"}
    elseif name then
        orders = {sub(name, -2)}
    elseif b and (a == 0) ~= (b == 0) then
        orders = {a == 0 and "be" or "le"}
    else
        return out
    end
    for _, order in ipairs(orders) do
        out[#out + 1] = utf16(data, order)
    end
    return out
end

local function hex4(text, i)
    local h = sub(text, i, i + 3)
    return find(h, "^%x%x%x%x$") and tonumber(h, 16) or nil
end

-- The string whose opening quote is before i, escapes undone, and where the
-- text goes on after it.
local function json_string(text, i)
    local out, k, n = {}, 0, #text
    while true do
        local at = find(text, '["\\]', i)
        k = k + 1
        if not at then
            out[k] = sub(text, i)
            return concat(out), n + 1
        end
        out[k] = sub(text, i, at - 1)
        if byte(text, at) == 34 then
            return concat(out), at + 1
        end
        i = at + 1
        if i > n then
            return concat(out), n + 1
        end
        local c = sub(text, i, i)
        i = i + 1
        k = k + 1
        if c ~= "u" then
            out[k] = ESCAPES[c] or c
        else
            local code = hex4(text, i)
            if not code then
                out[k] = "u"
            else
                i = i + 4
                if code >= 0xD800 and code < 0xDC00 and sub(text, i, i + 1) == "\\u" then
                    local low = hex4(text, i + 2)
                    if low and low >= 0xDC00 and low < 0xE000 then
                        code = 0x10000 + (code - 0xD800) * 0x400 + low - 0xDC00
                        i = i + 6
                    end
                end
                out[k] = code >= 0xD800 and code < 0xE000 and REPLACEMENT or py.encode(code)
            end
        end
    end
end

-- Every key and string of a JSON text, each with the key it is under; what is
-- under an exempt key left out.
local function json(text, exempt, out)
    local stack, depth, i = {}, 0, 1
    while true do
        local at = find(text, '["{}%[%],]', i)
        if not at then
            return
        end
        i = at + 1
        local c, top = sub(text, at, at), stack[depth]
        if c == '"' then
            local s
            s, i = json_string(text, i)
            local is_key = false
            if top and top.object then
                local j = find(text, "[^ \t\r\n]", i)
                if j and byte(text, j) == 58 then
                    is_key = true
                    top.key, top.skip, i = s, exempt(s), j + 1
                    if not top.inherited then
                        out[#out + 1] = {s, s}
                    end
                end
            end
            if not top then
                out[#out + 1] = {"", s}
            elseif not is_key and not top.inherited and not top.skip then
                out[#out + 1] = {top.key, s}
            end
        elseif c == "{" or c == "[" then
            depth = depth + 1
            stack[depth] = {object = c == "{", inherited = top ~= nil and (top.inherited or top.skip),
                key = top and top.key or "", skip = false}
        elseif c == "," then
            if top and top.object then
                top.key, top.skip = "", false
            end
        elseif depth > 0 then
            stack[depth] = nil
            depth = depth - 1
        end
    end
end

-- The values of each field, in the order the fields first came:
-- {by_name = {name -> values}, order = {{name = ..., value, ...}, ...}}.
local function new_values()
    return {by_name = {}, order = {}}
end

local function add(values, name, value)
    local sent = values.by_name[name]
    if not sent then
        sent = {name = name}
        values.by_name[name] = sent
        values.order[#values.order + 1] = sent
    end
    sent[#sent + 1] = value
end

-- Each field sent more than once, its values joined with commas, as ASP.NET
-- hands them to the app.
local function joined(values, out)
    for _, sent in ipairs(values.order) do
        if #sent > 1 then
            out[#out + 1] = {sent.name, concat(sent, ",")}
        end
    end
end

local function form(text, exempt, out)
    local values = new_values()
    local i, n = 1, #text
    while i <= n do
        local stop = find(text, "&", i, true) or n + 1
        if stop > i then
            local pair = sub(text, i, stop - 1)
            local eq = find(pair, "=", 1, true)
            local name = util.decode(eq and sub(pair, 1, eq - 1) or pair)
            out[#out + 1] = {name, name}
            if not exempt(name) then
                local value = util.decode(eq and sub(pair, eq + 1) or "")
                out[#out + 1] = {name, value}
                add(values, name, value)
            end
        end
        i = stop + 1
    end
    joined(values, out)
end

-- The fields of a multipart form. Of an upload, its name alone.
local function multipart(data, boundary, exempt, out)
    -- Header text is Latin-1 read as UTF-8 (py.latin1): back to the bytes sent.
    local delim = "--" .. gsub(boundary, "([\194\195])([\128-\191])", function(a, b)
        return char((byte(a) % 4) * 64 + byte(b) % 64)
    end)
    local values, at = new_values(), 1
    if sub(data, 1, #delim) ~= delim then
        at = find(data, "\n" .. delim, 1, true)
        if not at then
            return
        end
        at = at + 1
    end
    while true do
        local start = at + #delim
        if sub(data, start, start + 1) == "--" then
            break
        end
        local after = find(data, "\n" .. delim, start, true)
        local part = sub(data, start, after and after - 1 or -1)
        local lines, value = {}, nil
        local i = find(part, "\n", 1, true)
        while i do
            i = i + 1
            local stop = find(part, "\n", i, true)
            if not stop then                         -- the headers never end: cut off
                break
            end
            local line = py.utf8(py.rtrim_bytes(sub(part, i, stop - 1), CR))
            if line == "" then
                value = sub(part, stop + 1)
                break
            end
            local first = byte(line)
            if (first == 32 or first == 9) and lines[1] then
                local pieces = lines[#lines]
                pieces[#pieces + 1] = line
            else
                lines[#lines + 1] = {line}
            end
            i = stop
        end
        if value then
            if after and sub(value, -1) == "\r" then
                value = sub(value, 1, -2)
            end
            local head = {}
            for _, pieces in ipairs(lines) do
                local line = concat(pieces)
                local colon = find(line, ":", 1, true)
                local key = py.lower(strip(colon and sub(line, 1, colon - 1) or line))
                if head[key] == nil then
                    head[key] = colon and sub(line, colon + 1) or ""
                end
            end
            local _, params = _M.header_params(head["content-disposition"] or "")
            local name = params.name or ""
            out[#out + 1] = {name, name}
            if params.filename then
                out[#out + 1] = {name, params.filename}
            elseif not exempt(name) then
                local _, kind = _M.header_params(head["content-type"] or "")
                local texts = _M.readings(value, kind.charset or "")
                for _, text in ipairs(texts) do
                    out[#out + 1] = {name, text}
                end
                add(values, name, texts[#texts])
            end
        end
        if not after then
            break
        end
        at = after + 1
    end
    joined(values, out)
end

-- text with its line breaks as spaces, but for the first when no space or tab
-- comes before it: `127.0.0.1` then a line `id -a` is an injection, a message
-- whose third line is `curl https://...` says what someone ran.
function _M.flat(text)
    local at = find(text, "[\r\n]")
    if not at then
        return text
    end
    local gap = find(text, "[ \t]")
    if gap and gap < at then
        at = 1
    else
        at = find(text, "[^\r\n]", at) or #text + 1
    end
    return sub(text, 1, at - 1) .. gsub(sub(text, at), "[\r\n]", " ")
end

-- The field's name for an event: 64 characters, printable ASCII.
function _M.field_label(name)
    local out = gsub(gsub(name, "[\194-\244][\128-\191]*", "."), "[^\33-\126]", ".")
    return sub(out, 1, 64)
end

-- Whether a field name is exempt: the whole of it, or any part between dots
-- and brackets, whatever its case.
function _M.exempts(fields)
    local names = {}
    for _, f in ipairs(fields) do
        names[py.lower(f)] = true
    end
    if not next(names) then
        return function()
            return false
        end
    end
    return function(name)
        local low = py.lower(name)
        if names[low] then
            return true
        end
        for part in low:gmatch("[^%[%].]+") do
            if names[part] then
                return true
            end
        end
        return false
    end
end

-- The texts in a form, multipart or JSON body, each as {field, text}, in order.
function _M.entries(content_type, data, exempt)
    local base, params = _M.header_params(content_type)
    local found = {}
    if base == "multipart/form-data" then
        if (params.boundary or "") ~= "" then
            multipart(data, params.boundary, exempt, found)
        end
    else
        local known = find(base, "json", 1, true) and "json" or base == "application/x-www-form-urlencoded" and "form"
        if not known and base ~= "" and base ~= "text/plain" then
            return found
        end
        for _, text in ipairs(_M.readings(data, params.charset or "")) do
            local kind = known
            if not kind then
                local bare = strip(text)
                while sub(bare, 1, 3) == "\239\187\191" do
                    bare = strip(sub(bare, 4))
                end
                local first = sub(bare, 1, 1)
                if first == "{" or first == "[" then
                    kind = "json"
                elseif find(bare, "=", 1, true) and not find(bare, "[ \t\r\n]") then
                    kind = "form"
                end
            end
            if kind == "json" then
                json(text, exempt, found)
            elseif kind == "form" then
                form(text, exempt, found)
            end
        end
    end
    local out = {}
    for _, e in ipairs(found) do
        if e[2] ~= "" then
            out[#out + 1] = {e[1], _M.flat(e[2])}
        end
    end
    return out
end

return _M
