-- Why nginx refused a request for its framing (framing_probes): the port of
-- the Python reference's framing.py. nginx answers such a request itself,
-- before any phase but the log phase; artex_shield.lua's log() tells the
-- shield, with the kind worked out here from the head as it came.

local find, sub, gsub, byte, lower = string.find, string.sub, string.gsub, string.byte, string.lower

local TE, CL = "transfer-encoding", "content-length"
local OWS = "[ \t]"

local _M = {}

local function trim(s)
    local from = find(s, "[^ \t]")
    if not from then
        return ""
    end
    local to = #s
    while find(sub(s, to, to), OWS) do
        to = to - 1
    end
    return sub(s, from, to)
end

local function name_of(line)
    local colon = find(line, ":", 1, true)
    return colon and sub(line, 1, colon - 1) or line, colon
end

-- Whether this line's name is one of the two once what no header name may hold
-- is taken out of it.
local function names_framing(line)
    local name = lower((gsub(name_of(line), "[^!#$%%&'*+.^_`|~0-9A-Za-z%-]+", "")))
    return name == TE or name == CL
end

local function lines_of(head)
    local out, i = {}, 1
    while true do
        local at = find(head, "\r\n", i, true)
        out[#out + 1] = sub(head, i, at and at - 1 or -1)
        if not at then
            return out
        end
        i = at + 2
    end
end

-- The kind of ambiguity in a request's head (the request line and headers as
-- they came), or "" for none.
function _M.framing_kind(head)
    local lines = lines_of(head)
    local codings, lengths, before = {}, {}, ""
    for k = 2, #lines do
        local line = lines[k]
        if line == "" then
            break
        end
        local name, colon = name_of(line)
        local low, first = lower(name), byte(line)
        local folded = first == 32 or first == 9
        if folded or find(line, "[\r\n]") then
            local named = folded and names_framing(before)
            for piece in (line .. "\n"):gmatch("([^\r\n]*)[\r\n]") do
                named = named or names_framing(piece)
            end
            if named then
                return "line-break"
            end
        elseif colon and (low == TE or low == CL) then
            local value = sub(line, colon + 1)
            if find(value, "[%z\1-\8\10-\31\127]") then
                return low == TE and "te-value" or "cl-value"
            end
            if low == CL then
                lengths[#lengths + 1] = trim(value)
            else
                for item in (value .. ","):gmatch("([^,]*),") do
                    item = lower(trim(item))
                    if item ~= "" then
                        codings[#codings + 1] = item
                    end
                end
            end
        elseif names_framing(line) then
            local after = sub(low, 1, #TE) == TE and sub(low, #TE + 1) or sub(low, 1, #CL) == CL and sub(low, #CL + 1)
                or "?"
            if not colon or after == "" or trim(after) ~= "" then
                return "name-other"
            end
            return find(after, "\t", 1, true) and "name-tab" or "name-space"
        end
        if not folded then
            before = line
        end
    end
    if codings[1] then
        if lengths[1] then
            return "cl-te"
        elseif sub(lines[1], -9) == " HTTP/1.0" then
            return "te-http10"
        end
        return #codings == 1 and codings[1] == "chunked" and "" or "te-value"
    end
    if #lengths > 1 or lengths[1] and find(lengths[1], ",", 1, true) then
        return "cl-cl"
    end
    return lengths[1] and not (#lengths[1] <= 18 and find(lengths[1], "^[0-9]+$")) and "cl-value" or ""
end

-- The kind for a head nginx refused, from ngx.req.raw_header(). nginx leaves
-- out a line it would not read and all after it, and ends the rest in "\n\n":
-- when a Content-Length came before that line, it may have been a disguised
-- Transfer-Encoding, as each of ARTEX's is ("header"). A head cut off after
-- Host was refused for its host.
function _M.refused_kind(raw)
    local whole = sub(raw, -4) == "\r\n\r\n"
    if not whole then
        raw = gsub(raw, "[\r\n]+$", "")
    end
    local kind = _M.framing_kind(raw)
    if kind ~= "" or whole then
        return kind
    end
    local lines, length = lines_of(raw), false
    for k = 2, #lines do
        length = length or lower((name_of(lines[k]))) == CL
    end
    return length and lower((name_of(lines[#lines]))) ~= "host" and "header" or ""
end

return _M
