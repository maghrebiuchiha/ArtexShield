-- One client's state, as kept in the shared dict between requests. To stay
-- small it holds only what can still change a decision, and it is written in
-- a compact text form: OpenResty's cjson keeps 16 digits, and timestamps need
-- all 17 to come back exactly.

local find, sub, gsub, format, concat = string.find, string.sub, string.gsub, string.format, table.concat
local tonumber = tonumber

local _M = {}

function _M.new(now)
    return {first = now,         -- its first request, as far as the dict remembers (nil: not known)
        hard = 0, soft_points = 0, updated = now, times = {}, not_found = {}, slow = {},
        missing = {},            -- {{path key, when}, ...}, oldest first (128 kept)
        wordlist = {},           -- {{place in wordlist_paths, when}, ...}: ARTEX wordlist paths answered 404, oldest first
        matrix = {},             -- {{path key, began, methods answered, methods turned down}, ...}, oldest first
        params = {},             -- {{path key, began, {name key, ...}}, ...}: names not the site's, oldest first
        probe_at = 0,            -- the page fetch that may open ARTEX's opening probe (0: none),
        probe_seen = 0,          -- and the probe paths sent HEAD since (bits in opening_probe_paths' order)
        git_at = 0,              -- when the first .git/ file a dumper asks for came (0: none),
        git_kinds = 0,           -- and which kinds since (core's GIT_KINDS, 16 for objects/, 32 once fired)
        -- its requests with a body (encoding_probes), oldest first: {digest of what it says, when it was first sent,
        -- its encoding then, the second one (the same as the first until there is one)}
        enc = {},
        -- its POSTs, PUTs, PATCHes and DELETEs of the last moment (race_threshold), the last one sent last: {digest,
        -- {when each copy came, ...}}
        race = {},
        framing = {},            -- kind of framing refused (framing_probes) -> when first
        ai = {},                 -- {{path key, when, its kind, a sure sign?}, ...}: AI paths answered 404, oldest first
        soft = {},               -- soft label -> when it last counted
        strikes = 0, throttled_until = 0,
        strikes_until = 0,       -- the strikes count until then: strike_memory after the last block ends
        page_at = nil,           -- first HTML page served (client check)
        checked_at = nil,        -- last completed client check
        automation_at = nil,     -- last check that reported automation
        ind_at = 0,              -- when this induced_window began (0: none),
        ind_n = {0, 0},          -- induced requests in it (embedded by the site's own pages, the rest),
        ind_miss = {0, 0},       -- those answered 404 or refused for a hard signal,
        ind_last = 1,            -- and the kind of the last one (1 or 2), for observe()
        script_at = 0,           -- when this rate_window of the site's own scripts' requests began (0: none),
        script_n = 0,            -- and how many came in it
        ev_at = 0,               -- when this half-life of its events began (0: none),
        ev_n = 0,                -- the events logged in it (event_budget),
        ev_held = 0,             -- and those held back
        seq = {},                -- its sequence (sequence_window): missing paths (digests), oldest first,
        seq_at = 0}              -- and when the last was added (0: never)
end

function _M.score(t)
    return t.hard + t.soft_points
end

-- Append with a length limit, dropping the oldest: deque(maxlen=max).append.
function _M.push(ring, x, max)
    ring[#ring + 1] = x
    if #ring > max then
        table.remove(ring, 1)
    end
end

local function num(x)
    return x == nil and "" or format("%.17g", x)
end

local function nums(list, first)
    local out = {}
    for k = first or 1, #list do
        out[#out + 1] = format("%.17g", list[k])
    end
    return concat(out, ",")
end

local function esc(s)
    return (gsub(s, "[%%|;=,]", function(c)
        return format("%%%02X", c:byte())
    end))
end

local function unesc(s)
    return (gsub(s, "%%(%x%x)", function(h)
        return string.char(tonumber(h, 16))
    end))
end

-- The track as text. Request times older than the rate window and outside
-- the last cadence_samples can change no decision, so they are not kept.
function _M.encode(t, now, rate_window, cadence_samples)
    local times = t.times
    local first, keep = 1, #times - cadence_samples
    while first <= keep and now - times[first] > rate_window do
        first = first + 1
    end
    local missing = {}
    for k, m in ipairs(t.missing) do
        missing[k] = m[1] .. "=" .. format("%.17g", m[2])
    end
    local wordlist = {}
    for k, w in ipairs(t.wordlist) do
        wordlist[k] = w[1] .. "=" .. format("%.17g", w[2])
    end
    local matrix = {}
    for k, r in ipairs(t.matrix) do
        matrix[k] = r[1] .. "=" .. format("%.17g", r[2]) .. "=" .. r[3] .. "=" .. r[4]
    end
    local params = {}
    for k, r in ipairs(t.params) do
        params[k] = r[1] .. "=" .. format("%.17g", r[2]) .. "=" .. concat(r[3], ",")
    end
    local enc = {}
    for k, r in ipairs(t.enc) do
        enc[k] = r[1] .. "=" .. format("%.17g", r[2]) .. "=" .. r[3] .. "=" .. r[4]
    end
    local race = {}
    for k, r in ipairs(t.race) do
        race[k] = r[1] .. "=" .. nums(r[2])
    end
    local framing = {}
    for kind, when in pairs(t.framing) do
        framing[#framing + 1] = kind .. "=" .. format("%.17g", when)
    end
    local ai = {}
    for k, r in ipairs(t.ai) do
        ai[k] = r[1] .. "=" .. format("%.17g", r[2]) .. "=" .. r[3] .. "=" .. (r[4] and 1 or 0)
    end
    local soft = {}
    for label, when in pairs(t.soft) do
        soft[#soft + 1] = esc(label) .. "=" .. format("%.17g", when)
    end
    return concat({"1", num(t.hard), num(t.soft_points), num(t.updated), num(t.strikes), num(t.throttled_until),
        num(t.page_at), num(t.checked_at), num(t.automation_at), nums(times, first), nums(t.not_found), nums(t.slow),
        concat(missing, ";"), concat(soft, ";"), concat(wordlist, ";"), concat(matrix, ";"),
        concat(params, ";"), num(t.probe_at) .. "=" .. num(t.probe_seen), num(t.strikes_until),
        num(t.git_at) .. "=" .. num(t.git_kinds), num(t.first),
        num(t.ind_at) .. "=" .. t.ind_n[1] .. "," .. t.ind_n[2] .. "=" .. t.ind_miss[1] .. "," .. t.ind_miss[2] .. "="
            .. t.ind_last, num(t.script_at) .. "=" .. t.script_n,
        num(t.ev_at) .. "=" .. t.ev_n .. "=" .. t.ev_held, num(t.seq_at) .. "=" .. concat(t.seq, ","),
        concat(enc, ";"), concat(race, ";"), concat(framing, ";"), concat(ai, ";")}, "|")
end

local function split(s, sep)
    local out = {}
    if s == "" then
        return out
    end
    local start = 1
    while true do
        local at = find(s, sep, start, true)
        if not at then
            out[#out + 1] = sub(s, start)
            return out
        end
        out[#out + 1] = sub(s, start, at - 1)
        start = at + 1
    end
end

local function list(s)
    local out = split(s, ",")
    for k, v in ipairs(out) do
        out[k] = tonumber(v)
    end
    return out
end

-- A track from encode()'s text, or nil if it is not one.
function _M.decode(text)
    local f = split(text, "|")
    if f[1] ~= "1" or #f < 14 or #f > 29 then     -- 14 to 28: saved before the later fields
        return nil
    end
    local t = {hard = tonumber(f[2]), soft_points = tonumber(f[3]), updated = tonumber(f[4]),
        strikes = tonumber(f[5]), throttled_until = tonumber(f[6]), page_at = tonumber(f[7]),
        checked_at = tonumber(f[8]), automation_at = tonumber(f[9]), times = list(f[10]), not_found = list(f[11]),
        slow = list(f[12]), missing = {}, soft = {}, wordlist = {}, matrix = {}, params = {},
        enc = {}, race = {}, framing = {}, ai = {}, probe_at = 0, probe_seen = 0, git_at = 0, git_kinds = 0}
    for k, pair in ipairs(split(f[13], ";")) do
        local key, when = pair:match("^(.-)=(.*)$")
        t.missing[k] = {key, tonumber(when)}
    end
    for _, pair in ipairs(split(f[14], ";")) do
        local label, when = pair:match("^(.-)=(.*)$")
        t.soft[unesc(label)] = tonumber(when)
    end
    for k, pair in ipairs(split(f[15] or "", ";")) do
        local place, when = pair:match("^(.-)=(.*)$")
        t.wordlist[k] = {tonumber(place), tonumber(when)}
    end
    for k, item in ipairs(split(f[16] or "", ";")) do
        local key, began, ok, no = item:match("^(.-)=(.-)=(.-)=(.*)$")
        t.matrix[k] = {key, tonumber(began), tonumber(ok), tonumber(no)}
    end
    for k, item in ipairs(split(f[17] or "", ";")) do
        local key, began, names = item:match("^(.-)=(.-)=(.*)$")
        t.params[k] = {key, tonumber(began), split(names, ",")}
    end
    local at, seen = (f[18] or ""):match("^(.-)=(.*)$")
    t.probe_at, t.probe_seen = tonumber(at) or 0, tonumber(seen) or 0
    -- saved before strike_memory: kept as they were until the next block
    t.strikes_until = tonumber(f[19] or "") or math.huge
    local git_at, git_kinds = (f[20] or ""):match("^(.-)=(.*)$")
    t.git_at, t.git_kinds = tonumber(git_at) or 0, tonumber(git_kinds) or 0
    t.first = tonumber(f[21] or "")          -- saved before it was kept: not known
    local ia, n1, n2, m1, m2, last = (f[22] or ""):match("^(.-)=(%d+),(%d+)=(%d+),(%d+)=(%d+)$")
    t.ind_at = tonumber(ia) or 0
    t.ind_n, t.ind_miss = {tonumber(n1) or 0, tonumber(n2) or 0}, {tonumber(m1) or 0, tonumber(m2) or 0}
    t.ind_last = tonumber(last) or 1
    local sa, sn = (f[23] or ""):match("^(.-)=(%d+)$")
    t.script_at, t.script_n = tonumber(sa) or 0, tonumber(sn) or 0
    local ea, en, eh = (f[24] or ""):match("^(.-)=(%d+)=(%d+)$")
    t.ev_at, t.ev_n, t.ev_held = tonumber(ea) or 0, tonumber(en) or 0, tonumber(eh) or 0
    local qa, seq = (f[25] or ""):match("^(.-)=(.*)$")
    t.seq_at, t.seq = tonumber(qa) or 0, split(seq or "", ",")
    for k, item in ipairs(split(f[26] or "", ";")) do
        local key, began, a, b = item:match("^(.-)=(.-)=(.-)=(.*)$")
        t.enc[k] = {key, tonumber(began), tonumber(a), tonumber(b)}
    end
    for k, item in ipairs(split(f[27] or "", ";")) do
        local key, times = item:match("^(.-)=(.*)$")
        t.race[k] = {key, list(times)}
    end
    for _, pair in ipairs(split(f[28] or "", ";")) do
        local kind, when = pair:match("^(.-)=(.*)$")
        t.framing[kind] = tonumber(when)
    end
    for k, item in ipairs(split(f[29] or "", ";")) do
        local key, when, kind, sure = item:match("^(.-)=(.-)=(.-)=(.*)$")
        t.ai[k] = {key, tonumber(when), kind, sure == "1"}
    end
    return t
end

return _M
