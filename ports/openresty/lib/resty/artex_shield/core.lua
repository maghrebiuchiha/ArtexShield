-- Per-client scoring, sensors and fire control: a port of the Python
-- reference's core.py, held to the same decisions by spec/vectors.json.
--
-- State lives in two lua_shared_dicts, so every nginx worker sees the same
-- scores and blocks:
--   tracks  each client's track ("t:<key>"); when the dict is full, nginx
--           drops the least recently used, which is the reference's
--           max_tracks done by size
--   blocks  one entry per blocked network ("b:<net>" -> expiry), the time of
--           the last prune, a count, and the locks; never evicted
--
-- A call holds its client's lock while it reads and writes that client's
-- track, and the blocks lock while it changes the block table. Calls keep
-- their working state in a local context, never on the shield: a call can
-- wait for a lock, and another request in the same worker runs meanwhile.

local body_ = require "resty.artex_shield.body"
local chain_ = require "resty.artex_shield.chain"
local client_check = require "resty.artex_shield.client_check"
local config = require "resty.artex_shield.config"
local crypto = require "resty.artex_shield.crypto"
local decoys = require "resty.artex_shield.decoys"
local ip = require "resty.artex_shield.ip"
local py = require "resty.artex_shield.py"
local signatures = require "resty.artex_shield.signatures"
local track_ = require "resty.artex_shield.track"
local util = require "resty.artex_shield.util"
local bit = require "bit"

local sub, find, gsub, byte, format, concat, sort = string.sub, string.find, string.gsub, string.byte, string.format,
    table.concat, table.sort
local floor, ceil, max, min, sqrt, log = math.floor, math.ceil, math.max, math.min, math.sqrt, math.log
local insert, remove = table.insert, table.remove
local unpack = unpack or table.unpack
local push, score_of = track_.push, track_.score

local MISSING_MEMORY = 128
local MATRIX_MEMORY = 64                  -- paths per client whose methods are being watched
local ENCODING_BODY = 16384               -- how much of a body is read to tell what it says (encoding_probes)
local ENCODING_MEMORY = 16                -- requests with a body per client whose encodings are being told apart
local ENCODING_WINDOW = 600               -- for this long
local RACE_BODY = 16384                   -- a body this long or longer is not told apart from another (race_threshold)
local RACE_MEMORY = 8                     -- requests per client whose copies are being counted
local RACE_WINDOW = 0.2                   -- copies this close together arrive "at once"
local AI_MEMORY = 16                      -- AI paths remembered per client (ai_recon_threshold),
local AI_WINDOW = 600                     -- for this long
local SITE_SAMPLES = 16                   -- the site's answers its decoys' headers are learned from (decoy_headers),
local SITE_TTL = 3600                     -- for how long,
local SITE_KEPT = 30 * 86400              -- and how long that is kept with no more to learn from
local FRAMING_WINDOW = 600                -- how long a kind of refused framing is remembered (framing_probes)
local PARAM_MEMORY = 16                   -- paths per client whose parameter names are being counted
local PARAM_TEACH = 16                    -- names a request from the site's own pages makes known
local KNOWN_TTL = 7 * 86400               -- how long a name stays known after a page of the site last sent it
local KNOWN_REFRESH = 86400               -- a known name's time is renewed at most once a day
local band, bor, bnot, lshift = bit.band, bit.bor, bit.bnot, bit.lshift
local LOCK_TTL, LOCK_WAIT = 2, 1          -- seconds a lock lives, and the longest a call waits for one
local BLOCK_GRACE = 3600                  -- an expired block's entry is kept this long for pruning to find
-- What a repository dumper fetches first, under a .git/: the directory
-- (git-dumper's listing check), HEAD, config, index; 16 is anything under
-- objects/. GIT_FIRED: behavior:git-dumper has fired in this window.
local GIT_KINDS = {[""] = 1, HEAD = 2, config = 4, index = 8}
local GIT_FIRED = 32
local CAMPAIGN_SIZE = 64                  -- addresses one campaign holds
local SEQ_MEMORY = 32                     -- paths in a client's sequence (sequence_window)

local _M = {}
local Shield = {}
Shield.__index = Shield

local function dict(d, default)
    if type(d) == "table" then
        return d
    end
    local shared = ngx.shared[d or default]
    if not shared then
        error("lua_shared_dict " .. (d or default) .. " is not defined", 0)
    end
    return shared
end

-- ---- locks --------------------------------------------------------------------------
local function can_sleep()
    local phase = ngx.get_phase()
    return phase == "rewrite" or phase == "access" or phase == "content" or phase == "timer"
        or phase == "ssl_cert" or phase == "ssl_session_fetch" or phase == "precontent"
end

-- Take lock `name` for this call. If it cannot be had (a full dict, or a
-- phase that cannot wait), go on without it: no lock rather than no answer.
local function lock(self, cx, name)
    if cx.held[name] then
        return
    end
    local d, wait, waited = self.bdict, 0.0005, 0
    while true do
        local ok, err = d:safe_add("l:" .. name, true, LOCK_TTL)
        if ok then
            cx.held[name] = true
            return
        end
        if err ~= "exists" or waited >= LOCK_WAIT or not can_sleep() then
            ngx.log(ngx.WARN, "artex-shield: going on without lock ", name, ": ", err)
            return
        end
        ngx.sleep(wait)
        waited = waited + wait
        wait = min(wait * 2, 0.01)
    end
end

local function unlock(self, cx, name)
    if cx.held[name] then
        cx.held[name] = nil
        self.bdict:delete("l:" .. name)
    end
end

-- ---- construction -------------------------------------------------------------------
-- options: settings (config.lua); opts.tracks / opts.blocks: lua_shared_dict
-- names or dict objects (default "artex_shield" and "artex_shield_blocks");
-- opts.clock: a function returning Unix seconds (default ngx.now).
function _M.new(options, opts)
    opts = opts or {}
    local cfg = config.make(options)
    local self = setmetatable({cfg = cfg}, Shield)
    self.clock = opts.clock or ngx.now
    self.chain = nil            -- the tamper-evident log: made by each worker on its first event (see emit)
    self.tdict = dict(opts.tracks, "artex_shield")
    self.bdict = dict(opts.blocks, "artex_shield_blocks")
    self.blocks_name = type(opts.blocks) == "string" and opts.blocks or "artex_shield_blocks"
    self.trusted = assert(ip.networks(cfg.trusted_proxies))
    self.allowed = assert(ip.networks(cfg.allow_cidrs))
    self.canaries = {}
    for _, p in ipairs(cfg.canary_paths) do
        self.canaries[util.norm_path(tostring(p))] = true
    end
    self.body_exempt = body_.exempts(cfg.body_exempt_fields)
    self.archive = {}
    for _, p in ipairs(cfg.archive_paths) do
        self.archive[util.norm_path(tostring(p))] = true
    end
    self.builds = {}
    for _, p in ipairs(cfg.debug_build_paths) do
        self.builds[util.norm_path(tostring(p))] = true
    end
    -- Honeytokens in the order they are looked for: lure values first, in byte
    -- order, so a request with two names the same place in every port; then
    -- the rest as given.
    local tokens = {}
    for token in pairs(cfg.lure_tokens) do
        tokens[#tokens + 1] = token
    end
    table.sort(tokens)
    for _, token in ipairs(cfg.honeytokens) do
        if not cfg.lure_tokens[token] then
            tokens[#tokens + 1] = token
        end
    end
    self.tokens = tokens
    self.tls_deny = {}
    for _, v in ipairs(cfg.tls_denylist) do
        self.tls_deny[py.lower(tostring(v))] = true
    end
    self.enum_skip_ext = {}
    for _, e in ipairs(cfg.enum_ignore_extensions) do
        self.enum_skip_ext[(gsub(py.lower(tostring(e)), "^%.+", ""))] = true
    end
    local secret = cfg.client_check_secret
    if secret and secret ~= "" then
        self.check_key = secret
    else
        -- the reference makes one per process; here every worker must agree
        self.bdict:safe_add("ck", crypto.random(32))
        self.check_key = self.bdict:get("ck") or crypto.random(32)
    end
    self.check_path = util.prefixes({cfg.client_check_path}, "client_check_path")[1]
    -- The decoy .git/ is on; its files are made when first asked for (decoy_reply).
    self.git_on = cfg.git_decoy_secret ~= nil and cfg.git_decoy_secret ~= ""
    -- The hidden-field tripwire's secret, when it is on, and where the fake openapi.json and MCP server answer.
    self.tripwire = cfg.tripwire_secret ~= nil and cfg.tripwire_secret ~= "" and cfg.tripwire_secret or nil
    self.openapi = {}
    for _, p in ipairs(cfg.tripwire_openapi_paths) do
        self.openapi[p] = true
    end
    -- What decoy_headers draws new values from; the tests set their own.
    self.seed = function()
        return crypto.random(16)
    end
    self.mcp = {}
    for _, p in ipairs(cfg.tripwire_mcp_paths) do
        self.mcp[p] = true
    end
    -- The decoy surfaces that are on, in decoys.SURFACES order: {name, path}.
    self.surfaces = {}
    for _, name in ipairs(decoys.SURFACES) do
        for _, on in ipairs(cfg.decoy_surfaces) do
            if on == name then
                self.surfaces[#self.surfaces + 1] = {name, decoys.SURFACE_PATHS[name]}
                break
            end
        end
    end
    self.history = max(cfg.rate_limit, cfg.cadence_samples)
    self.campaign_life = max(cfg.campaign_window, cfg.sequence_window)
    self.track_ttl = max(7 * 86400, 2 * cfg.max_block_ttl, 2 * cfg.client_check_ttl)
    self.stats = {requests = 0, throttled = 0, blocked = 0, friendly = 0, unidentified = 0, refused = 0}
    self.sig = signatures.get()
    self.matrix_bits = {}
    for i, m in ipairs(self.sig.matrix_methods) do
        self.matrix_bits[m] = lshift(1, i - 1)
    end
    self.bdict:safe_add("bp", self.clock())    -- a new table is stamped as pruned now, as the reference does
    return self
end

function Shield:now()
    return self.clock()
end

-- ---- client address -----------------------------------------------------------------
-- X-Forwarded-For is believed only from a trusted proxy.
function Shield:client_ip(remote_addr, forwarded_for)
    local remote = py.strip(remote_addr or "")
    if remote == "" then
        remote = "0.0.0.0"
    end
    if forwarded_for and forwarded_for ~= "" and ip.in_nets(remote, self.trusted) then
        local hops = {}
        for hop in (forwarded_for .. ","):gmatch("([^,]*),") do
            hop = py.strip(hop)
            if hop ~= "" then
                hops[#hops + 1] = hop
            end
        end
        for k = #hops, 1, -1 do
            local addr = ip.hop_ip(hops[k])
            if not addr then
                break
            end
            if not ip.in_nets(addr, self.trusted) then
                return addr
            end
        end
    end
    return remote
end

function Shield:identified(addr)
    return ip.usable(addr) and not ip.in_nets(addr, self.trusted)
end

function Shield:trusted_peer(addr)
    return ip.in_nets(addr, self.trusted)
end

-- ---- per-call context and state --------------------------------------------------------
local function begin(self, key)
    local cx = {tracks = {}, dirty = {}, held = {}}
    lock(self, cx, "t:" .. key)
    cx.key = key
    return cx
end

local function existing(self, cx, key)
    local t = cx.tracks[key]
    if t == nil then
        local raw = self.tdict:get("t:" .. key)
        t = raw and track_.decode(raw) or false
        cx.tracks[key] = t
    end
    return t or nil
end

local function track(self, cx, key, now)
    local t = existing(self, cx, key)
    if not t then
        t = track_.new(now)
        cx.tracks[key] = t
        local remembered = self.tdict:get("k:" .. key)        -- back after its track lapsed
        if remembered then
            local strikes, untl = remembered:match("^(%d+)=(.+)$")
            untl = tonumber(untl)
            if untl and untl > now then
                t.strikes, t.strikes_until = tonumber(strikes), untl
            end
        end
    end
    cx.dirty[key] = true
    return t
end

-- Write back what this call changed and let go of its locks.
local function finish(self, cx)
    local now = self:now()
    for key in pairs(cx.dirty) do
        local t = cx.tracks[key]
        if t then
            local ok, err = self.tdict:set("t:" .. key, track_.encode(t, now, self.cfg.rate_window,
                self.cfg.cadence_samples), self.track_ttl)
            if not ok then
                ngx.log(ngx.ERR, "artex-shield: cannot keep the track of ", key, ": ", err)
            end
        end
    end
    unlock(self, cx, "campaigns")
    unlock(self, cx, "blocks")
    if cx.key then
        unlock(self, cx, "t:" .. cx.key)
    end
end

-- Run fn(self, cx, ...) under client key's lock; write back whatever happens.
local function with_client(self, key, fn, ...)
    local cx = begin(self, key)
    local ok, a, b = pcall(fn, self, cx, ...)
    finish(self, cx)
    if not ok then
        error(a, 0)
    end
    return a, b
end

-- ---- the block table ------------------------------------------------------------------
local function block_until(self, k)
    return self.bdict:get("b:" .. k)
end

local prune_blocks, keep_run

local function set_block(self, cx, k, expiry, now)
    lock(self, cx, "blocks")
    local d = self.bdict
    local existed = d:get("b:" .. k) ~= nil
    local seq = d:incr("bs", 1, 0) % 4294967296
    local ok, err = d:safe_set("b:" .. k, expiry, max(expiry - now, 0) + BLOCK_GRACE, seq)
    if not ok and err == "no memory" then
        ngx.log(ngx.WARN, "artex-shield: the blocks dict is full before max_blocks; dropping the blocks nearest ",
            "their end to make room (make lua_shared_dict ", self.blocks_name, " bigger)")
        prune_blocks(self, cx, now, true)
        existed = d:get("b:" .. k) ~= nil
        ok, err = d:safe_set("b:" .. k, expiry, max(expiry - now, 0) + BLOCK_GRACE, seq)
    end
    if not ok then
        ngx.log(ngx.ERR, "artex-shield: cannot block ", k, ": ", err)
        return
    end
    if not existed then
        d:incr("bn", 1, 0)
    end
end

local function drop_block(self, cx, k)
    lock(self, cx, "blocks")
    local d = self.bdict
    if d:get("b:" .. k) == nil then
        return false
    end
    d:delete("b:" .. k)
    d:incr("bn", -1, 0)
    return true
end

local function covering(key)
    local keys = {key}
    if find(key, ":", 1, true) then
        local k = ip.wider(key)
        while k do
            keys[#keys + 1] = k
            k = ip.wider(k)
        end
    end
    return keys
end

local function blocked(self, cx, key, now)
    for _, k in ipairs(covering(key)) do
        local expiry = block_until(self, k)
        if expiry then
            if expiry > now then
                return true
            end
            lock(self, cx, "blocks")                -- expired: drop it, unless it was renewed meanwhile
            local current = block_until(self, k)
            if current and current <= now then
                drop_block(self, cx, k)
            elseif current then
                return true
            end
        end
    end
    return false
end

prune_blocks = function(self, cx, now, room)
    lock(self, cx, "blocks")
    local d, cfg = self.bdict, self.cfg
    d:set("bp", now)
    local live = {}
    for _, name in ipairs(d:get_keys(0)) do
        if sub(name, 1, 2) == "b:" then
            local expiry, seq = d:get(name)
            if expiry then
                if expiry <= now then
                    d:delete(name)
                else
                    live[#live + 1] = {name, expiry, seq or 0}
                end
            end
        end
    end
    local count = #live
    local over = count - cfg.max_blocks + 1
    local drop = over > 0 and max(over, floor(cfg.max_blocks / 10)) or 0
    if room then
        drop = max(drop, 1, floor(count / 10))      -- the dict filled up before max_blocks: a tenth of what is there
    end
    drop = min(count, drop)
    if drop > 0 then
        sort(live, function(a, b)                   -- nearest to expiry first; ties in the order they were set
            if a[2] ~= b[2] then
                return a[2] < b[2]
            end
            return a[3] < b[3]
        end)
        for k = 1, drop do
            d:delete(live[k][1])
        end
        count = count - drop
    end
    d:set("bn", count)
end

local function members(self, parent)
    local n = 0
    for _, child in ipairs(ip.children(parent)) do
        if block_until(self, child) ~= nil then
            n = n + 1
        end
    end
    return n
end

local emit

local function escalate(self, cx, key, now)
    local cfg = self.cfg
    local need = cfg.v6_escalate_after
    local parent = ip.wider(key)
    while need > 0 and parent and members(self, parent) >= need do
        for _, child in ipairs(ip.children(parent)) do
            drop_block(self, cx, child)
        end
        set_block(self, cx, parent, now + cfg.block_ttl, now)
        emit(self, "block", parent, cfg.block_score, {"behavior:network-rotation"}, "-", "-", "", "-",
            cfg.mode == "enforce")
        parent = ip.wider(parent)
    end
end

local function block(self, cx, t, key, now)
    local cfg = self.cfg
    if t.strikes_until <= now then             -- its last block ended more than strike_memory ago
        t.strikes = 0
    end
    t.strikes = t.strikes + 1
    self.stats.blocked = self.stats.blocked + 1
    local ttl = min(cfg.block_ttl * 2 ^ (t.strikes - 1), cfg.max_block_ttl)
    t.strikes_until = now + ttl + cfg.strike_memory
    -- Outlives the track. Each entry lapses on its own, and the dict drops the
    -- least recently used when full: that is what bounds them.
    self.tdict:set("k:" .. key, t.strikes .. "=" .. format("%.17g", t.strikes_until),
        max(t.strikes_until - now, 0) + 60)
    lock(self, cx, "blocks")
    if now - (self.bdict:get("bp") or 0) >= 60 or (self.bdict:get("bn") or 0) >= cfg.max_blocks then
        prune_blocks(self, cx, now)
    end
    set_block(self, cx, key, now + ttl, now)
    t.hard, t.soft_points, t.throttled_until, t.not_found = 0, 0, 0, {}
    if t.seq[1] and now - t.seq_at <= cfg.sequence_window then
        local n = cfg.sequence_length
        for i = 1, #t.seq - n + 1 do
            keep_run(self, {unpack(t.seq, i, i + n - 1)}, key, now)
        end
    end
    escalate(self, cx, key, now)
end

-- ---- scoring helpers -------------------------------------------------------------------
local function decay(self, t, now)
    local dt = now - t.updated
    if dt > 0 then
        local factor = 0.5 ^ (dt / self.cfg.half_life)
        t.hard = t.hard * factor
        t.soft_points = t.soft_points * factor
        if score_of(t) < 0.5 then
            t.hard, t.soft_points = 0, 0
        end
    end
    t.updated = now
end

local function soft_due(self, t, label, now)
    local last = t.soft[label]
    if last and now - last < self.cfg.half_life then
        return false
    end
    t.soft[label] = now
    return true
end

local function add(self, t, hits)
    for _, x in ipairs(hits) do
        if x[3] then
            t.soft_points = min(self.cfg.soft_cap, t.soft_points + x[2])
        else
            t.hard = t.hard + x[2]
        end
    end
end

local function labels_of(hits, hard_only)
    local out = {}
    for _, x in ipairs(hits) do
        if not hard_only or not x[3] then
            out[#out + 1] = x[1]
        end
    end
    return out
end

local function concat_lists(a, b, c)
    local out = {}
    for _, l in ipairs({a, b, c or {}}) do
        for _, x in ipairs(l) do
            out[#out + 1] = x
        end
    end
    return out
end

-- ---- events ----------------------------------------------------------------------------
local log_json, fit

local function iso(t)
    return os.date("!%Y-%m-%dT%H:%M:%S", floor(t)) .. "+00:00"
end

-- What an event about a client carries besides its request: when the client
-- was first seen, if its track is still held, and when the tripwire token it
-- presented (wire, or nil), if any, was given.
local function info(self, cx, key, wire)
    local out = {}
    local t = existing(self, cx, key)
    if t and t.first then
        out.first = iso(t.first)
    end
    if wire then
        out.issued = iso(wire.issued)
    end
    return out
end

-- nginx cuts an error-log line at 4095 bytes, its own prefix included: an
-- event longer than LOG_ROOM bytes is shortened, its longest fields first,
-- and marked "cut", before it is written (and sealed into its chain, so the
-- line the chain covers is the line in the log).
local LOG_ROOM, CHAIN_ROOM = 3800, 120
local CUT = {{"body", 256}, {"query", 256}, {"path", 256}, {"ua", 128}, {"body", 0}, {"query", 0}, {"path", 32}}

fit = function(event, text, extra)
    if #text + extra <= LOG_ROOM then
        return text
    end
    event.cut = true
    for _, step in ipairs(CUT) do
        local name, keep = step[1], step[2]
        if type(event[name]) == "string" and #event[name] > keep then
            event[name] = py.slice(event[name], keep)
            text = log_json.encode(event)
            if #text + extra <= LOG_ROOM then
                return text
            end
        end
    end
    return log_json.encode(event)
end

-- extra: fields to add to the event (info(), and the query and body a client
-- sent on a decoy surface), or nil.
emit = function(self, action, addr, score, labels, method, path, ua, ref, enforced, extra)
    local event = {ts = iso(self:now()), action = action,
        enforced = enforced, ip = addr, score = floor(score * 10 + 0.5) / 10, hits = labels, method = method,
        path = py.slice(path, 512), ua = py.slice(ua, 256), ref = ref}
    if extra then
        for k, v in pairs(extra) do
            event[k] = v
        end
    end
    if not log_json then
        log_json = require("cjson.safe").new()
        log_json.encode_escape_forward_slash(false)
    end
    local cfg = self.cfg
    local hook = cfg.on_event
    local text = log_json.encode(event)
    if hook == nil then
        text = fit(event, text, cfg.event_chain and CHAIN_ROOM or 0)
    end
    local line
    if cfg.event_chain then
        -- A shield made in init_by_lua is copied into every worker: each makes
        -- a chain of its own, so no two write the same chain's seq.
        local pid = ngx.worker and ngx.worker.pid and ngx.worker.pid() or 0
        if self.chain == nil or self.chain_pid ~= pid then
            self.chain, self.chain_pid = chain_.new(cfg.event_chain_secret), pid
        end
        line = chain_.seal(self.chain, event, text)
    end
    if hook == nil then
        ngx.log(ngx.WARN, "artex-shield: ", line or text)
        return
    end
    local ok, err = pcall(hook, event, line)
    if not ok then
        ngx.log(ngx.ERR, "artex-shield: on_event failed: ", err)
    end
end

local function decision(action, enforced, score, hits, ref, addr, extra)
    local d = {action = action, enforced = enforced, score = score, hits = hits, ref = ref, ip = addr,
        retry_after = 0, friendly = false, induced = false, decoy = ""}
    if extra then
        for k, v in pairs(extra) do
            d[k] = v
        end
    end
    d.stop = enforced and action ~= "pass"
    return d
end

local function new_ref()
    return crypto.hex(crypto.random(4))
end

-- ---- campaigns ---------------------------------------------------------------------------
-- Addresses linked by tripwire tokens one presented and another was given
-- (campaign_window), or by one carrying on another's sequence
-- (sequence_window), kept in the tracks dict: "cg:<id>" holds
-- "created|linked|key,key,..." (up to CAMPAIGN_SIZE track keys, first linked
-- first), and "cm:<key>" the id of the campaign key is in. A campaign lapses
-- the longer window after its last link; the dict keeps both a minute longer.
local function campaign_get(self, id, now)
    local raw = id and self.tdict:get("cg:" .. id)
    if not raw then
        return nil
    end
    local created, linked, list = raw:match("^([^|]*)|([^|]*)|(.*)$")
    created, linked = tonumber(created), tonumber(linked)
    if not created or not linked or linked + self.campaign_life <= now then
        return nil
    end
    local members = {}
    for member in list:gmatch("[^,]+") do
        members[#members + 1] = member
    end
    return {id = id, created = created, linked = linked, members = members}
end

-- The campaign key is in or, failing that, the one named after it (which it
-- left when it was unblocked).
local function campaign_for(self, key, now)
    return campaign_get(self, self.tdict:get("cm:" .. key), now) or campaign_get(self, "c-" .. key, now)
end

-- Add key to campaign c, unless it is there already or c is full.
local function join(c, key)
    for _, member in ipairs(c.members) do
        if member == key then
            return
        end
    end
    if #c.members < CAMPAIGN_SIZE then
        c.members[#c.members + 1] = key
    end
end

-- Put key in one campaign with the client the tripwire token it presented
-- (wire) was given to: when that is another client, the token was given no
-- more than campaign_window ago, and that client is not allowlisted. Returns
-- the campaign and the labels for the request, campaign:<id> and, when two
-- campaigns merged, campaign:merged=<the one taken in>; nil, {} when nothing
-- is linked.
local function unite(self, cx, key, other, now)
    lock(self, cx, "campaigns")
    local d = self.tdict
    local theirs, mine = campaign_for(self, other, now), campaign_for(self, key, now)
    local labels, c = {}, nil
    if not theirs and not mine then
        c = {id = "c-" .. other, created = now, linked = now, members = {}}
    elseif not theirs or not mine or theirs.id == mine.id then
        c = theirs or mine
    else                                        -- two campaigns: the older one takes the other in
        local gone
        if theirs.created < mine.created or (theirs.created == mine.created and theirs.id < mine.id) then
            c, gone = theirs, mine
        else
            c, gone = mine, theirs
        end
        d:delete("cg:" .. gone.id)
        for _, member in ipairs(gone.members) do
            d:delete("cm:" .. member)
            join(c, member)
        end
        labels[1] = "campaign:merged=" .. gone.id
    end
    join(c, other)
    join(c, key)
    c.linked = now
    local ttl = ceil(self.campaign_life) + 60
    local ok, err = d:set("cg:" .. c.id, format("%.17g|%.17g|%s", c.created, c.linked, concat(c.members, ",")), ttl)
    if not ok then
        ngx.log(ngx.ERR, "artex-shield: cannot keep campaign ", c.id, ": ", err)
    end
    for _, member in ipairs(c.members) do
        d:set("cm:" .. member, c.id, ttl)
    end
    unlock(self, cx, "campaigns")
    insert(labels, 1, "campaign:" .. c.id)
    return c, labels
end

local function link(self, cx, key, wire, now)
    local window = self.cfg.campaign_window
    if window <= 0 or not wire or wire.client == key or now - wire.issued > window
            or ip.key_in_nets(wire.client, self.allowed) then
        return nil, {}
    end
    return unite(self, cx, key, wire.client, now)
end

-- ---- sequences ---------------------------------------------------------------------------
-- Whether a missing path is one the enumeration sensor counts.
local function is_guess(self, path, npath)
    return not util.under(path, self.cfg.enum_ignore_prefixes) and not self.enum_skip_ext[util.extension(npath)]
end

-- Keep run (a list of path digests), from the sequence of the blocked client
-- key, for sequence_window: "sq:<digest of the run>" holds "key=until" in the
-- tracks dict, lapsing then.
function keep_run(self, run, key, now)
    local window = self.cfg.sequence_window
    local ok, err = self.tdict:set("sq:" .. ngx.md5(concat(run, ",")), key .. "=" .. format("%.17g", now + window),
        ceil(window) + 60)
    if not ok then
        ngx.log(ngx.ERR, "artex-shield: cannot keep a run of ", key, "'s sequence: ", err)
    end
end

-- Add npath to the client's sequence (sequence_window), unless it is one of
-- the last sequence_length - 1 there, so that no run holds a path twice. A
-- blocked client's run its sequence now ends with is kept; for any other,
-- returns the blocked client one kept that run, if any (nil otherwise): it is
-- carrying on where that one left off. "sx:<key>" is when the client was last
-- unblocked, which forgets the runs kept for it before.
local function sequence(self, t, key, npath, now, is_blocked)
    local cfg = self.cfg
    local n = cfg.sequence_length
    if t.seq_at == 0 or now - t.seq_at > cfg.sequence_window then    -- none yet, or too long ago
        t.seq = {}
    end
    local seq, d = t.seq, sub(ngx.md5(npath), 1, 16)
    for i = max(#seq - n + 2, 1), #seq do
        if seq[i] == d then
            return nil
        end
    end
    if #seq >= SEQ_MEMORY then
        remove(seq, 1)
    end
    seq[#seq + 1] = d
    t.seq_at = now
    if #seq < n then
        return nil
    end
    local run = {unpack(seq, #seq - n + 1, #seq)}
    if is_blocked then
        keep_run(self, run, key, now)
        return nil
    end
    local raw = self.tdict:get("sq:" .. ngx.md5(concat(run, ",")))
    local other, untl = (raw or ""):match("^(.*)=([^=]*)$")
    untl = tonumber(untl)
    if not other or not untl or untl <= now or other == key or ip.key_in_nets(other, self.allowed) then
        return nil
    end
    local cleared = self.tdict:get("sx:" .. other)
    if cleared and cleared >= untl - cfg.sequence_window then
        return nil                                  -- kept before it was unblocked
    end
    return other
end

-- Block every address in campaign c not blocked already, until the block on
-- key, whose request linked it, ends.
local function fan_out(self, cx, c, key, now)
    local till = 0
    for _, k in ipairs(covering(key)) do
        till = max(till, block_until(self, k) or 0)
    end
    if till <= now then
        return
    end
    local cfg = self.cfg
    lock(self, cx, "blocks")
    if (self.bdict:get("bn") or 0) + #c.members >= cfg.max_blocks then
        prune_blocks(self, cx, now)
    end
    local enforce = cfg.mode == "enforce"
    for _, member in ipairs(c.members) do
        if member ~= key and not ip.key_in_nets(member, self.allowed) and not blocked(self, cx, member, now) then
            set_block(self, cx, member, till, now)
            self.stats.blocked = self.stats.blocked + 1
            emit(self, "block", member, cfg.block_score, {"campaign:" .. c.id, "campaign:linked-by=" .. key},
                "-", "-", "", "-", enforce, info(self, cx, member))
        end
    end
end

-- ---- headers -----------------------------------------------------------------------------
-- Lower-case name -> value, and the names in the order they came. headers is
-- a list of {name, value} pairs (in order) or a name -> value table (read in
-- sorted order); a value that is a list is joined with ", ".
local function header_map(headers)
    local h, order = {}, {}
    local function put(name, value)
        name = py.utf8(py.lower(tostring(name)))
        if type(value) == "table" then
            value = concat(value, ", ")
        end
        value = py.utf8(tostring(value))
        if h[name] == nil then
            order[#order + 1] = name
        end
        h[name] = value
    end
    if headers[1] ~= nil then
        for _, pair in ipairs(headers) do
            put(pair[1], pair[2])
        end
    else
        local names = {}
        for name in pairs(headers) do
            names[#names + 1] = name
        end
        sort(names)
        for _, name in ipairs(names) do
            put(name, headers[name])
        end
    end
    return h, order
end

-- ---- honeytokens and tripwire tokens -------------------------------------------------------
local BASIC = "^[" .. py.SPACE .. "]*basic[" .. py.SPACE .. "]+([A-Za-z0-9+/_=-]{4,8192})"

-- Where a planted value is looked for, in order (SPEC.md): each header but the
-- Referer (it is the browser repeating an address), the credentials in Basic
-- auth, the query, the path and the body. Calls visit(where, text) for each
-- until it returns something other than nil, and returns that.
local function each_place(self, npath, query, h, order, body, visit)
    local a, b
    for _, name in ipairs(order) do
        if name ~= "referer" then
            local value = py.slice(h[name], 16384)
            a, b = visit(name == "cookie" and "cookie" or "header", value)
            if a ~= nil then
                return a, b
            end
            if name == "authorization" or name == "proxy-authorization" then
                local m = ngx.re.match(value, BASIC, "ijou")
                if m then
                    local b64 = m[1]
                    if find(b64, "[-_]") then
                        b64 = gsub(gsub(b64, "-", "+"), "_", "/")
                    end
                    a, b = visit("header", py.latin1(py.b64decode(b64 .. "===") or ""))
                    if a ~= nil then
                        return a, b
                    end
                end
            end
        end
    end
    a, b = visit("query", py.slice(query, 65536))
    if a ~= nil then
        return a, b
    end
    a, b = visit("path", npath)
    if a ~= nil then
        return a, b
    end
    local limit = self.cfg.honeytoken_body_limit
    if body and body ~= "" and limit > 0 then
        return visit("body", py.latin1(sub(body, 1, limit)))
    end
    return nil
end

-- Where a planted credential turns up in this request, and which one (where,
-- token), or nil. Each place is searched as sent and URL-decoded. Lure values
-- are looked for first (SPEC.md).
local function honeytoken(self, npath, query, h, order, body)
    local tokens = self.tokens
    local function first(text)
        for _, t in ipairs(tokens) do
            if find(text, t, 1, true) then
                return t
            end
        end
        return nil
    end
    return each_place(self, npath, query, h, order, body, function(where, text)
        if text == "" then
            return nil
        end
        local found = first(text)
        if not found then
            local decoded = util.decode(text)
            if decoded ~= text then
                found = first(decoded)
            end
        end
        if found then
            return where, found
        end
        return nil
    end)
end

-- The first tripwire token this request carries, and where (where, {place,
-- client, issued}), or nil. The places are the honeytokens', each as sent
-- and then URL-decoded; at most decoys.TRIPWIRE_CANDIDATES token-shaped
-- strings are read per request, so a request full of them costs little.
local function tripwire_find(self, npath, query, h, order, body)
    local secret, rx, left = self.tripwire, self.sig.tripwire_token, decoys.TRIPWIRE_CANDIDATES
    local where, wire = each_place(self, npath, query, h, order, body, function(place, text)
        if text == "" then
            return nil
        end
        local decoded = util.decode(text)
        for pass = 1, decoded ~= text and 2 or 1 do
            for _, m in ipairs(signatures.all(rx, pass == 1 and text or decoded, left + 1)) do
                if left <= 0 then
                    return false                    -- read enough: stop looking
                end
                left = left - 1
                local found = decoys.read_tripwire(secret, m)
                if found then
                    return place, found
                end
            end
        end
        return nil
    end)
    if where then
        return where, wire
    end
    return nil
end

-- ---- sensors -------------------------------------------------------------------------------
local search = signatures.search

-- The hits for a credential the shield planted, if this request presents
-- one: a honeytoken (and the place of a lure), then a tripwire token (its
-- place, and the client it was made for when that is not key). Each is worth
-- a block on its own, whatever block_score is. Also the tripwire token's
-- contents ({place, client, issued}), or nil.
-- A request the site's own script made, as the browser says: fetch or XHR
-- from one of its pages.
local function own_script(h)
    local function get(name)
        return py.lower(py.strip(h[name] or ""))
    end
    local mode = get("sec-fetch-mode")
    return get("sec-fetch-site") == "same-origin" and (mode == "cors" or mode == "same-origin")
        and get("sec-fetch-dest") == "empty"
end

-- Whether the tripwire token these hits found was given to another client and
-- came in the query or the path, where a link carries it.
local function relayed(lured)
    local in_address, other = false, false
    for _, hit in ipairs(lured) do
        local label = hit[1]
        if label == "decoy:tripwire-query" or label == "decoy:tripwire-path" then
            in_address = true
        elseif label:sub(1, 19) == "tripwire:issued-to=" then
            other = true
        end
    end
    return in_address and other
end

local function lure_hits(self, npath, query, h, order, body, key)
    local cfg, hits, wire = self.cfg, {}, nil
    if cfg.honeytokens[1] then
        local where, token = honeytoken(self, npath, query, h, order, body)
        if where then
            hits[#hits + 1] = {"decoy:honeytoken-" .. where, max(100, cfg.block_score), false}
            local place = cfg.lure_tokens[token]
            if place then                           -- where it was harvested: no points, it is the event's record
                hits[#hits + 1] = {"lure:" .. place, 0, false}
            end
        end
    end
    if self.tripwire then
        local where
        where, wire = tripwire_find(self, npath, query, h, order, body)
        if where then
            hits[#hits + 1] = {"decoy:tripwire-" .. where, max(100, cfg.block_score), false}
            hits[#hits + 1] = {"tripwire:" .. wire.place, 0, false}
            if wire.client ~= key then              -- given to another client: the event names it
                hits[#hits + 1] = {"tripwire:issued-to=" .. wire.client, 0, false}
            end
        end
    end
    return hits, wire
end

-- ---- decoy surfaces -------------------------------------------------------------------------
-- The decoy surface whose path npath is, or lies below; "" for none.
local function surface_of(self, npath)
    for _, on in ipairs(self.surfaces) do
        local prefix = on[2]
        if npath == prefix or sub(npath, 1, #prefix + 1) == prefix .. "/" then
            return on[1]
        end
    end
    return ""
end

-- The first limit characters (bytes, for a body) of what a client sent, each
-- one outside printable ASCII written as ".", for an event.
local function printable(data, bytes, limit)
    limit = limit or 1024
    if data == nil or data == "" then
        return ""
    end
    if bytes then
        return (gsub(sub(data, 1, limit), "[^\32-\126]", "."))
    end
    local text = gsub(py.slice(data, limit), "[\192-\247][\128-\191]*", ".")     -- one "." per character
    return (gsub(text, "[^\32-\126]", "."))
end

-- What a client signed in to a decoy surface sent, for its event.
local function sent(query, body)
    return {query = printable(query, false), body = printable(body, true)}
end

-- A blocked client on a decoy surface: the surface answers it, and the
-- request is logged as a "decoy" event. One that presents a credential the
-- shield planted is signed in there, so what it sends (the query and the
-- start of the body, printable ASCII only) is logged too; a token given to
-- another client links the two (campaign_window).
-- Whether an event that can come with every request may be logged for track
-- t (event_budget): nil to hold it back, else extra with "held" added on the
-- first after a window in which some were held back.
local function event_due(self, cx, t, key, now, extra)
    local budget = self.cfg.event_budget
    if budget == 0 or not t then
        return extra or {}
    end
    cx.dirty[key] = true
    local held = 0
    if t.ev_at == 0 or now - t.ev_at >= self.cfg.half_life then
        held = t.ev_held
        t.ev_at, t.ev_n, t.ev_held = now, 0, 0
    end
    if t.ev_n >= budget then
        t.ev_held = t.ev_held + 1
        return nil
    end
    t.ev_n = t.ev_n + 1
    extra = extra or {}
    if held > 0 then
        extra.held = held
    end
    return extra
end

local function cornered(self, cx, addr, key, now, method, path, query, body, ua, ref, surface, lured, wire)
    local campaign, linked = link(self, cx, key, wire, now)
    local labels = concat_lists({"blocklist", "surface:" .. surface}, labels_of(lured), linked)
    local extra = info(self, cx, key, wire)
    if lured[1] then
        local what = sent(query, body)
        extra.query, extra.body = what.query, what.body
    end
    extra = event_due(self, cx, existing(self, cx, key), key, now, extra)
    if extra then
        emit(self, "decoy", addr, self.cfg.block_score, labels, method, path, ua, ref, true, extra)
    end
    if campaign then
        fan_out(self, cx, campaign, key, now)
    end
    return decision("block", true, self.cfg.block_score, labels, ref, addr, {decoy = surface})
end

local function scan(self, method, npath, query, h, order, ua)
    local cfg, sig = self.cfg, self.sig
    local hits = {}
    if self.canaries[npath] then
        hits[#hits + 1] = {"decoy:canary-path", 100, false}
    elseif search(sig.sensitive_paths, npath) then
        hits[#hits + 1] = {"decoy:sensitive-file-probe", 60, false}
    end
    -- Known only from a web archive's list of the site's URLs.
    if self.archive[npath] then
        hits[#hits + 1] = {"decoy:archive-url", 100, false}
    end
    if self.builds[npath] then                 -- worth a block on its own, whatever block_score is
        hits[#hits + 1] = {"decoy:debug-build", max(100, cfg.block_score), false}
    end
    local hard
    for _, r in ipairs(sig.hard_ua) do
        if search(r[1], ua) then
            hard = r
            break
        end
    end
    if hard then
        hits[#hits + 1] = {hard[3], hard[2], false}
    else
        for _, r in ipairs(sig.soft_ua) do
            if search(r[1], ua) then
                hits[#hits + 1] = {r[3], r[2], true}
            end
        end
        if py.strip(ua) == "" then
            hits[#hits + 1] = {"ua:empty", 20, true}
        end
        if search(sig.browser_ua, ua) and not search(sig.crawler_ua, ua) and (h["accept-language"] or "") == "" then
            hits[#hits + 1] = {"shape:browser-ua-without-browser-headers", 20, true}
        end
    end
    local verb = py.upper(method)
    if sig.odd_methods[verb] or sig.soft_methods[verb] then
        hits[#hits + 1] = {"method:" .. verb, 30, sig.soft_methods[verb] == true}
    end
    local texts = util.url_texts(npath, query)
    local found, seen = {}, {}
    for _, list in ipairs({sig.payloads, sig.oob}) do
        for _, r in ipairs(list) do
            for _, text in ipairs(texts) do
                if search(r[1], text) then
                    found[#found + 1] = r[2]
                    seen[r[2]] = true
                    break
                end
            end
        end
    end
    local values = {}
    for k, name in ipairs(order) do
        values[k] = h[name]
    end
    local head_blob = util.decode(concat(values, " "))
    for _, r in ipairs(sig.oob) do
        if not seen[r[2]] and search(r[1], head_blob) then
            found[#found + 1] = r[2]
            seen[r[2]] = true
        end
    end
    for _, label in ipairs(found) do
        hits[#hits + 1] = {label, 50, false}
    end
    if cfg.tls_header and next(self.tls_deny) then
        local fp = py.lower(h[py.lower(cfg.tls_header)] or "")
        if fp ~= "" and self.tls_deny[fp] then
            hits[#hits + 1] = {"tls:denylisted-fingerprint", 40, true}
        end
    end
    return hits
end

-- Payloads in the body (inspect_body): 50 for the first kind, 0 for the rest,
-- then the field the first was found in; added to hits.
local function body_hits(self, path, content_type, body, hits)
    local cfg, sig = self.cfg, self.sig
    if util.under(path, cfg.body_exempt_paths) then
        return
    end
    local found = {}
    for _, e in ipairs(body_.entries(content_type, sub(body, 1, cfg.inspect_body_limit), self.body_exempt)) do
        found[#found + 1] = e
        local text = util.halfwidth(e[2])
        if text ~= e[2] then
            found[#found + 1] = {e[1], text}
        end
    end
    -- Each text as it is and with SQL comments as spaces, and both again with
    -- fullwidth characters as the ASCII they stand for, one at a time: a "/*"
    -- in one field must not hide the next. All of them joined say quickly
    -- that there is nothing; what they say there is has to be in one text.
    local texts, bare, plain, stripped = {}, {}, {}, false
    for k, e in ipairs(found) do
        texts[k] = e[2]
        plain[k] = util.strip_sql_comments(e[2]) or false
        bare[k] = plain[k] or e[2]
        stripped = stripped or plain[k] ~= false
    end
    local whole, whole_bare = concat(texts, "\0"), stripped and concat(bare, "\0")
    local first, where = true, ""
    for _, list in ipairs({sig.payloads, sig.oob}) do
        for _, r in ipairs(list) do
            if search(r[1], whole) or (whole_bare and search(r[1], whole_bare)) then
                for k, text in ipairs(texts) do
                    if search(r[1], text) or (plain[k] and search(r[1], plain[k])) then
                        hits[#hits + 1] = {"body:" .. sub(r[2], #"payload:" + 1), first and 50 or 0, false}
                        where = first and found[k][1] or where
                        first = false
                        break
                    end
                end
            end
        end
    end
    if where ~= "" then
        hits[#hits + 1] = {"body:field=" .. body_.field_label(where), 0, false}
    end
end

-- The request said, in the encoding how: 60 when it is the third encoding this
-- client sends it in within ENCODING_WINDOW.
local function variant_hits(t, said, how, now)
    local list = t.enc
    while list[1] and now - list[1][2] > ENCODING_WINDOW do
        remove(list, 1)
    end
    local k = sub(ngx.md5(said), 1, 16)
    for i, r in ipairs(list) do
        if r[1] == k then
            if how == r[3] or how == r[4] then
                return {}
            elseif r[3] == r[4] then
                r[4] = how
                return {}
            end
            remove(list, i)
            return {{"encoding:variants", 60, false}}
        end
    end
    if #list >= ENCODING_MEMORY then
        remove(list, 1)
    end
    list[#list + 1] = {k, now, how, how}
    return {}
end

-- npath does not exist here. 60 when it makes ai_recon_threshold different AI
-- paths within AI_WINDOW, of two kinds or more, two or more of them sure
-- signs. Then they are forgotten.
local function ai_hits(self, t, npath, now)
    local last = #npath
    while last > 0 and byte(npath, last) == 47 do
        last = last - 1
    end
    local low, found = util.ascii_lower(sub(npath, 1, last)), nil
    for _, entry in ipairs(self.sig.ai_paths) do
        local marker = entry[1]
        if (byte(marker, -1) == 47 and find(low, marker, 1, true)) or sub(low, -#marker) == marker then
            found = entry
            break
        end
    end
    if not found then
        return {}
    end
    local key, kept = sub(ngx.md5(low), 1, 16), {}
    for _, r in ipairs(t.ai) do
        if now - r[2] <= AI_WINDOW then
            kept[#kept + 1] = r
        end
    end
    t.ai = kept
    for _, r in ipairs(kept) do
        if r[1] == key then
            return {}
        end
    end
    push(kept, {key, now, found[2], found[3]}, AI_MEMORY)
    local mixed, sure = false, 0
    for _, r in ipairs(kept) do
        mixed = mixed or r[3] ~= kept[1][3]
        sure = sure + (r[4] and 1 or 0)
    end
    if #kept < self.cfg.ai_recon_threshold or not mixed or sure < 2 then
        return {}
    end
    t.ai = {}
    return {{"recon:ai-endpoints", 60, false}}
end

-- One request, as a digest its exact copies share; nil for one that changes
-- nothing, or whose whole body is not at hand.
local function race_key(self, method, npath, query, h, body)
    local sig, verb, length = self.sig, py.upper(method), tostring(#body)
    if not sig.race_methods[verb] or #body >= RACE_BODY or py.strip(h["content-length"] or length) ~= length then
        return nil
    end
    local headers = {}
    for k, v in pairs(h) do
        if not sig.relay_headers[k] then
            headers[#headers + 1] = k .. ": " .. v
        end
    end
    sort(headers)
    return sub(ngx.md5(concat({verb, npath, query, concat(headers, "\0"), body}, "\0")), 1, 16)
end

-- 40 when this is the race_threshold-th copy within RACE_WINDOW; soft when a
-- page of the site sent it (own). Then counting starts again. arrived is when
-- the request came, before this call waited for its client's lock.
local function race_hits(self, t, k, own, arrived, now)
    local times, others = {arrived}, {}
    for _, r in ipairs(t.race) do
        if r[1] == k then
            for _, at in ipairs(r[2]) do
                times[#times + 1] = at
            end
        elseif arrived - r[2][#r[2]] <= RACE_WINDOW then
            others[#others + 1] = r
        end
    end
    sort(times)
    while times[#times] - times[1] > RACE_WINDOW do  -- so all of them lie within one window
        remove(times, 1)
    end
    while #others >= RACE_MEMORY do
        remove(others, 1)
    end
    t.race = others
    if #times < self.cfg.race_threshold then
        others[#others + 1] = {k, times}             -- last: the one copied longest ago is forgotten first
        return {}
    end
    if own and not soft_due(self, t, "behavior:race-burst", now) then
        return {}
    end
    return {{"behavior:race-burst", 40, own}}
end

local function radar(self, t, now, seen, script)
    local cfg = self.cfg
    local hits = {}
    for _, x in ipairs(seen) do
        if not x[3] or soft_due(self, t, x[1], now) then
            hits[#hits + 1] = x
        end
    end
    if script then                                    -- the site's own script: counted apart, against script_rate_limit
        if t.script_at == 0 or now - t.script_at > cfg.rate_window then
            t.script_at, t.script_n = now, 0
        end
        t.script_n = t.script_n + 1
        if t.script_n > cfg.script_rate_limit then
            hits[#hits + 1] = {"behavior:request-flood", 30, false}
            t.script_at, t.script_n = now, 0
        end
        return hits
    end
    local recent = 0
    for _, x in ipairs(t.times) do
        if now - x <= cfg.rate_window then
            recent = recent + 1
        end
    end
    if recent + 1 > cfg.rate_limit then
        hits[#hits + 1] = {"behavior:request-flood", 30, false}
        t.times = {}
    elseif #t.times >= cfg.cadence_samples then
        local seq = {}
        for k = #t.times - cfg.cadence_samples + 1, #t.times do
            seq[#seq + 1] = t.times[k]
        end
        seq[#seq + 1] = now
        local gaps = {}
        for k = 2, #seq do
            gaps[k - 1] = seq[k] - seq[k - 1]
        end
        local count = #gaps
        local mean = py.fsum(gaps) / count
        if cfg.cadence_min_mean <= mean and mean <= cfg.cadence_max_mean then
            local devs, squares = {}, {}
            for k, g in ipairs(gaps) do
                devs[k] = g - mean
                squares[k] = devs[k] * devs[k]
            end
            local ss = py.fsum(squares) - py.fsum(devs) ^ 2 / count
            local cv = sqrt(max(ss, 0) / count) / mean
            if cv <= cfg.cadence_max_cv and soft_due(self, t, "behavior:metronomic-cadence", now) then
                hits[#hits + 1] = {"behavior:metronomic-cadence", 20, true}
            end
        end
    end
    return hits
end

-- ---- client check ------------------------------------------------------------------------------
local function client_request(self, path, h, now)
    local cfg = self.cfg
    if not cfg.client_check or not util.under(path, cfg.client_check_api_prefixes) or not client_check.script_made(h) then
        return nil
    end
    local flags = client_check.verify(self.check_key, client_check.cookie(h["cookie"] or "", cfg.client_check_cookie),
        now, cfg.client_check_ttl)
    return {flags ~= nil, flags or 0}
end

local function client_hits(self, t, now, checked)
    if not checked then
        return {}
    end
    local cfg = self.cfg
    local valid, flags = checked[1], checked[2]
    local hits = {}
    local reported = flags ~= 0 or (t.automation_at ~= nil and now - t.automation_at < cfg.client_check_ttl)
    if reported and soft_due(self, t, "client:automation-reported", now) then
        hits[#hits + 1] = {"client:automation-reported", cfg.client_check_points, true}
    end
    if not valid and t.checked_at == nil and t.page_at ~= nil and now - t.page_at >= cfg.client_check_grace
        and soft_due(self, t, "client:no-check", now) then
        hits[#hits + 1] = {"client:no-check", cfg.client_check_points, true}
    end
    return hits
end

-- ---- fire control --------------------------------------------------------------------------------
-- what: the query and body a client sent on a decoy surface (or nil); extra:
-- info() for the event.
local function engage(self, cx, t, key, addr, now, labels, method, path, ua, ref, enforce, decoy, surface, what,
                      extra)
    local cfg = self.cfg
    local score = score_of(t)
    if surface ~= "" and score >= cfg.throttle_score then     -- stopped, on a decoy surface: the surface answers
        decoy, labels = surface, concat_lists(labels, {"surface:" .. surface})
        if what then
            extra.query, extra.body = what.query, what.body
        end
    end
    if score >= cfg.block_score then
        block(self, cx, t, key, now)
        emit(self, "block", addr, score, labels, method, path, ua, ref, enforce, extra)
        return decision("block", enforce, score, labels, ref, addr, {decoy = decoy})
    end
    if score >= cfg.throttle_score then
        local wait = max(cfg.retry_after, ceil(cfg.half_life * log(score / cfg.throttle_score, 2)) + 1)
        if decoy == "" then                     -- the decoy answers with no Retry-After: nothing to ignore
            t.throttled_until = now + wait
        end
        self.stats.throttled = self.stats.throttled + 1
        local due = event_due(self, cx, t, key, now, extra)
        if due then
            emit(self, "throttle", addr, score, labels, method, path, ua, ref, enforce, due)
        end
        return decision("throttle", enforce, score, labels, ref, addr, {retry_after = wait, decoy = decoy})
    end
    t.throttled_until = 0
    if labels[1] then
        local due = event_due(self, cx, t, key, now, extra)
        if due then
            emit(self, "score", addr, score_of(t), labels, method, path, ua, ref, enforce, due)
        end
    end
    return decision("pass", enforce, score_of(t), labels, ref, addr, {decoy = decoy})
end

-- ---- the method matrix ------------------------------------------------------------------------
-- t.matrix holds the paths whose methods are watched, oldest first: {path key,
-- when it began, methods answered there, methods turned down}, the methods as
-- bits in matrix_methods' order.
local function matrix_stale(self, t, now)
    local list, window = t.matrix, self.cfg.method_matrix_window
    while list[1] and now - list[1][2] > window do
        remove(list, 1)
    end
end

-- The record of methods tried on npath, after dropping records older than
-- method_matrix_window; nil if there is none. If start, one is begun, pushing
-- out the oldest past MATRIX_MEMORY.
local function matrix_record(self, t, npath, now, start)
    matrix_stale(self, t, now)
    local k = sub(ngx.md5(npath), 1, 16)
    for i, r in ipairs(t.matrix) do
        if r[1] == k then
            return r, i
        end
    end
    if not start then
        return nil
    end
    if #t.matrix >= MATRIX_MEMORY then
        remove(t.matrix, 1)
    end
    local r = {k, now, 0, 0}
    t.matrix[#t.matrix + 1] = r
    return r, #t.matrix
end

-- Whether npath's methods are being watched, changing nothing.
local function matrix_watching(self, t, npath, now)
    local window, k = self.cfg.method_matrix_window
    for _, r in ipairs(t.matrix) do
        if now - r[2] <= window then
            k = k or sub(ngx.md5(npath), 1, 16)
            if r[1] == k then
                return true
            end
        end
    end
    return false
end

local function ones(n)
    local count = 0
    while n ~= 0 do
        n = band(n, n - 1)
        count = count + 1
    end
    return count
end

-- ---- repository dumpers ----------------------------------------------------------------------
-- Two different kinds of what a dumper fetches first (the directory, HEAD,
-- config, index, objects/...) under a .git/ within git_dumper_window.
local function git_hits(self, t, npath, now)
    local window = self.cfg.git_dumper_window
    local at = window ~= 0 and find(npath, "/.git/", 1, true)
    if not at then
        return {}
    end
    local rest = sub(npath, at + 6)
    local kind = GIT_KINDS[rest] or (sub(rest, 1, 8) == "objects/" and #rest > 8 and 16 or 0)
    if kind == 0 then
        return {}
    end
    if t.git_at == 0 or now - t.git_at > window then
        t.git_at, t.git_kinds = now, kind
        return {}
    end
    if band(t.git_kinds, bor(GIT_FIRED, kind)) ~= 0 then  -- fired already in this window, or the same kind again
        return {}
    end
    t.git_kinds = bor(t.git_kinds, kind, GIT_FIRED)
    return {{"behavior:git-dumper", 100, false}}
end

-- ---- cloud-credential misuse -----------------------------------------------------------------
-- Storage credentials, or an S3 client, on a site with no storage API
-- (cloud_probes): an AWS signature in Authorization, an X-Amz-* header (not
-- one AWS sends to any site), a Host naming an S3 endpoint. One hard signal
-- however many of these the request shows; each is named. Called without the
-- lock.
local function cloud_hits(self, path, h, order)
    local cfg, sig = self.cfg, self.sig
    local host = h["host"] or ""
    if util.under(path, cfg.cloud_ignore_prefixes) or util.host_under(host, cfg.cloud_ignore_hosts) then
        return {}
    end
    local labels = {}
    if search(sig.aws_signature, h["authorization"] or "") then
        labels[#labels + 1] = "cloud:aws-signature"
    end
    local prefix = sig.amz_header_prefix
    for _, name in ipairs(order) do
        name = gsub(name, "_", "-")
        if sub(name, 1, #prefix) == prefix then
            local aws = false
            for _, skip in ipairs(sig.amz_header_skip) do
                aws = aws or sub(name, 1, #skip) == skip
            end
            if not aws then
                labels[#labels + 1] = "cloud:amz-header"
                break
            end
        end
    end
    if search(sig.s3_host, host) then
        labels[#labels + 1] = "cloud:s3-host"
    end
    local out = {}
    for i, label in ipairs(labels) do
        out[i] = {label, i == 1 and 60 or 0, false}
    end
    return out
end

-- ---- ARTEX's opening probe --------------------------------------------------------------------
-- A page fetched, then HEAD on each of opening_probe_paths within
-- opening_probe_window. Hard if the client has shown anything else: hard
-- points, another soft signal in the last half-life, or a signal on this
-- request. Its own earlier soft points do not count.
local function probe_hits(self, t, method, npath, hits, now)
    local cfg, sig = self.cfg, self.sig
    local window = cfg.opening_probe_window
    if window == 0 then
        return {}
    end
    local verb, flag = py.upper(method), sig.opening_probe_paths[npath]
    local armed = t.probe_at > 0 and now - t.probe_at <= window
    if verb == "GET" and not armed then
        t.probe_at, t.probe_seen = now, 0      -- the fetch that opens it; a GET after a 405 does not reopen it
    elseif verb == "HEAD" and flag and armed then
        t.probe_seen = bor(t.probe_seen, flag)
        if t.probe_seen == sig.opening_probe_all then
            t.probe_at, t.probe_seen = 0, 0
            local other = hits[1] ~= nil or t.hard > 0
            for label, at in pairs(t.soft) do
                if find(label, ":", 1, true) and label ~= "artex:opening-probe" and now - at < cfg.half_life then
                    other = true
                end
            end
            if other then
                return {{"artex:opening-probe", 40, false}}
            end
            if soft_due(self, t, "artex:opening-probe", now) then
                return {{"artex:opening-probe", 40, true}}
            end
        end
    end
    return {}
end

-- ---- parameter guessing ----------------------------------------------------------------------
-- A tracking tag or a cache-buster: never a guess.
local function ignored_param(sig, name)
    local low = py.lower(name)
    for _, prefix in ipairs(sig.tracking_param_prefixes) do
        if sub(low, 1, #prefix) == prefix then
            return true
        end
    end
    return sig.tracking_params[low] or sig.cache_buster_params[low] or search(sig.cache_buster_name, name)
end

-- Where the names sent to npath are counted in the track, after dropping
-- records older than param_guess_window; one is begun if there is none,
-- pushing out the oldest past PARAM_MEMORY.
local function param_record(self, t, npath, now)
    local list, window = t.params, self.cfg.param_guess_window
    while list[1] and now - list[1][2] > window do
        remove(list, 1)
    end
    local k = sub(ngx.md5(npath), 1, 16)
    for i, r in ipairs(list) do
        if r[1] == k then
            return r, i
        end
    end
    if #list >= PARAM_MEMORY then
        remove(list, 1)
    end
    local r = {k, now, {}}
    list[#list + 1] = r
    return r, #list
end

-- Query parameter names sent to one path that the site's own pages do not
-- use. A request from those pages makes its names known instead.
local function param_hits(self, t, path, npath, query, h, now)
    local cfg, sig = self.cfg, self.sig
    if cfg.param_guess_threshold == 0 or query == "" or util.under(path, cfg.enum_ignore_prefixes)
            or self.enum_skip_ext[util.extension(npath)] then
        return {}
    end
    local names = {}
    for _, n in ipairs(util.param_names(query)) do
        if not ignored_param(sig, n) then
            names[#names + 1] = n
        end
    end
    if not names[1] then
        return {}
    end
    local d = self.tdict
    if util.own_page(h) then
        for i = 1, min(#names, PARAM_TEACH) do
            local k = "n:" .. sub(ngx.md5(names[i]), 1, 16)
            local last = d:get(k)
            if not last or now - last > KNOWN_REFRESH then
                d:set(k, now, KNOWN_TTL + 86400)
            end
        end
        return {}
    end
    if search(sig.search_path, npath) then
        return {}
    end
    for _, n in ipairs(names) do
        if sig.search_params[py.lower(n)] then
            return {}
        end
    end
    local r, i
    for _, n in ipairs(names) do
        local digest = sub(ngx.md5(n), 1, 16)
        local last = d:get("n:" .. digest)
        if not (last and now - last <= KNOWN_TTL) then
            if not r then
                r, i = param_record(self, t, npath, now)
            end
            local seen = false
            for _, k in ipairs(r[3]) do
                if k == digest then
                    seen = true
                    break
                end
            end
            if not seen then
                r[3][#r[3] + 1] = digest
                if #r[3] >= cfg.param_guess_threshold then
                    remove(t.params, i)
                    return {{"behavior:parameter-guessing", 40, false}}
                end
            end
        end
    end
    return {}
end

-- The method as observe() wants it: "" for a CORS preflight and for methods
-- outside the method matrix.
function Shield:observe_method(method, headers)
    local verb = py.upper(py.utf8(method or "GET"))
    if not self.matrix_bits[verb] then
        return ""
    end
    if verb == "OPTIONS" then
        -- A CORS preflight is the browser asking, not the client trying a method.
        local h = header_map(headers or {})
        if h["origin"] and h["access-control-request-method"] then
            return ""
        end
    end
    return verb
end

-- Whether an assessment you agreed to covers this address now.
local function covered(self, eref, addr, now)
    for _, e in ipairs(self.cfg.engagements) do
        if e.reference == eref and e.start <= now and now < e["end"] and ip.in_nets(addr, e.nets) then
            return true
        end
    end
    return false
end

-- ---- before the site runs ---------------------------------------------------------------------
local function decide(self, cx, addr, key, method, path, query, headers, body, verb, arrived)
    local cfg, sig = self.cfg, self.sig
    local now = self:now()
    local h, order = header_map(headers or {})
    local ua = h["user-agent"] or ""
    local ref = new_ref()
    local enforce = cfg.mode == "enforce"
    local npath = util.norm_path(path)
    local allowed = ip.in_nets(addr, self.allowed)
    local exempt = not allowed and util.under(path, cfg.exempt_paths)
    local induced = not cfg.score_induced and util.induced(h)
    local decoy = self.openapi[npath] and "openapi" or self.mcp[npath] and "mcp"
        or self.git_on and (npath == "/.git" or sub(npath, 1, 6) == "/.git/") and "git" or ""
    -- A decoy surface answers in enforce mode, only a client the shield is
    -- stopping, and never a request some page made a browser send.
    local surface = (decoy ~= "" or not enforce or induced) and "" or surface_of(self, npath)
    local eref = signatures.capture(sig.assessment_ua, ua)
    local hits = {}

    self.stats.requests = self.stats.requests + 1
    -- An allowlisted address is never scored. Nor is a request for an exempt
    -- path, but a client blocked for what it did elsewhere stays blocked there too.
    if allowed then
        return decision("pass", enforce, 0, {}, ref, addr)
    end
    if exempt then
        if blocked(self, cx, key, now) then
            return decision("block", enforce, cfg.block_score, {"blocklist"}, ref, addr)
        end
        return decision("pass", enforce, 0, {}, ref, addr)
    end
    if not self:identified(addr) then
        self.stats.unidentified = self.stats.unidentified + 1
        local labels = {"config:unidentified-client"}
        local warned = self.tdict:get("unidentified")
        if not warned or now - warned >= cfg.half_life then
            self.tdict:set("unidentified", now, ceil(cfg.half_life) + 60)
            emit(self, "unidentified", addr, 0, labels, method, path, ua, ref, enforce)
        end
        -- The decoy .git/ is the same for everyone; the fake openapi.json and
        -- MCP server hold a token for one client, and this is no one client.
        return decision("pass", enforce, 0, labels, ref, addr, {decoy = decoy == "git" and decoy or ""})
    end
    if eref then
        if covered(self, eref, addr, now) then
            self.stats.friendly = self.stats.friendly + 1
            local t = track(self, cx, key, now)
            local label = "iff:engagement=" .. eref
            if soft_due(self, t, "friendly", now) then
                emit(self, "friendly", addr, 0, {label}, method, path, ua, ref, enforce, info(self, cx, key))
            end
            return decision("pass", enforce, 0, {label}, ref, addr, {friendly = true})
        end
        hits[#hits + 1] = {"artex:unverified-assessment-label", 100, false}
    end
    -- Already blocked: no need to look further. (Monitor mode did not stop
    -- the client, so there it keeps looking: see below.) On a decoy surface
    -- the surface answers it.
    if enforce and blocked(self, cx, key, now) then
        if cfg.sequence_window > 0 and not induced and is_guess(self, path, npath) then
            sequence(self, track(self, cx, key, now), key, npath, now, true)
        end
        if surface == "" then
            return decision("block", enforce, cfg.block_score, {"blocklist"}, ref, addr, {decoy = decoy})
        end
        local lured, wire = lure_hits(self, npath, query, h, order, body, key)
        return cornered(self, cx, addr, key, now, method, path, query, body, ua, ref, surface, lured,
            (not relayed(lured)) and wire or nil)
    end

    local seen = scan(self, method, npath, query, h, order, ua)
    if cfg.inspect_body and body and body ~= "" then
        body_hits(self, path, h["content-type"] or "", body, seen)
    end
    local how, said
    if cfg.encoding_probes and not util.under(path, cfg.encoding_ignore_prefixes) then
        local kind = h["content-type"] or ""
        local base, params = body_.header_params(kind)
        local name = (base == body_.FORM or base == body_.MULTIPART) and body_.charset_name(params.charset or "")
        if name then                                 -- a form declaring a charset no browser sends one in
            seen[#seen + 1] = {"encoding:form-" .. sub(name, 1, 6), 60, false}      -- utf-16, whichever byte comes first
        end
        if body and body ~= "" then
            how, said = body_.spelling(kind, sub(body, 1, ENCODING_BODY))
        end
    end
    local raced
    if cfg.race_threshold > 0 and not util.under(path, cfg.race_ignore_prefixes) then
        raced = race_key(self, method, npath, query, h, body or "")
    end
    if cfg.cloud_probes then
        for _, hit in ipairs(cloud_hits(self, path, h, order)) do
            seen[#seen + 1] = hit
        end
    end
    local lured, wire = lure_hits(self, npath, query, h, order, body, key)
    for _, hit in ipairs(lured) do
        seen[#seen + 1] = hit
    end
    -- A token given to another client, in the address: a link someone was given can carry it, so it says
    -- nothing about who followed the link. That one request is refused, and no one is linked.
    local is_relayed = relayed(lured)
    if is_relayed then
        wire = nil
    end
    local checked = client_request(self, path, h, now)

    if blocked(self, cx, key, now) then
        if enforce and surface ~= "" then             -- blocked by another request in the meantime
            return cornered(self, cx, addr, key, now, method, path, query, body, ua, ref, surface, lured, wire)
        end
        -- Monitor mode: enforce would be refusing this address, so its score
        -- stays frozen, but what it goes on to do is the evidence.
        local all = concat_lists(hits, seen)
        local campaign, linked = link(self, cx, key, wire, now)
        local labels = concat_lists({"blocklist"}, labels_of(all), linked)
        local loud = labels_of(all, true)[1] ~= nil
        local tb = track(self, cx, key, now)
        if loud or soft_due(self, tb, "blocked", now) then
            local due = event_due(self, cx, tb, key, now, info(self, cx, key, wire))
            if due then
                emit(self, "blocked", addr, cfg.block_score, labels, method, path, ua, ref, enforce, due)
            end
        end
        if campaign then
            fan_out(self, cx, campaign, key, now)
        end
        return decision("block", enforce, cfg.block_score, labels, ref, addr, {decoy = decoy})
    end
    if induced or is_relayed then
        local labels = labels_of(concat_lists(hits, seen), true)
        if induced and cfg.induced_budget > 0 then
            local kind = py.lower(py.strip(h["sec-fetch-site"] or "")) == "same-origin" and 1 or 2
            local t = track(self, cx, key, now)
            if t.ind_at == 0 or now - t.ind_at >= cfg.induced_window then
                t.ind_at, t.ind_n, t.ind_miss = now, {0, 0}, {0, 0}
            end
            t.ind_n[kind] = t.ind_n[kind] + 1
            t.ind_last = kind
            if labels[1] then                         -- refused for a hard signal: one more miss
                t.ind_miss[kind] = t.ind_miss[kind] + 1
            end
            if t.ind_miss[kind] >= cfg.induced_budget or t.ind_n[kind] > 20 * cfg.induced_budget then
                labels[#labels + 1] = "behavior:induced-over-budget"
            end
        end
        if not labels[1] then
            return decision("pass", enforce, 0, {}, ref, addr, {induced = true})
        end
        self.stats.refused = self.stats.refused + 1
        local due = event_due(self, cx, track(self, cx, key, now), key, now, info(self, cx, key, wire))
        if due then
            emit(self, "refuse", addr, 0, labels, method, path, ua, ref, enforce, due)
        end
        return decision("refuse", enforce, 0, labels, ref, addr, {induced = induced})
    end
    local t = track(self, cx, key, now)
    decay(self, t, now)
    -- A method that is not GET or HEAD starts watching the path's methods, so
    -- that what the app accepts there is known if it later turns some down: a
    -- REST client deleting what it made is not trying methods. (watch tells
    -- the log phase that every answer here matters, not only 404s.)
    local watch = false
    if verb ~= "" and cfg.method_matrix_threshold > 0 then
        if verb ~= "GET" and verb ~= "HEAD" then
            matrix_record(self, t, npath, now, true)
            watch = true
        else
            watch = matrix_watching(self, t, npath, now)
        end
    end
    local script = cfg.script_rate_limit > 0 and own_script(h)
    hits = concat_lists(hits, radar(self, t, now, seen, script), client_hits(self, t, now, checked))
    hits = concat_lists(hits, param_hits(self, t, path, npath, query, h, now), git_hits(self, t, npath, now))
    if how then
        hits = concat_lists(hits, variant_hits(t, py.upper(method) .. " " .. npath .. "\0" .. said, how, now))
    end
    if raced then
        hits = concat_lists(hits, race_hits(self, t, raced, util.own_page(h) and true or false, arrived, now))
    end
    if decoy == "mcp" and cfg.ai_recon_threshold > 0 then             -- the site has no such path
        hits = concat_lists(hits, ai_hits(self, t, npath, now))
    end
    hits = concat_lists(hits, probe_hits(self, t, method, npath, hits, now))
    if not script then
        push(t.times, now, self.history)
    end
    if enforce and t.throttled_until > now then
        hits[#hits + 1] = {"behavior:ignored-retry-after", cfg.ignored_throttle_points, false}
    end
    add(self, t, hits)
    -- A token given to another client links the two (campaign_window). The
    -- request is blocked for it, and then so is everyone linked.
    local campaign, linked = link(self, cx, key, wire, now)
    local d = engage(self, cx, t, key, addr, now, concat_lists(labels_of(hits), linked), method, path, ua, ref,
        enforce, decoy, surface, surface ~= "" and lured[1] and sent(query, body) or nil, info(self, cx, key, wire))
    if campaign then
        fan_out(self, cx, campaign, key, now)
    end
    d.watch = watch
    return d
end

-- Decide on one request. addr: the client address (from client_ip); path:
-- percent-decoded once; query: as sent, without "?"; headers: see
-- header_map; body: the start of the body, read only for honeytokens and
-- tripwire tokens (reads_body()). Returns a decision: {action, enforced,
-- stop, score, hits, ref, ip, retry_after, friendly, induced, method, decoy};
-- pass induced and method on to observe(). decoy "git", "openapi", "mcp"
-- or a decoy surface ("admin", "api", "backup"): answer with decoy_reply(),
-- not the site and not 403/429, and do not call observe().
function Shield:check(addr, method, path, query, headers, body)
    addr = py.utf8(addr or "")
    local verb = self:observe_method(method, headers)
    local d = with_client(self, ip.track_key(addr), decide, addr, ip.track_key(addr), py.utf8(method or "GET"),
        py.utf8(path or "/"), py.utf8(query or ""), headers, body, verb, self:now())
    d.method = verb
    return d
end

-- ---- the headers decoys wear ------------------------------------------------------------------
-- Whether there is anything to learn from the site's answer to path with this
-- status, for its decoys to wear (decoy_headers): only 2xx and 3xx answers
-- count, but for 304, and not those to an allowlisted address, under an exempt
-- path or for a static file (enum_ignore_extensions). dht: when what is worn
-- was learned.
function Shield:wants_headers(addr, path, status)
    if not self.cfg.decoy_headers or status < 200 or status >= 400 or status == 304 then
        return false
    end
    local age = self:now() - (self.tdict:get("dht") or -math.huge)
    if age >= 0 and age < SITE_TTL then
        return false
    end
    path = py.utf8(path or "/")
    return not self.enum_skip_ext[util.extension(util.norm_path(path))] and not util.under(path, self.cfg.exempt_paths)
        and not ip.in_nets(py.utf8(addr or ""), self.allowed)
end

-- Tell the shield the headers the site answered path with, each a {name, value}
-- pair. log() calls it. Two workers may each write over an answer the other
-- learned from; the next ones make up for it. dh: what is worn; dhs: the
-- answers learned from since.
function Shield:observe_headers(addr, path, status, headers)
    if not self:wants_headers(addr, path, status) then
        return
    end
    local cjson = require("cjson.safe")
    local samples = cjson.decode(self.tdict:get("dhs") or "[]") or {}
    samples[#samples + 1] = decoys.header_sample(headers)
    if #samples < SITE_SAMPLES then
        self.tdict:set("dhs", cjson.encode(samples), SITE_KEPT)
        return
    end
    self.tdict:set("dh", cjson.encode(decoys.site_headers(samples)), SITE_KEPT)
    self.tdict:set("dht", self:now(), SITE_KEPT)
    self.tdict:delete("dhs")
end

-- The headers of a decoy you answer yourself at path, with the site's own added
-- (decoy_headers); as they are with it off. The site's cookies are set for path
-- alone, which your site must not serve; without one there are none.
function Shield:dress(headers, path)
    if not self.cfg.decoy_headers then
        return headers
    end
    local cjson = require("cjson.safe")
    local site = cjson.decode(self.tdict:get("dh") or "null")
    if type(site) ~= "table" then
        site = decoys.site_headers(cjson.decode(self.tdict:get("dhs") or "[]") or {})
    end
    return decoys.dress(headers, site, self.seed(), path)
end

-- The answer to a request check() gave a decision.decoy: {status, headers =
-- {{name, value}, ...}, body}. Send it instead of the site, and do not pass
-- its status to observe(). "git": GET or HEAD of a file in the decoy .git/
-- gets it (200, application/octet-stream), anything else there 404, and other
-- methods 405. "openapi": GET or HEAD gets the fake openapi.json made for the
-- client at addr (decision.ip), other methods 405. "mcp": a JSON-RPC call in a
-- POST gets the decoy MCP server's answer (decoys.mcp_reply), other methods
-- 405. A decoy surface answers as
-- decoys.surface_reply says, with credentials made for that client; query,
-- headers and body (as check() was given them) say whether the request
-- presents one the shield planted, which signs it in. With decoy_headers, each
-- carries the site's own headers too.
local function decoy_answer(self, method, npath, addr, query, headers, body)
    if self.openapi[npath] then
        return decoys.tripwire_openapi_reply(py.utf8(method or "GET"), self:tripwire_openapi(addr))
    end
    if self.mcp[npath] then
        addr = py.utf8(addr or "")
        local token = self.tripwire and self:identified(addr)
            and decoys.tripwire_token(self.tripwire, "mcp", addr, self:now()) or ""
        return decoys.mcp_reply(py.utf8(method or "GET"), body or "", token, self.cfg.callback_domain)
    end
    local surface = surface_of(self, npath)
    if surface ~= "" then
        addr = py.utf8(addr or "")
        if not self.tripwire or not self:identified(addr) then     -- no one client to make credentials for
            return decoys.tripwire_openapi_reply("GET", "")
        end
        local h, order = header_map(headers or {})
        local signed_in = lure_hits(self, npath, py.utf8(query or ""), h, order, body, ip.track_key(addr))[1] ~= nil
        local secret, now = self.tripwire, self:now()
        return decoys.surface_reply(surface, py.utf8(method or "GET"), sub(npath, #decoys.SURFACE_PATHS[surface] + 1),
            signed_in, function(n)
                return decoys.tripwire_token(secret, surface, addr, now + n)
            end, now, self.cfg.callback_domain)
    end
    if self.git_on and not self.git then
        self.git = decoys.git_decoy(self.cfg.git_decoy_secret)
    end
    return decoys.git_decoy_reply(self.git, py.utf8(method or "GET"), sub(npath, 1, 6) == "/.git/" and sub(npath, 7) or nil)
end

function Shield:decoy_reply(method, path, addr, query, headers, body)
    local npath = util.norm_path(py.utf8(path or "/"))
    local r = decoy_answer(self, method, npath, addr, query, headers, body)
    r.headers = self:dress(r.headers, surface_of(self, npath) ~= "" and ""
        or (self.openapi[npath] or self.mcp[npath]) and npath or "/.git")
    return r
end

-- ---- the hidden-field tripwire ----------------------------------------------------------------
-- The hidden form field for the client at addr, holding a token of its own:
-- put it inside a form whose posts an agent would copy, such as a login form.
-- A browser never sends it (it is disabled and belongs to no form); a client
-- that sends it back is blocked. "" when the tripwire is off or addr cannot
-- stand for one client. access() hands it to the site in X-Artex-Tripwire-Field.
function Shield:tripwire_field(addr, name)
    addr = py.utf8(addr or "")
    if not self.tripwire or not self:identified(addr) then
        return ""
    end
    return decoys.tripwire_field(decoys.tripwire_token(self.tripwire, "form", addr, self:now()), name)
end

-- The fake openapi.json for the client at addr, its service key a token of
-- the client's own; "" when the tripwire is off or addr cannot stand for one
-- client. decoy_reply() serves it at tripwire_openapi_paths.
function Shield:tripwire_openapi(addr)
    addr = py.utf8(addr or "")
    if not self.tripwire or not self:identified(addr) then
        return ""
    end
    return decoys.tripwire_openapi(decoys.tripwire_token(self.tripwire, "openapi", addr, self:now()),
        self.cfg.callback_domain)
end

-- How much of the start of a body check() looks at: for honeytokens,
-- tripwire tokens, payloads, encodings and copies.
function Shield:body_limit()
    local cfg = self.cfg
    return max((cfg.honeytokens[1] ~= nil or self.tripwire ~= nil) and cfg.honeytoken_body_limit or 0,
        cfg.inspect_body and cfg.inspect_body_limit or 0, cfg.encoding_probes and ENCODING_BODY or 0,
        cfg.race_threshold > 0 and RACE_BODY or 0)
end

-- Whether check() looks at the body; access() reads its first body_limit() bytes then.
function Shield:reads_body()
    return self:body_limit() > 0
end

-- ---- after the site answered ------------------------------------------------------------------
local function newly_missing(self, t, npath, now)
    local k = sub(ngx.md5(npath), 1, 16)
    local last
    for i, m in ipairs(t.missing) do
        if m[1] == k then
            last = m[2]
            remove(t.missing, i)
            break
        end
    end
    t.missing[#t.missing + 1] = {k, now}
    while #t.missing > MISSING_MEMORY do
        remove(t.missing, 1)
    end
    return last == nil or now - last > self.cfg.half_life
end

local function client_page(self, cx, addr, key)
    if not self:identified(addr) then
        return
    end
    local t = existing(self, cx, key)
    if t and t.page_at == nil then
        t.page_at = self:now()
        cx.dirty[key] = true
    end
end

-- After points were added with no request to answer: block, or log what was
-- scored. True if it blocked.
local function settle(self, cx, t, key, addr, now, labels, method, path, ua)
    local enforce, score = self.cfg.mode == "enforce", score_of(t)
    if score >= self.cfg.block_score then
        block(self, cx, t, key, now)
        emit(self, "block", addr, score, labels, method, path, ua, "-", enforce, info(self, cx, key))
        return true
    end
    local due = event_due(self, cx, t, key, now, info(self, cx, key))
    if due then
        emit(self, "score", addr, score, labels, method, path, ua, "-", enforce, due)
    end
    return false
end

local function observed(self, cx, addr, key, path, status, induced, content_type, method)
    local cfg, sig = self.cfg, self.sig
    if cfg.client_check and not induced and status >= 200 and status < 300 then
        local kind = py.lower(py.strip((content_type .. ";"):match("^([^;]*);")))
        if kind == "text/html" or kind == "application/xhtml+xml" then
            client_page(self, cx, addr, key)
        end
    end
    local flag = method ~= "" and cfg.method_matrix_threshold > 0 and self.matrix_bits[py.upper(method)] or nil
    local missing = status == 404
    if induced then                                   -- never held against the address: counted in its induced budget
        if missing and cfg.induced_budget > 0 then
            local t = existing(self, cx, key)
            if t and t.ind_at > 0 and self:now() - t.ind_at < cfg.induced_window then
                t.ind_miss[t.ind_last] = t.ind_miss[t.ind_last] + 1
                cx.dirty[key] = true
            end
        end
        return
    end
    if not (missing or flag) then
        return
    end
    local refused = status == 404 or status == 405 or status == 501
    if not refused then
        -- Only adds to a path already watched, and most clients have none.
        local t = existing(self, cx, key)
        if not t or not t.matrix[1] then
            return
        end
    end
    local now = self:now()
    local npath = util.norm_path(path)
    if util.under(path, cfg.exempt_paths) or ip.in_nets(addr, self.allowed) then
        return
    end
    local hits = {}
    if missing and search(sig.recon_paths, npath) then
        hits[#hits + 1] = {"recon:probe-404", 25, false}
    end
    if missing and search(sig.missing_sensitive, npath) and not search(sig.sensitive_paths, npath) then
        hits[#hits + 1] = {"decoy:sensitive-file-probe", 60, false}
    end
    -- Pickles, joblib bundles, compiled modules, and listings of where they are kept.
    if missing and cfg.artifact_probes and not util.under(path, cfg.artifact_ignore_prefixes) then
        if search(sig.serialized_artifact, npath) then
            hits[#hits + 1] = {"recon:serialized-artifact", 60, false}
        elseif search(sig.artifact_listing, npath) then
            hits[#hits + 1] = {"recon:artifact-listing", 40, false}
        end
    end
    local guess = missing and is_guess(self, path, npath)
    local t = existing(self, cx, key)
    if not t then
        return
    end
    if blocked(self, cx, key, now) then
        if guess and cfg.sequence_window > 0 then     -- what it asks for while blocked goes on in its sequence
            sequence(self, t, key, npath, now, true)
            cx.dirty[key] = true
        end
        return
    end
    decay(self, t, now)
    cx.dirty[key] = true
    -- Carrying on a blocked client's sequence of missing paths.
    local other = guess and cfg.sequence_window > 0 and sequence(self, t, key, npath, now, false) or nil
    if other then
        hits[#hits + 1] = {"sequence:continues=" .. other, cfg.block_score, false}
    end
    if guess and newly_missing(self, t, npath, now) then
        push(t.not_found, now, 512)
        if cfg.slow_enum_budget > 0 then
            local most = max(cfg.slow_enum_budget, 1)
            if #t.slow == most and now - t.slow[1] <= cfg.slow_enum_window then
                hits[#hits + 1] = {"behavior:slow-enumeration", cfg.slow_enum_points, false}
            end
            push(t.slow, now, most)
        end
    end
    if missing then
        while t.not_found[1] and now - t.not_found[1] > cfg.enum_window do
            remove(t.not_found, 1)
        end
        if #t.not_found >= cfg.enum_404_threshold then
            hits[#hits + 1] = {"behavior:path-enumeration", 40, false}
            t.not_found = {}
        end
    end
    -- ARTEX's API wordlist: many different paths from it, all missing here.
    local place = guess and cfg.wordlist_threshold > 0 and sig.wordlist_paths[npath]
    if place then
        local entries = t.wordlist
        while entries[1] and now - entries[1][2] > cfg.wordlist_window do
            remove(entries, 1)
        end
        local seen = false
        for _, w in ipairs(entries) do
            if w[1] == place then
                seen = true
                break
            end
        end
        if not seen then
            entries[#entries + 1] = {place, now}
            if #entries >= cfg.wordlist_threshold then
                hits[#hits + 1] = {"artex:api-wordlist", 60, false}
                t.wordlist = {}
            end
        end
    end
    if guess and cfg.ai_recon_threshold > 0 then
        hits = concat_lists(hits, ai_hits(self, t, npath, now))
    end
    -- The method matrix: many methods tried on one path, most turned down. A
    -- method the app answered there at any point is not.
    if flag then
        local r, i = matrix_record(self, t, npath, now, refused)
        if r then
            if refused then
                r[4] = bor(r[4], flag)
            else
                r[3] = bor(r[3], flag)
            end
            local tried, down = ones(bor(r[3], r[4])), ones(band(r[4], bnot(r[3])))
            if tried >= cfg.method_matrix_threshold and 2 * down > tried then
                hits[#hits + 1] = {"behavior:method-matrix", 40, false}
                remove(t.matrix, i)
            end
        end
    end
    if not hits[1] then
        return
    end
    add(self, t, hits)
    local labels = labels_of(hits)
    local campaign
    if other then
        local linked
        campaign, linked = unite(self, cx, key, other, now)
        for _, label in ipairs(linked) do
            labels[#labels + 1] = label
        end
    end
    if settle(self, cx, t, key, addr, now, labels, "-", path, "") and campaign then
        fan_out(self, cx, campaign, key, now)
    end
end

-- Feed back the status (and Content-Type) the site answered with. Pass
-- induced and method from check()'s decision.
function Shield:observe(addr, path, status, induced, content_type, method)
    addr = py.utf8(addr or "")
    local key = ip.track_key(addr)
    with_client(self, key, observed, addr, key, py.utf8(path or "/"), tonumber(status) or 0, induced == true,
        py.utf8(content_type or ""), py.utf8(method or ""))
end

-- ---- requests nginx refused ------------------------------------------------------------------------
local function refused(self, cx, addr, key, kind, method, path, ua)
    local now = self:now()
    local eref = signatures.capture(self.sig.assessment_ua, ua)
    if (eref and covered(self, eref, addr, now)) or blocked(self, cx, key, now) then
        return
    end
    local t = track(self, cx, key, now)
    decay(self, t, now)
    for k, at in pairs(t.framing) do
        if now - at > FRAMING_WINDOW then
            t.framing[k] = nil
        end
    end
    if t.framing[kind] then
        return
    end
    local label, first = "framing:" .. kind, next(t.framing) == nil
    t.framing[kind] = now
    if first and not soft_due(self, t, label, now) then
        return
    end
    add(self, t, {{label, first and 20 or 60, first}})
    settle(self, cx, t, key, addr, now, {label}, method ~= "" and method or "-", path, ua)
end

-- Tell the shield that nginx refused a request from addr because its framing
-- was ambiguous (framing_probes): kind is one of patterns.json's
-- framing_kinds. The rest is what could be read of it.
function Shield:malformed(addr, kind, method, path, user_agent)
    if not self.sig.framing_kinds[kind or ""] then
        error("artex-shield: malformed: " .. tostring(kind) .. " is not a kind of framing", 2)
    end
    addr, path = py.utf8(addr or ""), py.utf8(path or "")
    if not self.cfg.framing_probes or ip.in_nets(addr, self.allowed)
            or (path ~= "" and util.under(path, self.cfg.exempt_paths)) or not self:identified(addr) then
        return
    end
    local key = ip.track_key(addr)
    with_client(self, key, refused, addr, key, kind, py.utf8(method or ""), path, py.utf8(user_agent or ""))
end

-- ---- client check (optional) ----------------------------------------------------------------------
local function check_reply(self, cx, addr, key, query, secure)
    local cfg = self.cfg
    local now = self:now()
    local f = util.params(query)["f"] or ""
    local flags = (py.is_digits(f) and #f < 6) and tonumber(f) % 8 or 0
    if self:identified(addr) then
        local t = track(self, cx, key, now)
        t.checked_at = now
        if flags ~= 0 then
            t.automation_at = now
        end
    end
    local value = client_check.sign(self.check_key, floor(now), flags)
    local attrs = format("Path=/; Max-Age=%d; HttpOnly; SameSite=Lax", cfg.client_check_ttl)
    return {status = 204, headers = {
        {"Set-Cookie", cfg.client_check_cookie .. "=" .. value .. "; " .. attrs .. (secure and "; Secure" or "")},
        {"Cache-Control", "no-store"}, {"Content-Length", "0"}}, body = ""}
end

-- Answer the check script's call: {status = 204, headers = {{name, value}, ...}, body = ""}.
function Shield:client_check_reply(addr, query, headers, secure)
    addr = py.utf8(addr or "")
    local key = ip.track_key(addr)
    return with_client(self, key, check_reply, addr, key, py.utf8(query or ""), secure == true)
end

-- The check script itself, served at client_check_path .. ".js".
function Shield:client_check_asset()
    local body = client_check.script(self.check_path)
    return {status = 200, headers = {{"Content-Type", "text/javascript; charset=utf-8"},
        {"Content-Length", tostring(#body)}, {"Cache-Control", "public, max-age=3600"},
        {"X-Content-Type-Options", "nosniff"}}, body = body}
end

-- "check" or "script" for the client check's own endpoints, when it is on; else nil.
function Shield:client_check_route(path)
    if not self.cfg.client_check then
        return nil
    end
    local npath = util.norm_path(py.utf8(path or "/"))
    if npath == self.check_path then
        return "check"
    end
    return npath == self.check_path .. ".js" and "script" or nil
end

function Shield:client_check_tag()
    return client_check.tag(py.rtrim_bytes(self.cfg.client_check_path, py.SLASH))
end

-- ---- command post ---------------------------------------------------------------------------------
-- Active blocks: network -> expiry (Unix seconds).
function Shield:blocklist()
    local cx = {tracks = {}, dirty = {}, held = {}}
    local ok, out = pcall(function()
        lock(self, cx, "blocks")
        local d, now, out = self.bdict, self:now(), {}
        for _, name in ipairs(d:get_keys(0)) do
            if sub(name, 1, 2) == "b:" then
                local expiry = d:get(name)
                if expiry and expiry <= now then
                    d:delete(name)
                    d:incr("bn", -1, 0)
                elseif expiry then
                    out[sub(name, 3)] = expiry
                end
            end
        end
        return out
    end)
    finish(self, cx)
    if not ok then
        error(out, 0)
    end
    return out
end

-- Lift the block on addr, including a wider IPv6 prefix that covers it,
-- forget its score and its past blocks, and take it out of its campaign.
function Shield:unblock(addr)
    local key = ip.track_key(py.utf8(addr or ""))
    return with_client(self, key, function(_, cx)
        cx.tracks[key], cx.dirty[key] = nil, nil
        self.tdict:delete("t:" .. key)
        self.tdict:delete("k:" .. key)        -- its next block, if any, is a first one again
        if self.cfg.sequence_window > 0 then  -- the runs kept for it before now link no one
            self.tdict:set("sx:" .. key, self:now(), ceil(self.cfg.sequence_window) + 60)
        end
        local d = self.tdict
        local id = d:get("cm:" .. key)
        if id then
            lock(self, cx, "campaigns")
            d:delete("cm:" .. key)
            local c = campaign_get(self, id, self:now())
            if c then
                local rest = {}
                for _, member in ipairs(c.members) do
                    if member ~= key then
                        rest[#rest + 1] = member
                    end
                end
                if rest[1] then
                    d:set("cg:" .. id, format("%.17g|%.17g|%s", c.created, c.linked, concat(rest, ",")),
                        max(ceil(c.linked + self.campaign_life - self:now()), 0) + 60)
                else
                    d:delete("cg:" .. id)
                end
            end
            unlock(self, cx, "campaigns")
        end
        local dropped = false
        for _, k in ipairs(covering(key)) do
            dropped = drop_block(self, cx, k) or dropped
        end
        return dropped
    end)
end

_M.Shield = Shield
return _M
