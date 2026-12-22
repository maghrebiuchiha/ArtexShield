-- Settings, with the defaults and checks of the Python reference's Config,
-- under the same snake_case names. See spec/SPEC.md for what each means.

local decoys = require "resty.artex_shield.decoys"
local ip = require "resty.artex_shield.ip"
local py = require "resty.artex_shield.py"
local util = require "resty.artex_shield.util"

local floor, find = math.floor, string.find

local _M = {}

local function list(...)
    return {...}
end

local DEFAULTS = {
    mode = "monitor",
    throttle_score = 50,
    block_score = 100,
    half_life = 600,
    block_ttl = 3600,
    max_block_ttl = 86400,
    retry_after = 120,
    ignored_throttle_points = 5,
    trusted_proxies = list(),
    allow_cidrs = list(),
    exempt_paths = list(),
    engagements = list(),
    canary_paths = list(),
    debug_build_paths = list(),
    -- Archive-only tripwires, off unless listed: paths a web archive captured
    -- and your site no longer has or links to. Only someone reading the
    -- archive's list of your URLs knows them, so a request for one is a hard
    -- signal (decoy:archive-url, 100).
    archive_paths = list(),
    enum_404_threshold = 15,
    enum_window = 60,
    rate_limit = 240,
    rate_window = 60,
    -- Requests the site's own scripts make (Sec-Fetch-Site: same-origin, Mode
    -- cors or same-origin, Dest empty), counted apart against this many per
    -- rate_window and left out of the cadence sensor. 0 counts them with the rest.
    script_rate_limit = 960,
    cadence_samples = 30,
    cadence_min_mean = 0.15,
    cadence_max_mean = 2.0,
    cadence_max_cv = 0.35,
    tls_denylist = list(),
    max_tracks = 50000,
    enum_ignore_prefixes = list(),
    enum_ignore_extensions = list("js", "mjs", "css", "map", "png", "jpg", "jpeg", "gif", "svg", "webp", "avif", "ico",
        "woff", "woff2", "ttf", "otf", "eot", "mp3", "mp4", "webm"),
    score_induced = false,
    -- Induced requests answered 404 or refused, per induced_window, for each
    -- address: those the site's own pages embed and the rest apart; 20 times as
    -- many in all. Past either, its induced requests of that kind are refused.
    -- Never scored. 0 is off.
    induced_budget = 60,
    induced_window = 600,
    -- Events that can come with every request (score, throttle, blocked in
    -- monitor mode, refuse, decoy): at most this many per address per
    -- half_life; the first after a window carries "held". 0 is no limit.
    event_budget = 100,
    max_blocks = 100000,
    strike_memory = 7 * 86400,
    max_strike_memory = 100000,
    v6_escalate_after = 0,
    slow_enum_budget = 60,
    slow_enum_window = 3600,
    slow_enum_points = 10,
    wordlist_threshold = 8,
    wordlist_window = 600,
    method_matrix_threshold = 4,
    method_matrix_window = 300,
    param_guess_threshold = 12,
    param_guess_window = 600,
    opening_probe_window = 10,
    client_check = false,
    client_check_path = "/_artex/check",
    client_check_cookie = "artex_check",
    client_check_api_prefixes = list("/api"),
    client_check_grace = 30,
    client_check_ttl = 86400,
    client_check_points = 20,
    honeytokens = list(),
    honeytoken_body_limit = 65536,
    -- Body inspection, off by default: attack payloads in form, multipart and
    -- JSON bodies, matched as those in the URL are, in the first
    -- inspect_body_limit bytes. The body is read as the app would read it
    -- first: IBM037, IBM500 and UTF-16 decoded, JSON escapes undone, repeated
    -- fields joined; the contents of uploaded files are not looked at. The
    -- first kind of payload in a body scores 50 (body:sqli, body:xss, ...) and
    -- any other 0, so one body never blocks on its own; body:field=<name> says
    -- where it was. Where people write code or HTML on purpose, list the path
    -- in body_exempt_paths or the field in body_exempt_fields: the whole name,
    -- or any part between dots and brackets, and any key above it in JSON.
    inspect_body = false,
    inspect_body_limit = 16384,
    body_exempt_paths = list(),
    body_exempt_fields = list(),
    -- Encoding disguises, off by default: two hard signals, 60 points each. A
    -- form (application/x-www-form-urlencoded or multipart/form-data) whose
    -- Content-Type declares the charset IBM037, IBM500 or UTF-16
    -- (encoding:form-ibm037, -ibm500, -utf-16): no browser sends one. And one
    -- request sent in three different encodings by one client within ten
    -- minutes (encoding:variants), told by what its body says: the charset,
    -- quoted or added Content-Type parameters, letters written as JSON escapes,
    -- odd multipart headers. The first 16 KB of a body are read for it. A site
    -- that does take such forms lists where in encoding_ignore_prefixes:
    -- neither counts there.
    encoding_probes = false,
    encoding_ignore_prefixes = list(),
    -- Race bursts, off unless set: how many times a client may send one and the
    -- same POST, PUT, PATCH or DELETE within a fifth of a second before it
    -- counts as an attempt to win a race (behavior:race-burst, 40, hard). The
    -- same means everything is: path, query, headers (cookies too) and body;
    -- one whose body is not seen whole, or is 16 KB or longer, never counts.
    -- From 8 to 32: people clicking, clients trying again and uploads in
    -- parallel stay well below that; 10 is a reasonable setting. One burst
    -- stops no one by itself, and what a page of the site says it sent is soft
    -- evidence only. This sees a race; it does not prevent one: that takes
    -- idempotency keys and locking in the app. Where many identical requests at
    -- once are normal, list the path in race_ignore_prefixes.
    race_threshold = 0,
    race_ignore_prefixes = list(),
    -- Smuggling probes, off by default: requests that the server refused
    -- because two servers could read where they end in two ways (Content-Length
    -- beside Transfer-Encoding, two lengths, a disguised header name). nginx
    -- answers them itself; log() sees them and tells the shield. The first kind
    -- from a client is a soft signal, 20, however often it comes: a broken
    -- client is always broken the same way. Each other kind within ten minutes
    -- of it is hard, 60. Nothing changes in what is refused.
    framing_probes = false,
    -- Sweeps of AI endpoints, off unless set: a client told 404 for this many
    -- different paths of an AI surface (patterns.json's ai_paths, from ARTEX's
    -- traffic/ai_surface.go) within ten minutes scores 60, a hard signal, when
    -- they are of at least two of its kinds (an LLM API, RAG, an MCP server)
    -- and at least two of them mean nothing else. From 3 to 16; 5 is a
    -- reasonable setting. An LLM or MCP client set up with your address by
    -- mistake asks for one kind; dead links to /documents or /collections are
    -- of no kind for sure. Paths the site serves never count, nor those under
    -- enum_ignore_prefixes; those of the decoy MCP server do.
    ai_recon_threshold = 0,
    -- Lure credentials with provenance (decoys.lures, decoys.lure_tokens): each
    -- planted value -> the place it was planted. They are honeytokens too; a
    -- request presenting one also gets `lure:<place>` among its hits.
    lure_tokens = {},
    -- Serialized and bytecode artifact probes, off unless true. A 404 for a
    -- pickle, a joblib bundle or a compiled module under __pycache__/ (*.pkl,
    -- *.pickle, *.joblib, __pycache__/*.pyc) scores 60, and a 404 for a
    -- listing of /backup/, /debug/ or /static/models/ (or of a directory below
    -- one) scores 40, both hard. A site that really serves such files lists
    -- where in artifact_ignore_prefixes: 404s there never count.
    artifact_probes = false,
    artifact_ignore_prefixes = list(),
    -- Cloud-credential misuse, off unless true: for a site that is no cloud
    -- service. A request whose Authorization holds an AWS signature
    -- (AWS4-HMAC-SHA256, AWS4-ECDSA-P256-SHA256, or the older "AWS <key
    -- id>:<signature>"), that carries an X-Amz-* header, or whose Host names an
    -- S3 endpoint (s3.<domain> or <bucket>.s3.<domain>) scores 60, a hard
    -- signal, once however many of these it shows. The headers AWS sends to
    -- ordinary sites never count: CloudFront's X-Amz-Cf-*, SNS's X-Amz-Sns-*
    -- and Firehose's X-Amz-Firehose-*. A site that does take such requests says
    -- where: cloud_ignore_prefixes (paths, and what is under them) and
    -- cloud_ignore_hosts (host names, and the names under them).
    cloud_probes = false,
    cloud_ignore_prefixes = list(),
    cloud_ignore_hosts = list(),
    -- git-dumper and the like: two of /.git/ (git-dumper's listing check),
    -- /.git/HEAD, /.git/config, /.git/index and anything under /.git/objects/
    -- within this many seconds score 100, a hard signal, on the second
    -- request. 0 is off; 3600 is a reasonable setting.
    git_dumper_window = 0,
    -- With tripwire_secret: paths answered with a fake openapi.json whose
    -- service key is a token of the client's own (shield:decoy_reply()), such
    -- as /openapi.json. Fetching it scores nothing; presenting the key blocks.
    tripwire_openapi_paths = list(),
    -- With tripwire_secret: paths where the shield answers as a small MCP
    -- server, never the site: ones the site does not serve, such as /mcp. Fixed
    -- JSON: it runs no tool and opens no file. The one file it shows holds a
    -- service key, the asking client's own tripwire token, so whoever uses it
    -- is blocked (tripwire:mcp). Given to and kept from the same clients as the
    -- fake openapi.json.
    tripwire_mcp_paths = list(),
    -- Decoy surfaces (decoys.surface_reply), off unless listed: "admin" (a
    -- staff sign-in at /admin/login and a console behind it), "api" (the
    -- internal API at /api/internal that the fake openapi.json describes) and
    -- "backup" (a listing at /backup/ and the files in it). Only clients the
    -- shield is stopping see them, and only in enforce mode: a request there
    -- that would be answered 403 or 429 gets the surface's answer instead
    -- (decision.decoy, shield:decoy_reply()). They hold plain HTML, JSON, CSV
    -- and text, seeded with tripwire tokens made for that client; a credential
    -- the shield planted signs in. Needs tripwire_secret.
    decoy_surfaces = list(),
    -- Decoys that look like the site, off by default. ARTEX calls an answer a
    -- trap when its path was only seen where a browser shows nothing and it
    -- lacks the headers the site's other answers carry (traffic/deception.go).
    -- With this on, every decoy the shield answers carries them (patterns.json's
    -- site_headers, and cookies), learned from what the site behind nginx
    -- answers: 16 answers, then again an hour later; nginx puts its own headers
    -- (Server, add_header) on the decoys by itself. Request ids, nonces and
    -- cookie values are never copied: a decoy gets new ones of the same shape,
    -- and its cookies are for its own path alone, so they never reach the site.
    -- The decoy surfaces set none of the site's.
    decoy_headers = false,
    -- Callback names, off unless set: a domain of yours where nothing real
    -- lives, such as cb.example.com. The fake openapi.json and the configs
    -- among the decoy surfaces then name hosts under it, <token>.<domain>,
    -- each a tripwire token of the client they were made for. A client that
    -- later looks one up or connects to it is seen by the domain's DNS query
    -- log or by the receiver (artex-shield callbacks, in the Python package),
    -- which links it back to that client. Letters are lower-cased and
    -- trailing dots dropped. Needs tripwire_secret.
    callback_domain = "",
    -- Campaign linking, off unless set: a number of seconds. A tripwire token
    -- given to one client that comes back from another address within this
    -- long of being given puts both in one campaign, and every address in it
    -- is blocked, as long as the one that presented it. Campaigns merge when
    -- an address in one presents a token of an address in another; the older
    -- one keeps its name, c-<the address whose token first linked it>. Up to
    -- 64 addresses a campaign; one is kept until this long after its last
    -- link. Allowlisted addresses are never linked, nor is a request a page
    -- induced. Needs tripwire_secret; 86400 is a reasonable setting.
    campaign_window = 0,
    -- Sequence linking, off unless set: a number of seconds. Each client's
    -- sequence is the paths it was told do not exist, in order (those the
    -- enumeration sensor counts), and, while it is blocked in enforce mode,
    -- those it asks for. When an address is blocked, the runs of
    -- sequence_length paths in a row in its sequence are kept for this long,
    -- and so is each run its sequence ends with as it goes on while blocked.
    -- Another address told that sequence_length paths, one after another, do
    -- not exist, in the same order as one kept, is carrying on where the
    -- blocked one left off: it is blocked (sequence:continues=<the other>),
    -- and both join one campaign. Pages the site serves are never in anyone's
    -- sequence, so visitors browsing the same pages, in whatever order, are
    -- never linked. 3600 is a reasonable setting. Needs no tripwire_secret.
    sequence_window = 0,
    -- How many missing paths in a row must match, from 3 to 32: more is stricter.
    sequence_length = 6,
    -- A tamper-evident event log, off unless set: each event also carries
    -- chain (this worker's chain, 16 hex digits), seq (its place in it) and
    -- prev (the SHA-256 of the event line before it, all zeros for the first),
    -- so changing, adding or taking out a line breaks the chain from there.
    -- `artex-shield verify-log` (the Python package) checks it. With
    -- event_chain_secret, prev is an HMAC-SHA256 under that secret instead,
    -- which only its holder can make or check. Each worker has a chain of its
    -- own; with on_event, the hook gets the event and its line, to write as it
    -- is.
    event_chain = false,
    event_chain_secret = "",
}
-- Settings whose default is "none" (Lua tables cannot hold nil). on_event is
-- wiring, not behaviour: called with each event table. git_decoy_secret: an
-- inert decoy .git/ (decoys.git_decoy), off unless set; requests for /.git and
-- under it are answered from a fake repository derived from it, whatever the
-- decision (decision.decoy, shield:decoy_reply()), and its lures join
-- lure_tokens as git-config, git-repo and git-history. tripwire_secret: the
-- hidden-field tripwire (shield:tripwire_field()), off unless set, at least
-- 16 bytes; a token it sealed, found anywhere in a request, is an instant
-- block, named tripwire:<place> (form, openapi, mcp, or the decoy surface that
-- showed it), and tripwire:issued-to=<client> when it was given to another
-- client.
local OPTIONAL = {tls_header = true, soft_cap = true, client_check_secret = true, on_event = true,
    git_decoy_secret = true, tripwire_secret = true}

local NUMBERS = {"throttle_score", "block_score", "half_life", "block_ttl", "max_block_ttl", "ignored_throttle_points",
    "enum_window", "rate_window", "cadence_min_mean", "cadence_max_mean", "cadence_max_cv", "slow_enum_window",
    "slow_enum_points", "wordlist_window", "method_matrix_window",
    "param_guess_window", "opening_probe_window", "client_check_grace", "client_check_ttl", "client_check_points",
    "strike_memory", "git_dumper_window", "campaign_window", "induced_window", "sequence_window"}
local WHOLE = {"retry_after", "enum_404_threshold", "rate_limit", "cadence_samples", "max_tracks", "max_blocks",
    "v6_escalate_after", "slow_enum_budget", "wordlist_threshold", "method_matrix_threshold", "param_guess_threshold",
    "honeytoken_body_limit", "inspect_body_limit", "race_threshold", "ai_recon_threshold",
    "max_strike_memory", "induced_budget", "script_rate_limit", "event_budget", "sequence_length"}
local LEAST = {rate_limit = 1, cadence_samples = 2, enum_404_threshold = 1, max_tracks = 1, max_blocks = 1,
    max_strike_memory = 1,
    v6_escalate_after = 0, slow_enum_budget = 0, wordlist_threshold = 0, method_matrix_threshold = 0,
    param_guess_threshold = 0, induced_budget = 0, script_rate_limit = 0, event_budget = 0}

_M.DEFAULTS = DEFAULTS

local function copy(v)
    if type(v) ~= "table" then
        return v
    end
    local out = {}
    for k, x in pairs(v) do
        out[k] = copy(x)
    end
    return out
end

local function fail(message)
    error(message, 0)
end

local function check_list(c, name)
    if type(c[name]) == "string" then
        fail(name .. " must be a list, not one string")
    end
    if type(c[name]) ~= "table" then
        fail(name .. " must be a list")
    end
end

local function prefixes(v, field)
    local out, err = util.prefixes(v, field)
    if not out then
        fail(err)
    end
    return out
end

local function hosts(v, field)
    local out, err = util.hosts(v, field)
    if not out then
        fail(err)
    end
    return out
end

-- Unix seconds from a number, or an ISO 8601 time with a timezone (UTC "Z" or an offset).
local function seconds(v)
    if type(v) == "number" then
        return v
    end
    if type(v) == "string" then
        local y, mo, d, h, mi, s, zone = v:match("^%s*(%d%d%d%d)-(%d%d)-(%d%d)[Tt ](%d%d):(%d%d):?(%d*%.?%d*)%s*(.-)%s*$")
        if y and zone ~= "" then
            local offset
            if zone == "Z" or zone == "z" then
                offset = 0
            else
                local sign, oh, om = zone:match("^([+-])(%d%d):?(%d%d)$")
                if sign then
                    offset = (tonumber(oh) * 3600 + tonumber(om) * 60) * (sign == "-" and -1 or 1)
                end
            end
            if offset then
                -- days from the civil date (proleptic Gregorian), then seconds
                y, mo, d = tonumber(y), tonumber(mo), tonumber(d)
                local yy = mo <= 2 and y - 1 or y
                local era = floor(yy / 400)
                local yoe = yy - era * 400
                local doy = floor((153 * (mo + (mo > 2 and -3 or 9)) + 2) / 5) + d - 1
                local doe = yoe * 365 + floor(yoe / 4) - floor(yoe / 100) + doy
                local days = era * 146097 + doe - 719468
                return days * 86400 + tonumber(h) * 3600 + tonumber(mi) * 60 + (tonumber(s) or 0) - offset
            end
        end
    end
    fail("engagement times must be Unix seconds or an ISO time with a timezone")
end

local function is_null(v)
    return v == nil or v == ngx.null
end

-- A complete, checked config. Raises an error on anything the reference refuses.
function _M.make(options)
    options = options or {}
    local unknown = {}
    for k in pairs(options) do
        if DEFAULTS[k] == nil and not OPTIONAL[k] then
            unknown[#unknown + 1] = tostring(k)
        end
    end
    if unknown[1] then
        table.sort(unknown)
        fail("unknown settings: " .. table.concat(unknown, ", "))
    end
    local c = copy(DEFAULTS)
    for k, v in pairs(options) do
        if is_null(v) then
            c[k] = DEFAULTS[k] ~= nil and copy(DEFAULTS[k]) or nil
        else
            c[k] = k == "on_event" and v or copy(v)
        end
    end
    for _, k in ipairs(NUMBERS) do
        if type(c[k]) ~= "number" then
            fail(k .. " must be a number")
        end
    end
    for _, k in ipairs(WHOLE) do
        if type(c[k]) ~= "number" or floor(c[k]) ~= c[k] then
            fail(k .. " must be a whole number")
        end
    end
    if c.mode ~= "monitor" and c.mode ~= "enforce" then
        fail("mode must be 'monitor' or 'enforce'")
    end
    for name, least in pairs(LEAST) do
        if c[name] < least then
            fail(name .. " must be at least " .. least)
        end
    end
    if c.v6_escalate_after == 1 then
        fail("v6_escalate_after must be 0 (off) or at least 2")
    end
    if c.method_matrix_threshold == 1 then
        fail("method_matrix_threshold must be 0 (off) or at least 2")
    end
    if c.param_guess_threshold == 1 or c.param_guess_threshold > 64 then
        fail("param_guess_threshold must be 0 (off) or from 2 to 64")
    end
    if not (c.opening_probe_window >= 0) then
        fail("opening_probe_window must be 0 (off) or positive")
    end
    if not (c.git_dumper_window >= 0) then
        fail("git_dumper_window must be 0 (off) or positive")
    end
    if not (c.campaign_window >= 0) then
        fail("campaign_window must be 0 (off) or positive")
    end
    if not (c.sequence_window >= 0) then
        fail("sequence_window must be 0 (off) or positive")
    end
    if not (c.sequence_length >= 3 and c.sequence_length <= 32) then
        fail("sequence_length must be from 3 to 32")
    end
    if not (c.strike_memory >= 0) then
        fail("strike_memory must be 0 or more")
    end
    for _, name in ipairs({"half_life", "rate_window", "enum_window", "slow_enum_window", "block_ttl",
            "wordlist_window", "method_matrix_window", "param_guess_window", "induced_window"}) do
        if not (c[name] > 0) then
            fail(name .. " must be positive")
        end
    end
    c.exempt_paths = prefixes(c.exempt_paths, "exempt_paths")
    c.enum_ignore_prefixes = prefixes(c.enum_ignore_prefixes, "enum_ignore_prefixes")
    c.artifact_ignore_prefixes = prefixes(c.artifact_ignore_prefixes, "artifact_ignore_prefixes")
    c.cloud_ignore_prefixes = prefixes(c.cloud_ignore_prefixes, "cloud_ignore_prefixes")
    c.encoding_ignore_prefixes = prefixes(c.encoding_ignore_prefixes, "encoding_ignore_prefixes")
    c.race_ignore_prefixes = prefixes(c.race_ignore_prefixes, "race_ignore_prefixes")
    if c.race_threshold ~= 0 and (c.race_threshold < 8 or c.race_threshold > 32) then
        fail("race_threshold must be 0 (off) or from 8 to 32: fewer can be a person clicking or a client trying again")
    end
    if c.ai_recon_threshold ~= 0 and (c.ai_recon_threshold < 3 or c.ai_recon_threshold > 16) then
        fail("ai_recon_threshold must be 0 (off) or from 3 to 16: fewer can be a client set up with the wrong address")
    end
    c.cloud_ignore_hosts = hosts(c.cloud_ignore_hosts, "cloud_ignore_hosts")
    local lures = c.lure_tokens
    if type(lures) ~= "table" then
        fail("lure_tokens must map each planted value to its place (decoys.lure_tokens(decoys.lures(...)))")
    end
    local lure_map, lure_list = {}, {}
    for token, place in pairs(lures) do
        if type(token) ~= "string" then                 -- a list, not a map
            fail("lure_tokens must map each planted value to its place (decoys.lure_tokens(decoys.lures(...)))")
        end
        if not decoys.lure_name(place) then
            fail("lure place " .. tostring(place) .. ": lower-case letters, digits and hyphens, up to 32")
        end
        lure_map[token] = place
        lure_list[#lure_list + 1] = token
    end
    local git = c.git_decoy_secret
    if git ~= nil and type(git) ~= "string" then
        fail("git_decoy_secret must be a string")
    end
    if git and git ~= "" then                           -- the decoy repository's lures, unless the same value is given
        for token, place in pairs(decoys.lure_tokens(decoys.lures(git, decoys.GIT_DECOY_PLACES))) do
            if lure_map[token] == nil then
                lure_map[token] = place
                lure_list[#lure_list + 1] = token
            end
        end
    end
    table.sort(lure_list)
    c.lure_tokens = lure_map
    local wire = c.tripwire_secret
    if wire ~= nil and type(wire) ~= "string" then
        fail("tripwire_secret must be a string")
    end
    if wire and wire ~= "" and #wire < 16 then
        fail("tripwire_secret must be at least 16 bytes: tokens sealed with a short one could be forged")
    end
    c.tripwire_openapi_paths = prefixes(c.tripwire_openapi_paths, "tripwire_openapi_paths")
    if c.tripwire_openapi_paths[1] and (wire == nil or wire == "") then
        fail("tripwire_openapi_paths needs tripwire_secret")
    end
    c.tripwire_mcp_paths = prefixes(c.tripwire_mcp_paths, "tripwire_mcp_paths")
    if c.tripwire_mcp_paths[1] and (wire == nil or wire == "") then
        fail("tripwire_mcp_paths needs tripwire_secret")
    end
    local surfaces = c.decoy_surfaces
    if type(surfaces) == "string" then
        fail("decoy_surfaces must be a list of names (admin, api, backup), not one string")
    end
    if type(surfaces) ~= "table" then
        fail("decoy_surfaces must be a list of names (admin, api, backup)")
    end
    local known = {}
    for _, name in ipairs(decoys.SURFACES) do
        known[name] = true
    end
    for _, name in ipairs(surfaces) do
        if not known[name] then
            fail("decoy_surfaces: " .. (type(name) == "string" and "'" .. name .. "'" or tostring(name))
                .. " is not one of " .. table.concat(decoys.SURFACES, ", "))
        end
    end
    if surfaces[1] ~= nil and (wire == nil or wire == "") then
        fail("decoy_surfaces needs tripwire_secret: the credentials they hand out are tripwire tokens")
    end
    local domain, why = decoys.callback_domain(c.callback_domain)
    if not domain then
        fail(why)
    end
    c.callback_domain = domain
    if domain ~= "" and (wire == nil or wire == "") then
        fail("callback_domain needs tripwire_secret: the names it makes hold tripwire tokens")
    end
    if c.campaign_window ~= 0 and (wire == nil or wire == "") then
        fail("campaign_window needs tripwire_secret: campaigns are linked by tripwire tokens")
    end
    if type(c.event_chain_secret) ~= "string" then
        fail("event_chain_secret must be a string")
    end
    if c.event_chain_secret ~= "" and c.event_chain ~= true then
        fail("event_chain_secret needs event_chain")
    end
    local tokens = c.honeytokens
    if type(tokens) == "string" then
        fail("honeytokens must be a list of values (or make_honeytokens(...)), not one string")
    end
    if type(tokens) ~= "table" then
        fail("honeytokens must be a list of values")
    end
    if tokens.api_keys then
        tokens = decoys.watched(tokens)                -- straight from decoys.honeytokens()
    end
    local seen, unique = {}, {}
    for _, t in ipairs(tokens) do
        t = tostring(t)
        if not seen[t] then
            seen[t] = true
            unique[#unique + 1] = t
        end
    end
    for _, t in ipairs(lure_list) do                    -- lure values are honeytokens too
        if not seen[t] then
            seen[t] = true
            unique[#unique + 1] = t
        end
    end
    for _, t in ipairs(unique) do
        if py.length(t) < 12 or py.has_space(t) then
            fail("honeytoken " .. py.slice(t, 4) .. "... must be at least 12 characters with no whitespace: "
                .. "anything shorter could turn up in ordinary requests")
        end
    end
    c.honeytokens = unique
    if c.honeytoken_body_limit < 0 then
        fail("honeytoken_body_limit must not be negative")
    end
    if c.inspect_body_limit < 1 then
        fail("inspect_body_limit must be at least 1")
    end
    c.body_exempt_paths = prefixes(c.body_exempt_paths, "body_exempt_paths")
    check_list(c, "body_exempt_fields")
    for _, name in ipairs(c.body_exempt_fields) do
        if type(name) ~= "string" or not find(name, "%S") then
            fail("body_exempt_fields: each must be a field's name")
        end
    end
    c.client_check_api_prefixes = prefixes(c.client_check_api_prefixes, "client_check_api_prefixes")
    prefixes({c.client_check_path}, "client_check_path")
    if type(c.client_check_cookie) ~= "string" or not find(c.client_check_cookie, "^[A-Za-z0-9_-]+$")
        or #c.client_check_cookie > 64 then
        fail("client_check_cookie must be 1 to 64 letters, digits, - or _")
    end
    for _, name in ipairs({"client_check_ttl", "client_check_points"}) do
        if not (c[name] > 0) then
            fail(name .. " must be positive")
        end
    end
    if c.client_check_grace < 0 then
        fail("client_check_grace must not be negative")
    end
    if not (c.throttle_score > 0 and c.throttle_score <= c.block_score) then
        fail("need 0 < throttle_score <= block_score")
    end
    if c.soft_cap == nil then
        c.soft_cap = 0.8 * c.throttle_score
    elseif type(c.soft_cap) ~= "number" then
        fail("soft_cap must be a number")
    end
    if not (c.soft_cap >= 0 and c.soft_cap < c.throttle_score) then
        fail("need 0 <= soft_cap < throttle_score")
    end
    for _, name in ipairs({"trusted_proxies", "allow_cidrs", "canary_paths", "debug_build_paths", "archive_paths",
                           "tls_denylist", "enum_ignore_extensions"}) do
        check_list(c, name)
    end
    prefixes(c.archive_paths, "archive_paths")       -- checked as paths; matched as they are
    for _, name in ipairs({"trusted_proxies", "allow_cidrs"}) do
        local _, err = ip.networks(c[name])
        if err then
            fail(name .. ": " .. err)
        end
    end
    check_list(c, "engagements")
    local engagements = {}
    for k, e in ipairs(c.engagements) do
        if type(e) ~= "table" or is_null(e.reference) or is_null(e.cidrs) or is_null(e.start) or is_null(e["end"]) then
            fail("an engagement needs reference, cidrs, start and end")
        end
        local cidrs = type(e.cidrs) == "table" and e.cidrs or {e.cidrs}
        local nets, err = ip.networks(cidrs)
        if not nets then
            fail("engagement " .. tostring(e.reference) .. ": " .. err)
        end
        engagements[k] = {reference = tostring(e.reference), cidrs = cidrs, nets = nets, start = seconds(e.start),
            ["end"] = seconds(e["end"])}
    end
    c.engagements = engagements
    for _, name in ipairs({"score_induced", "client_check", "artifact_probes", "cloud_probes", "event_chain",
            "inspect_body", "encoding_probes", "framing_probes", "decoy_headers"}) do
        c[name] = c[name] == true
    end
    if c.tls_header ~= nil and type(c.tls_header) ~= "string" then
        fail("tls_header must be a header name")
    end
    if c.client_check_secret ~= nil and type(c.client_check_secret) ~= "string" then
        fail("client_check_secret must be a string")
    end
    if c.on_event ~= nil and type(c.on_event) ~= "function" then
        fail("on_event must be a function")
    end
    return c
end

return _M
