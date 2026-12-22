-- The shield's settings from environment variables, named as for
-- artex-shield-proxy. nginx.conf passes them in with `env` lines; the resty
-- command that prints the decoys reads the same ones.
--
--   ARTEX_SHIELD_MODE               monitor (default) or enforce
--   ARTEX_SHIELD_TRUSTED_PROXIES    your load balancer or CDN, CIDRs separated by commas or spaces
--   ARTEX_SHIELD_CANARY_SECRET      a long random string you keep: decides the canary paths
--   ARTEX_SHIELD_HONEYTOKEN_SECRET  another one: decides the fake credentials
--   ARTEX_SHIELD_LURE_SECRET        another, to turn on lure credentials (one set per place planted)
--   ARTEX_SHIELD_GIT_DUMPER_WINDOW  seconds (3600 is reasonable): two of the .git/ files a dumper fetches
--                                   first, within it, are a hard signal; unset or 0: off
--   ARTEX_SHIELD_GIT_DECOY_SECRET   another secret, to answer /.git/ with an inert decoy repository
--                                   holding lure credentials of its own (off unless set)
--   ARTEX_SHIELD_ARTIFACT_PROBES    1 to make a 404 for *.pkl, *.pickle, *.joblib or __pycache__/*.pyc, or for a
--                                   listing of /backup/, /debug/ or /static/models/, a hard signal
--   ARTEX_SHIELD_ARTIFACT_IGNORE_PREFIXES  where the site really serves such files, paths separated by commas
--                                   or spaces: its 404s there never count
--   ARTEX_SHIELD_ARCHIVE_PATHS      paths a web archive captured and the site no longer has or links to,
--                                   separated by commas or spaces (artex-shield archive-tripwire makes one
--                                   and says how): a request for one is a hard signal. Unset: off
--   ARTEX_SHIELD_INSPECT_BODY       1 to look for attack payloads in form, multipart and JSON bodies: hard
--   ARTEX_SHIELD_INSPECT_BODY_LIMIT how many bytes of the start of a body (16384)
--   ARTEX_SHIELD_BODY_EXEMPT_PATHS  where people write code or HTML on purpose, paths separated by commas or
--                                   spaces
--   ARTEX_SHIELD_BODY_EXEMPT_FIELDS and fields: the whole name, or any part between dots and brackets
--   ARTEX_SHIELD_ENCODING_PROBES    1 to make a form declared as IBM037, IBM500 or UTF-16, or one request sent in
--                                   three encodings by one client within ten minutes, a hard signal
--   ARTEX_SHIELD_ENCODING_IGNORE_PREFIXES  where the site really takes such forms, paths separated by commas or
--                                   spaces: neither counts there
--   ARTEX_SHIELD_RACE_THRESHOLD     how many copies of one POST, PUT, PATCH or DELETE from one client within a fifth
--                                   of a second count as a race, from 8 to 32 (10): hard. Unset: off
--   ARTEX_SHIELD_RACE_IGNORE_PREFIXES  where many identical requests at once are normal, paths separated by commas
--                                   or spaces
--   ARTEX_SHIELD_FRAMING_PROBES     1 to score a client whose requests nginx refuses for ambiguous framing (both a
--                                   Content-Length and a Transfer-Encoding, say) in more than one way within ten
--                                   minutes: hard. One way, however often: soft
--   ARTEX_SHIELD_AI_RECON_THRESHOLD how many different chat, RAG and MCP paths the site does not have, of two kinds or
--                                   more, asked for by one client within ten minutes are a sweep, from 3 to 16 (5):
--                                   hard. Unset: off
--   ARTEX_SHIELD_CLOUD_PROBES       1 to make a request signed for AWS (Authorization: AWS4-HMAC-SHA256), carrying
--                                   an X-Amz-* header, or whose Host names an S3 endpoint (s3.<domain>,
--                                   <bucket>.s3.<domain>) a hard signal; CloudFront's, SNS's and Firehose's own
--                                   headers never count
--   ARTEX_SHIELD_CLOUD_IGNORE_PREFIXES  where the site really takes such requests, paths separated by commas or
--                                   spaces
--   ARTEX_SHIELD_CLOUD_IGNORE_HOSTS host names that really take them, with the names under them, separated by
--                                   commas or spaces; list the site's own if it starts with s3. or holds .s3.
--   ARTEX_SHIELD_TRIPWIRE_SECRET    another secret, to turn on the hidden-field tripwire: each request the site
--                                   gets carries the client's own hidden field in X-Artex-Tripwire-Field
--   ARTEX_SHIELD_TRIPWIRE_OPENAPI_PATHS  where the edge answers with the fake openapi.json, paths separated by
--                                   commas or spaces (/openapi.json); needs ARTEX_SHIELD_TRIPWIRE_SECRET
--   ARTEX_SHIELD_TRIPWIRE_MCP_PATHS where the edge answers as a small fake MCP server, fixed JSON with a key of the
--                                   client's own in the one file it shows, paths separated by commas or spaces
--                                   (/mcp); needs ARTEX_SHIELD_TRIPWIRE_SECRET
--   ARTEX_SHIELD_DECOY_SURFACES     decoy surfaces, separated by commas or spaces (admin, api, backup): in
--                                   enforce mode, a client the edge is stopping that asks for /admin,
--                                   /api/internal or /backup gets a fake console, API or backup listing instead
--                                   of the 403; needs ARTEX_SHIELD_TRIPWIRE_SECRET
--   ARTEX_SHIELD_DECOY_HEADERS      1 to send every decoy with the headers the site behind nginx sends with its pages
--                                   (X-Powered-By, a request id, a content policy, cookies), so none stands out.
--                                   Ids, nonces and cookies are made up, never a visitor's
--   ARTEX_SHIELD_CALLBACK_DOMAIN    a domain of yours where nothing real lives (cb.example.com): the fake
--                                   openapi.json, the fake MCP server's file and the decoy configs then name
--                                   hosts under it, one per client; needs ARTEX_SHIELD_TRIPWIRE_SECRET. See "Callback names" in the
--                                   main README for the receiver and the DNS log
--   ARTEX_SHIELD_CAMPAIGN_WINDOW    seconds (86400 is reasonable): a tripwire token given to one client that
--                                   comes back from another address within it links the two into one
--                                   campaign, and every address in it is blocked; needs
--                                   ARTEX_SHIELD_TRIPWIRE_SECRET. Unset or 0: off
--   ARTEX_SHIELD_SEQUENCE_WINDOW    seconds (3600 is reasonable): an address told ARTEX_SHIELD_SEQUENCE_LENGTH
--                                   (default 6) missing paths in a row, in the same order as one blocked
--                                   within it asked for them, is carrying on its run: it is blocked, and the
--                                   two are linked in one campaign. Unset or 0: off
--   ARTEX_SHIELD_SEQUENCE_LENGTH    how many in a row, from 3 to 32 (more is stricter)
--   ARTEX_SHIELD_EVENT_CHAIN        1 for a tamper-evident log: each event line carries the hash of the one
--                                   before it in its worker's chain (artex-shield verify-log checks them)
--   ARTEX_SHIELD_EVENT_CHAIN_SECRET with ARTEX_SHIELD_EVENT_CHAIN: an HMAC under this secret instead of a hash
--   ARTEX_SHIELD_CLIENT_CHECK       1 to turn on the client check
--   ARTEX_SHIELD_ADMIN_TOKEN        16 characters or more: the admin location then asks for it

local _M = {}

local function list(value)
    local out = {}
    for item in (value or ""):gmatch("[^,%s]+") do
        out[#out + 1] = item
    end
    return out
end

local function set(name)
    local value = os.getenv(name)
    return value and value ~= "" and value or nil
end

local function on(name)
    local value = set(name)
    return value == "1" or value == "true" or value == "yes"
end

function _M.from_env()
    local settings = {
        mode = set("ARTEX_SHIELD_MODE") or "monitor",
        trusted_proxies = list(os.getenv("ARTEX_SHIELD_TRUSTED_PROXIES")),
        canary_secret = set("ARTEX_SHIELD_CANARY_SECRET"),
        honeytoken_secret = set("ARTEX_SHIELD_HONEYTOKEN_SECRET"),
        lure_secret = set("ARTEX_SHIELD_LURE_SECRET"),
        git_decoy_secret = set("ARTEX_SHIELD_GIT_DECOY_SECRET"),
        artifact_probes = on("ARTEX_SHIELD_ARTIFACT_PROBES"),
        artifact_ignore_prefixes = list(os.getenv("ARTEX_SHIELD_ARTIFACT_IGNORE_PREFIXES")),
        archive_paths = list(os.getenv("ARTEX_SHIELD_ARCHIVE_PATHS")),
        inspect_body = on("ARTEX_SHIELD_INSPECT_BODY"),
        body_exempt_paths = list(os.getenv("ARTEX_SHIELD_BODY_EXEMPT_PATHS")),
        body_exempt_fields = list(os.getenv("ARTEX_SHIELD_BODY_EXEMPT_FIELDS")),
        encoding_probes = on("ARTEX_SHIELD_ENCODING_PROBES"),
        encoding_ignore_prefixes = list(os.getenv("ARTEX_SHIELD_ENCODING_IGNORE_PREFIXES")),
        race_ignore_prefixes = list(os.getenv("ARTEX_SHIELD_RACE_IGNORE_PREFIXES")),
        framing_probes = on("ARTEX_SHIELD_FRAMING_PROBES"),
        cloud_probes = on("ARTEX_SHIELD_CLOUD_PROBES"),
        cloud_ignore_prefixes = list(os.getenv("ARTEX_SHIELD_CLOUD_IGNORE_PREFIXES")),
        cloud_ignore_hosts = list(os.getenv("ARTEX_SHIELD_CLOUD_IGNORE_HOSTS")),
        tripwire_secret = set("ARTEX_SHIELD_TRIPWIRE_SECRET"),
        tripwire_openapi_paths = list(os.getenv("ARTEX_SHIELD_TRIPWIRE_OPENAPI_PATHS")),
        tripwire_mcp_paths = list(os.getenv("ARTEX_SHIELD_TRIPWIRE_MCP_PATHS")),
        decoy_surfaces = list(os.getenv("ARTEX_SHIELD_DECOY_SURFACES")),
        decoy_headers = on("ARTEX_SHIELD_DECOY_HEADERS"),
        callback_domain = set("ARTEX_SHIELD_CALLBACK_DOMAIN"),
        admin_token = set("ARTEX_SHIELD_ADMIN_TOKEN"),
    }
    local window = set("ARTEX_SHIELD_GIT_DUMPER_WINDOW")
    if window then
        settings.git_dumper_window = tonumber(window) or error("ARTEX_SHIELD_GIT_DUMPER_WINDOW: seconds, not " .. window, 0)
    end
    local races = set("ARTEX_SHIELD_RACE_THRESHOLD")
    if races then
        settings.race_threshold = tonumber(races)
            or error("ARTEX_SHIELD_RACE_THRESHOLD: a number of copies, not " .. races, 0)
    end
    local ai = set("ARTEX_SHIELD_AI_RECON_THRESHOLD")
    if ai then
        settings.ai_recon_threshold = tonumber(ai)
            or error("ARTEX_SHIELD_AI_RECON_THRESHOLD: a number of paths, not " .. ai, 0)
    end
    local body_limit = set("ARTEX_SHIELD_INSPECT_BODY_LIMIT")
    if body_limit then
        settings.inspect_body_limit = tonumber(body_limit)
            or error("ARTEX_SHIELD_INSPECT_BODY_LIMIT: bytes, not " .. body_limit, 0)
    end
    local campaigns = set("ARTEX_SHIELD_CAMPAIGN_WINDOW")
    if campaigns then
        settings.campaign_window = tonumber(campaigns)
            or error("ARTEX_SHIELD_CAMPAIGN_WINDOW: seconds, not " .. campaigns, 0)
    end
    local sequences = set("ARTEX_SHIELD_SEQUENCE_WINDOW")
    if sequences then
        settings.sequence_window = tonumber(sequences)
            or error("ARTEX_SHIELD_SEQUENCE_WINDOW: seconds, not " .. sequences, 0)
    end
    local length = set("ARTEX_SHIELD_SEQUENCE_LENGTH")
    if length then
        settings.sequence_length = tonumber(length)
            or error("ARTEX_SHIELD_SEQUENCE_LENGTH: a number, not " .. length, 0)
    end
    if on("ARTEX_SHIELD_EVENT_CHAIN") then
        settings.event_chain = true
        settings.event_chain_secret = set("ARTEX_SHIELD_EVENT_CHAIN_SECRET") or ""
    end
    if on("ARTEX_SHIELD_CLIENT_CHECK") then
        settings.client_check = true
    end
    return settings
end

return _M
