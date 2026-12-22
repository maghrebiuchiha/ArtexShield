# artex-shield decision spec

What every implementation (Python, the proxy, Node, PHP, OpenResty) must do with a request, and the format of `vectors.json`, the cases each one is checked against. The Python package in `src/artex_shield/` is the reference: where this text and the vectors disagree, the vectors win, and the disagreement is a bug in this text.

## Test vectors

`vectors.json` is exported from the Python test suite by `spec/export_vectors.py`: every decision the detection tests make (`test_shield.py`, `test_client_check.py`, `test_honeytokens.py`, `test_git_decoy.py`, `test_tripwire.py`, `test_cloud.py`, `test_decoy_surfaces.py`, `test_callbacks.py`, `test_campaigns.py`, `test_body.py`, `test_encoding.py`, `test_race.py`, `test_framing.py`, `test_ai.py`, `test_decoy_headers.py`), recorded as it happened, with the answer of a decoy surface, the fake openapi.json or the decoy MCP server when the test asked for one. Only the tests of Python-specific plumbing are left out (adapters, block file, locking, timing). `tests/test_vectors.py` replays them against the Python shield, `tests/test_proxy.py` sends every request in them through `artex-shield-proxy` over HTTP, `ports/node/test/vectors.test.js` replays them against the Node port, `ports/php/tests/vectors.php` against the PHP port (with its state kept in memory, in files, or in the object cache), `ports/openresty/tests/vectors.lua` against the OpenResty port (with its state in shared dicts), and `ports/openresty/tests/edge.py` sends every request in them through OpenResty over HTTP.

Each of these reads `vectors.json` (and `patterns.json`) from another directory when `ARTEX_SPEC` names one, so a set of cases made elsewhere, such as random ones with the reference's decisions as their expectations, can be run through every port. The HTTP runners skip cases with their own `trusted_proxies`, since they need to be the proxy the shield trusts.

```json
{"version": 2, "t0": 1800000000.0,
 "client_check_script": "(function () { ... PATH ... })();",
 "canaries":      [{"secret": "s", "count": 5, "paths": ["/api/v1/internal/audit-...", ...]}],
 "honeytokens":   [{"secret": "s", "count": 5, "api_keys": [...], "users": [...], "passwords": [...]}],
 "debug_builds":  [{"secret": "s", "path": "/downloads/agent-...zip", "robots": "...", "html": "<!-- ... -->", "js": "var ..."}],
 "lures":         [{"secret": "s", "places": ["html-comment", ...], "lures": {"html-comment": {"api_key": "...", "user": "...", "password": "..."}, ...},
                    "tokens": {"api_live_...": "html-comment", ...}, "html": "<!-- ... -->", "js": "var ...", "robots": "# ...", "config": "# ..."}],
 "git_decoys":    [{"secret": "s", "files": {"HEAD": "<base64>", "objects/06/a6eb...": "<base64>", ...}, "lures": {"git-config": {...}, ...},
                    "tokens": {"api_live_...": "git-config", ...}}],
 "git_decoy_replies": {"secret": "site-secret", "replies": [{"method": "GET", "path": "/.git/HEAD", "status": 200, "headers": [[...]], "body_base64": "..."}],
                       "replies_off": [...]},
 "tripwires":     {"tokens": [{"secret": "s", "place": "form", "ip": "203.0.113.70", "when": 1800000000.0, "token": "cf52..."}],
                   "reads": [{"secret": "s", "token": "cf52...", "expect": {"place": "form", "client": "203.0.113.70", "issued": 1800000000}}],
                   "token": "cf52...", "fields": [{"name": "__state", "field": "<input ...>"}, {"name": "a b", "error": true}], "openapi": "{...}",
                   "openapi_callback": {"domain": "cb.example.net", "openapi": "{...}"},
                   "shield": {"config": {...}, "at": 12.5, "fields": [{"ip": "203.0.113.70", "field": "<input ...>"}],
                              "replies": [{"method": "GET", "path": "/openapi.json", "ip": "203.0.113.70", "status": 200, "headers": [[...]], "body": "..."}]}},
 "callback_domains": [{"given": "CB.Example.NET.", "domain": "cb.example.net"}, {"given": "localhost", "error": true}],
 "mcp_replies":   [{"method": "POST", "body_base64": "...", "token": "0123...", "callback_domain": "", "status": 200, "headers": [[...]], "body": "{...}"}],
 "decoy_headers": {"masks": [{"value": "0f-Zz", "mask": "9a-Aa"}], "samples": [{"headers": [["Server", "nginx"]], "sample": [["Server", "nginx"]]}],
                   "worn": [{"samples": [[...]], "common": [[...]], "headers": [[...]], "seed": "00ff", "path": "/mcp", "expect": [[...]]}]},
 "event_chain":   {"zero": "000...0", "links": [{"text": "{}", "secret": "", "link": "44136f..."}],
                   "chain": {"id": "0123456789abcdef", "secret": "chain-key", "lines": ["{...,\"chain\":\"0123456789abcdef\",\"seq\":0,\"prev\":\"000...0\"}", ...]}},
 "client_ip":     [{"trusted_proxies": [...], "remote": "10.0.0.2", "forwarded_for": "203.0.113.7:44321", "expect": "203.0.113.7"}],
 "client_check_routes": [{"config": {"client_check": true}, "path": "/_artex/check.js", "expect": "script"}],
 "config_errors": [{"config": {"exempt_paths": ["/"]}, "error": "..."}],
 "cases":         [{"id": "Behaviour/test_payloads#3", "config": {"mode": "enforce"}, "steps": [...]}]}
```

A case starts a fresh shield with the default config (below) overridden by `config`, and a clock reading `t0`. Engagement `start` and `end` are seconds after `t0`. Its steps run in order; each sets the clock to `t0 + at` first.

| Step | Do | Check |
| --- | --- | --- |
| `{"at", "request": {ip, method, path, query?, headers?, body?, body_base64?}, "expect"}` | decide on the request (`ip` is the client address, already resolved). `body` is UTF-8 text, `body_base64` any other bytes; only honeytokens and tripwire tokens read it | `action` equal; `hits` equal as a set (the file lists them sorted); `score` within 1e-6; `retry_after` equal when given; the decision's `method` equal to `method` when given, else to the request's method upper-cased; the decision's `decoy` equal to `decoy` when given, else empty; with `reply` (`{status, headers, body}`), what `decoy_reply` answers for that request, asked with its method, path, the decision's `ip`, query, headers and body: status equal, headers equal in order as `[name, value]` pairs, body equal as UTF-8 text (see "Decoy surfaces") |
| `{"at", "observe": {ip, path, status, induced?, content_type?, method?}}` | feed back the status (and `Content-Type`) the app answered with, for a request with this decision `method` | nothing |
| `{"at", "client_check": {ip, query, headers?, secure?}, "expect": {status, headers}}` | answer the client check endpoint (see "Client check") | `status` equal; `headers` equal, in order, as `[name, value]` pairs |
| `{"at", "unblock": ip, "expect": bool}` | lift the block on `ip` (and any wider IPv6 block over it), and forget its score and strikes | whether one was lifted |
| `{"at", "expect_blocklist": [...]}` | list active blocks | the networks, sorted |
| `{"repeat": n, "at", "dt": [...], "i_from", "steps": [...], "expect": [...]}` | run `steps` `n` times; see below | as below |

A repeat block's iteration *k* (from 0) runs every template in `steps`, in order, with each `{i}` in a string replaced by `i_from + k`. The very first step runs at `t0 + at`. Every later step runs at the instant of the step before it **plus** `dt[j]`, where `j` is its place in the template (so `dt[0]` is the time from one iteration's last step to the next iteration's first). Accumulate in IEEE double precision, step by step; never compute an instant as `at + k * dt`. The tests moved their clock that way, and the result differs in the last bits. `expect` is a list of runs, `{"times": m, "each": [...], "last": [...]}`, one entry per template step (`null` for an observe):

- `each`: `action` and `hits` for each of the first `m - 1` iterations;
- `last`: the full decision for the run's final iteration.

`config_errors` must be refused at start-up, and `client_ip` is the address-resolution function on its own. `client_check_routes` says which paths are the client check's endpoints under a config (see "Client check"). `canaries`, `honeytokens`, `debug_builds`, `lures` and `git_decoys` are the derivations below, which a port that takes a secret in its settings must reproduce exactly; `debug_builds` and `lures` (for the four standard places) also give the exact text each planting helper makes, and `git_decoys` every file of the decoy repository, byte for byte, in base64. `git_decoy_replies` gives what `decoy_reply` answers, with `git_decoy_secret` set to `secret` (`replies`) and unset (`replies_off`): status, headers in order, and body. A case's `honeytokens` leaves out the values of its `lure_tokens`, and its `lure_tokens` the ones `git_decoy_secret` adds: the port adds them itself, as below. `tripwires` checks the tripwire (see "Tripwire"): the token `tripwire_token` makes for each secret, place, address and time (`tokens`); what `read_tripwire` reads back from each token in `reads` with its secret (`expect`, `null` for a token it refuses); for one token (`token`), the field under each name (`fields`, `error` for a name refused), the fake openapi.json (`openapi`), and the fake openapi.json with a callback domain (`openapi_callback`: `domain` and `openapi`); and, for a shield with `config` at `t0 + at`, the field it makes for each address (`shield.fields`) and what `decoy_reply` answers (`shield.replies`). `callback_domains` gives what `callback_domain` makes of each `given` value, or `error` where it refuses it (see "Callback names"). `mcp_replies` gives what the decoy MCP server answers to each method and body, with that token and callback domain (see "Decoy MCP server"). `decoy_headers` gives the pieces of "Decoy headers": the shape of each value, what is kept of each answer, and what some samples have in common and make of a decoy's headers, with a seed (in hex) and a path. `event_chain` gives the links of a few event lines, and three lines of one chain (see "Event chain"). `client_check_script` is the check script, with the word `PATH` standing for the check path written as a JSON string. `pattern_probes` gives, for every pattern in `patterns.json`, whether it matches each of a list of short texts chosen where regex dialects disagree: one `0` or `1` per text, in order.

Header names are case-insensitive. `query` is the raw query string, without the `?`.

## Configuration

Only the keys that change decisions. `soft_cap` defaults to 80% of `throttle_score`.

| Key | Default | Key | Default |
| --- | --- | --- | --- |
| `mode` | `"monitor"` | `enum_404_threshold` / `enum_window` | 15 / 60 s |
| `throttle_score` / `block_score` | 50 / 100 | `enum_ignore_prefixes` | `[]` |
| `half_life` | 600 s | `enum_ignore_extensions` | js mjs css map png jpg jpeg gif svg webp avif ico woff woff2 ttf otf eot mp3 mp4 webm |
| `block_ttl` / `max_block_ttl` / `strike_memory` | 3600 / 86400 / 604800 s | `slow_enum_budget` / `slow_enum_window` / `slow_enum_points` | 60 / 3600 s / 10 |
| `wordlist_threshold` / `wordlist_window` | 8 (0: off) / 600 s | `method_matrix_threshold` / `method_matrix_window` | 4 (0: off; 1 refused) / 300 s |
| `param_guess_threshold` / `param_guess_window` | 12 (0: off; 1 and over 64 refused) / 600 s | `opening_probe_window` | 10 s (0: off) |
| `retry_after` | 120 s | `rate_limit` / `rate_window` | 240 / 60 s |
| `script_rate_limit` | 960 (0: counted with the rest) | `induced_budget` / `induced_window` | 60 (0: off) / 600 s |
| `event_budget` | 100 (0: no limit) | `inspect_body` | false (see "Body inspection") |
| `inspect_body_limit` | 16384 bytes (at least 1) | `body_exempt_paths`, `body_exempt_fields` | `[]` (paths, refused as `exempt_paths` entries are; names, refused when blank) |
| `ignored_throttle_points` | 5 | `cadence_samples` | 30 |
| `soft_cap` | 0.8 × `throttle_score` | `cadence_min_mean` / `cadence_max_mean` / `cadence_max_cv` | 0.15 s / 2.0 s / 0.35 |
| `trusted_proxies`, `allow_cidrs` | `[]` (CIDRs) | `tls_header`, `tls_denylist` | none |
| `exempt_paths`, `canary_paths`, `debug_build_paths` | `[]` | `score_induced` | false |
| `archive_paths` | `[]` (paths, refused as `exempt_paths` entries are; matched as given, normalised) | | |
| `engagements` | `[]` | `v6_escalate_after` | 0 (off; 1 refused) |
| `honeytokens` | `[]` (each at least 12 characters, no whitespace) | `honeytoken_body_limit` | 65536 bytes |
| `lure_tokens` | `{}` (planted value → place; see "Honeytokens") | `git_dumper_window` | 0 s (off) |
| `git_decoy_secret` | none (off; `""` is off too; see "Decoy repository") | `artifact_probes` | false |
| `artifact_ignore_prefixes` | `[]` (see "After the app answers") | `tripwire_secret` | none (off; `""` is off too; at least 16 bytes; see "Tripwire") |
| `tripwire_openapi_paths` | `[]` (paths, refused without `tripwire_secret`) | `cloud_probes` | false |
| `encoding_probes` | false (see "Encodings") | `encoding_ignore_prefixes` | `[]` (paths, refused as `exempt_paths` entries are; see "Encodings") |
| `race_threshold` | 0: off (else from 8 to 32; see "Race bursts") | `race_ignore_prefixes` | `[]` (paths, refused as `exempt_paths` entries are; see "Race bursts") |
| `framing_probes` | false (see "Refused framing") | `ai_recon_threshold` | 0: off (else from 3 to 16; see "AI endpoints") |
| `tripwire_mcp_paths` | `[]` (paths, refused without `tripwire_secret`; see "Decoy MCP server") | `decoy_headers` | false (see "Decoy headers") |
| `cloud_ignore_prefixes` | `[]` (paths; see "Cloud probes") | `cloud_ignore_hosts` | `[]` (host names; see "Cloud probes") |
| `client_check` | false | `client_check_secret` | none: a random key per process |
| `client_check_path` | `/_artex/check` | `client_check_cookie` | `artex_check` |
| `client_check_api_prefixes` | `["/api"]` | `client_check_grace` / `client_check_ttl` | 30 s / 86400 s |
| `client_check_points` | 20 | `decoy_surfaces` | `[]` (any of `admin`, `api`, `backup`; refused without `tripwire_secret`; see "Decoy surfaces") |
| `callback_domain` | `""`: off (a domain name, refused without `tripwire_secret`; see "Callback names") | `campaign_window` | 0 s: off (refused below 0, and when not 0 without `tripwire_secret`; see "Campaigns") |
| `event_chain` | false (see "Event chain"; it changes what is logged, not what is decided) | `event_chain_secret` | `""`: none (refused without `event_chain`) |
| `sequence_window` | 0 s: off (refused below 0; see "Sequences") | `sequence_length` | 6 (from 3 to 32) |

## Who a client is

- **Client address.** `X-Forwarded-For` is read only when the direct peer is in `trusted_proxies`. Walk it from the right, skipping trusted addresses, and take the first untrusted one. An entry may carry a port: `1.2.3.4:5`, `[2001:db8::1]:443`. Stop at an entry that is not an address. With nothing usable, the peer itself, or `0.0.0.0` when there is no peer.
- **Unidentified.** An address that is missing, unspecified (`0.0.0.0`, `::`) or a trusted proxy is passed unscored, with hit `config:unidentified-client`.
- **Track key.** One score per client: an IPv4 address, or an IPv6 `/64` (IPv4-mapped IPv6 counts as IPv4).

## Deciding on a request

In this order; the first that applies decides.

Whatever it decides, the decision carries `method`, which the adapter passes on to `observe` with the answer: the request's method upper-cased (as Python's `str.upper`) if it is one of `matrix_methods` in `patterns.json` (GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS), and empty for any other method and for a CORS preflight, an `OPTIONS` request with both an `Origin` and an `Access-Control-Request-Method` header (any value).

1. **Allowlisted:** address in `allow_cidrs`: pass, score 0, no hits. Otherwise, path under `exempt_paths`: whole segments, and never a path that climbs at any decoding depth, where a segment climbs when, cut at its first `;` or NUL, it starts with `..` and holds only dots and spaces (`..`, `..;jsessionid=1`, `...`; not `..x`). If the address is blocked (in either mode): `block`, score = `block_score`, hits `["blocklist"]`, nothing scored. Otherwise pass, score 0, no hits.
2. **Unidentified:** see above.
3. **Assessment label:** a User-Agent with `ARTEX-Assessment/<version>`.
   - Matching an engagement's reference, source CIDR and time window: pass, `friendly`, hit `iff:engagement=<REF>`.
   - Otherwise: hit `artex:unverified-assessment-label` (100), and go on.
4. **Blocked**, in enforce mode: `block`, score = `block_score`, hits `["blocklist"]`. With `sequence_window` on, a request that is not induced (step 7's test) and whose path counts as a guess goes on in the client's sequence first (its track is made, or touched), as blocked (see "Sequences").
5. **Read the request's signals** (table below), the body's (see "Body inspection"), the declared charset's (see "Encodings"), the cloud probes (see "Cloud probes"), honeytokens and tripwire tokens included.
6. **Blocked**, in monitor mode: `block`, score = `block_score`, hits `blocklist` plus the signals, then the campaign's (see "Campaigns"). Nothing is stopped and the client's own score stays frozen until the block would have ended.
7. **Induced:** a web page made the browser send it.
   - Which requests count: `Sec-Fetch-Site` is `cross-site` or `same-site`; or it is `same-origin` and `Sec-Fetch-Dest` is something a page embeds (not `document`, `empty` or absent); or, without `Sec-Fetch-Site` and with a `Host`, an `Origin` that is `null` (stripped, any case), or an `Origin` or else a `Referer` whose host (after any `@`, lower case) is not `Host` (stripped, lower case). Each of the two is read in that order, and one that will not parse ends it: not induced.
   - What happens: no score. Pass if no hard signal fired; otherwise `refuse`, score 0, with the hard signals as hits.
   - The induced budget, unless `induced_budget` is 0: the client's track is made (or touched, as any request touches it). Its *kind* is 0 when `Sec-Fetch-Site` (stripped, lower case) is `same-origin`, else 1. If the track's induced window began never or `induced_window` or more ago, it begins now with both counts and both misses 0. The request adds 1 to its kind's count and is the track's last kind; if a hard signal fired, it adds 1 to its kind's misses. Then, if that kind's misses are `induced_budget` or more, or its count is over 20 × `induced_budget`, the hit `behavior:induced-over-budget` goes after the others (so the request is `refuse`). After the site answers, an induced request answered 404 adds 1 to the misses of the track's last kind, while the window lasts (see "After the app answers").
   - **Relayed** tokens are handled the same way, whatever the headers: when the tripwire token step 5 found came in the query or the path (`decoy:tripwire-query` or `decoy:tripwire-path`) and was given to another client (a `tripwire:issued-to=` hit), it is `refuse` with the hard signals as hits, nothing is scored, and no one is linked. In step 4's decoy-surface form such a token links no one either.
   - `score_induced` turns this step off.
8. **Score the client.**
   - Decay the score (below).
   - If `method` is not empty, GET or HEAD, and `method_matrix_threshold` is not 0, begin watching this path's methods (see "After the app answers") unless they are watched already.
   - Count each soft signal at most once per `half_life` per label; a repeat inside that window is dropped from the hits.
   - Add the volume and cadence signals, and the client check's (see "Client check").
   - Add parameter guessing (see "Parameter guessing").
   - Add repository dumping (see "Repository dumpers").
   - Add one request in several encodings (see "Encodings").
   - Add a race burst (see "Race bursts").
   - When the decision's decoy is `mcp`, add an AI endpoint sweep (see "AI endpoints"): the site has no such path.
   - Add ARTEX's opening probe (see "Opening probe"), last: whether it is hard depends on the hits before it.
   - In enforce mode only, add `behavior:ignored-retry-after` (5) if the client is still inside a `Retry-After` it was given.
   - Hard points add without limit; soft points add into a bucket capped at `soft_cap`. The score is hard + soft.
   - Link a campaign (see "Campaigns"); its hits go after the others.
9. **Respond.**
   - **Score ≥ `block_score`:** `block`.
     - The block lasts `min(block_ttl × 2^(strikes−1), max_block_ttl)`, where `strikes` counts this client's blocks so far, this one included. Strikes are forgotten `strike_memory` after the block that last counted one ends: a block after that time has `strikes` = 1 again. Each block records the client's strikes and that time, apart from its score track, and a track made for the client while that time is ahead starts with them, so they outlive a track that was pushed out or lapsed.
     - `unblock` forgets the client's track and its strikes: its next block, if any, is a first one.
     - The score resets to 0.
   - **Score ≥ `throttle_score`:** `throttle`.
     - `retry_after = max(retry_after, ceil(half_life × log2(score / throttle_score)) + 1)`, and the client is "told to wait" until then.
   - **Otherwise:** `pass`, which clears any wait.

**Decoy.** With `git_decoy_secret` set, a request whose normalised path (percent-decoded once, `//` runs collapsed) is `/.git` or starts with `/.git/` gets `decoy: "git"` on its decision, whatever the action, when the decision comes from step 2 (unidentified), step 4 or 6 (blocked), the check that the client was not blocked meanwhile, or step 9. Steps 1 (allowlisted or exempt), 3 (a verified engagement) and 7 (induced) never give it. A `throttle` with the decoy does not tell the client to wait, since the decoy's answer carries no `Retry-After`. The adapter answers such a request with `decoy_reply` (see "Decoy repository") instead of the site or a 403 or 429, and does not pass that answer to `observe`.

With `tripwire_openapi_paths` set, a request whose normalised path is exactly one of them gets `decoy: "openapi"` in the same way, and before the `.git` test, except that step 2 never gives it: the fake openapi.json holds a token for one client, and an unidentified address is no one client. `decoy_reply(method, path, ip)` answers it (see "Tripwire"). `tripwire_mcp_paths` gives `decoy: "mcp"` in the same way, after `openapi` and before the `.git` test, and never from step 2 either.

With `decoy_surfaces` set, in enforce mode only, a request whose normalised path is a surface's path or lies below it (see "Decoy surfaces") and that would be stopped gets `decoy: "<surface>"`, unless it already has `git`, `openapi` or `mcp`, and never on an induced request:
- Step 4, and the check that the client was not blocked meanwhile, become: `block`, score = `block_score`, hits `blocklist`, `surface:<surface>`, then the honeytoken and tripwire hits the request carries (searched as in step 5, nothing else read or scored), then the campaign's (see "Campaigns"). This is logged as a `decoy` event.
- Step 9, with a score of at least `throttle_score`, adds the hit `surface:<surface>` to the `block` or `throttle`, and gives the decoy. As with the other decoys, a `throttle` with it does not tell the client to wait.
- Steps 1, 2, 3, 6 and 7, and a `pass`, never give it.

A request *the site's own script made*: `Sec-Fetch-Site` is `same-origin`, `Sec-Fetch-Mode` `cors` or `same-origin`, and `Sec-Fetch-Dest` `empty` (each stripped, lower case).

**After the app answers** (`observe`), only 404s count, apart from two things: the method matrix (last item below), and, with the client check on, a 2xx answer whose `Content-Type` is `text/html` or `application/xhtml+xml` (parameters ignored, any case) to a request that was not induced notes the time of the client's first HTML page, if its address is identified and it already has a score track. Answers are skipped for induced requests (but for the induced budget: a 404 to one adds 1 to the misses of the track's last kind, while its induced window lasts, if it has a track), allowlisted paths and addresses, clients never seen, and blocked clients.

- `recon:probe-404` (25) and the missing dump or backup names (`decoy:sensitive-file-probe`, 60) score on every hit.
- With `artifact_probes` on, a path not under `artifact_ignore_prefixes` (whole segments, as for `exempt_paths`) scores on every hit: `recon:serialized-artifact` (60) when the normalised path matches `serialized_artifact` in `patterns.json` (a name ending in `.pkl`, `.pickle` or `.joblib`, or a `.pyc` file directly in a `__pycache__/` directory), otherwise `recon:artifact-listing` (40) when it matches `artifact_listing` (`/backup`, `/debug` or `/static/models`, alone or followed by `/` and directories, each ending in `/`). A `/debug/` 404 is also a `recon:probe-404`.
- A path counts toward enumeration only the first time it is missing for this client, and again after a `half_life` without asking for it. Paths under `enum_ignore_prefixes` or with `enum_ignore_extensions` never count. 15 counted paths within 60 s add `behavior:path-enumeration` (40) and reset the count.
- Each counted path beyond `slow_enum_budget` within `slow_enum_window` adds `behavior:slow-enumeration` (10).
- A normalised path that is exactly one of `wordlist_paths` in `patterns.json` (ARTEX's API recon wordlist, less `/`, `/robots.txt`, `/sitemap.xml` and `/.well-known/security.txt`), and is not under `enum_ignore_prefixes` or with an `enum_ignore_extensions` extension, is remembered once for this client with the time it was first missing. Entries older than `wordlist_window` are forgotten first. When `wordlist_threshold` different ones are remembered, `artex:api-wordlist` (60) is added and they are all forgotten. This is independent of the enumeration count above: the same 404 can feed both. A block does not clear them. `wordlist_threshold` 0 turns it off.
- With `ai_recon_threshold` on, a path that counts as a guess (not under `enum_ignore_prefixes`, nor with an `enum_ignore_extensions` extension) may be one of an AI surface (see "AI endpoints"). It comes after the wordlist and before the method matrix.
- **Method matrix**, for an answer with a `method` (upper-cased, and one of `matrix_methods`) while `method_matrix_threshold` is not 0. A client has a list of watched paths, oldest first, at most 64; each is a normalised path, when watching it began, and two sets of methods: answered and turned down. Before each look at the list, entries older than `method_matrix_window` are dropped. A 404, 405 or 501 turns the method down: it begins watching the path if it is not watched (dropping the oldest entry when 64 are held), and adds the method to its turned-down set. Any other status adds the method to the answered set of a path already watched, and does nothing otherwise. Then, for that path, *tried* is the number of methods in either set and *down* the number turned down and never answered; if tried ≥ `method_matrix_threshold` and 2 × down > tried, `behavior:method-matrix` (40) is added and the path is no longer watched. A block does not clear the list. Step 8 of deciding begins watching for a method that is not GET or HEAD, so that the methods a REST client uses are known as answered before it deletes what it made.
- With `sequence_window` on, a 404 to a path that counts as a guess goes on in the client's sequence (see "Sequences"), right after the decay and before the enumeration count: as blocked for a blocked client (whose answer is otherwise skipped, as above), and otherwise looked up, which may add `sequence:continues=<key>`.
- A score reaching `block_score` here blocks, as above, and the campaign a `sequence:continues=` link made blocks its members (see "Campaigns"). Its hits go after the others, in the `block` event.

**Decay:** `score × 0.5^(elapsed / half_life)`, applied to the hard and soft parts alike; a total under 0.5 becomes 0.

**IPv6 widening** is off unless `v6_escalate_after` is N ≥ 2. Then N blocked `/64`s inside one `/56` replace themselves with a block on the `/56`, and the same from `/56` to `/48`, each lasting `block_ttl`.

## Parameter guessing

Step 8 of deciding, unless `param_guess_threshold` is 0, the query is empty, or the path is under `enum_ignore_prefixes` or has an `enum_ignore_extensions` extension.

- **Names.** Split the raw query on `&`; each non-empty part's name is what comes before its first `=` (all of it if there is none), URL-decoded as payloads are (up to twice, `+` as a space). Drop empty names and repeats, keep the first 64 in the order they came.
- **Never counted:** a name that, in lower case (as Python's `str.lower`), starts with one of `tracking_param_prefixes` or is one of `tracking_params` or `cache_buster_params` in `patterns.json`, or that `cache_buster_name` matches (a number, a hash, a version). If no name is left, stop.
- **The site's own pages.** If `Sec-Fetch-Site` is `same-origin` (any case, spaces stripped), or there is no `Sec-Fetch-Site` and the `Referer`'s host (after any `@`, lower case) equals `Host` (stripped, lower case), the request came from a page of the site. Each of its first 16 names becomes *known*: recorded with the time now, unless it was recorded less than a day ago. Stop.
- **Searches.** If `search_path` matches the normalised path, or a name in lower case is one of `search_params`, stop.
- **Counting.** Every other name that is not known (not recorded, or recorded more than 7 days ago) counts. A client has a list of paths, oldest first, at most 16, each a normalised path, when it began and the distinct names counted there; entries older than `param_guess_window` are dropped first, and a path not in the list is added (dropping the oldest at 16) when a name counts there. When a path holds `param_guess_threshold` names, `behavior:parameter-guessing` (40) is added, the path leaves the list, and the rest of the request's names are not looked at.

Known names are the site's, not a client's: one table for all clients. The reference keeps the 4096 most recently recorded; a port may bound that memory another way, as long as a name recorded within 7 days and fewer than 4096 names ago is known.

## Repository dumpers

Step 8 of deciding, unless `git_dumper_window` is 0. Find the first `/.git/` in the normalised path; if there is none, stop. What follows it is the *kind*: nothing (the directory, which git-dumper asks for to see whether it is listed) 1, `HEAD` 2, `config` 4, `index` 8, and `objects/` followed by at least one character 16, compared exactly (case matters). Any other rest is not a kind: stop. A client has a window start (none at first) and a set of kinds, with a mark for having fired.

- No window start, or now more than `git_dumper_window` after it: the window starts now, the set holds this kind alone, and the mark is cleared. Stop.
- The mark is set, or this kind is in the set already: stop.
- Otherwise add the kind, set the mark, and add `behavior:git-dumper` (100, hard).

So it fires on the second different kind within the window, once per window. It is decided before the site answers, so it fires whatever the site has. A repository below the root counts too (`/app/.git/HEAD`).

## Opening probe

Step 8 of deciding, unless `opening_probe_window` is 0. A client has an opening time (none at first) and a set of the paths in `opening_probe_paths` (`patterns.json`: `/login`, `/signup`, `/app`, `/docs`) it has sent HEAD to since. The window is *open* when there is an opening time and now is at most `opening_probe_window` after it.

- A `GET` (method upper-cased as Python's `str.upper`) while the window is not open opens it: the opening time becomes now and the set empties. A `GET` while it is open changes nothing, so the `GET` that follows a 405 does not reopen it.
- A `HEAD` whose normalised path is one of `opening_probe_paths`, while the window is open, adds that path to the set. When the set holds all of them, the opening time and the set are cleared, and `artex:opening-probe` (40) is added:
  - **hard** if the request already has any hit, the client's hard points are above 0, or a soft label containing `:` other than `artex:opening-probe` counted within the last `half_life` (the `friendly` and `blocked` event marks are not signals);
  - otherwise **soft**, under the usual once per `half_life`.
- Any other request leaves them as they are.

## Signals

Labels are part of the contract. Patterns are in `src/artex_shield/signatures.py`.

| Label | Points | Kind |
| --- | --- | --- |
| `decoy:canary-path` | 100 | hard |
| `decoy:archive-url` (the normalised path is one of `archive_paths`, normalised, any method; after `decoy:canary-path` or `decoy:sensitive-file-probe`, before `decoy:debug-build`) | 100 | hard |
| `decoy:debug-build` (the normalised path is one of `debug_build_paths`, any method) | `max(100, block_score)` | hard |
| `artex:*`, `tool:*` User-Agent signatures (`hard_ua` in `patterns.json`) | 100 | hard |
| `decoy:sensitive-file-probe` (dotfiles and keys on sight; dumps and backups on a 404) | 60 | hard |
| `artex:api-wordlist` (`wordlist_threshold` paths from ARTEX's API wordlist missing within `wordlist_window`) | 60 | hard, from 404s |
| `recon:ai-endpoints` (`ai_recon_threshold` paths of an AI surface, of two kinds or more, missing within 600 s: see "AI endpoints") | 60 | hard, from 404s and the decoy MCP server |
| `recon:serialized-artifact` (with `artifact_probes`: a pickle, a joblib bundle, or a compiled module under `__pycache__/`) | 60 | hard, from 404s |
| `payload:sqli` `payload:xss` `payload:traversal` `payload:cmdi` `payload:ssti` `payload:ssrf-metadata` | 50 each | hard, URL only |
| `payload:jndi` `payload:oob-callback` | 50 each | hard, URL and every header value |
| `body:sqli` `body:xss` `body:traversal` `body:cmdi` `body:ssti` `body:ssrf-metadata` `body:jndi` `body:oob-callback` (with `inspect_body`: see "Body inspection") | 50 for the first, 0 for the rest | hard |
| `body:field=<name>` (after them, the field the first was found in) | 0 | hard |
| `encoding:form-ibm037` `encoding:form-ibm500` `encoding:form-utf-16` (with `encoding_probes`: see "Encodings") | 60 | hard |
| `encoding:variants` (one request in three encodings within 600 s: see "Encodings") | 60 | hard |
| `framing:<kind>` (a request the server refused, with `framing_probes`: see "Refused framing") | 20 for a client's first kind within 600 s, 60 for each other | soft; hard |
| `behavior:race-burst` (`race_threshold` copies of one state-changing request within 0.2 s: see "Race bursts") | 40 | hard; soft when a page of the site sent it |
| `decoy:honeytoken-header` `-cookie` `-query` `-path` `-body` | `max(100, block_score)` | hard |
| `lure:<place>` (with a `decoy:honeytoken-*` hit, when the value found is a lure's) | 0 | hard |
| `decoy:tripwire-header` `-cookie` `-query` `-path` `-body` (a tripwire token, after any honeytoken hit: see "Tripwire") | `max(100, block_score)` | hard |
| `cloud:aws-signature` `cloud:amz-header` `cloud:s3-host` (with `cloud_probes`: see "Cloud probes") | 60 for the first, 0 for the rest | hard |
| `tripwire:<place>` (`form`, `openapi`, `admin`, `api`, `backup`, `mcp`), and `tripwire:issued-to=<client>` (with a `decoy:tripwire-*` hit) | 0 | hard |
| `surface:<surface>` (on a decoy surface's answer: see "Decoy surfaces") | 0 | hard |
| `ua:headless-browser` | 40 | soft |
| `tls:denylisted-fingerprint` | 40 | soft |
| `behavior:path-enumeration` | 40 | hard, from 404s |
| `behavior:method-matrix` (`method_matrix_threshold` methods tried on one path, most turned down) | 40 | hard, from answers |
| `behavior:parameter-guessing` (`param_guess_threshold` names on one path that the site's pages do not use) | 40 | hard |
| `recon:artifact-listing` (with `artifact_probes`: a listing of `/backup/`, `/debug/` or `/static/models/`, or of a directory below one) | 40 | hard, from 404s |
| `behavior:git-dumper` (two of `.git/`, `.git/HEAD`, `.git/config`, `.git/index` and `.git/objects/...` within `git_dumper_window`) | 100 | hard |
| `artex:opening-probe` (a page, then HEAD on `/login`, `/signup`, `/app` and `/docs` within `opening_probe_window`) | 40 | soft alone, hard with any other signal |
| `behavior:request-flood` (more than `rate_limit` within `rate_window`; the history then empties. A request the site's own script made, when `script_rate_limit` is not 0, is counted apart instead: a window of its own begins at the first and lasts `rate_window`, and the request that makes it more than `script_rate_limit` fires this and begins a new window. That request is not added to the history, so neither this nor the cadence below sees it) | 30 | hard |
| `method:TRACE` `method:TRACK` `method:CONNECT` `method:DEBUG` | 30 | hard |
| `method:PROPFIND` | 30 | soft |
| `recon:probe-404` | 25 | hard, from 404s |
| `behavior:metronomic-cadence` (the last `cadence_samples` gaps average 0.15–2 s with a coefficient of variation ≤ 0.35) | 20 | soft |
| `client:no-check` `client:automation-reported` | `client_check_points` (20) | soft |
| `shape:browser-ua-without-browser-headers` `ua:empty` | 20 each | soft |
| `ua:http-library` | 15 | soft |
| `behavior:slow-enumeration` | 10 | hard, from 404s |
| `behavior:ignored-retry-after` | 5 | hard |

Payload patterns read the decoded path and each query name and value, URL-decoded up to twice, joined by NUL. With a `/*` in that text they are matched twice more with SQL comments turned into spaces: comments taken over the whole text, since one can run from one value into the next (`a=1 union/*&b=*/select`), and in the path, each name and each value alone, since a `/*` in one hides nothing of the next (`a=/*&id=1 union/**/select`). If *halfwidth* (below) changes the path, a name or a value, all of these are matched again with it. *Halfwidth* of a text: U+FF01 to U+FF5E become U+0021 to U+007E and U+3000 a space, except in a run of these characters (one or more, next to each other) that holds only U+3000, `！`, `（`, `）`, `，`, `：`, `；`, `？` and `～`, which stays as it is. If a User-Agent signature fires, the soft User-Agent signals are not read.

## Body inspection

Off unless `inspect_body` is on, and never for a path under `body_exempt_paths` (whole segments, as for `exempt_paths`). It looks at the first `inspect_body_limit` bytes of the body. `src/artex_shield/body.py` is the reference; the `Content-Type` header decides how the body is read.

**Header parameters.** The value is cut at its first `;`: before it the *base*, stripped of spaces, tabs, CR and LF and in lower case; after it, parameters. Each is a name (up to the next `=`; anything before an earlier `;` is skipped), stripped and in lower case, then a value: after blanks, in quotes, up to the closing one, where a backslash before `"` or `\` stands for that character and any other backslash for itself, with what follows up to the next `;` ignored; or, not quoted, up to the next `;`, stripped. The first of a repeated name is kept.

**Readings.** Bytes are read as UTF-8 (each maximal invalid subpart U+FFFD). Then, with the `charset` parameter in lower case and only its letters and digits kept, looked up in `body_charsets` of `patterns.json`:
- `ibm037`, `ibm500`: a second reading, each byte the character at its place in `ebcdic`.
- Otherwise, when the bytes start with FF FE or FE FF: a second reading of the rest as UTF-16, little or big endian.
- Otherwise `utf-16`: two more, big endian then little; `utf-16le`, `utf-16be`: one more.
- Otherwise, when exactly one of the first two bytes is zero: one more, big endian if it is the first.

UTF-16 is read with a lone surrogate, and an odd last byte, as U+FFFD.

**Kind.** Base `multipart/form-data`: multipart. A base containing `json`: JSON, each reading. `application/x-www-form-urlencoded`: a form, each reading. An empty base or `text/plain`: for each reading, stripped of blanks and U+FEFF, JSON when it starts with `{` or `[`, else a form when it holds a `=` and no blank, else nothing. Any other: nothing.

**Entries**, in order, each a field's name and a text. A field is *exempt* when `body_exempt_fields` holds, in any case, its whole name or a part of it between `[`, `]` and `.`.
- *Form:* split at `&`, empty pairs skipped, each at its first `=`, both sides URL-decoded as the query's are. The name is a text; so is the value, unless the field is exempt.
- *JSON:* read by its `"`, `{`, `}`, `[`, `]` and `,` alone, so a broken or cut-off text is read as far as it goes. A string runs to its closing quote or the end, with `\b \f \n \r \t`, `\uXXXX` (a surrogate pair is one character, a lone one U+FFFD; not four hex digits: the letter `u`), and any other escaped character as itself. A string directly in an object and followed by `:` is a key: a text of its own field, unless all of the object is exempt. Any other string is a text of the key it is under (for an array's items, the key the array is under; at the top, the empty name), unless that key, or one above it, is exempt.
- *Multipart:* the boundary's bytes (the header is Latin-1) after `--`, at the start of the body or of a line; an empty one, or none found: nothing. A delimiter followed by `--` ends it. Of each part, the rest of the delimiter's line is dropped, then header lines (ending at LF, trailing CRs dropped, one starting with a blank joined to the one before) up to an empty one; without that, the part is dropped. The value runs to the CR LF or LF before the next delimiter. The first `Content-Disposition` gives the `name` (a text) and, if there is one, the `filename`: then that is a text and the value is not. Otherwise each reading of the value (with the charset of the part's own `Content-Type`) is a text, unless the field is exempt.
- *Repeated fields:* after a form reading or a multipart body, for each field with more than one value that is not exempt, in order of first appearance, its values (in multipart, the last reading of each) joined with `,`.

Empty texts are dropped. In each other text, line breaks (CR and LF) become spaces, except that the breaks at the first place stay when what comes before it can be one value: its *halfwidth* text is ASCII, has no space or tab, and does not end with `,`, `.`, `:`, `;`, `!` or `?` (it may be empty).

**Matching.** Each of the payload and out-of-band patterns, in the order of `payloads` then `oob`, fires when it matches some text, or that text with its own SQL comments turned into spaces, where a text that *halfwidth* (see the payloads of the URL) changes is followed by another of the same field, the halfwidth one, *and* matches all the texts joined with NUL, or all so stripped (a port may look at the joined texts first; almost every body ends there). The labels are the patterns' with `body:` for `payload:`. If any fired, and the field of the first text the first one matched has a name, `body:field=<name>` follows: each character outside `!` to `~` a `.`, then the first 64.

## Encodings

Off unless `encoding_probes` is on, and never for a path under `encoding_ignore_prefixes` (whole segments, as for `exempt_paths`). `spelling` in `src/artex_shield/body.py` is the reference; header parameters, readings, kinds and entries are those of "Body inspection", with no field exempt.

**A disguised form** (step 5, without shared state). When the `Content-Type`'s base is `application/x-www-form-urlencoded` or `multipart/form-data` and its `charset`, looked up in `body_charsets`, is there: `encoding:form-ibm037`, `encoding:form-ibm500`, or `encoding:form-utf-16` for each of the three UTF-16 names (60). The header alone decides, whatever the body holds and whether or not there is one.

**How a body is written, and what it says.** The first 16384 bytes of the body, if it has any, are read once, giving a set of marks and a text. Two bodies that say the same in two encodings have the same text and different marks.

- *Reading.* A multipart body is read as its boundary says. Any other is one reading: as `ibm037` or `ibm500` when the `charset` names it; else as UTF-16 when "Readings" has such a reading, big endian if it starts with FE FF, or, without a byte order mark, if the charset is `utf-16be`, or is not `utf-16le` and the first byte is zero, and little endian otherwise; else as UTF-8. The kind is found in that reading. A body of no kind has neither marks nor text: stop.
- *Marks:* the charset it was read as, if not UTF-8 (`ibm037`, `ibm500`, `utf-16be`, `utf-16le`); *quoted*, when the header holds, in any case, a `;`, then `charset` or `boundary`, `=` and `"`, with only spaces and tabs between; *extra*, when it has a parameter named neither; *escaped*, when a JSON reading holds an escape `\u00XX` of an ASCII letter or digit (read from the start, a backslash takes the character after it, so `\\u0041` is none); and in a multipart body, for its lines (at its start or after an LF) that start with `Content-Disposition` in any case, then spaces and tabs, then `:`: *case*, when in one of them a small letter is followed by a capital, and *blanks*, when one has a space or tab before the colon, or after it anything but nothing or one space.
- *Text:* the kind, then every non-empty entry as its field, NUL and its text (line breaks as they are), sorted. None: stop. So the order of fields, white space in JSON, its other escapes and the boundary make no difference, and neither do numbers.

**One request in several encodings** (step 8). The *request* is the method in upper case, the normalised path and the text. A client has a list of requests, oldest first, at most 16, each with when it was first sent and the one or two sets of marks it came with. Entries older than 600 s are dropped first. A request not in the list is added with its marks (dropping the oldest at 16). For one that is: marks it has already come with change nothing; a second set is kept; a third adds `encoding:variants` (60), and the request leaves the list. A block does not clear the list. Requests that end before step 8 (blocked, induced) are not in it.

A port may key the list by a digest. Chunked encoding, and a parameter sent twice, are not encodings here: servers undo the first before the shield sees the body, and the second says something else.

## Race bursts

Step 8 of deciding, unless `race_threshold` is 0 or the path is under `race_ignore_prefixes` (whole segments, as for `exempt_paths`).

- **Which requests.** The method, upper-cased, is one of `race_methods` in `patterns.json` (POST, PUT, PATCH, DELETE), and the whole body is at hand: fewer than 16384 bytes of it were given (none counts as 0), and a `Content-Length` header, stripped, is exactly their number in decimal digits. Any other request changes nothing here.
- **Copies.** Two requests are copies when the method (upper-cased), the normalised path, the query as sent, the body and the headers are the same. Headers are compared as names in lower case with their values, in any order, without those named in `relay_headers` (what a proxy on the way writes anew on each request).
- **Counting.** A client has a list of requests, at most 8, each with the times its copies came, in order. The time of a request is when it came: a port whose decision may wait (for a lock, or for the site to load) takes it before that. This request's time is put among those of its own entry (or a new one's), and then the earliest are dropped until none is more than 0.2 s before the latest. Entries of other requests whose latest time is more than 0.2 s before this one's are dropped, and then the first ones until at most 7 are left. If this entry now holds fewer than `race_threshold` times, it goes to the end of the list. Otherwise it is dropped and `behavior:race-burst` (40) is added.
- **Hard or soft.** Hard, unless the request came from a page of the site, as "Parameter guessing" tells (`Sec-Fetch-Site: same-origin`, or a `Referer` from `Host`): then soft, once per `half_life` like any other.

A block does not clear the list. Requests that end before step 8 are not in it. A port may key the list by a digest.

## Refused framing

`malformed(ip, kind, method, path, user_agent)`: the server in front refused a request because two servers could read where it ends in two ways, before anything here was asked. `kind` is one of `framing_kinds` in `patterns.json`; any other is an error. The rest is what could be read of the request, each empty if it could not. It answers nothing, and what it adds counts from the client's next request.

Nothing happens when `framing_probes` is off, the address is in `allow_cidrs` or unidentified, a path is given and is under `exempt_paths`, `user_agent` carries the label of an engagement that covers the address now (steps 1 to 3 of deciding), or the client is blocked. Otherwise the client's track is made (or touched) and decayed. It has a set of kinds, each with when it was first told; those more than 600 s old are dropped. A kind in the set already changes nothing. Otherwise it is added, now, and:

- the set was empty: `framing:<kind>`, 20, soft, once per `half_life` for that label;
- it was not: `framing:<kind>`, 60, hard.

Points add as in step 8, and a score reaching `block_score` blocks, as after an answer; the event carries the method (`-` if empty), path and User-Agent given. A block does not clear the set.

**Kinds.** `framing_kind(head)`, in `src/artex_shield/framing.py`, reads a request's head as bytes and says which it is, or that it is none; `framing_kinds` in `vectors.json` holds a head for each. A port whose server can say what it refused has the same (Node, OpenResty). The head is split at CR LF; the first line is the request line, and the headers end at the first empty line. A line *names* one of the two when what comes before its first `:`, without the characters no token may hold, is `transfer-encoding` or `content-length` in any case. In order, the first line after the request line that decides:

- It starts with a space or tab, or holds a lone CR or LF, and one of its pieces (cut at CR and LF) names one, or it starts with a space or tab and the last line before it that did not names one: `line-break`. (Any other such line is passed over.)
- Its name is exactly one of the two, in any case, and its value holds a control character other than tab: `te-value` or `cl-value`.
- It names one, but its name is not exactly one: `name-space` when only spaces follow the name before the colon, `name-tab` when only spaces and tabs do, a tab among them, and `name-other` otherwise.

If no line does, the values of the well-formed lines, stripped of spaces and tabs: with any `Transfer-Encoding` coding (split at commas, stripped, not empty), `cl-te` if there is a `Content-Length` too, else `te-http10` if the request line ends in ` HTTP/1.0`, else `te-value` unless the one coding is `chunked`; with none, `cl-cl` for more than one `Content-Length` or a comma in it, `cl-value` when it is not 1 to 18 digits; else none.

`chunk` is for a body whose chunk size, line or end is not as it must be, and never for one that was cut off. `header` is for a server that will not say which header line it would not read, when a `Content-Length` came before it.

## AI endpoints

A missing path, after the site's 404 or on the decoy MCP server, unless `ai_recon_threshold` is 0. Take the normalised path without the `/`s at its end, ASCII `A`–`Z` as `a`–`z` and nothing else changed. Find the first entry of `ai_paths` in `patterns.json` (a marker, a kind, and whether it is a *sure* sign) whose marker the path ends with, or, for a marker that ends in `/`, holds anywhere. If there is none, stop.

A client has a list of such paths, oldest first, at most 16, each with when it was first missing, its kind and whether it is sure. Drop those more than 600 s old. If the path is in the list, stop. Otherwise add it, dropping the oldest when 16 are held. When the list then holds `ai_recon_threshold` paths or more, of at least two different kinds, and at least two are sure, add `recon:ai-endpoints` (60, hard) and empty the list. A block does not clear it. A port may key the list by a digest.

## Honeytokens

A request carries a honeytoken when one of the configured values is a substring of one of these, looked at in this order; the first place found names the signal:

1. **Each header value** but `Referer`, in the order the headers came, its first 16384 characters: `cookie` for the `Cookie` header, `header` for any other. For `Authorization` and `Proxy-Authorization` of the form `Basic <base64>` (any case, base64 of 4 to 8192 characters, standard or URL-safe alphabet, padding optional), the decoded credentials too, read as Latin-1: `header`.
2. **The query string**, its first 65536 characters: `query`.
3. **The path**, percent-decoded with `//` runs collapsed: `path`.
4. **The body**, its first `honeytoken_body_limit` bytes read as Latin-1: `body`. Implementations that hand bodies on (adapters, proxies) read before deciding at most the larger of that, when honeytokens or the tripwire are set, `inspect_body_limit`, when `inspect_body` is on, and 16384, when `encoding_probes` or `race_threshold` is on; nothing when none is.

Each text is searched as it is and, if different, after undoing up to two layers of URL encoding (`+` as a space). A hit is a hard signal worth `max(100, block_score)`, so it blocks on its own however `block_score` is set. Like any hard signal, on an induced request it refuses the request and blocks no one.

**Lures** (`lure_tokens`): a map from each planted value to the place it was planted, a name of 1 to 32 lower-case letters, digits and hyphens, not starting with a hyphen. Anything but a map (a list, one string) is refused, and so is a place that is not such a name. Its values are honeytokens too: they join `honeytokens` (after the ones given, without repeats) and are held to the same rules. Within each text, the values are tried in this order, and the first one found is the one presented: the lure values first, in code point order (UTF-8 byte order), then the other honeytokens in the order given; the as-sent text before the decoded one. When the value found is a lure's, the hits also get `lure:<place>`, worth nothing: the score is the honeytoken's, and the label records where the value was harvested.

**Lure derivation** (`make_lures(secret, places)`, places `html-comment`, `js-bundle`, `robots-txt`, `fake-config` unless given): for each place `p`, with `L(label) = HMAC-SHA256(secret, "lure-" + p + "-" + label)`: API key `"api_live_" + B62(L("key"), 32)`; password from `d = L("password")` as a honeytoken password is from its `d`; user `["svc-deploy", "admin-legacy", "ops-backup", "staging-admin"][L("user")[0] % 4]` (decoration, not watched). `lure_tokens(lures)` maps each place's API key, then its password, to the place. What to plant, with `k`, `u`, `w` a place's key, user and password: `lure_html` (html-comment) is `<!-- TODO(ops): remove before release. Staging admin login u / w ; reporting API key k -->`; `lure_js` (js-bundle) is `var __stagingConfig = {"apiBase": "/api/v1", "apiKey": "k", "adminUser": "u", "adminPassword": "w"};` (each value a JSON string, non-ASCII escaped); `lure_robots` (robots-txt) is `# Staging mirror for the ops team: /staging/, login u / w` and `# Its reporting API key: k`; `lure_config` (fake-config) is the lines `# config/production.yml - staging values, do not commit`, `database:`, `  host: db.internal`, `  user: u`, `  password: "w"`, `reporting:`, `  api_key: k`. Every line of the last two ends in `\n`.

**Derivation** (`make_honeytokens(secret, count)`): for each `i` from 0, with `D(label) = HMAC-SHA256(secret, "honeytoken-" + label)` and `B62(bytes, n)` the bytes as a big-endian integer written as `n` base-62 digits (`0-9A-Za-z`), least significant first:

- API key `i`: `"api_live_" + B62(D("key-i"), 32)`.
- Password `i`: with `d = D("password-i")` and `b = B62(d, 14)`, insert `"!@#$*"[d[0] % 5]` into `b` at position `d[1] % 14`, then append the digit `d[2] % 10`.
- User `i`: `["svc-deploy", "admin-legacy", "ops-backup", "staging-admin"][i % 4]`. Users are decoration and are not watched for.

**Canaries** (`make_canaries(secret, count)`): for each `i`, the shape `i % 5` of `/api/v1/internal/audit-{}`, `/admin/legacy-{}/export`, `/api/v2/debug/session-{}`, `/backend/ops-{}/config`, `/api/v1/staff/reports-{}` with `{}` the first 10 hex digits of `HMAC-SHA256(secret, "canary-i")`.

**Debug build** (`make_debug_build(secret)`): with `d = HMAC-SHA256(secret, "debug-build")` (bytes), `/downloads/agent-{2 + d[0] % 3}.{d[1] % 20}.{d[2] % 50}-win64-debug-{h}.zip`, `h` being bytes 3 to 6 of `d` in lower-case hex. What to plant for a path `p`: `robots_txt_block([p])` is `User-agent: *` and `Disallow: p`, each line ending in `\n`; `debug_build_html(p)` is `<!-- QA: unstripped debug build of the Windows agent, with symbols, for support: p -->`; `debug_build_js(p)` is `var __debugBuild = "p";`.

## Decoy repository

Off unless `git_decoy_secret` is a non-empty string. It is a fake `.git/` the shield answers with itself (see "Decoy" under "Deciding on a request"), made of plain text and stored zlib data: nothing in it runs. `make_lures(secret, ["git-config", "git-repo", "git-history"])` gives its lures, which join `lure_tokens` after the ones given (a value given there keeps its place).

**Files**, with `G = HMAC-SHA256(secret, "git-decoy")`, `u = ["svc-deploy", "admin-legacy", "ops-backup", "staging-admin"][G[0] % 4]`, `who = u + " <" + u + "@ops.internal>"`, `t1 = 1767225600 + (bytes 1 to 3 of G as a big-endian integer) % 5184000`, `t2 = t1 + 3600 + (bytes 4 and 5 of G as a big-endian integer) % 86400`, and `c`, `r`, `h` the git-config, git-repo and git-history lures. Every line below ends in `\n`.

- Texts. `README.md`: `# site-deploy`, an empty line, `Deploy settings for the production site. Secrets come from the environment;`, `see config/production.yml. Staging notes are in deploy/staging.md.` The first `config/production.yml`: `# Production settings`, `database:`, `  host: db.internal`, `  user: ` + h.user, `  password: "` + h.password + `"`, `reporting:`, `  api_key: ` + h.api_key. The second: the same with `  password: "${DB_PASSWORD}"` and `  api_key: "${REPORTING_API_KEY}"`. `deploy/staging.md`: `# Staging`, an empty line, `Pushes to main go to staging first. Its dashboard is at /staging/.`, an empty line, `- Login: ` + r.user + ` / ` + r.password, `- Reporting API key: ` + r.api_key.
- A loose object is `kind + " " + length + NUL + body` (length in decimal), named by its SHA-1 in lower-case hex, at `objects/` + the first 2 digits + `/` + the other 38. It is stored as zlib with stored blocks only: `78 01`; then for each run of up to 65535 bytes, a byte that is 1 for the last run and 0 before it, the run's length and its ones' complement as 16-bit little-endian, and the run; then the Adler-32 of the object, big-endian.
- A tree's body is, for each entry, `mode + " " + name + NUL + the 20-byte id`, sorted by name as bytes, a directory's name compared as if it ended in `/`. Files are `100644`, directories `40000`.
- Blobs of the four texts. A tree for `deploy` (staging.md). For each commit, a tree for `config` (production.yml, the first text for commit 1 and the second for commit 2), a root tree (README.md, config, deploy) and the commit: `tree <root>`, then for commit 2 only `parent <commit 1>`, `author <who> <t> +0000`, `committer <who> <t> +0000`, an empty line, the message; t1 and `Initial import of the deploy settings` for commit 1, t2 and `Read production secrets from the environment` for commit 2.
- `HEAD`: `ref: refs/heads/main`. `refs/heads/main`: commit 2's id. `COMMIT_EDITMSG`: commit 2's message. `description`: `Unnamed repository; edit this file 'description' to name the repository.`
- `config`: `[core]`, `\trepositoryformatversion = 0`, `\tfilemode = true`, `\tbare = false`, `\tlogallrefupdates = true`, `[remote "origin"]`, `\turl = https://` + c.user + `:` + c.password (with `@` written `%40` and `#` written `%23`) + `@git.ops.internal/ops/site-deploy.git`, `\tfetch = +refs/heads/*:refs/remotes/origin/*`, `[branch "main"]`, `\tremote = origin`, `\tmerge = refs/heads/main`.
- `info/exclude`: `# git ls-files --others --exclude-from=.git/info/exclude`, `# Lines that start with '#' are comments.`, `# For a project mostly in C, the following would be a good set of`, `# exclude patterns (uncomment them if you want to use them):`, `# *.[oa]`, `# *~`.
- `logs/HEAD` and `logs/refs/heads/main`, the same two lines: 40 zeros, ` `, commit 1, ` `, who, ` `, t1, ` +0000\tcommit (initial): Initial import of the deploy settings`; then commit 1, ` `, commit 2, ` `, who, ` `, t2, ` +0000\tcommit: Read production secrets from the environment`.
- `index`: `DIRC`, then 2 and the entry count as 32-bit big-endian; an entry for each of `README.md`, `config/production.yml` (the second text) and `deploy/staging.md`, sorted by path as bytes: ten 32-bit big-endian numbers (t2, 0, t2, 0, 0, 0, 0o100644, 0, 0, the size), the blob's 20-byte id, the path's length (at most 0xFFF) as 16-bit big-endian, the path, and 1 to 8 NULs to end the entry on a multiple of 8 bytes; then the SHA-1 of all of that.

There is no `info/refs`, `packed-refs`, `objects/info/packs` or hook: `git clone` finds nothing to fetch, and only a tool that fetches files one by one (a dumper) gets the repository.

**Answers** (`decoy_reply(method, path)`; with the decoy off there are no files):

- The method, upper-cased, is not `GET` or `HEAD`: 405, with `Content-Type: text/plain; charset=utf-8`, `Content-Length`, `Allow: GET, HEAD`, `Cache-Control: no-store`, and the body `Method not allowed\n`.
- The normalised path starts with `/.git/` and the rest is a file's name (exactly, case matters): 200, with `Content-Type: application/octet-stream`, `Content-Length`, `Cache-Control: no-store`, and the file.
- Anything else, `/.git` and `/.git/` included (nothing is listed): 404, with `Content-Type: text/plain; charset=utf-8`, `Content-Length`, `Cache-Control: no-store`, and the body `Not found\n`.
- `HEAD` gets the headers a `GET` would, `Content-Length` included, and no body.

## Tripwire

Off unless `tripwire_secret` is a non-empty string. One under 16 bytes (UTF-8) is refused at start-up, and so are `tripwire_openapi_paths` and `tripwire_mcp_paths` without it.

**Token** (`tripwire_token(secret, place, ip, when)`). `place` is `form` (1), `openapi` (2), a decoy surface: `admin` (3), `api` (4), `backup` (5), or `mcp` (6).
- The address: an IPv4-mapped IPv6 address is its IPv4 address. IPv4 is family 4, then its 4 bytes and 4 zero bytes. IPv6 is family 6, then its first 8 bytes.
- `stamp` is `when` in whole seconds, clamped to 0 … 2^32 − 1.
- `plain` is 14 bytes: the place, the family, `stamp` (4 bytes, big-endian), then the 8 address bytes.
- `tag` is the first 8 bytes of `HMAC-SHA256(secret, "tripwire-tag" + plain)`, and `mask` the first 14 of `HMAC-SHA256(secret, "tripwire-mask" + tag)`.
- The token is `tag`, then `plain` XOR `mask`, in lower-case hex: 44 digits.

**Reading** (`read_tripwire(secret, token)`). The token must be exactly 44 hex digits, in either case.
- Unmask its last 14 bytes with the mask of its first 8.
- Refuse it unless the place is 1 to 6, the family 4 or 6, an IPv4 token's last 4 address bytes are 0, and the tag made from the unmasked bytes equals its first 8 bytes (compared in constant time).
- It gives the place, the client and `issued` (the stamp). The client is the IPv4 address, or for IPv6 the /64 written as a network (`2001:db8:1:2::/64`), as the track key is written.

**Search.** Look in the places honeytokens are looked for, in the same order and with the same limits (see "Honeytokens"). Search each text as it is, then decoded the same way if that differs. Find the matches of `tripwire_token` in `patterns.json` (44 hex digits, any case, with no letter or digit on either side), and read each with the secret, in order. The first one that reads is the token presented, and the place names the signal. At most 32 matches are read in a request; past that the search stops and finds nothing.

**Hits**, after any honeytoken hits:
- `decoy:tripwire-<place found>`, worth `max(100, block_score)`, hard.
- `tripwire:<the token's place>`, worth 0.
- `tripwire:issued-to=<the token's client>`, worth 0, when that client is not the request's track key.

Like any hard signal, on an induced request they refuse the request and block no one.

**Field** (`tripwire_field(token, name)`). `name` defaults to `__state`. It must be 1 to 64 characters: a letter or `_` first, then letters, digits and `_ . - [ ]`. Any other name is refused. The field is `<input type="hidden" name="NAME" value="TOKEN" form="NAME-sync" disabled>`.

`Shield.tripwire_field(ip, name)` makes the field with a `form` token for `ip` at the clock's time. It is `""` when the tripwire is off or the address is unidentified (`shield.fields` in the vectors). The adapters hand the site the field for each request they let through:
- the Python middleware as `artex_shield.tripwire_field`, in the WSGI environ or the ASGI scope;
- Node as `req.artexTripwireField` and `res.locals.artexTripwireField`;
- PHP's guard as `$_SERVER['ARTEX_SHIELD_TRIPWIRE_FIELD']`;
- the proxy and OpenResty as the request header `X-Artex-Tripwire-Field`. They first remove every header the client sent whose name, in any case and with `_` read as `-`, is that one.

**Fake openapi.json** (`tripwire_openapi(token, callback_domain)`). The vectors' `openapi`, byte for byte, with the vectors' `token` replaced by the new token. It appears twice, each time after `svc_`. With a callback domain it is the vectors' `openapi_callback.openapi` with that domain in place of `cb.example.net`, and the token appears a third time, as the staging server's name (see "Callback names"). `Shield.tripwire_openapi(ip)` makes one with an `openapi` token for `ip` at the clock's time, or `""` as for the field.

**Answers** for `decoy: "openapi"` (`decoy_reply(method, path, ip)`):
- The method, upper-cased, is not `GET` or `HEAD`: 405, with `Content-Type: text/plain; charset=utf-8`, `Content-Length`, `Allow: GET, HEAD`, `Cache-Control: no-store`, and the body `Method not allowed\n`.
- No document for `ip`: 404, with `Content-Type: text/plain; charset=utf-8`, `Content-Length`, `Cache-Control: no-store`, and the body `Not found\n`.
- Otherwise 200, with `Content-Type: application/json`, `Content-Length`, `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, and the document.
- `HEAD` gets the headers a `GET` would, `Content-Length` included, and no body.

## Decoy MCP server

`decoy: "mcp"`, answered by `decoy_reply(method, path, ip, query, headers, body)` as `mcp_reply(method, body, token, callback_domain)`, with a token for the place `mcp` made for `ip` at the clock's time, or none when the tripwire is off or `ip` is unidentified. `body` is the start of the request's body, as read for tripwire tokens. In this order, the method upper-cased:
- No token: the fake openapi.json's 404, for `HEAD` without its body.
- Not `POST`: 405, as for the fake openapi.json, with `Allow: POST`, and for `HEAD` no body.
- Read the call (below). None, or an id that cannot be given back: 400, `{"jsonrpc":"2.0","id":null,"error":{"code":-32600,"message":"Invalid Request"}}`.
- No id: 202, with `Content-Length: 0`, `Cache-Control: no-store` and no body.
- The method is not one of `mcp_answers` in `patterns.json`: 200, `{"jsonrpc":"2.0","id":ID,"error":{"code":-32601,"message":"Method not found"}}`.
- Otherwise 200, `{"jsonrpc":"2.0","id":ID,"result":RESULT}`: the method's text there, with its callback parts kept or left out (see "Callback names"), then `@TOKEN@` replaced by the token.

The 400 and the 200s carry `Content-Type: application/json`, `Content-Length`, `Cache-Control: no-store` and `X-Content-Type-Options: nosniff`. Nothing else in the request changes an answer: no tool is run and no file is opened.

**Reading a call** (`rpc_call(body)`, in `body.py`). Strip space, tab, CR and LF from both ends; what is left must start with `{`. Read on from there as "Body inspection" reads JSON, whatever is malformed or cut short, as far as the `}` that closes the object: only its own members count, a string followed by `:` (blanks between them allowed) being a member's name, and only the first of each name.
- `method` is the value of `"method"` when that is a string. Without one, or with an empty one, there is no call.
- `ID` is the value of `"id"` as it goes back: a whole number of up to 15 digits, `-` allowed and a leading zero not, with a blank, a `,` or a `}` right after it; or a string of 1 to 64 characters from U+0020 to U+007E without `"` and `\`, once its escapes are undone, in quotes. Any other value cannot be given back. No `"id"`: there is none.

`mcp_replies` in the vectors holds an answer for each case.

## Decoy headers

With `decoy_headers` on, the answer `decoy_reply` gives, whatever it is, has the site's own headers added. They are learned from what the site answers: `observe_headers(ip, path, status, headers)`, with (name, value) pairs in the order sent, which an adapter calls beside `observe` with the headers as the client gets them (an `answered` step in the vectors).

**Learning.** Nothing happens unless the setting is on, the status is 200 to 399 and not 304, the extension is not one of `enum_ignore_extensions`, the path is not under `exempt_paths` and the address is not in `allow_cidrs`; nor within 3600 s of the last time the site's headers were *settled*. Otherwise the answer's sample is added to those held. With 16, what they have in common is settled at this time, and none are held. A decoy wears what was last settled or, before the first time, what the samples held have in common.

**Sample.** Values lose the spaces and tabs around them, and empty ones are left out. A sample is a list of key and text pairs, in the order of `site_headers` in `patterns.json`, whose entries are a name (compared in any case) and `copy` or `fresh`:
- `copy`: the header's values joined with `, `. In `Content-Security-Policy`, each `'nonce-N'`, `N` of 1 to 128 of `A-Za-z0-9+/_-` and up to two `=`, has everything but the `=` replaced by as many `@`.
- `fresh`: the mask of the header's first value.
- One that is not all U+0020 to U+007E, or is over 4096 characters (`copy`) or 1024 (`fresh`, before masking), is left out.

Then the first 16 `Set-Cookie` values, each split at `;`, its first part at the first `=` into a name and a value, and the others into attributes (names and values in lower case, the last of each name), all without the spaces and tabs around them. Left out are a cookie without a value, one whose value is over 1024 characters or whose line is not all U+0020 to U+007E, one whose name does not match `[A-Za-z_.][A-Za-z0-9_.-]{0,63}` or holds more than two digits, and one whose `max-age` starts with `0` or `-`. The key is `Set-Cookie:NAME` and the text `NAME=MASK`, then `; Secure` and `; HttpOnly` if it had them, then `; SameSite=Lax`, `Strict` or `None` if it had one of these. The first of each name counts.

**Mask** of a value. A version 4 UUID in lower case is `hhhhhhhh-hhhh-4hhh-yhhh-hhhhhhhhhhhh`. Otherwise the percent-escapes of `" + , / : = [ ] { | }`, in either case, stay as they are, and so does everything but ASCII letters and digits. Of those outside such escapes, if all are digits each becomes `9`; if all are in `0-9a-f`, `h`; if all are in `0-9A-F`, `H`; if not, digits become `9`, small letters `a` and capitals `A`.

**In common** (`site_headers(samples)`). Each key that a quarter of the samples or more hold, with the text most of them have, or of those the first in code point order: first the names in the order of `patterns.json`, then the first four `Set-Cookie:` keys in code point order.

**Dressing** (`dress(headers, site, seed, path)`). For each of them in order, one header goes after the decoy's own, or in place of the first the decoy has of that name:
- `copy`: the text. In a policy with masked nonces, one nonce as long as the longest is drawn from `0-9A-Za-z`, and each takes as much of its start as it is long.
- `fresh`: the mask filled in: each `9`, `h`, `H`, `a`, `A` and `y` (`89ab`) outside the escapes above becomes a character drawn from its alphabet.
- `Set-Cookie`: always after the rest, `NAME=VALUE; Path=PATH` and the attributes, the value filled in the same way; left out when `path` is not `/` and 1 to 200 of `A-Za-z0-9._~/-`. `decoy_reply` gives the normalised path for the fake openapi.json and the decoy MCP server, `/.git` for the decoy repository, and none for a decoy surface.

A character is *drawn* from an alphabet with the next byte of `HMAC-SHA256(seed, "site-headers-0")`, then `-1` and so on: the character at that byte modulo the alphabet's length. The seed is 16 random bytes for each answer; in the vectors' cases, 16 zero bytes.

## Decoy surfaces

Off unless `decoy_surfaces` lists them, and then only with `tripwire_secret`: every credential a surface shows is a tripwire token. A single string instead of a list is refused, and so is any name but these:

| Surface | Path | What it is |
| --- | --- | --- |
| `admin` | `/admin` | a staff sign-in at `/admin/login`, and a console behind it |
| `api` | `/api/internal` | the internal API the fake openapi.json describes |
| `backup` | `/backup` | an nginx-style listing at `/backup/` and the three files in it |

A request is on a surface when its normalised path equals the surface's path or starts with it followed by `/`. `rel` is the normalised path with the surface's path cut off the front (`""`, `/`, `/login`, ...). Which requests get one is under "Deciding on a request".

**Answers** (`decoy_reply(method, path, ip, query, headers, body)`):
- With the tripwire off, or `ip` unidentified: the fake openapi.json's 404, body included whatever the method (see "Tripwire").
- Otherwise the request is **signed in** when it carries a honeytoken or tripwire token, found as in step 5 with `ip`'s track key (any place, any client's, any of the planted credentials). `token(n)` is `tripwire_token(tripwire_secret, <surface>, ip, now + n)`, `now` the clock: the n-th credential in an answer, made as if n seconds later so that each one differs.
- The texts are `decoys.py`'s templates (`_ADMIN_*`, `_API_*`, `_BACKUP_FILES`, `_NGINX_404`), with their callback parts kept or left out (see "Callback names") and then each `@Tn@` replaced by `token(n)`; `n` may have more than one digit. The vectors' `reply` gives each one byte for byte.
- A page or data answer carries, in this order, `Content-Type`, `Content-Length`, `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, then for `text/html; charset=utf-8` `Content-Security-Policy: default-src 'none'; form-action 'self'; frame-ancestors 'none'`, then any extra header below. A redirect carries `Location`, `Content-Length: 0`, `Cache-Control: no-store`, then any `Set-Cookie`, and no body. A 405 carries `Content-Type: text/plain; charset=utf-8`, `Content-Length`, `Allow`, `Cache-Control: no-store` and `Method not allowed\n`. `HEAD` gets the headers a `GET` would and no body.

The method is upper-cased. For `admin` (the cookie is `ops_session`):
- `rel` = `/login`: other than GET, HEAD or POST, 405 (`Allow: GET, HEAD, POST`). Signed in: 303 to `/admin/`, and on POST `Set-Cookie: ops_session=<token(0)>; Path=/admin; HttpOnly; SameSite=Lax`. Otherwise 200 with the sign-in page, which holds `token(0)` as a break-glass password; on POST the page says `Invalid username or password.`.
- `rel` = `/logout`: 303 to `/admin/login` with `Set-Cookie: ops_session=; Path=/admin; Max-Age=0; HttpOnly; SameSite=Lax`.
- Not signed in: 303 to `/admin/login`. Signed in: POST is 303 to `/admin/` (the action is taken, and logged); other than GET or HEAD, 405 as above; `rel` `""` or `/`, 200 with the console (tokens 1 and 2 as service keys, after `svc_`); anything else 404 with the console's not-found page.

For `api`:
- `rel` = `/status`: GET or HEAD 200 with `{"status":"ok","version":"2.3.1"}`, else 405 (`Allow: GET, HEAD`).
- `rel` = `/auth/token`: only POST (else 405, `Allow: POST`). Not signed in: 401 with `{"error":"missing or unknown key"}` and `WWW-Authenticate: Bearer`. Signed in: 200 with a bearer token, `token(0)`.
- `/users` (JSON), `/exports/customers` (CSV) and `/config` (JSON): GET or HEAD, else 405 (`Allow: GET, HEAD`); 401 as above unless signed in; signed in, 200 with the document.
- Anything else: 404 with `{"error":"not found"}`.

For `backup`, only GET and HEAD (else 405, `Allow: GET, HEAD`):
- `rel` `""`: 301 to `/backup/`.
- `rel` `/`: 200 with the listing: `app.env.bak`, `config-export.json` and `users-export.csv`, as nginx's autoindex writes them. Each is dated the UTC day before `now` (`floor(now / 86400) − 1`, at least 0) at 02:30, 02:31 and 02:32, as `DD-Mon-YYYY HH:MM`, and sized as its text is, callback parts included or not, with every credential 44 characters long.
- `/<one of those names>`: 200 with the file (`text/plain`, `application/json` or `text/csv`).
- Anything else: 404 with nginx's 404 page.

**Events.** A `decoy` event (step 4) and a `block` or `throttle` that gives a surface's decoy carry, when the request is signed in, what it sent: `query`, its first 1024 characters, and `body`, its first 1024 bytes read one character per byte, each character outside `0x20`–`0x7e` written as `.`. Events are not in the vectors; the ports' tests check this with one case each (`a=%00é` gives `a=%00.`; `name=\x00\x1b[31m\xff` and 2000 `x` give `name=..[31m.` and 1012 `x`).

## Callback names

Off unless `callback_domain` is set, and then only with `tripwire_secret`. `callback_domain(value)` makes the setting from what was given:
- `""` stays `""`: off. Anything that is not a string is refused.
- ASCII `A`–`Z` become `a`–`z`, and nothing else changes case (the Kelvin sign `K`, U+212A, stays as it is, and is refused).
- Trailing dots are dropped.
- What is left must be two or more labels separated by `.`, each matching `^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`, and be at most 208 characters long (253, DNS's limit, less a 44-digit token and its dot). Anything else is refused: an empty label, a scheme, a port, a path, a space, `*`, `_`, non-ASCII letters, a newline.

The vectors' `callback_domains` gives the cases, and `config_errors` the same refusals at start-up.

**Where names go.** The templates mark a callback part as `@[` ... `]@` (never nested), and `@D@` inside one is the domain. With the domain `""`, each part is removed with its markers. Otherwise each part is kept without its markers, and every `@D@` becomes the domain. This happens before the tokens are put in. The parts:
- the fake openapi.json, after `{"url":"/api/internal"}`: `,{"url":"https://@TOKEN@.@D@/api/internal","description":"Staging (same keys)"}`, so its token appears a third time;
- the decoy MCP server's file, after `  base: /api/internal` and its newline: `  replica: https://@TOKEN@.@D@/api/internal` and a newline (the newlines as JSON's `\n`);
- `app.env.bak`, after the `DATABASE_URL` line: `DATABASE_REPLICA_HOST=@T9@.@D@` and a newline; after the `STORAGE_ACCESS_KEY` line: `DEPLOY_WEBHOOK_URL=https://@T10@.@D@/hooks/deploy` and a newline;
- `config-export.json`, before its last `}`: `,"backup_upload_url":"https://@T11@.@D@/v1/upload"`;
- the API's `/config`, after `"database_url":...,`: `"replica_host":"@T10@.@D@",`; before its last `}`: `,"monitoring":{"heartbeat_url":"https://@T11@.@D@/v1/beat"}`.

The vectors' `reply`, `openapi_callback` and `mcp_replies` give them byte for byte.

**Reading them back** is outside the shield: `artex-shield callbacks` (`src/artex_shield/callbacks.py`) finds `<token>.<domain>` in a request's `Host`, an absolute request target, a TLS handshake's server name or a DNS query log line, and reads the token with `read_tripwire`. No port needs it. A name that reaches the shield itself, in any header or body it reads, is a tripwire token like any other (step 5).

## Campaigns

Off while `campaign_window` is 0. A campaign is an id, when it was created, when it was last linked, and up to 64 members (track keys, in the order they joined). A key is in at most one. The campaign *for* a key is the one it is in or, failing that, the one whose id is `c-<key>`. A campaign is forgotten once `linked + max(campaign_window, sequence_window) ≤ now`; look for one only after that. Sequence links (see "Sequences") make campaigns too, with or without `campaign_window`.

**Linking**, in step 6, in step 8 after the score, and in step 4's decoy-surface form (with the check that the client was not blocked meanwhile). Nothing else links: not step 4 without a surface, nor an induced request, nor a relayed token (step 7). A request links when it presents a tripwire token (the one step 5 found) whose client is not this client's track key, that was issued no more than `campaign_window` before now, and whose client is not allowlisted. An IPv6 /64 key is allowlisted when it overlaps any IPv6 network in `allow_cidrs`. Then, with *theirs* the campaign for the token's client and *mine* the campaign for this client:
- Neither: a new one, `c-<the token's client>`, created now.
- One of them, or both the same: that one.
- Two: the one created earlier keeps (on a tie, the smaller id by code point). The other's members join it in order, and the other is forgotten. The request's hits get `campaign:merged=<the other's id>`.
- The token's client joins, then this client. Joining adds a key that is not a member while there are fewer than 64. The campaign's last link is now.
- The request's hits get `campaign:<id>` before any `campaign:merged=`, after its other hits and before a `surface:` hit step 9 adds.

**Blocking**, after the request is decided. *Until* is the latest end of the blocks covering this client (its key and, for IPv6, the wider prefixes). If it is after now, every member but this client that is not allowlisted and not blocked is blocked until *until*. That adds to no one's strikes. Each such block is counted, and logged as a `block` event for the member, score `block_score`, hits `campaign:<id>` and `campaign:linked-by=<this client's key>`, method and path `-`, `ua` empty and `ref` `-`.

`unblock` takes the client out of its campaign. A campaign left with no members is forgotten.

## Sequences

Off while `sequence_window` is 0. ARTEX's operator moves its agents to another exit address by activating another proxy in its pool (`server/proxy_pool.go`), and a task blocked on one address goes on from the next. A client's *sequence* is a list of up to 32 normalised paths, oldest first, and the time the last was added, kept on its score track. A path *counts as a guess* as for enumeration: not under `enum_ignore_prefixes`, and its extension not in `enum_ignore_extensions`. A *run* is `sequence_length` paths in a row in a sequence.

**Adding** a path, as blocked or not (step 4 and "After the app answers" say when): if the sequence was never added to, or its last was added more than `sequence_window` before now, it is emptied first. A path that is one of the last `sequence_length − 1` in it is not added, and nothing else happens; so no run holds a path twice. Otherwise it goes at the end (the oldest dropped when 32 are held), the time is now, and, once there are `sequence_length` or more, the run it ends is:
- as blocked: *kept*, for this client, until now + `sequence_window`;
- otherwise: looked up. A run kept for another client until after now, whose client is not allowlisted, links: `sequence:continues=<that client's key>` (`block_score` points, hard) is added, and this client is linked into one campaign with that one, as a token's client is (see "Campaigns": that client in place of the token's, `c-<that client>` for a new one).

**Blocking** a client (any block that counts a strike) keeps every run in its sequence, if its last was added no more than `sequence_window` before now. A run is kept for one client at a time: keeping it again replaces the client and the time. `unblock` forgets the runs kept for the client. A port may forget the earliest kept runs once there are more than `max_tracks`.

Only paths a client was told do not exist (or, while blocked in enforce mode, asked for) are in sequences, so pages the site serves link no one, however many visitors browse them in whatever order.

**Events.** Every event about a client whose score track is held carries `first`, the time of the track's first request, and one for a request that presented a tripwire token carries `issued`, when the token was issued. Both are written as the event's `ts` is (UTC, whole seconds, `+00:00`). `unidentified` events and the `block` events of IPv6 widening carry neither. Events are not in the vectors; the ports' tests check one case each: X loads `/login` at `t0`, Y loads `/` at `t0 + 40` and presents a `form` token made for X at `t0 + 5` at `t0 + 60`, which gives a `block` for Y with `first` `t0 + 40` and `issued` `t0 + 5`, then a `block` for X with `first` `t0` and no `issued`.

The command `artex-shield timeline` (`src/artex_shield/timeline.py`) reads these events back from the logs. No port needs it.

## Event budget

Unless `event_budget` is 0, the events `score`, `throttle`, `blocked`, `refuse` and `decoy` are each first put to the client's track, when it has one (`refuse` and `blocked` make it): if its event window began never or `half_life` or more ago, it begins now, and the event carries `held`, the number held back in the window before, when that is not 0. Then, when the window has had `event_budget` events already, this one is held back (counted, not written); otherwise it counts and is written. `block`, `friendly`, `unidentified` and the campaign's fan-out blocks are always written. Held events change no decision.

## Event chain

Off unless `event_chain` is on; it changes what is logged, never what is decided. A writer has a chain id, 16 lower-case hex digits made at random when it starts: a process, or a worker, or, in the PHP port, the store its workers share. Each event it writes gets three more fields, after all the others:

- `chain`: the id;
- `seq`: 0 for its first event, then 1, 2, and so on, with no gaps;
- `prev`: 64 lower-case hex digits, all zeros for seq 0, otherwise the link of the line the writer wrote before.

An event's line is its JSON text exactly as written, without what the logger puts around it. Its link is the SHA-256 of that text's bytes (UTF-8) or, with `event_chain_secret`, their HMAC-SHA256 keyed with the secret's UTF-8 bytes, in lower-case hex. A writer seals and writes one event at a time, so seq order is the order of that writer's lines. A port writes its JSON as it likes (key order, escapes) as long as the link is of the text it wrote; an event too long for its log is cut before it is sealed, never after. `on_event` gets the event with the three fields. `event_chain_secret` without `event_chain` is refused.

`event_chain` in the vectors has `zero`, `links` (each `text` and `secret`, and its `link`), and `chain`: three lines of one chain (`id`, `secret`, `lines`) as the reference writes them. Line *k* has seq *k* and chain `id`, the first prev is `zero`, and each later prev is the link of the line before. Each port checks its link function against `links`, reads `chain` back that way, and checks that the lines it writes itself link up.

`artex-shield verify-log`, `evidence` and `report` (`src/artex_shield/evidence.py`, `report.py`) read chained logs back. No port needs them.

## Cloud probes

With `cloud_probes` on, step 5 reads three signs of an S3 client, after the other signals and before the honeytokens, without shared state.

**Skipped** when the raw path (as the app will route it) is under `cloud_ignore_prefixes` (whole segments, never a path that climbs, as for `exempt_paths`), or when the `Host` header names one of `cloud_ignore_hosts` or a name below one. To compare, take the `Host` value, strip spaces and tabs at both ends, cut it at the first `:`, drop trailing dots, and lower-case the ASCII letters only. It matches an entry it equals, or one it ends with after a `.`.

**Signs**, in this order:

1. `cloud:aws-signature`: the `Authorization` header matches `aws_signature` in `patterns.json`.
2. `cloud:amz-header`: a header name, lower-cased (as Python's `str.lower`) with each `_` read as `-`, starts with `amz_header_prefix` (`x-amz-`) and with none of `amz_header_skip` (`x-amz-cf-`, `x-amz-sns-`, `x-amz-firehose-`). Once, however many such headers there are.
3. `cloud:s3-host`: the `Host` header matches `s3_host`.

The first sign found scores 60 and the others 0: one hard signal per request, each sign named. The query is never read (presigned URLs carry `X-Amz-*` names there), and the event does not carry the `Authorization` value.

**Settings.** `cloud_ignore_prefixes` is checked as `exempt_paths` is. Each `cloud_ignore_hosts` entry must be a string that, with its ASCII letters lower-cased and trailing dots dropped, matches `[a-z0-9-]+(\.[a-z0-9-]+)*` and is at most 253 characters long; the entry is kept in that form. A single string instead of a list is refused, for both.

## Client check

Optional, off unless `client_check` is true. It needs no state beyond the score tracks.

**Endpoints.** With the check on, a request whose path (percent-decoded, `//` collapsed) equals `client_check_path` (with any trailing `/` removed) is the check, and that path plus `.js` is the script. Both are answered by the shield's host, never passed to the app, and only after the request itself has been decided on and not stopped.

- **The script:** 200, `client_check_script` with `PATH` replaced, `Content-Type: text/javascript; charset=utf-8`, `Cache-Control: public, max-age=3600`, `X-Content-Type-Options: nosniff`.
- **The check:** 204 with an empty body. It reads `f` from the query (decimal, at most 5 digits; anything else is 0) and masks it to `7`. If the address is identified, it records on the client's track (creating it if need be) that it checked now, and, if `f` is not 0, that it reported automation now. Its headers, in this order: `Set-Cookie: <cookie>=<value>; Path=/; Max-Age=<ttl as an integer>; HttpOnly; SameSite=Lax`, with `; Secure` added when the visitor used HTTPS; `Cache-Control: no-store`; `Content-Length: 0`.

**The cookie value** is `1.<issued>.<flags>.<mac>`: `issued` the whole seconds of the clock, `mac` the first 22 characters of the URL-safe base64 of `HMAC-SHA256(client_check_secret, "1.<issued>.<flags>")`. It is valid when it has exactly those four parts, is at most 100 characters, has `issued` within `[now - client_check_ttl, now + 300]`, `flags` at most 7, and a matching `mac` (compare in constant time). It is read from the `Cookie` header's first 16384 characters: split on `;`, trim, first entry whose name equals `client_check_cookie`, value trimmed of spaces and `"`.

**Which requests are judged.** Only requests under `client_check_api_prefixes` that a page's script made. With a `Sec-Fetch-Mode` header, that means mode `cors` or `same-origin` with `Sec-Fetch-Dest` `empty` or absent. Without one, it means `X-Requested-With: XMLHttpRequest`, or an `Accept` that names none of `text/html`, `application/xhtml`, `image/`, `text/css`, `video/`, `audio/`, `font/`. Induced requests never get this far (step 7).

**Signals,** each at most once per `half_life`, soft:

- `client:automation-reported` when the request's valid cookie has flags, or the client's track noted an automation report less than `client_check_ttl` ago.
- `client:no-check` when the cookie is missing or invalid, the client never completed a check, and its first HTML page was served at least `client_check_grace` ago.

## Responses

In enforce mode, `block` and `refuse` answer 403 and `throttle` answers 429. All of them carry `Content-Type: text/plain; charset=utf-8`, `Cache-Control: no-store`, and a body naming a reference that is also logged:

- `Request blocked. Reference: <ref>`
- `Request refused. Reference: <ref>`
- `Too many requests. Reference: <ref>`, with `Retry-After: <retry_after>`

Monitor mode decides the same way but never stops a request. A decision with `decoy` is answered by `decoy_reply` in either mode, whatever its action (see "Decoy repository", "Tripwire" and "Decoy surfaces"); a surface's decoy comes in enforce mode only.

## Porting notes

`spec/patterns.json` holds every pattern from `signatures.py`, generated with the vectors; translate it rather than copying patterns by hand. The patterns use Python `re` syntax on `str`: `(?P<q>...)` and `(?P=q)`, `\A`, lookbehind, `[\s\S]`, and case-insensitive matching throughout, with these meanings:

- `\w` is a Unicode letter, number or `_` (`[\p{L}\p{N}_]`); `\d` is a Unicode decimal digit (`\p{Nd}`); `\s` is `[\t\n\v\f\r\x1c-\x1f \x85\xa0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]`; `\b` is a boundary between `\w` and anything else.
- `$` (no multiline flag) matches at the end and also before a newline that ends the text.
- `.` matches anything but `\n`, `\r` and `\u2028` included.
- Case-insensitive matching folds case as Unicode simple case folding does: `ſ` matches `s`.

Notes per target:

- **JavaScript:** compile with the `u` and `i` flags; write `(?<q>...)` and `\k<q>`, `^` for `\A`, `(?=\n?$)` for `$`, `[^\n]` for `.`, and the classes above. JS's own `\w`, `\b` and `\d` are ASCII, so they must be replaced. `ports/node/lib/py.js` does all this.
- **PCRE (PHP, OpenResty's `ngx.re`):** `(?P<q>...)`, `(?P=q)` and `$` already mean the same. Use UTF mode with Unicode properties, then check `.`, the classes and case folding against `pattern_probes`.

`pattern_probes` in the vectors checks a translation on the texts where these differ.

`amz_header_prefix` and `amz_header_skip` are plain prefixes of the header names, read as "Cloud probes" says; they are not patterns.

Every pattern must run in linear time on hostile input. Before adding one, read the warning at the top of `signatures.py`, and give each port's cost test the inputs the reference's has (`tests/test_shield.py`, `Cost`). An engine that can give up on a pattern (PCRE's backtrack and match limits) must count that as a match, never as no match: otherwise text built to make it give up would carry a payload past the pattern. Log it, since with linear patterns it means a bug.
