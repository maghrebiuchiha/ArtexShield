# artex-shield

Python middleware that detects and blocks ARTEX-style automated pentest traffic
(https://github.com/BaaRai/ARTEX). Standard library only, Python 3.9+.

## Layout
- `src/artex_shield/core.py` - Config, Shield: per-client scoring, sensors, throttle/block logic
- `src/artex_shield/signatures.py` - User-Agent, path and payload patterns
- `src/artex_shield/decoys.py` - canary paths, archive paths (an archive-only tripwire: a page a web archive captured
  and the site took down), credential honeytokens, lure credentials (one set per place planted,
  `lure:<place>` in the event), a decoy debug build, the inert decoy `.git/` (plain text, stored zlib; its lures are
  git-config, git-repo, git-history), tripwire tokens (plain hex: place, client, time, sealed with the secret) with the
  hidden field and the fake openapi.json that carry them, the decoy MCP server (`mcp_reply`: fixed JSON-RPC answers,
  `MCP_ANSWERS` in signatures.py), the decoy surfaces (a fake console at /admin, API at
  /api/internal and backup listing at /backup, plain data seeded with tripwire tokens, shown only to clients being
  stopped in enforce mode), callback names (with `callback_domain`, the fake openapi.json and the surfaces' configs name
  hosts `<token>.<domain>` of the client's own), the headers decoys wear (`decoy_headers`: `header_sample` keeps the
  shape of what the site sends, never a visitor's value; `site_headers`, `dress`), and snippets to plant them
- `src/artex_shield/body.py` - what a request body says, for `inspect_body`: charsets, JSON escapes, multipart, repeated
  fields, exempt fields; and for `encoding_probes`, in which encoding it says it (`spelling`); each port has the same
  (`body.js`, `Body.php`, `body.lua`); and `rpc_call`, the id and method of a JSON-RPC request, for the decoy MCP server
- `src/artex_shield/framing.py` - which kind of ambiguous framing a refused request's head has, for `framing_probes`; the
  server that refused it calls `Shield.malformed` (`proxy.py`, `clientError` in `ports/node/lib/middleware.js`, `log()`
  in `ports/openresty/lib/resty/artex_shield.lua`); `framing.js` and `framing.lua` are its ports, PHP has none
- `src/artex_shield/middleware.py` - WSGI and ASGI adapters
- `src/artex_shield/callbacks.py` - the callback receiver (logs requests to the callback names, answers 204, connects
  nowhere) and the DNS query-log reader; `src/artex_shield/timeline.py` - each client's history and the campaigns, read
  back from the event logs; `src/artex_shield/chain.py` - the tamper-evident event log (`event_chain`: `chain`, `seq`,
  `prev`, SHA-256 or HMAC of the line before); `src/artex_shield/evidence.py` - verify-log and the evidence bundle;
  `src/artex_shield/report.py` - abuse-report drafts from RDAP lookups (registries only, sends nothing);
  `src/artex_shield/dnscheck.py` - subdomain takeover check (names from a file or crt.sh, a small DNS client,
  dangling CNAMEs and services known by their unclaimed page); `src/artex_shield/cli.py` - the
  `artex-shield callbacks serve|read`, `timeline`, `verify-log`, `evidence`, `report`, `archive-tripwire` and
  `dns-check` commands
- `src/artex_shield/client_check.py` - optional client-side check: automation-reporting script, signed cookie
- `src/artex_shield/proxy.py` - `artex-shield-proxy`, the asyncio reverse proxy for non-Python sites; `Dockerfile`,
  `examples/wordpress/` (compose file and CI smoke test), `examples/proxy.toml`
- `tests/test_shield.py` - simulated traffic, fake clock, no network
- `tests/test_git_decoy.py` - the repository-dumper sensor and the decoy `.git/`, read back with git itself when installed
- `tests/test_tripwire.py` - the hidden-field tripwire and the fake openapi.json: tokens, detection, the decoy, and the
  WSGI and ASGI adapters (the proxy's part is in `tests/test_proxy.py`)
- `tests/test_cloud.py` - the cloud-credential sensor: AWS signatures, `X-Amz-*` headers and S3 host names, what AWS
  itself sends that never counts, and the paths and hosts a site takes them at
- `tests/test_decoy_surfaces.py` - the decoy surfaces: who sees them, each answer, signing in with a planted
  credential, what the events record, and the WSGI and ASGI adapters (the proxy's part is in `tests/test_proxy.py`)
- `tests/test_callbacks.py` - callback names: the setting, where the decoys name hosts, the receiver over HTTP and
  TLS on 127.0.0.1, DNS query logs, and the command
- `tests/test_campaigns.py` - campaign linking (`campaign_window`): who is linked, merges, blocking every address in a
  campaign, and the events' `first` and `issued`; sequence linking (`sequence_window`, `sequence_length`): an address
  going on with a blocked one's run of missing paths, and visitors on the same pages never linked
- `tests/test_body.py` - body inspection (`inspect_body`): each payload in each kind of body, the disguises of ARTEX's
  `wire/waf_evasion.go`, exemptions, what people really post, and the WSGI and ASGI adapters
- `tests/test_encoding.py` - encoding disguises (`encoding_probes`): forms declared as IBM037, IBM500 or UTF-16, one
  request sent in several encodings, and what ordinary clients send, which never counts
- `tests/test_race.py` - race bursts (`race_threshold`): copies of one state-changing request at once, and clicks,
  retries, parallel uploads and shared addresses, which never count. Real bursts, the last byte held back, are in
  `tests/test_proxy.py`, `ports/node/test/middleware.test.js`, `ports/php/tests/plugin.php` and
  `ports/openresty/tests/smoke.py`
- `tests/test_framing.py` - smuggling probes (`framing_probes`): the kind of each refused head, one kind soft and several
  hard, and who is never scored; ARTEX's own bytes over real sockets are in `tests/test_proxy.py`,
  `ports/node/test/middleware.test.js` and `ports/openresty/tests/smoke.py`
- `tests/test_ai.py` - AI endpoint sweeps (`ai_recon_threshold`): which paths, of how many kinds, and the LLM and MCP
  clients and dead links that never count; the decoy MCP server (`tripwire_mcp_paths`): who gets it, each answer, its key
- `tests/test_decoy_headers.py` - decoys that look like the site (`decoy_headers`): what is learned and never copied, what
  each decoy carries, and each one judged by ARTEX's own rules for telling a decoy, written out in `tests/deception.py`
- `tests/test_timeline.py` - `artex-shield timeline`: reading logs, rebuilding campaigns, histories, and the command
- `tests/test_evidence.py` - the event chain, `verify-log` (what breaks a chain and what does not) and evidence bundles
- `tests/test_report.py` - `artex-shield report`: RDAP lookups against a fake registry on 127.0.0.1, and the drafts
- `tests/test_dnscheck.py` - `artex-shield dns-check`: a fake resolver (UDP and TCP), service and crt.sh on 127.0.0.1
- `tests/test_proxy.py` - the proxy against a local origin on 127.0.0.1, and spec/vectors.json replayed through it
- `spec/vectors.json`, `spec/patterns.json`, `spec/SPEC.md` - the cases, signature patterns and rules every port must
  match; `tests/test_vectors.py` runs them
- `ports/node/` - the Node.js / Express port (no dependencies); `lib/patterns.json` is a copy of `spec/patterns.json`
- `ports/php/artex-shield/` - the WordPress plugin and PHP port (PHP 8.1+, no dependencies); `patterns.json` is a copy of
  `spec/patterns.json`, `patterns.php` its translation (`php ports/php/build.php`); `src/Guard.php` guards one request
  for the plugin and for `ports/php/examples/prepend.php` (any PHP site, through `auto_prepend_file`)
- `ports/openresty/` - the nginx edge module for OpenResty (`lib/resty/artex_shield.lua` and `lib/resty/artex_shield/`),
  state in lua_shared_dicts; `lib/resty/artex_shield/patterns.lua` and `unicode.lua` are generated by `build.py`;
  `examples/` (nginx.conf, WordPress compose file), `tests/nginx/` (configs for the HTTP-level tests)
- `examples/simulate.py` - campaign vs. legitimate-traffic soak; exits 1 if any legit request is stopped
- `docs/port-scans.md`, `examples/firewall/` - an optional nftables/iptables snippet that logs and drops crafted SYN
  scans (no TCP timestamp, or a small window) on the ports the site doesn't use; config only, nothing in the shield
  reads its log. `tests/test_docs.py` checks the page shows the files as they are, and cites the baseline's ARTEX commit
- `docs/version-strings.md` - hiding version strings: the proxy's `hide_headers` and `server_header`, and each common
  app's own settings; `tests/test_docs.py` checks it cites the baseline's ARTEX commit and shows the proxy's list
- `tools/artex_watch.py`, `tools/artex_baseline.json` - weekly check that ARTEX still does what the shield relies on
  (`.github/workflows/artex-watch.yml` files one `artex-drift` issue when it does not)
- `CHANGELOG.md` - what each release changed, and what an update changes with nothing turned on

## Commands
- Release: one number for everything. Change it in `src/artex_shield/__init__.py`, `pyproject.toml`,
  `ports/node/package.json`, `ports/openresty/lib/resty/artex_shield.lua` and `ports/php/artex-shield/` (the header of
  `artex-shield.php`, and in `readme.txt` the stable tag and a changelog entry), and give it a section in
  `CHANGELOG.md`; tests/test_docs.py checks they agree. Tag `v<number>` on `main` once CI is green there
- Tests: `python -W error -m unittest discover -s tests`
- Simulation: `python examples/simulate.py`
- ARTEX drift: `python tools/artex_watch.py check --artex <clone of BaaRai/ARTEX>`; after adapting the shield,
  `... baseline --artex <clone>`, put its commit in the line under README.md's ARTEX table (tests/test_docs.py
  checks they match) and commit both. A new ARTEX behaviour the shield answers gets a row in that table, with the
  ARTEX file it comes from. A detection built on another ARTEX fact adds that fact
  to `extract()` (and, if the shield must cover it, to `coverage()`). When `deception.rules_source` moves, read ARTEX's
  rules again into `tests/deception.py`, then change the hash there (tests/test_artex_watch.py checks they match).
  When api.txt changes, vendor it again into `ARTEX_API_WORDLIST` in signatures.py, with its commit in
  `ARTEX_API_WORDLIST_SOURCE`, then the Vectors steps
- Proxy latency: `python examples/bench_proxy.py`; update the numbers in README.md ("What it costs") if the proxy changes
- Vectors: `python spec/export_vectors.py` after a deliberate behaviour change (review the diff: it binds every port);
  CI runs `--check`. If signatures.py changed, also `cd ports/node && npm run sync-patterns`, copy
  spec/patterns.json to ports/php/artex-shield/ and run `php ports/php/build.php`, and run
  `python ports/openresty/build.py` (with Python 3.13: unicode.lua holds its Unicode data)
- Node port: `cd ports/node && npm test` (the Express example runs when `npm install --no-save express` is done)
- PHP port: `cd ports/php && php tests/vectors.php && php tests/vectors.php --files && php tests/vectors.php --cache
  && php tests/cost.php && php tests/plugin.php && php tests/prepend.php`; real WordPress runs in CI only
  (`tests/wordpress/`)
- OpenResty port: `cd ports/openresty && sh tests/run.sh` inside an OpenResty `-fat` image (resty); then, against
  `openresty -c tests/nginx/harness.conf`, `python3 tests/edge.py` (every vector over HTTP), and against
  `tests/nginx/smoke.conf`, `python3 tests/smoke.py` (four workers, enforce mode); `tests/static.py` runs
  `examples/static.conf` (see its docstring). See ports/openresty/README.md

## Rules
- No runtime dependencies. Optional integrations (e.g. Redis) go behind an extra.
- Every new sensor needs a test that it fires on hostile traffic AND a check that
  `examples/simulate.py` still reports 0 legitimate requests stopped.
- Soft signals must not be able to throttle on their own.
- Default mode stays `monitor`.
- Every port passes every case in spec/vectors.json; change the reference and the ports together.
- README.md "Which one fits your site" tells each kind of site what to use and how; keep its setup steps true
  when an option changes.
- A lure or deception feature stays inside README.md "The line it does not cross": it detects, deceives on our own
  server (plain data only: nothing executable, serialized or macro-bearing, no bombs or endless streams, no client
  bug) and reports, and never connects out to or runs anything on a client. It is off by default and gets a row in
  the "Lure intelligence and deception" table with the ArtexPot file it came from (tests/test_docs.py checks the rows).

## Roadmap
1. Shared state (Redis) so scores and blocks hold across Python and Node workers
