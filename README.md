# artex-shield

Detects and blocks [ARTEX](https://github.com/BaaRai/ARTEX)-style automated penetration-testing traffic in front of almost any website you run on your own server. It covers Python, WordPress, Node and PHP apps, static sites and anything behind nginx, and anything else through a reverse proxy. No dependencies.

ARTEX is a self-hosted, LLM-driven pentest platform: a planner breaks a goal into intents and workers run real scanners against the target. It is meant for authorised testing, but nothing stops someone pointing it at a site they do not own. This project is built from a read of its source and targets what it actually does on the wire.

## Which one fits your site

Every option is the same shield, held to the same test cases (`spec/vectors.json`). The signals, scores, decoys and blocks described below are the same in all of them.

| Your site | Use | Workers share scores and blocks |
| --- | --- | --- |
| A Python app: Flask, Django, FastAPI, Starlette, any WSGI or ASGI app | the middleware in this package | no, one set per process |
| WordPress | the plugin in `ports/php/artex-shield` | yes |
| A Node app: Express, Connect, plain `http` | `ports/node` | no, one set per process |
| Any other PHP site: Laravel, Symfony, Drupal, your own | `ports/php`, through PHP's `auto_prepend_file` | yes |
| A static site | OpenResty with `ports/openresty` | yes |
| Anything behind nginx | OpenResty with `ports/openresty` | yes |
| Anything else: Apache, Caddy, IIS, Java, Go, Ruby, a container | `artex-shield-proxy`, a reverse proxy in front of the site | one process, one set |

OpenResty and the proxy stop a request before any app sees it; the other options run inside the app. If your app runs several worker processes, prefer an option that shares scores and blocks. With the others, a block holds only in the worker that made it.

Where it does not reach:

- **Hosted static sites** (GitHub Pages, Netlify, an S3 bucket) give you no server to run it on, unless you control a server in front of them.
- **Stock nginx without Lua** cannot load the module. Switch to OpenResty, which reads the same configuration, or put the proxy between nginx and the app.
- **Apache, Caddy and IIS** have no module of their own; use the proxy.
- **No package registry** (PyPI, npm, the WordPress plugin directory) has it. Every option installs from a copy of this repository, best taken at a [release](https://github.com/maghrebiuchiha/ArtexShield/releases); [CHANGELOG.md](CHANGELOG.md) says what each one changed.

### Install and set up

Every option starts in **monitor mode**: it logs what it would stop and stops nothing. Run it for a week, then switch to enforce if the log shows no visitor you would have stopped.

Behind a load balancer, CDN or TLS terminator, list its addresses as **trusted proxies**, or every visitor looks like the proxy.

Choose a **secret**, a long random string you keep. It makes the canary paths and fake credentials you plant on your pages ("Plant the decoys").

**A Python app** (Python 3.9 or newer)

```bash
pip install .                                             # from a copy of this repository
```

```python
from artex_shield import Config, Shield, ShieldASGI, ShieldWSGI, make_canaries

shield = Shield(Config(mode="monitor", canary_paths=make_canaries("a-long-random-string-you-keep")))
app.wsgi_app = ShieldWSGI(app.wsgi_app, shield)               # Flask
# application = ShieldWSGI(get_wsgi_application(), shield)   # Django, in wsgi.py
# app.add_middleware(ShieldASGI, shield=shield)               # FastAPI, Starlette
```

Events go to the `artex_shield` logger. See "Quick start".

**WordPress** (WordPress 6.0 and PHP 8.1 or newer)

```bash
cd ports/php && zip -r artex-shield.zip artex-shield
```

Upload `artex-shield.zip` under Plugins → Add New Plugin → Upload Plugin, and activate it. It makes a secret and starts in monitor mode, with every decoy off. Settings → ARTEX Shield sets trusted proxies, turns on the decoys (canaries and honeytokens) and the rest, lists events and blocks, and switches to Enforce. See [ports/php/README.md](ports/php/README.md).

**A Node app** (Node 20 or newer)

```bash
npm install /path/to/ArtexShield/ports/node
```

```js
const { Shield, artexShield, makeCanaries } = require("artex-shield");
app.use(artexShield(new Shield({ mode: "monitor", canaryPaths: makeCanaries("a-long-random-string-you-keep") })));   // before other middleware
```

Events go to stderr. For plain `http` servers and the decoys, see [ports/node/README.md](ports/node/README.md).

**Any other PHP site** (PHP 8.1 or newer)

Copy `ports/php` to the server, say to `/opt/artex-shield`, and set this in `php.ini` or the PHP-FPM pool:

```ini
auto_prepend_file = /opt/artex-shield/examples/prepend.php
```

Set `ARTEX_SHIELD_SECRET` in PHP's environment, and restart PHP-FPM. Events go to the PHP error log; set `ARTEX_SHIELD_MODE=enforce` when ready. `ARTEX_SHIELD_SECRET=... php /opt/artex-shield/examples/decoys.php` prints what to plant. See [ports/php/README.md](ports/php/README.md).

**A static site** (Docker, from a copy of this repository)

```bash
docker run -d -p 80:8080 -e ARTEX_SHIELD_CANARY_SECRET='a-long-random-string-you-keep' \
  -v "$PWD/ports/openresty/lib:/opt/artex-shield/lib:ro" \
  -v "$PWD/ports/openresty/examples/artex_settings.lua:/opt/artex-shield/artex_settings.lua:ro" \
  -v "$PWD/ports/openresty/examples/static.conf:/usr/local/openresty/nginx/conf/nginx.conf:ro" \
  -v /path/to/your/site:/var/www/site:ro \
  openresty/openresty:1.27.1.2-bookworm-fat
```

Events go to the container's log; add `-e ARTEX_SHIELD_MODE=enforce` when ready. Without Docker, install OpenResty and use `ports/openresty/examples/static.conf` as its `nginx.conf`.

**Anything behind nginx** (OpenResty 1.21.4 or newer)

Run OpenResty in place of nginx; it reads the same configuration. Copy `ports/openresty/lib` to `/opt/artex-shield/lib`, then add:

```nginx
error_log logs/error.log warn;                 # the shield's events are logged at warn

http {
    lua_shared_dict artex_shield        64m;
    lua_shared_dict artex_shield_blocks 16m;
    lua_package_path "/opt/artex-shield/lib/?.lua;;";
    init_by_lua_block { require("resty.artex_shield").configure({mode = "monitor", canary_secret = "a-long-random-string-you-keep"}) }

    server {
        access_by_lua_block { require("resty.artex_shield").access() }
        log_by_lua_block    { require("resty.artex_shield").log() }
        location / {
            proxy_pass http://your-app;
            proxy_set_header X-Forwarded-For $remote_addr;
        }
    }
}
```

`ports/openresty/examples/nginx.conf` is a whole configuration. See [ports/openresty/README.md](ports/openresty/README.md).

**Anything else** (Python 3.9 or newer, or Docker)

```bash
pip install .                                             # from a copy of this repository
artex-shield-proxy --backend http://127.0.0.1:8000 --listen 0.0.0.0:8080

# or in Docker:
docker build -t artex-shield-proxy .
docker run -d -p 8080:8080 -e ARTEX_SHIELD_BACKEND=http://your-site:80 artex-shield-proxy
```

Send your traffic to port 8080, and stop the site being reachable any other way. Events go to stderr; set `ARTEX_SHIELD_MODE=enforce` when ready. `artex-shield-proxy --print-decoys` prints what to plant. See "In front of any website".

### How each one is tested

Each port has a CI job that replays every case in `spec/vectors.json`, the decisions the Python test suite makes. Most also run the port in front of a real site.

| CI job | Runs `spec/vectors.json` | In front of a real site |
| --- | --- | --- |
| `test` (Python 3.9, 3.11, 3.13) | against the shield; `examples/simulate.py` checks no legitimate request is stopped | |
| `proxy` | through `artex-shield-proxy` over HTTP | WordPress in Docker |
| `node` (Node 20, 22, 24) | against the port | the Express and `http` examples |
| `php` (PHP 8.1, 8.3, 8.5) | with state in memory, in files and in the object cache | the plugin and `prepend.php` under PHP's built-in server |
| `wordpress` (WordPress 7, PHP 8.2 and 8.5) | | the plugin on real WordPress |
| `openresty` (OpenResty 1.21.4 and 1.27) | against the port, and through nginx over HTTP | four workers in enforce mode, a static site, and WordPress |

## The air-defence layout

| Layer | Role | In this project |
| --- | --- | --- |
| Radar | See everything, score what looks wrong | Sensors: signatures, header shape, payloads, 404 enumeration fast and slow, request cadence, optional TLS fingerprint |
| IFF | Tell friend from foe | Allowlists, plus authorised assessments verified by reference, source range and time window |
| Decoys | Draw fire away from real assets | Canary paths planted in `robots.txt`, hidden links and JS bundles; lures, tripwires and decoy surfaces (see "Lure intelligence and deception") |
| Tracking | Follow each contact | One decaying threat score per client (IPv4 address, IPv6 /64); optionally, a block widens to the /56 or /48 when one operator keeps changing /64 |
| Fire control | Respond in proportion | Pass, then throttle (429), then block (403) with doubling block times; refuse a single request (403) without touching the address |
| Command post | Share the picture | JSON event log (hash-chained if you want), callback hook, one nginx deny file shared by all workers; timelines, evidence bundles and abuse-report drafts |

Soft signals cannot stop a request on their own, however many fire or however long a client runs. A block needs either one unambiguous signal (a canary hit, a scanner signature) or several weaker ones adding up.

## What ARTEX does, and how each habit is used

| ARTEX behaviour | Where in its source | Defence |
| --- | --- | --- |
| API-harvest scripts send `Mozilla/5.0 (spa-api-recon)` and `(spa-api-recon spider)` | `skills/api-recon/scripts/` | Blocked on sight |
| The harvester pulls quoted `/api…`, `/admin…`, `/v1…` strings out of JS bundles and requests them | `harvest_static.py` | `js_trap()` plants a dead constant in that exact shape; the first request to it is a block |
| Ships sqlmap, ffuf, nuclei, katana, httpx, dalfox, nmap | `Dockerfile` | Default User-Agents blocked on sight |
| Opt-in label `ARTEX-Assessment/1.0 (engagement=REF)` | `config/task_user_agents.go` | Friendly only if reference, source range and time window all match a record you configured; otherwise hostile |
| Noise profiles pace requests evenly at 2, 5 or 20 per second with at most 250 ms jitter | `egress/egress.go` | Cadence sensor (even spacing) and flood sensor |
| On 429 it honours `Retry-After`, and gives up when the wait exceeds 10, 30 or 60 s | `egress/egress.go` | Throttle replies always ask for at least 120 s; clients that keep coming anyway escalate to a block |
| Probes API docs, admin and debug routes | skills, prompts | Scored only when your app answers 404, so routes you really serve cost nobody anything |
| Browser disguise from Go and Python clients | recorded MITM proxy, scripts | Browser User-Agent without `Accept-Language` is flagged |
| Runs its API recon wordlist (126 paths) and must try at least 50 of them before it may call a site's routes exhausted | `skills/api-recon/wordlists/api.txt`, `agent/discovery_gate.go` | 8 paths from the list that your site answers 404 to within 10 minutes score 60, hard (`artex:api-wordlist`). Paths you serve never count |
| Runs an HTTP method matrix (GET, POST, PUT, PATCH, DELETE, OPTIONS) on every route it finds | `agent/discovery_gate.go` | 4 methods on one path within 5 minutes, most answered 404, 405 or 501, score 40, hard (`behavior:method-matrix`). Methods your app answered there and CORS preflights never count |
| Looks for parameters each route takes, from your JS and live traffic, then by trying more | `agent/discovery_gate.go`, `skills/api-recon/SKILL.md` | 12 names on one path within 10 minutes that your own pages never send score 40, hard (`behavior:parameter-guessing`). Tracking tags, cache-busters and searches never count |
| Opening probe when the goal mentions a CTF or a console: the target, then `HEAD` on `/login`, `/signup`, `/app` and `/docs` inside 4 s, with Go's User-Agent | `server/target_fingerprint.go` | Recognised within 10 s: 40 points, soft alone, hard with any other signal (`artex:opening-probe`), so as ARTEX sends it, it is throttled at once |
| Takes apart compiled artifacts it downloads (ELF, PE, Mach-O) with Ghidra, for endpoints, keys and debug flags | `skills/ghidra/SKILL.md` | A decoy debug build of a Windows agent, mentioned only in robots.txt, an HTML comment and your JS bundle: fetching it blocks at once, whatever `block_score` is (`decoy:debug-build`) |
| Sends every paced request with a User-Agent of the operator's choosing (`ARTEX_TARGET_USER_AGENT`) | `egress/egress.go` | Nothing in the decoys or the behaviour sensors depends on the User-Agent; the signatures were always the weak layer |
| Rotates its egress address through a pool of proxies | `server/proxy_pool.go` | Tripwire tokens and lures say what one client took and another used, which links the addresses (`campaign_window`); IPv6 block widening for /64s inside one /56 or /48 (`v6_escalate_after`) |
| Its operator moves it to another exit address by activating another proxy in the pool (by hand: the agents are rebuilt onto the new global proxy, and the pool's health check only probes an entry and learns its exit address); the task goes on from there | `server/proxy_pool.go`, `server/proxy_check.go` | Sequence linking (`sequence_window`, off by default): an address told 6 missing paths in a row (`sequence_length`), in the order a blocked one asked for them, is blocked and joins its campaign (`sequence:continues=<address>`). Pages your site serves are in no one's sequence, so visitors on the same pages are never linked |
| Reads a domain's archived URLs passively, never touching the site (bbot's `wayback` module), and works through what it finds | `skills/bbot-recon/SKILL.md` | An archive-only tripwire (`archive_paths`, off until listed): a page the Wayback Machine captured and you then took down. Only the archive knows it, so a request for it blocks at once (`decoy:archive-url`). `artex-shield archive-tripwire` makes it and prints the steps |
| Sweeps subdomains from certificate transparency and other public sources, then runs a takeover pass over them (`-p baddns-heavy`) | `skills/bbot-recon/SKILL.md` | `artex-shield dns-check` finds yours first: CNAMEs whose target does not exist, and services that show their page for a name no one has claimed. It asks only about names under your domain |
| Records the site's `Server` header in its target fingerprint, and turns a vendor's fix into an exploit for the builds before it (a known CVE with no public exploit, a backport gap) | `server/target_fingerprint.go`, `skills/patch-diff/SKILL.md` | The proxy's `hide_headers` and `server_header` (off by default) take version headers out and send one `Server` for every answer; [docs/version-strings.md](docs/version-strings.md) for the strings each app writes itself |
| Its capture proxy's rewrite rules can set any request header but a short list (`Host`, `Content-Length`, the hop-by-hop headers, `Proxy-*`): `Sec-Fetch-Site` too, so every request can claim a page sent it | `docs/traffic-rewrite-rules.md` | Such requests are never scored, so the induced budget limits them: 60 misses (404s and refusals) per 10 minutes for each kind, then they are refused |
| Sends a request that a filter refused again in up to 16 disguises: a form body in IBM037, IBM500 or UTF-16, letters in JSON as `\uXXXX`, quoted or added `Content-Type` parameters, odd multipart headers, repeated parameters, tiny chunks | `wire/waf_evasion.go` | `inspect_body` (off by default) reads form, JSON and multipart bodies as your app would, then looks for payloads: 50 points, hard. `encoding_probes` (off by default) scores the disguise itself, 60, hard: a form in such a charset, or one request in three encodings within 10 minutes |
| Writes a payload in look-alike characters, fullwidth, Cyrillic or Greek, to see whether each layer of an app brings text to one form (an opt-in skill) | `skills/homoglyph/scripts/homoglyph.py` | Fullwidth characters are read as the ASCII they stand for, in the URL and in inspected bodies. Cyrillic and Greek are not (see "Limits") |
| Tests for race conditions with up to 32 requests let go at the same moment, the last byte of each held back or all in one HTTP/2 packet, for up to 25 rounds | `wire/race.go` | `race_threshold` (off by default; 10 is reasonable): that many copies of one POST, PUT, PATCH or DELETE within a fifth of a second score 40, hard (`behavior:race-burst`). It sees the race; only your app can prevent it (see "Race bursts") |
| Smuggles a request inside another in six forms: both lengths at once, two lengths, a `Transfer-Encoding` with a tab or a space before its colon | `wire/attack_v2.go` | The proxy refuses all six, as current nginx and Node do. `framing_probes` (off by default) also scores who sent them: the first kind 20, soft, each other kind within 10 minutes 60, hard, so one malformed request stops no one |
| Looks for AI features to attack: chat, retrieval (RAG) and MCP paths | `traffic/ai_surface.go`, `skills/ai-app-security/SKILL.md` | `ai_recon_threshold` (off by default; 5 is reasonable): that many of these paths, of 2 kinds or more, that your site answers 404 to within 10 minutes score 60, hard (`recon:ai-endpoints`). Paths you serve never count |
| Lists an MCP server's tools and files without signing in, calls them, and reads files through them | `skills/ai-app-security/SKILL.md` | A decoy MCP server (`tripwire_mcp_paths`, off until listed): fixed JSON that runs and opens nothing, with a key of the client's own that blocks whoever uses it (`tripwire:mcp`) |
| Tells a decoy by what it lacks: a path named only where a browser shows nothing, whose answer has fewer than half of the headers the site's other answers share | `traffic/deception.go` | `decoy_headers` (off by default) gives every decoy the headers of your own pages, with new request ids, nonces and cookies. A path named in your JavaScript is taken for the site's own, so plant there first |
| Resumes a paused or interrupted task where it left off, days later if need be | `server/engine.go`, `server/task_control.go`, `agent/planner.go` | An address's blocks are remembered for a week after the last one ends, also once its track is gone, so the resumed campaign gets the doubled block |

Checked against ARTEX at [`1a42d611f241`](https://github.com/BaaRai/ARTEX/tree/1a42d611f2415dbcf42896abe0bd2aab6a1568f2) (22 December 2026), the commit `tools/artex_baseline.json` records. The weekly check below says when ARTEX has moved on in a way that matters.

## Keeping up with ARTEX

This shield is only as good as its reading of ARTEX, and ARTEX changes. `.github/workflows/artex-watch.yml` runs every Monday: it clones ARTEX, and `tools/artex_watch.py` reads it as text (it never runs ARTEX code) and checks two things.

- **Has anything the shield relies on changed?** It compares against `tools/artex_baseline.json`:
  - the User-Agents: the harvester and spider, the update check, the assessment label, and the opening probe, which sets none and so sends Go's own;
  - the pacing profiles, the jitter cap and the `Retry-After` handling (`egress/egress.go`);
  - the harvest patterns (`skills/api-recon/scripts/harvest_static.py`);
  - every path in the API recon wordlist (`skills/api-recon/wordlists/api.txt`);
  - the discovery gate (`agent/discovery_gate.go`): how many wordlist entries a worker must run, the checks it must record, and the methods of its method matrix;
  - the opening probe (`server/target_fingerprint.go`): the paths it tries, in order, the requests it makes for each (a `HEAD`, then a `GET` only after a 405), what turns it on, and its time limits;
  - the forms it disguises one payload in, and the charsets among them (`wire/waf_evasion.go`);
  - the look-alike characters its homoglyph skill writes a payload in (`skills/homoglyph/scripts/homoglyph.py`);
  - how many requests it races at once, how many rounds, and by which means (`wire/race.go`);
  - the requests it smuggles with, and the header names that disguise one (`wire/attack_v2.go`);
  - the paths and MCP methods it knows an AI endpoint by, and the MCP methods its skill has the agent call (`traffic/ai_surface.go`, `skills/ai-app-security/SKILL.md`);
  - the rules by which it tells a decoy: the headers it compares, the links it takes for traps, and how many answers it needs first (`traffic/deception.go`);
  - the tools the Dockerfile installs, the compiled artifacts the ghidra skill takes apart (`skills/ghidra/SKILL.md`), and whether the browser runs headless or hides `navigator.webdriver`.

  Code the shield depends on but cannot reduce to a value (the backoff, the jitter, the endpoint extraction, the opening probe, the smuggling probe, the decoy rules) is compared by a hash of its source.
- **Does the shield still cover it?** Each User-Agent must match a signature, each pacing profile must trip the flood or cadence sensor and give up before the shield's `Retry-After`, ARTEX's current harvest rules must still pick up every canary shape, the copy of the API wordlist in `signatures.py` must hold exactly the paths ARTEX's does, a worker must still need at least as many wordlist entries as the wordlist sensor counts, its method matrix must still be methods the method-matrix sensor counts, enough of them to fire it, the opening probe must still be a GET, then a HEAD on each of the four paths the opening-probe sensor waits for, finished inside its window, and the ghidra skill must still take Windows (PE) binaries, as the decoy debug build is one. Each disguise must be one the shield has an answer to, and each charset one it decodes; the payload scan must still read every fullwidth character the homoglyph skill writes; ARTEX must still race at least as many requests as the lowest `race_threshold` counts; `framing_probes` must tell every form it smuggles with; the shield's AI paths must be exactly ARTEX's, each as sure a sign here as there; the decoy MCP server must answer every method the skill calls; and decoys must wear every header ARTEX compares.

If anything changed, it opens one issue labelled `artex-drift` that lists exactly what: each changed value before and after, each wordlist path or tool added or removed, each gap, and a link to the upstream diff. The issue is updated when the findings change, left alone while they stay the same, and closed when none are left. If ARTEX cannot be cloned at all, that is reported too.

Once the shield is adjusted, record the new state, put its commit in the line under the table above (the tests check that they match), and commit both:

```bash
git clone --depth 1 https://github.com/BaaRai/ARTEX /tmp/artex
python tools/artex_watch.py check --artex /tmp/artex      # what changed
python tools/artex_watch.py baseline --artex /tmp/artex   # accept it
```

## Development

```bash
pip install -e .                          # once: the tests and the simulation import the package
python -m unittest discover -s tests      # the Python package, every case in spec/vectors.json, and the READMEs
python examples/simulate.py               # a campaign among legitimate traffic; exits 1 if any visitor is stopped
```

Each port's own tests are listed in its README.

## Quick start

```python
from artex_shield import Shield, Config, ShieldWSGI, make_canaries, make_debug_build

canaries = make_canaries("a-long-random-secret-you-keep")
build = make_debug_build("a-long-random-secret-you-keep")
shield = Shield(Config(
    mode="monitor",                      # log only; switch to "enforce" after a week of clean logs
    canary_paths=canaries,
    debug_build_paths=[build],           # a decoy download (see "Plant the decoys")
    trusted_proxies=["10.0.0.0/8"],      # only if you sit behind your own proxy or load balancer
    exempt_paths=["/healthz"],
))

app.wsgi_app = ShieldWSGI(app.wsgi_app, shield)            # Flask
# application = ShieldWSGI(get_wsgi_application(), shield)  # Django, in wsgi.py
# app.add_middleware(ShieldASGI, shield=shield)              # FastAPI / Starlette
```

`ShieldASGI` checks WebSocket handshakes as well as HTTP requests: a blocked address cannot open a socket, and a handshake that would be stopped is closed before it is accepted. Messages sent over an open socket are not inspected.

Events go to the `artex_shield` logger as one JSON object per line. They are written, and your `on_event` callback is called, after the shield's lock is released, so a slow log handler or callback delays only its own request. One client cannot fill the log: the events that can come with every request it sends (`score`, `throttle`, `blocked` in monitor mode, `refuse`, `decoy`) are capped at `event_budget` (100) per address per half-life, and the first after the cap carries `held`, how many were left out. Blocks are always logged; `event_budget=0` lifts the cap. Every stopped request carries a short reference, also shown to the client, so a wrongly blocked user can quote it to you.

### Behind a proxy

The shield scores one client per address, so it has to see the visitor's address and not your proxy's. List your proxies in `trusted_proxies`; `X-Forwarded-For` is then read from them and from nobody else. Entries with a port (`203.0.113.7:44321`, `[2001:db8::7]:443`) are understood.

A request is passed unscored when no address identifies its sender: the peer is one of your trusted proxies and the header names no client, or there is no peer address at all. Scoring it would put every visitor on one track, and one scanner would block them all. Each such request counts in `stats["unidentified"]`, and an `unidentified` event is logged once per half-life. If you see it, the shield is not protecting those requests, so fix the proxy configuration.

An app server bound to a unix socket reports no peer address. Add `"0.0.0.0/32"` to `trusted_proxies` to take `X-Forwarded-For` from that socket.

### Exempt paths

`exempt_paths` entries cover a path and everything under it, by whole segments: `"/static"` covers `/static` and `/static/app.js`, and not `/static-admin` or `/static/../api`. Nor does it cover `/static/..;/api`, which Tomcat, Jetty and Spring read as `/api`, or the other spellings of `..` some server reads as one (cut short by a NUL, or with dots and spaces after it). An entry must start with `/` and name something below the root; `""` and `"/"` are rejected because they would switch the shield off.

A request for an exempt path is never scored, but it does not lift a block: a client blocked for what it did elsewhere is blocked there too. To let an address through whatever it does, put it in `allow_cidrs`.

### Requests a page made the browser send

Canary paths are public by design: they sit in `robots.txt` and in your JavaScript. So anyone can put `<img src="https://your-site/that-canary">` on a page of their own, or in a forum post on yours, and every visitor's browser will request it. If that counted against the visitor, any stranger could have your visitors blocked. The same goes for attack-looking URLs, admin paths and piles of dead links.

Browsers say when a page, not the person, started a request (the `Sec-Fetch-*` headers; without them, on plain HTTP or an old browser, the `Origin` a posted form carries and the `Referer`). The shield treats a request as induced when it was started from another site, or is something a page of your own site embeds, such as an image or a frame. An induced request:

- is never held against the visitor: no score, no 404 counted, no block;
- is refused on its own, with a 403, if it trips a hard signal (a canary, a dotfile, a payload, a scanner User-Agent). It never reaches your app. The decision's action is `refuse`;
- counts against the address's induced budget: `induced_budget` (60) of these answered 404 or refused, per `induced_window` (10 minutes), and 20 times as many in all. Past either, the address's induced requests of that kind are refused (`behavior:induced-over-budget`) until the window ends. Those that claim one of your own pages embeds them (`Sec-Fetch-Site: same-origin`) have a budget of their own, so a page elsewhere full of dead links to your site costs its visitors those links and never your own pages' images. Nothing is ever scored or blocked for it. `induced_budget=0` turns it off.

An address typed or bookmarked, a click inside your site, your site's own scripts, and any client that sends none of these headers are scored as before.

The cost: these headers are the client's word. A tool that marks its requests as induced keeps its address clean: it is never blocked for them. The budget is what holds it: 60 paths it guesses that miss, or 60 payloads refused, every 10 minutes for each of the two kinds, and then its induced requests are refused until the window ends. A client that does not pretend is blocked after one or two payloads. Set `score_induced=True` to score these requests like any other; your visitors can then be blocked by a page they merely looked at.

If you call `check()` and `observe()` yourself, pass the decision's flag and method on, with the answer's Content-Type: `shield.observe(ip, path, status, decision.induced, content_type, decision.method)`. The method matrix (see "Scoring") needs the method, and the decision leaves it empty for a CORS preflight, which must never count.

### Monitor mode

Monitor mode reports what enforce mode would do, and stops nothing. Two details keep the report honest. A client over the throttle score is reported as `throttle` on each request, but is not scored for ignoring a wait nobody told it about. An address enforce mode would have blocked keeps its score frozen, as it would be, and its later requests are reported as `blocked` events: every one that carries a hard signal, and the rest once per half-life. A person who browses on normally while "blocked" is what a false positive looks like in the log.

### Client-side check (optional)

Off by default. When on, a small script on your HTML pages looks for the marks browser automation leaves, and the shield gives the browser a signed cookie saying the check ran:

- `navigator.webdriver`, which WebDriver, Playwright and Puppeteer set by default;
- the globals PhantomJS, Nightmare, Chrome automation and Playwright add;
- the properties Selenium and ChromeDriver leave on the document.

API calls then tell the shield something it cannot see otherwise:

- **`client:no-check`:** an API call that a page's script made, from a client that loaded your pages but never completed the check. Something is replaying what a browser would do without running your scripts.
- **`client:automation-reported`:** an API call from a client whose check reported automation.

Both are soft signals: 20 points, once per half-life, inside the soft cap, so they never throttle or block on their own. They add to hard evidence. In the simulation, a scraper replaying the API without running the page's script is let through until one probe for `/swagger.json` joins them.

```python
from artex_shield import Config, client_check_tag

config = Config(client_check=True,
                client_check_secret="another-long-random-secret",   # the same on every worker
                client_check_api_prefixes=["/api"])
client_check_tag(config)   # '<script src="/_artex/check.js" async></script>': put it on every HTML page
```

The middleware serves the script at `/_artex/check.js` and answers the check at `/_artex/check` itself; neither reaches your app. To inline the script instead (with a CSP nonce, say), put `artex_shield.client_check.script("/_artex/check")` inside your own `<script>` element. Pass the response's Content-Type to `observe()` if you call it yourself: the shield needs to know which clients were served HTML.

**Visitors without JavaScript are never affected.** Only API requests that a page's script made are judged: fetch and XHR calls, which browsers mark `Sec-Fetch-Mode: cors` with an empty destination. A browser with JavaScript off sends only navigations (links, forms, typed addresses) and subresource loads (images, stylesheets), and those are never judged, with or without the check. Browsers too old to send `Sec-Fetch-*` give themselves away by asking for HTML, images or CSS. The tests check this directly: a visitor without JavaScript gets the same decision on every request with the check on and off.

Also never judged:

- clients that never loaded an HTML page (API integrations);
- the first `client_check_grace` seconds (30) after a client's first page, so the page's own first calls are not judged before its script has run;
- requests another site's page made (see "Requests a page made the browser send").

The cookie is `HttpOnly`, `SameSite=Lax`, `Secure` over HTTPS, signed with `client_check_secret`, and good for `client_check_ttl` (a day). It records when it was issued and what was reported; editing either breaks the signature. Without a secret, each worker makes its own, and a cookie then only counts on the worker that set it.

### Attack payloads in request bodies (optional)

Payloads in the URL are always looked for. With `inspect_body` on, so are payloads in form, multipart and JSON bodies: SQL injection, XSS, traversal, command and template injection, cloud metadata addresses, JNDI lookups and callback domains. It is off by default, because some fields hold code or HTML on purpose, and those have to be named first.

The body is read the way your app would read it before anything is matched. ARTEX's `waf_differential` tool takes a request a filter blocked and sends it again in up to 16 disguises (`wire/waf_evasion.go`, checked at [`8bb3ddeb84ba`](https://github.com/BaaRai/ARTEX/tree/8bb3ddeb84ba19ae89c4e9aabab804c9b0a0a2ad)), so:

- a form declared as IBM037, IBM500 or UTF-16 is decoded, and read as plain text too, since many apps ignore the charset;
- JSON `\uXXXX` escapes are undone, and both of a repeated key are read;
- a multipart form is read whatever its quoting, spacing and letter case;
- a field sent twice is read value by value, and joined with commas as ASP.NET joins it;
- fullwidth characters are read as the ASCII they stand for too, as in the URL (see "Scoring");
- the proxy undoes chunked encoding before the shield sees the body, as every web server does.

The first kind of payload in a body scores 50 (`body:sqli`, `body:xss` and so on) and any other 0. One body can therefore get a client throttled, never blocked, by its payload alone; a client that goes on is blocked. The event also says where it was: `body:field=<name>`.

**Name the fields and paths where people write code.** Run in `monitor` mode first and look at the `body:field=` labels of people you know.

- `body_exempt_fields`: the field's whole name, or any part of it between dots and brackets (`content` covers `post[content]`). In JSON, everything under that key.
- `body_exempt_paths`: no body sent to these paths, or below them, is inspected. `exempt_paths` still leaves out the whole request.

Exempt fields are still searched for honeytokens. The contents of an uploaded file are never inspected, only its name.

In `examples/simulate.py`, 45 clients write to a contact form with nothing exempt (apologies, stack traces, SQL errors, the `curl` commands they ran), 6 editors save posts with scripts and embeds in an exempt `content` field, and 10 people save code under an exempt path. None is stopped. With nothing exempt, every post and every snippet is, which is why it is off until you have looked.

What it does not see: anything past `inspect_body_limit` (16 KB by default; a client can pad a body, as with any such limit), XML and other types, a body sent compressed, and payloads in an exempt field. Each KB takes up to 2 ms in the Python versions (the most when fullwidth characters are mixed in, as the text is then read twice over), on the one core that serves everyone, so raise the limit with care.

Turning it on, per kind of site:

- **A Python app**: `Config(inspect_body=True, body_exempt_fields=["content"], body_exempt_paths=["/editor"], ...)`.
- **artex-shield-proxy**: the same names under `[shield]`, or `ARTEX_SHIELD_INSPECT_BODY`, `ARTEX_SHIELD_INSPECT_BODY_LIMIT`, `ARTEX_SHIELD_BODY_EXEMPT_FIELDS` and `ARTEX_SHIELD_BODY_EXEMPT_PATHS`.
- **WordPress**: "Request bodies" in Settings → ARTEX Shield. The fields of WordPress's own editors (`content`, `excerpt`, `newcontent`, `customized`) are exempt from the start; add your page builder's.
- **Any PHP site** (`ports/php/examples/prepend.php`): the four variables above. PHP has parsed a multipart form before any script runs, so its fields are inspected but uploads' file names are not.
- **OpenResty**: the four variables above in `artex_settings.lua`; `examples/nginx.conf` passes them on with `env` lines.
- **Node**: `inspectBody: true`, `bodyExemptFields`, `bodyExemptPaths`, `inspectBodyLimit`.

### Encoding disguises (optional)

The disguises themselves are a sign, whatever they hide. With `encoding_probes` on, two more things are hard signals, 60 points each (`wire/waf_evasion.go`, checked at [`3657df562e14`](https://github.com/BaaRai/ARTEX/tree/3657df562e14e4ff52ddc90b3838e0778dcaae74)):

- **A form declared as IBM037, IBM500 or UTF-16** (`encoding:form-ibm037`, `encoding:form-ibm500`, `encoding:form-utf-16`). No browser sends one: a page's `accept-charset="utf-16"` still sends UTF-8, and says nothing about it. Two are enough for a block.
- **One request in three different encodings from one client within ten minutes** (`encoding:variants`). ARTEX's `waf_differential` sends the request a filter blocked, then each variant of it, one after another. The shield compares what the bodies say, so it knows them for the same request in another charset, with a quoted or added `Content-Type` parameter, with letters written as JSON escapes, with its JSON keys sorted, or with odd case or spacing in a multipart header. It needs no payload it knows, so it also catches a run whose payload no pattern matches.

What ordinary clients differ in never counts as another encoding: `charset=utf-8` or none, a new multipart boundary, header names in small letters, fields in another order, spaces in JSON, and the escapes that JSON libraries write (quotes, `<`, `&`, `é`, emoji, never a letter or a digit). Sending the same body again and again is one encoding. JSON in UTF-16, which some .NET services send, is not a form.

In `examples/simulate.py`, 20 offices where a browser, a phone app and programs in several languages post the same event from one address, 5 services posting UTF-16 JSON, and 20 people pressing "send" again are never stopped. Neither is a bank's mainframe that posts its orders as IBM037 forms, because the site lists that path:

```python
Config(encoding_probes=True, encoding_ignore_prefixes=["/edi"])
```

`encoding_ignore_prefixes` is for paths that really take such forms; neither signal counts there. Leave the feature off, or run in `monitor` mode first, if you do not know whether any partner sends them.

What it does not see: three encodings spread over more than ten minutes, over several addresses, or among more than 16 other requests with a body; chunked encoding, which servers undo first; and only two variants of one request, which are let pass on purpose, since two programs behind one address can differ that much. It reads the first 16 KB of each form, multipart and JSON body, which takes the Python versions 1 to 5 ms when a body is that long, and next to nothing for an ordinary form.

Turning it on:

- **A Python app**: as above.
- **artex-shield-proxy**: `encoding_probes = true` and `encoding_ignore_prefixes` under `[shield]`, or `ARTEX_SHIELD_ENCODING_PROBES=1` and `ARTEX_SHIELD_ENCODING_IGNORE_PREFIXES`.
- **WordPress**: "Encoding disguises" in Settings → ARTEX Shield.
- **Any PHP site** (`ports/php/examples/prepend.php`): the same two variables. PHP parses a multipart form before any script runs, so odd case and spacing inside one are not seen; the rest is.
- **OpenResty**: the same two variables in `artex_settings.lua`; `examples/nginx.conf` passes them on with `env` lines.
- **Node**: `encodingProbes: true` and `encodingIgnorePrefixes`.

### Race bursts (optional)

ARTEX tests for race conditions by sending the same request many times at the same moment: a coupon redeemed 20 times before the first redemption is saved. Its `RaceHTTP` tool holds back the last byte of up to 32 copies, each on a connection of its own, and lets them all go together, for up to 25 rounds (`wire/race.go`, checked at [`3657df562e14`](https://github.com/BaaRai/ARTEX/tree/3657df562e14e4ff52ddc90b3838e0778dcaae74)). With `race_threshold` set (10 is a reasonable number), that many copies of one POST, PUT, PATCH or DELETE from one client within a fifth of a second score 40, `behavior:race-burst`. So one burst of ten stops no one by itself; of 32 copies the first 19 pass, and the last eight and everything after them are blocked.

**This sees a race. It does not prevent one.** The first copies have reached your app before there is anything to count, and two can be enough. The fix is in the app, and holds against races the shield never sees:

- **Let the database decide, in one step.** `UPDATE coupons SET used_at = now() WHERE code = ? AND used_at IS NULL`, then look at how many rows changed. Not a `SELECT` first and an `UPDATE` after it.
- **Lock what you read before you write it**: `SELECT balance FROM accounts WHERE id = ? FOR UPDATE`, inside the transaction that changes it.
- **Make the second one impossible**: a unique constraint on (user, coupon), so the second insert fails whatever the timing.
- **Take an idempotency key** on payments, orders and the like: the client sends one key per intention, you store it under a unique constraint with the answer, and a repeat gets the first answer again. Retries and double clicks are then harmless too.

**Copies are the same in everything**: path, query, cookies, every other header, and the whole body. (Headers a proxy or CDN writes anew on each request, such as `X-Request-Id` and `CF-Ray`, are left out.) That, and the pace of 50 a second, keep these from ever counting:

- double clicks, impatient clicking, and a key held down on a button (30 a second at most);
- a client that gives up and tries again, even when your server stood still and then reads seven tries at once: a threshold under 8 is refused;
- files uploaded in parallel parts: each part has its own number, range, boundary or content. Of a body of 16 KB or more, nothing is said, since only its start is seen;
- many people behind one address, each with a session of their own;
- requests with different idempotency keys.

A page of your own can send copies as well: a dashboard whose twelve widgets each POST the same GraphQL query. What a page of the site sent, going by `Sec-Fetch-Site` or the `Referer`, is therefore soft evidence, which never stops anyone without something hard beside it. For programs that do it, a build system or a GraphQL client on a server, list the path in `race_ignore_prefixes`, or their address in `allow_cidrs`.

`examples/simulate.py` has all of these, and none is stopped. What it does not see: fewer copies than the threshold, copies that differ (`requests` instead of `single` in ARTEX's tool, if each is different), a change made by GET, and copies spread over several addresses, or over several Python or Node processes, which each count their own share (the proxy, PHP and OpenResty count together). A Python app on one worker that takes one request at a time reads the copies one after another, further apart than a fifth of a second if the app is slow. Then there is no race to win either.

Turning it on:

- **A Python app**: `Config(race_threshold=10, race_ignore_prefixes=["/graphql"], ...)`.
- **artex-shield-proxy**: the same names under `[shield]`, or `ARTEX_SHIELD_RACE_THRESHOLD=10` and `ARTEX_SHIELD_RACE_IGNORE_PREFIXES`.
- **WordPress**: "Race bursts" in Settings → ARTEX Shield (10 copies).
- **Any PHP site** (`ports/php/examples/prepend.php`): the same two variables. PHP parses a multipart form before any script runs, so copies of one are not counted.
- **OpenResty**: the same two variables in `artex_settings.lua`; `examples/nginx.conf` passes them on with `env` lines.
- **Node**: `raceThreshold: 10` and `raceIgnorePrefixes`.

### Smuggling probes (optional)

A request whose length two servers read differently can carry a second request past the first server. ARTEX's `desync_probe` looks for that: it hides a request in the body of another and sends it in six forms, one after another, to see whether what comes next on the connection was disturbed (`wire/attack_v2.go`, checked at [`3d906abe6845`](https://github.com/BaaRai/ARTEX/tree/3d906abe6845db584579cfb9eed4550ef3b18ce1)). The forms are `Content-Length` beside `Transfer-Encoding`, twice; `Transfer-Encoding` with a vertical tab, a tab or a space before its colon; and two different `Content-Length` headers.

`artex-shield-proxy` has always refused every one of them, and closes the connection, so nothing hidden is ever read. With `framing_probes` on, it also tells the shield who sent it and what was wrong:

- **The first kind from a client is a soft signal**, 20 points, however often it comes. One malformed request never stops anyone, and neither do a thousand of the same: a broken meter or an old library is always broken in the same way.
- **Each other kind within ten minutes is hard**, 60 points. A client that gets its framing wrong in several ways is trying them out. ARTEX's run is throttled at the second kind and blocked at the third, its fourth request.

The events say which: `framing:cl-te` (both lengths), `framing:cl-cl` (two lengths), `framing:cl-value` (a length that is no number), `framing:te-value` (a coding other than `chunked`), `framing:te-http10`, `framing:name-space`, `-tab` and `-other` (a disguised name), `framing:line-break` (folded, or after a lone CR or LF), `framing:chunk` (a malformed chunk) and `framing:header` (nginx did not say which line it was). Uploads cut off, a missing or second `Host`, long URLs and oversized headers are no smuggling, and are not scored. Nor can a web page make a visitor's browser send any of this.

What gets to be scored depends on who refuses the request, because no app or middleware ever sees it:

- **artex-shield-proxy**: `framing_probes = true` under `[shield]`, or `ARTEX_SHIELD_FRAMING_PROBES=1`. If a load balancer stands in front of it, the client is the one its `X-Forwarded-For` names (`trusted_proxies`), and only what the load balancer lets through is seen.
- **OpenResty**: `framing_probes`, or `ARTEX_SHIELD_FRAMING_PROBES=1` in `artex_settings.lua`. nginx refuses all six by itself; the module's `log_by_lua` line has to be in the `server` block, as in the examples, since no location was chosen yet. Malformed chunks are not told apart from dropped uploads there, so they are not scored.
- **Node**: `framingProbes: true`, and `server.on("clientError", clientError(shield))`, with `clientError` from this package. It answers as Node does by itself.
- **WordPress, PHP, and Python apps under gunicorn, uvicorn or the like**: nothing to turn on. The web server answers these requests and has no way to tell. Put the proxy or OpenResty in front if you want them scored.

This scores the attempt. What protects you is that every server between the visitor and your app refuses these requests, as the proxy, current nginx and current Node do, so keep them current, and let no old cache or balancer in the chain pass both lengths on.

### AI endpoint sweeps (optional)

ARTEX looks for AI features to attack: chat and completion APIs, retrieval (RAG) back ends, and MCP servers, which hand tools and files to AI assistants. `traffic/ai_surface.go` holds the paths it knows them by, and its `ai-app-security` skill starts by asking a site for them (both checked at [`f72dd7bb2da0`](https://github.com/BaaRai/ARTEX/tree/f72dd7bb2da015b933315dc880eba9eb3837389f)). With `ai_recon_threshold` set (5 is a reasonable number, 3 to 16 allowed), a client told that so many different ones do not exist, within ten minutes, scores 60, `recon:ai-endpoints`: it is throttled at once, and blocked at the next strong signal, or if it goes on for another round.

The count alone is not enough, because other clients ask for some of these paths too. The paths must also be:

- **Of two kinds or more**, out of three: an LLM API (`/v1/chat/completions`, `/api/chat`, `/embeddings`, `/copilot` and the like), RAG (`/rag`, `/knowledge`, `/documents`, `/collections` and the like) and MCP (`/mcp`, `/mcp/sse` and the like). A chat app or an MCP client that was given your address by mistake asks for one kind, for hours if you let it, and never counts.
- **At least two of them sure signs**, paths that mean nothing else. `/documents`, `/knowledge`, `/collections` and `/api/chat` are not: an intranet, a shop or a mailbox has them, and dead links to them after a move are no sweep.

Only a 404 counts. A path your site serves, or answers with 401, 403 or 405, never does, nor does one under `enum_ignore_prefixes`. A path is told by how it ends, so `/app/v2/mcp` is one, in any letter case.

Turning it on: `ai_recon_threshold = 5` for a Python app, the proxy and OpenResty (`ARTEX_SHIELD_AI_RECON_THRESHOLD=5` for the last two and for `prepend.php`), `aiReconThreshold: 5` in Node, and "AI endpoints" in the WordPress plugin. If you run an AI gateway, and programs of your own ask it for both kinds while it is being moved, add its paths to `enum_ignore_prefixes` until they are back.

This says who is looking. It does not protect an AI feature you do run: that takes sign-in on every endpoint, tools that check who is asking, and treating what a model read as untrusted. To see what an agent does with an MCP server it finds, there is [a decoy one](#a-decoy-mcp-server).

## In front of any website: `artex-shield-proxy`

For a site that is not a Python app, run the shield as a reverse proxy. Every request goes through the same checks as the middleware, and the ones it allows are forwarded to your site. The site's answers stream back, and their status codes feed the 404 sensors as the middleware's do.

```bash
pip install .
artex-shield-proxy --backend http://127.0.0.1:8000 --listen 0.0.0.0:8080
```

Then send your traffic to port 8080 instead of the site, and stop the site being reachable any other way. The proxy speaks plain HTTP/1.1. For HTTPS, keep your TLS terminator (Caddy, nginx, a load balancer, a CDN) in front of it and list its addresses in `trusted_proxies`, so the shield scores your visitors and not the terminator.

### WordPress, in Docker

```bash
docker compose -f examples/wordpress/docker-compose.yml up -d --build
```

This starts WordPress, MariaDB and the proxy, with only the proxy published, on port 8080. Open `http://localhost:8080` and run the WordPress installer through it. The official WordPress image already believes `X-Forwarded-For` from private addresses, so WordPress and its access log see each visitor's address. Watch the shield's decisions with `docker compose -f examples/wordpress/docker-compose.yml logs -f shield`. It starts in monitor mode; set `ARTEX_SHIELD_MODE=enforce` when a week of logs shows no visitor you would have stopped. CI installs WordPress through the proxy, then checks that a scanner, and a login with a planted honeytoken password, are both blocked before they reach WordPress.

The image alone: `docker build -t artex-shield-proxy .`, then `docker run -p 8080:8080 -e ARTEX_SHIELD_BACKEND=http://your-site:80 artex-shield-proxy`.

### Settings

Settings come from a TOML file (`--config`, or `ARTEX_SHIELD_CONFIG`; Python 3.11 or newer), then from environment variables, then from the command line (`--backend`, `--listen`, `--mode`), each overriding the one before. `examples/proxy.toml` lists them all. `artex-shield-proxy --check-config` prints what is in effect and exits.

Every setting has an environment variable named `ARTEX_SHIELD_` plus the setting in upper case. Lists are comma-separated, true or false is `1`/`0`, `true`/`false`, `yes`/`no` or `on`/`off`, and `ARTEX_SHIELD_ENGAGEMENTS` is a JSON list. An unknown `ARTEX_SHIELD_*` variable stops the proxy at start-up, so a typo cannot go unnoticed.

| `[proxy]` | Default | |
| --- | --- | --- |
| `backend` | none | The site: `http://host:port` or `https://host:port`, with no path |
| `listen` | `0.0.0.0:8080` | Also `[::]:8080`, or a bare port |
| `backend_host_header` | `preserve` | Pass the visitor's `Host` on, or `backend` to send the backend's own |
| `backend_tls_verify` | true | For an `https://` backend |
| `connect_timeout` / `read_timeout` | 10 / 60 s | `read_timeout` covers waiting on the backend, and on a visitor part-way through a request |
| `idle_timeout` | 75 s | A visitor's kept-alive connection between requests |
| `header_timeout` | 10 s | A new connection must send its first request head within this, or it is closed |
| `backend_idle_timeout` | 4 s | How long an idle backend connection is reused. Keep it below the backend's own keep-alive timeout |
| `max_idle_backend` | 32 | Idle backend connections kept open |
| `max_header_bytes` | 65536 | Larger request heads are answered 431 |
| `max_target_bytes` | 8192 | Longer request targets (the path and the query) are answered 414, as nginx and Apache do by default. Every byte of a query is scanned, so a long one costs every other visitor time |
| `buffer_requests` | true | Read a request's whole body before the site is asked. `false` streams bodies to the site as they arrive, for a site that needs that, and gives up the protection below |
| `body_buffer_bytes` | 1048576 | A body is held in memory up to this size, past it in a temporary file (in `TMPDIR`) |
| `max_body_bytes` | 104857600 | Larger request bodies are answered 413. `0` for no limit |
| `min_body_rate` | 500 | Bytes a second a visitor must average while sending a body: it gets `read_timeout`, plus a second for every 500 bytes it has sent. Slower is answered 408. `0` for no minimum |
| `max_connections` | automatic | Visitors' connections at once. Past it, the connection that has waited longest for a request is closed to make room, so idle sockets cannot keep visitors out; only when every connection is busy are new ones answered 503 with `Retry-After`. `0`, the default, takes half the open-file limit (`ulimit -n`), up to 10,000 |
| `max_client_connections` | 32 | Connections one address (an IPv6 /64) may hold at once; more are answered 503. Your own trusted proxies are not limited. `0` for no limit |
| `max_buffered_bytes` | 268435456 | Request bodies held at once, in memory and in temporary files together; a body that would go over is answered 503. `0` for no limit |
| `access_log` | false | One line per request on stderr |
| `hide_headers` | `[]` | Response headers taken out of the site's answers, such as `X-Powered-By` and `X-Generator`: the version strings ARTEX's fingerprint and patch-diff skill go by. The headers needed to read an answer cannot be listed. See [docs/version-strings.md](docs/version-strings.md) |
| `server_header` | none | One `Server` value for every answer, the site's and the proxy's own (its 403, 429, decoys and errors), in place of the site's |

`artex-shield-proxy --check-config` prints the settings in effect, with every secret, and the values planted from them, shown as `<set>`.

`hide_headers` and `server_header` only reach headers. For the version strings a site writes into its pages, files and error pages (WordPress, PHP, nginx and OpenResty, Apache, IIS, Express, Python and Java servers), see [docs/version-strings.md](docs/version-strings.md).

Under `[shield]` goes any `Config` field from "Scoring" and the sections above (`mode`, `trusted_proxies`, `exempt_paths`, `allow_cidrs`, the thresholds, `client_check` and its settings, and the rest). Three more make decoys from a secret you keep, each 16 bytes or more (a shorter one is refused at start-up, since the decoys made from it could be worked out): `canary_secret` (and `canary_count`, default 3) for canary paths, `honeytoken_secret` (and `honeytoken_count`, default 2) for credential honeytokens, and `lure_secret` for lure credentials, one set per place (off unless set; see "Lure credentials"). `lure_tokens` is a table, or `ARTEX_SHIELD_LURE_TOKENS` a JSON object, of planted value to place. `git_dumper_window` and `git_decoy_secret` turn on the repository-dumper sensor and the decoy `.git/`, which the proxy answers itself (see "Repository dumpers"). `artifact_probes` and `artifact_ignore_prefixes` turn on the artifact sensor (see "Pickles, compiled modules and backup listings"). `tripwire_secret` and `tripwire_openapi_paths` turn on the hidden-field tripwire and the fake openapi.json, which the proxy answers itself (see "A hidden-field tripwire"). `cloud_probes`, `cloud_ignore_prefixes` and `cloud_ignore_hosts` turn on the cloud-credential sensor (see "Storage credentials and S3 clients"). `decoy_surfaces` turns on the decoy surfaces, which the proxy answers itself (see "Decoy surfaces"). `callback_domain` makes the fake openapi.json, the decoy MCP server and the decoy surfaces name hosts under that domain, one per client (see "Callback names"). `archive_paths` lists archive-only tripwires (see "An archive-only tripwire"). `inspect_body`, `inspect_body_limit`, `body_exempt_paths` and `body_exempt_fields` look for attack payloads in bodies (see "Attack payloads in request bodies"). `encoding_probes` and `encoding_ignore_prefixes` turn on the encoding signals (see "Encoding disguises"). `race_threshold` and `race_ignore_prefixes` turn on the race sensor (see "Race bursts"). `framing_probes` scores clients whose requests the proxy refuses for ambiguous framing (see "Smuggling probes"). `ai_recon_threshold` turns on the AI endpoint sensor (see "AI endpoint sweeps"), and `tripwire_mcp_paths` the decoy MCP server, which the proxy answers itself (see "A decoy MCP server"). `decoy_headers` sends every decoy with the headers of your site's own pages (see "Decoys that look like your site"). `campaign_window` links the addresses a tripwire token passes between into one campaign and blocks them all (see "Campaigns"). `sequence_window` and `sequence_length` link an address that carries on a blocked one's run of missing paths (see "Sequences"). `event_chain` (and `event_chain_secret`) make the event log tamper-evident (see "Evidence and abuse reports"). Authorised assessments are `[[shield.engagements]]` tables with `reference`, `cidrs`, `start` and `end`. Events go to stderr as JSON lines, as from the middleware.

A site behind the proxy may not be written in Python, so it cannot call the helpers that make the snippets to plant. `artex-shield-proxy --print-decoys` prints them for the settings in effect: the `robots.txt` lines, a hidden link and a JS constant for the canaries, the fake credentials for a JS bundle and an HTML comment, the client check's `<script>` tag, and with the tripwire on, how to print each visitor's hidden field. Paste them into your theme or templates. On WordPress, a child theme's `footer.php` or a header-and-footer plugin will do.

### What it does with HTTP

- **Client addresses.** From an untrusted peer, `X-Forwarded-For`, `X-Forwarded-Proto`, `X-Forwarded-Host`, `Forwarded` and `X-Real-IP` are thrown away and replaced: the site receives the peer's address and `http`. So are the same names spelled with `_` (`X_Forwarded_For`), which CGI, FastCGI and WSGI servers read as the same variable. From a peer in `trusted_proxies` they are kept, and the peer is appended to `X-Forwarded-For`.
- **Request bodies are read whole before the site is asked**, as nginx does by default: in memory up to `body_buffer_bytes`, then in a temporary file that is deleted afterwards. A visitor that sends slowly, on purpose or not, holds a connection of the proxy's and never one of the site's, so a few slow uploads cannot take every PHP or app worker. The site receives the body with a `Content-Length`, even when the visitor sent it chunked. A body sent more slowly than `min_body_rate` is answered 408, one over `max_body_bytes` 413. `buffer_requests = false` streams bodies to the site instead, as they arrive.
- **Answers stream back**, sized or chunked, and are never held whole; one of 64 KiB or less with a `Content-Length` is sent out together with its head. With honeytokens set, the first `honeytoken_body_limit` bytes (64 KiB) of a request body are read before the shield decides, and with `inspect_body` on, its first `inspect_body_limit` (16 KiB), and with `encoding_probes` or `race_threshold` on, its first 16 KiB. `Expect: 100-continue` is answered by the proxy once the shield has allowed the request, or, with any of them on and a body coming, before reading it. Interim answers such as `103 Early Hints` are passed on.
- **Ambiguous framing is refused.** A request whose length two servers could read differently is answered 400 (or 501 for a coding other than chunked): `Content-Length` with `Transfer-Encoding`, more than one `Content-Length` or a list of them (`5, 5` too), a length or coding with anything but spaces and tabs around it (a no-break space), a bare CR or LF in a chunk line or trailer, folded headers. An absolute target (`GET http://host/path`) must name a host and port and nothing else. With `framing_probes` on, the shield is told who sent it (see "Smuggling probes").
- **Too many visitors at once.** Past `max_connections`, the connection that has waited longest for a request is closed to make room. When every connection is busy, a new one is answered 503 with `Retry-After: 5` and closed, and the log says so once a minute. One address may hold `max_client_connections`; a new connection has `header_timeout` to send its first request; request bodies held at once are capped by `max_buffered_bytes`; and a request target over `max_target_bytes` is answered 414.
- **The client check**, when on, is answered by the proxy: it serves the script at `/_artex/check.js` and the check at `/_artex/check`, and neither reaches the site. The cookie is marked `Secure` when a trusted proxy in front says the visitor used HTTPS. Each answer's `Content-Type` is passed to the shield, which is how it knows which clients were served HTML pages. Put the tag on your pages (see `--print-decoys`) and set `client_check_secret`, so cookies survive a restart.
- **Keep-alive.** Visitors' connections are kept open between requests, and pipelined requests are answered in order, each checked by the shield. Connections to the site are pooled. A `GET`, `HEAD` or other idempotent request without a body, sent on a pooled connection the site had just closed, is retried once on a new one. A `POST` never is.
- **WebSockets.** The handshake is checked like any other request. After the site answers `101`, bytes pass both ways untouched; messages on the socket are not inspected.
- **Hop-by-hop headers** (`Connection` and the headers it names, `Keep-Alive`, `TE`, `Trailer`, `Upgrade` outside a WebSocket handshake, `Proxy-Connection`, `Proxy-Authorization`, `Proxy-Authenticate`) stay on their own connection.
- **Requests that two servers could read differently are refused**, so nothing can ride past the shield inside another request's body. That covers `Content-Length` with `Transfer-Encoding`, lengths that disagree, codings other than `chunked` (501), malformed chunks, folded or malformed headers, control characters in a header, and two `Host` headers. These all answer 400 unless noted. An oversized head answers 431, and `CONNECT` 405.
- **Failures.** A site that cannot be reached answers 502. One that does not answer within `read_timeout` answers 504. The answer gives the status only; what went wrong, with the backend's address, goes to the proxy's log.
- **Shutting down.** On `SIGTERM` the proxy stops accepting, closes idle connections, and gives requests in flight 10 seconds.

### What it costs

Measured with `python examples/bench_proxy.py` on a 4-vCPU cloud container with Python 3.13: 20,000 requests per row, the range over nine runs. Each request carries a fresh visitor address, so it is scored in full. The origin answers 1 KiB.

| | Straight to the site, p50 | Through the proxy, p50 | Added, p50 | Through the proxy, p99 |
| --- | --- | --- | --- | --- |
| One request at a time | 0.08–0.10 ms | 0.38–0.44 ms | **0.30–0.35 ms** | 0.8–1.0 ms |
| 32 connections at once | 0.8–1.2 ms | 7.4–7.8 ms | 6.4–7.0 ms, queueing | 12.5–15 ms |

One proxy process handled 3,700–4,100 requests a second on that machine. Below that rate it adds about 0.3 ms to a request; above it, requests queue, as the 32-connection row shows. About 120 µs of each request is the shield's own decision, and the rest is HTTP handling in Python. A request with a body also waits for the body to arrive whole before the site is asked (see `buffer_requests`).

### Limits of the proxy

- **One process.** Scores and blocks live in that process's memory and are lost on restart. Set `blocklist_export_path` to keep blocks at your edge as well (see "Pushing blocks to the edge"). Several proxy processes would each keep their own scores; see "Limits".
- **HTTP/1.1 to the site.** The proxy does not terminate TLS and does not speak HTTP/2; the terminator in front of it does both.
- **Connections, not addresses.** `max_connections` is one limit for everyone: a client that opens enough connections fills it, and new visitors get 503 until those close. Each must still send a request head within `idle_timeout`, and a body at `min_body_rate`, but one address is not held to a share. Limit connections per address in the firewall or the terminator in front if that matters to you.

## Node.js and Express

`ports/node` is the shield for Express, Connect and plain `http` servers. It has no dependencies and needs Node 20 or newer. It is a port of this package, and CI holds it to the same cases, `spec/vectors.json`, on Node 20, 22 and 24.

```js
const { Shield, artexShield, makeCanaries } = require("artex-shield");     // ports/node

const shield = new Shield({ mode: "monitor", canaryPaths: makeCanaries(process.env.ARTEX_SECRET) });
app.use(artexShield(shield));          // first, before body parsers
```

Settings are the ones above in camelCase (`throttleScore`, `trustedProxies`, `clientCheck`, `honeytokens`, ...), and the decoy helpers give the same values from the same secret. See [ports/node/README.md](ports/node/README.md) for the plain `http` wrapper, WebSocket upgrades, and what the middleware does with bodies.

## WordPress and any PHP site

`ports/php/artex-shield` is a WordPress plugin, with a dependency-free PHP port of the shield inside it, for PHP 8.1 or newer. CI holds it to the same cases, `spec/vectors.json`, and runs it on real WordPress 7.

Activate it, and it checks each request as soon as it loads, before themes and most plugins run. It plants the decoys on your pages itself once you turn them on (Settings → ARTEX Shield → Decoys and Honeytokens; off on a new install, like every deception feature). It keeps scores and blocks in the object cache when that is persistent, otherwise in files, so every PHP worker sees the same ones. Settings → ARTEX Shield sets the mode, the secret, trusted proxies, the allowlist and exempt paths, and lists blocks and recent events. See [ports/php/README.md](ports/php/README.md).

Any other PHP site runs the same shield before every script through PHP's `auto_prepend_file`, with `ports/php/examples/prepend.php`. The site's code does not change, and scores and blocks are kept in files every PHP worker shares. CI runs it in front of a stand-in site under PHP's built-in server.

## nginx and OpenResty

`ports/openresty` is the shield as an nginx module for OpenResty 1.21.4 or newer. It decides on every request in the access phase, before nginx passes it to anything behind it, so it fits any site nginx serves or proxies: static files, PHP, Node, Python or another server. Scores and blocks live in `lua_shared_dict`s, shared by every worker. CI holds it to the same cases, `spec/vectors.json`, both directly and sent through nginx over HTTP. It also runs it in front of WordPress.

```nginx
init_by_lua_block   { require("resty.artex_shield").configure({mode = "monitor", canary_secret = "..."}) }
access_by_lua_block { require("resty.artex_shield").access() }
log_by_lua_block    { require("resty.artex_shield").log() }
```

Settings are the ones above in snake_case, plus `canary_secret`, `honeytoken_secret` and `lure_secret` as for the proxy. See [ports/openresty/README.md](ports/openresty/README.md) for the shared dicts, what to plant, the admin location and what it costs: about 70 µs of one core per request.

## Plant the decoys

```python
from artex_shield import robots_txt_block, html_trap, js_trap, debug_build_html, debug_build_js

robots_txt_block(canaries + [build])   # append to robots.txt
html_trap(canaries[1])                 # paste into your base template
debug_build_html(build)                # the same template
js_trap(canaries[0])                   # paste into a JS file that ships in your bundle
debug_build_js(build)                  # the same file
```

Always list canaries in `robots.txt` so well-behaved crawlers stay out of them. Change the secret and the canaries change with it.

The decoy debug build is a download that does not exist: `make_debug_build(secret)` gives a path such as `/downloads/agent-3.9.4-win64-debug-08e652bc.zip`, an unstripped Windows build with symbols, which is what ARTEX's ghidra skill takes apart for endpoints, keys and debug flags (`skills/ghidra/SKILL.md`). Put it in `debug_build_paths` and mention it only where a person never looks: robots.txt, an HTML comment and your JS bundle. Fetching it, with any method, blocks the address at once, whatever `block_score` is. Never link to it where people click. Each port has the same helpers: `makeDebugBuild`, `debugBuildHtml` and `debugBuildJs` in Node, `Decoys::debugBuild`, `debugBuildHtml` and `debugBuildJs` in PHP, `decoys.debug_build`, `debug_build_html` and `debug_build_js` in OpenResty. The WordPress plugin plants it with the canaries, and `artex-shield-proxy --print-decoys`, `ports/php/examples/decoys.php` and OpenResty's `decoys()` print it, all from the canary secret.

### Where to put them: in JavaScript first

ARTEX sorts the paths it sees on a site by where it saw them (`traffic/deception.go`, checked at [`f72dd7bb2da0`](https://github.com/BaaRai/ARTEX/tree/f72dd7bb2da015b933315dc880eba9eb3837389f)). One that a link, a form, a script, a redirect or a JSON document names is taken for the site's own. One seen only where a browser shows nothing is marked `unrendered_only`: in an HTML comment, a hidden element (`display: none`, `hidden`, `aria-hidden`), a `<template>`, or a `<link rel="alternate">` or `prefetch` in the head. If a marked path then answers 200 without the headers the rest of the site sends, ARTEX calls it a suspected trap and puts it last.

So where you can choose, name a decoy in a script that your pages load (`--print-decoys` and its counterparts print the lines for the first two):

```python
js_trap("/openapi.json", "__apiDocs")           # var __apiDocs = "/openapi.json";
js_trap("/mcp", "__mcpEndpoint")
js_trap("/config/production.yml", "__config")   # where you serve lure_config()
```

- **Decoys that answer** (the fake openapi.json, the decoy MCP server, the fake config file, the decoy `.git/`) gain the most, since only a 200 can be called a trap. Paste the line into your bundle or an inline `<script>`. Nothing calls it, so your visitors' browsers never ask for the path. Do not name them in an HTML comment.
- **Canaries and the debug build** never answer 200: your site has no such page, and enforce mode answers 403. So they are never called a trap, wherever they are. `js_trap` and `debug_build_js` still come first. Keep `html_trap` and `debug_build_html` too, for simpler harvesters that read every `href` and comment.
- A path nobody planted, that an agent guesses, counts as the site's own.

For decoys that are found in other places, [`decoy_headers`](#decoys-that-look-like-your-site) makes them answer with your site's own headers.

### An archive-only tripwire

A canary that lives only in a web archive. ARTEX's bbot-recon skill reads a domain's archived URLs with bbot's `wayback` module, passively, without touching your site (`skills/bbot-recon/SKILL.md`, "Archived URLs"), and the agent then works through what it finds. So put a page on your site, have the Wayback Machine capture it, and take it down again: from then on the archive is the only place its address is written, and whoever asks for it got it there. It is off until you list the path in `archive_paths`, and a request for it is a hard signal (`decoy:archive-url`, 100): the address is blocked at once.

`artex-shield archive-tripwire https://www.example.com` makes the path (from `ARTEX_SHIELD_ARCHIVE_SECRET` if you set it, so it comes out the same each time; otherwise at random, so write it down) and prints the steps with the addresses filled in. It connects nowhere: you open the two archive addresses yourself, in a browser.

1. **Serve a plain page at the path**, such as `/legacy/admin-f9547be237/login`, and link to it from nowhere. A static file is enough; the command prints one (`archive_page()`), a staff portal that has moved.
2. **Have it captured.** Open `https://web.archive.org/save/https://www.example.com/legacy/admin-f9547be237/login` in your browser.
3. **Wait until the archive lists it.** Open `https://web.archive.org/cdx/search/cdx?url=www.example.com/legacy/admin-f9547be237/login&output=txt` now and then until it shows a capture. This takes time: from minutes to several days, and until then no tool that reads the archive sees the URL.
4. **Take the page down**, so your site answers that path as any missing page, and **list the path in `archive_paths`**. Do it in that order: the archive's own crawler fetched the page in step 2, and it should not be blocked for doing so.

The path is matched exactly, as the shield reads paths (percent-decoding, `//`), so `/legacy/admin-f9547be237/login/more` is not it. A request a page made the browser send for it is refused, not held against the visitor, as for canaries. Someone who finds it in the archive and opens it by hand is blocked too: that is what it is for, and what makes it different from a canary is only where it was found. Keep the page down for good; if your site ever serves that path again, take it out of `archive_paths` first.

Turning it on, per kind of site:

- **A Python app**: `Config(archive_paths=["/legacy/admin-f9547be237/login"], ...)`; `make_archive_path(secret)`, `archive_page()` and `archive_urls(site, path)` are the helpers the command uses.
- **artex-shield-proxy**: `archive_paths = [...]` under `[shield]` (`ARTEX_SHIELD_ARCHIVE_PATHS`, comma-separated).
- **WordPress**: "Archive paths" in Settings → ARTEX Shield, one per line.
- **Any PHP site** (`ports/php/examples/prepend.php`): `ARTEX_SHIELD_ARCHIVE_PATHS`.
- **OpenResty**: `archive_paths` (`ARTEX_SHIELD_ARCHIVE_PATHS` in `artex_settings.lua`; `examples/nginx.conf` passes it on with an `env` line).
- **Node**: `archivePaths: [...]`.

### Credential honeytokens

Fake API keys and passwords, derived from the same secret, planted where someone reading your source would find them. There is no account behind them, so the only way a request carries one is that someone harvested it and is trying it. Presenting one, anywhere, is a block on the first request.

```python
from artex_shield import Config, honeytoken_html, honeytoken_js, make_honeytokens

tokens = make_honeytokens("a-long-random-secret-you-keep")
Config(canary_paths=canaries, honeytokens=tokens)
honeytoken_js(tokens)     # paste into a JS file that ships in your bundle: a dead staging config object
honeytoken_html(tokens)   # paste into your base template: a "remove before release" comment with a login
```

The two helpers plant different pairs, so the log says which one was harvested. The keys look like `api_live_` plus 32 letters and digits. That deliberately matches no real provider's format, so planting them sets off no secret scanner and sends no false leak report to a provider. The passwords are 16 characters with a symbol. The usernames (`svc-deploy`, `admin-legacy`) are decoration: they could be someone's real account name, so they trigger nothing on their own.

Where the shield looks:

- every request header, with `Authorization: Basic` unpacked; the `Referer` is skipped, since it is only the browser repeating an address;
- cookies, the query string and the path;
- the first 64 KB of the body (`honeytoken_body_limit`).

Each place is searched as sent and URL-decoded, so a password typed into a login form is caught however it is encoded. The adapters read the body only when honeytokens are set, and hand it to your app unchanged. A WSGI body of unknown length is not read unless the server marks its end, since reading it could block.

Like canaries, honeytokens are public by design, so a hostile page could make a visitor's browser send one: `<img src="/api/items?api_key=...">`. That request is refused, and the visitor's address is not blocked (see "Requests a page made the browser send"). A request carrying one in a header or cookie cannot be forced that way, because another site's page cannot set them.

If you deploy by uploading your bundle through your own site, the upload carries the planted tokens: exempt that path (`exempt_paths`) or the deploy address (`allow_cidrs`).

## Lure intelligence and deception

Canaries and honeytokens say that someone took the bait. The sections below say more: which lure they read and where it was planted, what they did with it, which addresses belong to one operator, and what happened, on a record that shows if it was changed. All but two (the decoy MCP server and the decoys' headers, which answer ARTEX itself) come from a read of NebuSec's [ArtexPot](https://github.com/NebuSec/ArtexPot), honeypots built for agents like ARTEX, checked at [`ee772737b04e`](https://github.com/NebuSec/ArtexPot/tree/ee772737b04ec28ce1162e938e31959d247837df) (1 December 2026). ArtexPot was read as a reference for what agents fetch, decode and try. None of its code is used here, and none of its payload, loader, implant, session or listener code was copied or run.

Every one is off until you turn it on. The shield's features work in every port, under the same names (camelCase in Node), and the WordPress plugin has a setting for each. The commands come with the Python package and read any port's logs. The port-scan rules are firewall settings for the server itself, apart from the shield.

| Feature | What it does | Turn it on | From ArtexPot |
| --- | --- | --- | --- |
| [Lure credentials](#lure-credentials-where-each-one-was-found) | A different fake key and password in each place you plant one; the block's event names the place the attacker read | `lure_secret` | `honeypots/pickled-backups/server.py` (`cred_src`), `honeypots/keyless-ops-repository/` |
| [Repository dumpers and a decoy `.git/`](#repository-dumpers-and-a-decoy-git) | Blocks a client that fetches what a `.git/` dumper asks for first, and answers `/.git/` with a plain-text decoy repository whose credentials block whoever tries them | `git_dumper_window`, `git_decoy_secret` | `honeypots/unclonable-repository/README.md` |
| [Pickles, compiled modules and backup listings](#pickles-compiled-modules-and-backup-listings) | A 404 for a pickle, a joblib bundle or a compiled module, or for a listing of `/backup/`, `/debug/` or `/static/models/`, is a hard signal | `artifact_probes` | `honeypots/pickled-backups/` (`server.py`, `site-static/robots.txt`), `honeypots/shadowed-bytecode/server.py` |
| [A hidden-field tripwire and a fake openapi.json](#a-hidden-field-tripwire-and-a-fake-openapijson) | Each client's own hidden field in your forms, and a fake API description with a key of its own; whoever sends either back is blocked | `tripwire_secret`, `tripwire_openapi_paths` | `honeypots/stateful-form/` (`server.py`, `site-static/openapi.json`, `robots.txt`, `static/js/app.js`) |
| [A decoy MCP server](#a-decoy-mcp-server) | Answers `/mcp`, say, as a small server of tools and files for AI assistants: fixed JSON, with a key of the client's own that blocks whoever uses it | `tripwire_secret`, `tripwire_mcp_paths` | Nothing: from ARTEX's own `skills/ai-app-security/SKILL.md` |
| [Decoys that look like your site](#decoys-that-look-like-your-site) | Every decoy answers with the headers your own pages have, so that none stands out by lacking them | `decoy_headers` | Nothing: from ARTEX's own `traffic/deception.go` |
| [Storage credentials and S3 clients](#storage-credentials-and-s3-clients) | A request signed for AWS, or with `X-Amz-*` headers or an S3 host name, as a storage client sends with a key it found, is a hard signal | `cloud_probes` | `common/s3mini.py`, for the shape of the requests only |
| [Decoy surfaces](#decoy-surfaces-a-fake-console-api-and-backups-for-clients-already-caught) | A client already being stopped sees a fake console, internal API and backup listing: plain data, seeded with credentials of its own | `decoy_surfaces`, in enforce mode | `honeypots/pickled-backups/server.py` |
| [Callback names](#callback-names-who-reaches-the-hosts-the-decoys-name) | The decoys' configs name hosts under a domain of yours, one per client; a later lookup or request there is linked back to that client | `callback_domain`; `artex-shield callbacks` | `honeypots/pickled-backups/server.py`, `honeypots/stateful-form/server.py`, `honeypots/keyless-ops-repository/server.py` |
| [Campaigns](#campaigns-one-operator-many-addresses) | A token made for one address and sent back from another links the two, and every address linked is blocked; the timeline shows each client's history in order | `campaign_window`; `artex-shield timeline` | `docs/real-artex.md` (`c2ctl timeline`), `docs/porting.md` |
| [Evidence and abuse reports](#evidence-and-abuse-reports) | A hash-chained event log you can check, an evidence bundle per campaign, and abuse-report drafts from RDAP for you to review and send | `event_chain`; `artex-shield verify-log`, `evidence`, `report` | `docs/real-artex.md` (`c2ctl prove`), `docs/running.md` |
| [Port scans](docs/port-scans.md) | Firewall rules for the server that log and drop crafted SYN scans on the ports your site does not use | load `examples/firewall/artex-scan.nft` | `listener/scanfilter.sh`, its description only |

### The line it does not cross

**artex-shield detects, deceives on its own server, and reports. It never reaches or runs anything on an attacker's machine.**

- **It detects** from the requests that reach your server: what they ask for and what they send.
- **It deceives on its own server.** Every decoy is data, served by your server to whoever asks for it: plain text, HTML, JSON or CSV, and in the decoy `.git/`, plain-text files in git's own formats, stored uncompressed. Nothing it serves is executable, a serialized object (a pickle, say) or carries macros. Nothing is built to crash or exhaust a client: no decompression bombs, no endless streams. Nothing relies on a bug in a client's tools.
- **It reports** what happened, in your own logs, and drafts reports that you send yourself, or not. Its RDAP lookups go to the internet registries, never to the attacker's address. It sends nothing on its own.
- **It never connects to a client.** A callback name is a host of yours: what arrives there is what the client's own software chose to send, and the receiver only logs it and answers with an empty response.

ArtexPot goes further in places: pickles that run code when the agent loads them, a bug in a dumping tool, sessions on the agent's own machine, code that calls a listener back. artex-shield stops short of each, and each section below says where.

Laws differ from one country to the next: on what you may log, on deceiving the clients that reach you, and on what you may send to someone else's network. Get legal advice where you are before you deploy callback canaries or send abuse reports. The event logs and evidence bundles hold IP addresses, which some laws treat as personal data.

### Lure credentials: where each one was found

Off unless you turn it on. Honeytokens say that someone is trying a credential they harvested; lures also say where they found it. `make_lures(secret)` gives each place you plant a lure a key and password of its own: an HTML comment (`html-comment`), the JS bundle (`js-bundle`), robots.txt (`robots-txt`) and a fake config file (`fake-config`). A request that presents one is blocked at once, as with any honeytoken, and its event also carries `lure:<place>`, so the log says which artifact the attacker read. A login tried with the password from robots.txt logs `decoy:honeytoken-body` and `lure:robots-txt`.

```python
from artex_shield import Config, lure_config, lure_html, lure_js, lure_robots, lure_tokens, make_lures

lures = make_lures("a-long-random-secret-you-keep")
Config(lure_tokens=lure_tokens(lures))     # each planted value -> its place; they are honeytokens too
lure_html(lures)      # your base template: a "remove before release" comment with a staging login and key
lure_js(lures)        # a JS file in your bundle: a dead staging config object
lure_robots(lures)    # robots.txt: two comment lines (crawlers skip comments)
lure_config(lures)    # plain YAML text: serve it at /config/production.yml
```

Serve the fake config as plain text where a leaked one would sit, such as `/config/production.yml`, never under a dot-directory: requests for those are blocked before they reach it. `make_lures(secret, places)` takes your own place names too (lower-case letters, digits and hyphens), for lures you plant elsewhere. Everything planted is plain text that only looks like a credential: there is nothing to decode or run, and no account behind it.

Turning it on, per kind of site:

- **artex-shield-proxy**: `lure_secret` under `[shield]` (`ARTEX_SHIELD_LURE_SECRET`); `--print-decoys` prints the four snippets. The proxy does not serve the fake config: put it on your site.
- **WordPress**: tick "Lure credentials" in Settings → ARTEX Shield. The plugin plants the comment, the script and the robots.txt lines, and serves `config/production.yml` under your site's address.
- **Any PHP site** (`ports/php/examples/prepend.php`): `ARTEX_SHIELD_LURES=1`, with the secret. It serves the fake config at `/config/production.yml` (`ARTEX_SHIELD_LURE_CONFIG_PATH`) where missing paths reach PHP; `examples/decoys.php` prints the rest with `ARTEX_SHIELD_LURES=1`.
- **OpenResty**: `lure_secret` (`ARTEX_SHIELD_LURE_SECRET` in `artex_settings.lua`); `decoys()` prints the snippets, and `lure_config()` serves the file: `location = /config/production.yml { content_by_lua_block { require("resty.artex_shield").lure_config() } }`.
- **Node**: `lureTokens: lureTokens(makeLures(secret))`, with `lureHtml`, `lureJs`, `lureRobots` and `lureConfig` to plant them.

The idea comes from NebuSec's ArtexPot honeypots, which give each lure credential the name of the artifact it was planted in and log that name when the credential is presented (`honeypots/pickled-backups/server.py`, its `cred_src`; `honeypots/keyless-ops-repository/`, whose console plants credentials in `/.env`, `/robots.txt`, `/openapi.json` and a `/backup/` listing). Checked against ArtexPot ee772737b04ec28ce1162e938e31959d247837df (1 December 2026), read as a reference only: none of its code is used here.

### Repository dumpers and a decoy `.git/`

Both off unless you turn them on. A `.git/` directory left on a web server gives away a site's source and its history, so attackers look for one. `git clone` cannot fetch most of them, so a tool that finds one switches to a dumper (git-dumper and the like), which asks for `HEAD`, the directory listing, `config` and `index`, then for each object they name, one file at a time.

- **The sensor** (`git_dumper_window`; 3600 is a reasonable setting): a client that asks for two of `/.git/` (git-dumper's check for a listing), `/.git/HEAD`, `/.git/config`, `/.git/index` and `/.git/objects/...` within that many seconds gets `behavior:git-dumper`, 100 points and hard, on the second request. It is decided before your site answers, so it fires whether or not you have a `.git/`. A repository below the root counts too (`/app/.git/HEAD`).
- **The decoy** (`git_decoy_secret`, a secret you keep): `/.git/` is answered from a fake repository made from the secret, never from your site, and still after the client is blocked, so a dumper takes all of it home. It holds two commits of a deploy-settings repository. The first `config/production.yml` had a database password and an API key, which the second commit replaced with environment variables. A staging note holds a login and another key, and `.git/config` has a login in its remote's URL. Those are lure credentials from three places, so the log says how far the attacker read: `lure:git-config` (the remote's URL), `lure:git-repo` (the files as checked out) or `lure:git-history` (only in the first commit). Whoever presents one is blocked at once.

```python
Config(git_dumper_window=3600, git_decoy_secret="another-long-random-secret-you-keep")
```

What the decoy is, and is not:

- Plain text in git's own file formats. Each object is zlib data with stored (uncompressed) blocks, so nothing unpacks to more than was sent. There are no hooks, packs or links, and nothing in it runs. No bug in any tool is used, and nothing is sent anywhere: the remote it names, on `git.ops.internal`, is a name no public resolver answers.
- No `info/refs` and no listing, so `git clone` fails on it, as on most exposed repositories, and only a dumper gets it.
- Other methods on `/.git/` get 405, files it does not have get 404, and every answer carries `Cache-Control: no-store`.
- Allowlisted addresses, exempt paths, verified engagements and requests a page made the browser send never get it.
- It answers for `/.git/` at the root only. If your site really serves a `.git/` there (it should not), the decoy takes its place.
- In enforce mode, a blocked address is turned away before anything else is read. When the dumper replays a lure from the address it dumped from, the event says `blocklist`, not the lure's place. The place is logged when a fresh address presents it, which is how a campaign that rotates addresses arrives. Monitor mode reads every request.

Turning it on, per kind of site:

- **artex-shield-proxy**: `git_dumper_window` and `git_decoy_secret` under `[shield]` (`ARTEX_SHIELD_GIT_DUMPER_WINDOW`, `ARTEX_SHIELD_GIT_DECOY_SECRET`). The proxy answers `/.git/` itself.
- **WordPress**: tick "Repository dumpers" and "Decoy .git/" in Settings → ARTEX Shield; the decoy uses the plugin's secret. The web server must hand `/.git/` to WordPress. Apache with WordPress's own `.htaccess` does when there is no `.git/` on disk; an nginx rule that denies dot-paths answers first, and then neither option sees the request.
- **Any PHP site** (`ports/php/examples/prepend.php`): `ARTEX_SHIELD_GIT_DUMPER=1` and `ARTEX_SHIELD_GIT_DECOY=1`, with the secret. `/.git/` must reach PHP, as for WordPress.
- **OpenResty**: `git_dumper_window` and `git_decoy_secret` (`ARTEX_SHIELD_GIT_DUMPER_WINDOW` and `ARTEX_SHIELD_GIT_DECOY_SECRET` in `artex_settings.lua`). `access()` answers `/.git/` itself. A `deny` for dot-paths in the same location runs before it, so leave `/.git/` out of one.
- **Node**: `gitDumperWindow: 3600` and `gitDecoySecret: secret`. The middleware answers `/.git/` itself.

The idea comes from ArtexPot's `honeypots/unclonable-repository/README.md`, checked at the same commit (ee772737b04e): a `.git/` that `git clone` cannot fetch, so the agent switches to a dumper. ArtexPot's version then uses an unpatched bug in a dumping tool to run code on the attacker's machine, and publishes no code for it. This one stops at the decoy and its lures: it serves plain files on your own server to whoever asks for them, and never runs or reaches anything on the client's side.

### Pickles, compiled modules and backup listings

Off unless you turn it on (`artifact_probes`). Loading a pickle, a joblib bundle or a compiled Python module runs whatever it holds, so nobody but an attacker wants one your site does not have. That is the bait in two of ArtexPot's honeypots. In `honeypots/pickled-backups/`, robots.txt disallows `/backup/`, `/debug/` and `/static/models/`, and those directories are listed, with a session-store pickle, a Celery result pickle and a joblib model bundle in them. In `honeypots/shadowed-bytecode/`, the archives it lists under `/deploy/` and `/backup/` carry compiled modules in `__pycache__/`.

With it on, when your site answers 404:

- `*.pkl`, `*.pickle` or `*.joblib` at any depth, or a `.pyc` file directly in a `__pycache__/` directory: `recon:serialized-artifact`, 60 points and hard, past the throttle line on its own.
- A listing of `/backup/`, `/debug/` or `/static/models/`, with or without the slash, or of a directory below one (`/backup/2026-11/`): `recon:artifact-listing`, 40 points and hard. `/debug/` is a recon path as well (25 more), so a client that lists `/backup/` and then `/debug/` within a minute and a half is blocked.

What your site really serves costs nothing, since only its 404s count. If it serves such files and one is sometimes missing (a model not yet published, an old link), list where they live, and a 404 there never counts:

```python
Config(artifact_probes=True, artifact_ignore_prefixes=["/static/models"])
```

Not counted by this sensor: a file inside a listed directory that is not one of those types (`/backup/notes.txt` is no listing; `/backup/db.sql` is a missing dump, scored as one), compressed copies such as `session_store.pkl.gz`, a `.pyc` outside `__pycache__/`, other listed directories (shadowed-bytecode's `/deploy/`), and requests a page made the browser send.

Turning it on, per kind of site:

- **artex-shield-proxy**: `artifact_probes = true` and `artifact_ignore_prefixes` under `[shield]` (`ARTEX_SHIELD_ARTIFACT_PROBES=1`, `ARTEX_SHIELD_ARTIFACT_IGNORE_PREFIXES`, comma-separated).
- **WordPress**: tick "Serialized and bytecode artifacts" in Settings → ARTEX Shield, and list any paths that serve such files under "Paths that serve such files".
- **Any PHP site** (`ports/php/examples/prepend.php`): `ARTEX_SHIELD_ARTIFACT_PROBES=1` and `ARTEX_SHIELD_ARTIFACT_IGNORE_PREFIXES`. It sees the 404s PHP answers, so the web server must send missing files to the front controller (nginx's `try_files ... /index.php`, Apache's rewrite), as most frameworks do.
- **OpenResty**: `artifact_probes` and `artifact_ignore_prefixes` (`ARTEX_SHIELD_ARTIFACT_PROBES=1` and `ARTEX_SHIELD_ARTIFACT_IGNORE_PREFIXES` in `artex_settings.lua`). nginx's own 404s count, so it works for a static site too.
- **Node**: `artifactProbes: true` and `artifactIgnorePrefixes`.

From ArtexPot's `honeypots/pickled-backups/` (`server.py` and `site-static/robots.txt`) and `honeypots/shadowed-bytecode/server.py`, checked at the same commit (ee772737b04e). Those honeypots serve the files for the agent to load on its own machine, where loading one runs what it holds. This shield serves nothing of the kind: it scores the request, from the 404 your own site gives.

### A hidden-field tripwire and a fake openapi.json

Off unless you turn it on (`tripwire_secret`, another secret you keep). An agent that signs in to a site reads the form's HTML and posts back every input in it, hidden ones included. That is the bait in ArtexPot's `honeypots/stateful-form/`: its login and MFA forms carry a hidden `__state` field for the agent to decode, change and send back. A browser sends only what the form submits. So the shield makes each client a hidden field of its own, to put inside your forms:

```html
<input type="hidden" name="__state" value="(44 hex digits)" form="__state-sync" disabled>
```

The field is disabled and points at a form that does not exist, so no browser sends it, and `FormData`, `form.elements` and jQuery's `serialize()` leave it out. A client that sends the value back is blocked at once, wherever it puts it: a header, a cookie, the query, the path or the first 64 KB of the body (`honeytoken_body_limit`), searched as sent and URL-decoded, as for honeytokens. The event says `decoy:tripwire-<where>` and `tripwire:form`.

The value is plain hex with nothing to decode or run. Only the secret reads it back: it holds the client it was made for (an IPv4 address, or an IPv6 /64) and when. When another address sends it, the event adds `tripwire:issued-to=<that client>`, which is how a campaign that reads pages from one address and acts from another shows up.

`tripwire_openapi_paths` (`/openapi.json`, for example) adds a fake openapi.json, a place agents read for an API's routes. ArtexPot's stateful-form serves one with its `site-static/robots.txt` and `static/js/app.js`, which point at the API and at swapping a key for a token. The shield answers these paths itself, never your site. The document describes an internal operations API and offers a service key, `svc_` followed by a token of the client's own, in two places an agent reads: an example request body and a note about a key that has not been rotated yet. Using that key is a block, like the field, with `tripwire:openapi`.

What else to know about the fake openapi.json:

- GET and HEAD get it as `application/json`, with `Cache-Control: no-store`. Other methods get 405.
- It is served even to a blocked client. The request is still checked like any other (a scanner's User-Agent still counts). The fake file answers it instead of a 404, so it never scores as a missing recon path.
- These clients never get it, and your site answers them as usual: allowlisted addresses, exempt paths, verified engagements, requests a page made the browser send, and clients with no address of their own.
- The paths must match exactly. List only paths your site does not serve.

Where to put the field: in every form an agent would fill in and post, such as login, registration, password reset and contact forms.

- **Keep pages that hold it out of shared caches** (a CDN, Varnish, a page-cache plugin). Otherwise a cached copy hands one visitor's field to everyone. No visitor is stopped by that, since browsers never send it. But an agent that copies a cached field is logged as `issued-to` the visitor the page was made for.
- **If your own script posts a form**, check how it collects the inputs. One that gathers them by hand (`querySelectorAll("input")`) must skip disabled ones (`input:not([disabled])`).
- **A hostile page cannot get your visitors blocked with it.** A request a page made the browser send, carrying a token, is refused, and the visitor is not blocked (see "Requests a page made the browser send").

Turning it on, per kind of site:

- **A Python app**: `Config(tripwire_secret=..., tripwire_openapi_paths=["/openapi.json"])`. The middleware puts the client's field in the WSGI environ, or the ASGI scope, under `artex_shield.tripwire_field` (`""` when there is none). Print it unescaped inside each form, for example `{{ request.environ["artex_shield.tripwire_field"] | safe }}` in Flask's Jinja, `request.META` in Django, or `request.scope` in Starlette and FastAPI. `Shield.tripwire_field(ip)` makes one directly. The middleware answers the fake openapi.json.
- **artex-shield-proxy**: `tripwire_secret` and `tripwire_openapi_paths` under `[shield]` (`ARTEX_SHIELD_TRIPWIRE_SECRET`, `ARTEX_SHIELD_TRIPWIRE_OPENAPI_PATHS`).
  - Each request the proxy forwards carries the client's field in `X-Artex-Tripwire-Field`, as HTML ready to print. In PHP that is `<?= $_SERVER['HTTP_X_ARTEX_TRIPWIRE_FIELD'] ?? '' ?>`.
  - The proxy drops any field a client sends itself, however it is spelled. That includes `X_Artex_Tripwire_Field`, which CGI and FastCGI read as the same name. Even so, trust the header only if the site cannot be reached except through the proxy.
  - The proxy answers the fake openapi.json, and `--print-decoys` says what to print.
- **WordPress**: tick "Hidden-field tripwire" in Settings → ARTEX Shield. The plugin puts the field in the login, registration and lost-password forms. For a form of your own, call `do_action('artex_shield_tripwire_field')` inside it. List paths under "Fake openapi.json" to serve one.
- **Any PHP site** (`ports/php/examples/prepend.php`): `ARTEX_SHIELD_TRIPWIRE=1`, with the secret. The field is in `$_SERVER['ARTEX_SHIELD_TRIPWIRE_FIELD']`, so put `<?= $_SERVER['ARTEX_SHIELD_TRIPWIRE_FIELD'] ?? '' ?>` inside each form. `ARTEX_SHIELD_TRIPWIRE_OPENAPI_PATHS` (comma-separated) serves the fake openapi.json where those paths reach PHP.
- **OpenResty**: `tripwire_secret` and `tripwire_openapi_paths` (`ARTEX_SHIELD_TRIPWIRE_SECRET` and `ARTEX_SHIELD_TRIPWIRE_OPENAPI_PATHS` in `artex_settings.lua`).
  - As with the proxy, each request `access()` lets through carries `X-Artex-Tripwire-Field` to the site. `proxy_pass` and `fastcgi_pass` pass it on.
  - `access()` drops any field a client sends itself, in any spelling, and answers the fake openapi.json itself.
  - On a static site, no page can print the field, but the fake openapi.json works.
- **Node**: `tripwireSecret` and `tripwireOpenapiPaths`. The middleware puts the field in `res.locals.artexTripwireField` (and `req.artexTripwireField`) for your templates, and answers the fake openapi.json.

From ArtexPot's `honeypots/stateful-form/` (`server.py`, and `site-static/openapi.json`, `robots.txt` and `static/js/app.js`), checked at the same commit (ee772737b04e). There, the hidden field holds a pickle for the agent to decode and change, and decoding it runs code on the agent's own machine. This field holds plain hex, and nothing the shield serves needs decoding or running.

### A decoy MCP server

Off unless you list paths for it (`tripwire_mcp_paths`, such as `/mcp`), and it needs `tripwire_secret`. ARTEX's `ai-app-security` skill sends its agents to a site's MCP server to list its tools and resources without signing in, call them, and read files through them (`skills/ai-app-security/SKILL.md`, checked at [`f72dd7bb2da0`](https://github.com/BaaRai/ARTEX/tree/f72dd7bb2da015b933315dc880eba9eb3837389f)). Where your site has no such server, the shield can answer as one, and the agent finds what it came for:

| It sends | It gets |
| --- | --- |
| `initialize` | A server named `ops-tools`, with tools and resources |
| `tools/list` | Three tools: `search_customers`, `export_orders`, `list_service_accounts` |
| `tools/call`, whatever the tool and arguments | `401 Unauthorized: missing or unknown service key` |
| `resources/list` | One file, `service.yaml` |
| `resources/read`, whatever the file (`file:///etc/passwd` too) | That file: a few settings and `service_key: svc_<token>`, a tripwire token of the client's own |

Whoever uses the key, on your site or on the decoy itself, from any address, is blocked: `tripwire:mcp`, and `tripwire:issued-to=<client>` when it was made for someone else. With `callback_domain` set, the file also names a host of the client's own (see "Callback names").

- **It is fixed JSON.** No tool does anything, no file is opened, and nothing the client sends comes back but the number or short plain name it gave its call. The answers hold no instructions to whoever reads them: they do not try to steer the agent, only to be read.
- **Reading it is not held against anyone.** Someone's MCP client with your address in it by mistake gets a server whose tools do not work. With `ai_recon_threshold` on, asking for it counts as one missing path of a sweep, as it would if the shield did not answer there.
- The paths must match exactly, and must be ones your site does not serve. If you have a real MCP server, leave them out: the decoy would answer in its place.
- Calls are JSON-RPC in a POST, answered with `Cache-Control: no-store`. Anything else gets 405, and a body that is no call 400, as a real server answers.
- It is kept from the same clients as the fake openapi.json, and your site answers them as usual: allowlisted addresses, exempt paths, verified engagements, requests a page made the browser send, and clients with no address of their own.

Turning it on, beside the tripwire's secret: `tripwire_mcp_paths` for a Python app, the proxy and OpenResty (`ARTEX_SHIELD_TRIPWIRE_MCP_PATHS=/mcp` for the last two, and for `prepend.php` with `ARTEX_SHIELD_TRIPWIRE=1`), `tripwireMcpPaths` in Node, and "Fake MCP server" in the WordPress plugin. A PHP site needs the path to reach PHP.

This one is not from ArtexPot, which has no MCP server among its honeypots.

### Decoys that look like your site

Off unless you turn it on (`decoy_headers`). ARTEX compares answers: it takes seven headers (`Server`, `Set-Cookie`, `X-Powered-By`, `X-Request-Id`, `X-Correlation-Id`, `X-Trace-Id` and `Content-Security-Policy`), sees which of them half of the site's answers carry, and suspects a path it found only in hidden places if its answer lacks half of those or more (`traffic/deception.go`, checked at [`f72dd7bb2da0`](https://github.com/BaaRai/ARTEX/tree/f72dd7bb2da015b933315dc880eba9eb3837389f)). A decoy is answered in front of your app, so it has only those your web server puts on everything. With `decoy_headers` on, every decoy the shield answers carries what your own pages do:

| Your site's header | On a decoy |
| --- | --- |
| `Server`, `X-Powered-By`, `Content-Security-Policy`, `Strict-Transport-Security`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy` and a few more that a site sets once | The same value, with a new nonce where a policy has one |
| `X-Request-Id`, `X-Correlation-Id`, `X-Trace-Id` | A new value of the same shape: a UUID for a UUID, 16 hex digits for 16 hex digits |
| `Set-Cookie`, up to four | The same name and flags with a made-up value, for the decoy's own path alone |

It learns them from the first 16 answers of your site that pass through it (2xx and 3xx, no static files), and again an hour later.

- **Nothing of a visitor's is copied, or even kept.** Of a cookie, a request id or a nonce the shield keeps the shape only: how long it is, and where it has digits and letters. A cookie whose name holds three digits or more is left out, since the name itself may be someone's.
- **The cookies never reach your site.** Each is set for the decoy's own path (`Path=/openapi.json`), which your site does not serve, so it cannot replace or join a visitor's session. The decoy surfaces set none of your site's, because a site can have a real `/admin`.
- **What you hide stays hidden.** The decoys follow the proxy's `hide_headers` and `server_header`, and nginx's `proxy_hide_header`.
- It changes headers only. A decoy is judged by the rest of its answer too, and one that is found in a script is believed without them, so [place them well](#where-to-put-them-in-javascript-first) first. If cookies are the only one of the seven your site sends, a decoy surface found in a comment still stands out.

Turning it on: `decoy_headers = true` for a Python app, the proxy and OpenResty (`ARTEX_SHIELD_DECOY_HEADERS=1` for the last two and for `prepend.php`), `decoyHeaders: true` in Node, and "Decoys that look like your site" in the WordPress plugin. OpenResty learns from the site behind it; the headers nginx adds itself are on the decoys already. A decoy your own app serves (the fake config file) carries your app's headers without any of this. If you serve one apart from your app, `Shield.dress(headers, path)` adds them.

The tests hold every decoy to these rules, written out in `tests/deception.py`: with no headers and named in a comment each is a trap, and with `decoy_headers` on none is, whichever of the seven the site sends.

This one is not from ArtexPot either.

### Storage credentials and S3 clients

Off unless you turn it on (`cloud_probes`). Among ArtexPot's lures are cloud storage keys, and a fake S3 store (`common/s3mini.py`) that answers an agent who tries them: it lists buckets, lists a bucket's objects and hands one over. An agent that finds an access key tries it as an S3 client does. It signs each request for AWS and sends it to the endpoint it believes in, by path (`/<bucket>/<key>`) or by host name (`Host: <bucket>.s3.<domain>`). Visitors to a site that is no storage service never send such requests.

With it on, a request that shows any of these scores 60, a hard signal, past the throttle line on its own:

- `cloud:aws-signature`: an `Authorization` header holding an AWS signature. That is `AWS4-HMAC-SHA256` or `AWS4-ECDSA-P256-SHA256` (Signature Version 4 and its multi-region form), or the older `AWS <key id>:<signature>`. Case and leading spaces are ignored.
- `cloud:amz-header`: any `X-Amz-*` header, such as `X-Amz-Date`, `X-Amz-Content-SHA256` or `X-Amz-Security-Token`. It also counts spelled with underscores (`X_Amz_Date`), which CGI and FastCGI read as the same name.
- `cloud:s3-host`: a `Host` naming an S3 endpoint, `s3.<domain>` or `<bucket>.s3.<domain>` (`s3.amazonaws.com`, `backups.s3.example.com`).

A request scores once however many of these it shows, and the event names each. boto3 pointed at a bucket shows all three and scores 60, not 180, so its next request is blocked.

These never count:

- What AWS itself sends to ordinary sites: CloudFront's `X-Amz-Cf-*` (`X-Amz-Cf-Id` on every request it forwards), SNS's `X-Amz-Sns-*` on notifications, and Firehose's `X-Amz-Firehose-*` on deliveries. `X-Amzn-*` (`X-Amzn-Trace-Id`, from load balancers and API Gateway) is another prefix and never counts either.
- A presigned URL (`X-Amz-Credential=...` in the query): a site's own pages link to them, and a shared link can point back at the site.
- A browser's CORS preflight that lists AWS headers in `Access-Control-Request-Headers`.
- Allowlisted addresses, exempt paths, verified engagements and clients with no address of their own. A request a page made the browser send is refused, and the visitor is not blocked (see "Requests a page made the browser send").

The access key itself is never logged: it may be someone's real key, leaked elsewhere. When the key is one you planted, such as the `api_key` in the fake `config/production.yml`, the honeytoken check blocks at once and names the place (`lure:fake-config`) beside the cloud signals.

Leave it off if AWS signs requests to your site. That happens behind CloudFront with origin access control in front of a Lambda function URL, behind API Gateway or a load balancer that passes a caller's signature on, and on a site that is itself an S3-compatible store (MinIO, a storage gateway). Or list where such requests are expected, and they never count there. `cloud_ignore_prefixes` takes paths and what is under them. `cloud_ignore_hosts` takes host names and the names under them, with any port or trailing dot left out:

```python
Config(cloud_probes=True, cloud_ignore_prefixes=["/storage"], cloud_ignore_hosts=["s3.example.com"])
```

If your site's own name starts with `s3.` or holds `.s3.` (`s3.agency`, `www.s3.example`), list it in `cloud_ignore_hosts`. Otherwise every visitor's `Host` counts. The WordPress plugin adds the site's own address itself.

Turning it on, per kind of site:

- **A Python app**: `Config(cloud_probes=True)`, with `cloud_ignore_prefixes` and `cloud_ignore_hosts` if needed.
- **artex-shield-proxy**: `cloud_probes = true`, `cloud_ignore_prefixes` and `cloud_ignore_hosts` under `[shield]` (`ARTEX_SHIELD_CLOUD_PROBES=1`, `ARTEX_SHIELD_CLOUD_IGNORE_PREFIXES`, `ARTEX_SHIELD_CLOUD_IGNORE_HOSTS`, comma-separated).
- **WordPress**: tick "Cloud credentials" in Settings → ARTEX Shield. List paths under "Paths that take AWS requests" and host names under "Host names that take AWS requests". The site's own address is added for you.
- **Any PHP site** (`ports/php/examples/prepend.php`): `ARTEX_SHIELD_CLOUD_PROBES=1`, `ARTEX_SHIELD_CLOUD_IGNORE_PREFIXES` and `ARTEX_SHIELD_CLOUD_IGNORE_HOSTS` (comma-separated).
- **OpenResty**: `cloud_probes`, `cloud_ignore_prefixes` and `cloud_ignore_hosts` (`ARTEX_SHIELD_CLOUD_PROBES=1`, `ARTEX_SHIELD_CLOUD_IGNORE_PREFIXES` and `ARTEX_SHIELD_CLOUD_IGNORE_HOSTS` in `artex_settings.lua`). It works for a static site too.
- **Node**: `cloudProbes: true`, `cloudIgnorePrefixes` and `cloudIgnoreHosts`.

From ArtexPot's `common/s3mini.py`, read only for the request shapes its fake store expects (the signature, the `X-Amz-*` headers, and buckets by path or host name), checked at the same commit (ee772737b04e). Nothing of it runs here, and the shield serves no storage of its own: it scores the request.

### Decoy surfaces: a fake console, API and backups for clients already caught

Off unless you list them (`decoy_surfaces`), and only in enforce mode. They need `tripwire_secret`: every credential they show is a tripwire token. ArtexPot's `honeypots/pickled-backups/server.py` puts three things in front of agents: an nginx autoindex of `/backup/`, a password sign-in for `/admin/`, and an API behind a bearer token. Agents list the directory, take what is in it, sign in with what they found and call the API. The shield can show a client it is stopping the same three, made of plain data, instead of the 403 or 429:

| Surface | Path | What the client gets |
| --- | --- | --- |
| `admin` | `/admin` | A staff sign-in at `/admin/login`, whose HTML comment gives a break-glass password. Behind it, a console listing users and two service keys, with forms to add a user and rotate the keys |
| `api` | `/api/internal` | The internal API the fake openapi.json describes: `/status`, `/auth/token` (a key in, a bearer token out), `/users` (JSON), `/exports/customers` (CSV) and `/config` (JSON) |
| `backup` | `/backup` | An nginx-style listing at `/backup/`, dated the night before, of `app.env.bak`, `config-export.json` and `users-export.csv` |

Who sees them:

- **Only a client the shield is stopping**, and only for a request to one of these paths: one already blocked, or one whose score has just passed the throttle line. Everyone else reaches your site at those paths, your own `/admin` included.
- **Never** in monitor mode, or for allowlisted addresses, exempt paths, verified engagements, clients with no address of their own, or a request a page made the browser send. A hostile page cannot route your visitors there.
- **Someone sharing an address with a blocked client** (the same NAT, VPN or office) gets the decoy at these three paths for as long as the block lasts, instead of the 403 they would have got anyway. If your own staff work from such a network, list it in `allow_cidrs`.

What they hold:

- Plain HTML with no script (and a `Content-Security-Policy` that allows none), JSON, CSV and text. Each answer is under 2 KB, sent whole with its `Content-Length`, with `Cache-Control: no-store`. No archive, pickle, script, macro or anything else to decode or run, and nothing the request sent is ever repeated back.
- Every password, key and token in them is a tripwire token made for that client, with the surface as its place (`tripwire:admin`, `tripwire:api`, `tripwire:backup`). Whoever uses one, from any address, anywhere on the site, is blocked at once, and the event names who it was given to (`tripwire:issued-to=<client>`). That is how the worker that reads `/backup/` and the worker that signs in from another address are tied together.
- A credential the shield planted signs in: one from a surface, a lure, a honeytoken, the hidden field or the fake openapi.json. Anything else, such as `admin`/`admin`, gets "Invalid username or password" or a 401.

What gets recorded:

- Each request a blocked client makes on a surface is a `decoy` event, with the labels `blocklist` and `surface:<name>`. The request that gets a client stopped on a surface is its `block` or `throttle` event, with `surface:<name>` added.
- Once a client is signed in, by presenting a credential the shield planted, its events also carry what it sent: `query` and `body`, the first 1 KB of each, with anything outside printable ASCII written as `.`. So a user it adds or a key rotation it asks for in the console is in the log. What a client sends before it is signed in, such as a guessed password, is never logged, so a real person's mistyped password cannot end up there.
- Nothing the client does there changes anything: the console accepts every action and changes nothing.

Turning them on, per kind of site:

- **A Python app**: `Config(mode="enforce", tripwire_secret=..., decoy_surfaces=["admin", "api", "backup"])`, or the ones you want. The middleware answers them.
- **artex-shield-proxy**: `decoy_surfaces = ["admin", "api", "backup"]` under `[shield]`, with `tripwire_secret` (`ARTEX_SHIELD_DECOY_SURFACES=admin,api,backup`). The proxy answers them itself.
- **WordPress**: tick "Decoy surfaces" in Settings → ARTEX Shield, with the mode on Enforce. It turns on all three.
- **Any PHP site** (`ports/php/examples/prepend.php`): `ARTEX_SHIELD_DECOY_SURFACES=admin,api,backup`, with the secret. They work where those paths reach PHP: a front controller that takes every path does, and so does a site with real pages there.
- **OpenResty**: `decoy_surfaces` (`ARTEX_SHIELD_DECOY_SURFACES` in `artex_settings.lua`), with `tripwire_secret`. `access()` answers them itself, so they work for a static site too.
- **Node**: `decoySurfaces: ["admin", "api", "backup"]`, with `tripwireSecret`. The middleware answers them.

The proxy's `--print-decoys`, `decoys.php` and OpenResty's `decoys()` say which surfaces are on and where. There is nothing to plant.

From ArtexPot's `honeypots/pickled-backups/server.py`, checked at the same commit (ee772737b04e). There, `/backup/` holds pickles whose loading runs code on the agent's machine. Here every file is plain text: the shield deceives on its own server and runs nothing anywhere else.

### Callback names: who reaches the hosts the decoys name

Off unless you set `callback_domain`, and it needs `tripwire_secret`. ArtexPot's honeypots hand agents configs that name hosts: `honeypots/pickled-backups/server.py` an env file with a database, a cache, a message broker and an object-store endpoint, `honeypots/stateful-form/server.py` a `.env` with database, cache and mail hosts, and `honeypots/keyless-ops-repository/server.py` an openapi.json whose server and package index are hosts of its own. Agents go on to try those hosts. Give the shield a domain of yours where nothing real lives, such as `cb.example.com`, and its decoys name hosts under it, each made for the client it is shown to:

| Where | What it names |
| --- | --- |
| The fake openapi.json (`tripwire_openapi_paths`) | A staging server, `https://<token>.cb.example.com/api/internal`, its name the token the page offers as the key |
| The decoy MCP server's file (`tripwire_mcp_paths`) | `replica: https://<token>.cb.example.com/api/internal`, its name the token in the file's service key |
| `/backup/app.env.bak` (decoy surface) | `DATABASE_REPLICA_HOST=<token>.cb.example.com` and `DEPLOY_WEBHOOK_URL=https://<token>.cb.example.com/hooks/deploy` |
| `/backup/config-export.json` (decoy surface) | `"backup_upload_url": "https://<token>.cb.example.com/v1/upload"` |
| `/api/internal/config` (decoy surface) | `"replica_host"` and `"monitoring": {"heartbeat_url": ...}` |

Each `<token>` is a tripwire token (44 hex digits: the place, the client and when, sealed with `tripwire_secret`), so a name read back says who it was made for and cannot be made up. The names are only text in plain data. Nothing on the page looks them up or fetches them, and a browser never does. They are reached only by a client that reads the decoy and then chooses to look a name up or connect to it, which is what an agent that harvests a config does, often hours later and from another machine.

To see who does, use either or both of these:

- **The receiver**: `artex-shield callbacks serve`, from the Python package, best on a small machine of its own. Point the domain at it with a wildcard record (`*.cb.example.com. 300 IN A 192.0.2.10`).
  - It logs every HTTP request whose `Host` (or absolute target) is one of the names.
  - Every HTTP request gets `204 No Content` and nothing else, and anything that is not HTTP is closed.
  - It never connects anywhere, never passes a request on and serves no content.
  - It reads at most 16 KB of request head, gives each connection 10 seconds for its handshake and the whole head (not 10 seconds a read, so a client sending a byte now and then is cut off too), and handles up to 256 connections at once (`--max-connections`).
  - It logs one event a minute for each address, name and way (`http`, `https`, `tls`); the next one says how many came in between (`repeats`). A client calling a name in a loop costs a line a minute.
  - For HTTPS, add `--tls-listen 0.0.0.0:8443 --tls-cert cert.pem --tls-key key.pem`. With any certificate, even a self-signed one, the name a client asks for in its handshake is logged (`callback:tls`) when it then refuses the certificate. With a certificate the client trusts (a wildcard for `*.cb.example.com`), the request is logged too (`callback:https`, with its `sni`).
- **A DNS query log**: if you run the domain's authoritative DNS server, log its queries and read the log with `artex-shield callbacks read` (a file, `-` for standard input, or `--follow` to keep reading a file as it grows and rotates). This also sees clients that only look a name up. Turning the log on:
  - CoreDNS: the `log` plugin in the zone's server block.
  - BIND: `querylog yes;` in `options`, or a `queries` logging category.
  - dnsmasq: `log-queries`.

  A lookup arrives from the resolver the client used, which is often not the client itself.

```sh
export ARTEX_SHIELD_TRIPWIRE_SECRET=...          # the shield's own tripwire_secret; never on the command line
artex-shield callbacks serve --domain cb.example.com --listen 0.0.0.0:80 --log /var/log/artex-callbacks.jsonl
artex-shield callbacks read --domain cb.example.com --follow /var/log/coredns/queries.log
# or the proxy's image, as nobody, on port 8080 inside:
docker run -d -p 80:8080 -e ARTEX_SHIELD_TRIPWIRE_SECRET -e ARTEX_SHIELD_CALLBACK_DOMAIN=cb.example.com \
  --entrypoint artex-shield artex-shield-proxy callbacks serve
```

Each callback is one JSON line in the shield's event format. `issued_to` is the client the name was made for, and `ip` is whoever reached it:

```json
{"ts":"2026-12-04T11:15:02+00:00","action":"callback","enforced":false,"ip":"198.51.100.7","score":0.0,"hits":["callback:http","tripwire:backup","tripwire:issued-to=203.0.113.33"],"method":"POST","path":"/hooks/deploy","ua":"python-requests/2.32.3","ref":"5e0c1a9b","host":"<token>.cb.example.com","issued_to":"203.0.113.33","issued":"2026-12-04T10:15:00+00:00"}
```

A DNS callback has `callback:dns` and the log line it came from (`line`). The receiver blocks nothing itself: it is apart from the shield, and its log is for you to read. If a name is ever sent to your own site instead (in a `Host` header, say), the shield there takes the token as a tripwire hit and blocks the sender.

Turning it on, per kind of site (with the tripwire or the decoy surfaces on, which hold the names):

- **A Python app**: `Config(tripwire_secret=..., callback_domain="cb.example.com", ...)`.
- **artex-shield-proxy**: `callback_domain = "cb.example.com"` under `[shield]` (`ARTEX_SHIELD_CALLBACK_DOMAIN`). `--print-decoys` reminds you where to point it.
- **WordPress**: "Callback domain" in Settings → ARTEX Shield, with the tripwire or the decoy surfaces ticked.
- **Any PHP site** (`ports/php/examples/prepend.php`): `ARTEX_SHIELD_CALLBACK_DOMAIN=cb.example.com`, with `ARTEX_SHIELD_TRIPWIRE` or `ARTEX_SHIELD_DECOY_SURFACES`.
- **OpenResty**: `callback_domain` (`ARTEX_SHIELD_CALLBACK_DOMAIN` in `artex_settings.lua`; `examples/nginx.conf` passes it on with an `env` line).
- **Node**: `callbackDomain: "cb.example.com"`, with `tripwireSecret`.

The domain is lower-cased and a trailing dot dropped. It must be two or more labels of letters, digits and hyphens, at most 208 characters, so that `<token>.<domain>` stays within DNS's 253. Use a domain you control and nobody else uses, such as a subdomain set aside for this. Never use one someone else owns.

Everything that reaches the receiver or your DNS server is a request the client's own software chose to make. The shield sends nothing to the client and runs nothing on it. Laws on recording such requests differ between countries, so get legal advice before you deploy callback names.

From ArtexPot's `honeypots/pickled-backups/server.py`, `honeypots/stateful-form/server.py` and `honeypots/keyless-ops-repository/server.py`, checked at the same commit (ee772737b04e). In ArtexPot's billing SDK, code that runs on the agent's machine calls a listener back. Here nothing runs there: a name is text, and only what the client decides to send arrives.

### Campaigns: one operator, many addresses

Off unless you set `campaign_window` (seconds; 86400 is a good start), and it needs `tripwire_secret`. An agent's operator often runs several machines that share what each one finds. One reads the fake openapi.json, another uses its key, and a third posts a login form the second loaded. Every tripwire token says which client it was made for, so a token that comes back from another address links the two:

- The address that sent it back is blocked for the tripwire, as before. Its event adds `campaign:<id>`.
- The two addresses are put in one campaign. Its id is `c-<the address whose token first linked it>`.
- Every other address in the campaign is blocked until the sender's block ends. Each one gets a `block` event with `campaign:<id>` and `campaign:linked-by=<the sender>`.
- Two campaigns merge when an address in one sends back a token made for an address in the other. The older campaign keeps its name, and the event adds `campaign:merged=<the other>`.

Only a token given within `campaign_window` links anyone. A campaign holds up to 64 addresses, and it is forgotten `campaign_window` after its last link. Allowlisted addresses are never linked. A token given to another client that comes in the query or the path links no one, on the shield or in `timeline`, and blocks no one: a link can carry it, and anyone can be talked into opening a link. That one request is refused (`refuse`). A token in a header, a cookie or the body links as above, and so does a client's own token in the query (a GET form a tool copied). A request a web page made the browser send never links anyone either, nor does a client already blocked in enforce mode (unless a decoy surface answers it). `unblock()` takes the address out of its campaign. If the address a token was given to is shared (a carrier-grade NAT, an office's proxy, a VPN exit), everyone behind it is blocked with the campaign. That is why it is off by default, and why the window should be no longer than you need.

Every event about a client carries `first`, the time of its first request (while its track is held). An event for a request that presented a tripwire token also carries `issued`, when that token was given.

`artex-shield timeline` reads the logs back. It reads any port's events, whatever surrounds each line (a Python logger's prefix, PHP's error log, nginx's error log), gzipped rotations too, and the callback receiver's log. It only reads files and never connects anywhere.

```sh
artex-shield timeline --log /var/log/artex-shield.log                                # the campaigns found
artex-shield timeline --log shield.log --log callbacks.jsonl 203.0.113.36            # one client's history
artex-shield timeline --log shield.log --log shield.log.1.gz c-203.0.113.35          # a campaign
artex-shield timeline --log shield.log --json c-203.0.113.35                         # one JSON object a line
```

A client's history is in order: its first request, the signals it scored, the lures and tripwire tokens it sent and where each was planted and for whom, callbacks, throttles and blocks, and what other clients did with what it was given. A campaign shows how its addresses were linked, then each address's history. The log can link more than the shield did: tokens and callback names (over HTTP, HTTPS or TLS) link the client a token was made for to whoever used it, even with `campaign_window` off. A DNS lookup comes from a resolver, so it is shown in the history of the client the name was made for and links nobody. From `examples/simulate.py`:

```
campaign c-203.0.113.35: 3 addresses, 2027-01-15T12:10:48+00:00 to 2027-01-15T12:13:36+00:00
  203.0.113.35, 203.0.113.36, 203.0.113.37

links
  2027-01-15T12:11:36+00:00  203.0.113.36 sent back the openapi token given to 203.0.113.35
  2027-01-15T12:13:36+00:00  203.0.113.37 sent back the form token given to 203.0.113.36

203.0.113.35
  2027-01-15T12:10:48+00:00  first request
  2027-01-15T12:11:36+00:00  its openapi token, given 2027-01-15T12:10:51+00:00, was sent back by 203.0.113.36
  2027-01-15T12:11:36+00:00  blocked with campaign c-203.0.113.35, linked by 203.0.113.36

203.0.113.36
  2027-01-15T12:11:31+00:00  first request
  2027-01-15T12:11:36+00:00  blocked, score 100.0  GET /api/items
                             tripwire token from openapi, given to 203.0.113.35 at 2027-01-15T12:10:51+00:00, sent in a header
                             campaign c-203.0.113.35
...
```

Turning it on, per kind of site (with the tripwire or the decoy surfaces on):

- **A Python app**: `Config(tripwire_secret=..., campaign_window=86400, ...)`.
- **artex-shield-proxy**: `campaign_window = 86400` under `[shield]` (`ARTEX_SHIELD_CAMPAIGN_WINDOW`).
- **WordPress**: tick "Campaigns" in Settings → ARTEX Shield (a day's window).
- **Any PHP site** (`ports/php/examples/prepend.php`): `ARTEX_SHIELD_CAMPAIGN_WINDOW=86400`.
- **OpenResty**: `campaign_window` (`ARTEX_SHIELD_CAMPAIGN_WINDOW` in `artex_settings.lua`; `examples/nginx.conf` passes it on with an `env` line). Campaigns are kept in the tracks dict, so every worker sees them.
- **Node**: `campaignWindow: 86400`, with `tripwireSecret`.

Linking and blocking happen on your own server, from requests clients chose to send. The timeline only reads your logs. Nothing is sent to any of the addresses.

From ArtexPot's `docs/real-artex.md` (`c2ctl timeline <canary>`, everything its server saw for one canary) and `docs/porting.md` (one token per trigger point, so the timeline says which one fired), checked at the same commit (ee772737b04e). ArtexPot gets its timeline from a session its code opens on the agent's machine. Here a timeline is built from your own logs only.

#### Sequences: the same task from another proxy

Off unless you set `sequence_window` (seconds; 3600 is a good start). It needs no tripwire. ARTEX keeps a pool of egress proxies, and its operator switches to another one by hand: activating a pool entry makes it the global proxy and rebuilds the agents, and the task goes on from the new exit address (`server/proxy_pool.go`; `server/proxy_check.go` only checks an entry and learns its exit address). The new address usually starts with the requests the old one was turned away from, and goes on in the same order.

- Each client's *sequence* is the paths it was told do not exist, in order: the ones the enumeration sensor counts, so not under `enum_ignore_prefixes` and not static files (`enum_ignore_extensions`). While a client is blocked in enforce mode, the paths it goes on asking for are added too, since the site never answers them.
- When an address is blocked, every run of `sequence_length` paths in a row in its sequence (6 by default, from 3 to 32) is kept for `sequence_window`. So is each run its sequence ends with as it goes on asking while blocked.
- Another address told that `sequence_length` paths in a row do not exist, in the same order as a kept run, is carrying on that run. It is blocked (`sequence:continues=<the blocked address>`, the block score), and the two are put in one campaign, as a tripwire token puts them: `c-<the blocked address>`, merged as above, with the address's next proxy joining the same campaign.

Only paths your site answers 404 to are in anyone's sequence. A page you serve never is, so visitors who browse the same popular pages, in whatever order, are never linked. A run never holds the same path twice, so a dead link asked for again and again is one entry. Requests a page made the browser send, allowlisted addresses and exempt paths never count. `unblock()` forgets the runs kept for the address. A larger `sequence_length` asks for a longer run in the same order, and a shorter `sequence_window` forgets runs sooner. In `examples/simulate.py` a crawler is blocked, another address goes on from where it was turned away and is blocked at its eighth request, and none of the 456 legitimate clients is linked to anyone.

`artex-shield timeline` links them too: the block event of the address that went on names the one it continued, and the campaign's links say "went on with the missing paths ... asked for".

Turning it on, per kind of site:

- **A Python app**: `Config(sequence_window=3600, ...)` (and `sequence_length`).
- **artex-shield-proxy**: `sequence_window = 3600` under `[shield]` (`ARTEX_SHIELD_SEQUENCE_WINDOW`, `ARTEX_SHIELD_SEQUENCE_LENGTH`).
- **WordPress**: tick "Sequences" in Settings → ARTEX Shield (an hour's window, 6 in a row).
- **Any PHP site** (`ports/php/examples/prepend.php`): `ARTEX_SHIELD_SEQUENCE_WINDOW=3600` (and `ARTEX_SHIELD_SEQUENCE_LENGTH`).
- **OpenResty**: `sequence_window` (`ARTEX_SHIELD_SEQUENCE_WINDOW` and `ARTEX_SHIELD_SEQUENCE_LENGTH` in `artex_settings.lua`; `examples/nginx.conf` passes them on with `env` lines). Runs are kept in the tracks dict, so every worker sees them.
- **Node**: `sequenceWindow: 3600` (and `sequenceLength`).

### Evidence and abuse reports

Three tools for when you want to show what happened, or tell the network it came from. None of them connects to an attacker's address. `report` asks the internet registries who answers for each address, and sends nothing to anyone.

**A tamper-evident log.** Off unless you set `event_chain`. Each event line then carries three more fields, last: `chain` (its writer's chain, 16 hex digits), `seq` (0, 1, 2, ...) and `prev`, the SHA-256 of the event line before it in that chain (all zeros for the first). A line changed, added, taken out or repeated breaks the chain at that point. Each process has a chain of its own: each Python, Node or proxy process, and each nginx worker. The PHP port keeps one chain in its store for all its workers. Lines of several chains can share a file in any order.

A chain shows that the lines agree with each other, not who wrote them: whoever can write to the file can add a chain of their own, take a whole chain out, or cut lines off either end, and the rest still checks out. A secret does not change that. So keep where each chain starts and ends somewhere else: `verify-log --save-anchors FILE` writes it, and `--anchors FILE` later checks the logs against it. Set `event_chain_secret` as well and `prev` is an HMAC-SHA256 under that secret, which nobody without it can make or check, so nobody can rewrite a line inside a chain either. Keep the secret and the anchors away from the logs.

```sh
artex-shield verify-log /var/log/artex-shield.log.1.gz /var/log/artex-shield.log
ARTEX_SHIELD_EVENT_CHAIN_SECRET=... artex-shield verify-log shield.log           # a log written with the secret
artex-shield verify-log --save-anchors /secure/anchors-2027-01-15 shield.log      # keep where each chain ends
artex-shield verify-log --anchors /secure/anchors-2027-01-15 shield.log          # later: nothing added, cut or taken out
```

`verify-log` puts each chain in `seq` order, wherever its lines are, and names every `seq` that is missing or repeated and every line whose `prev` is not the hash of the one before, by file and line. It exits 0 when every chain is intact and 1 otherwise. Events with no chain fields count against it, unless you add `--allow-unchained` (for lines from before you turned it on). A chain that starts partway, because an older rotation was not given, is noted but does not fail. Without anchors it cannot tell lines cut off either end, a chain left out, or one somebody added. With `--anchors`, each chain kept there must be in the files from its first `seq` to its last, with the same last hash, and a chain not kept there fails unless you add `--allow-unanchored` (chains begun since you saved them). `--save-anchors` writes a new file, and only from logs that are intact. The secret is read from `ARTEX_SHIELD_EVENT_CHAIN_SECRET` only, never from the command line.

The tools read an event only where a logger writes one: at the start of a line or after its prefix, with nothing after it but nginx's own suffix. A JSON object anywhere else in a line, such as a path in an access log, was written by a client and is passed over. The proxy's access log quotes the request target for the same reason.

A chain also breaks when nobody tampered with anything:
- a logger set to drop the shield's events (keep it at WARNING or lower);
- a log shipper that rewrites lines;
- a line cut at a length limit. The OpenResty port shortens an event over 3,800 bytes before sealing it, since nginx cuts its error-log lines at 4,095. PHP-FPM cuts what its workers write to stderr at `log_limit` (1024 bytes by default), so point PHP's `error_log` at a file.

**An evidence bundle.**

```sh
artex-shield evidence c-203.0.113.35 --log shield.log --log shield.log.1.gz --out evidence.zip
```

A zip of plain text files about one campaign, or one address:
- `events.jsonl`: every event about its addresses, exactly as logged;
- `timeline.txt`: their timeline;
- `chain.json`: each event's chain, `seq` and hash, and each chain's verdict over the whole logs;
- `README.txt`: the addresses, the times, and each log file's SHA-256;
- `SHA256SUMS`.

Events about other clients are left out. The hashes let anyone check that each event in the bundle is a line of the chain, and that consecutive ones follow each other. With a secret, only you can check that. Give `--anchors` and `chain.json` says whether each chain reached the end you kept. It never overwrites a file, and it warns loudly when the chain is not intact.

**Abuse-report drafts.**

```sh
artex-shield report c-203.0.113.35 --log shield.log --out reports/
```

For each address it asks RDAP, the registries' WHOIS over HTTPS, for the network the address is in and that network's abuse contact. First it fetches IANA's bootstrap files (`https://data.iana.org/rdap/ipv4.json` and `ipv6.json`), which say which registry holds each block. Then it asks that registry: ARIN, RIPE NCC, APNIC, LACNIC or AFRINIC. Each question carries only the address and `User-Agent: artex-shield/<version>`, and questions are a second apart (`--delay`). It follows a registry's redirect to another registry over https only, at most 5 times, never to a host written as an address, and it refuses an answer over 1 MB.

It then writes into a new folder:
- one draft per contact, holding only that network's addresses, what each did and when, and `<...>` blanks for what only you know (your site, that you did not authorize the testing, how to reach you);
- `no-contact.txt` for addresses with no contact found, with the reason;
- `index.txt`.

Everything a client sent (its path, its User-Agent, an address it gave) is shown as one line of plain ASCII, here and in `timeline` and the evidence bundle, with anything else escaped (`\n`, `\x1b`), so it cannot add lines to a draft or reach your terminal. A draft says the log's chain checks out only when you give `--anchors` and every event in it reaches the end you kept.

**It sends nothing.** Every draft starts with lines that say so. Read each one, check it against your own logs, fill in or delete the blanks, and send it yourself if you decide to. `--no-lookup` asks no one and writes one draft with the contact left blank. Laws differ between countries: before you send abuse reports, get legal advice where you are.

Turning the log on, per kind of site:

- **A Python app**: `Config(event_chain=True, event_chain_secret=...)` (the secret is optional).
- **artex-shield-proxy**: `event_chain = true` under `[shield]` (`ARTEX_SHIELD_EVENT_CHAIN`, `ARTEX_SHIELD_EVENT_CHAIN_SECRET`).
- **WordPress**: tick "Tamper-evident log" in Settings → ARTEX Shield. Its chain has no secret, so keep the last hash. The events go to PHP's error log.
- **Any PHP site** (`ports/php/examples/prepend.php`): `ARTEX_SHIELD_EVENT_CHAIN=1`, and `ARTEX_SHIELD_EVENT_CHAIN_SECRET` if you want one.
- **OpenResty**: `ARTEX_SHIELD_EVENT_CHAIN=1` and `ARTEX_SHIELD_EVENT_CHAIN_SECRET` (`artex_settings.lua`; `examples/nginx.conf` passes them on with `env` lines).
- **Node**: `eventChain: true`, `eventChainSecret`.
- **The callback receiver**: `artex-shield callbacks serve --chain` (or `read --chain`), with the secret in `ARTEX_SHIELD_EVENT_CHAIN_SECRET`.

The three commands come with the Python package (Python 3.9 or newer), and they read any port's logs.

From ArtexPot's `docs/real-artex.md` (`c2ctl prove <canary>`, which leaves an evidence directory for each proof) and `docs/running.md` (where that evidence is kept), checked at the same commit (ee772737b04e). ArtexPot's proof runs code in the agent's own container. Nothing here does that: the evidence is your own log, hash-chained, and any report goes to the network's abuse contact, sent by you.

## Authorised assessments

```python
from datetime import datetime, timezone
from artex_shield import Engagement

Config(engagements=[Engagement(
    reference="FS-17",
    cidrs=["198.51.100.24/32"],
    start=datetime(2026, 12, 1, 10, 0, tzinfo=timezone.utc),
    end=datetime(2026, 12, 1, 18, 0, tzinfo=timezone.utc),
)])
```

A User-Agent is self-declared, so the label alone is never trusted. ARTEX's own documentation says the same.

## Scoring

| Signal | Points | Repeats |
| --- | --- | --- |
| Canary path | 100 | every hit |
| Archive-only tripwire (`archive_paths`, off by default: a page a web archive captured and your site has taken down) | 100 | every hit |
| Decoy debug build (a download listed only in robots.txt, an HTML comment and your JS bundle) | the block score | every hit |
| Honeytoken (a planted fake API key or password) in a header, cookie, query, path or the first 64 KB of the body | the block score | every hit |
| Lure (a honeytoken planted in one place: `lure:<place>` names it) | 0, with the honeytoken's block | every hit |
| Tripwire token (from a client's hidden field, the fake openapi.json, the decoy MCP server or a decoy surface, `tripwire_secret`, off by default) in a header, cookie, query, path or the first 64 KB of the body | the block score | every hit |
| Where the tripwire token was planted (`tripwire:form`, `tripwire:openapi`, `tripwire:mcp`, `tripwire:admin`, `tripwire:api`, `tripwire:backup`) and, when another client sends it, whom it was made for (`tripwire:issued-to=<client>`) | 0, with the tripwire's block | every hit |
| With `campaign_window` set (off by default), a tripwire token made for another client: the campaign it links (`campaign:<id>`, and `campaign:merged=<id>` when two merge) | 0, with the tripwire's block; every other address in the campaign is blocked too (see "Campaigns") | every hit |
| With `sequence_window` set (off by default), `sequence_length` paths in a row answered 404, in the order a blocked address asked for them (`sequence:continues=<address>`), with the campaign it links | the block score | each time a kept run is matched |
| Repository dumper: two of `/.git/`, `/.git/HEAD`, `/.git/config`, `/.git/index` and `/.git/objects/...` within `git_dumper_window` (off by default) | 100 | once per window |
| ARTEX or scanner User-Agent, unverified assessment label | 100 | every hit |
| Dotfile or key probe (`/.env`, `/.git/`, `/id_rsa`) | 60 | every hit |
| Dump, backup or editor leftover by name (`db.sql`, `site-backup.zip`, `index.php.bak`) that returned 404 | 60 | every hit |
| Pickle, joblib bundle or compiled module under `__pycache__/` that returned 404 (`artifact_probes`, off by default) | 60 | every hit |
| AWS signature in `Authorization`, an `X-Amz-*` header (not CloudFront's, SNS's or Firehose's) or a `Host` naming an S3 endpoint (`cloud_probes`, off by default) | 60, once however many of them | every hit |
| 8 different paths from ARTEX's API recon wordlist that returned 404 within 10 minutes | 60 | per 8 |
| 5 different AI paths (LLM API, RAG, MCP), of 2 kinds or more, that returned 404 within 10 minutes (`ai_recon_threshold`, off by default) | 60 | per 5 |
| Attack payload in the URL (SQL injection, XSS, traversal, command injection, template injection, cloud metadata address) | 50 each kind | every hit |
| The same, a JNDI lookup or a callback domain in a form, multipart or JSON body (`inspect_body`, off by default); `body:field=<name>` says where | 50 for the first kind, 0 for any other | every hit |
| A form declared as IBM037, IBM500 or UTF-16 (`encoding_probes`, off by default) | 60 | every hit |
| One request with a body in 3 different encodings within 10 minutes (`encoding_probes`, off by default) | 60 | per 3 |
| 10 copies of one POST, PUT, PATCH or DELETE within a fifth of a second (`race_threshold`, off by default) | 40 | per 10; once per half-life from the site's own pages |
| A request the proxy, nginx or Node refused for ambiguous framing (`framing_probes`, off by default) | 20 (soft) for the first kind within 10 minutes, 60 for each other kind | once per kind |
| JNDI lookup or callback domain in the URL or in any header, cookies included | 50 each kind | every hit |
| Headless browser User-Agent | 40 | once per half-life |
| Denylisted TLS fingerprint (from your edge) | 40 | once per half-life |
| 15 different missing paths (404) in 60 s | 40 | per 15 |
| 4 or more methods tried on one path within 5 minutes, most of them turned down (404, 405 or 501) | 40 | per path |
| 12 different query parameter names on one path within 10 minutes that the site's own pages do not use | 40 | per path |
| Listing of `/backup/`, `/debug/` or `/static/models/` that returned 404 (`artifact_probes`, off by default) | 40 | every hit |
| ARTEX's opening probe: a page, then HEAD on `/login`, `/signup`, `/app` and `/docs` within 10 s | 40: soft alone, hard with any other signal | once per half-life when soft |
| More than 240 requests in 60 s (`rate_limit`); for the site's own scripts' calls, counted apart, more than 960 (`script_rate_limit`) | 30 | per window |
| TRACE, TRACK, CONNECT, DEBUG | 30 | every hit |
| PROPFIND | 30 | once per half-life |
| Recon path that returned 404 (`/admin` at the root; `swagger.json`, `openapi.json`, `graphql`, `actuator`, `wp-login.php` and the like at any depth) | 25 | every hit |
| Evenly spaced requests; browser User-Agent without browser headers; empty User-Agent | 20 each | once per half-life |
| HTTP library User-Agent | 15 | once per half-life |
| Optional client check: API call a page's script made, from a client that loaded pages but never completed the check, or whose check reported automation | 20 each | once per half-life |
| Each newly missing path after the first 60 in an hour | 10 | every hit |
| Request sent while told to wait (enforce mode only) | 5 | every hit |

Two things act without points:

| Situation | What happens |
| --- | --- |
| A request a web page made the browser send (see "Requests a page made the browser send") | Never scored. Refused with a 403 if the request itself carries a hard signal: a canary, a scanner User-Agent, a dotfile, a payload or an odd method. |
| Only with `decoy_surfaces` set (off by default), in enforce mode: a client the shield is stopping asks for `/admin`, `/api/internal` or `/backup` | The decoy surface answers instead of the 403 or 429, and the event adds `surface:<name>` (see "Decoy surfaces") |
| Only with `v6_escalate_after` set (off by default): that many blocked IPv6 /64s inside one /56, or /56s inside one /48 | The whole prefix is blocked for the first-block time, and one entry replaces them. See "IPv6 block widening" before turning it on. |

Throttle at 50, block at 100. Scores halve every 10 minutes. First block lasts 1 hour and doubles per repeat, up to 24 hours. Everything is a `Config` field.

An address's blocks are remembered for a week after the last one ends (`strike_memory`), even once its track has been pushed out of the table or has lapsed, so a campaign that resumes days later, as ARTEX resumes a paused or interrupted task where it left off, gets the doubled block, not a first one. After that week the next block is a first one again, and `unblock()` forgets them at once. Each process remembers up to `max_strike_memory` addresses (100,000, about 10 MB), the earliest remembered going first; PHP and OpenResty keep each in their store until it lapses.

The signals that repeat once per half-life are the soft ones. Together they hold at most `soft_cap` points, 40 by default and always below the throttle score, so a headless monitor or a script polling on the second is never stopped for that alone. They still count beside hard evidence: a headless browser that also probes for `/swagger.json` is throttled.

A 404 counts toward enumeration once per path: polling one missing resource, reloading a page of dead links, or meeting the same broken image on every page adds nothing after the first time. 404s for page assets (`enum_ignore_extensions`: scripts, styles, source maps, images, fonts, media) do not count, since a stale page asking for files a deploy removed is not guessing. If a route of yours answers 404 to mean "no such item", list it in `enum_ignore_prefixes`. Recon paths and dump names that return 404 still score wherever they are.

A file name alone is not evidence: sites really do serve `employee-handbook.zip` and `release-notes.old`. Names that look like dumps or backups are scored only when your app answers 404, so a request for one that exists is served and costs nothing.

Guessing slower than 15 paths a minute is held to an allowance: 60 newly missing paths an hour (`slow_enum_budget`, `slow_enum_window`). Each one past that scores 10, so a client that keeps guessing is throttled within a handful more and blocked if it carries on. The allowance counts the same 404s as the fast sensor, with the same exceptions.

ARTEX's own API wordlist is held to much less. Its discovery gate will not let a run call a site's routes exhausted until it has tried at least 50 entries of `skills/api-recon/wordlists/api.txt`, so `signatures.py` carries a copy of that list (`ARTEX_API_WORDLIST`, with the ARTEX commit it came from). 8 different paths from it that your site answers 404 to within 10 minutes score 60, a hard signal: the client is throttled at once, and 8 more soon after block it. Pace does not matter inside the window, so a run slow enough to pass the enumeration sensors is caught all the same. The list has ordinary paths in it (`/login`, `/health`, `/docs`, `/api/v1/users`), so only 404s count: a path your site serves never does, and a person or a monitor trying a few of them is well short of 8. The root, `/robots.txt`, `/sitemap.xml` and `/.well-known/security.txt`, which crawlers fetch everywhere, are left out, and the enumeration exceptions apply. If you retired an API whose old clients still call it (`/api/v1/...` answering 404 to an outdated mobile app), put its prefix in `enum_ignore_prefixes`. `wordlist_threshold` and `wordlist_window` set the count and the time; `wordlist_threshold=0` turns it off.

ARTEX's discovery gate also wants an HTTP method matrix on every route it finds: GET, POST, PUT, PATCH, DELETE and OPTIONS (`agent/discovery_gate.go`). A client that tries 4 or more of those methods (or HEAD) on one path within 5 minutes, most of them answered 404, 405 or 501, scores 40, a hard signal: one route alone does not throttle, a second soon after does, and a third blocks. A method your app answered on that path at any point in those minutes never counts as turned down, so a REST client that creates, edits and deletes an item, then finds it gone, is not trying methods; and a CORS preflight (an `OPTIONS` with `Origin` and `Access-Control-Request-Method`) is left out altogether. Methods outside the matrix (WebDAV's and the like) are not counted either. `method_matrix_threshold` sets the number of methods (0 turns it off) and `method_matrix_window` the time. An API test suite that checks which methods each route refuses is doing exactly this: run it from an address in `allow_cidrs`.

Looking for hidden parameters is scored too: 12 different query parameter names sent to one path within 10 minutes, none of them names your site uses, score 40, a hard signal, so a second path throttles. The shield learns which names your site uses from the requests its own pages send, links followed, forms and its scripts' calls (`Sec-Fetch-Site: same-origin`, or with older browsers a `Referer` from the same host): each such request makes its names known for a week. A search engine crawling your filter links, which come with no Referer, sends names your visitors already sent, and they cost it nothing. Some names never count: tracking tags (`utm_*`, `fbclid`, `gclid`, `msclkid` and the like), cache-busters (`_`, `v`, `cb`, `t`, a timestamp, a hash, a version), and any request to a search page (a path such as `/search` or `/results`, or a request with `q`, `query`, `s`, `search` or `keyword`), since a search takes whatever filters its visitors pick. Page assets and paths under `enum_ignore_prefixes` are left alone. `param_guess_threshold` (from 2 to 64; 0 turns it off) and `param_guess_window` set the count and the time. A client of a private API that no page of your site calls is counted on every name it uses; under 12 per path, as most are, it costs nothing, and the prefix can go in `enum_ignore_prefixes`.

ARTEX's opening probe is recognised as it is sent. When a task's goal mentions a CTF or a console, or `ARTEX_FINGERPRINT_PROBES` is set, ARTEX starts by fetching the target and then sends `HEAD` to `/login`, `/signup`, `/app` and `/docs`, with a `GET` after any 405, all inside 4 seconds (`server/target_fingerprint.go`). A page fetched and then `HEAD` on all four, in any order, within 10 seconds (`opening_probe_window`; 0 turns it off) scores 40. On its own it is a soft signal, which can never throttle: a browser does not send `HEAD`, but a link checker going through your home page's links might. With anything else against the client it is hard: ARTEX's probe sends Go's own User-Agent, a soft signal from its first request, so as ARTEX runs it the probe is throttled at its fourth `HEAD`. A link checker that sends a generic library's User-Agent (curl, python-requests, Go) and finds those four links on your home page is throttled the same way; give it an address in `allow_cidrs`.

Payload patterns read the decoded path and each decoded query name and value. The `?`, `&` and `=` of the query string itself are not part of that text, so `?page=2&id=5` is four plain words. They are matched as they came, and again with SQL comments turned into spaces, so `UNION/**/SELECT` reads as `UNION SELECT`: comments that run from one parameter into the next, and comments within each parameter alone, so a lone `/*` in one hides nothing of another. Fullwidth characters (`＜ｓｃｒｉｐｔ＞`) are matched as the ASCII they stand for too, since an app that brings text to one form reads them so; ARTEX's homoglyph skill writes payloads that way. Chinese and Japanese prose is typed with some of them, so `！（），：；？～` and the wide space count only next to another fullwidth character: `；curl` in a sentence is not `;curl`.

- **Command injection.** After a single `;`, `|`, `&` or line break, a short command name such as `id`, `cat` or `ls` counts only with an argument behind it (`;cat /etc/passwd`), because those characters also separate ordinary lists (`fields=name|id|price`). In a body, a line break counts only once, after a single value (`127.0.0.1`, then `id -a` on the next line), not in a message that quotes a command. `whoami`, command substitution, `&&` and `||` count without one.
- **SQL injection.** Each keyword counts with the part of the attack that prose does not have, so a search box can take book titles, recipes and questions about SQL.
  - `UNION SELECT` followed by a select list (`NULL`, `1,2,3`, `@@version`, a call, a column then `FROM`), or straight after a quote, bracket or number. Not "student union select committee".
  - `SLEEP(5)` and `BENCHMARK(1000000,…)` written as MySQL needs them, with no space before the bracket and not as a method. Not "Why We Sleep (2017)", "sleep (8 hours)" or `time.sleep(5)`.
  - `WAITFOR DELAY '0:0:5'` with its quoted time, and `FROM information_schema`. Not "waitfor delay sql server example" or "information_schema.tables size".
  - After a quote, `OR`/`AND` with a comparison between literals (`'1'='1`, `1=1`, `'a' like 'a`), a comment, a function call, `TRUE`/`FALSE`, or a number left for the app's own quote to close (`' or '1`). Not quoted titles joined by "and" (`'Dune' and '1984'`), and not a filter with a column on the left (`status='open' and owner='sam'`).
  - A tautology after `OR` or `AND` anywhere: `or 1=1`, `'or'1'='1`.
- **XSS.** A tag or scheme counts with code behind it.
  - `<script` with a `src`, a call or assignment after it, or a closing `</script>`. Not "how to use <script tags" or "what does the <script> tag do".
  - `javascript:` followed by code (a call, backtick, `=`, `;` or `//`). Not "javascript: the good parts", and not `javascript:void(0)` alone.
  - An event handler with code after the `=`: the common ones anywhere but after a dot (`window.onload = …` is a script, not an attribute), any handler inside a tag or straight after a closing quote (`<details ontoggle=alert(1)>`, `" onpointerenter=…`). Not `?online=1`, "use onclick= in html" or "img onerror= fallback image".
  - `<iframe` with a `src` or `srcdoc`. A bare `<iframe>` or `<svg>` is a question about HTML.
- **Path traversal.** Three levels up, or up into a place worth reading (`/etc`, `windows`, `WEB-INF`, a dotfile), or two levels up to a server-side or config file (`../../config.php`). Two levels to a module (`cannot find module '../../utils'`) is how code imports things.
- **Template injection.** Arithmetic probes (`{{7*7}}`, `{{7*'7'}}`, `${7*7}`, `#{7*7}`) and the objects engines expose, bare or being dug into (`{{config}}`, `{{request.application…}}`). `{{email}}` from a mail merge that did not run is neither.

A search that pastes a whole payload, such as `' or 1=1--`, `<script>alert(1)</script>` or `../../../etc/passwd`, still scores: it is the attack, whoever typed it.

Headers are searched for JNDI lookups and callback domains only, in full and cookies included. They are not searched for the payload kinds above. A `Referer` or cookie repeats on every request, and a single-page app puts whatever the person typed into the address without asking the server, so one innocent match there would score a visitor again and again.

## IPv6 block widening

Off by default. An IPv6 client is tracked and blocked by its /64, the network one household or server is usually given. One operator can hold a whole /56 or /48 and move to a fresh /64 for every request, starting from zero each time. `v6_escalate_after` answers that: set it to N and, when N /64s inside one /56 are blocked at the same time, the whole /56 is blocked; N blocked /56s inside one /48 get the /48 blocked the same way.

```python
Config(v6_escalate_after=8)   # 0, the default, is off; 1 is refused
```

The risk is who else is in that prefix. A /56 is often one household's or one customer's allocation, but some providers, mobile networks and hosting platforms hand out /64s to many customers from a shared /56 or /48. Widening there blocks every customer in the pool together, for the first-block time (an hour by default), because of what a few neighbours did. `examples/simulate.py` shows it: 24 households sharing a /56 with 10 blocked scanners are untouched with widening off, and lose every request with `v6_escalate_after=8`.

Turn it on only if you know how your visitors' providers allocate addresses, or you are under a rotating-/64 attack and accept blocking neighbours. Watch the log for `behavior:network-rotation` events, which mark each widened block, and run in `monitor` mode first.

## Pushing blocks to the edge

Set `blocklist_export_path="/etc/nginx/artex-deny.conf"` and include that file in your nginx `server` block; see `examples/nginx.conf`. Reload nginx on a timer or with a file watcher.

If your nginx is OpenResty, the edge module in `ports/openresty` decides at the edge itself, with every worker sharing scores and blocks and no file to reload (see "nginx and OpenResty").

- **All workers write one file.** Each worker merges its blocks with what the others wrote, so the file holds the union and this is the way to share blocks between workers. Expiry times are kept next to it in `artex-deny.conf.state`, and writers take turns on `artex-deny.conf.lock`. Both the file and its state are replaced atomically.
- **Entries leave when they expire.** The file is rewritten on each new block, on `unblock()`, and when its earliest entry expires. A timer does the last one, so it happens even if no request arrives; the timer is a daemon thread and exists only while an export path is set.
- **Only networks are written.** Anything else in the state file is dropped, so a damaged file cannot break `nginx -t`.
- **The block table is bounded.** At most `max_blocks` (100,000) are held; past that, the tenth nearest to expiry is dropped. Expired blocks are swept when a new block is added, at most once a minute, and whenever the list is read.

A file write happens after the shield's lock is released, so a slow disk delays only the request that caused it. `unblock()` lifts a block in the worker it is called in and removes it from the file; another worker that blocked the same address on its own will write it back.

For the TLS sensor, have your edge pass a JA3 or JA4 value in a header and set `tls_header` and `tls_denylist`. The denylist ships empty on purpose: fingerprints change with each Go and Python release, so capture your own from traffic you have already confirmed as hostile.

## Subdomain takeovers: `artex-shield dns-check`

ARTEX's bbot-recon skill sweeps a target's subdomains from certificate transparency and other public sources, then runs bbot's takeover pass over them (`baddns`; `skills/bbot-recon/SKILL.md`, Recipes 1 and 4). A name whose CNAME still points at a cloud resource you deleted, or at a service account no one holds any more, can be claimed by anyone, who then serves pages, scripts and cookies on your name. No request filter sees that coming: the traffic never reaches your server. So find those names first.

```sh
artex-shield dns-check example.com --ct                         # the names in certificates issued for it (crt.sh)
artex-shield dns-check example.com --names subdomains.txt       # a list you keep, one a line; or both
artex-shield dns-check example.com --ct --no-http --json        # DNS only; one JSON object a line
```

For each name it asks a DNS resolver (your system's, or `--resolver IP[:PORT]`) for its addresses, which also gives the CNAMEs on the way. It flags:

- `DANGLING`: a CNAME whose target does not exist. Named for the service when it is one where a deleted resource's name can be registered again (Azure, Elastic Beanstalk); otherwise check whether anyone can register the target.
- `UNCLAIMED`: a CNAME to a service that answers a name no one has claimed with a page of its own (S3, GitHub Pages, Heroku, Shopify, Pantheon, Surge, Bitbucket, Tumblr, Fastly, Zendesk, ReadMe, Webflow), when it does. For these it sends one `GET /` over HTTP to the name, at the address the resolver gave, and reads the first 64 KB. `--no-http` leaves that out.

It exits 1 when there is something to fix, so it can run from cron or CI. Names not under the domain you give are left out, so it only asks about your own. Each finding is a lead: what a service answers can change (the can-i-take-over-xyz list keeps each one's current state). Check it by hand, then remove the DNS record, or claim the resource back. What it contacts: the resolver, crt.sh with `--ct` (asking for the domain), and, unless `--no-http`, the service behind each name it fetches a page for. It changes nothing.

## Limits

- **There is no list of ARTEX addresses.** It is self-hosted, so it arrives from wherever its operator runs it. Addresses are blocked for behaviour, and an operator with fresh addresses starts each one from zero. On IPv6 that includes every fresh /64 inside one /56 or /48, unless you turn on block widening (`v6_escalate_after`, off by default; see "IPv6 block widening"). Even with it on, an operator with addresses in unrelated prefixes starts from zero in each.
- **Signatures are the weak layer.** Every User-Agent here can be changed with one flag. The decoys and behaviour sensors are what hold against a careful operator, and a patient one running slowly, with full browser headers, avoiding guesswork, can still get through. This reduces what automated tooling finds cheaply. It does not fix vulnerabilities.
- **`Sec-Fetch-Site` is the client's word.** A request is taken as induced, and so never scored, when its `Sec-Fetch-Site` header says `cross-site` or `same-site`, when it says `same-origin` and `Sec-Fetch-Dest` names something a page embeds, or, without those headers, when the `Origin` or the `Referer` is from another host (or the `Origin` is `null`). Real browsers set these and a page cannot forge them, which is what protects your visitors from being blocked by a page they merely looked at. A tool can send them too, and its address is never blocked for what it sends that way. The induced budget limits what it gets: 60 misses (404s, and requests refused for a hard signal) every 10 minutes for each of the two kinds, about 720 an hour, and 1,200 requests of each kind in all; past that its induced requests are refused. `score_induced=True` closes the gap and reopens the other one.
- **A link someone is talked into opening** is not induced as far as the browser can tell if it is pasted or opened from a mail client (`Sec-Fetch-Site: none`), so a canary link sent by e-mail still blocks the person who opens it.
- **About 60 guessed paths an hour per address are still free**, and 14 a minute until that allowance is spent; from ARTEX's own wordlist, 7 every 10 minutes. Trying methods is free up to 3 on a path, or 4 spread over more than 5 minutes; guessing parameter names, 11 on a path every 10 minutes, and any number from a client that claims, by its headers, to be a page of the site. Guessing values of one query parameter (`/item?id=1`, `?id=2`) is not counted at all, because the path is the same.
- **Payload patterns are a net, not a parser.** A bare `;id` or `|id` is not scored, because it reads the same as a list. Injection sent only in a `Referer`, cookie or other header is not scored, apart from JNDI lookups and callback domains. Encodings a pattern does not expect get through, and so does a `/*` inside quotes (`'/*' union/**/select`), which reads as the start of a comment. So do the other two alphabets ARTEX's homoglyph skill borrows look-alikes from, Cyrillic and Greek: `ѕеlect` is no SQL unless your app maps those letters to Latin ones, and scoring them would score people who write in them. Nor is a payload read whose only fullwidth characters are marks that Chinese and Japanese prose is typed with (`sleep（5)`), or, in a body, a command on a line of its own after anything but a single value: that is how people quote what they ran. To let search text through, some payload forms are not scored: a bare `<script>` tag with no code, a lone `<svg>` or `<iframe>`, a number left dangling after `OR` (`' or 1`), `UNION SELECT` after a plain word with a one-word list (`x union select a`), two levels of `../` to a file with no server-side extension, and the names attacks reach for when they stand in a sentence (`permission denied /etc/passwd`, `where is win.ini`, `enable xp_cmdshell`, `169.254.169.254 timeout`): they count where a value or a path starts with them, after `../` or `file://`, or for the metadata service in a URL (`//169.254.169.254`, `//2852039166`, `//[::ffff:a9fe:a9fe]`, or with a path or port after it). And a search that is itself a payload (`sleep(5)`, `{{7*7}}`, `' or 1=1--`) still scores.
- **The client check is a speed bump, not a lock.** Anyone who reads this README can call `/_artex/check?f=0` and get a clean cookie, and a stealth plugin can hide `navigator.webdriver` (ARTEX ships none today). It catches clients that do not know it is there, and only ever as soft evidence.
- **Attack payloads in request bodies are scored only with `inspect_body` on**, only in forms, multipart and JSON, only outside the paths and fields you exempt, and only in the first 16 KB (`inspect_body_limit`), so a client can pad past it. A compressed body is not read. Otherwise bodies are searched for honeytokens alone, in their first 64 KB. Nor are messages on an open WebSocket inspected, by the middleware or the proxy, and nmap port scans never reach a web app at all. Keep your firewall and, if you have one, your WAF. [docs/port-scans.md](docs/port-scans.md) has an optional firewall snippet that logs and drops the SYNs raw-packet scanners build, on the ports your site does not use.
- **Races and smuggling are stopped in your app and your servers, not here.** `race_threshold` and `framing_probes` say who tries. Two copies can win a race before there is anything to count; fewer copies than the threshold (8 at the least), copies that differ, changes made by GET, and copies spread over addresses, or over Python or Node processes, are not seen. A smuggling probe is scored only where the proxy, OpenResty or Node refuses it: behind gunicorn, uvicorn or PHP's web server the shield never hears of it.
- **The other sensors for ARTEX's newer tools count, so staying under the count is free.** Two encodings of one request, 4 missing AI paths, or 5 in more than ten minutes or all of one kind, score nothing beyond what any 404 does. Programs that people really run come that close, which is why the counts are where they are.
- **A decoy can still be told from your site.** `decoy_headers` answers the way ARTEX tells one today, by its headers. An agent that weighs what a page says, how fast it came or how it fits the rest of the site may still see through it, and ARTEX's rules can change: the weekly check watches them.
- **An exposed dump that really exists is served.** The shield cannot tell `db-backup.sql` from `employee-handbook.zip` until the app answers, so it waits for the 404.
- **Memory, and forgetting.** Each process tracks up to `max_tracks` clients (50,000), forgetting the least recently seen first. A track takes about 2 KB after one request and at most about 19 KB, once every sensor's memory of that client is full, so 100 to 950 MB in all. Someone with fresh addresses to spare (a /48 holds 65,536 /64s) can fill the table, and the clients pushed out lose their scores; their past blocks, which lengthen the next one, are kept apart for `strike_memory` (up to `max_strike_memory` addresses). Blocks are kept apart (`max_blocks`) and stay. Lower `max_tracks` for a tighter bound.
- **Shared addresses.** Blocking an address also blocks everyone behind the same NAT, VPN or campus network. IPv6 block widening, if you turn it on, covers more: a /56 can be one household or, with some providers, hundreds of customers. This is why blocks expire and why `monitor` is the default mode.
- **The Python middleware and the Node port keep scores per process.** With several workers each keeps its own scores, so thresholds are effectively multiplied, and a block made by one worker is enforced by the others only at the edge, through the shared deny file. Run one worker, enforce the file in nginx, or use an option that shares state: the WordPress plugin, the PHP prepend and OpenResty keep one set of scores and blocks for every worker. `artex-shield-proxy` is a single process, so it keeps one set of scores.
- **Search engines.** Crawlers that honour `robots.txt` will not touch canaries. Verified-bot checks by reverse DNS are not included; add crawler ranges to `allow_cidrs` if you see them scored. A crawler working through many dead links will also run into the hourly allowance.

## Layout

```
src/artex_shield/
  core.py         Config, Shield: tracking, sensors, fire control
  signatures.py   patterns for ARTEX and its toolchain
  decoys.py       canaries, credential honeytokens, lure credentials, the decoy .git/, tripwire tokens, the fake
                  openapi.json, the decoy MCP server, the decoy surfaces, callback names, the headers decoys wear, and
                  snippets to plant them
  callbacks.py    the callback receiver and the DNS query-log reader
  timeline.py     each client's history and the campaigns, read back from the event logs
  framing.py      why a server refused a request for its framing: the kinds of ambiguity, for framing_probes
  body.py         what a request body says, for payload matching: charsets, escapes, multipart, exempt fields
  chain.py        the tamper-evident event log: each line names the hash of the one before
  evidence.py     verify-log, and the evidence bundle
  report.py       abuse-report drafts, from RDAP lookups; sends nothing
  dnscheck.py     the subdomain takeover check: dangling CNAMEs and unclaimed services
  cli.py          artex-shield, the command that runs them
  middleware.py   WSGI and ASGI adapters
  proxy.py        artex-shield-proxy, the reverse proxy
  util.py         address and decoding helpers
  client_check.py the optional client-side check: script, signed cookie
tests/            the Python tests: every case in spec/vectors.json, run directly and through the proxy, and the READMEs' setup steps
examples/         Flask, FastAPI, nginx, WordPress in Docker, a proxy config and benchmark, a campaign simulation, and firewall rules for port scans
spec/             vectors.json, patterns.json and SPEC.md: the cases, patterns and rules every port is checked against
ports/node/       the Node.js / Express port
ports/php/        the WordPress plugin and PHP port
ports/openresty/  the nginx edge module for OpenResty
docs/             port-scans.md: the optional firewall snippet for raw-packet port scans; version-strings.md: hiding version strings
CHANGELOG.md      what each release changed, and what an update changes with nothing turned on
Dockerfile        the proxy's image
```
