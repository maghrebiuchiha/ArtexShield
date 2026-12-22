# artex-shield for PHP and WordPress

`artex-shield/` is a WordPress plugin, and inside it a dependency-free PHP port of the shield (`src/`, namespace `ArtexShield`). It needs PHP 8.1 or newer. Any other PHP site can run the same shield before every script with `examples/prepend.php` (see "Any other PHP site").

This is a port of the Python package in this repository, which is the reference. Both are held to the same cases, `spec/vectors.json`, and the same rules, `spec/SPEC.md`. The main [README](../../README.md) explains what the shield looks for, how scoring works, and its limits. This page covers what is specific to PHP and WordPress.

## The WordPress plugin

Copy `artex-shield/` into `wp-content/plugins/`, or zip it and upload it under Plugins → Add New. Then activate it. Activation makes a random secret and puts the plugin first in the load order.

On every request, the plugin decides as soon as it is loaded, before themes and before most other plugins run:

- **Stopped requests.** A stopped request gets a 403 (blocked or refused) or a 429 with `Retry-After`, and WordPress never handles it. The plain-text body names a reference that is also logged.
- **Feedback from WordPress.** At shutdown, the status and `Content-Type` WordPress answered with go back to the shield. That is how 404s count as guessing, and how the client check knows who loaded pages.
- **Decoys.** The plugin plants them itself once you tick "Decoys" (and "Honeytokens") in its settings; a new install plants none:
  - canary paths in `robots.txt`, a hidden link and a dead JS constant in the footer;
  - a decoy debug build in `robots.txt`, an HTML comment and the same script: fetching it blocks at once;
  - with honeytokens on, a fake staging login in an HTML comment and a fake API key in a script;
  - with lure credentials on (off by default), a different fake login in each of an HTML comment, a script and `robots.txt`, and a fake `config/production.yml` it serves as plain text: whoever presents one is blocked, and the event names the place (`lure:robots-txt`, ...);
  - with the hidden-field tripwire on (off by default), each visitor's own hidden field in the login, registration and lost-password forms, and in any form that calls `do_action('artex_shield_tripwire_field')`: a browser never sends it, and whoever posts it back is blocked;
  - with the client check on, its `<script>` tag in the head.
- **The client check's endpoints** (`/_artex/check.js` and `/_artex/check`) are answered by the plugin.
- **Repository dumpers** (off by default): with "Repository dumpers" ticked, a client that asks for two of `/.git/`, `/.git/HEAD`, `/.git/config`, `/.git/index` and `/.git/objects/...` within an hour is blocked. With "Decoy .git/" ticked, the plugin answers `/.git/` with a fake repository of plain text files holding lure credentials, even to a blocked client, and WordPress never handles it. Both need the web server to hand `/.git/` to WordPress: Apache with WordPress's own `.htaccess` does when there is no `.git/` on disk. See "Repository dumpers" in the main README.
- **Serialized and bytecode artifacts** (off by default): with it ticked, a "not found" for a pickle, a joblib bundle or a compiled module under `__pycache__/`, or for a listing of `/backup/`, `/debug/` or `/static/models/`, is a hard signal. Paths listed under "Paths that serve such files" never count. See "Pickles, compiled modules and backup listings" in the main README.
- **Cloud credentials** (off by default): with it ticked, a request with an AWS signature in `Authorization`, an `X-Amz-*` header (not CloudFront's, SNS's or Firehose's) or a `Host` naming an S3 endpoint (`s3.<domain>`, `<bucket>.s3.<domain>`) is a hard signal. Paths listed under "Paths that take AWS requests" and host names under "Host names that take AWS requests" never count, and the plugin leaves out the site's own address when it looks like an S3 endpoint. See "Storage credentials and S3 clients" in the main README.
- **A fake openapi.json** (off by default, with the tripwire): the plugin answers the paths listed under "Fake openapi.json" (`/openapi.json`) with a fake API description whose service key is the visitor's own, even to a blocked client. Whoever uses the key is blocked. Keep the pages that hold the hidden field out of shared caches. See "A hidden-field tripwire" in the main README.
- **A fake MCP server** (off by default, with the tripwire): the plugin answers the paths listed under "Fake MCP server" (`/mcp`) as a small server of tools and files for AI assistants. It is fixed JSON: nothing is run, no file is opened, and the one file it shows holds a key of the visitor's own, which blocks whoever uses it. See "A decoy MCP server" in the main README.
- **AI endpoint sweeps** (off by default): with "AI endpoints" ticked, or `ARTEX_SHIELD_AI_RECON_THRESHOLD` set, five different chat, RAG and MCP paths the site does not have, of two kinds or more, from one client within ten minutes are a hard signal. See "AI endpoint sweeps" in the main README.
- **Decoy surfaces** (off by default, enforce mode only): with "Decoy surfaces" ticked, a client the plugin is stopping that asks for `/admin`, `/api/internal` or `/backup` gets a fake staff console, internal API or backup listing instead of the 403, answered before WordPress loads its theme. They are plain HTML, JSON, CSV and text, seeded with credentials of the client's own; whoever uses one is blocked, and what a signed-in client does in the fake console is logged. Visitors who are not stopped always get your site. See "Decoy surfaces" in the main README.
- **Decoys that look like your site** (off by default): with that box ticked, or `ARTEX_SHIELD_DECOY_HEADERS=1`, every decoy is sent with the headers PHP sends with your own pages (a session cookie, a request id, a content policy). Ids, nonces and cookies are made up, never a visitor's. Headers your web server adds are on the decoys already, unless it adds them for some paths only. See "Decoys that look like your site" in the main README.
- **Callback names** (off by default): with the tripwire or the decoy surfaces on, a "Callback domain" (a domain of yours where nothing real lives, such as `cb.example.com`) makes the fake openapi.json, the fake MCP server's file and the decoy configs name hosts under it, `<token>.cb.example.com`, one per visitor. Point that domain at `artex-shield callbacks serve`, or log its DNS queries and read them with `artex-shield callbacks read` (both in the Python package), and a later lookup or request is linked back to the visitor it was made for. See "Callback names" in the main README.
- **Campaigns** (off by default): with the tripwire or the decoy surfaces on and "Campaigns" ticked, a token made for one address and sent back from another within a day links the two into one campaign, and every address in it is blocked as long as the one that sent it. The events name the campaign (`campaign:c-<address>`), and `artex-shield timeline` (in the Python package) reads each address's history back from the PHP error log. Campaigns are kept in the plugin's store, so every PHP worker sees them. See "Campaigns" in the main README.
- **A tamper-evident log** (off by default): with "Tamper-evident log" ticked, each event line in the PHP error log also carries `chain`, `seq` and `prev`, the SHA-256 of the line before. One chain is kept in the plugin's store for every PHP worker. `artex-shield verify-log` (in the Python package) checks the lines, and `artex-shield evidence` and `report` export a bundle and draft abuse reports from them; nothing is sent. The plugin's chain has no secret, so keep the last hash `verify-log` prints somewhere else. Point PHP's `error_log` at a file: PHP-FPM cuts what workers write to stderr at its `log_limit`, which breaks the chain. See "Evidence and abuse reports" in the main README.
- **Honeytokens in bodies.** With honeytokens or the tripwire on, the first 64 KiB of a request body is read for them. PHP keeps `php://input` readable, so WordPress still gets the whole body. A multipart form never reaches `php://input` (PHP parses it into `$_POST`), so its fields are written out again as a multipart body and read there, without uploads and their file names. With `inspect_body` on, attack payloads are looked for in the first 16 KiB the same way (see "Attack payloads in request bodies" in the main README), and with `encoding_probes` on, one request sent in several encodings (see "Encoding disguises" there).
- **Race bursts** (off by default): with "Race bursts" ticked, or `ARTEX_SHIELD_RACE_THRESHOLD` set, copies of one state-changing request that arrive at once are counted by the time PHP took each up (`REQUEST_TIME_FLOAT`), before WordPress loaded. A pool with fewer free workers than copies takes the rest up later, and may not reach the threshold. See "Race bursts" in the main README, first of all for what prevents a race.
- Where each lure comes from, and the line none of them crosses (they detect, deceive on your own server and report, and never reach or run anything on a client's machine), is in "Lure intelligence and deception" in the main README.

**Settings → ARTEX Shield** covers:

- the mode (monitor, the default, or enforce);
- the secret;
- the decoy, honeytoken, lure, repository-dumper, decoy `.git/`, artifact, request-body, encoding-disguise, race-burst, AI-endpoint, cloud-credential, tripwire, decoy-surface, decoy-header, campaign, tamper-evident log and client-check switches, and the callback domain;
- trusted proxies, the allowlist, exempt paths, the paths that serve artifacts, the fields and paths whose bodies are not inspected, the paths that take forms in other charsets, those where many identical requests are normal, the paths and host names that take AWS requests, and the fake openapi.json's and MCP server's paths, one per line, each checked before it is saved;
- where state is kept.

The page also lists what is blocked now, with an Unblock button for each entry, and the last 25 events. Every event also goes to the PHP error log as one JSON line.

Leave it in monitor mode until a week of events shows no visitor you would have stopped.

Blocks recorded in monitor mode take effect when you switch to enforce. So that one on your own address (from trying a scanner on your own site, say) cannot shut you out, saving the settings in enforce mode unblocks the address you save them from, and says so.

### Where scores and blocks live

PHP forgets everything between requests, so the shield keeps each client's track and the block table in a store:

- **The object cache,** when WordPress has a persistent one (Redis, Memcached). This is the automatic choice when `wp_using_ext_object_cache()` is true.
- **Files** in `wp-content/artex-shield-data/` otherwise. Each key is one small file, written atomically, behind `flock()` on one of 64 lock files. Every file is PHP that exits at once, and the folder has an `.htaccess` refusing access. Set `ARTEX_SHIELD_DATA_DIR` in `wp-config.php` to keep them elsewhere. An hourly WP-Cron job removes expired entries.

Each client's track is read and written under that client's lock, so concurrent PHP workers do not lose each other's updates. Changes to the block table are replayed onto the latest stored copy under its own lock. Unlike several Python workers, every PHP worker therefore sees the same scores and blocks.

### What it costs

Measured on a 4-vCPU cloud container with PHP 8.3, for a first-seen visitor with browser headers:

| State | One request (check, then the status fed back) |
| --- | --- |
| Files | about 75 µs |
| Memory | about 25 µs |

The first request a PHP worker serves also compiles the patterns, about 2 ms. Run `build.php` after changing them, and OPcache keeps the translated patterns (`artex-shield/patterns.php`) in memory. Object cache cost depends on the backend: one get and one set per request.

## Any other PHP site

`examples/prepend.php` runs the shield before every script, through PHP's `auto_prepend_file`. The site's code does not change. Point the setting at it, in `php.ini`, a `.user.ini` in the document root, or the PHP-FPM pool:

```ini
auto_prepend_file = /opt/artex-shield/examples/prepend.php
; PHP-FPM pool:  php_admin_value[auto_prepend_file] = /opt/artex-shield/examples/prepend.php
; Apache:        php_value auto_prepend_file /opt/artex-shield/examples/prepend.php
```

**Settings.** It reads its settings from `ARTEX_SHIELD_*` environment variables, or you can edit the array at its top:

| Variable | Setting |
| --- | --- |
| `ARTEX_SHIELD_MODE` | `monitor` (the default) or `enforce` |
| `ARTEX_SHIELD_SECRET` | a long random string you keep, 16 bytes or more (a shorter one turns the decoys off, and the PHP log says so); it decides the canaries, the decoy debug build, the fake credentials and the client check's key |
| `ARTEX_SHIELD_TRUSTED_PROXIES`, `ARTEX_SHIELD_ALLOW_CIDRS`, `ARTEX_SHIELD_EXEMPT_PATHS` | lists, separated by commas or spaces |
| `ARTEX_SHIELD_CLIENT_CHECK` | `1` to turn on the client check |
| `ARTEX_SHIELD_LURES` | `1` to turn on lure credentials (with the secret): it then serves the fake config file |
| `ARTEX_SHIELD_LURE_CONFIG_PATH` | where it serves it; `/config/production.yml` by default |
| `ARTEX_SHIELD_GIT_DUMPER` | `1` to block a client that asks for two of the `.git/` files a dumper fetches first, within an hour |
| `ARTEX_SHIELD_GIT_DECOY` | `1` to answer `/.git/` with the decoy repository (with the secret) |
| `ARTEX_SHIELD_ARTIFACT_PROBES` | `1` to make a 404 for a pickle, a joblib bundle or a compiled module under `__pycache__/`, or for a listing of `/backup/`, `/debug/` or `/static/models/`, a hard signal |
| `ARTEX_SHIELD_ARTIFACT_IGNORE_PREFIXES` | where the site really serves such files, separated by commas or spaces: its 404s there never count |
| `ARTEX_SHIELD_INSPECT_BODY` | `1` to look for attack payloads in form, multipart and JSON bodies: a hard signal |
| `ARTEX_SHIELD_INSPECT_BODY_LIMIT`, `ARTEX_SHIELD_BODY_EXEMPT_PATHS`, `ARTEX_SHIELD_BODY_EXEMPT_FIELDS` | how many bytes of the start of a body (16384); and the paths and the fields where people write code or HTML on purpose, separated by commas or spaces |
| `ARTEX_SHIELD_ENCODING_PROBES` | `1` to make a form declared as IBM037, IBM500 or UTF-16, or one request sent in three encodings by one client within ten minutes, a hard signal |
| `ARTEX_SHIELD_ENCODING_IGNORE_PREFIXES` | where the site really takes such forms, separated by commas or spaces: neither counts there |
| `ARTEX_SHIELD_RACE_THRESHOLD` | how many copies of one POST, PUT, PATCH or DELETE from one client within a fifth of a second are a hard signal, from 8 to 32 (10 is reasonable). Off unless set |
| `ARTEX_SHIELD_RACE_IGNORE_PREFIXES` | where many identical requests at once are normal, separated by commas or spaces |
| `ARTEX_SHIELD_AI_RECON_THRESHOLD` | how many different chat, RAG and MCP paths the site does not have, of two kinds or more, asked for by one client within ten minutes are a hard signal, from 3 to 16 (5 is reasonable). Off unless set |
| `ARTEX_SHIELD_CLOUD_PROBES` | `1` to make a request with an AWS signature in `Authorization`, an `X-Amz-*` header (not CloudFront's, SNS's or Firehose's) or a `Host` naming an S3 endpoint a hard signal |
| `ARTEX_SHIELD_CLOUD_IGNORE_PREFIXES`, `ARTEX_SHIELD_CLOUD_IGNORE_HOSTS` | the paths, and the host names (with the names under them), where the site really takes such requests, separated by commas or spaces; list the site's own name if it starts with `s3.` or holds `.s3.` |
| `ARTEX_SHIELD_TRIPWIRE` | `1` to turn on the hidden-field tripwire (with the secret): each visitor's own field is then in `$_SERVER['ARTEX_SHIELD_TRIPWIRE_FIELD']`, to print inside your forms (`<?= $_SERVER['ARTEX_SHIELD_TRIPWIRE_FIELD'] ?? '' ?>`) |
| `ARTEX_SHIELD_TRIPWIRE_OPENAPI_PATHS` | where it answers with the fake openapi.json (`/openapi.json`), separated by commas or spaces; needs `ARTEX_SHIELD_TRIPWIRE` |
| `ARTEX_SHIELD_TRIPWIRE_MCP_PATHS` | where it answers as a small fake MCP server (`/mcp`), separated by commas or spaces; needs `ARTEX_SHIELD_TRIPWIRE`, and works where those paths reach PHP |
| `ARTEX_SHIELD_DECOY_SURFACES` | the decoy surfaces to show clients it is stopping, in enforce mode: any of `admin`, `api`, `backup`, separated by commas or spaces (with the secret). They work where those paths reach PHP |
| `ARTEX_SHIELD_DECOY_HEADERS` | `1` to send every decoy with the headers of the site's own pages. See "Decoys that look like your site" in the main README |
| `ARTEX_SHIELD_CALLBACK_DOMAIN` | with the tripwire or the decoy surfaces on, a domain of yours where nothing real lives (`cb.example.com`): the fake openapi.json, the fake MCP server's file and the decoy configs then name hosts under it, one per client. See "Callback names" in the main README for the receiver and the DNS log |
| `ARTEX_SHIELD_CAMPAIGN_WINDOW` | with the tripwire or the decoy surfaces on, seconds (`86400`): a token made for one address and sent back from another within that long links the two, and every address linked is blocked. See "Campaigns" in the main README |
| `ARTEX_SHIELD_EVENT_CHAIN` | `1` to make the event log tamper-evident: each line also carries `chain`, `seq` and `prev`, checked by `artex-shield verify-log`. See "Evidence and abuse reports" in the main README |
| `ARTEX_SHIELD_EVENT_CHAIN_SECRET` | with `ARTEX_SHIELD_EVENT_CHAIN`, a secret: `prev` is then an HMAC-SHA256 under it, which nobody without it can make again. Give `verify-log` the same in its environment |
| `ARTEX_SHIELD_DATA_DIR` | where scores and blocks are kept, shared by every PHP worker; by default a directory in the system's temporary directory |

PHP-FPM passes the environment on with `clear_env = no`, or with an `env[ARTEX_SHIELD_MODE] = enforce` line per variable in the pool.

**What it does.** As the plugin does:

- It decides on each request before the site's code runs, and answers stopped ones itself.
- It feeds back the status the site answered with when the script ends, and answers the client check's own paths.
- A setting it cannot use goes to the PHP error log, and the site carries on. The command line (cron jobs, `artisan`, `drush`) is left alone.

**What it sees.** Only requests PHP handles:

- With a front controller (Laravel, Symfony, Drupal, most frameworks), that is every request. Files the web server serves itself never reach PHP, so their 404s are not counted.
- The client check's script ends in `.js`, the decoy debug build in `.zip`, the fake config in `.yml` and the fake openapi.json in `.json`, so they need a server that sends missing paths to the front controller, as `try_files $uri $uri/ /index.php` does. Where the web server answers a missing file itself, fetching the decoy is a plain 404 and blocks no one; the canaries, which have no extension, still work.
- The artifact sensor counts only the 404s PHP answers, so a missing `.pkl` or `.pyc` the web server answers itself goes unseen, as above.
- The repository-dumper sensor and the decoy `.git/` see `/.git/` only if it reaches PHP the same way. Many nginx setups deny dot-paths before PHP is asked (`location ~ /\. { deny all; }`); with such a rule, `/.git/` gets nginx's own 403 and neither option sees it.

**What to plant.** Print it with the same secret:

```bash
ARTEX_SHIELD_SECRET='...' php /opt/artex-shield/examples/decoys.php
ARTEX_SHIELD_SECRET='...' ARTEX_SHIELD_LURES=1 php /opt/artex-shield/examples/decoys.php    # and the lures
ARTEX_SHIELD_SECRET='...' ARTEX_SHIELD_TRIPWIRE=1 php /opt/artex-shield/examples/decoys.php # and the tripwire
```

`tests/prepend.php` runs all of this under PHP's built-in server, with `auto_prepend_file` set.

**From your own code.** `ArtexShield\Guard::protect($shield)` is what both the plugin and `prepend.php` call. To decide and answer yourself:

```php
require 'artex-shield/autoload.php';

$shield = new ArtexShield\Shield(['mode' => 'monitor', 'trusted_proxies' => ['10.0.0.0/8']],
    new ArtexShield\Store\FileStore('/var/lib/artex-shield'));
$request = ArtexShield\Request::fromGlobals($_SERVER);            // read as the plugin reads it
$ip = $shield->clientIp($request->peer, $request->headers['x-forwarded-for'] ?? null);
$d = $shield->check($ip, $request->method, $request->path, $request->query, $request->headers);   // ->action, ->stop(), ->hits, ->ref
// ... after the response: $shield->observe($ip, $request->path, $status, $d->induced, $contentType, $d->method);
```

Settings use the reference's snake_case names (`throttle_score`, `exempt_paths`, ...); unknown names are refused.

## Tests

```bash
php tests/vectors.php            # spec/vectors.json, state in memory
php tests/vectors.php --files    # the same, every call reading its state back from files
php tests/vectors.php --cache    # the same, through the object-cache store
php tests/cost.php               # every pattern timed on hostile input
php tests/plugin.php             # the plugin's request path under php -S, and its settings
php tests/prepend.php            # examples/prepend.php as auto_prepend_file, in front of a stand-in site
```

`tests/plugin.php` runs the plugin in front of a stand-in for WordPress (`tests/wp/`) under PHP's built-in server: stops, 404 feedback, planted decoys, bodies, the client check, proxies and the settings sanitizer.

CI also runs the plugin on real WordPress 7, with PHP 8.2 and PHP 8.5 (`tests/wordpress/`). It checks the decoys on the page, the settings page saving and refusing values, a scanner blocked in enforce mode, and a planted password replayed from another address. CI runs the tests above on PHP 8.1, 8.3 and 8.5.

## Porting notes

- **Patterns.** They come from `spec/patterns.json` (copied to `artex-shield/patterns.json`) and are translated to PCRE by `src/Signatures.php`. PCRE already reads `(?P<name>)`, `$` and `.` as Python does. The translation supplies Python's `\s`, `\w` and `\b`, and its i/ı/İ case equivalence. When PCRE's JIT runs out of stack on a long input, the match is retried without the JIT.
- **Text.** Header values are read as Latin-1, then handled as UTF-8, as Python's servers do. `src/Py.php` reproduces urllib's unquote and urlsplit, binascii's base64, `math.fsum` and `str.strip`.
- **Addresses.** `src/Ip.php` reads and writes them as Python's ipaddress does.
