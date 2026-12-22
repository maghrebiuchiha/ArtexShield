# Changelog

One number covers the Python package, the proxy, the Node port, the WordPress plugin and PHP port, and the OpenResty module: they are the same shield, held to the same cases in `spec/vectors.json`. Every new sensor and decoy is off until you turn it on, and the default mode is `monitor`.

## 1.2.0 (December 2026)

Checked against ARTEX at [`1a42d611f241`](https://github.com/BaaRai/ARTEX/tree/1a42d611f2415dbcf42896abe0bd2aab6a1568f2) (22 December 2026).

There was no 1.1.0. What was added to `main` between 1.0.0 and 19 December kept the number 1.0.0; it is listed under "Since 1.0.0" below. If you have a copy of `main` from that day, only the parts above it are new to you.

### New, off by default

| Setting | What it does |
| --- | --- |
| `inspect_body`, with `inspect_body_limit`, `body_exempt_paths`, `body_exempt_fields` | Looks for attack payloads in form, JSON and multipart bodies, after undoing the disguises of ARTEX's `waf_differential`: odd charsets, JSON escapes, repeated fields, odd multipart headers |
| `encoding_probes`, with `encoding_ignore_prefixes` | Scores the disguise itself: a form in IBM037, IBM500 or UTF-16, and one request in three encodings within ten minutes |
| `race_threshold`, with `race_ignore_prefixes` | Scores many copies of one POST, PUT, PATCH or DELETE that arrive at once. It sees a race; only your app can prevent one |
| `framing_probes` | Scores who sent the requests that the proxy, OpenResty or Node refuse for ambiguous framing. One malformed request stops no one |
| `ai_recon_threshold` | Scores sweeps of chat, RAG and MCP paths your site does not have |
| `tripwire_mcp_paths` | A decoy MCP server: fixed JSON, with a key that blocks whoever uses it. Needs `tripwire_secret` |
| `decoy_headers` | Every decoy answers with the headers of your site's own pages |

Before you turn on `inspect_body`, name the fields and paths where people write HTML or code: see "Attack payloads in request bodies" in the README.

### Changed, with nothing to turn on

- **Payloads in the URL.** A `/*` in one parameter no longer hides what another holds (`?a=/*&id=1 union/**/select/**/null,null`), and payloads in fullwidth characters (`＜ｓｃｒｉｐｔ＞`) are recognised. The punctuation Chinese and Japanese prose is typed with does not count by itself.
- **Where to put decoys.** The README now says to name them in your JavaScript first, since ARTEX takes a path found only in comments and hidden links for a possible trap. `--print-decoys` and its counterparts print the lines.
- **Memory.** A client's track takes about 2 KB after one request and up to about 19 KB with every sensor's memory full. The README used to say 0.8 to 7 KB, which was too low before this release as well.

### Fixed

- The weekly ARTEX check could no longer read the paths of ARTEX's opening probe. It reads them again, and also watches the ARTEX files that this release's sensors answer.
- The WordPress plugin's readme says which settings read request bodies, and how much of them.

### Since 1.0.0, on `main` before 19 December

New ways to run it: `artex-shield-proxy` in front of any site, the Node port, the WordPress plugin and PHP port, and the OpenResty module.

New, off by default:

- the client-side check (`client_check`) and credential honeytokens (`honeytokens`);
- lure credentials that say where they were found, repository dumpers and the decoy `.git/`, pickles and backup listings, the hidden-field tripwire and the fake openapi.json, storage credentials, decoy surfaces, callback names, campaigns, the tamper-evident event log, and the commands that read it (`artex-shield timeline`, `verify-log`, `evidence`, `report`);
- linking an address that carries on a blocked one's run (`sequence_window`), the archive-only tripwire (`archive_paths`), `artex-shield dns-check`, and the proxy's `hide_headers` and `server_header`;
- a decoy debug build (`debug_build_paths`), and firewall rules against port scans (`docs/port-scans.md`).

What an update from 1.0.0 changes with nothing turned on:

- **More is scored:** runs of ARTEX's API wordlist, many methods tried on one path, guessing of parameter names, ARTEX's opening probe, and guessing slower than the 404 sensor sees, past 60 missing paths an hour.
- **Less is:** ordinary search text and questions about code, repeated 404s of one path, and requests a web page made a visitor's browser send, which are refused at most, within a budget. Soft signals together stay under the throttle score.
- **Blocks:** an address's past blocks are remembered for a week, so a campaign that resumes gets the doubled one.
- **Events:** of those that can come with every request, one address writes at most 100 in ten minutes (`event_budget`); the next one says how many were held back. Blocks are always logged.

## 1.0.0 (23 November 2026)

First release: the Python middleware for WSGI and ASGI.
