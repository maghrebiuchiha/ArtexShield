# artex-shield for Node.js

Detection and blocking of [ARTEX](https://github.com/BaaRai/ARTEX)-style automated penetration-testing traffic, for Express, Connect and plain `http` servers. No dependencies; Node 20 or newer.

This is a port of the Python package in this repository, which is the reference. Both are held to the same cases, `spec/vectors.json`, and the same rules, `spec/SPEC.md`. The main [README](../../README.md) explains what the shield looks for, how scoring works, and its limits. This page covers what is specific to Node.

It is not on npm. Install it from a copy of this repository: `npm install /path/to/ArtexShield/ports/node`. That gives your app `require("artex-shield")`.

## Express

```js
const express = require("express");
const { Shield, artexShield, makeCanaries } = require("artex-shield");

const canaries = makeCanaries(process.env.ARTEX_SECRET);        // a long random string you keep
const shield = new Shield({
  mode: "monitor",                       // log only; "enforce" once a week of logs shows no visitor you would stop
  canaryPaths: canaries,
  trustedProxies: ["10.0.0.0/8"],        // only if you sit behind your own proxy or load balancer
});

const app = express();
app.use(artexShield(shield));            // first: before body parsers, routers and static files
```

`examples/express.js` plants every decoy: canaries in `robots.txt`, a hidden link and a JS bundle, honeytokens, and the client check. Both examples need `ARTEX_SECRET`, a long random string you keep (16 bytes or more), and refuse to start without it.

## Plain `http`

```js
const http = require("http");
const { Shield, handler, upgradeGuard } = require("artex-shield");

const shield = new Shield({ mode: "monitor" });
const server = http.createServer(handler(shield, app));      // app(req, res) is your handler

const guard = upgradeGuard(shield);                            // WebSocket handshakes are checked too
server.on("upgrade", (req, socket, head) => {
  if (!guard(req, socket)) return;                             // it answered 403 or 429 and closed the socket
  wss.handleUpgrade(req, socket, head, (ws) => wss.emit("connection", ws, req));
});
```

See `examples/http.js`.

## What the middleware does

- **Client address.** It reads `req.socket.remoteAddress`, and reads `X-Forwarded-For` only from an address in `trustedProxies`. Express's `trust proxy` setting plays no part.
- **Path and query.** The path is taken from `req.originalUrl` (or `req.url`) and percent-decoded as UTF-8; the query is used as sent. Headers come from `req.rawHeaders`, in order, with repeats joined.
- **Stopped requests.** A blocked or refused request gets a 403, and a throttled one a 429 with `Retry-After`. The body names a reference that is also logged. Monitor mode never stops a request.
- **Feedback from your app.** The status code and `Content-Type` your app answers with go back to the shield, whether it calls `res.writeHead` or sets `res.statusCode`. That is how 404s count as guessing, and how the client check knows who loaded pages.
- **Honeytokens and tripwire tokens in bodies.** With honeytokens or the tripwire set, the first `honeytokenBodyLimit` bytes (64 KiB) of a request body are read before the shield decides. They are then handed back to the request stream in order, so `express.json()`, `multer` or your own reader gets the whole body as sent. Without either, bodies are not touched, unless `inspectBody` is on: then attack payloads are looked for in the first `inspectBodyLimit` bytes (16 KiB) of forms, multipart forms and JSON. See "Attack payloads in request bodies" in the main README. `encodingProbes: true` reads the first 16 KiB too, to catch forms declared as IBM037, IBM500 or UTF-16 and one request sent in three encodings (`encodingIgnorePrefixes` lists the paths that take such forms); see "Encoding disguises" there. So does `raceThreshold: 10`, to count copies of one state-changing request that arrive at once (`raceIgnorePrefixes` lists the paths where that is normal); see "Race bursts" there.
- **AI endpoint sweeps**, with `aiReconThreshold: 5`: that many different chat, RAG and MCP paths your app does not have, of two kinds or more, from one client within ten minutes are a hard signal. See "AI endpoint sweeps" in the main README.
- **Smuggling probes**, with `framingProbes: true`: Node refuses a request with ambiguous framing before any middleware runs, so tell the shield with `server.on("clientError", clientError(shield))` (`const { clientError } = require("artex-shield")`; in Express, `app.listen(...)` returns the server). It answers 400, 431, 413 or 408 as Node does by itself, and scores only what was refused for its framing. If you have a `clientError` listener of your own, call this one from it instead of answering. See "Smuggling probes" in the main README.
- **The client check**, when on, is answered by the middleware: it serves the script at `/_artex/check.js` and the check at `/_artex/check`. Neither reaches your app. Put `clientCheckTag(shield)` on every HTML page.
- **The decoy `.git/`**, with `gitDecoySecret` set, is answered by the middleware too: a request for `/.git/` gets the decoy repository, even from a blocked client, and never reaches your app, nor goes back to the shield as feedback. A WebSocket handshake there gets the same plain answer and is never upgraded. See "Repository dumpers" in the main README.
- **The hidden-field tripwire**, with `tripwireSecret` set: each request the middleware lets through carries the client's own hidden field in `res.locals.artexTripwireField` (and `req.artexTripwireField`), as HTML to print unescaped inside your forms (`<%- artexTripwireField %>` in EJS). It is `""` for a client with no address of its own. Whoever sends the field's value back is blocked. With `tripwireOpenapiPaths` set (`["/openapi.json"]`), the middleware answers those paths with a fake openapi.json whose key does the same. See "A hidden-field tripwire" in the main README. With `tripwireMcpPaths` set (`["/mcp"]`), it answers those as a small fake MCP server, fixed JSON whose one file holds such a key; see "A decoy MCP server" there. Mount the shield before `express.json()`, or a call's body is already read and gets the decoy's 400.
- **Decoy surfaces**, with `decoySurfaces: ["admin", "api", "backup"]` (and `tripwireSecret`), in enforce mode: a client the middleware is stopping that asks for `/admin`, `/api/internal` or `/backup` gets a fake staff console, internal API or backup listing instead of the 403 or 429, answered by the middleware. They are plain HTML, JSON, CSV and text, seeded with credentials of the client's own; whoever uses one is blocked, and what a signed-in client sends there is logged. Visitors who are not stopped always reach your app. See "Decoy surfaces" in the main README.
- **Decoys that look like your site**, with `decoyHeaders: true`: every decoy the middleware answers carries the headers your app sends (`X-Powered-By`, a request id, a content policy, cookies), as learned from its answers. Ids, nonces and cookies are made up, never a visitor's. See "Decoys that look like your site" in the main README.
- **Callback names**, with `callbackDomain: "cb.example.com"` (and `tripwireSecret`): the fake openapi.json, the decoy MCP server's file and the decoy surfaces' configs name hosts under that domain, one per client. Point the domain at `artex-shield callbacks serve`, or log its DNS queries and read them with `artex-shield callbacks read` (both in the Python package), and a later lookup or request is linked back to the client it was made for. See "Callback names" in the main README.
- **Campaigns**, with `campaignWindow: 86400` (and `tripwireSecret`): a tripwire token made for one address and sent back from another within that many seconds links the two into one campaign, and every address in it is blocked as long as the one that sent it. The events name the campaign (`campaign:c-<address>`), and `artex-shield timeline` (in the Python package) reads each address's history back from the log. Campaigns are kept per process, like scores. See "Campaigns" in the main README.
- **A tamper-evident log**, with `eventChain: true`: each event line also carries `chain` (one per process), `seq` and `prev`, the SHA-256 of the line before, or with `eventChainSecret` its HMAC-SHA256 under that secret. `artex-shield verify-log` (in the Python package) checks the lines, and `artex-shield evidence` and `report` export a bundle and draft abuse reports from them; nothing is sent. Keep the logger at `warn` or lower, or the chain has gaps. See "Evidence and abuse reports" in the main README.
- Where each lure comes from, and the line none of them crosses (they detect, deceive on your own server and report, and never reach or run anything on a client's machine), is in "Lure intelligence and deception" in the main README.

## Settings

The same as the Python `Config`, in camelCase: `throttleScore` for `throttle_score`, `clientCheckSecret` for `client_check_secret`, and so on. Defaults and meanings are in `spec/SPEC.md` and `lib/config.js`. Unknown names are refused, so a typo cannot go unnoticed.

The artifact sensor is off unless you set `artifactProbes: true`. A 404 from your app for a pickle, a joblib bundle or a compiled module under `__pycache__/`, or for a listing of `/backup/`, `/debug/` or `/static/models/`, is then a hard signal; `artifactIgnorePrefixes: ["/static/models"]` names where your app really serves such files. See "Pickles, compiled modules and backup listings" in the main README.

The cloud-credential sensor is off unless you set `cloudProbes: true`. A request with an AWS signature in `Authorization`, an `X-Amz-*` header (not CloudFront's, SNS's or Firehose's) or a `Host` naming an S3 endpoint (`s3.<domain>`, `<bucket>.s3.<domain>`) is then a hard signal. `cloudIgnorePrefixes: ["/storage"]` names paths where your app really takes such requests, and `cloudIgnoreHosts: ["s3.example.com"]` host names that do, with the names under them. If your site's own name starts with `s3.` or holds `.s3.`, list it there. See "Storage credentials and S3 clients" in the main README.

Engagement windows take a `Date`, Unix seconds, or an ISO string with a timezone:

```js
engagements: [{ reference: "ENG-2026-014", cidrs: ["198.51.100.0/24"], start: "2026-03-01T09:00:00Z", end: "2026-03-14T18:00:00Z" }]
```

Two settings are Node's own:

- **`logger`** receives each event as one JSON line through `.warn()`. It defaults to `console`; `null` silences it.
- **`onEvent(event, line)`** is called with each event object and the JSON line `logger` gets (with `eventChain`, the sealed line: write it as it is, in order, to keep the chain).

## The decoy helpers

`makeCanaries`, `robotsTxtBlock`, `htmlTrap`, `jsTrap`, `makeDebugBuild`, `debugBuildHtml`, `debugBuildJs`, `makeHoneytokens`, `honeytokenJs`, `honeytokenHtml`, `makeLures`, `lureTokens`, `lureHtml`, `lureJs`, `lureRobots`, `lureConfig`, `makeGitDecoy`, `tripwireToken`, `readTripwire`, `tripwireField`, `tripwireOpenapi` and `clientCheckTag` produce the same values and snippets as the Python helpers, from the same secret. Lures are off unless you set `lureTokens: lureTokens(makeLures(secret))`; a request presenting one is blocked, and its event names the place (`lure:robots-txt`, ...).

The repository-dumper sensor and the decoy `.git/` are off unless you set `gitDumperWindow` (3600 is reasonable) and `gitDecoySecret`. The decoy needs nothing planted; its lures join `lureTokens` as `git-config`, `git-repo` and `git-history`, and `makeGitDecoy(secret)` gives its files and lures.

## Using the shield directly

```js
const d = shield.check(ip, method, path, query, headers, bodyStart);  // d.action, d.stop, d.hits, d.score, d.retryAfter, d.ref
if (d.decoy) { const { status, headers, body } = shield.decoyReply(method, path); /* answer with it, whatever d.stop */ }
shield.observe(ip, path, status, d.induced, contentType, d.method);   // d.method: "" for a CORS preflight; never for the decoy
shield.blocklist();   // {network: expiry in Unix seconds}
shield.unblock(ip);
```

## Tests

```bash
npm test        # spec/vectors.json, the middleware on a real server, pattern cost, the examples
```

- **The shared vectors:** every case runs through this port, along with each signature pattern's verdict on texts where regex dialects differ.
- **Pattern cost:** each pattern is timed on the same hostile inputs as the Python suite.
- **The Express example** runs when Express is installed. CI runs it with Express 4 and 5: `npm install --no-save express`.

The signature patterns are not copied by hand. `lib/patterns.json` is `spec/patterns.json`, which is generated from the Python reference's `signatures.py`, and `lib/py.js` translates Python's regex dialect to JavaScript's. After the reference's patterns change, run `npm run sync-patterns`; a test fails until you do.

## Cost

One decision takes about 14 µs on a 4-vCPU cloud container with Node 22: a first-seen visitor, browser headers, a path and a query.

## Limits of this port

- **Scores are per process.** Under `cluster` or several instances, each keeps its own scores and blocks, as with several Python workers.
- **No block file yet.** The Python package can write its blocks to an nginx deny file (`blocklist_export_path`); this port does not. Use `onEvent` to act on `block` events.
- **Mount the middleware first.** A body parser that runs before it consumes the body, and honeytokens in bodies are then not seen.
