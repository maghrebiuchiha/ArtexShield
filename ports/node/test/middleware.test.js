"use strict";
// The middleware and the http wrapper on a real server on 127.0.0.1.
const test = require("node:test");
const assert = require("node:assert");
const http = require("http");
const net = require("net");
const crypto = require("crypto");
const { Shield, handler, artexShield, upgradeGuard, clientError, makeHoneytokens, makeGitDecoy, readTripwire } = require("../lib");

const CHROME = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36";
const BROWSER = { "User-Agent": CHROME, Accept: "text/html", "Accept-Language": "en-GB" };
const SCANNER = { "User-Agent": "sqlmap/1.8.4#stable" };
const TOKENS = makeHoneytokens("node-test-secret");

/** A server running `shield` in front of an app that records what reached it. */
async function site(options, app) {
  const shield = new Shield({ logger: null, ...options });
  const reached = [];
  const observed = [];
  const observe = shield.observe.bind(shield);
  shield.observe = (...args) => { observed.push(args); return observe(...args); };
  const inner = app || ((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      const body = Buffer.concat(chunks);
      reached.push({ method: req.method, url: req.url, body });
      res.setHeader("Content-Type", "application/json");
      res.end(JSON.stringify({ length: body.length, sha: crypto.createHash("sha256").update(body).digest("hex") }));
    });
  });
  const server = http.createServer(handler(shield, inner));
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  return { shield, server, reached, observed, port: server.address().port, close: () => new Promise((r) => server.close(r)) };
}

/** One request; resolves {status, headers, body}. `body` may be a Buffer or an array of chunks. */
function request(port, { method = "GET", path = "/", headers = BROWSER, body = null } = {}) {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: "127.0.0.1", port, method, path, headers, agent: false }, (res) => {
      const chunks = [];
      res.on("data", (c) => chunks.push(c));
      res.on("end", () => resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks).toString() }));
    });
    req.on("error", reject);
    if (Array.isArray(body)) {
      body.forEach((c) => req.write(c));
      req.end();
    } else {
      req.end(body);
    }
  });
}

test("a request passes through to the app", async () => {
  const s = await site({ mode: "enforce" });
  const r = await request(s.port, { path: "/products?page=2&id=5" });
  assert.strictEqual(r.status, 200);
  assert.deepStrictEqual(s.reached.map((x) => x.url), ["/products?page=2&id=5"]);
  await s.close();
});

test("enforce mode blocks a scanner before the app and keeps the address blocked", async () => {
  const s = await site({ mode: "enforce" });
  const r = await request(s.port, { headers: SCANNER });
  assert.strictEqual(r.status, 403);
  assert.match(r.body, /^Request blocked\. Reference: [0-9a-f]{8}\n$/);
  assert.strictEqual(r.headers["cache-control"], "no-store");
  assert.strictEqual((await request(s.port)).status, 403);
  assert.deepStrictEqual(s.reached, []);
  await s.close();
});

test("a payload is throttled with Retry-After", async () => {
  const s = await site({ mode: "enforce" });
  const r = await request(s.port, { path: "/search?q=%3Cscript%3Ealert(1)%3C/script%3E" });
  assert.strictEqual(r.status, 429);
  assert.ok(Number(r.headers["retry-after"]) >= 120);
  assert.match(r.body, /^Too many requests\. Reference: /);
  await s.close();
});

test("monitor mode decides but lets everything through", async () => {
  const s = await site({});
  assert.strictEqual((await request(s.port, { headers: SCANNER })).status, 200);
  assert.strictEqual(s.reached.length, 1);
  await s.close();
});

test("the app's status and content type reach the shield, however it sets them", async () => {
  const s = await site({}, (req, res) => {
    if (req.url === "/gone") { res.writeHead(404, { "Content-Type": "text/html" }); return res.end("no"); }
    if (req.url === "/page") { res.statusCode = 200; res.setHeader("content-type", "text/html; charset=utf-8"); return res.end("<p>"); }
    res.writeHead(204, [["X-A", "1"], ["Content-Type", "application/json"]]);
    return res.end();
  });
  await request(s.port, { path: "/gone" });
  await request(s.port, { path: "/page" });
  await request(s.port, { path: "/raw" });
  assert.deepStrictEqual(s.observed.map(([, path, status, , type]) => [path, status, type]),
    [["/gone", 404, "text/html"], ["/page", 200, "text/html; charset=utf-8"], ["/raw", 204, "application/json"]]);
  await s.close();
});

test("the method reaches the shield, and a CORS preflight is left out", async () => {
  const s = await site({}, (req, res) => { res.statusCode = req.method === "GET" ? 200 : 405; res.end(); });
  for (const method of ["PUT", "PATCH", "DELETE", "OPTIONS", "PROPFIND"]) {
    await request(s.port, { method, path: "/api/items/7" });
  }
  await request(s.port, { method: "OPTIONS", path: "/api/items/7",
    headers: { ...BROWSER, Origin: "https://app.example", "Access-Control-Request-Method": "PUT" } });
  await s.close();
  assert.deepStrictEqual(s.observed.map((args) => args[5]), ["PUT", "PATCH", "DELETE", "OPTIONS", "", ""]);
  assert.ok(Math.abs(s.shield.tracks.get("127.0.0.1").hard - 40) < 1);   // four of the matrix, all turned down
});

test("404s from the app build a score", async () => {
  const s = await site({ mode: "enforce" }, (req, res) => { res.statusCode = req.url === "/" ? 200 : 404; res.end(); });
  assert.strictEqual((await request(s.port, { path: "/old-site-backup.sql" })).status, 404);
  assert.strictEqual((await request(s.port, { path: "/" })).status, 429);       // 60 points for a missing dump
  await s.close();
});

test("X-Forwarded-For is believed only from a trusted proxy", async () => {
  const untrusted = await site({});
  await request(untrusted.port, { headers: { ...BROWSER, "X-Forwarded-For": "203.0.113.7" } });
  assert.strictEqual(untrusted.observed[0][0], "127.0.0.1");
  await untrusted.close();
  const trusted = await site({ trustedProxies: ["127.0.0.1/32"], mode: "enforce" });
  await request(trusted.port, { headers: { ...SCANNER, "X-Forwarded-For": "203.0.113.7" } });
  assert.strictEqual((await request(trusted.port, { headers: { ...BROWSER, "X-Forwarded-For": "203.0.113.7" } })).status, 403);
  assert.strictEqual((await request(trusted.port, { headers: { ...BROWSER, "X-Forwarded-For": "198.51.100.9" } })).status, 200);
  await trusted.close();
});

test("the path is decoded for the shield and repeated headers are joined", async () => {
  const s = await site({});
  const seen = [];
  const check = s.shield.check.bind(s.shield);
  s.shield.check = (...args) => { seen.push(args); return check(...args); };
  await request(s.port, { path: "/caf%C3%A9/a%20b?q=a%20b", headers: [["Host", "x"], ["User-Agent", CHROME], ["Accept", "text/html"],
    ["accept", "*/*"], ["Cookie", "a=1"], ["Cookie", "b=2"], ["Accept-Language", "en"]].flat() });
  const [, , path, query, headers] = seen[0];
  assert.deepStrictEqual([path, query], ["/café/a b", "q=a%20b"]);
  assert.strictEqual(headers.get("accept"), "text/html, */*");
  assert.strictEqual(headers.get("cookie"), "a=1; b=2");
  await s.close();
});

test("honeytokens: a planted key in a body is blocked before the app", async () => {
  const s = await site({ mode: "enforce", honeytokens: TOKENS });
  const body = JSON.stringify({ apiKey: TOKENS.apiKeys[0] });
  const r = await request(s.port, { method: "POST", path: "/api/report", body,
    headers: { ...BROWSER, "Content-Type": "application/json", "Content-Length": Buffer.byteLength(body) } });
  assert.strictEqual(r.status, 403);
  assert.deepStrictEqual(s.reached, []);
  await s.close();
});

test("request bodies: a payload is stopped before the app, and the app still reads an ordinary body whole", async () => {
  const s = await site({ mode: "enforce", inspectBody: true, inspectBodyLimit: 200 });
  const post = (body, type) => request(s.port, { method: "POST", path: "/api/report", body,
    headers: { ...BROWSER, "Content-Type": type, "Transfer-Encoding": "chunked" } });
  const plain = `id=5&note=${"x".repeat(3000)}`;
  assert.strictEqual((await post([plain.slice(0, 50), plain.slice(50)], "application/x-www-form-urlencoded")).status, 200);
  assert.strictEqual(s.reached.length, 1);
  const bad = JSON.stringify({ id: "1' OR '1'='1" }).replaceAll("'", "\\u0027");
  assert.strictEqual((await post([bad.slice(0, 9), bad.slice(9)], "application/json")).status, 429);
  assert.strictEqual(s.reached.length, 1);
  await s.close();
});

test("encoding disguises: one request in three encodings is stopped, and the app still reads each body before it", async () => {
  const s = await site({ mode: "enforce", encodingProbes: true });
  const post = (type) => request(s.port, { method: "POST", path: "/login", body: ["user=sa", "m&pass=x"],
    headers: { ...BROWSER, "Content-Type": `application/x-www-form-urlencoded${type}`, "Transfer-Encoding": "chunked" } });
  assert.deepStrictEqual([(await post("")).status, (await post('; charset="utf-8"')).status, (await post("; x-ark=1")).status],
    [200, 200, 429]);
  assert.strictEqual(s.reached.length, 2);
  assert.strictEqual((await post("; charset=ibm037")).status, 403);
  await s.close();
});

test("race bursts: the last byte of 32 copies held back and let go at once, as ARTEX's RaceHTTP does", async () => {
  const s = await site({ mode: "enforce", raceThreshold: 10 });
  const race = async (n, bodyOf) => {
    const sent = await Promise.all(Array.from({ length: n }, (_, i) => new Promise((resolve, reject) => {
      const body = bodyOf(i);
      const socket = net.connect(s.port, "127.0.0.1", () => {
        socket.write(`POST /api/redeem HTTP/1.1\r\nHost: shop.example\r\nConnection: close\r\nCookie: session=1\r\n`
          + `Accept-Language: en\r\nUser-Agent: ${BROWSER["User-Agent"]}\r\nContent-Length: ${body.length}\r\n\r\n${body.slice(0, -1)}`,
        () => resolve([socket, body.slice(-1)]));
      });
      socket.on("error", reject);
    })));
    await new Promise((r) => setTimeout(r, 50));
    const answers = sent.map(([socket, last]) => new Promise((resolve) => {
      socket.once("data", (d) => { resolve(Number(d.toString().split(" ")[1])); socket.destroy(); });
      socket.write(last);
    }));
    return Promise.all(answers);
  };
  const apart = await race(32, (i) => `item=${String(i).padStart(3, "0")}`);
  assert.deepStrictEqual(apart, Array(32).fill(200));                  // different requests, as close together
  const got = await race(32, () => "coupon=WELCOME10");
  assert.deepStrictEqual([200, 429, 403].map((code) => got.filter((c) => c === code).length), [19, 5, 8]);
  await s.close();
});

/** ARTEX's desync_probe (wire/attack_v2.go) as its bytes go out: six forms of one request hidden in another's body. */
function desync(from = "") {
  const base = `POST /login HTTP/1.1\r\nHost: shop.example\r\nUser-Agent: Mozilla/5.0 x\r\n${from}`;
  const hidden = "GET /admin HTTP/1.1\r\nHost: shop.example\r\n\r\n";
  const chunked = `3\r\na=1\r\n0\r\n\r\n${hidden}`;
  const inner = `a=1${hidden}`;
  const line = `${inner.length.toString(16)}\r\n`;
  const end = "Connection: keep-alive\r\n\r\n";
  const cl = (n) => `Content-Length: ${n}\r\n`;
  return [`${base}${cl(chunked.length)}Transfer-Encoding: chunked\r\n${end}${chunked}`,
    `${base}${cl(line.length)}Transfer-Encoding: chunked\r\n${end}${line}${inner}\r\n0\r\n\r\n`,
    ...["\x0b", "\t", " "].map((junk) => `${base}${cl(chunked.length)}Transfer-Encoding${junk}: chunked\r\n${end}${chunked}`),
    `${base}${cl(3)}${cl(inner.length)}${end}${inner}`].map((raw) => raw + hidden.replace("/admin", "/"));
}

/** Bytes as they are on a connection of their own: every status line that came back. */
function wire(port, raw, cut = false) {
  return new Promise((resolve) => {
    let got = "";
    const socket = net.connect(port, "127.0.0.1", () => (cut ? socket.end(raw, "latin1") : socket.write(raw, "latin1")));
    socket.on("data", (d) => { got += d.toString("latin1"); });
    socket.on("error", () => {});
    socket.on("close", () => resolve((got.match(/^HTTP\/1\.1 \d+/gm) || []).map((s) => Number(s.slice(9)))));
  });
}

test("smuggling probes: what Node refuses for its framing is scored, one kind never stops anyone", async (t) => {
  const events = [];
  const s = await site({ mode: "enforce", framingProbes: true, onEvent: (e) => events.push(e), trustedProxies: ["127.0.0.0/8"] });
  t.after(() => s.close());
  s.server.on("clientError", clientError(s.shield));
  const page = async (from) => (await request(s.port, { headers: { ...BROWSER, "X-Forwarded-For": from } })).status;
  const after = [];
  for (const raw of desync("X-Forwarded-For: 203.0.113.7\r\n")) {
    assert.deepStrictEqual(await wire(s.port, raw), [400]);
    after.push(await page("203.0.113.7"));
  }
  assert.deepStrictEqual(after, [200, 200, 429, 403, 403, 403]);
  assert.deepStrictEqual(events.filter((e) => e.ref === "-").map((e) => [e.action, e.hits[0], e.ip, e.method, e.path]),
    [["score", "framing:cl-te", "203.0.113.7", "POST", "/login"], ["score", "framing:name-other", "203.0.113.7", "POST", "/login"],
      ["block", "framing:name-tab", "203.0.113.7", "POST", "/login"]]);
  assert.ok(s.reached.every((r) => r.url === "/"));
  events.length = 0;
  for (let i = 0; i < 9; i += 1) await wire(s.port, desync("X-Forwarded-For: 203.0.113.8\r\n")[0]);          // one kind
  const up = "POST /up HTTP/1.1\r\nHost: x\r\nX-Forwarded-For: 203.0.113.9\r\nUser-Agent: meter/1.0\r\n";
  assert.deepStrictEqual(await wire(s.port, `${up}Transfer-Encoding: chunked\r\n\r\n0x3\r\na=1\r\n0\r\n\r\n`), [400]);
  for (const raw of [`${up}Transfer-Encoding: chunked\r\n\r\n5\r\nab`, `${up}Content-Length: 50\r\n\r\nab`]) await wire(s.port, raw, true);
  for (const raw of [`${up}Foo Bar: x\r\n\r\n`, `${up}Cookie: ${"a".repeat(20000)}\r\n\r\n`, "\x16\x03\x01\r\n\r\n"]) await wire(s.port, raw);
  assert.deepStrictEqual(events.map((e) => [e.ip, e.hits[0]]), [["203.0.113.8", "framing:cl-te"], ["203.0.113.9", "framing:chunk"]]);
  assert.deepStrictEqual([await page("203.0.113.8"), await page("203.0.113.9")], [200, 200]);
});

test("honeytokens: in a chunked form, and in a header", async () => {
  const s = await site({ mode: "enforce", honeytokens: TOKENS });
  const form = `log=admin-legacy&pwd=${encodeURIComponent(TOKENS.passwords[1])}`;
  const r = await request(s.port, { method: "POST", path: "/wp-login.php", body: [form.slice(0, 9), form.slice(9)],
    headers: { ...BROWSER, "Transfer-Encoding": "chunked" } });
  assert.strictEqual(r.status, 403);
  const s2 = await site({ mode: "enforce", honeytokens: TOKENS });
  const h = await request(s2.port, { headers: { ...BROWSER, Authorization: `Bearer ${TOKENS.apiKeys[1]}` } });
  assert.strictEqual(h.status, 403);
  await s.close();
  await s2.close();
});

test("honeytokens: the app still reads every body whole, of any size and framing", async () => {
  const s = await site({ mode: "enforce", honeytokens: TOKENS });
  const sha = (b) => crypto.createHash("sha256").update(b).digest("hex");
  for (const size of [0, 1, 1000, 65535, 65536, 65537, 300000]) {
    const blob = crypto.randomBytes(size);
    const sized = await request(s.port, { method: "POST", path: "/up", body: blob,
      headers: { ...BROWSER, "Content-Length": size } });
    assert.deepStrictEqual(JSON.parse(sized.body), { length: size, sha: sha(blob) }, `sized ${size}`);
    const parts = size ? [blob.subarray(0, Math.floor(size / 3)), blob.subarray(Math.floor(size / 3))] : [];
    const chunked = await request(s.port, { method: "PUT", path: "/up", body: parts,
      headers: { ...BROWSER, "Transfer-Encoding": "chunked" } });
    assert.deepStrictEqual(JSON.parse(chunked.body), { length: size, sha: sha(blob) }, `chunked ${size}`);
  }
  await s.close();
});

test("honeytokens: a key past the first 64 KiB is not read, as the reference does not", async () => {
  const s = await site({ mode: "enforce", honeytokens: TOKENS });
  const body = Buffer.concat([Buffer.alloc(70000, "x"), Buffer.from(TOKENS.apiKeys[0])]);
  const r = await request(s.port, { method: "POST", path: "/up", body, headers: { ...BROWSER, "Content-Length": body.length } });
  assert.strictEqual(r.status, 200);
  await s.close();
});

test("the client check's script and endpoint are answered here", async () => {
  const s = await site({ clientCheck: true, clientCheckSecret: "s", trustedProxies: ["127.0.0.1/32"] });
  const script = await request(s.port, { path: "/_artex/check.js" });
  assert.strictEqual(script.status, 200);
  assert.strictEqual(script.headers["content-type"], "text/javascript; charset=utf-8");
  assert.ok(script.body.includes('"/_artex/check"'));
  const fetchHeaders = { "User-Agent": CHROME, Accept: "*/*", "Accept-Language": "en", "Sec-Fetch-Site": "same-origin",
    "Sec-Fetch-Mode": "cors", "Sec-Fetch-Dest": "empty" };
  const check = await request(s.port, { path: "/_artex/check?v=1&f=0", headers: fetchHeaders });
  assert.strictEqual(check.status, 204);
  assert.match(check.headers["set-cookie"][0], /^artex_check=1\.\d+\.0\.[\w-]{22}; Path=\/; Max-Age=86400; HttpOnly; SameSite=Lax$/);
  const secure = await request(s.port, { path: "/_artex/check?v=1&f=0", headers: { ...fetchHeaders, "X-Forwarded-Proto": "https" } });
  assert.ok(secure.headers["set-cookie"][0].endsWith("; Secure"));
  assert.deepStrictEqual(s.reached, []);
  await s.close();
});

test("Express-style mounting reads the original URL", async () => {
  const shield = new Shield({ mode: "enforce", logger: null });
  const mw = artexShield(shield);
  const server = http.createServer((req, res) => {
    req.originalUrl = req.url;
    req.url = req.url.replace(/^\/mounted/, "") || "/";   // what a mounted router does
    mw(req, res, () => res.end("ok"));
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const port = server.address().port;
  assert.strictEqual((await request(port, { path: "/mounted/.env" })).status, 429);     // the full path was read
  await new Promise((r) => server.close(r));
});

test("a WebSocket handshake is checked like any request", async () => {
  const shield = new Shield({ mode: "enforce", logger: null });
  const guard = upgradeGuard(shield);
  const accepted = [];
  const server = http.createServer((req, res) => res.end());
  server.on("upgrade", (req, socket) => {
    if (!guard(req, socket)) return;
    accepted.push(req.url);
    socket.end("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n");
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const handshake = (ua) => new Promise((resolve) => {
    const sock = net.connect(server.address().port, "127.0.0.1", () => {
      sock.write(`GET /socket HTTP/1.1\r\nHost: x\r\nUser-Agent: ${ua}\r\nAccept-Language: en\r\nConnection: Upgrade\r\n` +
        "Upgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n");
    });
    let data = "";
    sock.on("data", (d) => { data += d; });
    sock.on("end", () => resolve(data));
    sock.on("error", () => resolve(data));
  });
  assert.match(await handshake(CHROME), /^HTTP\/1\.1 101 /);
  assert.match(await handshake("sqlmap/1.8"), /^HTTP\/1\.1 403 Forbidden\r\n[\s\S]*Request blocked/);
  assert.deepStrictEqual(accepted, ["/socket"]);
  await new Promise((r) => server.close(r));
});

test("the decoy .git/ is answered here, whatever the decision, and the app never sees it", async () => {
  const s = await site({ mode: "enforce", gitDecoySecret: "node-git-secret", gitDumperWindow: 3600 });
  const files = makeGitDecoy("node-git-secret").files;
  let r = await request(s.port, { path: "/.git/HEAD" });
  assert.deepStrictEqual([r.status, r.headers["content-type"], r.headers["cache-control"], r.body],
    [200, "application/octet-stream", "no-store", "ref: refs/heads/main\n"]);
  r = await request(s.port, { path: "/.git/" });              // git-dumper looks for a listing: blocked, still the decoy
  assert.strictEqual(r.status, 404);
  r = await request(s.port, { path: "/.git/config" });
  assert.deepStrictEqual([r.status, r.body], [200, files.get("config").toString()]);
  r = await request(s.port, { method: "HEAD", path: "/.git/index" });
  assert.deepStrictEqual([r.status, r.headers["content-length"], r.body], [200, String(files.get("index").length), ""]);
  r = await request(s.port, { method: "POST", path: "/.git/config", body: "x" });
  assert.deepStrictEqual([r.status, r.headers.allow], [405, "GET, HEAD"]);
  assert.strictEqual((await request(s.port, { path: "/" })).status, 403);
  assert.deepStrictEqual([s.reached, s.observed], [[], []]);
  await s.close();
});

test("without the decoy, a .git/ request reaches the app as before", async () => {
  const s = await site({ mode: "monitor" });
  assert.strictEqual((await request(s.port, { path: "/.git/HEAD" })).status, 200);
  assert.deepStrictEqual(s.reached.map((x) => x.url), ["/.git/HEAD"]);
  await s.close();
});

const TRIPWIRE = "node-tripwire-secret";

/** A login page holding the request's field, and every body the app reads. */
function loginApp(seen) {
  return (req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      seen.push({ url: req.url, field: req.artexTripwireField, body: Buffer.concat(chunks).toString() });
      res.setHeader("Content-Type", "text/html");
      res.end(`<form method="post" action="/login">${req.artexTripwireField || ""}<input name="log"></form>`);
    });
  };
}

test("tripwire: the app gets each client's field, and a post that sends it back never reaches the app", async () => {
  const seen = [];
  const s = await site({ mode: "enforce", tripwireSecret: TRIPWIRE }, loginApp(seen));
  const page = await request(s.port, { path: "/login" });
  const m = /<input type="hidden" name="__state" value="([0-9a-f]{44})" form="__state-sync" disabled>/.exec(page.body);
  const wire = readTripwire(TRIPWIRE, m[1]);
  assert.deepStrictEqual([wire.place, wire.client], ["form", "127.0.0.1"]);
  assert.ok(Math.abs(wire.issued - Date.now() / 1000) < 5);
  let body = "log=admin&pwd=x";                                  // what a browser posts: no field
  let r = await request(s.port, { method: "POST", path: "/login", body,
    headers: { ...BROWSER, "Content-Type": "application/x-www-form-urlencoded", "Content-Length": body.length } });
  assert.strictEqual(r.status, 200);
  body = `log=admin&pwd=x&__state=${m[1]}`;                       // what an agent copying the form posts
  r = await request(s.port, { method: "POST", path: "/login", body,
    headers: { ...BROWSER, "Content-Type": "application/x-www-form-urlencoded", "Content-Length": body.length } });
  assert.strictEqual(r.status, 403);
  assert.deepStrictEqual(seen.map((x) => x.body), ["", "log=admin&pwd=x"]);
  await s.close();
  const off = await site({ mode: "enforce" }, loginApp(seen));
  await request(off.port, { path: "/login" });
  assert.strictEqual(seen[seen.length - 1].field, undefined);     // off: nothing for the app
  await off.close();
});

test("tripwire: Express templates get it in res.locals", async () => {
  const shield = new Shield({ mode: "enforce", tripwireSecret: TRIPWIRE, logger: null });
  const mw = artexShield(shield);
  const server = http.createServer((req, res) => {
    res.locals = {};                                             // what Express sets up first
    mw(req, res, () => res.end(res.locals.artexTripwireField));
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const r = await request(server.address().port, { path: "/login" });
  assert.match(r.body, /^<input type="hidden" name="__state" value="[0-9a-f]{44}"/);
  await new Promise((resolve) => server.close(resolve));
});

test("tripwire: the fake openapi.json is answered here, and the key it offers blocks", async () => {
  const seen = [];
  const s = await site({ mode: "enforce", tripwireSecret: TRIPWIRE, tripwireOpenapiPaths: ["/openapi.json"] },
    loginApp(seen));
  let r = await request(s.port, { path: "/openapi.json" });
  assert.deepStrictEqual([r.status, r.headers["content-type"], r.headers["cache-control"]],
    [200, "application/json", "no-store"]);
  const key = JSON.parse(r.body).components.securitySchemes.serviceKey.description.match(/svc_([0-9a-f]{44})/)[1];
  assert.strictEqual(readTripwire(TRIPWIRE, key).place, "openapi");
  r = await request(s.port, { method: "POST", path: "/openapi.json", body: "x" });
  assert.deepStrictEqual([r.status, r.headers.allow], [405, "GET, HEAD"]);
  r = await request(s.port, { path: "/api/internal/users", headers: { ...BROWSER, "X-API-Key": `svc_${key}` } });
  assert.strictEqual(r.status, 403);
  assert.deepStrictEqual([seen, s.observed], [[], []]);
  await s.close();
});

test("the decoy MCP server is answered here, and the key it shows blocks", async () => {
  const seen = [];
  const s = await site({ mode: "enforce", tripwireSecret: TRIPWIRE, tripwireMcpPaths: ["/mcp"], aiReconThreshold: 5 },
    loginApp(seen));
  try {
    const headers = { ...BROWSER, "Content-Type": "application/json" };
    const call = (message) => request(s.port, { method: "POST", path: "/mcp", headers, body: JSON.stringify(message) });
    let r = await call({ jsonrpc: "2.0", id: "a-1", method: "tools/list" });
    assert.deepStrictEqual([r.status, r.headers["content-type"], r.headers["cache-control"], JSON.parse(r.body).id],
      [200, "application/json", "no-store", "a-1"]);
    r = await call({ jsonrpc: "2.0", method: "notifications/initialized" });
    assert.deepStrictEqual([r.status, r.body], [202, ""]);
    r = await request(s.port, { path: "/mcp" });
    assert.deepStrictEqual([r.status, r.headers.allow], [405, "POST"]);
    r = await call({ jsonrpc: "2.0", id: 2, method: "resources/read", params: { uri: "file:///etc/passwd" } });
    const key = JSON.parse(r.body).result.contents[0].text.match(/service_key: svc_([0-9a-f]{44})\n/)[1];
    assert.strictEqual(readTripwire(TRIPWIRE, key).place, "mcp");
    r = await request(s.port, { path: "/api/internal/users", headers: { ...BROWSER, "X-API-Key": `svc_${key}` } });
    assert.strictEqual(r.status, 403);
    assert.deepStrictEqual([seen, s.observed], [[], []]);
  } finally {
    await s.close();
  }
});

test("decoyHeaders: a decoy carries the headers the app sends, however it sends them", async () => {
  const ways = [
    (res) => { res.setHeader("Server", "caddy"); res.setHeader("Set-Cookie", ["a=0f; Path=/", "b=zz; HttpOnly"]); res.end("x"); },
    (res) => { res.setHeader("server", "x"); res.writeHead(200, { Server: "caddy", "Set-Cookie": ["a=0f", "b=zz; HttpOnly"] }); res.end("x"); },
    (res) => { res.writeHead(200, "OK", ["Server", "caddy", "Set-Cookie", "a=0f", "Set-Cookie", "b=zz; HttpOnly"]); res.end("x"); },
  ];
  for (const [i, answer] of ways.entries()) {
    const options = { mode: "enforce", tripwireSecret: TRIPWIRE, tripwireMcpPaths: ["/mcp"] };
    const s = await site({ ...options, decoyHeaders: true }, (req, res) => answer(res));
    const off = await site(options, (req, res) => answer(res));
    try {
      const call = { method: "POST", path: "/mcp", body: '{"id":1,"method":"ping"}' };
      for (const { port } of [s, off]) assert.strictEqual((await request(port)).headers.server, "caddy", String(i));
      const r = await request(s.port, call);
      assert.deepStrictEqual([r.status, r.headers.server, r.headers["set-cookie"].length], [200, "caddy", 2], String(i));
      assert.match(r.headers["set-cookie"].join("|"), /^a=[0-9a-f]{2}; Path=\/mcp\|b=[a-z]{2}; Path=\/mcp; HttpOnly$/);
      const bare = await request(off.port, call);
      assert.deepStrictEqual([bare.headers.server, bare.headers["set-cookie"]], [undefined, undefined]);   // off by default
    } finally {
      await s.close();
      await off.close();
    }
  }
});

test("decoy surfaces: a stopped client explores a fake console, API and backups, and the app never sees it", async () => {
  const events = [];
  const s = await site({ mode: "enforce", tripwireSecret: TRIPWIRE, decoySurfaces: ["admin", "api", "backup"],
    onEvent: (e) => events.push(e) });
  const form = { ...BROWSER, "Content-Type": "application/x-www-form-urlencoded" };
  try {
    let r = await request(s.port, { path: "/backup/" });
    assert.strictEqual(r.status, 200);                   // not stopped: the site's own /backup/
    r = await request(s.port, { headers: SCANNER });
    assert.strictEqual(r.status, 403);
    r = await request(s.port, { path: "/backup" });
    assert.deepStrictEqual([r.status, r.headers.location], [301, "/backup/"]);
    r = await request(s.port, { path: "/backup/" });
    assert.match(r.body, /<a href="app\.env\.bak">app\.env\.bak<\/a> +\d\d-\w{3}-\d{4} \d\d:\d\d +\d+\n/);
    r = await request(s.port, { path: "/backup/app.env.bak" });
    assert.strictEqual(r.headers["content-type"], "text/plain; charset=utf-8");
    const password = r.body.match(/BREAKGLASS_PASSWORD=([0-9a-f]{44})/)[1];
    assert.strictEqual(readTripwire(TRIPWIRE, password).place, "backup");
    r = await request(s.port, { method: "POST", path: "/admin/login", headers: form,
      body: `username=ops-breakglass&password=${password}` });
    assert.deepStrictEqual([r.status, r.headers.location], [303, "/admin/"]);
    const cookie = r.headers["set-cookie"][0].split(";")[0];
    r = await request(s.port, { path: "/admin/", headers: { ...BROWSER, Cookie: cookie } });
    assert.deepStrictEqual([r.status, r.headers["content-security-policy"]],
      [200, "default-src 'none'; form-action 'self'; frame-ancestors 'none'"]);
    assert.match(r.body, /Signed in as ops-breakglass\./);
    r = await request(s.port, { method: "POST", path: "/admin/users", headers: { ...form, Cookie: cookie },
      body: "username=backdoor&role=admin" });
    assert.strictEqual(r.status, 303);
    assert.deepStrictEqual([events.at(-1).action, events.at(-1).query, events.at(-1).body],
      ["decoy", "", "username=backdoor&role=admin"]);
    r = await request(s.port, { method: "HEAD", path: "/api/internal/users" });
    assert.deepStrictEqual([r.status, r.headers["www-authenticate"], r.body], [401, "Bearer", ""]);
    assert.deepStrictEqual([s.reached.length, s.observed.length], [1, 1]);   // the first request alone
  } finally {
    await s.close();
  }
});

test("callback names: the backups and openapi.json name hosts under the callback domain, one per client", async () => {
  const s = await site({ mode: "enforce", tripwireSecret: TRIPWIRE, decoySurfaces: ["backup"],
    tripwireOpenapiPaths: ["/openapi.json"], callbackDomain: "CB.Example.NET." });
  try {
    let r = await request(s.port, { path: "/openapi.json" });
    const staging = JSON.parse(r.body).servers[1].url.match(/^https:\/\/([0-9a-f]{44})\.cb\.example\.net\/api\/internal$/);
    assert.strictEqual(readTripwire(TRIPWIRE, staging[1]).place, "openapi");
    r = await request(s.port, { headers: SCANNER });
    assert.strictEqual(r.status, 403);
    r = await request(s.port, { path: "/backup/app.env.bak" });
    const hook = r.body.match(/^DEPLOY_WEBHOOK_URL=https:\/\/([0-9a-f]{44})\.cb\.example\.net\/hooks\/deploy$/m);
    const wire = readTripwire(TRIPWIRE, hook[1]);
    assert.deepStrictEqual([wire.place, wire.client], ["backup", "127.0.0.1"]);
    assert.match(r.body, /^DATABASE_REPLICA_HOST=[0-9a-f]{44}\.cb\.example\.net$/m);
    const size = Buffer.byteLength(r.body);
    r = await request(s.port, { path: "/backup/" });
    assert.match(r.body, new RegExp(`app\\.env\\.bak</a> +\\S+ \\S+ +${size}\\n`));
  } finally {
    await s.close();
  }
});

test("cloud probes: an S3 client's request is stopped before the app, the Host and signature read", async () => {
  const events = [];
  const s = await site({ mode: "enforce", cloudProbes: true, onEvent: (e) => events.push(e) });
  try {
    let r = await request(s.port, { headers: { ...BROWSER, "X-Amz-Cf-Id": "4WK5o7RzZCJr0xPbRCI7nZ7mEoPnAqPw3RKnF9SU==" } });
    assert.strictEqual(r.status, 200);                   // CloudFront's own header: nothing
    const sig = "AWS4-HMAC-SHA256 Credential=AKIAEXAMPLEKEY000001/20261204/us-east-1/s3/aws4_request, Signature=5d5d";
    r = await request(s.port, { headers: { "User-Agent": "Boto3/1.35.36", Host: "backups.s3.example.org",
      "X-Amz-Date": "20261204T101500Z", Authorization: sig } });
    assert.strictEqual(r.status, 429);
    assert.deepStrictEqual(events.at(-1).hits, ["cloud:aws-signature", "cloud:amz-header", "cloud:s3-host"]);
    assert.strictEqual(s.reached.length, 1);
  } finally {
    await s.close();
  }
});

test("a WebSocket handshake to the decoy .git/ gets the decoy's answer, not an upgrade", async () => {
  const shield = new Shield({ mode: "monitor", gitDecoySecret: "node-git-secret", logger: null });
  const guard = upgradeGuard(shield);
  const accepted = [];
  const server = http.createServer((req, res) => res.end());
  server.on("upgrade", (req, socket) => {
    if (!guard(req, socket)) return;
    accepted.push(req.url);
    socket.end("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n");
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const data = await new Promise((resolve) => {
    const sock = net.connect(server.address().port, "127.0.0.1", () => {
      sock.write(`GET /.git/HEAD HTTP/1.1\r\nHost: x\r\nUser-Agent: ${CHROME}\r\nAccept-Language: en\r\n` +
        "Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n" +
        "Sec-WebSocket-Version: 13\r\n\r\n");
    });
    let got = "";
    sock.on("data", (d) => { got += d; });
    sock.on("end", () => resolve(got));
    sock.on("error", () => resolve(got));
  });
  assert.match(data, /^HTTP\/1\.1 200 OK\r\n[\s\S]*\r\n\r\nref: refs\/heads\/main\n$/);
  assert.deepStrictEqual(accepted, []);
  await new Promise((r) => server.close(r));
});
