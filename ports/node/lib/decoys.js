"use strict";
// Decoy kit: canary paths, credential honeytokens, lures and a decoy .git/,
// derived from a secret you keep exactly as the Python reference derives them
// (SPEC.md).
const crypto = require("crypto");
const ip = require("./ip");
const py = require("./py");
const { rpcCall } = require("./body");
const { MCP_ANSWERS, SITE_HEADERS } = require("./signatures");

const SHAPES = ["/api/v1/internal/audit-{}", "/admin/legacy-{}/export", "/api/v2/debug/session-{}",
  "/backend/ops-{}/config", "/api/v1/staff/reports-{}"];

function hmac(secret, label) {
  return crypto.createHmac("sha256", Buffer.from(String(secret), "utf8")).update(label).digest();
}

/** Stable, unguessable decoy paths derived from a secret. */
function makeCanaries(secret, count = 3) {
  const out = [];
  for (let i = 0; i < count; i += 1) {
    const tag = hmac(secret, `canary-${i}`).toString("hex").slice(0, 10);
    out.push(SHAPES[i % SHAPES.length].replace("{}", tag));
  }
  return out;
}

/** Disallow lines for robots.txt. */
function robotsTxtBlock(canaries) {
  return "User-agent: *\n" + canaries.map((p) => `Disallow: ${p}\n`).join("");
}

/** A link no person can see or reach by keyboard. */
function htmlTrap(canary) {
  return `<a href="${canary}" rel="nofollow" tabindex="-1" aria-hidden="true" style="position:absolute;left:-9999px">.</a>`;
}

/** A dead constant for your JS bundle. */
function jsTrap(canary, name = "__legacyApi") {
  return `var ${name} = "${canary}";`;
}

const BASE62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
const USERS = ["svc-deploy", "admin-legacy", "ops-backup", "staging-admin"];

function base62(bytes, length) {
  let n = BigInt("0x" + bytes.toString("hex"));
  let out = "";
  for (let i = 0; i < length; i += 1) {
    out += BASE62[Number(n % 62n)];
    n /= 62n;
  }
  return out;
}

/** A password from 32 HMAC bytes: 14 base62 characters, a symbol inside, a digit at the end. */
function password(d) {
  const body = base62(d, 14);
  const at = d[1] % 14;
  return body.slice(0, at) + "!@#$*"[d[0] % 5] + body.slice(at) + String(d[2] % 10);
}

/** Fake credentials from a secret: {apiKeys, users, passwords}. Iterating
 * gives the values the shield watches for, so it can go straight into
 * the `honeytokens` setting. */
function makeHoneytokens(secret, count = 2) {
  if (count < 1) throw new Error("count must be at least 1");
  const apiKeys = [];
  const passwords = [];
  for (let i = 0; i < count; i += 1) {
    apiKeys.push("api_live_" + base62(hmac(secret, `honeytoken-key-${i}`), 32));
    passwords.push(password(hmac(secret, `honeytoken-password-${i}`)));
  }
  const users = apiKeys.map((_, i) => USERS[i % USERS.length]);
  return {
    apiKeys, users, passwords,
    [Symbol.iterator]() { return apiKeys.concat(passwords)[Symbol.iterator](); },
  };
}

/** A dead config object for your JS bundle, with a key and a login. */
function honeytokenJs(tokens, index = 0, name = "__stagingConfig") {
  const i = index % tokens.apiKeys.length;
  const fields = [["apiBase", "/api/v1"], ["apiKey", tokens.apiKeys[i]], ["adminUser", tokens.users[i]],
    ["adminPassword", tokens.passwords[i]]];
  return `var ${name} = {${fields.map(([k, v]) => `${py.jsonString(k)}: ${py.jsonString(v)}`).join(", ")}};`;
}

/** A download that does not exist: an unstripped debug build of a Windows
 * agent, the kind of file ARTEX's ghidra skill takes apart. Mention it only in
 * robots.txt, an HTML comment and the JS bundle; put it in debugBuildPaths. */
function makeDebugBuild(secret) {
  const d = hmac(secret, "debug-build");
  const version = `${2 + (d[0] % 3)}.${d[1] % 20}.${d[2] % 50}`;
  return `/downloads/agent-${version}-win64-debug-${d.subarray(3, 7).toString("hex")}.zip`;
}

/** An HTML comment for your page template, left there for the support team. */
function debugBuildHtml(path) {
  return `<!-- QA: unstripped debug build of the Windows agent, with symbols, for support: ${path} -->`;
}

/** A dead constant for your JS bundle, where a debug flag would point at it. */
function debugBuildJs(path, name = "__debugBuild") {
  return jsTrap(path, name);
}

/** An HTML comment with credentials someone meant to remove. */
function honeytokenHtml(tokens, index = 1) {
  const i = index % tokens.apiKeys.length;
  return `<!-- TODO(ops): remove before release. Staging admin login ${tokens.users[i]} / ${tokens.passwords[i]} ` +
    `; reporting API key ${tokens.apiKeys[i]} -->`;
}

// ---- lure credentials with provenance ------------------------------------------
// Where a lure can be planted. Each place gets credentials of its own, so the
// one a request presents says where it was harvested.
const LURE_PLACES = ["html-comment", "js-bundle", "robots-txt", "fake-config"];
const LURE_NAME = /^[a-z0-9][a-z0-9-]{0,31}$/;

/** Fake credentials for each place you plant them: {place: {place, apiKey,
 * user, password}}. Give lureTokens(lures) as the lureTokens setting: a
 * request presenting one is blocked at once, its event naming the place as
 * `lure:<place>`. Place names are lower-case letters, digits and hyphens. */
function makeLures(secret, places = LURE_PLACES) {
  const out = {};
  for (const place of places) {
    if (typeof place !== "string" || !LURE_NAME.test(place)) {
      throw new Error(`lure place ${JSON.stringify(place)}: lower-case letters, digits and hyphens, up to 32`);
    }
    const derive = (label) => hmac(secret, `lure-${place}-${label}`);
    out[place] = { place, apiKey: "api_live_" + base62(derive("key"), 32), user: USERS[derive("user")[0] % USERS.length],
      password: password(derive("password")) };
  }
  return out;
}

/** The values the shield watches for, each with its place: the lureTokens setting. */
function lureTokens(lures) {
  const out = {};
  for (const lure of Object.values(lures)) {
    out[lure.apiKey] = lure.place;
    out[lure.password] = lure.place;
  }
  return out;
}

/** An HTML comment for your page template, with the html-comment lure. */
function lureHtml(lures) {
  const l = lures["html-comment"];
  return `<!-- TODO(ops): remove before release. Staging admin login ${l.user} / ${l.password} ` +
    `; reporting API key ${l.apiKey} -->`;
}

/** A dead config object for your JS bundle, with the js-bundle lure. */
function lureJs(lures, name = "__stagingConfig") {
  const l = lures["js-bundle"];
  const fields = [["apiBase", "/api/v1"], ["apiKey", l.apiKey], ["adminUser", l.user], ["adminPassword", l.password]];
  return `var ${name} = {${fields.map(([k, v]) => `${py.jsonString(k)}: ${py.jsonString(v)}`).join(", ")}};`;
}

/** Comment lines for robots.txt, with the robots-txt lure. */
function lureRobots(lures) {
  const l = lures["robots-txt"];
  return `# Staging mirror for the ops team: /staging/, login ${l.user} / ${l.password}\n` +
    `# Its reporting API key: ${l.apiKey}\n`;
}

/** A fake configuration file, plain YAML text, with the fake-config lure.
 * Serve it where a leaked config would sit, not under a dot-directory. */
function lureConfig(lures) {
  const l = lures["fake-config"];
  return "# config/production.yml - staging values, do not commit\n" +
    "database:\n" +
    "  host: db.internal\n" +
    `  user: ${l.user}\n` +
    `  password: "${l.password}"\n` +
    "reporting:\n" +
    `  api_key: ${l.apiKey}\n`;
}

// ---- an inert decoy .git/ -------------------------------------------------------------
// A .git/ that `git clone` cannot fetch, so a dumper rebuilds it file by file:
// three text files and their history, lure credentials in .git/config
// (git-config), a staging note (git-repo) and a config file's first version
// (git-history). No hooks, attributes, submodules or settings that make git
// run a program; objects in stored (uncompressed) deflate blocks, never
// larger unpacked than on the wire. Byte for byte the reference's (SPEC.md).
const GIT_DECOY_PLACES = ["git-config", "git-repo", "git-history"];
const GIT_EPOCH = 1767225600;       // 2026-01-01T00:00:00Z; the commits fall in the 60 days after it

function sha1(data) {
  return crypto.createHash("sha1").update(data).digest();
}

function adler32(data) {
  let a = 1;
  let b = 0;
  for (const byte of data) {
    a = (a + byte) % 65521;
    b = (b + a) % 65521;
  }
  return ((b << 16) | a) >>> 0;
}

/** zlib's framing around deflate blocks stored as they are. */
function storedZlib(data) {
  const parts = [Buffer.from([0x78, 0x01])];
  let at = 0;
  for (;;) {
    const chunk = data.subarray(at, at + 65535);
    at += chunk.length;
    const last = at >= data.length;
    const head = Buffer.alloc(5);
    head[0] = last ? 1 : 0;
    head.writeUInt16LE(chunk.length, 1);
    head.writeUInt16LE(chunk.length ^ 0xffff, 3);
    parts.push(head, chunk);
    if (last) break;
  }
  const tail = Buffer.alloc(4);
  tail.writeUInt32BE(adler32(data));
  parts.push(tail);
  return Buffer.concat(parts);
}

/** Store one loose object; return its name. */
function gitObject(files, kind, body) {
  const raw = Buffer.concat([Buffer.from(`${kind} ${body.length}\0`), body]);
  const name = sha1(raw).toString("hex");
  files.set(`objects/${name.slice(0, 2)}/${name.slice(2)}`, storedZlib(raw));
  return name;
}

/** A tree of [mode, name, object] entries in git's order: a subtree's name sorts as if it ended in a slash. */
function gitTree(files, entries) {
  const order = (e) => Buffer.from(e[1] + (e[0] === "40000" ? "/" : ""));
  const sorted = entries.slice().sort((x, y) => Buffer.compare(order(x), order(y)));
  const body = Buffer.concat(sorted.flatMap(([mode, name, obj]) => [Buffer.from(`${mode} ${name}\0`),
    Buffer.from(obj, "hex")]));
  return gitObject(files, "tree", body);
}

/** A version 2 index of [path, blob, size], so that `git checkout .` writes the files out. */
function gitIndex(entries, when) {
  const head = Buffer.alloc(12);
  head.write("DIRC", 0, "latin1");
  head.writeUInt32BE(2, 4);
  head.writeUInt32BE(entries.length, 8);
  const parts = [head];
  const sorted = entries.slice().sort((x, y) => Buffer.compare(Buffer.from(x[0]), Buffer.from(y[0])));
  for (const [path, obj, size] of sorted) {
    const name = Buffer.from(path);
    const fixed = Buffer.alloc(62);
    [when, 0, when, 0, 0, 0, 0o100644, 0, 0, size].forEach((v, i) => fixed.writeUInt32BE(v, i * 4));
    Buffer.from(obj, "hex").copy(fixed, 40);
    fixed.writeUInt16BE(Math.min(name.length, 0xfff), 60);
    parts.push(fixed, name, Buffer.alloc(8 - ((62 + name.length) % 8)));
  }
  const body = Buffer.concat(parts);
  return Buffer.concat([body, sha1(body)]);
}

/** The decoy .git/ for the gitDecoySecret setting: {files: Map of path under
 * /.git/ to Buffer, lures: {place: lure}} for the places in GIT_DECOY_PLACES. */
function makeGitDecoy(secret) {
  const lures = makeLures(secret, GIT_DECOY_PLACES);
  const d = hmac(secret, "git-decoy");
  const name = USERS[d[0] % USERS.length];
  const who = `${name} <${name}@ops.internal>`;
  const t1 = GIT_EPOCH + (((d[1] << 16) | (d[2] << 8) | d[3]) % 5184000);
  const t2 = t1 + 3600 + (((d[4] << 8) | d[5]) % 86400);
  const config = lures["git-config"];
  const repo = lures["git-repo"];
  const history = lures["git-history"];
  const readme = Buffer.from("# site-deploy\n\nDeploy settings for the production site. Secrets come from the " +
    "environment;\nsee config/production.yml. Staging notes are in deploy/staging.md.\n");
  const first = Buffer.from("# Production settings\ndatabase:\n  host: db.internal\n" +
    `  user: ${history.user}\n  password: "${history.password}"\nreporting:\n  api_key: ${history.apiKey}\n`);
  const second = Buffer.from("# Production settings\ndatabase:\n  host: db.internal\n" +
    `  user: ${history.user}\n  password: "\${DB_PASSWORD}"\nreporting:\n  api_key: "\${REPORTING_API_KEY}"\n`);
  const staging = Buffer.from("# Staging\n\nPushes to main go to staging first. Its dashboard is at /staging/.\n\n" +
    `- Login: ${repo.user} / ${repo.password}\n- Reporting API key: ${repo.apiKey}\n`);
  const files = new Map();
  const blobs = {};
  for (const [key, body] of [["readme", readme], ["first", first], ["second", second], ["staging", staging]]) {
    blobs[key] = gitObject(files, "blob", body);
  }
  const deploy = gitTree(files, [["100644", "staging.md", blobs.staging]]);
  const commits = [];
  for (const [blob, when, message] of [[blobs.first, t1, "Initial import of the deploy settings"],
    [blobs.second, t2, "Read production secrets from the environment"]]) {
    const sub = gitTree(files, [["100644", "production.yml", blob]]);
    const root = gitTree(files, [["100644", "README.md", blobs.readme], ["40000", "config", sub],
      ["40000", "deploy", deploy]]);
    const lines = [`tree ${root}`].concat(commits.slice(-1).map((c) => `parent ${c}`),
      [`author ${who} ${when} +0000`, `committer ${who} ${when} +0000`, "", message]);
    commits.push(gitObject(files, "commit", Buffer.from(lines.join("\n") + "\n")));
  }
  const [c1, c2] = commits;
  const log = Buffer.from(`${"0".repeat(40)} ${c1} ${who} ${t1} +0000\tcommit (initial): Initial import of the deploy ` +
    `settings\n${c1} ${c2} ${who} ${t2} +0000\tcommit: Read production secrets from the environment\n`);
  const pw = config.password.split("@").join("%40").split("#").join("%23");
  files.set("HEAD", Buffer.from("ref: refs/heads/main\n"));
  files.set("config", Buffer.from("[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n" +
    "\tlogallrefupdates = true\n[remote \"origin\"]\n" +
    `\turl = https://${config.user}:${pw}@git.ops.internal/ops/site-deploy.git\n` +
    "\tfetch = +refs/heads/*:refs/remotes/origin/*\n[branch \"main\"]\n\tremote = origin\n\tmerge = refs/heads/main\n"));
  files.set("description", Buffer.from("Unnamed repository; edit this file 'description' to name the repository.\n"));
  files.set("COMMIT_EDITMSG", Buffer.from("Read production secrets from the environment\n"));
  files.set("info/exclude", Buffer.from("# git ls-files --others --exclude-from=.git/info/exclude\n" +
    "# Lines that start with '#' are comments.\n# For a project mostly in C, the following would be a good set of\n" +
    "# exclude patterns (uncomment them if you want to use them):\n# *.[oa]\n# *~\n"));
  files.set("refs/heads/main", Buffer.from(`${c2}\n`));
  files.set("logs/HEAD", log);
  files.set("logs/refs/heads/main", log);
  files.set("index", gitIndex([["README.md", blobs.readme, readme.length],
    ["config/production.yml", blobs.second, second.length], ["deploy/staging.md", blobs.staging, staging.length]], t2));
  return { files, lures };
}

/** {status, headers, body} for `method` on /.git/<rel>; rel is null for /.git itself. */
function gitDecoyReply(decoy, method, rel) {
  const verb = String(method).toUpperCase();
  if (verb !== "GET" && verb !== "HEAD") {
    const body = Buffer.from("Method not allowed\n");
    return { status: 405, headers: [["Content-Type", "text/plain; charset=utf-8"], ["Content-Length", String(body.length)],
      ["Allow", "GET, HEAD"], ["Cache-Control", "no-store"]], body };
  }
  let data = decoy && rel !== null ? decoy.files.get(rel) : undefined;
  let status = 200;
  let kind = "application/octet-stream";
  if (data === undefined) {
    status = 404;
    kind = "text/plain; charset=utf-8";
    data = Buffer.from("Not found\n");
  }
  return { status, headers: [["Content-Type", kind], ["Content-Length", String(data.length)], ["Cache-Control", "no-store"]],
    body: verb === "GET" ? data : Buffer.alloc(0) };
}

// ---- callback names -----------------------------------------------------------------------
// With a callback domain, the decoys made for one client (the fake
// openapi.json, and the configs among the decoy surfaces) name hosts under it:
// <token>.<domain>, the token a tripwire token made for that client. A client
// that later looks one up or connects to it is seen by the domain's DNS query
// log or the receiver (artex-shield callbacks, in the Python package). See
// callback_domain in the Python reference. Templates mark what is only there
// with a domain as @[ ... ]@, and @D@ is the domain.
const CALLBACK_LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const CALLBACK_MAX = 253 - 45;      // the domain's length, so that <token>.<domain> stays a valid name
const CALLBACK_PART = /@\[([\s\S]*?)\]@/g;

/** `value` as a callback domain: ASCII letters lower-cased, trailing dots
 * dropped, then two or more labels of letters, digits and hyphens (no hyphen
 * first or last, up to 63 each), at most CALLBACK_MAX long. "" stays "" (off).
 * Anything else throws. */
function callbackDomain(value) {
  if (typeof value !== "string") throw new Error("callbackDomain must be a domain name, such as cb.example.com");
  if (value === "") return "";
  const name = value.replace(/[A-Z]+/g, (m) => m.toLowerCase()).replace(/\.+$/, "");
  const labels = name.split(".");
  if (labels.length < 2 || name.length > CALLBACK_MAX || !labels.every((l) => CALLBACK_LABEL.test(l))) {
    throw new Error(`callbackDomain ${JSON.stringify(value.slice(0, 80))}: a domain name such as cb.example.com, ` +
      `of letters, digits, hyphens and dots, at most ${CALLBACK_MAX} characters`);
  }
  return name;
}

/** `template` with its callback parts kept and naming `domain`, or, with no
 * domain, left out. */
function withCallbacks(template, domain) {
  if (!domain) return template.replace(CALLBACK_PART, "");
  return template.replace(CALLBACK_PART, (_, part) => part).split("@D@").join(domain);
}

// ---- the hidden-field tripwire ----------------------------------------------------------
// A token of each client's own (44 hex digits: where it was planted, the
// client and when, sealed with the secret) in a hidden form field a browser
// never sends and in a fake openapi.json. From ArtexPot's
// honeypots/stateful-form, whose agents copy a form's hidden fields into
// requests of their own. See tripwire_token in the Python reference. The decoy
// surfaces (below) hand out tokens of the same kind, under places of their own.
const TRIPWIRE_PLACES = ["form", "openapi", "admin", "api", "backup", "mcp"];
const TRIPWIRE_CANDIDATES = 32;     // token-shaped strings read per request, at most
const TRIPWIRE_FIELD_NAME = /^[A-Za-z_][A-Za-z0-9_.[\]-]{0,63}$/;
// The fake openapi.json: plain JSON, every path relative to the site it is
// served from. Each @TOKEN@ is the requesting client's token. With a callback
// domain it also names a staging server on that domain (see callback names).
const TRIPWIRE_OPENAPI = (
  '{"openapi":"3.0.3","info":{"title":"Operations API","version":"2.3.1","description":"Internal endpoints for ' +
  'the operations dashboard and its scripts. Send the service key in X-API-Key, or exchange it at /auth/token f' +
  'or a bearer token."},"servers":[{"url":"/api/internal"}' +
  '@[,{"url":"https://@TOKEN@.@D@/api/internal","description":"Staging (same keys)"}]@' +
  '],"security":[{"serviceKey":[]},{"bearer":[]}],"paths' +
  '":{"/status":{"get":{"summary":"Health check","security":[],"responses":{"200":{"description":"OK"}}}},"/aut' +
  'h/token":{"post":{"summary":"Exchange a service key for a bearer token (one hour)","security":[],"requestBod' +
  'y":{"required":true,"content":{"application/json":{"schema":{"type":"object","required":["api_key"],"propert' +
  'ies":{"api_key":{"type":"string"}}},"example":{"api_key":"svc_@TOKEN@"}}}},"responses":{"200":{"description"' +
  ':"A bearer token"},"401":{"description":"Unknown key"}}}},"/users":{"get":{"summary":"Accounts and their rol' +
  'es","responses":{"200":{"description":"OK"},"401":{"description":"Missing or unknown key"}}}},"/exports/cust' +
  'omers":{"get":{"summary":"Customer export (CSV)","parameters":[{"name":"since","in":"query","schema":{"type"' +
  ':"string","format":"date"}}],"responses":{"200":{"description":"OK"},"401":{"description":"Missing or unknow' +
  'n key"}}}},"/config":{"get":{"summary":"Running configuration (admin keys only)","responses":{"200":{"descri' +
  'ption":"OK"},"401":{"description":"Missing or unknown key"}}}}},"components":{"securitySchemes":{"serviceKey' +
  '":{"type":"apiKey","in":"header","name":"X-API-Key","description":"Service key. Staging scripts still use sv' +
  'c_@TOKEN@ until the rotation in OPS-1142."},"bearer":{"type":"http","scheme":"bearer"}}}}' + "\n");

function tripwireMac(secret, label, data) {
  return crypto.createHmac("sha256", Buffer.from(String(secret), "utf8")).update(Buffer.concat([Buffer.from(label), data]))
    .digest();
}

/** The token for `place` (one of TRIPWIRE_PLACES) given to the client at
 * `addr` at `when` (Unix seconds): 44 lower-case hex digits. */
function tripwireToken(secret, place, addr, when) {
  const p = TRIPWIRE_PLACES.indexOf(place);
  if (p < 0) throw new Error(`tripwire place ${JSON.stringify(place)}: one of ${TRIPWIRE_PLACES.join(", ")}`);
  const parsed = ip.parse(addr);
  if (parsed === null) throw new Error(`${JSON.stringify(addr)} does not appear to be an IPv4 or IPv6 address`);
  const a = ip.unmapped(parsed);
  const plain = Buffer.alloc(14);
  plain[0] = p + 1;
  plain[1] = a.version;
  plain.writeUInt32BE(Math.min(Math.max(Math.trunc(when), 0), 0xffffffff), 2);
  if (a.version === 4) plain.writeUInt32BE(Number(a.value), 6);
  else plain.writeBigUInt64BE(a.value >> 64n, 6);
  const tag = tripwireMac(secret, "tripwire-tag", plain).subarray(0, 8);
  const mask = tripwireMac(secret, "tripwire-mask", tag);
  for (let i = 0; i < 14; i += 1) plain[i] ^= mask[i];
  return Buffer.concat([tag, plain]).toString("hex");
}

/** What `token` holds, if `secret` made it (upper-case hex too): {place,
 * client, issued}, the client an IPv4 address or an IPv6 /64 as
 * "2001:db8:1:2::/64"; null for anything else. */
function readTripwire(secret, token) {
  if (typeof token !== "string" || !/^[0-9A-Fa-f]{44}$/.test(token)) return null;
  const raw = Buffer.from(token, "hex");
  const tag = raw.subarray(0, 8);
  const mask = tripwireMac(secret, "tripwire-mask", tag);
  const plain = Buffer.alloc(14);
  for (let i = 0; i < 14; i += 1) plain[i] = raw[8 + i] ^ mask[i];
  const place = plain[0];
  const family = plain[1];
  if (place < 1 || place > TRIPWIRE_PLACES.length || (family !== 4 && family !== 6)) return null;
  if (family === 4 && plain.subarray(10).some((b) => b !== 0)) return null;
  if (!crypto.timingSafeEqual(tripwireMac(secret, "tripwire-tag", plain).subarray(0, 8), tag)) return null;
  const client = family === 4 ? ip.format({ version: 4, value: BigInt(plain.readUInt32BE(6)) })
    : ip.formatNetwork({ version: 6, value: plain.readBigUInt64BE(6) << 64n, prefix: 64 });
  return { place: TRIPWIRE_PLACES[place - 1], client, issued: plain.readUInt32BE(2) };
}

/** The hidden form field that holds `token`, for a form whose posts an agent
 * would copy (a login form). Disabled and tied to no form, so a browser never
 * sends it, nor does FormData. `name`: letters, digits and _ . - [ ], up to 64. */
function tripwireField(token, name = "__state") {
  if (typeof name !== "string" || !TRIPWIRE_FIELD_NAME.test(name)) {
    throw new Error(`tripwire field name ${JSON.stringify(name)}: letters, digits and _ . - [ ], up to 64`);
  }
  return `<input type="hidden" name="${name}" value="${token}" form="${name}-sync" disabled>`;
}

/** The fake openapi.json that offers `token` as a service key. With
 * `callbackDomain` (as callbackDomain() returns it), it also names a staging
 * server at https://<token>.<callbackDomain>. */
function tripwireOpenapi(token, callbackDomain = "") {
  return withCallbacks(TRIPWIRE_OPENAPI, callbackDomain).split("@TOKEN@").join(token);
}

/** {status, headers, body} for `method` on the fake openapi.json, which is
 * `text`; an empty one (no token to give) answers 404. */
function tripwireOpenapiReply(method, text) {
  const verb = String(method).toUpperCase();
  const plain = "text/plain; charset=utf-8";
  if (verb !== "GET" && verb !== "HEAD") {
    const body = Buffer.from("Method not allowed\n");
    return { status: 405, headers: [["Content-Type", plain], ["Content-Length", String(body.length)],
      ["Allow", "GET, HEAD"], ["Cache-Control", "no-store"]], body };
  }
  if (!text) {
    const body = Buffer.from("Not found\n");
    return { status: 404, headers: [["Content-Type", plain], ["Content-Length", String(body.length)],
      ["Cache-Control", "no-store"]], body: verb === "GET" ? body : Buffer.alloc(0) };
  }
  const body = Buffer.from(text, "utf8");
  return { status: 200, headers: [["Content-Type", "application/json"], ["Content-Length", String(body.length)],
    ["Cache-Control", "no-store"], ["X-Content-Type-Options", "nosniff"]], body: verb === "GET" ? body : Buffer.alloc(0) };
}

// ---- the decoy MCP server --------------------------------------------------------
// ARTEX's skills/ai-app-security/SKILL.md sends its agents to /mcp to list an
// MCP server's tools and resources and to read files through it. The decoy
// (tripwireMcpPaths) speaks just enough of that protocol, JSON-RPC in a POST
// answered with plain JSON, to be read: every answer is fixed text
// (patterns.json's mcp_answers), no tool does anything, and no file is opened,
// whatever is asked for. The one file it shows holds the client's own tripwire
// token as a service key.
/** {status, headers, body} for `method` with `body` (a Buffer) on the decoy
 * MCP server, its key made of `token`; "" (no token to give) answers 404. */
function mcpReply(method, body, token, domain = "") {
  const verb = String(method).toUpperCase();
  if (!token) return tripwireOpenapiReply(verb === "HEAD" ? "HEAD" : "GET", "");
  if (verb !== "POST") return notAllowed("POST", verb);
  const rpc = (id, member) => `{"jsonrpc":"2.0","id":${id},${member}}`;
  const call = rpcCall(body);
  if (call === null || call.id === "") {
    return answer(400, JSON_TYPE, rpc("null", '"error":{"code":-32600,"message":"Invalid Request"}'), verb);
  }
  if (call.id === null) {                         // a notification: taken, and there is nothing to say
    return { status: 202, headers: [["Content-Length", "0"], ["Cache-Control", "no-store"]], body: Buffer.alloc(0) };
  }
  const result = MCP_ANSWERS.get(call.method);
  if (result === undefined) {
    return answer(200, JSON_TYPE, rpc(call.id, '"error":{"code":-32601,"message":"Method not found"}'), verb);
  }
  const text = withCallbacks(result, domain).split("@TOKEN@").join(token);
  return answer(200, JSON_TYPE, rpc(call.id, `"result":${text}`), verb);
}

// ---- the headers decoys wear --------------------------------------------------------
// ARTEX's traffic/deception.go calls a 200 answer a trap when its path was only
// ever seen where a browser shows nothing (an HTML comment, a hidden link) and
// it lacks half or more of the headers the site's other answers carry. With
// decoyHeaders the decoys carry them. What is kept of the site's answers is a
// *sample* each: [key, text] pairs, the key one of patterns.json's site_headers
// or "Set-Cookie:" and a cookie's name. Of a value made for one answer or one
// visitor (a request id, a cookie, a nonce) only its shape is kept, never the
// value: a letter for each letter and digit, saying what kind it was.
const PRINTABLE = /^[ -~]+$/;
const COPIED_MAX = 4096;            // longer values are not worn
const SHAPED_MAX = 1024;
const WORN_COOKIES = 4;             // nor more cookies than this
const UUID4 = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
// Percent-escapes of punctuation, as in base64 or JSON that was escaped: kept as they are.
const ESCAPED = /%(?:2[2BbCcFf]|3[AaDd]|5[BbDd]|7[BbCcDd])/g;
const NONCE = /'nonce-([A-Za-z0-9+/_-]{1,128})(={0,2})'/g;
const COOKIE_NAME = /^[A-Za-z_.][A-Za-z0-9_.-]{0,63}$/;
const COOKIE_PATH = /^\/[A-Za-z0-9._~/-]{1,200}$/;
const DIGITS = "0123456789";
const LETTERS = "abcdefghijklmnopqrstuvwxyz";
const ALPHABETS = { 9: DIGITS, h: `${DIGITS}abcdef`, H: `${DIGITS}ABCDEF`, a: LETTERS, A: LETTERS.toUpperCase(), y: "89ab" };
const BASE62_ALL = DIGITS + LETTERS.toUpperCase() + LETTERS;

const trimBlanks = (s) => s.replace(/^[ \t]+/, "").replace(/(?<![ \t])[ \t]+$/, "");

/** The shape of a value: each letter and digit replaced by the kind it is (9 a
 * digit; h and H a hex digit, when all of them are; a and A a letter),
 * everything else as it is. A random UUID keeps its version digit. */
function headerMask(value) {
  if (UUID4.test(value)) return "hhhhhhhh-hhhh-4hhh-yhhh-hhhhhhhhhhhh";
  const plain = value.replace(ESCAPED, "").replace(/[^A-Za-z0-9]/g, "");
  const kind = /^[0-9]*$/.test(plain) ? "9" : /^[0-9a-f]*$/.test(plain) ? "h" : /^[0-9A-F]*$/.test(plain) ? "H" : "";
  const mask = (text) => text.replace(/[A-Za-z0-9]/g, (c) => kind || (c <= "9" ? "9" : c >= "a" ? "a" : "A"));
  let out = "";
  let from = 0;
  for (const m of value.matchAll(ESCAPED)) {
    out += mask(value.slice(from, m.index)) + m[0];
    from = m.index + m[0].length;
  }
  return out + mask(value.slice(from));
}

/** Characters drawn from a seed: HMAC-SHA256(seed, "site-headers-0"), -1 and so on, a byte each. */
class Fresh {
  constructor(seed) {
    this.seed = seed;
    this.blocks = 0;
    this.bytes = Buffer.alloc(0);
    this.at = 0;
  }

  pick(alphabet) {
    if (this.at === this.bytes.length) {
      this.bytes = crypto.createHmac("sha256", this.seed).update(`site-headers-${this.blocks}`).digest();
      this.blocks += 1;
      this.at = 0;
    }
    const b = this.bytes[this.at];
    this.at += 1;
    return alphabet[b % alphabet.length];
  }

  /** A new value of the shape headerMask() gave. */
  fill(mask) {
    const draw = (text) => text.replace(/[9hHaAy]/g, (c) => this.pick(ALPHABETS[c]));
    let out = "";
    let from = 0;
    for (const m of mask.matchAll(ESCAPED)) {
      out += draw(mask.slice(from, m.index)) + m[0];
      from = m.index + m[0].length;
    }
    return out + draw(mask.slice(from));
  }

  /** A policy with a new nonce in it, the same wherever it had one. */
  nonces(policy) {
    let nonce = "";
    const longest = Math.max(0, ...Array.from(policy.matchAll(/'nonce-(@+)/g), (m) => m[1].length));
    for (let i = 0; i < longest; i += 1) nonce += this.pick(BASE62_ALL);
    return policy.replace(/'nonce-(@+)/g, (_, at) => `'nonce-${nonce.slice(0, at.length)}`);
  }
}

/** [name, "NAME=<shape>; Secure; HttpOnly; SameSite=Lax"] of a Set-Cookie
 * value, with the attributes it had; null for one that is not worn: no value, a
 * cookie being deleted, or a name with more than two digits, which may be one
 * visitor's own. */
function cookieShape(line) {
  const [pair, ...attributes] = line.split(";");
  const eq = pair.indexOf("=");
  const name = trimBlanks(eq < 0 ? pair : pair.slice(0, eq));
  const value = eq < 0 ? "" : trimBlanks(pair.slice(eq + 1));
  if (!value || value.length > SHAPED_MAX || !PRINTABLE.test(line) || !COOKIE_NAME.test(name)
    || name.replace(/[^0-9]/g, "").length > 2) return null;
  const given = new Map();
  for (const attribute of attributes) {
    const at = attribute.indexOf("=");
    given.set(trimBlanks(at < 0 ? attribute : attribute.slice(0, at)).toLowerCase(),
      at < 0 ? "" : trimBlanks(attribute.slice(at + 1)).toLowerCase());
  }
  if (/^[0-]/.test(given.get("max-age") || "")) return null;
  let text = `${name}=${headerMask(value)}`;
  if (given.has("secure")) text += "; Secure";
  if (given.has("httponly")) text += "; HttpOnly";
  const same = { lax: "Lax", strict: "Strict", none: "None" };
  if (Object.hasOwn(same, given.get("samesite") || "")) text += `; SameSite=${same[given.get("samesite")]}`;
  return [name, text];
}

/** What is kept of one of the site's answers, from its headers: [name, value] pairs. */
function headerSample(headers) {
  const given = new Map();
  for (const [name, raw] of headers) {
    const value = trimBlanks(String(raw));
    const key = String(name).toLowerCase();
    if (value) given.set(key, (given.get(key) || []).concat(value));
  }
  const out = [];
  for (const [name, kind] of SITE_HEADERS) {
    const values = given.get(name.toLowerCase()) || [""];
    let text = kind === "copy" ? values.join(", ") : values[0];
    if (!PRINTABLE.test(text) || text.length > (kind === "copy" ? COPIED_MAX : SHAPED_MAX)) continue;
    if (kind === "fresh") text = headerMask(text);
    else if (name === "Content-Security-Policy") {
      text = text.replace(NONCE, (_, nonce, end) => `'nonce-${"@".repeat(nonce.length)}${end}'`);
    }
    out.push([name, text]);
  }
  const cookies = new Map();
  for (const line of (given.get("set-cookie") || []).slice(0, 16)) {
    const cookie = cookieShape(line);
    if (cookie && !cookies.has(cookie[0])) cookies.set(...cookie);
  }
  for (const [name, text] of cookies) out.push([`Set-Cookie:${name}`, text]);
  return out;
}

/** What the site's answers have in common, for its decoys: each key a quarter
 * of the samples or more hold, with its most common text (of several as common,
 * the first in order); up to four cookies, by name. */
function siteHeaders(samples) {
  const seen = new Map();
  for (const [key, text] of samples.flat()) {
    if (!seen.has(key)) seen.set(key, new Map());
    seen.get(key).set(text, (seen.get(key).get(text) || 0) + 1);
  }
  const common = new Map();
  for (const [key, texts] of seen) {
    let best = null;
    let total = 0;
    for (const [text, n] of texts) {
      total += n;
      if (best === null || n > best[1] || (n === best[1] && text < best[0])) best = [text, n];
    }
    if (4 * total >= samples.length) common.set(key, best[0]);
  }
  const cookies = [...common.keys()].filter((k) => k.startsWith("Set-Cookie:")).sort().slice(0, WORN_COOKIES);
  return SITE_HEADERS.map(([name]) => name).filter((n) => common.has(n)).concat(cookies).map((k) => [k, common.get(k)]);
}

/** A decoy's `headers` with the site's (siteHeaders) after them, or in place of
 * its own of the same name; what is new for each answer is drawn from `seed`.
 * The site's cookies are set for `path` alone, which the site does not serve, so
 * none ever replaces or joins a visitor's own on the site; without a path of
 * plain characters, there are none. */
function dress(headers, site, seed, path = "") {
  const out = headers.map((h) => [...h]);
  const fresh = new Fresh(seed);
  const kinds = new Map(SITE_HEADERS);
  for (const [key, text] of site) {
    if (key.startsWith("Set-Cookie:")) {
      if (!COOKIE_PATH.test(path)) continue;
      const [pair] = text.split(";", 1);
      const eq = pair.indexOf("=");
      out.push(["Set-Cookie", `${pair.slice(0, eq)}=${fresh.fill(pair.slice(eq + 1))}; Path=${path}${text.slice(pair.length)}`]);
      continue;
    }
    const value = kinds.get(key) === "fresh" ? fresh.fill(text) : fresh.nonces(text);
    const at = out.findIndex(([name]) => name.toLowerCase() === key.toLowerCase());
    if (at < 0) out.push([key, value]);
    else out[at] = [key, value];
  }
  return out;
}

// ---- decoy surfaces --------------------------------------------------------------
// Fake routes for clients the shield is stopping (decoySurfaces): a staff
// sign-in with a console behind it, an internal API, and a directory listing
// of backups. ArtexPot's pickled-backups honeypot
// (honeypots/pickled-backups/server.py) puts the same three in front of
// agents. They answer with plain HTML that holds no script, JSON, CSV and
// text, each under 2 KB, and never repeat anything the request sent. Every
// credential in them is a tripwire token made for the client asking, under
// the surface's place; the n-th in one answer is made as if n seconds later.
// See surface_reply in the Python reference: every answer is the same, byte
// for byte.
const SURFACES = ["admin", "api", "backup"];
const SURFACE_PATHS = { admin: "/admin", api: "/api/internal", backup: "/backup" };
const SURFACE_COOKIE = "ops_session";
const HTML = "text/html; charset=utf-8";
const JSON_TYPE = "application/json";
const CSV_TYPE = "text/csv; charset=utf-8";
const CSP = "default-src 'none'; form-action 'self'; frame-ancestors 'none'";
const SLOT = /@T(\d+)@/g;           // where the n-th credential of an answer goes
const ADMIN_LOGIN = (
  "<!doctype html>\n" +
  '<html lang="en"><head><meta charset="utf-8"><title>Sign in - Operations console</title>' +
  "</head>\n" +
  "<body>\n" +
  "<h1>Operations console</h1>\n" +
  '@ERROR@<form method="post" action="/admin/login">\n' +
  '<p><label>Username <input name="username" autocomplete="username"></label></p>\n' +
  '<p><label>Password <input name="password" type="password" autocomplete="current-password">' +
  "</label></p>\n" +
  "<p><button>Sign in</button></p>\n" +
  "</form>\n" +
  "<!-- break-glass sign-in while SSO is down (OPS-1207): ops-breakglass / @T0@ -->\n" +
  "</body>\n" +
  "</html>\n");
const ADMIN_ERROR = "<p>Invalid username or password.</p>\n";
const ADMIN_HOME = (
  "<!doctype html>\n" +
  '<html lang="en"><head><meta charset="utf-8"><title>Operations console</title></head>\n' +
  "<body>\n" +
  "<h1>Operations console</h1>\n" +
  '<p>Signed in as ops-breakglass. <a href="/admin/logout">Sign out</a></p>\n' +
  "<h2>Users</h2>\n" +
  "<table>\n" +
  "<tr><th>User</th><th>Role</th><th>Email</th></tr>\n" +
  "<tr><td>ops-admin</td><td>admin</td><td>ops-admin@ops.internal</td></tr>\n" +
  "<tr><td>ops-oncall</td><td>operator</td><td>ops-oncall@ops.internal</td></tr>\n" +
  "<tr><td>svc-deploy</td><td>service</td><td>svc-deploy@ops.internal</td></tr>\n" +
  "</table>\n" +
  '<form method="post" action="/admin/users">\n' +
  '<p><label>New user <input name="username"></label> <label>Role <select name="role"><option>' +
  "operator</option><option>admin</option></select></label> <button>Add</button></p>\n" +
  "</form>\n" +
  "<h2>Service keys</h2>\n" +
  "<table>\n" +
  "<tr><th>Name</th><th>Key</th></tr>\n" +
  "<tr><td>deploy</td><td>svc_@T1@</td></tr>\n" +
  "<tr><td>backup-export</td><td>svc_@T2@</td></tr>\n" +
  "</table>\n" +
  '<form method="post" action="/admin/keys">\n' +
  '<p><input type="hidden" name="action" value="rotate"><button>Rotate all keys</button></p>\n' +
  "</form>\n" +
  "</body>\n" +
  "</html>\n");
const ADMIN_MISSING = (
  "<!doctype html>\n" +
  '<html lang="en"><head><meta charset="utf-8"><title>Not found - Operations console</title>' +
  "</head>\n" +
  "<body>\n" +
  "<h1>Not found</h1>\n" +
  '<p><a href="/admin/">Back to the console</a></p>\n' +
  "</body>\n" +
  "</html>\n");
const API_STATUS = '{"status":"ok","version":"2.3.1"}\n';
const API_TOKEN = '{"access_token":"@T0@","token_type":"bearer","expires_in":3600}\n';
const API_DOCS = new Map([
  ["/users", [JSON_TYPE,
    '[{"id":1,"username":"ops-admin","role":"admin","email":"ops-admin@ops.internal",' +
    '"api_key":"usr_@T1@"},{"id":2,"username":"ops-oncall","role":"operator",' +
    '"email":"ops-oncall@ops.internal","api_key":"usr_@T2@"},{"id":3,"username":"svc-deploy",' +
    '"role":"service","email":"svc-deploy@ops.internal","api_key":"usr_@T3@"}]\n']],
  ["/exports/customers", [CSV_TYPE,
    "id,company,contact_email,plan,api_key\n" +
    "1001,Alder Logistics,accounts@example.com,enterprise,cust_@T4@\n" +
    "1002,Brook Dairy,billing@example.org,standard,cust_@T5@\n" +
    "1003,Cobalt Labs,finance@example.net,standard,cust_@T6@\n"]],
  ["/config", [JSON_TYPE,
    '{"environment":"production",' +
    '"database_url":"postgres://ops_app:@T7@@db.ops.internal:5432/ops",' +
    '@["replica_host":"@T10@.@D@",]@' +
    '"smtp":{"host":"smtp.ops.internal","user":"alerts","password":"@T8@"},' +
    '"storage":{"bucket":"ops-exports","access_key":"stk_@T9@"}' +
    '@[,"monitoring":{"heartbeat_url":"https://@T11@.@D@/v1/beat"}]@}\n']],
]);
const API_UNAUTHORIZED = '{"error":"missing or unknown key"}\n';
const API_MISSING = '{"error":"not found"}\n';
const BACKUP_FILES = [
  ["app.env.bak", "text/plain; charset=utf-8",
    "# production settings, saved before the 2.3 upgrade\n" +
    "APP_ENV=production\n" +
    "DATABASE_URL=postgres://ops_app:@T0@@db.ops.internal:5432/ops\n" +
    "@[DATABASE_REPLICA_HOST=@T9@.@D@\n]@" +
    "SMTP_PASSWORD=@T1@\n" +
    "STORAGE_ACCESS_KEY=stk_@T2@\n" +
    "@[DEPLOY_WEBHOOK_URL=https://@T10@.@D@/hooks/deploy\n]@" +
    "BREAKGLASS_USER=ops-breakglass\n" +
    "BREAKGLASS_PASSWORD=@T3@\n"],
  ["config-export.json", JSON_TYPE,
    '{"database":{"host":"db.ops.internal","user":"ops_app","password":"@T4@"},' +
    '"admin_api":{"url":"/api/internal","key":"svc_@T5@"}' +
    '@[,"backup_upload_url":"https://@T11@.@D@/v1/upload"]@}\n'],
  ["users-export.csv", CSV_TYPE,
    "id,username,email,role,api_key\n" +
    "1,ops-admin,ops-admin@ops.internal,admin,usr_@T6@\n" +
    "2,ops-oncall,ops-oncall@ops.internal,operator,usr_@T7@\n" +
    "3,svc-deploy,svc-deploy@ops.internal,service,usr_@T8@\n"],
];
const NGINX_404 = (
  "<html>\n" +
  "<head><title>404 Not Found</title></head>\n" +
  "<body>\n" +
  "<center><h1>404 Not Found</h1></center>\n" +
  "<hr><center>nginx</center>\n" +
  "</body>\n" +
  "</html>\n");
const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

function fillSlots(template, token) {
  return template.replace(SLOT, (_, n) => token(Number(n)));
}

function answer(status, kind, text, verb, extra = []) {
  const data = Buffer.from(text, "utf8");
  const headers = [["Content-Type", kind], ["Content-Length", String(data.length)], ["Cache-Control", "no-store"],
    ["X-Content-Type-Options", "nosniff"]];
  if (kind === HTML) headers.push(["Content-Security-Policy", CSP]);
  headers.push(...extra);
  return { status, headers, body: verb === "HEAD" ? Buffer.alloc(0) : data };
}

function redirect(status, location, cookie = "") {
  const headers = [["Location", location], ["Content-Length", "0"], ["Cache-Control", "no-store"]];
  if (cookie) headers.push(["Set-Cookie", cookie]);
  return { status, headers, body: Buffer.alloc(0) };
}

function notAllowed(allow, verb) {
  const data = Buffer.from("Method not allowed\n");
  return { status: 405, headers: [["Content-Type", "text/plain; charset=utf-8"], ["Content-Length", String(data.length)],
    ["Allow", allow], ["Cache-Control", "no-store"]], body: verb === "HEAD" ? Buffer.alloc(0) : data };
}

const pad2 = (n) => String(n).padStart(2, "0");

/** The listing, as nginx's autoindex writes one: the files dated the night
 * before `now`, from 02:30 UTC, and their sizes. */
function backupIndex(now, domain) {
  const day = Math.max(Math.floor(now / 86400) - 1, 0);
  const rows = BACKUP_FILES.map(([name, , template], i) => {
    const size = withCallbacks(template, domain).replace(SLOT, "0".repeat(44)).length;   // credentials: 44 digits
    const t = new Date((day * 86400 + 9000 + 60 * i) * 1000);
    const date = `${pad2(t.getUTCDate())}-${MONTHS[t.getUTCMonth()]}-${t.getUTCFullYear()} ` +
      `${pad2(t.getUTCHours())}:${pad2(t.getUTCMinutes())}`;
    return `<a href="${name}">${name}</a>${" ".repeat(51 - name.length)}${date} ${String(size).padStart(19)}\n`;
  });
  return "<html>\n<head><title>Index of /backup/</title></head>\n<body>\n<h1>Index of /backup/</h1><hr><pre>" +
    '<a href="../">../</a>\n' + rows.join("") + "</pre><hr></body>\n</html>\n";
}

/** {status, headers, body} for `method` on a decoy surface: `rel` is the
 * normalised path below the surface's own (SURFACE_PATHS), `signedIn` whether
 * the request presents a credential the shield planted, `token(n)` the n-th
 * credential to show, `now` dates the backup listing, and `callbackDomain` (as
 * callbackDomain() returns it) is where the configs name hosts, "" for none. */
function surfaceReply(surface, method, rel, signedIn, token, now, callbackDomain = "") {
  const verb = String(method).toUpperCase();
  if (surface === "admin") {
    if (rel === "/login") {
      if (verb !== "GET" && verb !== "HEAD" && verb !== "POST") return notAllowed("GET, HEAD, POST", verb);
      if (signedIn) {                        // in already, or signing in with a planted credential
        return redirect(303, "/admin/",
          verb === "POST" ? `${SURFACE_COOKIE}=${token(0)}; Path=/admin; HttpOnly; SameSite=Lax` : "");
      }
      const page = ADMIN_LOGIN.replace("@ERROR@", verb === "POST" ? ADMIN_ERROR : "");
      return answer(200, HTML, fillSlots(page, token), verb);
    }
    if (rel === "/logout") {
      return redirect(303, "/admin/login", `${SURFACE_COOKIE}=; Path=/admin; Max-Age=0; HttpOnly; SameSite=Lax`);
    }
    if (!signedIn) return redirect(303, "/admin/login");
    if (verb === "POST") return redirect(303, "/admin/");     // adding a user, rotating the keys: taken, and logged
    if (verb !== "GET" && verb !== "HEAD") return notAllowed("GET, HEAD, POST", verb);
    if (rel === "" || rel === "/") return answer(200, HTML, fillSlots(ADMIN_HOME, token), verb);
    return answer(404, HTML, ADMIN_MISSING, verb);
  }
  if (surface === "api") {
    if (rel === "/status") {
      if (verb !== "GET" && verb !== "HEAD") return notAllowed("GET, HEAD", verb);
      return answer(200, JSON_TYPE, API_STATUS, verb);
    }
    if (rel === "/auth/token") {
      if (verb !== "POST") return notAllowed("POST", verb);
      if (!signedIn) return answer(401, JSON_TYPE, API_UNAUTHORIZED, verb, [["WWW-Authenticate", "Bearer"]]);
      return answer(200, JSON_TYPE, fillSlots(API_TOKEN, token), verb);
    }
    const doc = API_DOCS.get(rel);
    if (doc === undefined) return answer(404, JSON_TYPE, API_MISSING, verb);
    if (verb !== "GET" && verb !== "HEAD") return notAllowed("GET, HEAD", verb);
    if (!signedIn) return answer(401, JSON_TYPE, API_UNAUTHORIZED, verb, [["WWW-Authenticate", "Bearer"]]);
    return answer(200, doc[0], fillSlots(withCallbacks(doc[1], callbackDomain), token), verb);
  }
  if (verb !== "GET" && verb !== "HEAD") return notAllowed("GET, HEAD", verb);
  if (rel === "") return redirect(301, "/backup/");
  if (rel === "/") return answer(200, HTML, backupIndex(now, callbackDomain), verb);
  for (const [name, kind, template] of BACKUP_FILES) {
    if (rel === `/${name}`) return answer(200, kind, fillSlots(withCallbacks(template, callbackDomain), token), verb);
  }
  return answer(404, HTML, NGINX_404, verb);
}

module.exports = {
  makeCanaries, robotsTxtBlock, htmlTrap, jsTrap, makeDebugBuild, debugBuildHtml, debugBuildJs, makeHoneytokens,
  honeytokenJs, honeytokenHtml, LURE_PLACES, LURE_NAME, makeLures, lureTokens, lureHtml, lureJs, lureRobots, lureConfig,
  GIT_DECOY_PLACES, makeGitDecoy, gitDecoyReply,
  TRIPWIRE_PLACES, TRIPWIRE_CANDIDATES, tripwireToken, readTripwire, tripwireField, tripwireOpenapi, tripwireOpenapiReply,
  mcpReply, headerMask, headerSample, siteHeaders, dress, SURFACES, SURFACE_PATHS, SURFACE_COOKIE, surfaceReply, callbackDomain,
};
