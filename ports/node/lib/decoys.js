"use strict";
// Decoy kit: canary paths and credential honeytokens, derived from a secret
// you keep exactly as the Python reference derives them (SPEC.md).
const crypto = require("crypto");
const py = require("./py");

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

module.exports = {
  makeCanaries, robotsTxtBlock, htmlTrap, jsTrap, makeDebugBuild, debugBuildHtml, debugBuildJs, makeHoneytokens,
  honeytokenJs, honeytokenHtml, LURE_PLACES, LURE_NAME, makeLures, lureTokens, lureHtml, lureJs, lureRobots, lureConfig,
};
