"use strict";
// The Node shield against spec/vectors.json: every case the Python reference
// passes, replayed as spec/SPEC.md says a runner must.
const test = require("node:test");
const assert = require("node:assert");
const fs = require("fs");
const path = require("path");
const {
  Shield, makeConfig, makeCanaries, makeHoneytokens, clientCheckScript, makeDebugBuild, debugBuildHtml, debugBuildJs,
  robotsTxtBlock, makeLures, lureTokens, lureHtml, lureJs, lureRobots, lureConfig, makeGitDecoy, tripwireToken,
  readTripwire, tripwireField, tripwireOpenapi, callbackDomain, chainLink,
} = require("../lib");
const ip = require("../lib/ip");
const { framingKind } = require("../lib/framing");
const { dress, headerMask, headerSample, mcpReply, siteHeaders } = require("../lib/decoys");

const SPEC = process.env.ARTEX_SPEC || path.join(__dirname, "..", "..", "..", "spec");     // ARTEX_SPEC: another spec/ directory
const data = JSON.parse(fs.readFileSync(path.join(SPEC, "vectors.json"), "utf8"));
const TOLERANCE = 1e-6;

/** snake_case vector settings to the camelCase this port takes. */
function options(spec, t0) {
  const out = { logger: null };
  for (const [k, v] of Object.entries(spec || {})) {
    const name = k.replace(/_([a-z0-9])/g, (_, c) => c.toUpperCase());
    out[name] = name === "engagements"
      ? v.map((e) => ({ reference: e.reference, cidrs: e.cidrs, start: t0 + e.start, end: t0 + e.end }))
      : v;
  }
  return out;
}

function body(r) {
  if ("body_base64" in r) return Buffer.from(r.body_base64, "base64");
  return "body" in r ? Buffer.from(r.body, "utf8") : null;
}

function fill(template, i) {
  if (typeof template === "string") return template.split("{i}").join(String(i));
  if (Array.isArray(template)) return template.map((v) => fill(v, i));
  if (template && typeof template === "object") {
    return Object.fromEntries(Object.entries(template).map(([k, v]) => [k, fill(v, i)]));
  }
  return template;
}

class Runner {
  constructor(c, t0) {
    this.case = c;
    this.t0 = t0;
    this.failures = [];
    this.now = t0;
    this.shield = new Shield(options(c.config, t0), () => this.now);
    this.shield.seed = () => Buffer.alloc(16);          // what decoyHeaders draws new values from
  }

  fail(where, message) {
    this.failures.push(`${this.case.id} step ${where}: ${message}`);
  }

  compare(where, got, want, full, method = "GET") {
    const hits = [...got.hits].sort();
    if (got.action !== want.action) this.fail(where, `action ${got.action}, expected ${want.action} (hits ${hits})`);
    if (JSON.stringify(hits) !== JSON.stringify(want.hits)) this.fail(where, `hits ${JSON.stringify(hits)}, expected ${JSON.stringify(want.hits)}`);
    if (full && Math.abs(got.score - want.score) > TOLERANCE) this.fail(where, `score ${got.score}, expected ${want.score}`);
    if (full && "retry_after" in want && got.retryAfter !== want.retry_after) {
      this.fail(where, `retry_after ${got.retryAfter}, expected ${want.retry_after}`);
    }
    // The method observe() is to get: the request's own unless the file says otherwise.
    const wantMethod = "method" in want ? want.method : method.toUpperCase();
    if (full && got.method !== wantMethod) this.fail(where, `method ${got.method}, expected ${wantMethod}`);
    // Who answers: the decoy .git/, or the site.
    if (got.decoy !== (want.decoy || "")) this.fail(where, `decoy ${JSON.stringify(got.decoy)}, expected ${want.decoy || ""}`);
  }

  step(where, step, expect, full = true) {
    const s = this.shield;
    if (step.request) {
      const r = step.request;
      const d = s.check(r.ip, r.method || "GET", r.path, r.query || "", r.headers || {}, body(r));
      if (expect != null) this.compare(where, d, expect, full, r.method || "GET");
      if (expect != null && expect.reply) {             // a decoy surface's answer, byte for byte
        const a = s.decoyReply(r.method || "GET", r.path, d.ip, r.query || "", r.headers || {}, body(r));
        const got = { status: a.status, headers: a.headers, body: a.body.toString("utf8") };
        if (JSON.stringify(got) !== JSON.stringify(expect.reply)) {
          this.fail(where, `the decoy surface answered ${JSON.stringify(got).slice(0, 300)}, expected ` +
            `${JSON.stringify(expect.reply).slice(0, 300)}`);
        }
      }
    } else if (step.observe) {
      const o = step.observe;
      s.observe(o.ip, o.path, o.status, Boolean(o.induced), o.content_type || "", o.method || "");
    } else if (step.client_check) {
      const c = step.client_check;
      const r = s.clientCheckReply(c.ip, c.query, c.headers || {}, Boolean(c.secure));
      const got = { status: r.status, headers: r.headers };
      if (JSON.stringify(got) !== JSON.stringify(step.expect)) {
        this.fail(where, `client check answered ${JSON.stringify(got)}, expected ${JSON.stringify(step.expect)}`);
      }
    } else if (step.answered) {
      const a = step.answered;
      s.observeHeaders(a.ip, a.path, a.status, a.headers);
    } else if (step.malformed) {
      const m = step.malformed;
      s.malformed(m.ip, m.kind, m.method || "", m.path || "", m.user_agent || "");
    } else if ("unblock" in step) {
      const got = s.unblock(step.unblock);
      if (got !== step.expect) this.fail(where, `unblock returned ${got}, expected ${step.expect}`);
    } else if ("expect_blocklist" in step) {
      const got = Object.keys(s.blocklist()).sort();
      if (JSON.stringify(got) !== JSON.stringify(step.expect_blocklist)) {
        this.fail(where, `blocklist ${JSON.stringify(got)}, expected ${JSON.stringify(step.expect_blocklist)}`);
      }
    } else {
      this.fail(where, `unknown step ${Object.keys(step)}`);
    }
  }

  run() {
    this.case.steps.forEach((step, n) => {
      if ("repeat" in step) {
        let t = this.t0 + step.at;
        let started = false;
        let iteration = 0;
        for (const run of step.expect) {
          for (let k = 0; k < run.times; k += 1) {
            const final = k === run.times - 1;
            step.steps.forEach((template, j) => {
              if (started) t += step.dt[j];
              started = true;
              this.now = t;
              this.step(`${n} (repeat ${iteration}, part ${j})`, fill(template, step.i_from + iteration),
                (final ? run.last : run.each)[j], final);
            });
            iteration += 1;
          }
        }
        if (iteration !== step.repeat) this.fail(n, `repeat block runs ${iteration} times, declares ${step.repeat}`);
      } else {
        this.now = this.t0 + step.at;
        this.step(n, step, step.expect);
      }
    });
    return this.failures;
  }
}

test("the file is the version this runner reads", () => {
  assert.deepStrictEqual([data.version, data.t0], [2, 1800000000.0]);
  if (!process.env.ARTEX_SPEC) assert.ok(data.cases.length > 500);    // the repository's own spec, read whole
});

test("every case", () => {
  const failures = [];
  for (const c of data.cases) failures.push(...new Runner(c, data.t0).run());
  assert.deepStrictEqual(failures.slice(0, 25), [], `${failures.length} failures`);
});

test("client addresses", () => {
  for (const item of data.client_ip) {
    const s = new Shield({ trustedProxies: item.trusted_proxies, logger: null });
    assert.strictEqual(s.clientIp(item.remote, item.forwarded_for), item.expect, JSON.stringify(item));
  }
});

test("client check routes", () => {
  for (const item of data.client_check_routes) {
    const s = new Shield(options(item.config, data.t0));
    assert.strictEqual(s.clientCheckRoute(item.path), item.expect, JSON.stringify(item));
  }
});

test("configs the reference refuses are refused", () => {
  for (const item of data.config_errors) {
    assert.throws(() => makeConfig(options(item.config, data.t0)), Error, JSON.stringify(item));
  }
});

test("what the decoy MCP server answers", () => {
  assert.ok(data.mcp_replies.length > 40);
  for (const item of data.mcp_replies) {
    const got = mcpReply(item.method, Buffer.from(item.body_base64, "base64"), item.token, item.callback_domain);
    assert.deepStrictEqual([got.status, got.headers, got.body.toString("utf8")], [item.status, item.headers, item.body]);
  }
});

test("the headers decoys wear: shapes, samples, and what they become", () => {
  const { masks, samples, worn } = data.decoy_headers;
  for (const { value, mask } of masks) assert.strictEqual(headerMask(value), mask, value);
  for (const { headers, sample } of samples) assert.deepStrictEqual(headerSample(headers), sample);
  for (const w of worn) {
    assert.deepStrictEqual(siteHeaders(w.samples), w.common);
    assert.deepStrictEqual(dress(w.headers, w.common, Buffer.from(w.seed, "hex"), w.path), w.expect);
  }
});

test("the kind of ambiguity in each request head", () => {
  assert.ok(data.framing_kinds.length > 50);
  for (const { kind, head_base64: head } of data.framing_kinds) {
    const raw = Buffer.from(head, "base64");
    assert.strictEqual(framingKind(raw), kind, JSON.stringify(raw.toString("latin1")));
  }
  assert.throws(() => new Shield({ logger: null }).malformed("192.0.2.1", "clte"), /not one of/);
});

test("strikes outlive an evicted track, until strikeMemory after the block ends; unblock forgets them", () => {
  let now = 1800000000;
  const s = new Shield({ mode: "enforce", maxTracks: 2, logger: null }, () => now);
  const scanner = { "User-Agent": "sqlmap/1.8.4#stable" };
  const strike = () => {
    assert.strictEqual(s.check("192.0.2.9", "GET", "/", "", scanner).action, "block");
    return s.blocklist()["192.0.2.9"] - now;
  };
  const pushOut = () => ["198.51.100.1", "198.51.100.2", "198.51.100.3"].forEach((a) => s.check(a, "GET", "/", "", {}));
  assert.strictEqual(strike(), 3600);
  now += 2 * 86400;
  pushOut();
  assert.ok(!s.tracks.has("192.0.2.9"));
  assert.strictEqual(strike(), 7200);
  now += 7200 + 7 * 86400 + 1;
  pushOut();
  assert.strictEqual(strike(), 3600);
  now += 600;
  assert.strictEqual(s.unblock("192.0.2.9"), true);
  assert.ok(!s.strikes.has("192.0.2.9"));
  const capped = new Shield({ mode: "enforce", maxStrikeMemory: 2, logger: null }, () => now);
  for (const a of ["192.0.2.20", "192.0.2.21", "192.0.2.22"]) capped.check(a, "GET", "/", "", scanner);
  assert.deepStrictEqual([...capped.strikes.keys()], ["192.0.2.21", "192.0.2.22"]);   // the earliest went first
});

test("canary and honeytoken derivations", () => {
  for (const item of data.canaries) assert.deepStrictEqual(makeCanaries(item.secret, item.count), item.paths);
  for (const item of data.honeytokens) {
    const t = makeHoneytokens(item.secret, item.count);
    assert.deepStrictEqual([t.apiKeys, t.users, t.passwords], [item.api_keys, item.users, item.passwords]);
  }
  for (const item of data.debug_builds) {
    const p = makeDebugBuild(item.secret);
    assert.deepStrictEqual([p, robotsTxtBlock([p]), debugBuildHtml(p), debugBuildJs(p)],
      [item.path, item.robots, item.html, item.js]);
  }
  for (const item of data.lures) {
    const lures = makeLures(item.secret, item.places);
    const got = Object.fromEntries(Object.entries(lures).map(([p, l]) => [p, { api_key: l.apiKey, user: l.user,
      password: l.password }]));
    assert.deepStrictEqual([got, lureTokens(lures)], [item.lures, item.tokens]);     // key order aside: "0" comes first in JS
    if ("html" in item) {
      assert.deepStrictEqual([lureHtml(lures), lureJs(lures), lureRobots(lures), lureConfig(lures)],
        [item.html, item.js, item.robots, item.config]);
    }
  }
});

test("the decoy .git/, byte for byte, and its answers", () => {
  for (const item of data.git_decoys) {
    const decoy = makeGitDecoy(item.secret);
    const files = Object.fromEntries([...decoy.files.entries()].map(([k, v]) => [k, v.toString("base64")]));
    assert.deepStrictEqual(files, item.files, item.secret);
    assert.deepStrictEqual(lureTokens(decoy.lures), item.tokens);
  }
  const replies = data.git_decoy_replies;
  for (const [secret, key] of [[replies.secret, "replies"], [null, "replies_off"]]) {
    const s = new Shield({ gitDecoySecret: secret, logger: null });
    for (const item of replies[key]) {
      const r = s.decoyReply(item.method, item.path);
      assert.deepStrictEqual([r.status, r.headers, r.body.toString("base64")],
        [item.status, item.headers, item.body_base64], `${item.method} ${item.path}`);
    }
  }
});

test("tripwire tokens, the hidden field and the fake openapi.json", () => {
  const w = data.tripwires;
  for (const item of w.tokens) {
    assert.strictEqual(tripwireToken(item.secret, item.place, item.ip, item.when), item.token, JSON.stringify(item));
  }
  for (const item of w.reads) assert.deepStrictEqual(readTripwire(item.secret, item.token), item.expect, item.token);
  for (const item of w.fields) {
    if (item.error) assert.throws(() => tripwireField(w.token, item.name), Error, JSON.stringify(item.name));
    else assert.strictEqual(tripwireField(w.token, item.name), item.field);
  }
  assert.strictEqual(tripwireOpenapi(w.token), w.openapi);
  assert.strictEqual(tripwireOpenapi(w.token, w.openapi_callback.domain), w.openapi_callback.openapi);
  const sh = w.shield;
  const s = new Shield(options(sh.config, data.t0), () => data.t0 + sh.at);
  for (const item of sh.fields) assert.strictEqual(s.tripwireField(item.ip), item.field, item.ip);
  for (const item of sh.replies) {
    const r = s.decoyReply(item.method, item.path, item.ip);
    assert.deepStrictEqual([r.status, r.headers, r.body.toString("utf8")], [item.status, item.headers, item.body],
      JSON.stringify(item));
  }
});

test("callback domains: the name kept, or refused", () => {
  for (const item of data.callback_domains) {
    if (item.error) assert.throws(() => callbackDomain(item.given), Error, JSON.stringify(item.given));
    else assert.strictEqual(callbackDomain(item.given), item.domain, JSON.stringify(item.given));
  }
});

test("a decoy surface's event keeps what a signed-in client sent: printable ASCII, 1024 characters or bytes", () => {
  // The same request as the reference's tests/test_decoy_surfaces.py.
  const secret = "tripwire-secret-0123";
  const addr = "203.0.113.90";
  const events = [];
  let now = data.t0;
  const s = new Shield({ mode: "enforce", tripwireSecret: secret, decoySurfaces: ["admin", "api", "backup"], logger: null,
    onEvent: (e) => events.push(e) }, () => now);
  s.check(addr, "GET", "/", "", { "User-Agent": "sqlmap/1.8.4#stable" });
  now += 1;
  const d = s.check(addr, "POST", "/admin/users", "a=%00é", { "Content-Type": "application/x-www-form-urlencoded",
    Cookie: `ops_session=${tripwireToken(secret, "admin", addr, data.t0)}` },
  Buffer.concat([Buffer.from("name=\x00\x1b[31m\xff", "latin1"), Buffer.alloc(2000, "x")]));
  const e = events.at(-1);
  assert.deepStrictEqual([d.decoy, e.action, e.query, e.body], ["admin", "decoy", "a=%00.", `name=..[31m.${"x".repeat(1012)}`]);
});

/** Check that `lines` follow one another in one chain, as spec/SPEC.md "Event chain" says. */
function linked(lines, secret, id = null) {
  let prev = data.event_chain.zero;
  lines.forEach((line, k) => {
    const e = JSON.parse(line);
    assert.deepStrictEqual([e.seq, e.prev, Object.keys(e).slice(-3)], [k, prev, ["chain", "seq", "prev"]], line);
    assert.match(e.chain, /^[0-9a-f]{16}$/);
    assert.strictEqual(e.chain, id || JSON.parse(lines[0]).chain);
    prev = chainLink(line, secret);
  });
}

test("event chain: links, the reference's chain read back, and this port's own lines", () => {
  for (const item of data.event_chain.links) {
    assert.strictEqual(chainLink(item.text, item.secret), item.link, JSON.stringify(item));
  }
  const ref = data.event_chain.chain;
  linked(ref.lines, ref.secret, ref.id);
  assert.throws(() => linked(ref.lines.slice(1), ref.secret));
  assert.throws(() => linked(ref.lines, ""));
  assert.throws(() => makeConfig({ eventChainSecret: "chain-key" }), /eventChainSecret needs eventChain/);
  for (const secret of ["", "chain-key"]) {
    const lines = [];
    const seen = [];
    const s = new Shield({ mode: "enforce", eventChain: true, eventChainSecret: secret, logger: { warn: (l) => lines.push(l) },
      onEvent: (e) => seen.push(e) }, () => data.t0);
    for (const addr of ["203.0.113.60", "198.51.100.61", "2001:db8::61"]) {
      s.check(addr, "GET", "/", "", { "User-Agent": "sqlmap/1.8.4#stable \u00e9\u{1f511}" });
    }
    assert.strictEqual(lines.length, 3);
    linked(lines, secret);
    assert.deepStrictEqual(seen.map((e) => JSON.stringify(e)), lines);                 // onEvent gets them as written
  }
  const plain = [];
  new Shield({ logger: { warn: (l) => plain.push(l) } }).check("203.0.113.60", "GET", "/", "", { "User-Agent": "sqlmap" });
  assert.ok(!("chain" in JSON.parse(plain[0])));
});

test("campaign events: who linked whom, when each client was first seen and its token given", () => {
  // The same requests as the reference's tests/test_campaigns.py (Events).
  const secret = "tripwire-secret-0123";
  const [x, y] = ["203.0.113.80", "198.51.100.81"];
  const browser = { "User-Agent": "Mozilla/5.0 Chrome/131.0.0.0", Accept: "*/*", "Accept-Language": "en-US" };
  const events = [];
  let now = data.t0;
  const s = new Shield({ mode: "enforce", tripwireSecret: secret, campaignWindow: 86400, logger: null,
    onEvent: (e) => events.push(e) }, () => now);
  s.check(x, "GET", "/login", "", browser);
  now += 40;
  s.check(y, "GET", "/", "", browser);
  now += 20;
  s.check(y, "GET", "/login", "", { ...browser, "X-State": tripwireToken(secret, "form", x, data.t0 + 5) });
  assert.deepStrictEqual(events.map((e) => [e.action, e.ip, e.first, e.issued]), [
    ["block", y, "2027-01-15T08:00:40+00:00", "2027-01-15T08:00:05+00:00"],
    ["block", x, "2027-01-15T08:00:00+00:00", undefined]]);
  assert.deepStrictEqual(events[0].hits.at(-1), `campaign:c-${x}`);
  assert.deepStrictEqual([events[1].hits, events[1].method, events[1].path, events[1].ua, events[1].ref, events[1].score],
    [[`campaign:c-${x}`, `campaign:linked-by=${y}`], "-", "-", "", "-", 100]);
  now += 1;
  s.check("192.0.2.82", "GET", "/", "", { ...browser, "X-State": tripwireToken(secret, "form", "192.0.2.83", now) });
  assert.deepStrictEqual([events.at(-1).ip, "first" in events.at(-1)], ["192.0.2.83", false]);   // never seen
  assert.strictEqual(s.unblock(x), true);
  assert.deepStrictEqual(s.campaigns.get(`c-${x}`).members, [y]);
  assert.strictEqual(s.campaignOf.has(x), false);
});

test("every pattern reads the probe texts as Python does", () => {
  const S = require("../lib/signatures");
  const table = {};
  for (const [rx, , label] of S.HARD_UA) table[`hard_ua:${label}`] = rx;
  for (const [rx, , label] of S.SOFT_UA) table[`soft_ua:${label}`] = rx;
  for (const [rx, label] of S.PAYLOADS) table[`payloads:${label}`] = rx;
  for (const [rx, label] of S.OOB) table[`oob:${label}`] = rx;
  for (const name of ["assessment_ua", "browser_ua", "crawler_ua", "sensitive_paths", "missing_sensitive",
    "recon_paths", "cache_buster_name", "search_path", "serialized_artifact", "artifact_listing", "tripwire_token",
    "aws_signature", "s3_host"]) {
    table[name] = S[name.toUpperCase()];
  }
  const { texts, matches } = data.pattern_probes;
  const wrong = [];
  for (const [name, want] of Object.entries(matches)) {
    const got = texts.map((t) => (table[name].test(t) ? "1" : "0")).join("");
    for (let i = 0; i < texts.length; i += 1) {
      if (got[i] !== want[i]) wrong.push(`${name} on ${JSON.stringify(texts[i])}: ${got[i]}, Python ${want[i]}`);
    }
  }
  assert.deepStrictEqual(wrong, []);
});

test("the client check script", () => {
  assert.strictEqual(clientCheckScript("/_artex/check"), data.client_check_script.split("PATH").join('"/_artex/check"'));
});

test("the signature patterns are spec/patterns.json", () => {
  const ours = fs.readFileSync(path.join(__dirname, "..", "lib", "patterns.json"), "utf8");
  const spec = fs.readFileSync(path.join(SPEC, "patterns.json"), "utf8");
  assert.strictEqual(ours, spec, "copy spec/patterns.json to ports/node/lib/patterns.json");
});

test("addresses are read and written as Python's ipaddress does", () => {
  const cases = [["2001:db8:6:002::1", "2001:db8:6:2::/64"], ["::ffff:1.2.3.4", "1.2.3.4"], ["1.2.3.4", "1.2.3.4"],
    ["fe80::1%eth0", "fe80::/64"], ["2001:0:0:1::1", "2001:0:0:1::/64"], ["::1", "::/64"], ["01.2.3.4", "invalid"],
    ["1:2:3:4:5:6:7:8", "1:2:3:4::/64"], ["1::2:3:4:5:6:7", "1:0:2:3::/64"], ["::", "::/64"], ["1.2.3", "invalid"],
    ["1:2:3:4:5:6:1.2.3.4", "1:2:3:4::/64"], [":1:2::", "invalid"], ["1:::2", "invalid"]];
  for (const [addr, key] of cases) assert.strictEqual(ip.trackKey(addr), key, addr);
  assert.strictEqual(ip.wider("2001:db8:5:ff::/64"), "2001:db8:5::/56");
  assert.strictEqual(ip.wider("2001:db8:5::/56"), "2001:db8:5::/48");
  assert.strictEqual(ip.wider("2001:db8::/48"), null);
});

module.exports = { Runner, options, body, fill, data };
