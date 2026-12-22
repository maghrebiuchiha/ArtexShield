"use strict";
// Settings, with the defaults and checks of the Python reference's Config.
// Names are camelCase here (throttleScore for throttle_score); SPEC.md has
// what each one means.
const ip = require("./ip");
const py = require("./py");
const { hosts, prefixes } = require("./util");
const { GIT_DECOY_PLACES, LURE_NAME, SURFACES, callbackDomain, lureTokens, makeLures } = require("./decoys");

const DEFAULTS = {
  mode: "monitor",
  throttleScore: 50,
  blockScore: 100,
  halfLife: 600,
  blockTtl: 3600,
  maxBlockTtl: 86400,
  retryAfter: 120,
  ignoredThrottlePoints: 5,
  trustedProxies: [],
  allowCidrs: [],
  exemptPaths: [],
  engagements: [],
  canaryPaths: [],
  debugBuildPaths: [],
  // Archive-only tripwires, off unless listed: paths a web archive captured
  // and your site no longer has or links to. Only someone reading the
  // archive's list of your URLs knows them, so a request for one is a hard
  // signal (decoy:archive-url, 100).
  archivePaths: [],
  enum404Threshold: 15,
  enumWindow: 60,
  rateLimit: 240,
  rateWindow: 60,
  // Requests the site's own scripts make (Sec-Fetch-Site: same-origin, Mode
  // cors or same-origin, Dest empty), counted apart against this many per
  // rateWindow and left out of the cadence sensor. 0 counts them with the rest.
  scriptRateLimit: 960,
  cadenceSamples: 30,
  cadenceMinMean: 0.15,
  cadenceMaxMean: 2.0,
  cadenceMaxCv: 0.35,
  tlsHeader: null,
  tlsDenylist: [],
  maxTracks: 50000,
  softCap: null,
  enumIgnorePrefixes: [],
  enumIgnoreExtensions: ["js", "mjs", "css", "map", "png", "jpg", "jpeg", "gif", "svg", "webp", "avif", "ico", "woff",
    "woff2", "ttf", "otf", "eot", "mp3", "mp4", "webm"],
  scoreInduced: false,
  // Induced requests answered 404 or refused, per inducedWindow, for each
  // address: those the site's own pages embed and the rest apart; 20 times as
  // many in all. Past either, its induced requests of that kind are refused.
  // Never scored. 0 is off.
  inducedBudget: 60,
  inducedWindow: 600,
  // Events that can come with every request (score, throttle, blocked in
  // monitor mode, refuse, decoy): at most this many per address per halfLife;
  // the first after a window carries "held". 0 is no limit.
  eventBudget: 100,
  maxBlocks: 100000,
  strikeMemory: 7 * 86400,
  maxStrikeMemory: 100000,
  v6EscalateAfter: 0,
  slowEnumBudget: 60,
  slowEnumWindow: 3600,
  slowEnumPoints: 10,
  wordlistThreshold: 8,
  wordlistWindow: 600,
  methodMatrixThreshold: 4,
  methodMatrixWindow: 300,
  paramGuessThreshold: 12,
  paramGuessWindow: 600,
  openingProbeWindow: 10,
  clientCheck: false,
  clientCheckSecret: null,
  clientCheckPath: "/_artex/check",
  clientCheckCookie: "artex_check",
  clientCheckApiPrefixes: ["/api"],
  clientCheckGrace: 30,
  clientCheckTtl: 86400,
  clientCheckPoints: 20,
  honeytokens: [],
  honeytokenBodyLimit: 65536,
  // Body inspection, off by default: attack payloads in form, multipart and
  // JSON bodies, matched as those in the URL are, in the first inspectBodyLimit
  // bytes. The body is read as the app would read it first: IBM037, IBM500 and
  // UTF-16 decoded, JSON escapes undone, repeated fields joined; the contents
  // of uploaded files are not looked at. The first kind of payload in a body
  // scores 50 (body:sqli, body:xss, ...) and any other 0, so one body never
  // blocks on its own; body:field=<name> says where it was. Where people write
  // code or HTML on purpose, list the path in bodyExemptPaths or the field in
  // bodyExemptFields: the whole name, or any part between dots and brackets,
  // and any key above it in JSON. Every byte is matched on Node's one thread:
  // keep the limit small.
  inspectBody: false,
  inspectBodyLimit: 16384,
  bodyExemptPaths: [],
  bodyExemptFields: [],
  // Encoding disguises, off by default: two hard signals, 60 points each. A
  // form (application/x-www-form-urlencoded or multipart/form-data) whose
  // Content-Type declares the charset IBM037, IBM500 or UTF-16
  // (encoding:form-ibm037, -ibm500, -utf-16): no browser sends one. And one
  // request sent in three different encodings by one client within ten minutes
  // (encoding:variants), told by what its body says: the charset, quoted or
  // added Content-Type parameters, letters written as JSON escapes, odd
  // multipart headers. The first 16 KB of a body are read for it. A site that
  // does take such forms lists where in encodingIgnorePrefixes: neither counts
  // there.
  encodingProbes: false,
  encodingIgnorePrefixes: [],
  // Race bursts, off unless set: how many times a client may send one and the
  // same POST, PUT, PATCH or DELETE within a fifth of a second before it counts
  // as an attempt to win a race (behavior:race-burst, 40, hard). The same means
  // everything is: path, query, headers (cookies too) and body; one whose body
  // is not seen whole, or is 16 KB or longer, never counts. From 8 to 32:
  // people clicking, clients trying again and uploads in parallel stay well
  // below that; 10 is a reasonable setting. One burst stops no one by itself,
  // and what a page of the site says it sent is soft evidence only. This sees a
  // race; it does not prevent one: that takes idempotency keys and locking in
  // the app. Where many identical requests at once are normal, list the path in
  // raceIgnorePrefixes.
  raceThreshold: 0,
  raceIgnorePrefixes: [],
  // Smuggling probes, off by default: requests that the server refused because
  // two servers could read where they end in two ways (Content-Length beside
  // Transfer-Encoding, two lengths, a disguised header name). Node answers them
  // itself: server.on("clientError", clientError(shield)) tells the shield. The
  // first kind from a client is a soft signal, 20, however often it comes: a
  // broken client is always broken the same way. Each other kind within ten
  // minutes of it is hard, 60. Nothing changes in what is refused.
  framingProbes: false,
  // Sweeps of AI endpoints, off unless set: a client told 404 for this many
  // different paths of an AI surface (patterns.json's ai_paths, from ARTEX's
  // traffic/ai_surface.go) within ten minutes scores 60, a hard signal, when
  // they are of at least two of its kinds (an LLM API, RAG, an MCP server) and
  // at least two of them mean nothing else. From 3 to 16; 5 is a reasonable
  // setting. An LLM or MCP client set up with your address by mistake asks for
  // one kind; dead links to /documents or /collections are of no kind for sure.
  // Paths the app serves never count, nor those under enumIgnorePrefixes; those
  // of the decoy MCP server do.
  aiReconThreshold: 0,
  // Lure credentials with provenance (makeLures, lureTokens): each planted
  // value and the place it was planted. They are honeytokens too; a request
  // presenting one also gets `lure:<place>` among its hits.
  lureTokens: {},
  // Serialized and bytecode artifact probes, off unless true. A 404 for a
  // pickle, a joblib bundle or a compiled module under __pycache__/ (*.pkl,
  // *.pickle, *.joblib, __pycache__/*.pyc) scores 60, and a 404 for a listing
  // of /backup/, /debug/ or /static/models/ (or of a directory below one)
  // scores 40, both hard. A site that really serves such files lists where in
  // artifactIgnorePrefixes: 404s there never count.
  artifactProbes: false,
  artifactIgnorePrefixes: [],
  // git-dumper and the like: two of /.git/ (git-dumper's listing check),
  // /.git/HEAD, /.git/config, /.git/index and anything under /.git/objects/
  // within this many seconds score 100, a hard signal, on the second request.
  // 0 is off; 3600 is a reasonable setting.
  gitDumperWindow: 0,
  // An inert decoy .git/ (makeGitDecoy), off unless set: requests for /.git and
  // under it are answered from a fake repository derived from this secret,
  // whatever the decision (Decision.decoy, Shield#decoyReply). Its lures join
  // lureTokens as git-config, git-repo and git-history.
  gitDecoySecret: null,
  // The hidden-field tripwire (Shield#tripwireField), off unless set: a secret
  // of 16 bytes or more. Each client is given tokens of its own, plain text
  // sealed with it, in a hidden form field a browser never sends and in a fake
  // openapi.json. A request carrying one anywhere (a header, a cookie, the
  // query, the path or the body) is blocked on the spot, and its event says
  // where the token was planted (tripwire:form or tripwire:openapi) and, when
  // it was given to another client, which one (tripwire:issued-to=<address>).
  // Bodies are read up to honeytokenBodyLimit bytes.
  tripwireSecret: null,
  // Paths where the shield answers with the fake openapi.json itself, never
  // the app: ones the site does not serve, such as /openapi.json or
  // /api/v2/swagger.json. Needs tripwireSecret.
  tripwireOpenapiPaths: [],
  // Paths where the shield answers as a small MCP server, never the app: ones
  // the site does not serve, such as /mcp. Fixed JSON: it runs no tool and opens
  // no file. The one file it shows holds a service key, the asking client's own
  // tripwire token, so whoever uses it is blocked (tripwire:mcp). Needs
  // tripwireSecret; given to and kept from the same clients as the fake
  // openapi.json.
  tripwireMcpPaths: [],
  // Cloud-credential misuse, off unless true: for a site that is no cloud
  // service. A request whose Authorization holds an AWS signature
  // (AWS4-HMAC-SHA256, AWS4-ECDSA-P256-SHA256, or the older "AWS <key
  // id>:<signature>"), that carries an X-Amz-* header, or whose Host names an
  // S3 endpoint (s3.<domain> or <bucket>.s3.<domain>) scores 60, a hard
  // signal, once however many of these it shows. AWS's own X-Amz-Cf-*,
  // X-Amz-Sns-* and X-Amz-Firehose-* never count. A site that does take such
  // requests says where: cloudIgnorePrefixes (paths, and what is under them)
  // and cloudIgnoreHosts (host names, and the names under them).
  cloudProbes: false,
  cloudIgnorePrefixes: [],
  cloudIgnoreHosts: [],
  // Decoy surfaces (Shield#decoyReply), off unless listed: "admin" (a staff
  // sign-in at /admin/login and a console behind it), "api" (the internal API
  // at /api/internal that the fake openapi.json describes) and "backup" (a
  // listing at /backup/ and the files in it). Only clients the shield is
  // stopping see them, and only in enforce mode: a request there that would
  // be answered 403 or 429 gets the surface's answer instead, so a client that
  // was caught goes on exploring a fake site while everyone else reaches
  // yours. They hold plain HTML, JSON, CSV and text, seeded with tripwire
  // tokens made for that client. A credential the shield planted signs in to
  // the console and opens the API, and each request a stopped client makes on
  // a surface is logged, with what it sent once it is signed in. Needs
  // tripwireSecret.
  decoySurfaces: [],
  // Callback names, off unless set: a domain of yours where nothing real
  // lives, such as cb.example.com. The fake openapi.json and the configs among
  // the decoy surfaces then name hosts under it, <token>.<domain>, each a
  // tripwire token of the client they were made for; the receiver
  // (artex-shield callbacks, in the Python package) or the domain's DNS query
  // log links whoever reaches one back to that client. Letters are lower-cased
  // and trailing dots dropped. Needs tripwireSecret.
  callbackDomain: "",
  // Decoys that look like the site, off by default. ARTEX calls an answer a trap
  // when its path was only seen where a browser shows nothing and it lacks the
  // headers the site's other answers carry (traffic/deception.go). With this
  // on, every decoy the shield answers carries them (patterns.json's
  // site_headers, and cookies), learned from what the middleware sees the app
  // answer: 16 answers, then again an hour later. Request ids, nonces and
  // cookie values are never copied: a decoy gets new ones of the same shape,
  // and its cookies are for its own path alone, so they never reach the app.
  // The decoy surfaces set none of the site's.
  decoyHeaders: false,
  // Campaign linking, off unless set: a number of seconds. A tripwire token
  // given to one client that comes back from another address within this long
  // of being given puts both in one campaign, and every address in it is
  // blocked, as long as the one that presented it. Campaigns merge when an
  // address in one presents a token of an address in another; the older one
  // keeps its name, c-<the address whose token first linked it>. Up to 64
  // addresses a campaign; one is kept until this long after its last link.
  // Allowlisted addresses are never linked, nor is a request a page induced.
  // Needs tripwireSecret; 86400 is a reasonable setting.
  campaignWindow: 0,
  // Sequence linking, off unless set: a number of seconds. Each client's
  // sequence is the paths it was told do not exist, in order (those the
  // enumeration sensor counts), and, while it is blocked in enforce mode,
  // those it asks for. When an address is blocked, the runs of sequenceLength
  // paths in a row in its sequence are kept for this long, and so is each run
  // its sequence ends with as it goes on while blocked. Another address told
  // that sequenceLength paths, one after another, do not exist, in the same
  // order as one kept, is carrying on where the blocked one left off: it is
  // blocked (sequence:continues=<the other>), and both join one campaign.
  // Pages the site serves are never in anyone's sequence, so visitors browsing
  // the same pages, in whatever order, are never linked. 3600 is a reasonable
  // setting. Needs no tripwireSecret.
  sequenceWindow: 0,
  // How many missing paths in a row must match, from 3 to 32: more is stricter.
  sequenceLength: 6,
  // A tamper-evident event log, off unless set: each event also carries chain
  // (this process's chain, 16 hex digits), seq (its place in it) and prev (the
  // SHA-256 of the event line before it, all zeros for the first), so changing,
  // adding or taking out a line breaks the chain from there. `artex-shield
  // verify-log` (the Python package) checks it. With eventChainSecret, prev is
  // an HMAC-SHA256 under that secret instead, which only its holder can make or
  // check. Each process has a chain of its own.
  eventChain: false,
  eventChainSecret: "",
  // Wiring, not behaviour.
  logger: console,          // anything with .warn(line); null for silence
  onEvent: null,            // called with each event object
};

/** Seconds since the epoch from a Date, an ISO string with a zone, or a number of seconds. */
function seconds(value, what) {
  if (value instanceof Date) return value.getTime() / 1000;
  if (typeof value === "number" && Number.isFinite(value)) return value;
  if (typeof value === "string" && /(?:Z|[+-]\d\d:?\d\d)$/i.test(value.trim()) && !Number.isNaN(Date.parse(value))) {
    return Date.parse(value) / 1000;
  }
  throw new Error(`engagement ${what} must be a Date, Unix seconds, or an ISO time with a timezone`);
}

function list(value, name) {
  if (value == null) return [];
  if (typeof value === "string") throw new Error(`${name} must be a list, not one string`);
  return Array.from(value);
}

/** A complete, checked config from `options`. Throws on anything the
 * reference refuses, and on names it does not know. */
function makeConfig(options = {}) {
  const unknown = Object.keys(options).filter((k) => !(k in DEFAULTS));
  if (unknown.length) throw new Error(`unknown settings: ${unknown.join(", ")}`);
  const c = { ...DEFAULTS, ...options };
  if (c.mode !== "monitor" && c.mode !== "enforce") throw new Error("mode must be 'monitor' or 'enforce'");
  for (const [name, least] of [["rateLimit", 1], ["cadenceSamples", 2], ["enum404Threshold", 1], ["maxTracks", 1],
    ["maxBlocks", 1], ["maxStrikeMemory", 1], ["v6EscalateAfter", 0], ["slowEnumBudget", 0], ["inducedBudget", 0],
    ["scriptRateLimit", 0], ["eventBudget", 0],
    ["wordlistThreshold", 0], ["methodMatrixThreshold", 0], ["paramGuessThreshold", 0]]) {
    if (!(c[name] >= least)) throw new Error(`${name} must be at least ${least}`);
  }
  if (c.v6EscalateAfter === 1) throw new Error("v6EscalateAfter must be 0 (off) or at least 2");
  if (c.methodMatrixThreshold === 1) throw new Error("methodMatrixThreshold must be 0 (off) or at least 2");
  if (c.paramGuessThreshold === 1 || c.paramGuessThreshold > 64) {
    throw new Error("paramGuessThreshold must be 0 (off) or from 2 to 64");
  }
  if (!(c.openingProbeWindow >= 0)) throw new Error("openingProbeWindow must be 0 (off) or positive");
  if (!(c.gitDumperWindow >= 0)) throw new Error("gitDumperWindow must be 0 (off) or positive");
  if (!(c.campaignWindow >= 0)) throw new Error("campaignWindow must be 0 (off) or positive");
  if (!(c.sequenceWindow >= 0)) throw new Error("sequenceWindow must be 0 (off) or positive");
  if (!(c.sequenceLength >= 3 && c.sequenceLength <= 32)) throw new Error("sequenceLength must be from 3 to 32");
  if (!(c.strikeMemory >= 0)) throw new Error("strikeMemory must be 0 or more");
  for (const name of ["halfLife", "rateWindow", "enumWindow", "slowEnumWindow", "blockTtl", "wordlistWindow",
    "methodMatrixWindow", "paramGuessWindow", "inducedWindow"]) {
    if (!(c[name] > 0)) throw new Error(`${name} must be positive`);
  }
  c.exemptPaths = prefixes(c.exemptPaths, "exemptPaths");
  prefixes(list(c.archivePaths, "archivePaths"), "archivePaths");      // checked as paths; matched as they are
  c.enumIgnorePrefixes = prefixes(c.enumIgnorePrefixes, "enumIgnorePrefixes");
  c.artifactIgnorePrefixes = prefixes(c.artifactIgnorePrefixes, "artifactIgnorePrefixes");
  c.cloudIgnorePrefixes = prefixes(c.cloudIgnorePrefixes, "cloudIgnorePrefixes");
  c.encodingIgnorePrefixes = prefixes(c.encodingIgnorePrefixes, "encodingIgnorePrefixes");
  c.raceIgnorePrefixes = prefixes(c.raceIgnorePrefixes, "raceIgnorePrefixes");
  if (c.raceThreshold !== 0 && !(c.raceThreshold >= 8 && c.raceThreshold <= 32)) {
    throw new Error("raceThreshold must be 0 (off) or from 8 to 32: fewer can be a person clicking or a client trying again");
  }
  c.cloudIgnoreHosts = hosts(c.cloudIgnoreHosts, "cloudIgnoreHosts");
  if (typeof c.honeytokens === "string") {
    throw new Error("honeytokens must be a list of values (or makeHoneytokens(...)), not one string");
  }
  c.lureTokens = lureMap(c.lureTokens);
  if (c.gitDecoySecret != null && typeof c.gitDecoySecret !== "string") throw new Error("gitDecoySecret must be a string");
  if (c.gitDecoySecret) {                  // the decoy repository's lures, unless the same value is given
    for (const [token, place] of Object.entries(lureTokens(makeLures(c.gitDecoySecret, GIT_DECOY_PLACES)))) {
      if (!c.lureTokens.has(token)) c.lureTokens.set(token, place);
    }
  }
  if (c.tripwireSecret != null && typeof c.tripwireSecret !== "string") throw new Error("tripwireSecret must be a string");
  if (c.tripwireSecret && Buffer.byteLength(c.tripwireSecret, "utf8") < 16) {
    throw new Error("tripwireSecret must be at least 16 bytes: tokens sealed with a short one could be forged");
  }
  c.tripwireOpenapiPaths = prefixes(c.tripwireOpenapiPaths, "tripwireOpenapiPaths");
  if (c.tripwireOpenapiPaths.length && !c.tripwireSecret) throw new Error("tripwireOpenapiPaths needs tripwireSecret");
  c.tripwireMcpPaths = prefixes(c.tripwireMcpPaths, "tripwireMcpPaths");
  if (c.tripwireMcpPaths.length && !c.tripwireSecret) throw new Error("tripwireMcpPaths needs tripwireSecret");
  if (c.aiReconThreshold !== 0 && !(c.aiReconThreshold >= 3 && c.aiReconThreshold <= 16)) {
    throw new Error("aiReconThreshold must be 0 (off) or from 3 to 16: fewer can be a client set up with the wrong " +
      "address");
  }
  if (typeof c.decoySurfaces === "string") {
    throw new Error("decoySurfaces must be a list of names (admin, api, backup), not one string");
  }
  c.decoySurfaces = Array.from(c.decoySurfaces || []);
  for (const name of c.decoySurfaces) {
    if (!SURFACES.includes(name)) {
      throw new Error(`decoySurfaces: ${JSON.stringify(name)} is not one of ${SURFACES.join(", ")}`);
    }
  }
  if (c.decoySurfaces.length && !c.tripwireSecret) {
    throw new Error("decoySurfaces needs tripwireSecret: the credentials they hand out are tripwire tokens");
  }
  c.callbackDomain = callbackDomain(c.callbackDomain);
  if (c.callbackDomain && !c.tripwireSecret) {
    throw new Error("callbackDomain needs tripwireSecret: the names it makes hold tripwire tokens");
  }
  if (c.campaignWindow && !c.tripwireSecret) {
    throw new Error("campaignWindow needs tripwireSecret: campaigns are linked by tripwire tokens");
  }
  if (c.eventChainSecret && !c.eventChain) throw new Error("eventChainSecret needs eventChain");
  c.honeytokens = [...new Set(Array.from(c.honeytokens || [], String).concat([...c.lureTokens.keys()]))];
  for (const token of c.honeytokens) {
    if (py.cpLength(token) < 12 || py.hasSpace(token)) {
      throw new Error(`honeytoken ${token.slice(0, 4)}... must be at least 12 characters with no whitespace: ` +
        "anything shorter could turn up in ordinary requests");
    }
  }
  if (!(c.honeytokenBodyLimit >= 0)) throw new Error("honeytokenBodyLimit must not be negative");
  if (!(c.inspectBodyLimit >= 1)) throw new Error("inspectBodyLimit must be at least 1");
  c.bodyExemptPaths = prefixes(c.bodyExemptPaths, "bodyExemptPaths");
  c.bodyExemptFields = list(c.bodyExemptFields, "bodyExemptFields");
  for (const name of c.bodyExemptFields) {
    if (typeof name !== "string" || !name.trim()) throw new Error("bodyExemptFields: each must be a field's name");
  }
  c.clientCheckApiPrefixes = prefixes(c.clientCheckApiPrefixes, "clientCheckApiPrefixes");
  prefixes([c.clientCheckPath], "clientCheckPath");
  if (typeof c.clientCheckCookie !== "string" || !/^[A-Za-z0-9_-]{1,64}$/.test(c.clientCheckCookie)) {
    throw new Error("clientCheckCookie must be 1 to 64 letters, digits, - or _");
  }
  for (const name of ["clientCheckTtl", "clientCheckPoints"]) {
    if (!(c[name] > 0)) throw new Error(`${name} must be positive`);
  }
  if (!(c.clientCheckGrace >= 0)) throw new Error("clientCheckGrace must not be negative");
  if (!(c.throttleScore > 0 && c.throttleScore <= c.blockScore)) throw new Error("need 0 < throttleScore <= blockScore");
  if (c.softCap == null) c.softCap = 0.8 * c.throttleScore;
  if (!(c.softCap >= 0 && c.softCap < c.throttleScore)) throw new Error("need 0 <= softCap < throttleScore");
  c.trustedProxies = list(c.trustedProxies, "trustedProxies");
  c.allowCidrs = list(c.allowCidrs, "allowCidrs");
  c.canaryPaths = list(c.canaryPaths, "canaryPaths");
  c.debugBuildPaths = list(c.debugBuildPaths, "debugBuildPaths");
  c.tlsDenylist = list(c.tlsDenylist, "tlsDenylist");
  c.enumIgnoreExtensions = list(c.enumIgnoreExtensions, "enumIgnoreExtensions");
  c.engagements = list(c.engagements, "engagements").map((e) => {
    if (!e || typeof e.reference !== "string" || !e.cidrs) throw new Error("an engagement needs reference, cidrs, start and end");
    return { reference: e.reference, cidrs: list(e.cidrs, "cidrs"), start: seconds(e.start, "start"), end: seconds(e.end, "end") };
  });
  return Object.freeze(c);
}

/** lureTokens as a Map of token to place: an object or a Map, nothing else. */
function lureMap(value) {
  const plain = value && typeof value === "object" && !Array.isArray(value) &&
    [Object.prototype, null].includes(Object.getPrototypeOf(value));
  if (!(value instanceof Map) && !plain) {
    throw new Error("lureTokens must map each planted value to its place (lureTokens(makeLures(...)))");
  }
  const out = new Map();
  for (const [token, place] of value instanceof Map ? value : Object.entries(value)) {
    if (typeof place !== "string" || !LURE_NAME.test(place)) {
      throw new Error(`lure place ${JSON.stringify(place)}: lower-case letters, digits and hyphens, up to 32`);
    }
    out.set(String(token), place);
  }
  return out;
}

/** Networks from CIDR text; throws on anything that is not one. */
function nets(cidrs) {
  return cidrs.map((c) => ip.network(c));
}

module.exports = { DEFAULTS, makeConfig, nets };
