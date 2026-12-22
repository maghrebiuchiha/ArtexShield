"use strict";
// Per-client scoring, sensors and fire control: a port of the Python
// reference's core.py, held to the same decisions by spec/vectors.json.
const crypto = require("crypto");
const cc = require("./clientCheck");
const ip = require("./ip");
const py = require("./py");
const S = require("./signatures");
const { FORM, MULTIPART, charsetName, entries, exempts, fieldLabel, headerParams, spelling } = require("./body");
const { Chain } = require("./chain");
const { makeConfig, nets } = require("./config");
const { SURFACES, SURFACE_PATHS, TRIPWIRE_CANDIDATES, dress, makeGitDecoy, gitDecoyReply, headerSample, mcpReply,
  readTripwire, siteHeaders, surfaceReply, tripwireField, tripwireOpenapi, tripwireOpenapiReply,
  tripwireToken } = require("./decoys");
const { decode, normPath, prefixes, hostUnder, under, extension, induced: isInduced, ownPage, paramNames,
  stripSqlComments, urlTexts, halfwidth } = require("./util");

const MISSING_MEMORY = 128;
const MATRIX_MEMORY = 64;          // paths per client whose methods are being watched
const PARAM_MEMORY = 16;           // paths per client whose parameter names are being counted
const PARAM_TEACH = 16;            // names a request from the site's own pages makes known
const KNOWN_MEMORY = 4096;         // parameter names known to be the site's, most recently made known kept
const KNOWN_TTL = 7 * 86400;       // how long a name stays known after a page of the site last sent it
const KNOWN_REFRESH = 86400;       // a known name's time is renewed at most once a day
// What a repository dumper fetches first under a .git/: the directory itself
// (for a listing), HEAD, config and index; anything under objects/ is 16.
const GIT_KINDS = new Map([["", 1], ["HEAD", 2], ["config", 4], ["index", 8]]);
const GIT_FIRED = 32;              // behavior:git-dumper has fired in this window
const ENCODING_BODY = 16384;       // how much of a body is read to tell what it says (encodingProbes)
const ENCODING_MEMORY = 16;        // requests with a body per client whose encodings are being told apart
const ENCODING_WINDOW = 600;       // for this long
const RACE_BODY = 16384;           // a body this long or longer is not told apart from another (raceThreshold)
const RACE_MEMORY = 8;             // requests per client whose copies are being counted
const RACE_WINDOW = 0.2;           // copies this close together arrive "at once"
const AI_MEMORY = 16;              // AI paths remembered per client (aiReconThreshold),
const AI_WINDOW = 600;             // for this long
const SITE_SAMPLES = 16;           // the site's answers its decoys' headers are learned from (decoyHeaders),
const SITE_TTL = 3600;             // and for how long
const FRAMING_WINDOW = 600;        // how long a kind of refused framing is remembered (framingProbes)
const CAMPAIGN_SIZE = 64;          // addresses one campaign holds
const SEQ_MEMORY = 32;             // paths in a client's sequence (sequenceWindow)

/** A path as a short digest: kept whole, paths a client chose would make its track hold megabytes. */
function digest(npath) {
  return crypto.createHash("md5").update(npath).digest("hex").slice(0, 16);
}

/** A tracking tag or a cache-buster: never a guess. */
function ignoredParam(name) {
  const low = name.toLowerCase();
  return S.TRACKING_PARAM_PREFIXES.some((p) => low.startsWith(p)) || S.TRACKING_PARAMS.has(low)
    || S.CACHE_BUSTER_PARAMS.has(low) || S.CACHE_BUSTER_NAME.test(name);
}

/** How many bits are set. */
function ones(n) {
  let count = 0;
  for (; n; n &= n - 1) count += 1;
  return count;
}
const BASIC = new RegExp(`^[${py.SPACE}]*basic[${py.SPACE}]+([A-Za-z0-9+/_=-]{4,8192})`, "iu");
const TRIPWIRE_ALL = new RegExp(S.TRIPWIRE_TOKEN.source, S.TRIPWIRE_TOKEN.flags + "g");   // for matchAll

class Decision {
  constructor(action, enforced, score, hits, ref, ipAddr, extra = {}) {
    this.action = action;            // "pass" | "throttle" | "block" | "refuse"
    this.enforced = enforced;        // false in monitor mode
    this.score = score;
    this.hits = hits;
    this.ref = ref;                  // incident reference shown to the client
    this.ip = ipAddr;
    this.retryAfter = extra.retryAfter || 0;
    this.friendly = Boolean(extra.friendly);
    this.induced = Boolean(extra.induced);   // a page made the browser send it; pass on to observe()
    this.method = "";                // the method, as observe() wants it: "" for a CORS preflight and for
                                     // methods outside the method matrix; pass on to observe()
    this.decoy = extra.decoy || "";  // "git", "openapi", "mcp" or a decoy surface: answer with
                                     // Shield#decoyReply(), not the app and not 403/429, and do not call observe()
  }

  /** True when the request must not reach the app. */
  get stop() {
    return this.enforced && this.action !== "pass";
  }
}

/** A queue with a length limit, dropping from the front, like deque(maxlen=n). */
class Ring {
  constructor(max) {
    this.max = max;
    this.items = [];
  }

  push(x) {
    this.items.push(x);
    if (this.items.length > this.max) this.items.shift();
  }

  get length() { return this.items.length; }
}

class Track {
  constructor(now, history, slowBudget) {
    this.first = now;               // its first request, as far as this table remembers
    this.hard = 0;
    this.softPoints = 0;
    this.updated = now;
    this.times = new Ring(history);
    this.notFound = new Ring(512);
    this.slow = new Ring(Math.max(slowBudget, 1));
    this.missing = new Map();       // missing paths already counted (digests) -> last asked for
    this.wordlistIds = [];          // ARTEX wordlist paths answered 404 (places in WORDLIST_PATHS),
    this.wordlistAt = [];           // and when each was first, oldest first
    this.matrixKeys = [];           // paths whose methods are watched (digests), oldest first,
    this.matrixAt = [];             // when each began,
    this.matrixOk = [];             // the methods answered there (bits in MATRIX_METHODS' order),
    this.matrixNo = [];             // and those turned down
    this.paramKeys = [];            // paths whose parameter names are counted (digests), oldest first,
    this.paramAt = [];              // when each began,
    this.paramNames = [];           // and the names not the site's sent there (digests)
    this.probeAt = 0;               // the page fetch that may open ARTEX's opening probe (0: none),
    this.probeSeen = 0;             // and the probe paths sent HEAD since (bits in OPENING_PROBE_PATHS' order)
    this.gitAt = 0;                 // when the first .git/ file a dumper asks for came (0: none),
    this.gitKinds = 0;              // and which kinds since (GIT_KINDS, 16 for objects/, GIT_FIRED)
    // Its requests with a body (encodingProbes), oldest first: [digest of what it says, when it was first sent,
    // its encoding then, the second one (the same as the first until there is one)].
    this.enc = null;
    // Its POSTs, PUTs, PATCHes and DELETEs of the last moment (raceThreshold), the last one sent last: [digest,
    // when its copies came].
    this.race = [];
    this.framing = new Map();       // kinds of framing refused (framingProbes), and when first
    this.ai = [];                   // AI paths it was told do not exist (aiReconThreshold): {id, at, kind, sure}
    this.soft = new Map();          // soft label -> when it last counted
    this.strikes = 0;               // blocks so far, each doubling the next one's length,
    this.strikesUntil = 0;          // counted until then: strikeMemory after the last block ends
    this.throttledUntil = 0;
    this.pageAt = null;             // first HTML page served (client check)
    this.checkedAt = null;          // last completed client check
    this.automationAt = null;       // last check that reported automation
    this.indAt = 0;                 // when this inducedWindow began (0: none),
    this.indN = [0, 0];             // induced requests in it (embedded by the site's own pages, the rest),
    this.indMiss = [0, 0];          // those answered 404 or refused for a hard signal,
    this.indLast = 0;               // and the kind of the last one, for observe()
    this.scriptAt = 0;              // when this rateWindow of the site's own scripts' requests began (0: none),
    this.scriptN = 0;               // and how many came in it
    this.evAt = 0;                  // when this half-life of its events began (0: none),
    this.evN = 0;                   // the events logged in it (eventBudget),
    this.evHeld = 0;                // and those held back
    this.seq = null;                // its sequence (sequenceWindow): missing paths, oldest first,
    this.seqAt = 0;                 // and when the last was added
  }

  get score() { return this.hard + this.softPoints; }
}

/** Header names lower-cased, in the order they came; a Map, an object or [name, value] pairs. */
function headerMap(headers) {
  const h = new Map();
  if (!headers) return h;
  const entries = headers instanceof Map || Array.isArray(headers) ? headers : Object.entries(headers);
  for (const [k, v] of entries) h.set(String(k).toLowerCase(), Array.isArray(v) ? v.join(", ") : String(v));
  return h;
}

function isoSeconds(t) {
  return new Date(Math.floor(t) * 1000).toISOString().replace(/\.\d{3}Z$/, "+00:00");
}

/** The first `limit` characters (bytes, for a body) of what a client sent,
 * each one outside printable ASCII written as ".", for an event. */
function printable(data, limit = 1024) {
  if (!data || !data.length) return "";
  const text = data instanceof Uint8Array ? Buffer.from(data.subarray(0, limit)).toString("latin1")
    : py.cpSlice(String(data), limit);
  return text.replace(/[^\x20-\x7e]/gu, ".");
}

/** What a client signed in to a decoy surface sent, for its event. */
function sent(query, body) {
  return { query: printable(query), body: printable(body) };
}

/** A request the site's own script made, as the browser says: fetch or XHR from one of its pages. */
function ownScript(h) {
  const get = (name) => py.strip(h.get(name) || "").toLowerCase();
  return get("sec-fetch-site") === "same-origin" && ["cors", "same-origin"].includes(get("sec-fetch-mode")) &&
    get("sec-fetch-dest") === "empty";
}

/** Whether the tripwire token these hits found was given to another client
 * and came in the query or the path, where a link carries it. */
function relayed(lured) {
  const labels = lured.map(([l]) => l);
  return labels.some((l) => l === "decoy:tripwire-query" || l === "decoy:tripwire-path") &&
    labels.some((l) => l.startsWith("tripwire:issued-to="));
}

class Shield {
  /** `options`: settings (see config.js). `clock`: returns Unix seconds. */
  constructor(options = {}, clock = () => Date.now() / 1000) {
    this.cfg = makeConfig(options);
    this.clock = clock;
    this.chain = this.cfg.eventChain ? new Chain(this.cfg.eventChainSecret) : null;    // the tamper-evident log
    this.tracks = new Map();
    this.history = Math.max(this.cfg.rateLimit, this.cfg.cadenceSamples);
    this.blocks = new Map();        // network -> expiry
    this.members = new Map();       // wider IPv6 prefix -> Set of blocked networks inside it
    this.wide = 0;
    this.pruned = this.clock();
    this.trusted = nets(this.cfg.trustedProxies);
    this.allowed = nets(this.cfg.allowCidrs);
    this.exempt = this.cfg.exemptPaths;
    this.enumSkip = this.cfg.enumIgnorePrefixes;
    this.enumSkipExt = new Set(this.cfg.enumIgnoreExtensions.map((e) => String(e).toLowerCase().replace(/^\.+/, "")));
    this.artifactSkip = this.cfg.artifactIgnorePrefixes;
    this.cloudSkip = this.cfg.cloudIgnorePrefixes;
    this.cloudHosts = this.cfg.cloudIgnoreHosts;
    this.canaries = new Set(this.cfg.canaryPaths.map(normPath));
    this.archive = new Set(this.cfg.archivePaths.map(normPath));
    this.bodyExempt = exempts(this.cfg.bodyExemptFields);
    // Honeytokens in the order they are looked for: lure values first, by code
    // point (UTF-8 byte order), so a request with two names the same place in
    // every port; then the rest as given.
    const lures = [...this.cfg.lureTokens.keys()].sort((a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b)));
    this.tokens = lures.concat(this.cfg.honeytokens.filter((t) => !this.cfg.lureTokens.has(t)));
    this.builds = new Set(this.cfg.debugBuildPaths.map(normPath));
    this.wordlist = new Map(S.WORDLIST_PATHS.map((p, i) => [p, i]));
    this.matrixBits = new Map(S.MATRIX_METHODS.map((m, i) => [m, 1 << i]));
    this.known = new Map();         // parameter names the site's pages send (digests) -> when
    this.strikes = new Map();       // strike counts outliving their tracks: key -> [strikes, until], earliest first
    // Campaigns (campaignWindow): id -> {id, created, linked, members}, least
    // recently linked first, and key -> its campaign's id.
    this.campaigns = new Map();
    this.campaignOf = new Map();
    this.campaignLife = Math.max(this.cfg.campaignWindow, this.cfg.sequenceWindow);
    // Runs of the sequences of blocked clients (sequenceWindow): run (its
    // paths joined by NUL) -> [key, until when], earliest first.
    this.runs = new Map();
    this.probeBits = new Map(S.OPENING_PROBE_PATHS.map((p, i) => [p, 1 << i]));
    this.tlsDeny = new Set(this.cfg.tlsDenylist.map((v) => String(v).toLowerCase()));
    this.engagements = this.cfg.engagements.map((e) => ({ ...e, nets: nets(e.cidrs) }));
    const secret = this.cfg.clientCheckSecret;
    this.checkKey = secret ? Buffer.from(String(secret), "utf8") : crypto.randomBytes(32);
    this.checkPath = prefixes([this.cfg.clientCheckPath], "clientCheckPath")[0];
    this.checkApi = this.cfg.clientCheckApiPrefixes;
    this.git = this.cfg.gitDecoySecret ? makeGitDecoy(this.cfg.gitDecoySecret) : null;
    this.tripwire = this.cfg.tripwireSecret || null;
    this.openapi = new Set(this.cfg.tripwireOpenapiPaths);
    this.mcp = new Set(this.cfg.tripwireMcpPaths);
    // decoyHeaders: what the site's answers have in common and when that was
    // learned, the answers seen since, and what new values are drawn from.
    this.site = null;
    this.siteAt = 0;
    this.siteSeen = [];
    this.seed = () => crypto.randomBytes(16);
    this.surfaces = SURFACES.filter((n) => this.cfg.decoySurfaces.includes(n)).map((n) => [n, SURFACE_PATHS[n]]);
    this.stats = { requests: 0, throttled: 0, blocked: 0, friendly: 0, unidentified: 0, refused: 0 };
    this.unidentifiedWarned = null;
  }

  // ---- client address --------------------------------------------------------------
  /** X-Forwarded-For is believed only from a trusted proxy. */
  clientIp(remoteAddr, forwardedFor = null) {
    const remote = py.strip(remoteAddr || "") || "0.0.0.0";
    if (forwardedFor && ip.inNets(remote, this.trusted)) {
      const hops = forwardedFor.split(",").map(py.strip).filter(Boolean).reverse();
      for (const hop of hops) {
        const addr = ip.hopIp(hop);
        if (addr === null) break;
        if (!ip.inNets(addr, this.trusted)) return addr;
      }
    }
    return remote;
  }

  identified(addr) {
    return ip.usable(addr) && !ip.inNets(addr, this.trusted);
  }

  // ---- before the app runs ---------------------------------------------------------
  /** Decide on one request. `headers`: object, Map or pairs. `body`: the
   * start of the request body (Buffer), read only for honeytokens. */
  check(clientIp, method, path, query = "", headers = null, body = null) {
    const h = headerMap(headers);
    let verb = String(method).toUpperCase();
    // A CORS preflight is the browser asking, not the client trying a method.
    const preflight = verb === "OPTIONS" && h.has("origin") && h.has("access-control-request-method");
    if (!this.matrixBits.has(verb) || preflight) verb = "";
    const d = this.decide(clientIp, method, path, query, h, body, verb);
    d.method = verb;
    return d;
  }

  decide(clientIp, method, path, query, h, body, verb) {
    const cfg = this.cfg;
    const now = this.clock();
    const ua = h.get("user-agent") || "";
    const key = ip.trackKey(clientIp);
    const ref = crypto.randomBytes(4).toString("hex");
    const enforce = cfg.mode === "enforce";
    const npath = normPath(path);
    const allowed = ip.inNets(clientIp, this.allowed);
    const exempt = !allowed && under(path, this.exempt);
    const induced = !cfg.scoreInduced && isInduced(h);
    const decoy = this.openapi.has(npath) ? "openapi" : this.mcp.has(npath) ? "mcp"
      : this.git !== null && (npath === "/.git" || npath.startsWith("/.git/")) ? "git" : "";
    // A decoy surface answers in enforce mode, only a client the shield is
    // stopping, and never a request some page made a browser send.
    const surface = decoy || !enforce || induced ? "" : this.surface(npath);
    const m = S.ASSESSMENT_UA.exec(ua);
    const hits = [];
    query = query || "";

    this.stats.requests += 1;
    // An allowlisted address is never scored. Nor is a request for an exempt
    // path, but a client blocked for what it did elsewhere stays blocked there too.
    if (allowed) return new Decision("pass", enforce, 0, [], ref, clientIp);
    if (exempt) {
      if (this.blocked(key, now)) return new Decision("block", enforce, cfg.blockScore, ["blocklist"], ref, clientIp);
      return new Decision("pass", enforce, 0, [], ref, clientIp);
    }
    if (!this.identified(clientIp)) {
      this.stats.unidentified += 1;
      const labels = ["config:unidentified-client"];
      if (this.unidentifiedWarned === null || now - this.unidentifiedWarned >= cfg.halfLife) {
        this.unidentifiedWarned = now;
        this.emit("unidentified", clientIp, 0, labels, method, path, ua, ref, enforce);
      }
      // The decoy .git/ is the same for everyone; the fake openapi.json and MCP
      // server hold a token for one client, and this is no one client.
      return new Decision("pass", enforce, 0, labels, ref, clientIp, { decoy: decoy === "git" ? decoy : "" });
    }
    if (m) {
      const eref = m[1] || "";
      if (this.covered(eref, clientIp, now)) {
        this.stats.friendly += 1;
        const t = this.track(key, now);
        if (this.softDue(t, "friendly", now)) {
          this.emit("friendly", clientIp, 0, [`iff:engagement=${eref}`], method, path, ua, ref, enforce, this.info(key));
        }
        return new Decision("pass", enforce, 0, [`iff:engagement=${eref}`], ref, clientIp, { friendly: true });
      }
      hits.push(["artex:unverified-assessment-label", 100, false]);
    }
    if (enforce && this.blocked(key, now)) {
      if (cfg.sequenceWindow && !induced && this.isGuess(path, npath)) {
        this.sequence(this.track(key, now), key, npath, now, true);
      }
      if (!surface) return new Decision("block", enforce, cfg.blockScore, ["blocklist"], ref, clientIp, { decoy });
      const [cornerLured, cornerWire] = this.lureHits(npath, query, h, body, key);
      return this.cornered(clientIp, key, now, method, path, query, body, ua, ref, surface, cornerLured,
        relayed(cornerLured) ? null : cornerWire);
    }

    const seen = this.scan(method, npath, query, h, ua);
    if (body && body.length && cfg.inspectBody) seen.push(...this.bodyHits(path, h.get("content-type") || "", body));
    let spelt = null;
    if (cfg.encodingProbes && !under(path, cfg.encodingIgnorePrefixes)) {
      const kind = h.get("content-type") || "";
      const [base, params] = headerParams(kind);
      // a form declaring a charset no browser sends one in; utf-16, whichever byte comes first
      const name = base === FORM || base === MULTIPART ? charsetName(params.get("charset") || "").slice(0, 6) : "";
      if (name) seen.push([`encoding:form-${name}`, 60, false]);
      if (body && body.length) spelt = spelling(kind, Buffer.from(body).subarray(0, ENCODING_BODY));
    }
    const raced = cfg.raceThreshold && !under(path, cfg.raceIgnorePrefixes)
      ? this.raceKey(method, npath, query, h, body) : null;
    if (cfg.cloudProbes) seen.push(...this.cloudHits(path, h));
    const [lured, foundWire] = this.lureHits(npath, query, h, body, key);
    seen.push(...lured);
    // A token given to another client, in the address: a link someone was given can carry it, so it says
    // nothing about who followed the link. That one request is refused, and no one is linked.
    const isRelayed = relayed(lured);
    const wire = isRelayed ? null : foundWire;
    const checked = this.clientRequest(path, h, now);

    if (this.blocked(key, now)) {
      // Monitor mode (Node runs one request at a time, so enforce mode turned
      // it away above): what it goes on to do is the evidence.
      const all = hits.concat(seen);
      const [campaign, linked] = this.link(key, wire, now);
      const labels = ["blocklist"].concat(all.map(([l]) => l), linked);
      const loud = all.some(([, , soft]) => !soft);
      const tb = this.track(key, now);
      if (loud || this.softDue(tb, "blocked", now)) {
        const due = this.eventDue(tb, now);
        if (due) this.emit("blocked", clientIp, cfg.blockScore, labels, method, path, ua, ref, enforce, { ...this.info(key, wire), ...due });
      }
      if (campaign) this.fanOut(campaign, key, now);
      return new Decision("block", enforce, cfg.blockScore, labels, ref, clientIp, { decoy });
    }
    if (induced || isRelayed) {
      const labels = hits.concat(seen).filter(([, , soft]) => !soft).map(([l]) => l);
      if (induced && cfg.inducedBudget) {
        const kind = py.strip(h.get("sec-fetch-site") || "").toLowerCase() === "same-origin" ? 0 : 1;
        const t = this.track(key, now);
        if (!t.indAt || now - t.indAt >= cfg.inducedWindow) {
          t.indAt = now;
          t.indN = [0, 0];
          t.indMiss = [0, 0];
        }
        t.indN[kind] += 1;
        t.indLast = kind;
        if (labels.length) t.indMiss[kind] += 1;           // refused for a hard signal: one more miss
        if (t.indMiss[kind] >= cfg.inducedBudget || t.indN[kind] > 20 * cfg.inducedBudget) {
          labels.push("behavior:induced-over-budget");
        }
      }
      if (!labels.length) return new Decision("pass", enforce, 0, [], ref, clientIp, { induced: true });
      this.stats.refused += 1;
      const due = this.eventDue(this.track(key, now), now);
      if (due) this.emit("refuse", clientIp, 0, labels, method, path, ua, ref, enforce, { ...this.info(key, wire), ...due });
      return new Decision("refuse", enforce, 0, labels, ref, clientIp, { induced });
    }
    const t = this.track(key, now);
    this.decay(t, now);
    // A method that is not GET or HEAD starts watching the path's methods, so
    // that what the app accepts there is known if it later turns some down: a
    // REST client deleting what it made is not trying methods.
    if (verb && verb !== "GET" && verb !== "HEAD" && cfg.methodMatrixThreshold) this.matrixRecord(t, npath, now, true);
    const script = Boolean(cfg.scriptRateLimit) && ownScript(h);
    hits.push(...this.radar(t, now, seen, script), ...this.clientHits(t, now, checked));
    hits.push(...this.paramHits(t, path, npath, query, h, now));
    hits.push(...this.gitHits(t, npath, now));
    if (spelt) hits.push(...this.variantHits(t, `${method.toUpperCase()} ${npath}\0${spelt[1]}`, spelt[0], now));
    if (raced !== null) hits.push(...this.raceHits(t, raced, ownPage(h), now));
    if (decoy === "mcp" && cfg.aiReconThreshold) hits.push(...this.aiHits(t, npath, now));   // the app has no such path
    hits.push(...this.probeHits(t, method, npath, hits, now));
    if (!script) t.times.push(now);
    if (enforce && t.throttledUntil > now) hits.push(["behavior:ignored-retry-after", cfg.ignoredThrottlePoints, false]);
    this.add(t, hits);
    // A token given to another client links the two (campaignWindow). The
    // request is blocked for it, and then so is everyone linked.
    const [campaign, linked] = this.link(key, wire, now);
    const d = this.engage(t, key, clientIp, now, hits.map(([l]) => l).concat(linked), method, path, ua, ref, enforce,
      decoy, surface, surface && lured.length ? sent(query, body) : null, this.info(key, wire));
    if (campaign) this.fanOut(campaign, key, now);
    return d;
  }

  // ---- after the app answered ------------------------------------------------------
  /** Feed back the status (and Content-Type) the app answered with. Pass
   * induced and method from the Decision check() gave. */
  observe(clientIp, path, status, induced = false, contentType = "", method = "") {
    const cfg = this.cfg;
    if (cfg.clientCheck && !induced && status >= 200 && status < 300) {
      const type = py.strip((contentType || "").split(";")[0]).toLowerCase();
      if (type === "text/html" || type === "application/xhtml+xml") this.clientPage(clientIp);
    }
    const bit = method && cfg.methodMatrixThreshold ? this.matrixBits.get(String(method).toUpperCase()) : undefined;
    const missing = status === 404;
    if (induced) {                   // never held against the address: counted in its induced budget
      if (missing && cfg.inducedBudget) {
        const t = this.tracks.get(ip.trackKey(clientIp));
        if (t !== undefined && t.indAt && this.clock() - t.indAt < cfg.inducedWindow) t.indMiss[t.indLast] += 1;
      }
      return;
    }
    if (!(missing || bit)) return;
    const key = ip.trackKey(clientIp);
    const refused = status === 404 || status === 405 || status === 501;
    if (!refused) {
      // Only adds to a path already watched, and most clients have none.
      const t = this.tracks.get(key);
      if (t === undefined || !t.matrixKeys.length) return;
    }
    const now = this.clock();
    const npath = normPath(path);
    if (under(path, this.exempt) || ip.inNets(clientIp, this.allowed)) return;
    const hits = [];
    if (missing && S.RECON_PATHS.test(npath)) hits.push(["recon:probe-404", 25, false]);
    if (missing && S.MISSING_SENSITIVE.test(npath) && !S.SENSITIVE_PATHS.test(npath)) {
      hits.push(["decoy:sensitive-file-probe", 60, false]);
    }
    // Pickles, joblib bundles, compiled modules, and listings of where they are kept.
    if (missing && cfg.artifactProbes && !under(path, this.artifactSkip)) {
      if (S.SERIALIZED_ARTIFACT.test(npath)) hits.push(["recon:serialized-artifact", 60, false]);
      else if (S.ARTIFACT_LISTING.test(npath)) hits.push(["recon:artifact-listing", 40, false]);
    }
    const guess = missing && this.isGuess(path, npath);
    const t = this.tracks.get(key);
    if (t === undefined) return;
    if (this.blocked(key, now)) {
      if (guess && cfg.sequenceWindow) this.sequence(t, key, npath, now, true);   // goes on in its sequence
      return;
    }
    this.decay(t, now);
    // Carrying on a blocked client's sequence of missing paths.
    const other = guess && cfg.sequenceWindow ? this.sequence(t, key, npath, now, false) : null;
    if (other !== null) hits.push([`sequence:continues=${other}`, cfg.blockScore, false]);
    if (guess && this.newlyMissing(t, npath, now)) {
      t.notFound.push(now);
      if (cfg.slowEnumBudget) {
        if (t.slow.length === t.slow.max && now - t.slow.items[0] <= cfg.slowEnumWindow) {
          hits.push(["behavior:slow-enumeration", cfg.slowEnumPoints, false]);
        }
        t.slow.push(now);
      }
    }
    if (missing) {
      while (t.notFound.length && now - t.notFound.items[0] > cfg.enumWindow) t.notFound.items.shift();
      if (t.notFound.length >= cfg.enum404Threshold) {
        hits.push(["behavior:path-enumeration", 40, false]);
        t.notFound.items.length = 0;
      }
    }
    // ARTEX's API wordlist: many different paths from it, all missing here.
    const place = guess && cfg.wordlistThreshold ? this.wordlist.get(npath) : undefined;
    if (place !== undefined) {
      let stale = 0;
      while (stale < t.wordlistAt.length && now - t.wordlistAt[stale] > cfg.wordlistWindow) stale += 1;
      t.wordlistAt.splice(0, stale);
      t.wordlistIds.splice(0, stale);
      if (!t.wordlistIds.includes(place)) {
        t.wordlistIds.push(place);
        t.wordlistAt.push(now);
        if (t.wordlistIds.length >= cfg.wordlistThreshold) {
          hits.push(["artex:api-wordlist", 60, false]);
          t.wordlistIds.length = 0;
          t.wordlistAt.length = 0;
        }
      }
    }
    if (guess && cfg.aiReconThreshold) hits.push(...this.aiHits(t, npath, now));
    // The method matrix: many methods tried on one path, most turned down. A
    // method the app answered there at any point is not.
    if (bit) {
      const i = this.matrixRecord(t, npath, now, refused);
      if (i !== null) {
        if (refused) t.matrixNo[i] |= bit;
        else t.matrixOk[i] |= bit;
        const ok = t.matrixOk[i];
        const no = t.matrixNo[i];
        const tried = ones(ok | no);
        const down = ones(no & ~ok);
        if (tried >= cfg.methodMatrixThreshold && 2 * down > tried) {
          hits.push(["behavior:method-matrix", 40, false]);
          for (const a of [t.matrixKeys, t.matrixAt, t.matrixOk, t.matrixNo]) a.splice(i, 1);
        }
      }
    }
    if (!hits.length) return;
    this.add(t, hits);
    const labels = hits.map(([l]) => l);
    const [campaign, linked] = other !== null ? this.unite(key, other, now) : [null, []];
    labels.push(...linked);
    if (this.settle(t, key, clientIp, now, labels, "-", path, "") && campaign) this.fanOut(campaign, key, now);
  }

  /** After points were added with no request to answer: block, or log what was scored. True if it blocked. */
  settle(t, key, clientIp, now, labels, method, path, ua) {
    const enforce = this.cfg.mode === "enforce";
    const score = t.score;
    if (score >= this.cfg.blockScore) {
      this.block(t, key, now);
      this.emit("block", clientIp, score, labels, method, path, ua, "-", enforce, this.info(key));
      return true;
    }
    const due = this.eventDue(t, now);
    if (due) this.emit("score", clientIp, score, labels, method, path, ua, "-", enforce, { ...this.info(key), ...due });
    return false;
  }

  /** Whether an assessment you agreed to covers this address now. */
  covered(eref, clientIp, now) {
    return this.engagements.some((e) => e.reference === eref && e.start <= now && now < e.end && ip.inNets(clientIp, e.nets));
  }

  // ---- AI endpoints --------------------------------------------------------------------
  /** `npath` does not exist here. 60 when it makes aiReconThreshold different
   * AI paths within AI_WINDOW, of two kinds or more, two or more of them sure
   * signs. Then they are forgotten. */
  aiHits(t, npath, now) {
    let end = npath.length;
    while (end && npath[end - 1] === "/") end -= 1;
    const low = npath.slice(0, end).replace(/[A-Z]+/g, (m) => m.toLowerCase());
    const found = S.AI_PATHS.find(([marker]) => (marker.endsWith("/") ? low.includes(marker) : low.endsWith(marker)));
    if (!found) return [];
    const id = digest(low);
    t.ai = t.ai.filter((r) => now - r.at <= AI_WINDOW);
    if (t.ai.some((r) => r.id === id)) return [];
    if (t.ai.length >= AI_MEMORY) t.ai.shift();
    t.ai.push({ id, at: now, kind: found[1], sure: found[2] });
    if (t.ai.length < this.cfg.aiReconThreshold || t.ai.every((r) => r.kind === t.ai[0].kind)
      || t.ai.filter((r) => r.sure).length < 2) return [];
    t.ai = [];
    return [["recon:ai-endpoints", 60, false]];
  }

  // ---- requests the server refused ---------------------------------------------------
  /** Tell the shield that the server refused a request from `clientIp`
   * because its framing was ambiguous (framingProbes): `kind` is one of
   * patterns.json's framing_kinds. The rest is what could be read of it. */
  malformed(clientIp, kind, method = "", path = "", userAgent = "") {
    if (!S.FRAMING_KINDS.has(kind)) {
      throw new Error(`malformed: ${JSON.stringify(kind)} is not one of ${[...S.FRAMING_KINDS].join(", ")}`);
    }
    const cfg = this.cfg;
    if (!cfg.framingProbes || ip.inNets(clientIp, this.allowed) || (path && under(path, this.exempt))
      || !this.identified(clientIp)) return;
    const now = this.clock();
    const key = ip.trackKey(clientIp);
    const m = S.ASSESSMENT_UA.exec(userAgent);
    if ((m && this.covered(m[1] || "", clientIp, now)) || this.blocked(key, now)) return;
    const t = this.track(key, now);
    this.decay(t, now);
    for (const [k, at] of t.framing) if (now - at > FRAMING_WINDOW) t.framing.delete(k);
    if (t.framing.has(kind)) return;
    const label = `framing:${kind}`;
    const first = t.framing.size === 0;
    t.framing.set(kind, now);
    if (first && !this.softDue(t, label, now)) return;
    this.add(t, [first ? [label, 20, true] : [label, 60, false]]);
    this.settle(t, key, clientIp, now, [label], method || "-", path, userAgent);
  }

  // ---- repository dumpers --------------------------------------------------------------
  /** Two different kinds of what a dumper fetches first (the directory, HEAD,
   * config, index, objects/...) under a .git/ within gitDumperWindow. */
  gitHits(t, npath, now) {
    const window = this.cfg.gitDumperWindow;
    const at = window ? npath.indexOf("/.git/") : -1;
    if (at < 0) return [];
    const rest = npath.slice(at + 6);
    const kind = GIT_KINDS.get(rest) || (rest.startsWith("objects/") && rest.length > 8 ? 16 : 0);
    if (!kind) return [];
    if (!t.gitAt || now - t.gitAt > window) {
      t.gitAt = now;
      t.gitKinds = kind;
      return [];
    }
    if (t.gitKinds & (GIT_FIRED | kind)) return [];     // fired already in this window, or the same kind again
    t.gitKinds |= kind | GIT_FIRED;
    return [["behavior:git-dumper", 100, false]];
  }

  /** Tell the shield the headers the app answered `path` with, each a [name,
   * value] pair, for its decoys to wear (decoyHeaders). Only 2xx and 3xx answers
   * count, but for 304, and not those to an allowlisted address, under an exempt
   * path or for a static file (enumIgnoreExtensions). The middleware calls it. */
  observeHeaders(clientIp, path, status, headers) {
    if (!this.cfg.decoyHeaders || !(status >= 200 && status < 400) || status === 304
      || this.enumSkipExt.has(extension(normPath(path))) || under(path, this.exempt)
      || ip.inNets(clientIp, this.allowed)) return;
    const now = this.clock();
    if (this.site !== null && now - this.siteAt >= 0 && now - this.siteAt < SITE_TTL) return;
    this.siteSeen.push(headerSample(headers));
    if (this.siteSeen.length < SITE_SAMPLES) return;
    this.site = siteHeaders(this.siteSeen);
    this.siteAt = now;
    this.siteSeen = [];
  }

  /** The headers of a decoy you answer yourself at `path`, with the site's own
   * added (decoyHeaders); as they are with it off. The site's cookies are set
   * for `path` alone, which the app must not serve; without one there are none. */
  dress(headers, path = "") {
    if (!this.cfg.decoyHeaders) return headers;
    return dress(headers, this.site !== null ? this.site : siteHeaders(this.siteSeen), this.seed(), path);
  }

  /** The answer to a request check() gave a Decision.decoy: {status,
   * headers, body}. Send it instead of the app's answer, and do not pass it to
   * observe(). "git": GET or HEAD of a file in the decoy .git/ gets it (200,
   * application/octet-stream), anything else there 404, other methods 405.
   * "openapi": GET or HEAD gets the fake openapi.json made for the client at
   * `clientIp` (Decision.ip), other methods 405. "mcp": a JSON-RPC call in a
   * POST gets the decoy MCP server's answer (mcpReply), other methods 405. A
   * decoy surface answers as
   * surfaceReply says, with credentials made for that client; the query,
   * headers and body say whether the request presents one the shield planted,
   * which signs it in. With decoyHeaders, each carries the site's own headers
   * too. */
  decoyReply(method, path, clientIp = "", query = "", headers = null, body = null) {
    const npath = normPath(path);
    const r = this.decoyAnswer(method, npath, clientIp, query, headers, body);
    const own = this.surface(npath) ? "" : this.openapi.has(npath) || this.mcp.has(npath) ? npath : "/.git";
    return { ...r, headers: this.dress(r.headers, own) };
  }

  decoyAnswer(method, npath, clientIp, query, headers, body) {
    if (this.openapi.has(npath)) return tripwireOpenapiReply(method, this.tripwireOpenapi(clientIp));
    if (this.mcp.has(npath)) {
      const token = this.tripwire && this.identified(clientIp)
        ? tripwireToken(this.tripwire, "mcp", clientIp, this.clock()) : "";
      return mcpReply(method, body || Buffer.alloc(0), token, this.cfg.callbackDomain);
    }
    const surface = this.surface(npath);
    if (surface) {
      if (!this.tripwire || !this.identified(clientIp)) return tripwireOpenapiReply("GET", "");  // no one client
      const signedIn = this.lureHits(npath, query || "", headerMap(headers), body, ip.trackKey(clientIp))[0].length > 0;
      const secret = this.tripwire;
      const now = this.clock();
      return surfaceReply(surface, method, npath.slice(SURFACE_PATHS[surface].length), signedIn,
        (n) => tripwireToken(secret, surface, clientIp, now + n), now, this.cfg.callbackDomain);
    }
    return gitDecoyReply(this.git, method, npath.startsWith("/.git/") ? npath.slice(6) : null);
  }

  // ---- decoy surfaces ----------------------------------------------------------------
  /** The decoy surface whose path `npath` is, or lies below; "" for none. */
  surface(npath) {
    for (const [name, prefix] of this.surfaces) {
      if (npath === prefix || npath.startsWith(`${prefix}/`)) return name;
    }
    return "";
  }

  /** A blocked client on a decoy surface: the surface answers it, and the
   * request is logged as a "decoy" event. One that presents a credential the
   * shield planted is signed in there, so what it sends (the query and the
   * start of the body, printable ASCII only) is logged too; a token given to
   * another client links the two (campaignWindow). */
  cornered(clientIp, key, now, method, path, query, body, ua, ref, surface, lured, wire) {
    const [campaign, linked] = this.link(key, wire, now);
    const labels = ["blocklist", `surface:${surface}`].concat(lured.map(([l]) => l), linked);
    const due = this.eventDue(this.tracks.get(key), now);
    if (due) {
      this.emit("decoy", clientIp, this.cfg.blockScore, labels, method, path, ua, ref, true,
        { ...this.info(key, wire), ...(lured.length ? sent(query, body) : {}), ...due });
    }
    if (campaign) this.fanOut(campaign, key, now);
    return new Decision("block", true, this.cfg.blockScore, labels, ref, clientIp, { decoy: surface });
  }

  // ---- ARTEX's opening probe ----------------------------------------------------------
  /** A page fetched, then HEAD on each of OPENING_PROBE_PATHS within
   * openingProbeWindow. Hard if the client has shown anything else: hard
   * points, another soft signal in the last half-life, or a signal on this
   * request. Its own earlier soft points do not count. */
  probeHits(t, method, npath, hits, now) {
    const cfg = this.cfg;
    const window = cfg.openingProbeWindow;
    if (!window) return [];
    const verb = String(method).toUpperCase();
    const bit = this.probeBits.get(npath);
    const armed = t.probeAt > 0 && now - t.probeAt <= window;
    if (verb === "GET" && !armed) {
      t.probeAt = now;              // the fetch that opens it; a GET after a 405 does not reopen it
      t.probeSeen = 0;
    } else if (verb === "HEAD" && bit !== undefined && armed) {
      t.probeSeen |= bit;
      if (t.probeSeen === (1 << S.OPENING_PROBE_PATHS.length) - 1) {
        t.probeAt = 0;
        t.probeSeen = 0;
        let other = hits.length > 0 || t.hard > 0;
        for (const [label, at] of t.soft) {
          if (label.includes(":") && label !== "artex:opening-probe" && now - at < cfg.halfLife) other = true;
        }
        if (other) return [["artex:opening-probe", 40, false]];
        if (this.softDue(t, "artex:opening-probe", now)) return [["artex:opening-probe", 40, true]];
      }
    }
    return [];
  }

  // ---- parameter guessing ------------------------------------------------------------
  /** Query parameter names sent to one path that the site's own pages do not
   * use. A request from those pages makes its names known instead. */
  paramHits(t, path, npath, query, h, now) {
    const cfg = this.cfg;
    if (!cfg.paramGuessThreshold || !query || under(path, this.enumSkip) || this.enumSkipExt.has(extension(npath))) {
      return [];
    }
    const names = paramNames(query).filter((n) => !ignoredParam(n));
    if (!names.length) return [];
    if (ownPage(h)) {
      for (const name of names.slice(0, PARAM_TEACH)) {
        const k = digest(name);
        const last = this.known.get(k);
        if (last === undefined || now - last > KNOWN_REFRESH) {
          this.known.delete(k);
          this.known.set(k, now);
          if (this.known.size > KNOWN_MEMORY) this.known.delete(this.known.keys().next().value);
        }
      }
      return [];
    }
    if (S.SEARCH_PATH.test(npath) || names.some((n) => S.SEARCH_PARAMS.has(n.toLowerCase()))) return [];
    let i = null;
    for (const name of names) {
      const k = digest(name);
      const last = this.known.get(k);
      if (last !== undefined && now - last <= KNOWN_TTL) continue;
      if (i === null) i = this.paramRecord(t, npath, now);
      const seen = t.paramNames[i];
      if (seen.includes(k)) continue;
      seen.push(k);
      if (seen.length >= cfg.paramGuessThreshold) {
        for (const a of [t.paramKeys, t.paramAt, t.paramNames]) a.splice(i, 1);
        return [["behavior:parameter-guessing", 40, false]];
      }
    }
    return [];
  }

  /** Where the names sent to `npath` are counted in the track, after dropping
   * records older than paramGuessWindow; one is begun if there is none,
   * pushing out the oldest past PARAM_MEMORY. */
  paramRecord(t, npath, now) {
    let stale = 0;
    while (stale < t.paramAt.length && now - t.paramAt[stale] > this.cfg.paramGuessWindow) stale += 1;
    for (const a of [t.paramKeys, t.paramAt, t.paramNames]) a.splice(0, stale);
    const k = digest(npath);
    const i = t.paramKeys.indexOf(k);
    if (i >= 0) return i;
    if (t.paramKeys.length >= PARAM_MEMORY) {
      for (const a of [t.paramKeys, t.paramAt, t.paramNames]) a.shift();
    }
    t.paramKeys.push(k);
    t.paramAt.push(now);
    t.paramNames.push([]);
    return t.paramKeys.length - 1;
  }

  /** Where the record of methods tried on `npath` is in the track, after
   * dropping records older than methodMatrixWindow; null if there is none. If
   * `start`, one is begun, pushing out the oldest past MATRIX_MEMORY. */
  matrixRecord(t, npath, now, start) {
    let stale = 0;
    while (stale < t.matrixAt.length && now - t.matrixAt[stale] > this.cfg.methodMatrixWindow) stale += 1;
    for (const a of [t.matrixKeys, t.matrixAt, t.matrixOk, t.matrixNo]) a.splice(0, stale);
    const k = digest(npath);
    const i = t.matrixKeys.indexOf(k);
    if (i >= 0) return i;
    if (!start) return null;
    if (t.matrixKeys.length >= MATRIX_MEMORY) {
      for (const a of [t.matrixKeys, t.matrixAt, t.matrixOk, t.matrixNo]) a.shift();
    }
    t.matrixKeys.push(k);
    t.matrixAt.push(now);
    t.matrixOk.push(0);
    t.matrixNo.push(0);
    return t.matrixKeys.length - 1;
  }

  newlyMissing(t, npath, now) {
    // Keyed by a digest of the path, as in the other ports: kept whole, 128
    // long paths a client chose would make its track hold megabytes.
    const k = digest(npath);
    const last = t.missing.get(k);
    t.missing.delete(k);
    t.missing.set(k, now);
    while (t.missing.size > MISSING_MEMORY) t.missing.delete(t.missing.keys().next().value);
    return last === undefined || now - last > this.cfg.halfLife;
  }

  // ---- honeytokens and tripwire tokens ---------------------------------------------
  /** Where a planted value is looked for, in order, as [where, text]: each
   * header but the Referer (it is the browser repeating an address), the
   * credentials in Basic auth, the query, the path and the body. */
  * places(npath, query, h, body) {
    for (const [name, raw] of h) {
      if (name === "referer") continue;
      const value = py.cpSlice(raw, 16384);
      yield [name === "cookie" ? "cookie" : "header", value];
      if (name === "authorization" || name === "proxy-authorization") {
        const m = BASIC.exec(value);
        if (m) {
          const b64 = /[-_]/.test(m[1]) ? m[1].replace(/-/g, "+").replace(/_/g, "/") : m[1];
          let decoded = "";
          try {
            decoded = py.b64decode(b64 + "===").toString("latin1");
          } catch {
            decoded = "";
          }
          yield ["header", decoded];
        }
      }
    }
    yield ["query", py.cpSlice(query, 65536)];
    yield ["path", npath];
    const limit = this.cfg.honeytokenBodyLimit;
    if (body && body.length && limit) yield ["body", Buffer.from(body).subarray(0, limit).toString("latin1")];
  }

  /** Where a planted credential turns up in this request, and which one:
   * [where, token], or null. Lure values are looked for first, in code point
   * order, then the other honeytokens in the order given (SPEC.md). Each
   * place is searched as sent and URL-decoded. */
  honeytoken(npath, query, h, body) {
    const tokens = this.tokens;
    const find = (text) => tokens.find((t) => text.includes(t));
    const has = (text) => {
      if (!text) return null;
      const found = find(text);
      if (found) return found;
      const decoded = decode(text);
      return decoded !== text ? find(decoded) || null : null;
    };
    for (const [where, text] of this.places(npath, query, h, body)) {
      const token = has(text);
      if (token) return [where, token];
    }
    return null;
  }

  /** The hits for a credential the shield planted, if this request presents
   * one: a honeytoken (and the place of a lure), then a tripwire token (its
   * place, and the client it was made for when that is not `key`). Each is
   * worth a block on its own, whatever blockScore is. Returns [hits, the
   * tripwire token's contents or null]. */
  lureHits(npath, query, h, body, key) {
    const cfg = this.cfg;
    const hits = [];
    let wire = null;
    if (cfg.honeytokens.length) {
      const found = this.honeytoken(npath, query, h, body);
      if (found) {
        const [where, token] = found;
        hits.push([`decoy:honeytoken-${where}`, Math.max(100, cfg.blockScore), false]);
        const place = cfg.lureTokens.get(token);
        if (place) hits.push([`lure:${place}`, 0, false]);   // where it was harvested: the event's record
      }
    }
    if (this.tripwire) {
      const tripped = this.tripwireFind(npath, query, h, body);
      if (tripped) {
        const where = tripped[0];
        wire = tripped[1];
        hits.push([`decoy:tripwire-${where}`, Math.max(100, cfg.blockScore), false]);
        hits.push([`tripwire:${wire.place}`, 0, false]);
        if (wire.client !== key) hits.push([`tripwire:issued-to=${wire.client}`, 0, false]);   // given to another client
      }
    }
    return [hits, wire];
  }

  /** The first tripwire token this request carries, and where: [where,
   * {place, client, issued}], or null. The places are those honeytokens are
   * looked for, each as sent and then URL-decoded; at most
   * TRIPWIRE_CANDIDATES token-shaped strings are read per request. */
  tripwireFind(npath, query, h, body) {
    let left = TRIPWIRE_CANDIDATES;
    for (const [where, text] of this.places(npath, query, h, body)) {
      if (!text) continue;
      const decoded = decode(text);
      for (const t of decoded !== text ? [text, decoded] : [text]) {
        for (const m of t.matchAll(TRIPWIRE_ALL)) {
          if (left <= 0) return null;
          left -= 1;
          const wire = readTripwire(this.tripwire, m[0]);
          if (wire) return [where, wire];
        }
      }
    }
    return null;
  }

  /** The hidden form field for the client at `clientIp`, holding a token of
   * its own: put it inside a form whose posts an agent would copy, such as a
   * login form. A browser never sends it (it is disabled and belongs to no
   * form); a client that sends it back is blocked. "" when the tripwire is
   * off or `clientIp` cannot stand for one client. The middleware gives the
   * app the field for each request (res.locals.artexTripwireField). */
  tripwireField(clientIp, name = "__state") {
    if (!this.tripwire || !this.identified(clientIp)) return "";
    return tripwireField(tripwireToken(this.tripwire, "form", clientIp, this.clock()), name);
  }

  /** The fake openapi.json for the client at `clientIp`, its service key a
   * token of the client's own; "" when the tripwire is off or `clientIp`
   * cannot stand for one client. The shield serves it itself at
   * tripwireOpenapiPaths. */
  tripwireOpenapi(clientIp) {
    if (!this.tripwire || !this.identified(clientIp)) return "";
    return tripwireOpenapi(tripwireToken(this.tripwire, "openapi", clientIp, this.clock()), this.cfg.callbackDomain);
  }

  /** Whether check() looks at the body: for honeytokens, tripwire tokens,
   * payloads, encodings or copies. The middleware reads its first bodyLimit bytes then. */
  get readsBody() {
    return this.bodyLimit > 0;
  }

  /** How much of the start of a body check() looks at. */
  get bodyLimit() {
    const cfg = this.cfg;
    return Math.max(cfg.honeytokens.length || this.tripwire ? cfg.honeytokenBodyLimit : 0,
      cfg.inspectBody ? cfg.inspectBodyLimit : 0, cfg.encodingProbes ? ENCODING_BODY : 0,
      cfg.raceThreshold ? RACE_BODY : 0);
  }

  // ---- client check (optional) -------------------------------------------------------
  /** Answer the check script's call: {status, headers: [[name, value]], body}. */
  clientCheckReply(clientIp, query, headers = null, secure = false) {
    const now = this.clock();
    const params = new Map();
    for (const p of (query || "").split("&")) {
      if (!p) continue;
      const eq = p.indexOf("=");
      params.set(eq < 0 ? p : p.slice(0, eq), eq < 0 ? "" : p.slice(eq + 1));
    }
    const f = params.get("f") || "";
    const flags = py.isAsciiDigits(f) && f.length < 6 ? Number(f) & cc.FLAGS : 0;
    if (this.identified(clientIp)) {
      const t = this.track(ip.trackKey(clientIp), now);
      t.checkedAt = now;
      if (flags) t.automationAt = now;
    }
    const value = cc.sign(this.checkKey, Math.floor(now), flags);
    const attrs = `Path=/; Max-Age=${Math.trunc(this.cfg.clientCheckTtl)}; HttpOnly; SameSite=Lax`;
    return {
      status: 204,
      headers: [["Set-Cookie", `${this.cfg.clientCheckCookie}=${value}; ${attrs}` + (secure ? "; Secure" : "")],
        ["Cache-Control", "no-store"], ["Content-Length", "0"]],
      body: Buffer.alloc(0),
    };
  }

  /** The check script itself, served at clientCheckPath + ".js". */
  clientCheckAsset() {
    const body = Buffer.from(cc.script(this.checkPath), "utf8");
    return {
      status: 200,
      headers: [["Content-Type", "text/javascript; charset=utf-8"], ["Content-Length", String(body.length)],
        ["Cache-Control", "public, max-age=3600"], ["X-Content-Type-Options", "nosniff"]],
      body,
    };
  }

  /** "check" or "script" for the client check's own endpoints, when it is on; else null. */
  clientCheckRoute(path) {
    if (!this.cfg.clientCheck) return null;
    const npath = normPath(path);
    return npath === this.checkPath ? "check" : npath === this.checkPath + ".js" ? "script" : null;
  }

  clientPage(clientIp) {
    if (!this.identified(clientIp)) return;
    const t = this.tracks.get(ip.trackKey(clientIp));
    if (t !== undefined && t.pageAt === null) t.pageAt = this.clock();
  }

  clientRequest(path, h, now) {
    if (!this.cfg.clientCheck || !under(path, this.checkApi) || !cc.scriptMade(h)) return null;
    const flags = cc.verify(this.checkKey, cc.cookie(h.get("cookie") || "", this.cfg.clientCheckCookie), now,
      this.cfg.clientCheckTtl);
    return [flags !== null, flags || 0];
  }

  clientHits(t, now, checked) {
    if (checked === null) return [];
    const cfg = this.cfg;
    const [valid, flags] = checked;
    const hits = [];
    const reported = flags || (t.automationAt !== null && now - t.automationAt < cfg.clientCheckTtl);
    if (reported && this.softDue(t, "client:automation-reported", now)) {
      hits.push(["client:automation-reported", cfg.clientCheckPoints, true]);
    }
    if (!valid && t.checkedAt === null && t.pageAt !== null && now - t.pageAt >= cfg.clientCheckGrace &&
        this.softDue(t, "client:no-check", now)) {
      hits.push(["client:no-check", cfg.clientCheckPoints, true]);
    }
    return hits;
  }

  // ---- sensors -----------------------------------------------------------------------
  /** Storage credentials, or an S3 client, on a site with no storage API
   * (cloudProbes): an AWS signature in Authorization, an X-Amz-* header (not
   * one AWS sends to any site), a Host naming an S3 endpoint. One hard signal
   * however many of these the request shows; each is named. */
  cloudHits(path, h) {
    const host = h.get("host") || "";
    if (under(path, this.cloudSkip) || hostUnder(host, this.cloudHosts)) return [];
    const labels = [];
    if (S.AWS_SIGNATURE.test(h.get("authorization") || "")) labels.push("cloud:aws-signature");
    for (const key of h.keys()) {
      const name = key.replace(/_/g, "-");
      if (name.startsWith(S.AMZ_HEADER_PREFIX) && !S.AMZ_HEADER_SKIP.some((p) => name.startsWith(p))) {
        labels.push("cloud:amz-header");
        break;
      }
    }
    if (S.S3_HOST.test(host)) labels.push("cloud:s3-host");
    return labels.map((label, i) => [label, i ? 0 : 60, false]);
  }

  scan(method, npath, query, h, ua) {
    const cfg = this.cfg;
    const hits = [];
    if (this.canaries.has(npath)) hits.push(["decoy:canary-path", 100, false]);
    else if (S.SENSITIVE_PATHS.test(npath)) hits.push(["decoy:sensitive-file-probe", 60, false]);
    // Known only from a web archive's list of the site's URLs.
    if (this.archive.has(npath)) hits.push(["decoy:archive-url", 100, false]);
    // worth a block on its own, whatever blockScore is
    if (this.builds.has(npath)) hits.push(["decoy:debug-build", Math.max(100, cfg.blockScore), false]);

    const hard = S.HARD_UA.find(([rx]) => rx.test(ua));
    if (hard) {
      hits.push([hard[2], hard[1], false]);
    } else {
      for (const [rx, points, label] of S.SOFT_UA) if (rx.test(ua)) hits.push([label, points, true]);
      if (!py.strip(ua)) hits.push(["ua:empty", 20, true]);
      if (S.BROWSER_UA.test(ua) && !S.CRAWLER_UA.test(ua) && !h.get("accept-language")) {
        hits.push(["shape:browser-ua-without-browser-headers", 20, true]);
      }
    }
    const verb = method.toUpperCase();
    if (S.ODD_METHODS.has(verb) || S.SOFT_METHODS.has(verb)) hits.push([`method:${verb}`, 30, S.SOFT_METHODS.has(verb)]);

    const texts = urlTexts(npath, query);
    const found = [];
    for (const [rx, label] of S.PAYLOADS.concat(S.OOB)) {
      if (texts.some((text) => rx.test(text))) found.push(label);
    }
    const headBlob = decode(Array.from(h.values()).join(" "));
    for (const [rx, label] of S.OOB) if (!found.includes(label) && rx.test(headBlob)) found.push(label);
    for (const label of found) hits.push([label, 50, false]);

    if (cfg.tlsHeader && this.tlsDeny.size) {
      const fp = (h.get(cfg.tlsHeader.toLowerCase()) || "").toLowerCase();
      if (fp && this.tlsDeny.has(fp)) hits.push(["tls:denylisted-fingerprint", 40, true]);
    }
    return hits;
  }

  /** Payloads in the body (inspectBody): 50 for the first kind, 0 for the
   * rest, then the field the first was found in. */
  bodyHits(path, contentType, body) {
    if (under(path, this.cfg.bodyExemptPaths)) return [];
    const found = [];
    for (const [name, came] of entries(contentType, Buffer.from(body).subarray(0, this.cfg.inspectBodyLimit), this.bodyExempt)) {
      found.push([name, came]);
      const text = halfwidth(came);
      if (text !== came) found.push([name, text]);
    }
    // Each text as it is and with SQL comments as spaces, and both again with fullwidth characters as the ASCII they
    // stand for, one at a time: a "/*" in one field must not hide the next. All of them joined say quickly that there is nothing; what they say there is has to be in one text.
    const plain = found.map(([, text]) => stripSqlComments(text));
    const whole = [found.map(([, text]) => text).join("\0")];
    if (plain.some((text) => text !== null)) whole.push(plain.map((text, i) => (text === null ? found[i][1] : text)).join("\0"));
    const hits = [];
    let where = "";
    for (const [rx, label] of S.PAYLOADS.concat(S.OOB)) {
      if (!whole.some((text) => rx.test(text))) continue;
      const at = found.findIndex(([, text], i) => rx.test(text) || (plain[i] !== null && rx.test(plain[i])));
      if (at < 0) continue;
      if (!hits.length) where = found[at][0];
      hits.push([label.replace("payload:", "body:"), hits.length ? 0 : 50, false]);
    }
    if (where) hits.push([`body:field=${fieldLabel(where)}`, 0, false]);
    return hits;
  }

  /** The request `said`, in the encoding `how`: 60 when it is the third
   * encoding this client sends it in within ENCODING_WINDOW. */
  variantHits(t, said, how, now) {
    t.enc = (t.enc || []).filter(([, at]) => now - at <= ENCODING_WINDOW);
    const k = digest(said);
    const i = t.enc.findIndex(([key]) => key === k);
    if (i < 0) {
      if (t.enc.length >= ENCODING_MEMORY) t.enc.shift();
      t.enc.push([k, now, how, how]);
      return [];
    }
    const record = t.enc[i];
    if (how === record[2] || how === record[3]) return [];
    if (record[2] === record[3]) {
      record[3] = how;
      return [];
    }
    t.enc.splice(i, 1);
    return [["encoding:variants", 60, false]];
  }

  /** One request, as a digest its exact copies share; null for one that
   * changes nothing, or whose whole body is not at hand. */
  raceKey(method, npath, query, h, body) {
    const verb = method.toUpperCase();
    const data = Buffer.from(body || "");
    if (!S.RACE_METHODS.has(verb) || data.length >= RACE_BODY
      || (h.has("content-length") && py.strip(h.get("content-length")) !== String(data.length))) return null;
    const headers = [...h].filter(([k]) => !S.RELAY_HEADERS.has(k)).map(([k, v]) => `${k}: ${v}`).sort();
    return digest(Buffer.concat([Buffer.from([verb, npath, query, ...headers, ""].join("\0")), data]));
  }

  /** 40 when this is the raceThreshold-th copy within RACE_WINDOW; soft when a
   * page of the site sent it (`own`). Then counting starts again. */
  raceHits(t, k, own, now) {
    const known = t.race.find(([key]) => key === k);
    const times = [...(known ? known[1] : []), now].sort((a, b) => a - b);
    while (times[times.length - 1] - times[0] > RACE_WINDOW) times.shift();
    t.race = t.race.filter(([key, at]) => key !== k && now - at[at.length - 1] <= RACE_WINDOW).slice(1 - RACE_MEMORY);
    if (times.length < this.cfg.raceThreshold) {
      t.race.push([k, times]);                      // last: the one copied longest ago is forgotten first
      return [];
    }
    if (own && !this.softDue(t, "behavior:race-burst", now)) return [];
    return [["behavior:race-burst", 40, own]];
  }

  radar(t, now, seen, script = false) {
    const cfg = this.cfg;
    const hits = seen.filter((hit) => !hit[2] || this.softDue(t, hit[0], now));
    if (script) {                    // the site's own script: counted apart, against scriptRateLimit
      if (!t.scriptAt || now - t.scriptAt > cfg.rateWindow) {
        t.scriptAt = now;
        t.scriptN = 0;
      }
      t.scriptN += 1;
      if (t.scriptN > cfg.scriptRateLimit) {
        hits.push(["behavior:request-flood", 30, false]);
        t.scriptAt = now;
        t.scriptN = 0;
      }
      return hits;
    }
    const recent = t.times.items.filter((x) => now - x <= cfg.rateWindow).length;
    if (recent + 1 > cfg.rateLimit) {
      hits.push(["behavior:request-flood", 30, false]);
      t.times.items.length = 0;
    } else if (t.times.length >= cfg.cadenceSamples) {
      const seq = t.times.items.slice(-cfg.cadenceSamples).concat([now]);
      const gaps = [];
      for (let i = 1; i < seq.length; i += 1) gaps.push(seq[i] - seq[i - 1]);
      const mean = py.fsum(gaps) / gaps.length;
      if (cfg.cadenceMinMean <= mean && mean <= cfg.cadenceMaxMean) {
        const devs = gaps.map((g) => g - mean);
        const ss = py.fsum(devs.map((d) => d * d)) - py.fsum(devs) ** 2 / gaps.length;
        const cv = Math.sqrt(Math.max(ss, 0) / gaps.length) / mean;
        if (cv <= cfg.cadenceMaxCv && this.softDue(t, "behavior:metronomic-cadence", now)) {
          hits.push(["behavior:metronomic-cadence", 20, true]);
        }
      }
    }
    return hits;
  }

  add(t, hits) {
    for (const [, points, soft] of hits) {
      if (soft) t.softPoints = Math.min(this.cfg.softCap, t.softPoints + points);
      else t.hard += points;
    }
  }

  // ---- fire control ------------------------------------------------------------------
  engage(t, key, clientIp, now, labels, method, path, ua, ref, enforce, decoy = "", surface = "", sent = null,
    info = null) {
    const cfg = this.cfg;
    const score = t.score;
    if (surface && score >= cfg.throttleScore) {    // stopped, on a decoy surface: the surface answers
      decoy = surface;
      labels = labels.concat([`surface:${surface}`]);
    } else {
      sent = null;
    }
    if (sent) info = { ...(info || {}), ...sent };
    if (score >= cfg.blockScore) {
      this.block(t, key, now);
      this.emit("block", clientIp, score, labels, method, path, ua, ref, enforce, info);
      return new Decision("block", enforce, score, labels, ref, clientIp, { decoy });
    }
    if (score >= cfg.throttleScore) {
      const decay = cfg.halfLife * Math.log2(score / cfg.throttleScore);
      const wait = Math.max(cfg.retryAfter, Math.ceil(decay) + 1);
      if (!decoy) t.throttledUntil = now + wait;       // the decoy answers with no Retry-After: nothing to ignore
      this.stats.throttled += 1;
      const due = this.eventDue(t, now);
      if (due) this.emit("throttle", clientIp, score, labels, method, path, ua, ref, enforce, { ...(info || {}), ...due });
      return new Decision("throttle", enforce, score, labels, ref, clientIp, { retryAfter: wait, decoy });
    }
    t.throttledUntil = 0;
    if (labels.length) {
      const due = this.eventDue(t, now);
      if (due) this.emit("score", clientIp, t.score, labels, method, path, ua, ref, enforce, { ...(info || {}), ...due });
    }
    return new Decision("pass", enforce, t.score, labels, ref, clientIp, { decoy });
  }

  block(t, key, now) {
    if (t.strikesUntil <= now) t.strikes = 0;     // its last block ended more than strikeMemory ago
    t.strikes += 1;
    this.stats.blocked += 1;
    const ttl = Math.min(this.cfg.blockTtl * 2 ** (t.strikes - 1), this.cfg.maxBlockTtl);
    t.strikesUntil = now + ttl + this.cfg.strikeMemory;
    this.strikes.delete(key);
    this.strikes.set(key, [t.strikes, t.strikesUntil]);
    for (const [k, [, until]] of this.strikes) {
      if (this.strikes.size <= this.cfg.maxStrikeMemory && until > now) break;
      this.strikes.delete(k);
    }
    if (now - this.pruned >= 60 || this.blocks.size >= this.cfg.maxBlocks) this.pruneBlocks(now);
    this.setBlock(key, now + ttl);
    t.hard = 0;
    t.softPoints = 0;
    t.throttledUntil = 0;
    t.notFound.items.length = 0;
    if (t.seq && now - t.seqAt <= this.cfg.sequenceWindow) {
      const n = this.cfg.sequenceLength;
      for (let i = 0; i + n <= t.seq.length; i++) this.keepRun(t.seq.slice(i, i + n).join("\0"), key, now);
    }
    this.escalate(key, now);
  }

  escalate(key, now) {
    const need = this.cfg.v6EscalateAfter;
    let parent = ip.wider(key);
    while (need && parent && (this.members.get(parent) || new Set()).size >= need) {
      for (const inside of Array.from(this.members.get(parent))) this.dropBlock(inside);
      this.setBlock(parent, now + this.cfg.blockTtl);
      this.emit("block", parent, this.cfg.blockScore, ["behavior:network-rotation"], "-", "-", "", "-",
        this.cfg.mode === "enforce");
      parent = ip.wider(parent);
    }
  }

  setBlock(key, until) {
    if (!this.blocks.has(key)) {
      const parent = ip.wider(key);
      if (parent) {
        if (!this.members.has(parent)) this.members.set(parent, new Set());
        this.members.get(parent).add(key);
      }
      if (!key.endsWith("/64") && key.includes(":")) this.wide += 1;
    }
    this.blocks.set(key, until);
  }

  dropBlock(key) {
    if (!this.blocks.has(key)) return false;
    this.blocks.delete(key);
    const parent = ip.wider(key);
    const inside = parent ? this.members.get(parent) : undefined;
    if (inside !== undefined) {
      inside.delete(key);
      if (!inside.size) this.members.delete(parent);
    }
    if (!key.endsWith("/64") && key.includes(":")) this.wide -= 1;
    return true;
  }

  pruneBlocks(now) {
    this.pruned = now;
    for (const [key, until] of Array.from(this.blocks)) if (until <= now) this.dropBlock(key);
    const over = this.blocks.size - this.cfg.maxBlocks + 1;
    if (over > 0) {
      const nearest = Array.from(this.blocks).sort((a, b) => a[1] - b[1]);
      for (const [key] of nearest.slice(0, Math.max(over, Math.floor(this.cfg.maxBlocks / 10)))) this.dropBlock(key);
    }
  }

  // ---- campaigns -----------------------------------------------------------------------
  /** Put `key` in one campaign with the client the tripwire token it presented
   * was given to: when that is another client, the token was given no more
   * than campaignWindow ago, and that client is not allowlisted. Returns
   * [campaign, labels]: campaign:<id> and, when two campaigns merged,
   * campaign:merged=<the one taken in>; [null, []] when nothing is linked. */
  link(key, wire, now) {
    const window = this.cfg.campaignWindow;
    if (!window || wire === null || wire.client === key || now - wire.issued > window
        || ip.keyInNets(wire.client, this.allowed)) {
      return [null, []];
    }
    return this.unite(key, wire.client, now);
  }

  /** Put `key` in one campaign with `other`, whose token it presented or
   * whose sequence it carried on; as link() says. */
  unite(key, other, now) {
    this.pruneCampaigns(now);
    const theirs = this.campaignFor(other);
    const mine = this.campaignFor(key);
    const labels = [];
    let c;
    if (!theirs && !mine) {
      c = { id: `c-${other}`, created: now, linked: now, members: [] };
      this.campaigns.set(c.id, c);
    } else if (!theirs || !mine || theirs === mine) {
      c = theirs || mine;
    } else {                                      // two campaigns: the older one takes the other in
      const older = theirs.created < mine.created || (theirs.created === mine.created && theirs.id < mine.id);
      c = older ? theirs : mine;
      const gone = older ? mine : theirs;
      this.campaigns.delete(gone.id);
      for (const member of gone.members) {
        this.campaignOf.delete(member);
        this.join(c, member);
      }
      labels.push(`campaign:merged=${gone.id}`);
    }
    this.join(c, other);
    this.join(c, key);
    c.linked = now;
    this.campaigns.delete(c.id);                  // most recently linked last
    this.campaigns.set(c.id, c);
    return [c, [`campaign:${c.id}`].concat(labels)];
  }

  /** The campaign `key` is in or, failing that, the one named after it (which
   * it left when it was unblocked). */
  campaignFor(key) {
    return this.campaigns.get(this.campaignOf.get(key) || `c-${key}`) || null;
  }

  /** Add `key` to `c`, unless it is there already or `c` is full. */
  join(c, key) {
    if (!c.members.includes(key) && c.members.length < CAMPAIGN_SIZE) {
      c.members.push(key);
      this.campaignOf.set(key, c.id);
    }
  }

  /** Forget campaigns not linked within the longer of campaignWindow and
   * sequenceWindow, and the least recently linked while the addresses in them
   * outnumber maxTracks. */
  pruneCampaigns(now) {
    for (const c of Array.from(this.campaigns.values())) {
      if (c.linked + this.campaignLife > now && this.campaignOf.size <= this.cfg.maxTracks) break;
      this.campaigns.delete(c.id);
      for (const member of c.members) this.campaignOf.delete(member);
    }
  }

  // ---- sequences -----------------------------------------------------------------------
  /** Whether a missing `path` is one the enumeration sensor counts. */
  isGuess(path, npath) {
    return !under(path, this.enumSkip) && !this.enumSkipExt.has(extension(npath));
  }

  /** Add `npath` to the client's sequence (sequenceWindow), unless it is one
   * of the last sequenceLength - 1 there, so that no run holds a path twice.
   * A blocked client's run its sequence now ends with is kept; for any other,
   * returns the blocked client one kept that run, if any (null otherwise): it
   * is carrying on where that one left off. */
  sequence(t, key, npath, now, blocked) {
    const n = this.cfg.sequenceLength;
    if (t.seq === null || now - t.seqAt > this.cfg.sequenceWindow) t.seq = [];   // none yet, or too long ago
    if (t.seq.slice(Math.max(t.seq.length - n + 1, 0)).includes(npath)) return null;
    if (t.seq.length >= SEQ_MEMORY) t.seq.shift();
    t.seq.push(npath);
    t.seqAt = now;
    if (t.seq.length < n) return null;
    const run = t.seq.slice(-n).join("\0");
    if (blocked) {
      this.keepRun(run, key, now);
      return null;
    }
    const kept = this.runs.get(run);
    if (kept === undefined || kept[1] <= now || kept[0] === key || ip.keyInNets(kept[0], this.allowed)) return null;
    return kept[0];
  }

  /** Keep `run`, from the sequence of the blocked client `key`, for
   * sequenceWindow; at most maxTracks runs, the earliest dropped first. */
  keepRun(run, key, now) {
    this.runs.delete(run);
    this.runs.set(run, [key, now + this.cfg.sequenceWindow]);
    for (const [r, [, until]] of this.runs) {
      if (this.runs.size <= this.cfg.maxTracks && until > now) break;
      this.runs.delete(r);
    }
  }

  /** Block every address in `c` not blocked already, until the block on
   * `key`, whose request linked it, ends. */
  fanOut(c, key, now) {
    let until = 0;
    for (const k of this.covering(key, true)) until = Math.max(until, this.blocks.get(k) || 0);
    if (until <= now) return;
    if (this.blocks.size + c.members.length >= this.cfg.maxBlocks) this.pruneBlocks(now);
    const enforce = this.cfg.mode === "enforce";
    for (const member of c.members) {
      if (member === key || ip.keyInNets(member, this.allowed) || this.blocked(member, now)) continue;
      this.setBlock(member, until);
      this.stats.blocked += 1;
      this.emit("block", member, this.cfg.blockScore, [`campaign:${c.id}`, `campaign:linked-by=${key}`], "-", "-",
        "", "-", enforce, this.info(member));
    }
  }

  /** What an event about a client carries besides its request: when the
   * client was first seen, if its track is still held, and when the tripwire
   * token it presented, if any, was given. */
  info(key, wire = null) {
    const out = {};
    const t = this.tracks.get(key);
    if (t !== undefined) out.first = isoSeconds(t.first);
    if (wire !== null) out.issued = isoSeconds(wire.issued);
    return out;
  }

  // ---- command post --------------------------------------------------------------------
  /** Active blocks: {network: expiry in Unix seconds}. */
  blocklist() {
    const now = this.clock();
    for (const [key, until] of Array.from(this.blocks)) if (until <= now) this.dropBlock(key);
    return Object.fromEntries(this.blocks);
  }

  /** Lift the block on `addr`, including a wider IPv6 prefix that covers it,
   * forget its score and its past blocks, take it out of its campaign, and
   * forget the runs of its sequence kept to link others. */
  unblock(addr) {
    const key = ip.trackKey(addr);
    this.tracks.delete(key);
    for (const [run, [k]] of Array.from(this.runs)) if (k === key) this.runs.delete(run);
    this.strikes.delete(key);       // its next block, if any, is a first one again
    const c = this.campaigns.get(this.campaignOf.get(key) || "");
    this.campaignOf.delete(key);
    if (c !== undefined) {
      c.members.splice(c.members.indexOf(key), 1);
      if (!c.members.length) this.campaigns.delete(c.id);
    }
    return this.covering(key, true).filter((k) => this.dropBlock(k)).length > 0;
  }

  /** Whether an event that can come with every request may be logged for
   * track t (eventBudget): null to hold it back, else what it carries
   * besides: {held: n} on the first after a window in which n were held. */
  eventDue(t, now) {
    const budget = this.cfg.eventBudget;
    if (!budget || t === undefined || t === null) return {};
    const out = {};
    if (!t.evAt || now - t.evAt >= this.cfg.halfLife) {
      if (t.evHeld) out.held = t.evHeld;
      t.evAt = now;
      t.evN = 0;
      t.evHeld = 0;
    }
    if (t.evN >= budget) {
      t.evHeld += 1;
      return null;
    }
    t.evN += 1;
    return out;
  }

  emit(action, clientIp, score, labels, method, path, ua, ref, enforced, extra = null) {
    const { logger, onEvent } = this.cfg;
    if (!logger && !onEvent) return;
    const event = {
      ts: isoSeconds(this.clock()), action, enforced, ip: clientIp, score: Math.round(score * 10) / 10, hits: labels,
      method, path: py.cpSlice(path, 512), ua: py.cpSlice(ua, 256), ref, ...(extra || {}),
    };
    const line = this.chain ? this.chain.seal(event) : JSON.stringify(event);
    if (logger) logger.warn(line);
    if (onEvent) {
      try {
        onEvent(event, line);
      } catch (e) {
        if (logger) logger.warn(`artex-shield: onEvent callback failed: ${e && e.stack ? e.stack : e}`);
      }
    }
  }

  // ---- tracking ------------------------------------------------------------------------
  track(key, now) {
    let t = this.tracks.get(key);
    if (t === undefined) {
      t = new Track(now, this.history, this.cfg.slowEnumBudget);
      this.tracks.set(key, t);
      const remembered = this.strikes.get(key);
      if (remembered !== undefined && remembered[1] > now) [t.strikes, t.strikesUntil] = remembered;
      while (this.tracks.size > this.cfg.maxTracks) this.tracks.delete(this.tracks.keys().next().value);
    } else {
      this.tracks.delete(key);
      this.tracks.set(key, t);
    }
    return t;
  }

  covering(key, wide = false) {
    const keys = [key];
    if (key.includes(":") && (wide || this.wide)) {
      for (let k = ip.wider(key); k; k = ip.wider(k)) keys.push(k);
    }
    return keys;
  }

  blocked(key, now) {
    for (const k of this.covering(key)) {
      const until = this.blocks.get(k);
      if (until === undefined) continue;
      if (until > now) return true;
      this.dropBlock(k);
    }
    return false;
  }

  decay(t, now) {
    const dt = now - t.updated;
    if (dt > 0) {
      const factor = 0.5 ** (dt / this.cfg.halfLife);
      t.hard *= factor;
      t.softPoints *= factor;
      if (t.score < 0.5) {
        t.hard = 0;
        t.softPoints = 0;
      }
    }
    t.updated = now;
  }

  softDue(t, label, now) {
    const last = t.soft.get(label);
    if (last !== undefined && now - last < this.cfg.halfLife) return false;
    t.soft.set(label, now);
    return true;
  }
}

module.exports = { Shield, Decision, headerMap };
