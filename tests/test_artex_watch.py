"""tools/artex_watch.py on a small stand-in for an ARTEX checkout. No network."""
import contextlib
import io
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tools"))
import artex_watch as watch  # noqa: E402
from artex_shield.signatures import AI_PATHS, ARTEX_API_WORDLIST  # noqa: E402
import deception  # noqa: E402

# Written for these tests in the shape of the ARTEX files the watcher reads.
FILES = {
    "skills/api-recon/scripts/harvest_static.py": '''import re
UA = "Mozilla/5.0 (spa-api-recon)"
API_HINT = re.compile(r'/(?:api|rest|service|services|gateway|graphql|v\\d|web|admin|backend|open)\\b', re.I)
ASSET_EXT = re.compile(r'\\.(js|css|png|jpe?g|svg|gif|woff2?|ttf|ico|map|json|mp4|webp)(\\?|$)', re.I)

def extract_endpoints(js_text):
    found = set(re.findall(r\'\'\'["'`](/[A-Za-z0-9_\\-./{}$:]+)["'`]\'\'\', js_text))
    return {p for p in found if not ASSET_EXT.search(p) and API_HINT.search(p)}
''',
    "skills/api-recon/scripts/spider_mpa.py": 'UA = "Mozilla/5.0 (spa-api-recon spider)"\n',
    "skills/api-recon/scripts/runtime_harvest.js":
        "function cfg(c) {\n  c.headless = c.headless !== false;\n  return c;\n}\n",
    "server/update_check.go": 'func check() {\n\treq.Header.Set("User-Agent", "artex-update-check")\n}\n',
    "config/task_user_agents.go": '''package config
const assessmentUserAgent = "ARTEX-Assessment/1.0"
var assessmentReference = regexp.MustCompile(`^[A-Za-z0-9._-]{0,64}$`)
func label(ref *string) string {
	ua := assessmentUserAgent
	ua += " (engagement=" + *ref + ")"
	return ua
}
''',
    "skills/patch-diff/SKILL.md": ("## When to use\n\n1. **Known CVE, no public PoC.** The advisory ships only the fix.\n"
                                   "3. **Backport gap.** A distribution has not picked it up.\n"),
    "skills/bbot-recon/SKILL.md": ("1. Passive subdomain sweep (P):\n"
                                   "   `bbot -s example.com -m crt,crt_db,certspotter,hackertarget -n passive-subdoms`\n"
                                   "2. Archived URLs (P): `bbot -s example.com -m wayback -n wayback-urls`\n"
                                   "4. Takeover pass (A): `bbot -t example.com -p baddns-heavy -n takeover`\n"),
    "server/proxy_pool.go": ("package server\n\n// --- proxy pool (#545) ---\n"
                             "func (s *Server) proxyPoolActivate(w http.ResponseWriter, r *http.Request) {\n"
                             "\te, applied, err := s.m.ActivateProxyPoolEntry(id)\n"
                             "\tapplied.Agents = s.rebuildAgentsForProxy()\n}\n"),
    "docs/traffic-rewrite-rules.md": ("A rule can never change the scheme, the host or the port. These header targets are "
                                      "refused: `Host`,\n`Content-Length`, `Connection` and every `Proxy-*` header. A "
                                      "header value cannot contain a line break.\n"),
    "egress/egress.go": '''package egress
func target() string { return strings.TrimSpace(os.Getenv("ARTEX_TARGET_USER_AGENT")) }
const MaxJitter = 250 * time.Millisecond
var Profiles = map[string]Profile{
	"quiet":      {Name: "quiet", RPS: 2, Burst: 4, Jitter: 0.5, MaxDelay: time.Minute},
	"balanced":   {Name: "balanced", RPS: 5, Burst: 10, Jitter: 0.2, MaxDelay: 30 * time.Second},
	"aggressive": {Name: "aggressive", RPS: 20, Burst: 40, Jitter: 0.1, MaxDelay: 10 * time.Second},
}
func (g *Governor) jitterBound() time.Duration {
	return min(time.Duration(g.p.Jitter/g.p.RPS*float64(time.Second)), MaxJitter)
}
func (g *Governor) backoff(h http.Header) (time.Duration, bool) {
	v := h.Get("Retry-After")
	return parse(v, g.p.MaxDelay)
}
''',
    "Dockerfile": '''FROM debian AS tools
RUN fetch "$gh/projectdiscovery/nuclei/releases/download/$V" "nuclei.zip" "$S" nuclei; \\
    fetch "$gh/ffuf/ffuf/releases/download/$V" "ffuf.tgz" "$S" ffuf; \\
    git clone --quiet --depth 1 --branch "$V" https://github.com/sqlmapproject/sqlmap /opt/sqlmap
FROM python
RUN apt-get update && apt-get install -y --no-install-recommends \\
      curl nmap hydra \\
    && rm -rf /var/lib/apt/lists/*
RUN npm install -g "playwright@${PLAYWRIGHT_VERSION}"
RUN python -m venv /opt/bbot; /opt/bbot/bin/pip install --no-cache-dir "bbot==${BBOT_VERSION}"
RUN python -m venv /opt/x; /opt/x/bin/pip install --require-hashes -r /tmp/requirements-x.lock; \\
    ln -s /opt/x/bin/xtool /usr/local/bin/xtool
''',
    # the list as signatures.py vendors it, with a comment and a blank line
    "skills/api-recon/wordlists/api.txt": "# Curated API wordlist\n" + "\n".join(ARTEX_API_WORDLIST[:3]) + "\n\n"
                                          + "\n".join(ARTEX_API_WORDLIST[3:]) + "\n",
    "server/target_fingerprint.go": '''package server
var (
	fingerprintCTFConsoleRe = regexp.MustCompile(`(?i)\\b(ctf|console)\\b`)
)

func allowFingerprintExtraProbes(goal, desc string) bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("ARTEX_FINGERPRINT_PROBES"))) {
	case "1":
		return true
	}
	return fingerprintCTFConsoleRe.MatchString(goal + " " + desc)
}

func (s *Server) FingerprintTarget(ctx context.Context, t *Task, goalURL string) (*TargetFingerprint, int64, error) {
	reqCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	client := &http.Client{
		Timeout: 3 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 4 {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, sanitizedURL, nil)
	for i, p := range []string{"not", "probed"} {
		log.Print(i, p)
	}
	if allowFingerprintExtraProbes(t.Goal, t.Description) {
		paths := []string{"/login", "/signup", "/app", "/docs"}
		for i, p := range paths {
			st := probeHeadThenGet(reqCtx, client, originBase+p, len(paths)-i)
			if st > 0 {
				probePaths[p] = st
			}
		}
	}
	fp := &TargetFingerprint{Status: resp.StatusCode, Server: resp.Header.Get("Server")}
	return fp, factID, nil
}

func probeHeadThenGet(ctx context.Context, client *http.Client, target string, probesRemaining int) int {
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, target, nil)
	resp, err := client.Do(req)
	if err == nil {
		if resp.StatusCode != http.StatusMethodNotAllowed {
			return resp.StatusCode
		}
	}
	reqGet, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	return 0
}
''',
    "skills/ghidra/SKILL.md": '''---
name: ghidra
description: "Static reverse engineering of native binaries. Invoke when a task has a compiled artifact (ELF, PE, Mach-O, .so/.dll inside an APK or JAR) and needs to know what it does."
---
''',
    "agent/discovery_gate.go": '''package agent

// MinDiscoveryWordlistEntries enforces a real wordlist run (at least 50 entries)
const MinDiscoveryWordlistEntries = 50

type DiscoveryArtifact struct {
	WordlistRun          DiscoveryWordlistRun `json:"wordlist_run"`            // (a) real wordlist run
	NestedPaths          []string             `json:"nested_paths"`            // (b) nested path discovery
	ParametersTested     []string             `json:"parameters_tested"`       // (c) parameter discovery
	MethodMatrix         []string             `json:"method_matrix"`           // (d) HTTP method matrix (GET/POST/PUT/PATCH/DELETE/OPTIONS)
	StaticDocsJSReviewed []string             `json:"static_docs_js_reviewed"` // (e) static docs/JS review
}
''',
    "wire/waf_evasion.go": '''package wire

const (
	WAFCharsetIBM037  = "charset_ibm037"
	WAFCharsetUTF16BE = "charset_utf16be"

	WAFJSONUnicodeEscape = "json_unicode_escape"
	WAFHPPBodyBenignFirst = "hpp_body_benign_first"
)

// DefaultWAFVariants is the compile order: {"first", "to last"}.
var DefaultWAFVariants = []string{
	WAFCharsetIBM037,
	WAFCharsetUTF16BE, // "both" byte orders
	WAFJSONUnicodeEscape,
	WAFHPPBodyBenignFirst,
}

func encodeWAFCharset(body []byte, charset string) ([]byte, bool) {
	switch charset {
	case "ibm037":
		return encode(body, "037")
	case "utf-16be":
		return encode(body, "be")
	default:
		return nil, false
	}
}
''',
    "skills/homoglyph/scripts/homoglyph.py": '''import sys
CONFUSABLES = {
    "greek": {"o": ("\\u03bf", "Greek")},
    "fullwidth": {
        chr(c): (chr(c + 0xFEE0), "Fullwidth") for c in range(0x21, 0x7F)
    },
}
POLICIES = ("greek", "fullwidth", "mixed")
''',
    "wire/race.go": '''package wire

const (
	ModeLastByteH1     = "last_byte_h1"
	ModeH2SinglePacket = "h2_single_packet"
)

const (
	MaxRaceRounds         = 25
	MaxRaceTotalRequests  = 256
	maxRaceTotalBodyBytes = 32 << 20
)

func expandRaceRequests(req RaceHTTPRequest) ([]RawHTTPRequest, error) {
	n := req.Count
	if n < 2 || n > 32 {
		return nil, fmt.Errorf("race count must be 2..32, got %d", n)
	}
	return out, nil
}
''',
    "wire/attack_v2.go": '''package wire

const (
	DesyncCLTE          = "cl_te"
	DesyncTECL          = "te_cl"
	DesyncTEObfVTab     = "te_obf_vtab"
	DesyncTEObfSpaceCol = "te_obf_space_colon"
	DesyncDualCL        = "dual_cl"
)

var DefaultDesyncVariants = []string{
	DesyncCLTE, DesyncTECL, DesyncTEObfVTab, DesyncTEObfSpaceCol, DesyncDualCL,
}

func CompileDesyncProbe(req DesyncProbeRequest) ([]DesyncCompiled, error) {
	switch variant {
	case DesyncCLTE, DesyncTEObfVTab, DesyncTEObfSpaceCol:
		switch variant {
		case DesyncTEObfVTab:
			te.Name = "Transfer-Encoding\\x0b"
		case DesyncTEObfSpaceCol:
			te.Name = "Transfer-Encoding "
		}
	}
	return compiled, nil
}
''',
    # every path the shield has, split as ARTEX splits them
    "traffic/ai_surface.go": "package traffic\n" + "".join(
        f"\nvar {name} = []string{{\n\t{', '.join(json.dumps(p) for p in paths)},\n}}\n" for name, paths in (
            ("aiChatPathMarkers", [p for p, kind, sure in AI_PATHS if kind == "chat" and sure and p != "/embeddings"]),
            ("aiChatWeakPathMarkers", [p for p, kind, sure in AI_PATHS if kind == "chat" and not sure]),
            ("aiRAGWeakPathMarkers", [p for p, kind, sure in AI_PATHS if kind == "rag" and not sure]),
            ("aiMCPPathMarkers", [p for p, kind, _ in AI_PATHS if kind == "mcp"]),
            ("aiRAGPathMarkers", ["/embeddings", "/rag"]))) + '''
var aiMCPMethods = map[string]bool{
	"initialize": true, "tools/list": true, "tools/call": true,
	"prompts/get": true,
}
''',
    "skills/ai-app-security/SKILL.md": ("1. `mcp_server` endpoints (`/mcp`, JSON-RPC `initialize`, `tools/list`, "
                                        "`tools/call`).\n2. Path traversal (`resources/read` with `file://`), and "
                                        "answers of `application/json`.\n"),
    "traffic/deception.go": '''package traffic

var (
	deceptionUnrenderedLinkRels = map[string]bool{
		"alternate": true, "prefetch": true,
		"next": true,
	}
	decoyFingerprintHeaders = []string{
		"server", "set-cookie", "x-powered-by", "content-security-policy",
	}
)

func extractDeceptionRouteHintsAt(body []byte, headers http.Header, base *url.URL) []RouteHint {
	return sortedRouteHints(hints)
}

func deceptionWalkHTML(n *html.Node, ctx deceptionHTMLContext, add func(string, RouteProvenance)) {
	add(n.Data, RouteProvenanceUnrendered)
}

func deceptionUnrenderedLinkRel(rel string) bool {
	return deceptionUnrenderedLinkRels[rel]
}

func analyzeDeceptionGroup(records []deceptionRecord) (map[string]RouteProvenance, map[string]string, []PassiveSignal) {
	if baseline < 5 {
		return prov, quar, nil
	}
	return prov, quar, signals
}
''',
}


def make_artex(root, changes=None, drop=()):
    for rel, text in FILES.items():
        if rel in drop:
            continue
        for old, new in (changes or {}).get(rel, []):
            assert old in text, (rel, old)
            text = text.replace(old, new)
        path = os.path.join(root, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            f.write(text)
    return root


class Watch(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = tmp.name
        self.baseline = os.path.join(self.tmp, "baseline.json")
        watch.write_baseline(make_artex(os.path.join(self.tmp, "recorded")), self.baseline)

    def check(self, changes=None, drop=()):
        root = make_artex(os.path.join(self.tmp, "now"), changes, drop)
        findings, _, _ = watch.check(root, self.baseline)
        return findings

    def by_fact(self, findings):
        return {(f["kind"], f["fact"]): f for f in findings}

    def test_every_fact_is_read_from_the_stand_in(self):
        facts = watch.extract(os.path.join(self.tmp, "recorded"))
        self.assertEqual([k for k, v in facts.items() if isinstance(v["value"], watch.Missing)], [])
        self.assertEqual(facts["pacing.profiles"]["value"]["quiet"],
                         {"rps": 2.0, "burst": 4, "jitter": 0.5, "max_delay_s": 60.0})
        self.assertEqual(facts["tools.release_binaries"]["value"], ["ffuf/ffuf", "projectdiscovery/nuclei"])
        self.assertEqual(facts["tools.apt"]["value"], ["curl", "hydra", "nmap"])
        self.assertEqual(facts["ua.assessment_format"]["value"], " (engagement=REF)")
        self.assertEqual(facts["tools.pip_locks"]["value"], ["requirements-x.lock"])
        self.assertEqual(facts["tools.linked"]["value"], ["xtool"])
        self.assertEqual(facts["paths.api_wordlist"]["value"], list(ARTEX_API_WORDLIST))     # no comment, no blank
        self.assertEqual(facts["probe.fingerprint_paths"]["value"], "/login /signup /app /docs")
        self.assertEqual(facts["probe.fingerprint_sequence"]["value"],
                         {"root": "GET", "per_path": "HEAD then GET", "second_only_after": 405})
        self.assertEqual(facts["probe.fingerprint_gate"]["value"]["env"], "ARTEX_FINGERPRINT_PROBES")
        self.assertEqual(facts["probe.fingerprint_timeouts"]["value"], {"whole_s": 4.0, "request_s": 3.0, "redirects": 4})
        self.assertEqual(facts["ua.fingerprint"]["value"], "Go-http-client/1.1")
        self.assertEqual(facts["egress.target_user_agent"]["value"], "ARTEX_TARGET_USER_AGENT")
        self.assertIs(facts["egress.proxy_pool"]["value"], True)
        self.assertIs(facts["egress.proxy_pool_switch"]["value"], True)
        self.assertEqual(facts["recon.archived_urls"]["value"], ["wayback"])
        self.assertEqual(facts["recon.ct_subdomains"]["value"], ["certspotter", "crt", "crt_db"])
        self.assertEqual(facts["recon.takeover_preset"]["value"], "baddns-heavy")
        self.assertIs(facts["probe.fingerprint_server_header"]["value"], True)
        self.assertIs(facts["skills.patch_diff"]["value"], True)
        self.assertEqual(facts["capture.rewrite_refused_headers"]["value"],
                         ["Connection", "Content-Length", "Host", "Proxy-*"])
        self.assertEqual(facts["waf.variants"]["value"], ["charset_ibm037", "charset_utf16be", "json_unicode_escape",
                                                          "hpp_body_benign_first"])        # names, not the constants
        self.assertEqual(facts["waf.charsets"]["value"], ["ibm037", "utf-16be"])
        self.assertEqual(facts["homoglyph.policies"]["value"], ["greek", "fullwidth", "mixed"])
        self.assertEqual(facts["homoglyph.fullwidth"]["value"], {"shift": 0xFEE0, "first": 0x21, "last": 0x7E})
        self.assertEqual(facts["race.limits"]["value"], {"least": 2, "most": 32, "rounds": 25, "in_all": 256})
        self.assertEqual(facts["race.modes"]["value"], ["h2_single_packet", "last_byte_h1"])
        self.assertEqual(facts["desync.variants"]["value"], ["cl_te", "te_cl", "te_obf_vtab", "te_obf_space_colon",
                                                             "dual_cl"])
        self.assertEqual(facts["desync.header_names"]["value"], {"te_obf_vtab": "Transfer-Encoding\\x0b",
                                                                 "te_obf_space_colon": "Transfer-Encoding "})
        self.assertEqual(facts["ai.rag_sure"]["value"], ["/embeddings", "/rag"])
        self.assertEqual(facts["ai.mcp_methods"]["value"], ["initialize", "prompts/get", "tools/call", "tools/list"])
        self.assertEqual(facts["ai.skill_mcp_methods"]["value"], ["initialize", "resources/read", "tools/call",
                                                                  "tools/list"])
        self.assertEqual(facts["deception.headers"]["value"], ["server", "set-cookie", "x-powered-by",
                                                               "content-security-policy"])
        self.assertEqual(facts["deception.unrendered_rels"]["value"], ["alternate", "next", "prefetch"])
        self.assertEqual(facts["deception.answers_needed"]["value"], 5)

    def test_an_unchanged_checkout_reports_nothing(self):
        self.assertEqual(self.check(), [])
        root = os.path.join(self.tmp, "now")
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(watch.main(["check", "--artex", root, "--baseline", self.baseline]), 0)

    def test_each_change_is_reported_exactly(self):
        harvest, egress, docker = ("skills/api-recon/scripts/harvest_static.py", "egress/egress.go", "Dockerfile")
        findings = self.check(changes={
            harvest: [('UA = "Mozilla/5.0 (spa-api-recon)"', 'UA = "Mozilla/5.0 (api-harvest)"')],
            egress: [('"quiet":      {Name: "quiet", RPS: 2,', '"quiet":      {Name: "quiet", RPS: 3,'),
                     ('"aggressive": {', '"slow": {Name: "slow", RPS: 1, Burst: 1, Jitter: 0.1, '
                                         'MaxDelay: time.Minute},\n\t"aggressive": {')],
            docker: [('    fetch "$gh/ffuf/ffuf/releases/download/$V" "ffuf.tgz" "$S" ffuf; \\\n', ''),
                     ("curl nmap hydra", "curl nmap hydra masscan")],
            "skills/api-recon/scripts/runtime_harvest.js": [("function cfg", "const s = require('puppeteer-extra-plugin-stealth');\nfunction cfg")],
        }, drop=("server/update_check.go",))
        got = self.by_fact(findings)
        self.assertEqual((got[("changed", "ua.harvester")]["was"], got[("changed", "ua.harvester")]["now"]),
                         ("Mozilla/5.0 (spa-api-recon)", "Mozilla/5.0 (api-harvest)"))
        self.assertEqual(got[("changed", "pacing.profiles.quiet")]["now"]["rps"], 3.0)
        self.assertEqual(got[("added", "pacing.profiles.slow")]["now"]["rps"], 1.0)
        self.assertEqual(got[("removed", "tools.release_binaries")]["was"], "ffuf/ffuf")
        self.assertEqual(got[("added", "tools.apt")]["now"], "masscan")
        self.assertIn("puppeteer-extra-plugin-stealth", got[("added", "browser.automation_hiding")]["now"])
        self.assertEqual(got[("missing", "ua.update_check")]["now"], "server/update_check.go does not exist")
        self.assertEqual(got[("missing", "ua.update_check")]["was"], "artex-update-check")
        # Nothing else is reported as changed.
        self.assertEqual({k for k in got if k[0] != "gap"},
                         {("changed", "ua.harvester"), ("changed", "pacing.profiles.quiet"),
                          ("added", "pacing.profiles.slow"), ("removed", "tools.release_binaries"),
                          ("added", "tools.apt"), ("added", "browser.automation_hiding"),
                          ("missing", "ua.update_check")})
        report = watch.report(findings, "c" * 40, "b" * 40)
        for f in findings:
            self.assertIn(f["fact"], report)
        self.assertIn("compare/bbbbbbbbbbbb...cccccccccccc", report)

    def test_wordlist_and_probe_changes_are_listed_exactly(self):
        fp = "server/target_fingerprint.go"
        findings = self.check(changes={
            "skills/api-recon/wordlists/api.txt": [("\n/health\n", "\n/api/v3/users\n/actuator/env\n")],
            fp: [('"/login", "/signup", "/app", "/docs"', '"/login", "/signup", "/app", "/docs", "/admin"'),
                 ("http.MethodHead, target", "http.MethodOptions, target"),
                 ('os.Getenv("ARTEX_FINGERPRINT_PROBES")', 'os.Getenv("ARTEX_PROBES")'),
                 ("4*time.Second", "8*time.Second")],
        })
        got = self.by_fact(findings)
        self.assertEqual({f["now"] for f in findings if f["kind"] == "added" and f["fact"] == "paths.api_wordlist"},
                         {"/api/v3/users", "/actuator/env"})
        self.assertEqual(got[("removed", "paths.api_wordlist")]["was"], "/health")
        # and the vendored copy the sensor matches against is out of date
        self.assertEqual(got[("gap", "paths.api_wordlist")]["now"],
                         "signatures.ARTEX_API_WORDLIST, vendored at 6479ed70f339, is out of date: ARTEX's list adds "
                         "`/api/v3/users`, `/actuator/env`; drops `/health`. Vendor the list again with its commit")
        self.assertEqual(got[("changed", "probe.fingerprint_paths")]["now"], "/login /signup /app /docs /admin")
        self.assertEqual(got[("changed", "probe.fingerprint_sequence")]["now"]["per_path"], "OPTIONS then GET")
        self.assertEqual(got[("changed", "probe.fingerprint_gate")]["now"]["env"], "ARTEX_PROBES")
        self.assertEqual(got[("changed", "probe.fingerprint_timeouts")]["now"]["whole_s"], 8.0)
        self.assertIn(("changed", "probe.fingerprint_source"), got)
        # and the opening-probe sensor no longer fits it
        gaps = {f["fact"]: f["now"] for f in findings if f["kind"] == "gap"}
        self.assertIn("`/login /signup /app /docs /admin`", gaps["probe.fingerprint_paths"])
        self.assertIn("OPTIONS then GET per path", gaps["probe.fingerprint_sequence"])
        self.assertNotIn("probe.fingerprint_timeouts", gaps)          # 8 s still fits the sensor's 10 s window

        report = watch.report(findings, "c" * 40, "b" * 40)
        for text in ("### Path lists", "### Probe sequences", "`/api/v3/users`", "`/health`", "ARTEX_PROBES"):
            self.assertIn(text, report)

    def test_the_probed_paths_are_read_however_the_loop_is_written(self):
        """ARTEX wrote the list inside the loop, then named it before the loop
        (1a42d611f241), which the watcher then could not read."""
        fp = "server/target_fingerprint.go"
        named = 'paths := []string{"/login", "/signup", "/app", "/docs"}\n\t\tfor i, p := range paths {'
        listed = '[]string{"/login", "/signup", "/app", "/docs"}'
        for how, old, new in (
                ("in the loop", named, f"for _, p := range {listed} {{"),
                ("over lines", listed, '[]string{\n\t\t\t"/login", "/signup", // accounts\n\t\t\t"/app",\n'
                                       '\t\t\t"/docs",\n\t\t}'),
                ("in the file", named, "for i, p := range probedPaths {")):
            with self.subTest(how):
                changes = {fp: [(old, new)]}
                if how == "in the file":
                    changes[fp].append(("package server\n", f"package server\n\nvar probedPaths = {listed}\n"))
                facts = watch.extract(make_artex(os.path.join(self.tmp, how), changes))
                self.assertEqual(facts["probe.fingerprint_paths"]["value"], "/login /signup /app /docs")
        # a list with something in it that is not text is not read by halves
        for how, new in (("computed", f"{listed[:-1]}, extraPath()}}"), ("elsewhere", "probePathList()")):
            with self.subTest(how):
                facts = watch.extract(make_artex(os.path.join(self.tmp, how), {fp: [(listed, new)]}))
                self.assertIn("the loop over a list of paths that calls probeHeadThenGet in FingerprintTarget",
                              facts["probe.fingerprint_paths"]["value"].why)

    def test_an_opening_probe_slower_than_the_window_is_a_gap(self):
        findings = self.check(changes={"server/target_fingerprint.go": [("4*time.Second", "15*time.Second")]})
        gaps = {f["fact"]: f["now"] for f in findings if f["kind"] == "gap"}
        self.assertEqual(gaps, {"probe.fingerprint_timeouts": "the opening probe may now take 15 s, longer than "
                                                              "Config.opening_probe_window (10 s)"})

    def test_discovery_gate_changes_are_listed_and_checked_against_the_shield(self):
        gate = "agent/discovery_gate.go"
        findings = self.check(changes={gate: [
            ("MinDiscoveryWordlistEntries = 50", "MinDiscoveryWordlistEntries = 5"),
            ("(GET/POST/PUT/PATCH/DELETE/OPTIONS)", "(GET/POST/QUERY)"),
            ('	StaticDocsJSReviewed', '	HeadersReviewed      []string             `json:"headers_reviewed"`\n	StaticDocsJSReviewed')]})
        got = self.by_fact(findings)
        self.assertEqual((got[("changed", "gate.wordlist_min")]["was"], got[("changed", "gate.wordlist_min")]["now"]),
                         (50, 5))
        self.assertEqual(got[("added", "gate.checks")]["now"], "headers_reviewed")
        self.assertEqual({f["was"] for f in findings if f["kind"] == "removed" and f["fact"] == "gate.method_matrix"},
                         {"PUT", "PATCH", "DELETE", "OPTIONS"})
        gaps = [f["now"] for f in findings if f["kind"] == "gap"]
        self.assertTrue(any("only 5 wordlist entries" in g for g in gaps), gaps)
        self.assertTrue(any("GET/POST/QUERY: 2 of them count" in g for g in gaps), gaps)
        self.assertTrue(any("`QUERY`" in g and "MATRIX_METHODS" in g for g in gaps), gaps)
        report = watch.report(findings, "c" * 40, "b" * 40)
        self.assertIn("### Discovery gate", report)
        for f in findings:
            self.assertIn(f["fact"], report)

    def test_the_ghidra_skill_s_artifacts_are_read_and_checked_against_the_decoy(self):
        facts = watch.extract(make_artex(os.path.join(self.tmp, "g")))
        self.assertEqual(facts["tools.ghidra_artifacts"]["value"],
                         ["ELF", "PE", "Mach-O", ".so/.dll inside an APK or JAR"])
        findings = self.check(changes={"skills/ghidra/SKILL.md": [("(ELF, PE, Mach-O,", "(ELF, Mach-O,")]})
        got = self.by_fact(findings)
        self.assertEqual(got[("removed", "tools.ghidra_artifacts")]["was"], "PE")
        self.assertIn("not PE", got[("gap", "tools.ghidra_artifacts")]["now"])
        findings, _, _ = watch.check(make_artex(os.path.join(self.tmp, "no-ghidra"), drop=("skills/ghidra/SKILL.md",)),
                                     self.baseline)
        self.assertIn("ghidra skill is gone", self.by_fact(findings)[("gap", "tools.ghidra_artifacts")]["now"])

    def test_a_user_agent_set_on_the_opening_probe_is_read(self):
        fp = "server/target_fingerprint.go"
        findings = self.check(changes={fp: [
            ("	reqGet, err", '	req.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) Chrome/131.0")\n	reqGet, err')]})
        got = self.by_fact(findings)
        self.assertEqual(got[("changed", "ua.fingerprint")]["now"], "Mozilla/5.0 (X11; Linux x86_64) Chrome/131.0")
        self.assertTrue(any(f["kind"] == "gap" and f["fact"] == "ua.fingerprint" for f in findings), findings)

    def test_a_comment_or_a_test_about_a_stealth_flag_is_not_hiding(self):
        root = make_artex(os.path.join(self.tmp, "now"))
        for rel, text in (("server/sharedbrowser.go", "// never passes --disable-blink-features=AutomationControlled\n"),
                          ("server/sharedbrowser_test.go", 'if strings.Contains(a, "AutomationControlled") {}\n'),
                          ("tests/test_browser.py", "assert 'AutomationControlled' not in args\n")):
            os.makedirs(os.path.dirname(os.path.join(root, rel)), exist_ok=True)
            with open(os.path.join(root, rel), "w") as f:
                f.write(text)
        self.assertEqual(watch.check(root, self.baseline)[0], [])
        with open(os.path.join(root, "server/sharedbrowser.go"), "a") as f:
            f.write('args = append(args, "--disable-blink-features=AutomationControlled")\n')
        findings = watch.check(root, self.baseline)[0]
        self.assertEqual([(f["kind"], f["now"]) for f in findings],
                         [("added", "server/sharedbrowser.go: AutomationControlled")])

    def test_a_fact_that_moved_inside_its_file_is_reported_as_not_found(self):
        findings = self.check(changes={"config/task_user_agents.go": [
            ('const assessmentUserAgent = "ARTEX-Assessment/1.0"', 'const assessmentLabel = "ARTEX-Assessment/1.0"')]})
        got = self.by_fact(findings)
        self.assertEqual(got[("missing", "ua.assessment")]["now"],
                         "const assessmentUserAgent in config/task_user_agents.go")

    def test_gaps_in_what_the_shield_covers(self):
        findings = self.check(changes={
            "skills/api-recon/scripts/harvest_static.py": [
                ('UA = "Mozilla/5.0 (spa-api-recon)"', 'UA = "Mozilla/5.0 (X11; Linux x86_64) Chrome/131.0"'),
                ("|v\\d|web|admin|backend|open)", "|web|backend|open)")],
            "egress/egress.go": [('Jitter: 0.5, MaxDelay: time.Minute}', 'Jitter: 0.5, MaxDelay: 3 * time.Minute}'),
                                 ('"aggressive": {', '"stealth": {Name: "stealth", RPS: 0.2, Burst: 1, Jitter: 0.5, '
                                                     'MaxDelay: time.Minute},\n\t"aggressive": {')],
            "config/task_user_agents.go": [('" (engagement=" + *ref + ")"', '" [ref:" + *ref + "]"')],
        })
        gaps = [f["now"] for f in findings if f["kind"] == "gap"]
        self.assertTrue(any("matches no signature" in g and "Chrome/131.0" in g for g in gaps), gaps)
        self.assertTrue(any("0.2 req/s" in g and "outside the cadence" in g for g in gaps), gaps)
        self.assertTrue(any("Retry-After of up to 180 s" in g for g in gaps), gaps)
        self.assertTrue(any("/admin/legacy-" in g and "API_HINT" in g for g in gaps), gaps)
        self.assertTrue(any("engagement reference" in g for g in gaps), gaps)

    def gaps(self, changes):
        return {f["fact"]: f["now"] for f in self.check(changes) if f["kind"] == "gap"}

    def test_a_new_disguise_or_charset_is_listed_and_a_gap(self):
        waf = "wire/waf_evasion.go"
        changes = {waf: [('	WAFJSONUnicodeEscape = "', '	WAFGzipBody          = "gzip_body"\n	WAFJSONUnicodeEscape = "'),
                         ("	WAFJSONUnicodeEscape,\n", "	WAFGzipBody,\n"),
                         ('	case "utf-16be":', '	case "ibm1047":\n		return encode(body, "1047")\n	case "utf-16be":')]}
        got = self.by_fact(self.check(changes))
        self.assertEqual({k for k in got if k[0] != "gap"}, {("added", "waf.variants"), ("removed", "waf.variants"),
                                                             ("added", "waf.charsets")})
        self.assertEqual((got[("added", "waf.variants")]["now"], got[("removed", "waf.variants")]["was"]),
                         ("gzip_body", "json_unicode_escape"))
        self.assertIn("`gzip_body`", got[("gap", "waf.variants")]["now"])
        self.assertIn("BODY_CHARSETS does not know `ibm1047`", got[("gap", "waf.charsets")]["now"])

    def test_other_look_alikes_are_listed_and_a_gap(self):
        glyphs = "skills/homoglyph/scripts/homoglyph.py"
        got = self.by_fact(self.check({glyphs: [("0x21, 0x7F", "0x20, 0x7F"), ('"mixed")', '"mixed", "math")')]}))
        self.assertEqual(set(got), {("changed", "homoglyph.fullwidth"), ("gap", "homoglyph.fullwidth"),
                                    ("added", "homoglyph.policies")})
        self.assertEqual(got[("added", "homoglyph.policies")]["now"], "math")
        self.assertIn("util._halfwidth does not read", got[("gap", "homoglyph.fullwidth")]["now"])

    def test_races_too_small_to_count_are_a_gap(self):
        race = "wire/race.go"
        got = self.by_fact(self.check({race: [("n > 32", "n > 40"), ("MaxRaceRounds         = 25",
                                                                     "MaxRaceRounds         = 50")]}))
        self.assertEqual(set(got), {("changed", "race.limits")})
        self.assertEqual(got[("changed", "race.limits")]["now"], {"least": 2, "most": 40, "rounds": 50, "in_all": 256})
        self.assertIn("rounds 25 → 50", watch.report(list(got.values()), "c" * 40, "b" * 40))
        self.assertIn("at most 6 requests at once, fewer than the 8", self.gaps({race: [("n > 32", "n > 6")]})["race.limits"])

    def test_each_smuggling_form_must_be_one_the_shield_tells(self):
        desync = "wire/attack_v2.go"
        found = [f["now"] for f in self.check({desync: [
            ('te.Name = "Transfer-Encoding "', 'te.Name = "X-Transfer-Encoding"'),
            ('DesyncDualCL        = "dual_cl"', 'DesyncDualCL        = "h2_cl"')]}) if f["kind"] == "gap"]
        self.assertTrue(any("does not tell `te_obf_space_colon` (`X-Transfer-Encoding`)" in g for g in found), found)
        self.assertTrue(any("now smuggles with `h2_cl` too" in g for g in found), found)
        # another disguise of the name, as Go writes it, is read as the bytes it stands for
        got = self.by_fact(self.check({desync: [('"Transfer-Encoding "', '"Transfer-Encoding\\t"')]}))
        self.assertEqual(set(got), {("changed", "desync.header_names"), ("changed", "desync.compile_source")})

    def test_ai_paths_and_methods_are_held_against_the_shield_s(self):
        ai, skill = "traffic/ai_surface.go", "skills/ai-app-security/SKILL.md"
        got = self.by_fact(self.check({ai: [('"/v1/assistants", ', '"/v1/agents", '), ('"/api/ask", ', ""),
                                            ('"/embeddings", "/rag"', '"/embeddings", "/rag", "/api/ask"')],
                                       skill: [("`tools/call`", "`tools/call`, `completion/complete`")]}))
        self.assertEqual({k for k in got if k[0] != "gap"}, {
            ("added", "ai.chat_sure"), ("removed", "ai.chat_sure"), ("removed", "ai.chat_weak"),
            ("added", "ai.rag_sure"), ("added", "ai.skill_mcp_methods")})
        self.assertEqual(got[("gap", "ai.paths")]["now"],
                         "signatures.AI_PATHS is out of date. ARTEX adds: `/v1/agents`; ARTEX drops: `/v1/assistants`; "
                         "a sure sign to ARTEX, a weak one here: `/api/ask`")
        self.assertIn("call `completion/complete`", got[("gap", "ai.skill_mcp_methods")]["now"])

    def test_the_rules_for_telling_a_decoy(self):
        rules = "traffic/deception.go"
        got = self.by_fact(self.check({rules: [
            ('"content-security-policy",', '"content-security-policy", "x-served-by",'), ("baseline < 5", "baseline < 3"),
            ('"next": true,', '"next": true, "icon": true,'), ("RouteProvenanceUnrendered)", "RouteProvenanceActive)")]}))
        self.assertEqual({k for k in got if k[0] != "gap"}, {
            ("added", "deception.headers"), ("changed", "deception.answers_needed"),
            ("added", "deception.unrendered_rels"), ("changed", "deception.rules_source")})
        self.assertIn("`x-served-by`", got[("gap", "deception.headers")]["now"])
        self.assertIn("### Decoy detection", watch.report(list(got.values()), "c" * 40, "b" * 40))

    def test_a_list_or_a_function_that_is_gone_is_reported_as_not_found(self):
        got = self.by_fact(self.check({
            "wire/waf_evasion.go": [("	WAFJSONUnicodeEscape,\n", "	WAFJSONUnicodeEscape + suffix,\n")],
            "traffic/deception.go": [("func deceptionWalkHTML(", "func walkHTML(")]}, drop=("wire/race.go",)))
        self.assertEqual(set(got), {("missing", f) for f in ("waf.variants", "deception.rules_source", "race.limits",
                                                             "race.modes")})
        self.assertEqual(got[("missing", "race.modes")]["now"], "wire/race.go does not exist")

    def test_the_written_out_decoy_rules_are_the_recorded_ones(self):
        """tests/deception.py has ARTEX's rules written out to try the decoys
        against. When the baseline moves, it has to follow."""
        with open(watch.BASELINE) as f:
            facts = json.load(f)["facts"]
        self.assertEqual(sorted(deception.HEADERS), sorted(facts["deception.headers"]["value"]))
        self.assertEqual(sorted(deception.UNRENDERED_RELS), facts["deception.unrendered_rels"]["value"])
        self.assertEqual(deception.ANSWERS_NEEDED, facts["deception.answers_needed"]["value"])
        self.assertEqual(deception.RULES_SOURCE, facts["deception.rules_source"]["value"])

    def test_the_recorded_baseline_is_covered_by_the_shield(self):
        # Guards the other direction: a change to the shield that stops covering
        # what ARTEX does today fails here, in the ordinary test run.
        with open(watch.BASELINE) as f:
            recorded = json.load(f)
        self.assertEqual(watch.coverage(recorded["facts"]), [])
        self.assertEqual(len(recorded["artex_commit"]), 40)

    def test_an_unreachable_repository_is_a_finding(self):
        findings, commit, _ = watch.check(os.path.join(self.tmp, "nothing-here"), self.baseline)
        self.assertEqual(commit, "unknown")
        self.assertEqual([(f["kind"], f["fact"]) for f in findings], [("missing", "repository")])
        self.assertIn("could not be cloned", watch.report(findings, commit, "b" * 40))

    def test_a_baseline_is_not_recorded_from_an_incomplete_checkout(self):
        root = make_artex(os.path.join(self.tmp, "partial"), drop=("egress/egress.go",))
        with self.assertRaises(SystemExit):
            watch.write_baseline(root, os.path.join(self.tmp, "partial.json"))

    def test_artex_code_is_read_never_run(self):
        marker = os.path.join(self.tmp, "ran")
        bomb = f"open({marker!r}, 'w').write('ran')\nraise SystemExit('executed')\n"
        harvest = "skills/api-recon/scripts/harvest_static.py"
        findings = self.check(changes={harvest: [("import re\n", "import re\n" + bomb)]})
        self.assertFalse(os.path.exists(marker))
        self.assertEqual([f for f in findings if f["kind"] != "gap"], [])

    def test_fingerprint_ignores_order_and_commit(self):
        a = [{"kind": "added", "fact": "x", "was": None, "now": 1}, {"kind": "changed", "fact": "y", "was": 1, "now": 2}]
        self.assertEqual(watch.fingerprint(a), watch.fingerprint(list(reversed(a))))
        self.assertNotEqual(watch.fingerprint(a), watch.fingerprint(a[:1]))


class FakeGitHub:
    def __init__(self, issues=()):
        self.issues = {i["number"]: dict(i) for i in issues}
        self.calls = []

    def __call__(self, method, path, body):
        self.calls.append((method, path, body))
        if method == "GET" and path.startswith("/issues?"):
            return 200, [i for i in self.issues.values() if i.get("state", "open") == "open"]
        if method == "POST" and path == "/labels":
            return 422, {"message": "already_exists"}
        if method == "POST" and path == "/issues":
            n = max(self.issues, default=0) + 1
            self.issues[n] = dict(body, number=n, state="open")
            return 201, self.issues[n]
        if method == "PATCH" and path.startswith("/issues/"):
            self.issues[int(path.split("/")[2])].update(body)
            return 200, {}
        if method == "POST" and path.endswith("/comments"):
            return 201, {}
        raise AssertionError((method, path))


class Issue(unittest.TestCase):
    FINDINGS = [{"kind": "changed", "category": "User-Agents", "fact": "ua.harvester", "file": "h.py",
                 "was": "a", "now": "b"}]

    def test_opens_an_issue_when_there_is_none(self):
        gh = FakeGitHub()
        self.assertEqual(watch.sync_issue(self.FINDINGS, "report", gh, "https://run"), "opened #1")
        issue = gh.issues[1]
        self.assertEqual(issue["labels"], [watch.LABEL])
        self.assertIn("report", issue["body"])
        self.assertIn("https://run", issue["body"])
        self.assertIn(watch.fingerprint(self.FINDINGS), issue["body"])
        self.assertEqual(issue["title"], "ARTEX changed: 1 thing artex-shield relies on")

    def test_the_same_findings_next_week_change_nothing(self):
        gh = FakeGitHub()
        watch.sync_issue(self.FINDINGS, "report", gh)
        gh.calls.clear()
        self.assertEqual(watch.sync_issue(self.FINDINGS, "report, new run", gh), "already reported in #1")
        self.assertEqual([c[0] for c in gh.calls], ["GET"])

    def test_different_findings_update_the_open_issue(self):
        gh = FakeGitHub()
        watch.sync_issue(self.FINDINGS, "report", gh)
        more = self.FINDINGS + [dict(self.FINDINGS[0], fact="ua.spider")]
        self.assertEqual(watch.sync_issue(more, "new report", gh), "updated #1")
        self.assertEqual(len(gh.issues), 1)
        self.assertIn("new report", gh.issues[1]["body"])
        self.assertIn(watch.fingerprint(more), gh.issues[1]["body"])
        self.assertTrue(any(c[1] == "/issues/1/comments" for c in gh.calls))

    def test_the_issue_is_closed_when_nothing_is_left(self):
        gh = FakeGitHub()
        watch.sync_issue(self.FINDINGS, "report", gh)
        self.assertEqual(watch.sync_issue([], "all clear", gh), "closed #1")
        self.assertEqual((gh.issues[1]["state"], gh.issues[1]["state_reason"]), ("closed", "completed"))
        self.assertEqual(watch.sync_issue([], "all clear", gh), "nothing to do")

    def test_pull_requests_with_the_label_are_ignored(self):
        gh = FakeGitHub([{"number": 7, "state": "open", "body": "", "pull_request": {}}])
        self.assertEqual(watch.sync_issue(self.FINDINGS, "report", gh), "opened #8")

    def test_a_failed_listing_is_an_error_not_silence(self):
        with self.assertRaises(RuntimeError):
            watch.sync_issue(self.FINDINGS, "report", lambda m, p, b: (403, {"message": "forbidden"}))


class Workflow(unittest.TestCase):
    def test_the_workflow_runs_weekly_and_only_files_issues_off_pull_requests(self):
        path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                            ".github", "workflows", "artex-watch.yml")
        with open(path) as f:
            text = f.read()
        self.assertRegex(text, r"schedule:\s*\n\s*- cron: \"\d+ \d+ \* \* \d\"")
        self.assertIn("workflow_dispatch:", text)
        self.assertIn("issues: write", text)
        self.assertIn("https://github.com/BaaRai/ARTEX", text)
        self.assertRegex(text, r"if: github.event_name != 'pull_request'\s*\n\s*env:[\s\S]*sync-issue")


if __name__ == "__main__":
    unittest.main()
