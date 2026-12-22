"""Check that ARTEX still behaves the way artex-shield relies on.

artex-shield is built from a reading of ARTEX's source: its User-Agents, its
pacing limits, how its static harvester picks endpoints out of JavaScript,
the path list its API recon walks, the probes it opens a task with, the
forms it disguises a payload in, how many requests it races, the requests it
smuggles with, the paths and methods it knows an AI endpoint by, the rules by
which it tells a decoy, the scanners it ships, and how its browser presents
itself. This tool reads a
checkout of ARTEX as text (it never runs ARTEX code), extracts those facts,
and compares them with tools/artex_baseline.json. It also checks that the
shield, as it is in this repository, still covers what it finds.

    python tools/artex_watch.py check --artex PATH [--report r.md] [--findings f.json]
        exit 0: nothing changed; 1: changes or gaps found (report written); 2: the check failed
    python tools/artex_watch.py baseline --artex PATH
        record what PATH contains as the new baseline
    python tools/artex_watch.py sync-issue --findings f.json --report r.md
        open, update or close the GitHub issue (needs GITHUB_TOKEN, GITHUB_REPOSITORY)

Standard library only.
"""
from __future__ import annotations

import argparse
import ast
import hashlib
import json
import math
import os
import re
import subprocess
import sys
import urllib.error
import urllib.request
from typing import Any, Callable, Dict, List, Optional, Tuple

HERE = os.path.dirname(os.path.abspath(__file__))
BASELINE = os.path.join(HERE, "artex_baseline.json")
ARTEX_URL = "https://github.com/BaaRai/ARTEX"
LABEL = "artex-drift"
MARKER = "artex-watch fingerprint:"

HARVEST = "skills/api-recon/scripts/harvest_static.py"
SPIDER = "skills/api-recon/scripts/spider_mpa.py"
RUNTIME = "skills/api-recon/scripts/runtime_harvest.js"
UPDATE = "server/update_check.go"
LABELS = "config/task_user_agents.go"
EGRESS = "egress/egress.go"
DOCKERFILE = "Dockerfile"
WORDLIST = "skills/api-recon/wordlists/api.txt"
FINGERPRINT = "server/target_fingerprint.go"
GATE = "agent/discovery_gate.go"
GHIDRA = "skills/ghidra/SKILL.md"
PROXY_POOL = "server/proxy_pool.go"
REWRITE_DOC = "docs/traffic-rewrite-rules.md"
BBOT = "skills/bbot-recon/SKILL.md"
PATCH_DIFF = "skills/patch-diff/SKILL.md"
WAF = "wire/waf_evasion.go"
HOMOGLYPH = "skills/homoglyph/scripts/homoglyph.py"
RACE = "wire/race.go"
DESYNC = "wire/attack_v2.go"
AI_SURFACE = "traffic/ai_surface.go"
AI_SKILL = "skills/ai-app-security/SKILL.md"
DECEPTION = "traffic/deception.go"
GO_DEFAULT_UA = "Go-http-client/1.1"     # what Go's net/http sends when a request sets no User-Agent

# What the shield does about each of ARTEX's WAF disguises. One that is not here is a new one.
WAF_ANSWERS = {
    "charset_ibm037": "encoding_probes, and inspect_body decodes it",
    "charset_ibm500": "encoding_probes, and inspect_body decodes it",
    "charset_utf16be": "encoding_probes, and inspect_body decodes it",
    "charset_utf16le": "encoding_probes, and inspect_body decodes it",
    "content_type_quoted_charset": "inspect_body reads the Content-Type's parameters, quoted or not",
    "content_type_extra_param": "inspect_body passes over parameters it does not know",
    "json_unicode_escape": "inspect_body decodes JSON's escapes",
    "chunked_split": "the server joins the chunks before the shield reads the body",
    "chunked_extensions": "the server drops chunk extensions before the shield reads the body",
    "multipart_quoted_boundary": "inspect_body takes the boundary, quoted or not",
    "multipart_disposition_case": "inspect_body reads part headers in any case",
    "multipart_disposition_whitespace": "inspect_body reads part headers with any white space",
    "hpp_query_benign_first": "every value of a repeated parameter is read",
    "hpp_query_blocked_first": "every value of a repeated parameter is read",
    "hpp_body_benign_first": "inspect_body reads every value of a repeated field",
    "hpp_body_blocked_first": "inspect_body reads every value of a repeated field",
}

# The lists of paths in traffic/ai_surface.go, as facts.
AI_LISTS = {"ai.chat_sure": "aiChatPathMarkers", "ai.chat_weak": "aiChatWeakPathMarkers",
            "ai.rag_sure": "aiRAGPathMarkers", "ai.rag_weak": "aiRAGWeakPathMarkers",
            "ai.mcp_sure": "aiMCPPathMarkers"}

# Code that would hide a browser's automation from the page (and so from a
# client-side check): stealth plugins, a patched navigator.webdriver, the
# Chrome switch that removes it.
HIDING = re.compile(r"puppeteer-extra-plugin-stealth|playwright-extra|playwright-stealth|undetected[-_]chromedriver"
                    r"|AutomationControlled|navigator\.webdriver|['\"]webdriver['\"]\s*[,:]|stealth\.min\.js", re.I)
HIDING_EXTENSIONS = (".js", ".mjs", ".cjs", ".ts", ".py", ".go", ".sh", ".json", ".yml", ".yaml")
# A comment saying ARTEX never passes a flag, or a test asserting it, is not code that passes it.
COMMENT_LINE = re.compile(r"\s*(?://|#|/?\*|--)")
TEST_FILE = re.compile(r"(?:^|/)(?:tests?|testdata|fixtures|__tests__)/|_test\.go$|(?:^|/)test_[^/]*\.py$"
                       r"|_test\.py$|\.(?:test|spec)\.[cm]?[jt]s$")


class Missing:
    """A fact that could not be read, and why."""

    def __init__(self, why: str):
        self.why = why

    def __eq__(self, other):
        return isinstance(other, Missing)

    def __repr__(self):
        return f"Missing({self.why!r})"


# ---- reading ARTEX ----------------------------------------------------------
def _read(root: str, rel: str) -> Optional[str]:
    try:
        with open(os.path.join(root, rel), encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return None


def _go_duration(expr: str) -> Optional[float]:
    """Seconds in a Go duration expression such as `30 * time.Second`."""
    m = re.fullmatch(r"\s*(?:(\d+(?:\.\d+)?)\s*\*\s*)?time\.(Hour|Minute|Second|Millisecond)\s*", expr)
    if not m:
        return None
    unit = {"Hour": 3600.0, "Minute": 60.0, "Second": 1.0, "Millisecond": 0.001}[m.group(2)]
    return round(float(m.group(1) or 1) * unit, 6)


def _go_func(text: str, signature: str) -> Optional[str]:
    """The source of a Go function, from its signature to the closing brace at column 0."""
    start = text.find(signature)
    if start < 0:
        return None
    end = text.find("\n}\n", start)
    return text[start:end + 2] if end >= 0 else None


def _digest(source: Optional[str]) -> Any:
    if source is None:
        return None
    normal = "\n".join(line.rstrip() for line in source.strip().splitlines())
    return "sha256:" + hashlib.sha256(normal.encode()).hexdigest()[:16]


def _py_module(text: Optional[str]) -> Optional[ast.Module]:
    if text is None:
        return None
    try:
        return ast.parse(text)
    except SyntaxError:
        return None


def _py_assign(tree: Optional[ast.Module], name: str) -> Optional[ast.expr]:
    for node in getattr(tree, "body", []):
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == name for t in node.targets):
            return node.value
    return None


def _py_string(node: Optional[ast.expr]) -> Optional[str]:
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None


def _py_regex(node: Optional[ast.expr]) -> Optional[Dict[str, Any]]:
    """{"pattern": ..., "ignorecase": ...} for `re.compile("...", re.I)`."""
    if not (isinstance(node, ast.Call) and node.args and _py_string(node.args[0]) is not None):
        return None
    flags = ast.dump(node.args[1]) if len(node.args) > 1 else ""
    flags += "".join(ast.dump(k.value) for k in node.keywords if k.arg == "flags")
    return {"pattern": node.args[0].value, "ignorecase": "'I'" in flags or "IGNORECASE" in flags}


def _py_function(tree: Optional[ast.Module], text: str, name: str) -> Optional[ast.FunctionDef]:
    for node in getattr(tree, "body", []):
        if isinstance(node, ast.FunctionDef) and node.name == name:
            return node
    return None


def _first_findall(func: Optional[ast.FunctionDef]) -> Optional[str]:
    for node in ast.walk(func) if func else ():
        if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "findall"
                and node.args and _py_string(node.args[0]) is not None):
            return node.args[0].value
    return None


def _dockerfile_tools(text: str) -> Dict[str, List[str]]:
    joined = re.sub(r"\\\n", " ", text)                     # follow line continuations
    release = re.findall(r"(?:\$gh|github\.com)/([\w.-]+/[\w.-]+)/releases/download", joined)
    clones = re.findall(r"git clone [^;&|]*?https://github\.com/([\w.-]+/[\w.-]+?)(?:\.git)?(?=[\s;\"']|$)", joined)
    pip = []
    for args in re.findall(r"pip install ([^;&|]+)", joined):
        pip += [m for m in re.findall(r"\"?([A-Za-z0-9_.-]+)(?:\[[^\]]*\])?==", args)]
    npm = []
    for args in re.findall(r"npm install -g ([^;&|]+)", joined):
        npm += re.findall(r"\"?((?:@[\w.-]+/)?[\w.-]+)@", args)
    apt = []
    for args in re.findall(r"apt-get install ((?:[^;&|])+)", joined):
        apt += [w for w in args.split() if not w.startswith("-") and re.fullmatch(r"[a-z0-9][a-z0-9.+-]+", w)]
    # Installed from a hashed lock file into a venv of its own, then linked onto
    # the PATH: bbot is installed that way.
    locks = [os.path.basename(f) for f in re.findall(r"pip install [^;&|]*?-r\s+([^\s;&|]+)", joined)]
    linked = re.findall(r"ln -s\S* \S+ /usr/(?:local/)?bin/([\w.-]+)", joined)
    return {name: sorted(set(values)) for name, values in
            (("release_binaries", release), ("git_clones", clones), ("pip", pip), ("pip_locks", locks),
             ("npm", npm), ("apt", apt), ("linked", linked))}


def _automation_hiding(root: str) -> List[str]:
    found = set()
    for base, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in (".git", "node_modules", "vendor", "dist", "build")]
        for name in files:
            if not name.endswith(HIDING_EXTENSIONS) or name == "package-lock.json":
                continue
            path = os.path.join(base, name)
            rel = os.path.relpath(path, root).replace(os.sep, "/")
            if TEST_FILE.search(rel):
                continue
            try:
                if os.path.getsize(path) > 2_000_000:
                    continue
                with open(path, encoding="utf-8", errors="replace") as f:
                    for line in f:
                        if COMMENT_LINE.match(line):
                            continue
                        for m in HIDING.finditer(line):
                            found.add(f"{rel}: {m.group(0)}")
            except OSError:
                continue
    return sorted(found)


def _wordlist(text: Optional[str]) -> Optional[List[str]]:
    if text is None:
        return None
    paths = [line.strip() for line in text.splitlines()]
    return [p for p in paths if p and not p.startswith("#")] or None


def _gate_facts(text: str) -> Dict[str, Any]:
    """The discovery gate in agent/discovery_gate.go: what a worker must have
    run on a target before it may call its routes exhausted."""
    out: Dict[str, Any] = {}
    m = re.search(r"const\s+MinDiscoveryWordlistEntries\s*=\s*(\d+)", text)
    out["wordlist_min"] = m and int(m.group(1))
    body = re.search(r"type\s+DiscoveryArtifact\s+struct\s*\{([^}]*)\}", text)
    checks = re.findall(r'`json:"(\w+)"`', body.group(1)) if body else []
    out["checks"] = checks or None
    m = re.search(r"\bMethodMatrix\b[^\n]*//[^\n]*?\(([A-Z]+(?:/[A-Z]+)+)\)", body.group(1)) if body else None
    out["method_matrix"] = m and m.group(1).split("/")
    return out


def _go_strings(body: str) -> List[str]:
    return re.findall(r'"((?:[^"\\]|\\.)*)"', body)


_GO_TOKEN = re.compile(r'"((?:[^"\\\n]|\\.)*)"|`([^`]*)`|(//[^\n]*|/\*.*?\*/)|([A-Za-z_]\w*)|(\S)', re.S)


def _go_list(text: str, name: str = "", at: int = -1) -> Optional[List[str]]:
    """The strings of a Go `name = []string{...}` (or `name := ...`), or of the
    list whose opening brace ends at `at`, in order. An item may be the name of a
    constant in the same file. None when there is no such list, it is empty, or
    an item is anything else: half a list would read as items removed."""
    if at < 0:
        m = re.search(rf"\b{name}\s*:?=\s*\[\]string\s*\{{", text)
        if not m:
            return None
        at = m.end()
    out: List[str] = []
    for m in _GO_TOKEN.finditer(text, at):
        string, raw, comment, ident, other = m.groups()
        if comment is not None or other == ",":
            continue
        if other == "}":
            return out or None
        if ident is not None:
            string = _go_const(text, ident)
        if string is None and raw is None:
            return None
        out.append(string if string is not None else raw)
    return None


def _go_const(text: str, name: str) -> Optional[str]:
    """The text of the Go string constant `name`, declared alone or in a block."""
    m = re.search(rf'^[ \t]*(?:const[ \t]+)?{name}(?:[ \t]+string)?[ \t]*=[ \t]*"((?:[^"\\\n]|\\.)*)"', text, re.M)
    return m and m.group(1)


def _go_true_keys(text: str, name: str) -> Optional[List[str]]:
    """The keys of a Go `name = map[string]bool{"a": true, ...}`, sorted."""
    m = re.search(rf"\b{name}\s*=\s*map\[string\]bool\s*\{{([^}}]*)\}}", text)
    return (m and sorted(re.findall(r'"([^"]+)"\s*:\s*true', m.group(1)))) or None


def _go_int(text: str, name: str) -> Optional[int]:
    m = re.search(rf"^[ \t]*(?:const[ \t]+)?{name}[ \t]*=[ \t]*(\d+)[ \t]*(?://.*)?$", text, re.M)
    return m and int(m.group(1))


def _go_sources(text: str, *signatures: str) -> Any:
    """One digest of several functions' sources, or None when one is gone."""
    sources = [_go_func(text, s) for s in signatures]
    return None if None in sources else _digest("\n".join(sources))


def _probed_paths(target: str, text: str) -> Optional[List[str]]:
    """The paths FingerprintTarget gives probeHeadThenGet, in order: those of the
    loop that calls it, over a list written in the loop or named before it."""
    for m in re.finditer(r"^([ \t]*)for\s+\w+\s*,\s*(\w+)\s*:=\s*range\s+(?:(\[\]string\s*\{)[^}\n]*\}|(\w+))\s*\{",
                         target, re.M):
        end = target.find(f"\n{m.group(1)}}}", m.end())
        body = target[m.end():end if end >= 0 else len(target)]
        if not re.search(rf"\bprobeHeadThenGet\([^\n]*\+\s*{m.group(2)}\b", body):
            continue
        if m.group(3):
            return _go_list(target, at=m.end(3))
        return _go_list(target, m.group(4)) or _go_list(text, m.group(4))
    return None


def _race_limits(text: str) -> Optional[Dict[str, int]]:
    """How many requests ARTEX races at once, how often, and in all."""
    expand = _go_func(text, "func expandRaceRequests(") or ""
    m = re.search(r"\bn\s*<\s*(\d+)\s*\|\|\s*n\s*>\s*(\d+)", expand)
    out = {"least": m and int(m.group(1)), "most": m and int(m.group(2)), "rounds": _go_int(text, "MaxRaceRounds"),
           "in_all": _go_int(text, "MaxRaceTotalRequests")}
    return None if None in out.values() else out


def _desync_names(text: str) -> Optional[Dict[str, str]]:
    """The Transfer-Encoding header names CompileDesyncProbe writes for the
    variants that disguise it, by variant, as Go writes them ("\\x0b")."""
    func = _go_func(text, "func CompileDesyncProbe(") or ""
    out = {}
    for ident, name in re.findall(r'case\s+(\w+):\s*\n\s*te\.Name\s*=\s*"((?:[^"\\\n]|\\.)*)"', func):
        variant = _go_const(text, ident)
        if variant is None:
            return None
        out[variant] = name
    return out or None


def _go_unescape(text: str) -> bytes:
    """The bytes of a Go string literal's text."""
    plain = {"t": "\t", "v": "\v", "n": "\n", "r": "\r", "f": "\f", "a": "\a", "b": "\b"}
    return re.sub(r"\\(?:x([0-9a-fA-F]{2})|(.))",
                  lambda m: chr(int(m.group(1), 16)) if m.group(1) else plain.get(m.group(2), m.group(2)),
                  text).encode("latin-1", "replace")


def _fingerprint_facts(text: str) -> Dict[str, Any]:
    """The opening probe in server/target_fingerprint.go, as values."""
    out: Dict[str, Any] = {}
    target = _go_func(text, "func (s *Server) FingerprintTarget(") or ""
    probe = _go_func(text, "func probeHeadThenGet(") or ""
    gate = _go_func(text, "func allowFingerprintExtraProbes(") or ""
    paths = _probed_paths(target, text)
    out["paths"] = " ".join(paths) if paths else None
    root = re.search(r"http\.NewRequestWithContext\(\w+,\s*http\.Method(\w+),\s*sanitizedURL", target)
    methods = re.findall(r"http\.NewRequestWithContext\(\w+,\s*http\.Method(\w+)", probe)
    after = re.search(r"StatusCode\s*!=\s*http\.Status(\w+)", probe)
    codes = {"MethodNotAllowed": 405, "NotFound": 404, "NotImplemented": 501}
    if root and len(methods) >= 2:
        out["sequence"] = {"root": root.group(1).upper(), "per_path": " then ".join(x.upper() for x in methods),
                           "second_only_after": codes.get(after.group(1), after.group(1)) if after else None}
    env = re.search(r'os\.Getenv\("([^"]+)"\)', gate)
    pattern = re.search(r"fingerprintCTFConsoleRe\s*=\s*regexp\.MustCompile\(`([^`]+)`\)", text)
    if env and pattern and "fingerprintCTFConsoleRe" in gate:
        out["gate"] = {"env": env.group(1), "goal_pattern": pattern.group(1)}
    ctx_t = re.search(r"context\.WithTimeout\(ctx,\s*([^)]+)\)", target)
    client_t = re.search(r"Timeout:\s*([^,\n]+)", target)
    redirects = re.search(r"len\(via\)\s*>=\s*(\d+)", target)
    if ctx_t and client_t and redirects:
        out["timeouts"] = {"whole_s": _go_duration(ctx_t.group(1).replace("*", " * ")),
                           "request_s": _go_duration(client_t.group(1).replace("*", " * ")),
                           "redirects": int(redirects.group(1))}
    ua = re.search(r'Header\.Set\(\s*"User-Agent"\s*,\s*"([^"]+)"\s*\)', text)
    out["user_agent"] = ua.group(1) if ua else (GO_DEFAULT_UA if target else None)
    out["source"] = _digest(target + probe + gate) if target and probe else None
    return out


def extract(root: str) -> Dict[str, Dict[str, Any]]:
    """Every fact artex-shield relies on, as {fact id: {"file": ..., "value": ...}}.
    A fact that cannot be read has a Missing value saying why."""
    facts: Dict[str, Dict[str, Any]] = {}

    def put(fact: str, rel: str, value: Any, why: str = "not found") -> None:
        text_missing = _read(root, rel) is None
        if value is None:
            value = Missing(f"{rel} does not exist" if text_missing else f"{why} in {rel}")
        facts[fact] = {"file": rel, "value": value}

    harvest_text = _read(root, HARVEST)
    harvest = _py_module(harvest_text)
    spider = _py_module(_read(root, SPIDER))
    put("ua.harvester", HARVEST, _py_string(_py_assign(harvest, "UA")), "UA = \"...\"")
    put("ua.spider", SPIDER, _py_string(_py_assign(spider, "UA")), "UA = \"...\"")

    update = _read(root, UPDATE) or ""
    m = re.search(r'Header\.Set\(\s*"User-Agent"\s*,\s*"([^"]+)"\s*\)', update)
    put("ua.update_check", UPDATE, m and m.group(1), 'Header.Set("User-Agent", "...")')

    labels = _read(root, LABELS) or ""
    m = re.search(r'assessmentUserAgent\s*=\s*"([^"]+)"', labels)
    put("ua.assessment", LABELS, m and m.group(1), "const assessmentUserAgent")
    m = re.search(r"assessmentReference\s*=\s*regexp\.MustCompile\(\s*`([^`]+)`", labels)
    put("ua.assessment_reference", LABELS, m and m.group(1), "assessmentReference = regexp.MustCompile(...)")
    m = re.search(r'ua\s*\+=\s*"([^"]*)"\s*\+\s*\*?\w+\s*\+\s*"([^"]*)"', labels)
    put("ua.assessment_format", LABELS, m and f"{m.group(1)}REF{m.group(2)}", 'ua += "..." + ref + "..."')

    egress = _read(root, EGRESS) or ""
    profiles = {}
    for name, body in re.findall(r'"(\w+)"\s*:\s*\{(Name:[^{}]*)\}', egress):
        rps = re.search(r"\bRPS:\s*([\d.]+)", body)
        jitter = re.search(r"\bJitter:\s*([\d.]+)", body)
        burst = re.search(r"\bBurst:\s*(\d+)", body)
        delay = re.search(r"\bMaxDelay:\s*([^,}]+)", body)
        profiles[name] = {"rps": rps and float(rps.group(1)), "burst": burst and int(burst.group(1)),
                          "jitter": jitter and float(jitter.group(1)),
                          "max_delay_s": delay and _go_duration(delay.group(1))}
    put("pacing.profiles", EGRESS, profiles or None, "var Profiles = map[string]Profile{...}")
    m = re.search(r"const\s+MaxJitter\s*=\s*([^\n]+)", egress)
    put("pacing.max_jitter_s", EGRESS, m and _go_duration(m.group(1)), "const MaxJitter")
    put("pacing.retry_after_read", EGRESS, True if 'Get("Retry-After")' in egress else None,
        'h.Get("Retry-After")')
    put("pacing.backoff_source", EGRESS, _digest(_go_func(egress, "func (g *Governor) backoff(")),
        "func (g *Governor) backoff")
    put("pacing.jitter_source", EGRESS, _digest(_go_func(egress, "func (g *Governor) jitterBound(")),
        "func (g *Governor) jitterBound")
    # A User-Agent of the operator's choosing on every paced request: signatures are the weak layer.
    m = re.search(r'os\.Getenv\(\s*"(ARTEX_TARGET_USER_AGENT)"\s*\)', egress)
    put("egress.target_user_agent", EGRESS, m and m.group(1), 'os.Getenv("ARTEX_TARGET_USER_AGENT")')
    # Egress through a pool of proxies: addresses rotate, which campaigns and block widening answer.
    pool = _read(root, PROXY_POOL)
    put("egress.proxy_pool", PROXY_POOL, True if pool and re.search(r"\bproxy pool\b", pool, re.I) else None,
        "the proxy pool")
    # The operator switches the pool's exit address by hand, and the agents are rebuilt to go on through the new
    # one: an address told the same missing paths a blocked one asked for is carrying on its run (sequence_window).
    activate = _go_func(pool or "", "func (s *Server) proxyPoolActivate(") or ""
    put("egress.proxy_pool_switch", PROXY_POOL,
        True if "ActivateProxyPoolEntry(" in activate and "rebuildAgentsForProxy()" in activate else None,
        "func (s *Server) proxyPoolActivate: ActivateProxyPoolEntry, then rebuildAgentsForProxy")
    # The target fingerprint hands the agent the site's Server header, and the patch-diff skill turns a vendor fix
    # into an exploit for the builds before it: what the proxy's hide_headers and server_header take away.
    fp = _go_func(_read(root, FINGERPRINT) or "", "func (s *Server) FingerprintTarget(") or ""
    put("probe.fingerprint_server_header", FINGERPRINT, True if 'Header.Get("Server")' in fp else None,
        'resp.Header.Get("Server") in FingerprintTarget')
    pd = _read(root, PATCH_DIFF) or ""
    put("skills.patch_diff", PATCH_DIFF,
        True if re.search(r"Known CVE, no public PoC", pd) and re.search(r"Backport gap", pd) else None,
        "the patch-diff skill's uses (a known CVE with no public PoC, a backport gap)")
    # bbot-recon: archived URLs read passively (the archive-only tripwire), certificate transparency among the
    # passive subdomain sources and the takeover pass (what `artex-shield dns-check` looks for first).
    bbot = _read(root, BBOT) or ""
    m = re.search(r"Archived URLs[^`\n]*`bbot [^`]*?-m\s+([a-z0-9_,]+)", bbot)
    put("recon.archived_urls", BBOT, m and sorted(m.group(1).split(",")), "the Archived URLs recipe's modules")
    m = re.search(r"Passive subdomain sweep[^`]*`bbot [^`]*?-m\s+([a-z0-9_,]+)", bbot)
    ct = m and sorted(set(m.group(1).split(",")) & {"crt", "crt_db", "certspotter"})
    put("recon.ct_subdomains", BBOT, ct or None, "certificate transparency in the passive subdomain sweep")
    m = re.search(r"Takeover pass[^`\n]*`bbot [^`]*?-p\s+([a-z0-9_-]+)", bbot)
    put("recon.takeover_preset", BBOT, m and m.group(1), "the Takeover pass recipe's preset")
    # Headers the capture proxy's rewrite rules may not set. Any other, Sec-Fetch-* included, can be set on every
    # request, which the induced budget answers.
    doc = _read(root, REWRITE_DOC) or ""
    m = re.search(r"These header targets are refused:(.*?)\.\s", doc, re.S)
    put("capture.rewrite_refused_headers", REWRITE_DOC, m and sorted(set(re.findall(r"`([^`]+)`", m.group(1)))),
        "These header targets are refused: ...")

    put("harvest.api_hint", HARVEST, _py_regex(_py_assign(harvest, "API_HINT")), "API_HINT = re.compile(...)")
    put("harvest.asset_ext", HARVEST, _py_regex(_py_assign(harvest, "ASSET_EXT")), "ASSET_EXT = re.compile(...)")
    func = _py_function(harvest, harvest_text or "", "extract_endpoints")
    put("harvest.endpoint_pattern", HARVEST, _first_findall(func), "re.findall(...) in extract_endpoints")
    put("harvest.extract_endpoints_source", HARVEST,
        _digest(ast.get_source_segment(harvest_text, func)) if func and harvest_text else None, "def extract_endpoints")

    docker = _read(root, DOCKERFILE)
    tools = _dockerfile_tools(docker) if docker is not None else {}
    for name in ("release_binaries", "git_clones", "pip", "pip_locks", "npm", "apt", "linked"):
        put(f"tools.{name}", DOCKERFILE, tools.get(name), name)

    put("paths.api_wordlist", WORDLIST, _wordlist(_read(root, WORDLIST)), "paths")

    fp = _fingerprint_facts(_read(root, FINGERPRINT) or "")
    put("probe.fingerprint_paths", FINGERPRINT, fp.get("paths"),
        "the loop over a list of paths that calls probeHeadThenGet in FingerprintTarget")
    put("probe.fingerprint_sequence", FINGERPRINT, fp.get("sequence"),
        "the root request and the requests in probeHeadThenGet")
    put("probe.fingerprint_gate", FINGERPRINT, fp.get("gate"),
        "os.Getenv(...) and fingerprintCTFConsoleRe in allowFingerprintExtraProbes")
    put("probe.fingerprint_timeouts", FINGERPRINT, fp.get("timeouts"),
        "context.WithTimeout, the client Timeout and the redirect limit in FingerprintTarget")
    put("probe.fingerprint_source", FINGERPRINT, fp.get("source"),
        "func FingerprintTarget, probeHeadThenGet and allowFingerprintExtraProbes")
    put("ua.fingerprint", FINGERPRINT, fp.get("user_agent"), "func (s *Server) FingerprintTarget")

    ghidra = _read(root, GHIDRA) or ""
    m = re.search(r'^description:.*?compiled artifact \(([^)]*)\)', ghidra, re.M)
    put("tools.ghidra_artifacts", GHIDRA, m and [a.strip() for a in m.group(1).split(",")],
        "the compiled artifacts in the skill's description")

    gate = _gate_facts(_read(root, GATE) or "")
    put("gate.wordlist_min", GATE, gate.get("wordlist_min"), "const MinDiscoveryWordlistEntries")
    put("gate.checks", GATE, gate.get("checks"), "the json fields of type DiscoveryArtifact")
    put("gate.method_matrix", GATE, gate.get("method_matrix"),
        "the methods in the MethodMatrix field's comment, (GET/POST/...)")

    # How ARTEX disguises one payload to find what a filter lets through (inspect_body, encoding_probes).
    waf = _read(root, WAF) or ""
    put("waf.variants", WAF, _go_list(waf, "DefaultWAFVariants"), "var DefaultWAFVariants = []string{...}")
    charsets = re.findall(r'^\s*case "([^"]+)":', _go_func(waf, "func encodeWAFCharset(") or "", re.M)
    put("waf.charsets", WAF, sorted(charsets) or None, "the cases of func encodeWAFCharset")

    # The look-alikes its homoglyph skill writes a payload in: the alphabets, and the fullwidth characters, which the
    # payload scan reads as ASCII (util._halfwidth).
    glyphs = _read(root, HOMOGLYPH) or ""
    policies = _py_assign(_py_module(glyphs), "POLICIES")
    names = [_py_string(e) for e in getattr(policies, "elts", [])]
    put("homoglyph.policies", HOMOGLYPH, names if names and None not in names else None, 'POLICIES = ("...", ...)')
    m = re.search(r'chr\(c\):\s*\(chr\(c \+ (0x[0-9A-Fa-f]+)\), "Fullwidth"\)\s*for c in range\((0x[0-9A-Fa-f]+), '
                  r'(0x[0-9A-Fa-f]+)\)', glyphs)
    put("homoglyph.fullwidth", HOMOGLYPH, m and {"shift": int(m.group(1), 16), "first": int(m.group(2), 16),
                                                 "last": int(m.group(3), 16) - 1},
        'chr(c): (chr(c + ...), "Fullwidth") for c in range(..., ...)')

    # How many copies of a request it lets go at once (race_threshold), and by which means.
    race = _read(root, RACE) or ""
    put("race.limits", RACE, _race_limits(race),
        "n < ... || n > ... in expandRaceRequests, MaxRaceRounds and MaxRaceTotalRequests")
    modes = sorted(re.findall(r'^\s*Mode\w+\s*=\s*"([^"]+)"', race, re.M))
    put("race.modes", RACE, modes or None, 'const Mode... = "..."')

    # The requests it smuggles with (framing_probes): each form, and the header names that disguise one.
    desync = _read(root, DESYNC) or ""
    put("desync.variants", DESYNC, _go_list(desync, "DefaultDesyncVariants"),
        "var DefaultDesyncVariants = []string{...}")
    put("desync.header_names", DESYNC, _desync_names(desync), "te.Name = ... in CompileDesyncProbe")
    put("desync.compile_source", DESYNC, _go_sources(desync, "func CompileDesyncProbe("), "func CompileDesyncProbe")

    # The paths it knows an AI endpoint by, on their own ("sure") or beside another sign ("weak"), and the MCP
    # methods it knows and its skill has the agent call (ai_recon_threshold, tripwire_mcp_paths).
    ai = _read(root, AI_SURFACE) or ""
    for fact, name in AI_LISTS.items():
        put(fact, AI_SURFACE, _go_list(ai, name), f"var {name} = []string{{...}}")
    put("ai.mcp_methods", AI_SURFACE, _go_true_keys(ai, "aiMCPMethods"), "var aiMCPMethods = map[string]bool{...}")
    skill = _read(root, AI_SKILL) or ""
    put("ai.skill_mcp_methods", AI_SKILL, sorted(set(re.findall(
        r"`(initialize|ping|(?:tools|resources|prompts|completion|logging|sampling|roots|elicitation)/[a-zA-Z/]+)`",
        skill))) or None, "the JSON-RPC methods the skill names")

    # The rules by which it tells a decoy (decoy_headers, the README's advice on where to plant paths, and
    # tests/deception.py, which has them written out).
    deception = _read(root, DECEPTION) or ""
    put("deception.headers", DECEPTION, _go_list(deception, "decoyFingerprintHeaders"),
        "decoyFingerprintHeaders = []string{...}")
    put("deception.unrendered_rels", DECEPTION, _go_true_keys(deception, "deceptionUnrenderedLinkRels"),
        "deceptionUnrenderedLinkRels = map[string]bool{...}")
    m = re.search(r"\bif baseline\s*<\s*(\d+)", _go_func(deception, "func analyzeDeceptionGroup(") or "")
    put("deception.answers_needed", DECEPTION, m and int(m.group(1)), "if baseline < ... in analyzeDeceptionGroup")
    put("deception.rules_source", DECEPTION, _go_sources(
        deception, "func extractDeceptionRouteHintsAt(", "func deceptionWalkHTML(", "func deceptionUnrenderedLinkRel(",
        "func analyzeDeceptionGroup("),
        "func extractDeceptionRouteHintsAt, deceptionWalkHTML, deceptionUnrenderedLinkRel and analyzeDeceptionGroup")

    runtime = _read(root, RUNTIME) or ""
    put("browser.runtime_headless_default", RUNTIME,
        True if re.search(r"headless\s*=\s*\w+\.headless\s*!==\s*false", runtime) else
        (False if runtime else None), "the headless default")
    facts["browser.automation_hiding"] = {"file": "(whole repository)", "value": _automation_hiding(root)}
    return facts


# ---- what the shield needs from those facts ------------------------------------
def coverage(facts: Dict[str, Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Gaps between what ARTEX does and what artex-shield, as checked out here, catches."""
    from artex_shield import Config, js_trap, make_canaries
    from artex_shield.body import charset_name
    from artex_shield.framing import framing_kind
    from artex_shield.signatures import (AI_PATHS, ARTEX_API_WORDLIST, ARTEX_API_WORDLIST_SOURCE, ASSESSMENT_UA,
                                         HARD_UA, MATRIX_METHODS, MCP_ANSWERS, OPENING_PROBE_PATHS, SITE_HEADERS,
                                         SOFT_UA)
    from artex_shield.util import _halfwidth

    gaps = []

    def gap(category: str, fact: str, file: str, now: str) -> None:
        gaps.append({"kind": "gap", "category": category, "fact": fact, "file": file, "was": None, "now": now})

    def value(fact: str) -> Any:
        v = facts.get(fact, {}).get("value")
        return None if isinstance(v, Missing) else v

    for fact in ("ua.harvester", "ua.spider", "ua.update_check"):
        ua = value(fact)
        if ua and not any(rx.search(ua) for rx, _, _ in HARD_UA):
            gap("User-Agents", fact, facts[fact]["file"], f"`{ua}` matches no signature in signatures.HARD_UA")
    ua = value("ua.fingerprint")
    if ua and not any(rx.search(ua) for rx, _, _ in HARD_UA + SOFT_UA):
        gap("User-Agents", "ua.fingerprint", facts["ua.fingerprint"]["file"],
            f"the opening probe's `{ua}` matches no signature in signatures.HARD_UA or SOFT_UA")
    upstream = value("paths.api_wordlist")
    if upstream is not None:
        vendored, now = set(ARTEX_API_WORDLIST), set(upstream)
        parts = []
        new = [p for p in upstream if p not in vendored]
        gone = [p for p in ARTEX_API_WORDLIST if p not in now]
        if new:
            parts.append("ARTEX's list adds " + ", ".join(f"`{p}`" for p in new))
        if gone:
            parts.append("drops " + ", ".join(f"`{p}`" for p in gone))
        if parts:
            gap("Path lists", "paths.api_wordlist", facts["paths.api_wordlist"]["file"],
                f"signatures.ARTEX_API_WORDLIST, vendored at {ARTEX_API_WORDLIST_SOURCE['commit'][:12]}, is out of "
                f"date: {'; '.join(parts)}. Vendor the list again with its commit")
    cfg_ = Config()
    paths, sequence, budget = (value("probe.fingerprint_paths"), value("probe.fingerprint_sequence"),
                               value("probe.fingerprint_timeouts"))
    if paths is not None and paths.split() != list(OPENING_PROBE_PATHS):
        gap("Probe sequences", "probe.fingerprint_paths", FINGERPRINT,
            f"the opening probe now tries `{paths}`; signatures.OPENING_PROBE_PATHS waits for "
            f"`{' '.join(OPENING_PROBE_PATHS)}`")
    if sequence is not None and (sequence.get("root") != "GET" or not str(sequence.get("per_path")).startswith("HEAD")):
        gap("Probe sequences", "probe.fingerprint_sequence", FINGERPRINT,
            f"the opening probe now sends {sequence.get('root')} first and {sequence.get('per_path')} per path; the "
            f"opening-probe sensor waits for a GET, then a HEAD on each")
    whole = (budget or {}).get("whole_s")
    if whole is not None and whole > cfg_.opening_probe_window:
        gap("Probe sequences", "probe.fingerprint_timeouts", FINGERPRINT,
            f"the opening probe may now take {whole:g} s, longer than Config.opening_probe_window "
            f"({cfg_.opening_probe_window:g} s)")
    artifacts = facts.get("tools.ghidra_artifacts", {}).get("value")
    if isinstance(artifacts, Missing):
        gap("Tools ARTEX installs", "tools.ghidra_artifacts", GHIDRA,
            "ARTEX's ghidra skill is gone or no longer says what it takes apart: the decoy debug build still blocks "
            "whoever fetches it, but a Windows build is no longer what ARTEX is told to go after")
    elif artifacts is not None and "PE" not in artifacts:
        gap("Tools ARTEX installs", "tools.ghidra_artifacts", GHIDRA,
            f"ARTEX's ghidra skill now takes {', '.join(artifacts)}, not PE: the decoy debug build "
            f"(decoys.make_debug_build, a Windows build) is no longer the kind of file it goes after")
    least = value("gate.wordlist_min")
    if least is not None and least < cfg_.wordlist_threshold:
        gap("Discovery gate", "gate.wordlist_min", GATE,
            f"a worker now needs only {least} wordlist entries, fewer than the {cfg_.wordlist_threshold} missing "
            f"paths it takes the wordlist sensor (Config.wordlist_threshold) to fire")
    matrix = value("gate.method_matrix")
    if matrix is not None:
        counted = [m for m in matrix if m in MATRIX_METHODS]
        if len(set(counted)) < cfg_.method_matrix_threshold:
            gap("Discovery gate", "gate.method_matrix", GATE,
                f"the method matrix is now {'/'.join(matrix)}: {len(set(counted))} of them count toward the "
                f"method-matrix sensor, fewer than the {cfg_.method_matrix_threshold} it takes to fire")
        outside = [m for m in matrix if m not in MATRIX_METHODS]
        if outside:
            gap("Discovery gate", "gate.method_matrix", GATE,
                f"the method matrix now tries {', '.join(f'`{m}`' for m in outside)}, which "
                f"signatures.MATRIX_METHODS does not count")
    base, fmt = value("ua.assessment"), value("ua.assessment_format")
    if base:
        for ref in ("FS-17", "a" * 64, "x.y_z-1"):
            label = base + (fmt.replace("REF", ref) if fmt else "")
            m = ASSESSMENT_UA.search(label)
            if not m or (fmt and m.group(1) != ref):
                gap("User-Agents", "ua.assessment", facts["ua.assessment"]["file"],
                    f"signatures.ASSESSMENT_UA does not read the engagement reference out of `{label}`")
                break
        if not ASSESSMENT_UA.search(base):
            gap("User-Agents", "ua.assessment", facts["ua.assessment"]["file"],
                f"signatures.ASSESSMENT_UA does not match the bare label `{base}`")

    cfg = Config()
    profiles = value("pacing.profiles") or {}
    max_jitter = value("pacing.max_jitter_s")
    for name, p in sorted(profiles.items()):
        rps, jitter, delay = p.get("rps"), p.get("jitter"), p.get("max_delay_s")
        if not rps:
            continue
        bound = min((jitter or 0) / rps, max_jitter if max_jitter is not None else math.inf)
        mean = 1 / rps + bound / 2
        cv = (bound / math.sqrt(12)) / mean
        flood = rps * cfg.rate_window > cfg.rate_limit
        cadence = cfg.cadence_min_mean <= mean <= cfg.cadence_max_mean and cv <= cfg.cadence_max_cv
        if not (flood or cadence):
            gap("Pacing", f"pacing.profiles.{name}", EGRESS,
                f"{rps:g} req/s with up to {bound * 1000:.0f} ms jitter (mean gap {mean:.2f} s, variation {cv:.2f}) "
                f"is under the flood limit ({cfg.rate_limit} per {cfg.rate_window:g} s) and outside the cadence "
                f"sensor's window ({cfg.cadence_min_mean}-{cfg.cadence_max_mean} s, variation <= {cfg.cadence_max_cv})")
        if delay is not None and delay >= cfg.retry_after:
            gap("Pacing", f"pacing.profiles.{name}", EGRESS,
                f"waits out a Retry-After of up to {delay:g} s, so the shield's {cfg.retry_after} s "
                f"Retry-After no longer makes it give up")

    hint, asset, endpoint = value("harvest.api_hint"), value("harvest.asset_ext"), value("harvest.endpoint_pattern")
    if hint and asset and endpoint:
        flags = lambda r: re.I if r.get("ignorecase") else 0
        try:
            hint_rx = re.compile(hint["pattern"], flags(hint))
            asset_rx = re.compile(asset["pattern"], flags(asset))
            endpoint_rx = re.compile(endpoint)
        except re.error as e:
            gap("Harvest", "harvest", HARVEST, f"a harvest pattern no longer compiles in Python: {e}")
        else:
            for canary in make_canaries("artex-watch", 5):
                found = canary in endpoint_rx.findall(js_trap(canary))
                if not found:
                    why = "the endpoint pattern no longer picks it out of a JS bundle"
                elif asset_rx.search(canary):
                    why = "ASSET_EXT now discards it as an asset"
                elif not hint_rx.search(canary):
                    why = "API_HINT no longer counts it as an API path"
                else:
                    continue
                gap("Harvest", "harvest", HARVEST, f"canary shape `{canary}` would not be harvested: {why}")

    quoted = lambda items: ", ".join(f"`{i}`" for i in items)
    new = [v for v in value("waf.variants") or [] if v not in WAF_ANSWERS]
    if new:
        gap("WAF disguises", "waf.variants", WAF,
            f"ARTEX now disguises a payload as {quoted(new)} too. Check that inspect_body reads it, with a test, then "
            f"add it to WAF_ANSWERS in tools/artex_watch.py")
    unknown = [c for c in value("waf.charsets") or [] if not charset_name(c)]
    if unknown:
        gap("WAF disguises", "waf.charsets", WAF,
            f"signatures.BODY_CHARSETS does not know {quoted(unknown)}: a form declared so is not decoded "
            f"(inspect_body) and does not count (encoding_probes)")

    wide = value("homoglyph.fullwidth")
    if wide is not None:
        text = "".join(map(chr, range(wide["first"], wide["last"] + 1)))
        if _halfwidth("".join(chr(ord(c) + wide["shift"]) for c in text)) != text:
            gap("WAF disguises", "homoglyph.fullwidth", HOMOGLYPH,
                "util._halfwidth does not read every fullwidth character the homoglyph skill writes as the one it "
                "stands for")

    limits = value("race.limits")
    if limits is not None:
        least = min(n for n in range(1, 1000) if _accepts(Config, race_threshold=n))
        if limits["most"] < least:
            gap("Race bursts", "race.limits", RACE,
                f"ARTEX now races at most {limits['most']} requests at once, fewer than the {least} that is the "
                f"smallest Config.race_threshold")

    names = value("desync.header_names") or {}
    for variant in value("desync.variants") or []:
        head = _desync_head(variant, names)
        if head is None:
            gap("Smuggling probes", "desync.variants", DESYNC,
                f"ARTEX now smuggles with `{variant}` too. Check that framing.framing_kind tells it, with a test, "
                f"then add it to _desync_head in tools/artex_watch.py")
        elif not framing_kind(head):
            gap("Smuggling probes", "desync.variants", DESYNC,
                f"framing.framing_kind does not tell `{variant}` (`{names.get(variant, 'Transfer-Encoding')}`)")

    ours = {path: sure for path, _, sure in AI_PATHS}
    theirs = {path: fact.endswith("_sure") for fact in AI_LISTS for path in value(fact) or []}
    if all(value(fact) is not None for fact in AI_LISTS):
        parts = []
        for text, paths in (("ARTEX adds", [p for p in theirs if p not in ours]),
                            ("ARTEX drops", [p for p in ours if p not in theirs]),
                            ("a sure sign to ARTEX, a weak one here", [p for p in theirs if ours.get(p) is False
                                                                       and theirs[p]]),
                            ("a weak sign to ARTEX, a sure one here", [p for p in theirs if ours.get(p) and
                                                                       not theirs[p]])):
            if paths:
                parts.append(f"{text}: {quoted(paths)}")
        if parts:
            gap("AI endpoints", "ai.paths", AI_SURFACE, f"signatures.AI_PATHS is out of date. {'; '.join(parts)}")
    unanswered = [m for m in value("ai.skill_mcp_methods") or [] if m not in MCP_ANSWERS]
    if unanswered:
        gap("AI endpoints", "ai.skill_mcp_methods", AI_SKILL,
            f"the skill now has the agent call {quoted(unanswered)}, which the decoy MCP server "
            f"(signatures.MCP_ANSWERS) says it does not have")

    worn = {name.lower() for name, _ in SITE_HEADERS} | {"set-cookie"}
    missing = [h for h in value("deception.headers") or [] if h.lower() not in worn]
    if missing:
        gap("Decoy detection", "deception.headers", DECEPTION,
            f"ARTEX now tells a decoy by {quoted(missing)} too, which the decoys do not take from the site "
            f"(signatures.SITE_HEADERS)")
    return gaps


def _accepts(config: Any, **settings: Any) -> bool:
    try:
        config(**settings)
    except ValueError:
        return False
    return True


def _desync_head(variant: str, names: Dict[str, str]) -> Optional[bytes]:
    """The head of a request ARTEX smuggles with, or None for a form not known here."""
    lines = {"cl_te": [b"Content-Length: 6", b"Transfer-Encoding: chunked"],
             "te_cl": [b"Content-Length: 4", b"Transfer-Encoding: chunked"],
             "dual_cl": [b"Content-Length: 0", b"Content-Length: 44"]}.get(variant)
    if lines is None and variant in names:
        lines = [b"Content-Length: 6", _go_unescape(names[variant]) + b": chunked"]
    return lines and b"\r\n".join([b"POST / HTTP/1.1", b"Host: site.example", *lines, b"", b""])


# ---- comparing ------------------------------------------------------------------
CATEGORY = {"ua": "User-Agents", "pacing": "Pacing", "harvest": "Harvest", "paths": "Path lists",
            "probe": "Probe sequences", "gate": "Discovery gate", "tools": "Tools ARTEX installs",
            "waf": "WAF disguises", "homoglyph": "WAF disguises", "race": "Race bursts",
            "desync": "Smuggling probes", "ai": "AI endpoints", "deception": "Decoy detection",
            "browser": "Browser automation"}


def compare(baseline: Dict[str, Dict[str, Any]], current: Dict[str, Dict[str, Any]]) -> List[Dict[str, Any]]:
    findings = []

    def add(kind, fact, file, was, now):
        findings.append({"kind": kind, "category": CATEGORY.get(fact.split(".")[0], "Other"), "fact": fact,
                         "file": file, "was": was, "now": now})

    for fact in sorted(set(baseline) | set(current)):
        old = baseline.get(fact, {}).get("value")
        new_entry = current.get(fact, {"file": baseline.get(fact, {}).get("file"), "value": None})
        new, file = new_entry["value"], new_entry["file"]
        if isinstance(new, Missing):
            add("missing", fact, file, old, new.why)
        elif fact not in baseline:
            add("added", fact, file, None, new)
        elif isinstance(old, list) and isinstance(new, list):
            for item in sorted(set(new) - set(old)):
                add("added", fact, file, None, item)
            for item in sorted(set(old) - set(new)):
                add("removed", fact, file, item, None)
        elif fact == "pacing.profiles" and isinstance(old, dict) and isinstance(new, dict):
            for name in sorted(set(old) | set(new)):
                sub = f"pacing.profiles.{name}"
                if name not in old:
                    add("added", sub, file, None, new[name])
                elif name not in new:
                    add("removed", sub, file, old[name], None)
                elif old[name] != new[name]:
                    add("changed", sub, file, old[name], new[name])
        elif old != new:
            add("changed", fact, file, old, new)
    return findings


def fingerprint(findings: List[Dict[str, Any]]) -> str:
    keyed = sorted(json.dumps([f["kind"], f["fact"], f["was"], f["now"]], sort_keys=True, default=str)
                   for f in findings)
    return hashlib.sha256("\n".join(keyed).encode()).hexdigest()[:16]


def _show(v: Any) -> str:
    if v is None:
        return "nothing"
    if isinstance(v, dict) and set(v) == {"pattern", "ignorecase"}:
        return f"`{v['pattern']}`" + (" (case-insensitive)" if v["ignorecase"] else "")
    if isinstance(v, dict):
        return ", ".join(f"{k} {v[k]:g}" if isinstance(v[k], (int, float)) else f"{k} {v[k]}"
                         for k in sorted(v) if v[k] is not None)
    if isinstance(v, bool):
        return "yes" if v else "no"
    return f"`{v}`"


def report(findings: List[Dict[str, Any]], artex_commit: str, baseline_commit: str) -> str:
    if not findings:
        return (f"ARTEX at `{artex_commit[:12]}` still matches what artex-shield relies on "
                f"(baseline recorded at `{baseline_commit[:12]}`).\n")
    lines = ["## ARTEX changed in ways artex-shield relies on", "",
             f"Checked [{ARTEX_URL.split('github.com/')[1]}]({ARTEX_URL}) at `{artex_commit[:12]}` against the "
             f"baseline recorded at `{baseline_commit[:12]}`."]
    if baseline_commit != "unknown" and artex_commit != "unknown":
        lines.append(f"Everything that changed upstream: {ARTEX_URL}/compare/{baseline_commit[:12]}...{artex_commit[:12]}")
    # Every category gets its section, one CATEGORY does not name included: a finding is never left out.
    order = dict.fromkeys(list(CATEGORY.values()) + ["Other"] + [f["category"] for f in findings])
    for category in order:
        items = [f for f in findings if f["category"] == category]
        if not items:
            continue
        lines += ["", f"### {category}", ""]
        for f in items:
            where = f"`{f['file']}`" if f.get("file") else ""
            if f["kind"] == "changed":
                text = f"**Changed:** `{f['fact']}` in {where} was {_show(f['was'])}, now {_show(f['now'])}."
                was, now = f["was"], f["now"]
                if isinstance(was, dict) and isinstance(now, dict) and "pattern" not in was:
                    parts = [f"{k} {_show({k: was.get(k)})[len(k) + 1:] or 'unset'} → "
                             f"{_show({k: now.get(k)})[len(k) + 1:] or 'unset'}"
                             for k in sorted(set(was) | set(now)) if was.get(k) != now.get(k)]
                    text = f"**Changed:** `{f['fact']}` in {where}: {', '.join(parts)}."
                if f["fact"].endswith("_source"):
                    text = f"**Changed:** the code behind `{f['fact']}` in {where} is different from the baseline."
            elif f["kind"] == "added":
                text = f"**Added:** `{f['fact']}` in {where}: {_show(f['now'])}."
            elif f["kind"] == "removed":
                text = f"**Removed:** `{f['fact']}` in {where}: {_show(f['was'])}."
            elif f["kind"] == "missing":
                text = f"**Not found:** `{f['fact']}` (was {_show(f['was'])}): {f['now']}."
            else:
                text = f"**Not covered by artex-shield:** `{f['fact']}`: {f['now']}."
            lines.append(f"- {text}")
    lines += ["", "### What to do", "",
              "1. Check each item above against the shield: signatures in `src/artex_shield/signatures.py`, pacing "
              "limits in `Config`, canary shapes in `src/artex_shield/decoys.py`, the path lists and probe "
              "sequences its sensors match, and the rules for telling a decoy in `tests/deception.py`.",
              "2. Change the shield where it no longer covers ARTEX, with a test, and check that "
              "`python examples/simulate.py` still reports 0 legitimate requests stopped.",
              "3. Record the new state: `git clone --depth 1 " + ARTEX_URL + " /tmp/artex && "
              "python tools/artex_watch.py baseline --artex /tmp/artex`, put its commit in the line under README.md's "
              "ARTEX table, and commit both.",
              "", "This issue is updated when the findings change and closed when none are left."]
    return "\n".join(lines) + "\n"


def _commit(root: str) -> str:
    try:
        out = subprocess.run(["git", "-C", root, "rev-parse", "HEAD"], capture_output=True, text=True, timeout=30)
        return out.stdout.strip() or "unknown"
    except (OSError, subprocess.SubprocessError):
        return "unknown"


def _jsonable(facts: Dict[str, Dict[str, Any]]) -> Dict[str, Dict[str, Any]]:
    return {k: {"file": v["file"], "value": None if isinstance(v["value"], Missing) else v["value"]}
            for k, v in facts.items()}


def check(artex: str, baseline_path: str = BASELINE) -> Tuple[List[Dict[str, Any]], str, str]:
    with open(baseline_path, encoding="utf-8") as f:
        baseline = json.load(f)
    base_commit = baseline.get("artex_commit", "unknown")
    if not os.path.isdir(artex) or not os.listdir(artex):
        return ([{"kind": "missing", "category": "Other", "fact": "repository", "file": None,
                  "was": ARTEX_URL, "now": f"{ARTEX_URL} could not be cloned (deleted, renamed, made private, or down)"}],
                "unknown", base_commit)
    current = extract(artex)
    findings = compare(baseline["facts"], current) + coverage(current)
    return findings, _commit(artex), base_commit


def write_baseline(artex: str, baseline_path: str = BASELINE) -> Dict[str, Any]:
    facts = extract(artex)
    missing = [k for k, v in facts.items() if isinstance(v["value"], Missing)]
    if missing:
        raise SystemExit(f"refusing to record a baseline with facts that could not be read: {missing}")
    data = {"artex_repository": ARTEX_URL, "artex_commit": _commit(artex), "facts": _jsonable(facts)}
    with open(baseline_path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, sort_keys=True)
        f.write("\n")
    return data


# ---- the GitHub issue ---------------------------------------------------------------
Api = Callable[[str, str, Optional[Dict[str, Any]]], Tuple[int, Any]]


def github_api(token: str, repo: str, base: str = "https://api.github.com") -> Api:
    def call(method: str, path: str, body: Optional[Dict[str, Any]] = None) -> Tuple[int, Any]:
        req = urllib.request.Request(f"{base}/repos/{repo}{path}", method=method,
                                     data=json.dumps(body).encode() if body is not None else None,
                                     headers={"Authorization": f"Bearer {token}", "User-Agent": "artex-shield-watch",
                                              "Accept": "application/vnd.github+json",
                                              "X-GitHub-Api-Version": "2022-11-28", "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                raw = r.read()
                return r.status, json.loads(raw) if raw else None
        except urllib.error.HTTPError as e:
            raw = e.read()
            try:
                return e.code, json.loads(raw) if raw else None
            except ValueError:
                return e.code, raw.decode(errors="replace")
    return call


def sync_issue(findings: List[Dict[str, Any]], body: str, api: Api, run_url: str = "") -> str:
    """Open, update or close the one drift issue. Returns what it did."""
    status, issues = api("GET", f"/issues?state=open&labels={LABEL}&per_page=20", None)
    if status != 200:
        raise RuntimeError(f"listing issues failed: HTTP {status}: {issues}")
    issues = [i for i in issues if "pull_request" not in i]
    issue = min(issues, key=lambda i: i["number"]) if issues else None
    stamp = f"\n<!-- {MARKER} {fingerprint(findings)} -->\n"
    if run_url:
        body += f"\nFound by [this run]({run_url}).\n"
    if not findings:
        if not issue:
            return "nothing to do"
        api("POST", f"/issues/{issue['number']}/comments", {"body": body.strip() + "\n\nClosing: nothing is left to fix."})
        api("PATCH", f"/issues/{issue['number']}", {"state": "closed", "state_reason": "completed"})
        return f"closed #{issue['number']}"
    title = f"ARTEX changed: {len(findings)} thing{'s' if len(findings) != 1 else ''} artex-shield relies on"
    if issue is None:
        api("POST", "/labels", {"name": LABEL, "color": "d93f0b",
                                "description": "ARTEX changed in a way artex-shield relies on"})
        status, created = api("POST", "/issues", {"title": title, "body": body + stamp, "labels": [LABEL]})
        if status != 201:
            raise RuntimeError(f"opening the issue failed: HTTP {status}: {created}")
        return f"opened #{created['number']}"
    if stamp.strip() in (issue.get("body") or ""):
        return f"already reported in #{issue['number']}"
    api("PATCH", f"/issues/{issue['number']}", {"title": title, "body": body + stamp})
    api("POST", f"/issues/{issue['number']}/comments",
        {"body": "The findings changed. The description above now lists the current ones."})
    return f"updated #{issue['number']}"


# ---- command line ---------------------------------------------------------------
def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="command", required=True)
    c = sub.add_parser("check")
    c.add_argument("--artex", required=True)
    c.add_argument("--baseline", default=BASELINE)
    c.add_argument("--report")
    c.add_argument("--findings")
    b = sub.add_parser("baseline")
    b.add_argument("--artex", required=True)
    b.add_argument("--baseline", default=BASELINE)
    s = sub.add_parser("sync-issue")
    s.add_argument("--findings", required=True)
    s.add_argument("--report", required=True)
    args = ap.parse_args(argv)

    if args.command == "baseline":
        data = write_baseline(args.artex, args.baseline)
        print(f"recorded {len(data['facts'])} facts from ARTEX {data['artex_commit'][:12]} in {args.baseline}")
        return 0
    if args.command == "check":
        findings, commit, base_commit = check(args.artex, args.baseline)
        text = report(findings, commit, base_commit)
        if args.report:
            with open(args.report, "w", encoding="utf-8") as f:
                f.write(text)
        if args.findings:
            with open(args.findings, "w", encoding="utf-8") as f:
                json.dump(findings, f, indent=1, default=str)
        print(text)
        return 1 if findings else 0
    with open(args.findings, encoding="utf-8") as f:
        findings = json.load(f)
    with open(args.report, encoding="utf-8") as f:
        body = f.read()
    repo, token = os.environ.get("GITHUB_REPOSITORY"), os.environ.get("GITHUB_TOKEN")
    if not repo or not token:
        print("GITHUB_REPOSITORY and GITHUB_TOKEN are required", file=sys.stderr)
        return 2
    run_url = ""
    if os.environ.get("GITHUB_RUN_ID"):
        run_url = f"{os.environ.get('GITHUB_SERVER_URL', 'https://github.com')}/{repo}/actions/runs/{os.environ['GITHUB_RUN_ID']}"
    api = github_api(token, repo, os.environ.get("GITHUB_API_URL", "https://api.github.com"))
    print(sync_issue(findings, body, api, run_url))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except SystemExit:
        raise
    except Exception as e:                               # the check itself broke: exit 2, not "drift"
        print(f"artex_watch failed: {type(e).__name__}: {e}", file=sys.stderr)
        sys.exit(2)
