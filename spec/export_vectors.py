"""Write spec/vectors.json from the Python test suite.

Runs the detection tests (tests/test_shield.py, test_client_check.py,
test_honeytokens.py, test_git_decoy.py, test_tripwire.py, test_cloud.py,
test_decoy_surfaces.py, test_callbacks.py, test_campaigns.py, test_body.py,
test_encoding.py, test_race.py, test_framing.py, test_ai.py and
test_decoy_headers.py) with Shield instrumented, and records every decision they make: each test's shield becomes
one case (its config, then every request, status fed back, client check call,
unblock and blocklist check, in order, with the outcome, and the answer of a
decoy surface, the fake openapi.json or the decoy MCP server when the test
asked for it with the whole request). The canary and
honeytoken derivations and the client check script are written out too. Long
runs of near-identical requests are folded into repeat blocks, and the result
is checked by replaying it through the Python shield (tests/test_vectors.py)
before it is written.

The expectations are therefore what the reference implementation does under
the tests that already assert the intended behaviour. Regenerate only after a
deliberate change of behaviour, and review the diff of vectors.json: it is the
contract every port is held to.

It also writes spec/patterns.json, the signature patterns in Python `re`
syntax, so that ports translate one source instead of copying them by hand.

    python spec/export_vectors.py           # rewrite spec/vectors.json and spec/patterns.json
    python spec/export_vectors.py --check   # exit 1 if either would change
"""
from __future__ import annotations

import argparse
import base64
import dataclasses
import json
import os
import re
import sys
import time
import unittest
from typing import Any, Dict, List, Optional

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "src"), os.path.join(ROOT, "tests")]

from artex_shield import (GIT_DECOY_PLACES, LURE_PLACES, Config, Shield, callback_domain, debug_build_html,  # noqa: E402
                          debug_build_js, lure_config, lure_html, lure_js, lure_robots, lure_tokens, make_canaries,
                          make_debug_build, make_git_decoy, make_honeytokens, make_lures, read_tripwire,
                          robots_txt_block, tripwire_field, tripwire_openapi, tripwire_token)
from artex_shield import client_check, signatures  # noqa: E402
from artex_shield.chain import ZERO, Chain, link  # noqa: E402
from artex_shield.framing import framing_kind  # noqa: E402
from artex_shield.decoys import (SURFACES, TRIPWIRE_PLACES, _tripwire_mac, dress, header_mask,  # noqa: E402
                                 header_sample, mcp_reply, site_headers)

T0 = 1_800_000_000.0
OUT = os.path.join(ROOT, "spec", "vectors.json")
PATTERNS = os.path.join(ROOT, "spec", "patterns.json")

# Tests of Python plumbing, not of decisions: adapters, the block file, the
# lock, the block table's memory bound, and timing.
MODULES = ("test_shield", "test_client_check", "test_honeytokens", "test_git_decoy", "test_tripwire", "test_cloud",
           "test_decoy_surfaces", "test_callbacks", "test_campaigns", "test_body", "test_encoding", "test_race",
           "test_framing", "test_ai", "test_decoy_headers")
SKIP_CLASSES = {"Adapters", "Export", "Delivery", "Cost", "WebSockets", "Making", "Detector", "Rules"}
SKIP_TESTS = {"test_blocklist_export", "test_track_table_is_bounded", "test_block_table_is_capped",
              "test_expired_blocks_are_dropped_without_being_asked_for", "test_asgi_passes_the_context_through",
              "test_canaries_match_what_artex_harvests", "test_helpers", "test_parsing_a_huge_cookie_header_is_quick",
              "test_checking_a_large_request_is_quick", "test_tag",
              "test_known_names_are_capped",     # the reference's bounds; ports may bound that memory their own way
              "test_new_values_of_the_same_shape",            # recorded shields draw them from one seed
              "test_strike_memory_is_capped", "test_the_adapters_read_the_body_for_lures_alone"}
# Config fields that are wiring, not behaviour.
NOT_SPEC = {"logger", "on_event", "blocklist_export_path", "blocklist_export_format", "max_tracks", "max_blocks",
            "max_strike_memory"}

state: Dict[str, Any] = {"test": None, "cases": [], "client_ip": [], "config_errors": [], "routes": []}
_orig = {name: getattr(Shield, name) for name in ("__init__", "check", "observe", "client_ip", "blocklist", "unblock",
                                                  "malformed", "client_check_reply", "client_check_route", "decoy_reply",
                                                  "observe_headers")}
_orig_post_init = Config.__post_init__


def _number(v: float) -> Any:
    return int(v) if float(v).is_integer() else round(v, 9)


def _config(cfg: Config) -> Dict[str, Any]:
    default, out = Config(), {}
    for f in dataclasses.fields(Config):
        if f.name in NOT_SPEC:
            continue
        value, base = getattr(cfg, f.name), getattr(default, f.name)
        if f.name == "soft_cap":
            base = 0.8 * cfg.throttle_score
        if f.name == "engagements":
            value = [{"reference": e.reference, "cidrs": list(e.cidrs), "start": _time(e.start.timestamp()),
                      "end": _time(e.end.timestamp())} for e in value]
            base = []
        if f.name == "honeytokens":                 # lure values join them in Config; a port does that itself
            value = _plain_honeytokens(value, cfg.lure_tokens)
        if f.name == "lure_tokens":                 # and the decoy repository's lures join these
            value = _given_lures(value, cfg.git_decoy_secret)
        if isinstance(value, (tuple, set, frozenset)):
            value = sorted(value) if isinstance(value, (set, frozenset)) else list(value)
            base = list(base) if isinstance(base, (tuple, list)) else base
        if value != base:
            out[f.name] = value
    return out


def _given_lures(lures: Any, git_secret: Any) -> Any:
    """lure_tokens without the ones Config added from git_decoy_secret."""
    if isinstance(lures, dict) and git_secret and isinstance(git_secret, str):
        derived = lure_tokens(make_lures(git_secret, GIT_DECOY_PLACES))
        return {k: v for k, v in lures.items() if derived.get(k) != v}
    return lures


def _plain_honeytokens(tokens: Any, lures: Any) -> Any:
    if isinstance(lures, dict) and isinstance(tokens, (tuple, list)):
        return tuple(t for t in tokens if t not in lures)
    return tokens


def _decision(d) -> Dict[str, Any]:
    out = {"action": d.action, "hits": sorted(d.hits), "score": _number(d.score)}
    if d.action == "throttle":
        out["retry_after"] = d.retry_after
    if d.decoy:
        out["decoy"] = d.decoy
    return out


def _recording(self) -> Optional[Dict[str, Any]]:
    return getattr(self, "_vector", None)


def _init(self, config=None, clock=time.time):
    _orig["__init__"](self, config, clock)
    if state["test"] and clock is not time.time:
        self._vector = {"id": None, "test": state["test"], "config": _config(self.cfg), "steps": []}
        self._seed = lambda: bytes(16)              # as in every runner: what decoy_headers draws is told in advance
        state["cases"].append(self._vector)


def _time(t: float) -> Any:
    """Seconds after T0, exactly: T0 + this gives back t bit for bit."""
    at = t - T0
    return int(at) if at.is_integer() else at


def _at(self) -> Any:
    return _time(self.clock())


def _body(body: bytes) -> Dict[str, str]:
    """A body as text when it is UTF-8, else base64."""
    try:
        return {"body": body.decode("utf-8")}
    except UnicodeDecodeError:
        return {"body_base64": base64.b64encode(body).decode()}


def _check(self, ip, method, path, query="", headers=None, body=None):
    rec, at = _recording(self), self.clock()
    d = _orig["check"](self, ip, method, path, query, headers, body)
    if rec is not None:
        request = {"ip": ip, "method": method, "path": path}
        if query:
            request["query"] = query
        if headers:
            request["headers"] = dict(headers)
        if body:
            request.update(_body(body))
        expect = _decision(d)
        if d.method != method.upper():         # a CORS preflight, or a method the matrix does not count
            expect["method"] = d.method
        rec["steps"].append({"at": _time(at), "request": request, "expect": expect})
    return d


def _observe(self, ip, path, status, induced=False, content_type="", method=""):
    rec = _recording(self)
    if rec is not None:
        step = {"at": _at(self), "observe": {"ip": ip, "path": path, "status": status}}
        if induced:
            step["observe"]["induced"] = True
        if content_type:
            step["observe"]["content_type"] = content_type
        if method:
            step["observe"]["method"] = method
        rec["steps"].append(step)
    return _orig["observe"](self, ip, path, status, induced, content_type, method)


def _client_check_reply(self, ip, query, headers=None, secure=False):
    rec, at = _recording(self), self.clock()
    status, hdrs, body = _orig["client_check_reply"](self, ip, query, headers, secure)
    if rec is not None:
        call = {"ip": ip, "query": query}
        if headers:
            call["headers"] = dict(headers)
        if secure:
            call["secure"] = True
        rec["steps"].append({"at": _time(at), "client_check": call,
                             "expect": {"status": status, "headers": [list(h) for h in hdrs]}})
    return status, hdrs, body


def _decoy_reply(self, method, path, ip="", query="", headers=None, body=None):
    """The answer of a decoy surface, the fake openapi.json or the decoy MCP
    server, kept with the request it answers: what they send is part of what every port must
    match, byte for byte. Only an answer asked for at the same instant,
    about the request just checked, with the whole request, is kept."""
    rec, at = _recording(self), self.clock()
    out = _orig["decoy_reply"](self, method, path, ip, query, headers, body)
    last = rec["steps"][-1] if rec is not None and rec["steps"] else {}
    asked = {"ip": ip, "method": method, "path": path, **({"query": query} if query else {}),
             **({"headers": dict(headers)} if headers else {}), **(_body(body) if body else {})}
    if (last.get("request") == asked and last["at"] == _time(at)
            and last["expect"].get("decoy") in SURFACES + ("openapi", "mcp") and "reply" not in last["expect"]):
        last["expect"]["reply"] = {"status": out[0], "headers": [list(h) for h in out[1]], "body": out[2].decode()}
    return out


def _client_check_route(self, path):
    """Which client check endpoint a path is: config and path alone decide, so
    each distinct question is kept once, apart from the cases."""
    out = _orig["client_check_route"](self, path)
    if state["test"]:
        item = {"config": {k: v for k, v in _config(self.cfg).items() if k.startswith("client_check")},
                "path": path, "expect": out}
        if item not in state["routes"]:
            state["routes"].append(item)
    return out


def _client_ip(self, remote_addr, forwarded_for=None):
    out = _orig["client_ip"](self, remote_addr, forwarded_for)
    if state["test"]:
        item = {"trusted_proxies": list(self.cfg.trusted_proxies), "remote": remote_addr or "",
                "forwarded_for": forwarded_for, "expect": out}
        if item not in state["client_ip"]:
            state["client_ip"].append(item)
    return out


def _blocklist(self):
    out = _orig["blocklist"](self)
    rec = _recording(self)
    if rec is not None:
        rec["steps"].append({"at": _at(self), "expect_blocklist": sorted(out)})
    return out


def _unblock(self, ip):
    out = _orig["unblock"](self, ip)
    rec = _recording(self)
    if rec is not None:
        rec["steps"].append({"at": _at(self), "unblock": ip, "expect": out})
    return out


def _observe_headers(self, ip, path, status, headers):
    headers = [list(h) for h in headers]
    _orig["observe_headers"](self, ip, path, status, headers)
    rec = _recording(self)
    if rec is not None and self.cfg.decoy_headers:
        rec["steps"].append({"at": _at(self), "answered": {"ip": ip, "path": path, "status": status, "headers": headers}})


def _malformed(self, ip, kind, method="", path="", user_agent=""):
    _orig["malformed"](self, ip, kind, method, path, user_agent)
    rec = _recording(self)
    if rec is not None:
        given = {"ip": ip, "kind": kind, "method": method, "path": path, "user_agent": user_agent}
        rec["steps"].append({"at": _at(self), "malformed": {k: v for k, v in given.items() if v or k == "ip"}})


def _post_init(self):
    try:
        _orig_post_init(self)
    except ValueError as e:
        if state["test"]:
            fields = {f.name: getattr(self, f.name) for f in dataclasses.fields(Config)}
            default = {f.name: getattr(Config(), f.name) for f in dataclasses.fields(Config)}
            fields["honeytokens"] = _plain_honeytokens(fields["honeytokens"], fields["lure_tokens"])
            fields["lure_tokens"] = _given_lures(fields["lure_tokens"], fields["git_decoy_secret"])
            given = {k: (list(v) if isinstance(v, tuple) else v) for k, v in fields.items()
                     if k not in NOT_SPEC and v != default[k] and not (k == "soft_cap" and v is None)}
            entry = {"config": given, "error": str(e)}
            # A refusal of a setting the vectors leave out (a resource bound) is the reference's own.
            if given and entry not in state["config_errors"]:
                state["config_errors"].append(entry)
        raise


# ---- folding loops into repeat blocks ----------------------------------------------
_TOKEN = re.compile(r"\d+")


def _shape(step: Dict[str, Any]) -> str:
    """The step with its time removed and every number replaced, for grouping.
    Only requests and observes fold; anything else gets a shape of its own."""
    if "request" not in step and "observe" not in step or "reply" in (step.get("expect") or {}):
        return f"#{id(step)}"                   # a decoy surface's answer is kept whole, step by step
    body = {k: v for k, v in step.items() if k not in ("at", "expect")}
    return _TOKEN.sub("#", json.dumps(body, sort_keys=True))


def _template(steps: List[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """If the request/observe parts of `steps` differ only by one number that
    counts up by one per step, the template with {i} in its place and the
    first value; else None."""
    texts = [json.dumps({k: v for k, v in s.items() if k not in ("at", "expect")}, sort_keys=True) for s in steps]
    if all(t == texts[0] for t in texts):
        return {"template": json.loads(texts[0]), "first": None}
    parts = [_TOKEN.split(t) for t in texts]
    nums = [_TOKEN.findall(t) for t in texts]
    if any(p != parts[0] for p in parts) or any(len(n) != len(nums[0]) for n in nums):
        return None
    varying = [j for j in range(len(nums[0])) if any(n[j] != nums[0][j] for n in nums)]
    if len(varying) != 1:
        return None
    j = varying[0]
    first = int(nums[0][j])
    if any(int(n[j]) != first + k for k, n in enumerate(nums)) or nums[0][j] != str(first):
        return None
    pieces = []
    for k, piece in enumerate(parts[0]):
        pieces.append(piece)
        if k < len(nums[0]):
            pieces.append("{i}" if k == j else nums[0][k])
    text = "".join(pieces)
    if text.count("{i}") != 1 or any("{i}" in t for t in texts):
        return None
    try:
        template = json.loads(text)               # the counter must sit inside a string value
    except ValueError:
        return None
    return {"template": template, "first": first}


def _fold(steps: List[Dict[str, Any]], min_run: int = 12, widths=(1, 2, 3, 4)) -> List[Dict[str, Any]]:
    """Fold runs of groups of 1 to 4 requests and observes into repeat blocks.
    A run qualifies when its groups differ only by one number counting up by
    one, and each step's absolute time is the previous step's plus a time step
    that depends only on its place in the group (`dt`), so a runner that
    accumulates time the same way reproduces every instant exactly."""
    count = len(steps)
    shapes = [_shape(s) for s in steps]
    instants = [T0 + s["at"] if "at" in s else None for s in steps]
    run = {}                                            # groups of identical shapes starting here
    for w in widths:
        run[w] = [1] * count
        for k in range(count - 2 * w, -1, -1):
            if shapes[k:k + w] == shapes[k + w:k + 2 * w]:
                run[w][k] = run[w][k + w] + 1
    out, i = [], 0
    while i < count:
        done = False
        for width in widths:
            n = run[width][i]
            if n < min_run:
                continue
            # dt[j]: the time from the step before to step j of a group (dt[0]
            # spans from one group's last step to the next group's first).
            dt = [instants[i + width] - instants[i + width - 1]] + \
                 [instants[i + j] - instants[i + j - 1] for j in range(1, width)]
            t, m, p = instants[i], 1, i + 1
            while p < i + n * width:
                nxt = t + dt[(p - i) % width]
                if dt[(p - i) % width] < 0 or nxt != instants[p]:
                    break
                t, p = nxt, p + 1
                if (p - i) % width == 0:
                    m = (p - i) // width
            if (p - i) % width == 0:
                m = (p - i) // width
            if m < min_run:
                continue
            groups = [steps[i + g * width:i + (g + 1) * width] for g in range(m)]
            templates = [_template([g[k] for g in groups]) for k in range(width)]
            firsts = {tp["first"] for tp in templates if tp is not None and tp["first"] is not None}
            if any(tp is None for tp in templates) or len(firsts) > 1:
                continue                                # same shape, but not one counter: try another width
            block = {"repeat": m, "at": steps[i]["at"], "dt": [_number_exact(x) for x in dt],
                     "i_from": firsts.pop() if firsts else 0, "steps": [tp["template"] for tp in templates],
                     "expect": []}
            for g in groups:
                full = [st.get("expect") for st in g]
                outcome = [None if e is None else {"action": e["action"], "hits": e["hits"],
                                                   **({"decoy": e["decoy"]} if "decoy" in e else {})} for e in full]
                if block["expect"] and block["expect"][-1]["each"] == outcome:
                    block["expect"][-1]["times"] += 1
                    block["expect"][-1]["last"] = full
                else:
                    block["expect"].append({"times": 1, "each": outcome, "last": full})
            out.append(block)
            i += m * width
            done = True
            break
        if not done:
            out.append(steps[i])
            i += 1
    return out


def _number_exact(v: float) -> Any:
    return int(v) if float(v).is_integer() else v


class _Recorder(unittest.TextTestResult):
    def startTest(self, test):
        state["test"] = test.id().split(".", 1)[1]
        super().startTest(test)

    def stopTest(self, test):
        super().stopTest(test)
        state["test"] = None


def _selected(suite) -> List[unittest.TestCase]:
    out = []
    for item in suite:
        if isinstance(item, unittest.TestSuite):
            out += _selected(item)
        elif type(item).__name__ not in SKIP_CLASSES and item._testMethodName not in SKIP_TESTS:
            out.append(item)
    return out


def patterns() -> Dict[str, Any]:
    """signatures.py as data. Every pattern is compiled with re.IGNORECASE
    (and, being str patterns, Unicode matching); SPEC.md says how to port them."""
    def src(rx):
        if rx.flags != re.IGNORECASE | re.UNICODE:
            raise SystemExit(f"pattern with unexpected flags {rx.flags}: {rx.pattern[:40]}")
        return rx.pattern
    sig = signatures
    return {
        "about": "Generated from src/artex_shield/signatures.py by spec/export_vectors.py. Python re syntax, "
                 "all case-insensitive with Unicode classes; see spec/SPEC.md, Porting notes.",
        "hard_ua": [[src(rx), pts, label] for rx, pts, label in sig.HARD_UA],
        "soft_ua": [[src(rx), pts, label] for rx, pts, label in sig.SOFT_UA],
        "assessment_ua": src(sig.ASSESSMENT_UA),
        "browser_ua": src(sig.BROWSER_UA),
        "crawler_ua": src(sig.CRAWLER_UA),
        "sensitive_paths": src(sig.SENSITIVE_PATHS),
        "missing_sensitive": src(sig.MISSING_SENSITIVE),
        "recon_paths": src(sig.RECON_PATHS),
        # Config.artifact_probes: a pickle, joblib bundle or compiled module, and a listing of where they are kept.
        "serialized_artifact": src(sig.SERIALIZED_ARTIFACT),
        "artifact_listing": src(sig.ARTIFACT_LISTING),
        # Config.tripwire_secret: a token-shaped string, read with the secret before it counts.
        "tripwire_token": src(sig.TRIPWIRE_TOKEN),
        # Config.cloud_probes: an AWS signature in the Authorization value, and a Host value naming an S3
        # endpoint; then header names, compared in lower case with "_" read as "-": the prefix that counts,
        # and the prefixes AWS sends to any site, which do not.
        "aws_signature": src(sig.AWS_SIGNATURE),
        "s3_host": src(sig.S3_HOST),
        "amz_header_prefix": sig.AMZ_HEADER_PREFIX,
        "amz_header_skip": list(sig.AMZ_HEADER_SKIP),
        "payloads": [[src(rx), label] for rx, label in sig.PAYLOADS],
        "oob": [[src(rx), label] for rx, label in sig.OOB],
        # Config.inspect_body and encoding_probes: charset names (letters and digits only, lower case) and what each means; the two
        # EBCDIC code pages, one character a byte.
        "body_charsets": dict(sorted(sig.BODY_CHARSETS.items())),
        "ebcdic": dict(sig.EBCDIC),
        "matrix_methods": list(sig.MATRIX_METHODS),
        # Config.framing_probes: what a server may say of a request it refused for its framing.
        "framing_kinds": list(sig.FRAMING_KINDS),
        # Config.race_threshold: the methods that count, and the headers a proxy on the way writes anew on each
        # request, which do not make a copy another request.
        "race_methods": list(sig.RACE_METHODS),
        "relay_headers": sorted(sig.RELAY_HEADERS),
        "opening_probe_paths": list(sig.OPENING_PROBE_PATHS),
        # Config.ai_recon_threshold: how an AI path ends (one that ends in a slash is looked for anywhere in the
        # path), its kind, and whether it is a sure sign.
        "ai_paths": [list(entry) for entry in sig.AI_PATHS],
        # Config.decoy_headers: the site's headers its decoys wear, and whether as they are or made anew.
        "site_headers": [list(entry) for entry in sig.SITE_HEADERS],
        # Config.tripwire_mcp_paths: the text of "result" for each JSON-RPC method.
        "mcp_answers": dict(sig.MCP_ANSWERS),
        # Parameter names, compared in lower case; and two patterns on names and paths.
        "tracking_param_prefixes": list(sig.TRACKING_PARAM_PREFIXES),
        "tracking_params": sorted(sig.TRACKING_PARAMS),
        "cache_buster_params": sorted(sig.CACHE_BUSTER_PARAMS),
        "cache_buster_name": src(sig.CACHE_BUSTER_NAME),
        "search_params": sorted(sig.SEARCH_PARAMS),
        "search_path": src(sig.SEARCH_PATH),
        "odd_methods": sorted(sig.ODD_METHODS),
        "soft_methods": sorted(sig.SOFT_METHODS),
        # Paths, not patterns: matched exactly against the normalised path.
        "wordlist_paths": list(sig.WORDLIST_PATHS),
        "wordlist_source": dict(sig.ARTEX_API_WORDLIST_SOURCE, entries=len(sig.ARTEX_API_WORDLIST),
                                not_counted=sorted(sig.ARTEX_API_WORDLIST_NOT_COUNTED)),
    }


_HEX44 = "0123456789abcdef0123456789ABCDEF0123456789ab"
# Short texts on which regex dialects disagree: line ends, word boundaries and
# digits in other scripts, case folding, what "." takes. Every pattern's
# verdict on each is in the vectors, so a port's translation is checked
# where it is most likely to be wrong.
PROBES = [
    "/id_rsa", "/id_rsa\n", "/id_rsa\n\n", "/id_rsa\r", "/id_rsa\u2028", "/web.config\n", "/backup.sql\n",
    "/db.zip\nx", "/notes.old\n", "/admin", "/admin\n", "/admin/x", "/console\n", "/wp-login.php\n",
    "/swagger.json\n", "/actuator\n", "/.env", "/.envé", "/.env.local", "/.env_x", "/.env٣", "/.gitß", "/.ENV",
    "/.ſsh", "/.SSH", "/İD_RSA", "/mydb.sql", "/db_2026.zip", "/handbook.zip", "/feedback.zip", "/dbé.sql",
    "SQLMAP/1", "ſqlmap", "Nucleı", "Mozilla/5.0 (X11) Chrome/131.0", "Mozilla/5.0\rChrome/1", "Mozilla/5.0\nChrome/1",
    "Mozilla/5.0\u2028Chrome/1", "mozilla/5.0 mozilla/5.0 firefox/1", "1 union select null",
    "1\u00a0union\u00a0select\u00a0null", "1\u2003union select 1,2", "٣ union select null", "' or 1=1--",
    "'\u00a0or\u00a01=1--", "x' and '1'='1", "sleep(5)", "x.sleep(5)", "ésleep(5)", "sleep(٥)",
    "benchmark(1000000,md5(1))", "pg_sleep (3)", "waitfor delay '0:0:5'", "into outfile", "éinto outfile",
    "xinto outfile", "<script>alert(1)</script>", "<SCRIPT SRC=//x>", "<script>\n\n</script>", "javascript:alert(1)",
    "javascript:void(0)", "javascript:void(0)\n", "\" onmouseover=alert(1)", "x.onload=f()", "éonload=x()",
    "<img onerror=alert(1)>", "<iframe src=x>", "../../../etc/passwd", "..\\..\\..\\windows\\win.ini",
    "../../config.yml", "../../utils.js", "/proc/self/environ", ";cat /etc/passwd", "|id", "|id -u", "\nwhoami",
    "&& curl x", "$(whoami)", "`id`", "{{7*7}}", "{{ ７*７ }}", "${7*7}", "{{config.items()}}", "{{ config.site_name }}",
    "#{7*7}", "169.254.169.254", "metadata.google.internal", "${jndi:ldap://x/a}", "${${lower:j}ndi:x}", "${ env:HOME}",
    "abc.oast.fun", ".oast.fun", "É.oast.fun", "ß.interact.sh", "x-.burpcollaborator.net", "python-requests/2.32",
    "curl/8.5", " curl/8.5", "Wget/1.21", "HeadlessChrome/131", "Go-http-client/1.1", "node-fetch/1.0",
    "ARTEX-Assessment/1.0 (engagement=ENG-1)", "artex-assessment/2", "Googlebot/2.1", "facebookexternalhit/1.1",
    "", " ", "\u00a0", "1\x1cunion\x1cselect\x1cnull", "' or\x1f1=1--", "1\x85union select null",
    "\x1d<script>alert(1)</script>", "x\x1ewhoami", "1700000000", "١٧٠٠", "deadBEEF01", "v1.2.3", "2.0\n", "v1",
    "/search", "/Search.php", "/api/search/", "/research", "/search\n", "/results", "/ſearch", "/find.aspx",
    "/x.pkl", "/x.pkl\n", "/x.pkl\n\n", "/x.p\u212al", "/m.JOBLIB", "/m.joblib\r", "/app/__pycache__/v.cpython-312.pyc",
    "/__pycache__/a/b.pyc", "/__pycache__/.pyc", "/__pycache__/x.pyc\n", "/x.pyc", "/backup", "/backup/\n", "/backup/x\n",
    "/backup\n\n", "/bac\u212aup/", "/ſtatic/models/", "/static/models/a/", "/DEBUG/pprof/", "/backup/x.pkl.gz",
    _HEX44, _HEX44.upper(), _HEX44[:43], _HEX44 + "0", "0" + _HEX44, "svc_" + _HEX44, "x" + _HEX44, _HEX44 + "g",
    "ſ" + _HEX44, _HEX44 + "ſ", "\u212a" + _HEX44, _HEX44 + "\u212a", "ı" + _HEX44, "İ" + _HEX44, "é" + _HEX44,
    _HEX44 + "é", "٣" + _HEX44, "\u00a0" + _HEX44 + "\n", "Å" + _HEX44, "-" + _HEX44 + "-", _HEX44 + "\n" + _HEX44,
    "".join(chr(0xFEE0 + ord(c)) for c in _HEX44), _HEX44[:20] + "-" + _HEX44[20:],
    '{"__state":"' + _HEX44 + '"}', "a" * 44, "g" * 44,
    "AWS4-HMAC-SHA256 Credential=AKIA/x", "aws4-hmac-sha256", "AWS4-HMAC-SHA256,x", " \tAWS4-HMAC-SHA256 x",
    "AWS4-HMAC-SHA256X", "AWS4-HMAC-SHA256\n", "AWS4-HMAC-SHA256\u00a0x", "\u00a0AWS4-HMAC-SHA256",
    "AW\u017f4-HMAC-SHA256", "AWS4-ECDSA-P256-SHA256 x", "AWS4-ECDSA-P384-SHA384 x", "x AWS4-HMAC-SHA256",
    "AWS key:sig", "AWS\tkey:sig", "aws k:", "AWS :sig", "AWS key", "AWS\u00a0k:s", "AWS k\u2028:s", "AWSk:s",
    "s3.example.org", "S3.EXAMPLE.ORG:9000", "bucket.s3.amazonaws.com", "\u017f3.example.org", "s3.\u212a",
    "s3.\u0131", "s3.\u0130", "s3.\u00e9", "s3.", "s3.-x", "s3.:80", "xs3.example.org", "s3x.example.org",
    "a.S3.b", "example.s3", "a\n.s3.b", "s3\n.x", "s\u0663.x",
]


def pattern_probes() -> Dict[str, Any]:
    sig, matches = signatures, {}
    named = [(f"hard_ua:{label}", rx) for rx, _, label in sig.HARD_UA]
    named += [(f"soft_ua:{label}", rx) for rx, _, label in sig.SOFT_UA]
    named += [(name, getattr(sig, name.upper())) for name in ("assessment_ua", "browser_ua", "crawler_ua",
                                                              "sensitive_paths", "missing_sensitive", "recon_paths",
                                                              "cache_buster_name", "search_path",
                                                              "serialized_artifact", "artifact_listing",
                                                              "tripwire_token", "aws_signature", "s3_host")]
    named += [(f"payloads:{label}", rx) for rx, label in sig.PAYLOADS]
    named += [(f"oob:{label}", rx) for rx, label in sig.OOB]
    for name, rx in named:
        matches[name] = "".join("1" if rx.search(text) else "0" for text in PROBES)
    return {"texts": PROBES, "matches": matches}


def derivations() -> Dict[str, Any]:
    """What make_canaries and make_honeytokens give for a few secrets: a port
    that takes a secret in its settings must derive the same values."""
    canaries = [{"secret": secret, "count": count, "paths": make_canaries(secret, count)}
                for secret, count in (("a-long-random-secret-you-keep", 3), ("s", 5), ("Grüße 🔑", 7))]
    honeytokens = []
    for secret, count in (("site-secret", 2), ("s", 5), ("Grüße 🔑", 3)):
        t = make_honeytokens(secret, count)
        honeytokens.append({"secret": secret, "count": count, "api_keys": list(t.api_keys), "users": list(t.users),
                            "passwords": list(t.passwords)})
    # The decoy debug build, and the exact text each helper plants for it.
    builds = []
    for secret in ("a-long-random-secret-you-keep", "s", "Grüße 🔑"):
        path = make_debug_build(secret)
        builds.append({"secret": secret, "path": path, "robots": robots_txt_block([path]),
                       "html": debug_build_html(path), "js": debug_build_js(path)})
    # Lure credentials, one set per place, and the exact text each helper plants.
    lures = []
    for secret, places in (("site-secret", LURE_PLACES), ("s", LURE_PLACES), ("Grüße 🔑", LURE_PLACES),
                           ("site-secret", ("pricing-page", "0", "x" * 32))):
        made = make_lures(secret, places)
        entry: Dict[str, Any] = {"secret": secret, "places": list(places),
                                 "lures": {p: {"api_key": l.api_key, "user": l.user, "password": l.password}
                                           for p, l in made.items()},
                                 "tokens": lure_tokens(made)}
        if tuple(places) == LURE_PLACES:
            entry.update(html=lure_html(made), js=lure_js(made), robots=lure_robots(made), config=lure_config(made))
        lures.append(entry)
    # The decoy .git/: every file, byte for byte, and its lures.
    git_decoys = []
    for secret in ("site-secret", "s", "Grüße 🔑"):
        decoy = make_git_decoy(secret)
        git_decoys.append({"secret": secret,
                           "files": {rel: base64.b64encode(data).decode() for rel, data in sorted(decoy.files.items())},
                           "lures": {p: {"api_key": l.api_key, "user": l.user, "password": l.password}
                                     for p, l in decoy.lures.items()},
                           "tokens": lure_tokens(decoy.lures)})
    return {"canaries": canaries, "honeytokens": honeytokens, "debug_builds": builds, "lures": lures,
            "git_decoys": git_decoys, "git_decoy_replies": git_decoy_replies(), "tripwires": tripwires(),
            "callback_domains": callback_domains()}


def callback_domains() -> List[Dict[str, Any]]:
    """What decoys.callback_domain makes of each setting: the name kept, or
    an error."""
    out: List[Dict[str, Any]] = []
    for given in ("", "cb.example.net", "CB.Example.NET.", "cb.example.net..", "x--1.a-b.example", "1.2",
                  "a" * 63 + ".io", ".".join(["a" * 50] * 4) + ".abcd", ".".join(["a" * 50] * 4) + ".abcde",
                  "example", ".", ".example.net", "cb..example.net", "-cb.example.net", "cb-.example.net",
                  "cb.example.net/x", "https://cb.example.net", "cb.example.net:8080", "cb example.net",
                  "*.example.net", "cb_x.example.net", "a" * 64 + ".io", "\u0107b.example.net", "cb.example.net\n",
                  "\u212a.example.net", "cb.example.net\u3002"):
        try:
            out.append({"given": given, "domain": callback_domain(given)})
        except ValueError:
            out.append({"given": given, "error": True})
    return out


def _sealed(secret: str, plain: bytes) -> str:
    """A token sealed as tripwire_token seals one, around any 14 bytes: for
    tokens the shield would never make, which a port must refuse."""
    tag = _tripwire_mac(secret, b"tripwire-tag", plain)[:8]
    mask = _tripwire_mac(secret, b"tripwire-mask", tag)[:14]
    return (tag + bytes(a ^ b for a, b in zip(plain, mask))).hex()


def tripwires() -> Dict[str, Any]:
    """Tripwire tokens: what each secret, place, address and time make; what
    reading a token gives; the hidden field and the fake openapi.json for one
    token ("token"), the field under each name; and what a shield hands each
    address and answers at its openapi paths, at T0 + "at"."""
    secret = "tripwire-secret-0123"
    tokens = []
    for key, place, ip, when in ((secret, "form", "203.0.113.70", T0), (secret, "openapi", "203.0.113.70", T0),
                                 (secret, "form", "203.0.113.70", T0 + 0.999), (secret, "form", "198.51.100.71", T0 + 1),
                                 (secret, "form", "2001:db8:1:2:3:4:5:6", T0), (secret, "form", "2001:db8:1:2:ffff::1", T0),
                                 (secret, "openapi", "2001:DB8:0:0:8::", T0), (secret, "openapi", "::ffff:203.0.113.70", T0),
                                 (secret, "form", "::ffff:c0a8:1", T0), (secret, "form", "::1", T0),
                                 (secret, "form", "203.0.113.70", 0), (secret, "form", "203.0.113.70", -5.5),
                                 (secret, "form", "203.0.113.70", 2 ** 32 - 1), (secret, "form", "203.0.113.70", 2 ** 40),
                                 ("Grüße-🔑-key", "form", "192.0.2.1", T0), ("k" * 200, "openapi", "192.0.2.1", T0),
                                 (secret, "admin", "203.0.113.70", T0), (secret, "api", "2001:db8:1:2::5", T0 + 1),
                                 (secret, "backup", "198.51.100.71", T0 + 2), (secret, "mcp", "198.51.100.71", T0 + 2)):
        tokens.append({"secret": key, "place": place, "ip": ip, "when": when,
                       "token": tripwire_token(key, place, ip, when)})
    good = tripwire_token(secret, "form", "203.0.113.70", T0)
    stamp = int(T0).to_bytes(4, "big")
    v4 = bytes([203, 0, 113, 70])
    last = len(TRIPWIRE_PLACES)
    asks = [good, good.upper(), good[:-1], good + "0", "z" + good[1:], "", "0" * 44, " " + good[1:],
            good[:10] + ("0" if good[10] != "0" else "1") + good[11:], good[:-1] + ("0" if good[-1] != "0" else "1"),
            tripwire_token("another-secret-012345", "form", "203.0.113.70", T0),
            tripwire_token(secret, "openapi", "2001:db8:1:2::9", T0),
            _sealed(secret, bytes([2, 6]) + stamp + bytes(8)),                     # the /64 of ::, still a client
            _sealed(secret, bytes([1, 4]) + bytes(4) + bytes(8)),                  # 0.0.0.0, issued at 0
            _sealed(secret, bytes([0, 4]) + stamp + v4 + bytes(4)),                # no place 0
            _sealed(secret, bytes([3, 4]) + stamp + v4 + bytes(4)),                # 3 is the admin surface's
            _sealed(secret, bytes([last + 1, 4]) + stamp + v4 + bytes(4)),         # none past the last place
            _sealed(secret, bytes([1, 5]) + stamp + v4 + bytes(4)),                # nor family 5
            _sealed(secret, bytes([1, 4]) + stamp + v4 + bytes([0, 0, 0, 1])),     # an IPv4 token is padded with 0
            _sealed("another-secret-012345", bytes([1, 4]) + stamp + v4 + bytes(4))]
    reads = []
    for token in asks:
        wire = read_tripwire(secret, token)
        reads.append({"secret": secret, "token": token, "expect": dataclasses.asdict(wire) if wire else None})
    fields = []
    for name in ("__state", "data[flow]", "a", "_", "a.b-c_d", "x" * 64, "", "a b", 'x"y', "<x>", "1abc", "-a", "a" * 65,
                 "é", "__state\n", "a\tb"):
        try:
            fields.append({"name": name, "field": tripwire_field(good, name)})
        except ValueError:
            fields.append({"name": name, "error": True})
    config = Config(tripwire_secret=secret, tripwire_openapi_paths=["/openapi.json", "/api/v2/swagger.json"],
                    trusted_proxies=["10.0.0.0/8"])
    shield = Shield(config, clock=lambda: T0 + 12.5)
    given = [{"ip": ip, "field": shield.tripwire_field(ip)}
             for ip in ("203.0.113.70", "2001:db8:1:2::5", "::ffff:198.51.100.7", "10.0.0.5", "", "not-an-address",
                        "0.0.0.0")]
    replies = []
    for method, path, ip in (("GET", "/openapi.json", "203.0.113.70"), ("HEAD", "/openapi.json", "203.0.113.70"),
                             ("get", "//openapi.json", "203.0.113.70"), ("GET", "/%6Fpenapi.json", "203.0.113.70"),
                             ("GET", "/api/v2/swagger.json", "2001:db8:1:2::5"), ("POST", "/openapi.json", "203.0.113.70"),
                             ("DELETE", "/api/v2/swagger.json", ""), ("GET", "/openapi.json", "10.0.0.5"),
                             ("GET", "/openapi.json", ""), ("HEAD", "/openapi.json", "")):
        status, headers, body = shield.decoy_reply(method, path, ip)
        replies.append({"method": method, "path": path, "ip": ip, "status": status,
                        "headers": [list(h) for h in headers], "body": body.decode()})
    return {"tokens": tokens, "reads": reads, "token": good, "fields": fields, "openapi": tripwire_openapi(good),
            "openapi_callback": {"domain": "cb.example.net", "openapi": tripwire_openapi(good, "cb.example.net")},
            "shield": {"config": _config(config), "at": 12.5, "fields": given, "replies": replies}}


def event_chain() -> Dict[str, Any]:
    """The tamper-evident log: each line's link (its SHA-256, or keyed its
    HMAC-SHA256, as UTF-8) for a few lines and secrets, and three lines of
    one chain as the reference writes them."""
    texts = ["{}", '{"ts":"2027-01-15T08:00:00+00:00","action":"block","ip":"203.0.113.70"}',
             '{"ua":"Gr\u00fc\u00dfe \U0001f511","path":"/a/b"}', '{"ua":"Gr\\u00fc\\u00dfe","path":"\\/a\\/b"}', ""]
    links = [{"text": text, "secret": secret, "link": link(text, secret)}
             for text in texts for secret in ("", "chain-key", "Gr\u00fc\u00dfe-\U0001f511")]
    chain = Chain("chain-key", "0123456789abcdef")
    lines = [chain.seal({"ts": "2027-01-15T08:00:00+00:00", "action": "block", "ip": "203.0.113.70", "score": 100}),
             chain.seal({"ts": "2027-01-15T08:00:01+00:00", "action": "score", "ip": "2001:db8::/64", "score": 5,
                         "ua": "Gr\u00fc\u00dfe"}),
             chain.seal({"ts": "2027-01-15T08:00:02+00:00", "action": "throttle", "ip": "198.51.100.7", "score": 50})]
    return {"zero": ZERO, "links": links, "chain": {"id": chain.id, "secret": "chain-key", "lines": lines}}


def git_decoy_replies() -> Dict[str, Any]:
    """What Shield.decoy_reply answers, for one secret, and with the decoy off."""
    out: Dict[str, Any] = {"secret": "site-secret", "replies": []}
    decoy = make_git_decoy("site-secret")
    first = sorted(rel for rel in decoy.files if rel.startswith("objects/"))[0]
    asks = [("GET", "/.git/HEAD"), ("HEAD", "/.git/HEAD"), ("get", "//.git//HEAD"), ("GET", "/%2egit/%48EAD"),
            ("GET", "/.git/config"), ("GET", "/.git/index"), ("GET", "/.git/" + first), ("GET", "/.git"),
            ("GET", "/.git/"), ("HEAD", "/.git/"), ("GET", "/.git/info/refs"), ("GET", "/.git/packed-refs"),
            ("GET", "/.git/hooks/post-checkout"), ("GET", "/.git/objects/info/packs"), ("GET", "/.git/../index.php"),
            ("GET", "/.git/head"), ("GET", "/app/.git/HEAD"), ("POST", "/.git/HEAD"), ("PUT", "/.git/config"),
            ("OPTIONS", "/.git/"), ("PROPFIND", "/.git/")]
    for secret, key in (("site-secret", "replies"), (None, "replies_off")):
        shield = Shield(Config(git_decoy_secret=secret))
        out[key] = []
        for method, path in (asks if secret else [("GET", "/.git/HEAD"), ("HEAD", "/.git/HEAD"),
                                                   ("POST", "/.git/HEAD")]):
            status, headers, body = shield.decoy_reply(method, path)
            out[key].append({"method": method, "path": path, "status": status, "headers": [list(h) for h in headers],
                             "body_base64": base64.b64encode(body).decode()})
    return out


def framing_kinds() -> List[Dict[str, str]]:
    """Request heads and the kind of ambiguity in each (framing.framing_kind),
    for the ports whose server says what it refused."""
    return [{"kind": framing_kind(raw), "head_base64": base64.b64encode(raw).decode()}
            for _, raw in __import__("test_framing").HEADS]


def mcp_replies() -> List[Dict[str, Any]]:
    """What the decoy MCP server answers to each body of tests/test_ai.py, and
    to each method it knows with a callback domain (decoys.mcp_reply)."""
    from test_ai import CALLS, TOKEN
    asks = [(method, body, TOKEN, "") for method, body, *_ in CALLS]
    asks += [("POST", json.dumps({"id": 1, "method": name}).encode(), TOKEN, "cb.example.net")
             for name in signatures.MCP_ANSWERS]
    asks += [("POST", b'{"id":1,"method":"ping"}', "", ""), ("GET", b"", "", ""), ("HEAD", b"", "", "")]
    out = []
    for method, body, token, domain in asks:
        status, headers, data = mcp_reply(method, body, token, domain)
        out.append({"method": method, "body_base64": base64.b64encode(body).decode(), "token": token,
                    "callback_domain": domain, "status": status, "headers": [list(h) for h in headers],
                    "body": data.decode()})
    return out


def decoy_headers() -> Dict[str, Any]:
    """decoy_headers piece by piece: the shape of each value (masks), what is
    kept of each answer (samples), and what a decoy's headers become with what
    some samples have in common, at a path, from a seed (worn)."""
    from test_decoy_headers import SAMPLES, page
    texts = ["4f9c2a71-0b3d-4c5e-9a1b-22f0c8d7e6a5", "4F9C2A71-0B3D-4C5E-9A1B-22F0C8D7E6A5", "17", "0a", "0A", "0aA", "",
             "0191f3c2-7d4e-7abc-8def-0123456789ab", "a%3Db%2B%41%c3%a9%", "%2f%3a%3A%2", "s%3Az", "req_8Fz-0q", "zz%zz"]
    many = [header_sample([("Set-Cookie", f"{name}=0a-{name}; HttpOnly") for name in "dbca"] + page(n)) for n in range(5)]
    mixed = [header_sample([("Server", server)] + ([("X-Powered-By", "PHP/8.3")] if n % 3 else []))
             for n, server in enumerate(("nginx/2", "nginx/10", "Nginx", "nginx/2", "nginx/10", "nginx/2", "nginx/10"))]
    worn = []
    for samples, seed, path, own in ((many, "00" * 16, "/mcp", []), (many, "ff" * 16, "/openapi.json", [["Server", "decoy"]]),
                                     (many, "0102", "", [["content-security-policy", "none"], ["X", "1"]]), (mixed, "00", "/a", []),
                                     (mixed[:1], "00", "/a", []), ([], "00", "/a", [["X", "1"]]),
                                     ([kept for _, kept in SAMPLES], "5a" * 16, "/.git", []), (many[:1], "00", "/a b", [])):
        worn.append({"samples": samples, "seed": seed, "path": path, "headers": own, "common": site_headers(samples),
                     "expect": [list(h) for h in dress([tuple(h) for h in own], site_headers(samples), bytes.fromhex(seed), path)]})
    return {"masks": [{"value": t, "mask": header_mask(t)} for t in texts],
            "samples": [{"headers": [list(h) for h in given], "sample": kept} for given, kept in SAMPLES], "worn": worn}


def record() -> Dict[str, Any]:
    Shield.__init__, Shield.check, Shield.observe = _init, _check, _observe
    Shield.client_ip, Shield.blocklist, Shield.unblock = _client_ip, _blocklist, _unblock
    Shield.client_check_reply, Shield.client_check_route = _client_check_reply, _client_check_route
    Shield.decoy_reply, Shield.malformed = _decoy_reply, _malformed
    Shield.observe_headers = _observe_headers
    Config.__post_init__ = _post_init
    try:
        tests = []
        for name in MODULES:
            tests += _selected(unittest.defaultTestLoader.loadTestsFromModule(__import__(name)))
        with open(os.devnull, "w") as devnull:
            result = unittest.TextTestRunner(resultclass=_Recorder, verbosity=0, stream=devnull).run(
                unittest.TestSuite(tests))
        if not result.wasSuccessful():
            raise SystemExit(f"the test suite fails; fix it before exporting: {result.failures + result.errors}")
    finally:
        for name, fn in _orig.items():
            setattr(Shield, name, fn)
        Config.__post_init__ = _orig_post_init

    cases, counts = [], {}
    for case in state["cases"]:
        if not case["steps"]:
            continue
        name = case["test"].replace(".", "/")
        counts[name] = counts.get(name, 0) + 1
        case["id"] = f"{name}#{counts[name]}"
        case["steps"] = _fold(case["steps"])
        cases.append({k: case[k] for k in ("id", "config", "steps") if case[k] or k != "config"})
    return {
        "spec": "artex-shield detection vectors",
        "version": 2,
        "t0": T0,
        "about": "Generated by spec/export_vectors.py from the Python test suite; see spec/SPEC.md for the format.",
        "client_check_script": client_check._SCRIPT,
        "pattern_probes": pattern_probes(),
        **derivations(),
        "event_chain": event_chain(),
        "framing_kinds": framing_kinds(),
        "mcp_replies": mcp_replies(),
        "decoy_headers": decoy_headers(),
        "client_ip": state["client_ip"],
        "client_check_routes": state["routes"],
        "config_errors": state["config_errors"],
        "cases": cases,
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true", help="exit 1 if vectors.json would change")
    args = ap.parse_args()
    data = record()
    text = json.dumps(data, indent=1, ensure_ascii=False, sort_keys=False) + "\n"
    pattern_text = json.dumps(patterns(), indent=1, ensure_ascii=False) + "\n"
    stale = []
    for path, new in ((OUT, text), (PATTERNS, pattern_text)):
        old = ""
        if os.path.exists(path):
            with open(path, encoding="utf-8") as f:
                old = f.read()
        if old != new:
            stale.append(os.path.relpath(path, ROOT))
    if args.check:
        print(f"{', '.join(stale)} would change" if stale else "spec/vectors.json and spec/patterns.json are up to date")
        return 1 if stale else 0
    for path, new in ((OUT, text), (PATTERNS, pattern_text)):
        with open(path, "w", encoding="utf-8") as f:
            f.write(new)
    steps = sum(len(c["steps"]) for c in data["cases"])
    print(f"wrote {OUT}: {len(data['cases'])} cases, {steps} top-level steps, "
          f"{len(data['client_ip'])} client_ip cases, {len(data['config_errors'])} config errors")
    return 0


if __name__ == "__main__":
    sys.exit(main())
