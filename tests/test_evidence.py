"""The tamper-evident event log (event_chain), artex-shield verify-log and
the evidence bundle. Each event line carries the hash of the line before it
in its chain; changing, adding, taking out or repeating a line shows. From
ArtexPot's docs/real-artex.md (prove <canary>, with an evidence directory)."""
import contextlib
import gzip
import hashlib
import hmac
import io
import json
import logging
import os
import tempfile
import unittest
import zipfile
from unittest import mock

from artex_shield import Config, Shield
from artex_shield.callbacks import Reader, json_lines, read_log
from artex_shield.chain import ZERO, Chain, link
from artex_shield.cli import main
from artex_shield.decoys import tripwire_token
from artex_shield.evidence import Checker, about, bundle, chain_state, find, scan

T0 = 1_800_000_000.0
logging.getLogger("artex_shield").disabled = True
CHROME = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
          "Chrome/131.0.0.0 Safari/537.36")
BROWSER = {"User-Agent": CHROME, "Accept": "*/*", "Accept-Language": "en-US"}
SECRET = "tripwire-secret-0123"
X, Y, Z = "203.0.113.70", "198.51.100.71", "192.0.2.72"


class Lines(logging.Handler):
    """The shield's log lines, with a prefix as a logger would write them."""

    def __init__(self):
        super().__init__()
        self.lines = []
        self.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))

    def emit(self, record):
        self.lines.append(self.format(record))


_logs = 0


def shield(**kw):
    """A shield writing to a logger of its own, and its lines."""
    global _logs
    _logs += 1
    name = f"artex_shield_evidence_{_logs}"
    handler, logger = Lines(), logging.getLogger(name)
    logger.addHandler(handler)
    logger.propagate = False
    t = [T0]
    kw.setdefault("mode", "enforce")
    kw.setdefault("tripwire_secret", SECRET)
    kw.setdefault("campaign_window", 86400.0)
    kw.setdefault("event_chain", True)
    return Shield(Config(logger=name, **kw), clock=lambda: t[0]), t, handler.lines


def campaign():
    """X probes and is blocked; Y sends X's token back (one campaign); Z, on
    its own, is blocked too."""
    s, t, lines = shield()
    s.check(X, "GET", "/.git/config", "", {"User-Agent": "sqlmap/1.7"})
    t[0] += 30
    s.check(Y, "GET", "/login", "", dict(BROWSER, **{"X-State": tripwire_token(SECRET, "form", X, T0)}))
    t[0] += 30
    s.check(Z, "GET", "/wp-admin/install.php", "", {"User-Agent": "nikto"})
    s.check(X, "GET", "/again", "", {"User-Agent": "sqlmap/1.7"})
    return lines


def write(d, name, lines, opener=open):
    path = os.path.join(d, name)
    with opener(path, "wt", encoding="utf-8") as f:
        f.writelines(line + "\n" for line in lines)
    return path


def checked(lines, secret=""):
    c = Checker(secret)
    fi = c.file("log")
    from artex_shield.timeline import event_span
    for n, line in enumerate(lines, 1):
        span = event_span(line)
        if span:
            c.add(fi, n, *span)
    return c.verdict()


def run(*argv, stdin="", env=None):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), \
            mock.patch.dict(os.environ, env or {}), mock.patch("sys.stdin", io.StringIO(stdin)):
        try:
            code = main(list(argv))
        except SystemExit as e:
            code = e.code if isinstance(e.code, int) else 1          # as Python exits with a message
            err.write(str(e.code))
    return code, out.getvalue(), err.getvalue()


class Chaining(unittest.TestCase):
    def test_each_line_names_the_hash_of_the_line_before(self):
        lines = campaign()
        texts = [line[line.index("{"):] for line in lines]
        events = [json.loads(t) for t in texts]
        self.assertGreaterEqual(len(events), 3)
        self.assertEqual(len({e["chain"] for e in events}), 1)
        self.assertRegex(events[0]["chain"], r"\A[0-9a-f]{16}\Z")
        self.assertEqual([e["seq"] for e in events], list(range(len(events))))
        self.assertEqual(events[0]["prev"], ZERO)
        for before, e in zip(texts, events[1:]):
            self.assertEqual(e["prev"], hashlib.sha256(before.encode()).hexdigest())
        self.assertEqual(list(events[0])[-3:], ["chain", "seq", "prev"])          # last, after what was there

    def test_with_a_secret_the_hash_is_keyed(self):
        s, _, lines = shield(event_chain_secret="chain-key")
        s.check(X, "GET", "/", "", {"User-Agent": "sqlmap/1.7"})
        s.check(Y, "GET", "/", "", {"User-Agent": "nikto"})
        first, second = (line[line.index("{"):] for line in lines)
        self.assertEqual(json.loads(second)["prev"],
                         hmac.new(b"chain-key", first.encode(), hashlib.sha256).hexdigest())

    def test_off_by_default_and_the_secret_needs_it(self):
        self.assertFalse(Config().event_chain)
        s, _, lines = shield(event_chain=False)
        s.check(X, "GET", "/", "", {"User-Agent": "sqlmap/1.7"})
        self.assertNotIn("chain", json.loads(lines[0][lines[0].index("{"):]))
        with self.assertRaisesRegex(ValueError, "event_chain_secret needs event_chain"):
            Config(event_chain_secret="x")

    def test_on_event_sees_the_event_as_written(self):
        seen = []
        s, _, lines = shield(on_event=seen.append)
        s.check(X, "GET", "/", "", {"User-Agent": "sqlmap/1.7"})
        self.assertEqual(json.dumps(seen[0], separators=(",", ":")), lines[0][lines[0].index("{"):])

    def test_each_shield_has_a_chain_of_its_own(self):
        a, b = Chain(), Chain()
        self.assertNotEqual(a.id, b.id)
        out = []
        a.write({"x": 1}, out.append)
        b.write({"x": 1}, out.append)
        self.assertEqual([json.loads(t)["seq"] for t in out], [0, 0])

    def test_the_link_is_the_hash_of_the_bytes_as_written(self):
        self.assertEqual(link("{}"), hashlib.sha256(b"{}").hexdigest())
        self.assertEqual(link('{"ua":"é"}'), hashlib.sha256('{"ua":"é"}'.encode()).hexdigest())
        raw = b'{"ua":"\xff"}'                       # not UTF-8, read back with surrogateescape
        self.assertEqual(link(raw.decode("utf-8", "surrogateescape")), hashlib.sha256(raw).hexdigest())
        self.assertEqual(link("{}", "k"), hmac.new(b"k", b"{}", hashlib.sha256).hexdigest())


class Verifying(unittest.TestCase):
    def setUp(self):
        self.lines = campaign()

    def test_an_untouched_log_is_intact(self):
        v = checked(self.lines)
        self.assertTrue(v.intact())
        (c,) = v.chains.values()
        self.assertEqual((c.first, c.last, c.events, c.problems), (0, len(self.lines) - 1, len(self.lines), []))
        self.assertEqual(c.last_hash, link(self.lines[-1][self.lines[-1].index("{"):]))

    def test_a_changed_line_breaks_the_chain(self):
        lines = list(self.lines)
        lines[1] = lines[1].replace('"enforced":true', '"enforced":false', 1)
        self.assertNotEqual(lines, self.lines)
        (c,) = checked(lines).chains.values()
        self.assertFalse(c.intact)
        self.assertEqual(len(c.problems), 1)
        self.assertIn("seq 2", c.problems[0])
        self.assertIn("does not follow seq 1", c.problems[0])

    def test_a_line_taken_out_shows(self):
        (c,) = checked(self.lines[:1] + self.lines[2:]).chains.values()
        self.assertEqual(c.problems, [c.problems[0]])
        self.assertIn("seq 1 missing", c.problems[0])

    def test_a_line_repeated_or_added_shows(self):
        (c,) = checked(self.lines + self.lines[1:2]).chains.values()
        self.assertTrue(any("seq 1 appears 2 times" in p for p in c.problems), c.problems)
        forged = json.loads(self.lines[1][self.lines[1].index("{"):])
        forged["path"] = "/made-up"
        (c,) = checked(self.lines[:2] + [json.dumps(forged, separators=(",", ":"))] + self.lines[2:]).chains.values()
        self.assertFalse(c.intact)

    def test_a_first_line_must_start_the_chain(self):
        e = json.loads(self.lines[0][self.lines[0].index("{"):])
        e["prev"] = "f" * 64
        (c,) = checked([json.dumps(e, separators=(",", ":"))] + self.lines[1:]).chains.values()
        self.assertTrue(any("does not start a chain" in p for p in c.problems), c.problems)

    def test_lines_out_of_order_or_interleaved_are_fine(self):
        other = campaign()
        mixed = [line for pair in zip(self.lines, other) for line in pair][::-1]
        mixed += self.lines[len(other):] + other[len(self.lines):]
        v = checked(mixed)
        self.assertEqual(len(v.chains), 2)
        self.assertTrue(v.intact())

    def test_a_log_that_starts_mid_chain_is_noted_not_failed(self):
        (c,) = checked(self.lines[2:]).chains.values()
        self.assertTrue(c.intact)
        self.assertIn("starts at seq 2", c.notes[0])

    def test_events_with_no_chain_count_against_unless_allowed(self):
        s, _, plain = shield(event_chain=False)
        s.check(X, "GET", "/", "", {"User-Agent": "sqlmap/1.7"})
        v = checked(plain + self.lines)
        self.assertEqual(v.unchained, ["log:1"])
        self.assertFalse(v.intact())
        self.assertTrue(v.intact(allow_unchained=True))

    def test_chain_fields_that_are_not_a_chains_are_malformed(self):
        e = json.loads(self.lines[0][self.lines[0].index("{"):])
        for bad in ({"seq": -1}, {"seq": "1"}, {"seq": True}, {"chain": "xyz"}, {"prev": "00"}, {"chain": None}):
            v = checked([json.dumps(dict(e, **bad))])
            self.assertEqual(v.malformed, ["log:1"], bad)
            self.assertFalse(v.intact(allow_unchained=True))

    def test_the_wrong_secret_breaks_every_link(self):
        s, _, lines = shield(event_chain_secret="right")
        for ip in (X, Y, Z):
            s.check(ip, "GET", "/", "", {"User-Agent": "sqlmap/1.7"})
        self.assertTrue(checked(lines, "right").intact())
        (c,) = checked(lines, "wrong").chains.values()
        self.assertEqual(c.broken_links, 2)
        (c,) = checked(lines).chains.values()
        self.assertEqual(c.broken_links, 2)


class VerifyLog(unittest.TestCase):
    def test_files_in_any_order_gzipped_or_on_standard_input(self):
        lines = campaign()
        with tempfile.TemporaryDirectory() as d:
            old = write(d, "shield.log.1.gz", lines[:2], gzip.open)
            new = write(d, "shield.log", lines[2:])
            code, out, _ = run("verify-log", new, old)
            self.assertEqual(code, 0, out)
            self.assertIn("result: intact", out)
            self.assertIn(f"ends at seq {len(lines) - 1}, hash ", out)
            self.assertEqual(run("verify-log", new)[0], 0)                  # starts mid-chain: a note
            code, out, _ = run("verify-log", "-", stdin="".join(line + "\n" for line in lines))
            self.assertEqual(code, 0)

    def test_tampering_fails_with_where(self):
        lines = campaign()
        lines[1] = lines[1].replace("/login", "/logon")
        with tempfile.TemporaryDirectory() as d:
            path = write(d, "shield.log", lines)
            code, out, _ = run("verify-log", path)
            self.assertEqual(code, 1)
            self.assertIn("BROKEN, 1 problem(s)", out)
            self.assertIn(f"seq 2 ({path}:3) does not follow seq 1 ({path}:2)", out)
            self.assertIn("result: NOT intact", out)
            code, out, _ = run("verify-log", "--json", path)
            self.assertEqual(code, 1)
            self.assertFalse(json.loads(out)["intact"])

    def test_the_secret_comes_from_the_environment(self):
        s, _, lines = shield(event_chain_secret="chain-key")
        for ip in (X, Y):
            s.check(ip, "GET", "/", "", {"User-Agent": "sqlmap/1.7"})
        with tempfile.TemporaryDirectory() as d:
            path = write(d, "shield.log", lines)
            code, out, _ = run("verify-log", path)
            self.assertEqual(code, 1)
            self.assertIn("set ARTEX_SHIELD_EVENT_CHAIN_SECRET", out)
            self.assertEqual(run("verify-log", path, env={"ARTEX_SHIELD_EVENT_CHAIN_SECRET": "chain-key"})[0], 0)
            code, out, _ = run("verify-log", path, env={"ARTEX_SHIELD_EVENT_CHAIN_SECRET": "other"})
            self.assertIn("another event_chain_secret, or none", out)

    def test_unchained_events_fail_unless_allowed(self):
        s, _, lines = shield(event_chain=False)
        s.check(X, "GET", "/", "", {"User-Agent": "sqlmap/1.7"})
        with tempfile.TemporaryDirectory() as d:
            path = write(d, "shield.log", lines)
            code, out, _ = run("verify-log", path)
            self.assertEqual(code, 1)
            self.assertIn("1 event(s) carry no chain", out)
            self.assertEqual(run("verify-log", "--allow-unchained", path)[0], 0)

    def test_bytes_that_are_not_utf8_hash_as_written(self):
        first = b'{"ts":"2027-01-15T08:00:00+00:00","action":"score","ip":"203.0.113.70","ua":"\xff",' \
                b'"chain":"0123456789abcdef","seq":0,"prev":"' + ZERO.encode() + b'"}'
        second = json.dumps({"ts": "2027-01-15T08:00:01+00:00", "action": "score", "ip": X, "chain": "0123456789abcdef",
                             "seq": 1, "prev": hashlib.sha256(first).hexdigest()}).encode()
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "raw.log")
            with open(path, "wb") as f:
                f.write(first + b"\n" + second + b"\n")       # as a port writing a client's raw bytes would
            self.assertEqual(run("verify-log", path)[0], 0)


class Anchors(unittest.TestCase):
    """The chain shows its lines agree with each other; where each chain ended,
    kept apart from the log (--save-anchors), shows they are the shield's."""

    def save(self, d, path):
        anchors = os.path.join(d, "anchors.txt")
        code, out, err = run("verify-log", "--save-anchors", anchors, path)
        self.assertEqual(code, 0, out + err)
        return anchors

    def test_kept_ends_find_what_a_bare_chain_cannot(self):
        lines = campaign()
        forged = dict(json.loads(lines[0].split(": ", 1)[1]), ip="8.8.8.8", chain="00000000deadbeef", seq=0, prev=ZERO)
        with tempfile.TemporaryDirectory() as d:
            anchors = self.save(d, write(d, "kept.log", lines))
            cases = {"a chain of someone else's added": lines + [json.dumps(forged)],
                     "the first lines taken out": lines[2:],
                     "the last line taken off": lines[:-1],
                     "the whole chain left out": [json.dumps(forged)]}
            for what, kept in cases.items():
                path = write(d, "shield.log", kept)
                self.assertEqual(run("verify-log", path)[0], 0, what)        # each passes without anchors
                code, out, _ = run("verify-log", "--anchors", anchors, path)
                self.assertEqual(code, 1, what + "\n" + out)
                self.assertIn("result: NOT intact", out, what)
            code, out, _ = run("verify-log", "--anchors", anchors, write(d, "shield.log", lines))
            self.assertEqual(code, 0, out)
            self.assertIn("intact, anchored", out)
            later = lines + [json.dumps(dict(forged, ip=X))]               # a chain begun after the anchors were kept
            path = write(d, "shield.log", later)
            self.assertEqual(run("verify-log", "--anchors", anchors, path)[0], 1)
            self.assertEqual(run("verify-log", "--anchors", anchors, "--allow-unanchored", path)[0], 0)

    def test_anchors_are_saved_only_from_an_intact_log_and_never_over_a_file(self):
        lines = campaign()
        with tempfile.TemporaryDirectory() as d:
            path = write(d, "shield.log", lines)
            anchors = self.save(d, path)
            with open(anchors, encoding="utf-8") as f:
                kept = [line for line in f if not line.startswith("#")]
            self.assertEqual(len(kept), 1)
            self.assertRegex(kept[0], r"\A[0-9a-f]{16} 0 %d [0-9a-f]{64}\n\Z" % (len(lines) - 1))
            self.assertEqual(run("verify-log", "--save-anchors", anchors, path)[0], 1)
            broken = write(d, "broken.log", [lines[0], lines[2]])
            other = os.path.join(d, "other.txt")
            self.assertEqual(run("verify-log", "--save-anchors", other, broken)[0], 1)
            self.assertFalse(os.path.exists(other))
            with open(other, "w", encoding="utf-8") as f:
                f.write("not anchors\n")
            self.assertEqual(run("verify-log", "--anchors", other, path)[0], 1)

    def test_the_report_vouches_for_the_chain_only_when_anchored(self):
        lines = campaign()
        with tempfile.TemporaryDirectory() as d:
            path = write(d, "shield.log", lines)
            anchors = self.save(d, path)
            for extra, said in (([], False), (["--anchors", anchors], True)):
                out = os.path.join(d, f"reports-{said}")
                code, _, err = run("report", X, "--log", path, "--no-lookup", "--out", out, *extra)
                self.assertEqual(code, 0, err)
                with open(os.path.join(out, "no-contact.txt"), encoding="utf-8") as f:
                    self.assertEqual("check out against hashes we keep apart" in " ".join(f.read().split()), said)
            zipped = os.path.join(d, "ev.zip")
            self.assertEqual(run("evidence", X, "--log", path, "--anchors", anchors, "--out", zipped)[0], 0)
            with zipfile.ZipFile(zipped) as z:
                self.assertTrue(json.loads(z.read("chain.json"))["anchored"])


class Callbacks(unittest.TestCase):
    def test_the_receivers_events_can_be_chained_too(self):
        token = tripwire_token(SECRET, "backup", Y, T0)
        out = io.StringIO()
        sink = json_lines(out, Chain())
        read_log(io.StringIO(f"query[A] {token}.cb.example.net from 192.0.2.9\n" * 3),
                 Reader(SECRET, "cb.example.net"), sink)
        lines = out.getvalue().splitlines()
        self.assertEqual([json.loads(line)["seq"] for line in lines], [0, 1, 2])
        self.assertTrue(checked(lines).intact())

    def test_callbacks_read_chain(self):
        token = tripwire_token(SECRET, "backup", Y, T0)
        with tempfile.TemporaryDirectory() as d:
            log, out = os.path.join(d, "q.log"), os.path.join(d, "events.jsonl")
            with open(log, "w") as f:
                f.write(f"query[A] {token}.cb.example.net from 192.0.2.9\n" * 2)
            env = {"ARTEX_SHIELD_TRIPWIRE_SECRET": SECRET, "ARTEX_SHIELD_CALLBACK_DOMAIN": "cb.example.net",
                   "ARTEX_SHIELD_EVENT_CHAIN_SECRET": "k"}
            self.assertEqual(run("callbacks", "read", log, "--log", out, "--chain", env=env)[0], 0)
            self.assertEqual(run("verify-log", out, env={"ARTEX_SHIELD_EVENT_CHAIN_SECRET": "k"})[0], 0)
            self.assertEqual(run("verify-log", out)[0], 1)


class Evidence(unittest.TestCase):
    def setUp(self):
        self.lines = campaign()
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.log = write(self.dir.name, "shield.log", self.lines)

    def open(self, path):
        with zipfile.ZipFile(path) as z:
            return {info.filename: (z.read(info), info) for info in z.infolist()}

    def test_only_the_campaigns_events_go_in(self):
        s = scan([self.log])
        c = find(s.log, X)
        self.assertEqual(c.members, [X, Y])
        self.assertIs(find(s.log, c.id), c)
        picked = [s.log.events[i][1]["ip"] for i in about(s.log, set(c.members))]
        self.assertNotIn(Z, picked)
        self.assertEqual(set(picked), {X, Y})
        self.assertIsNone(find(s.log, "192.0.2.200"))
        alone = find(s.log, Z)
        self.assertEqual((alone.id, alone.members), (Z, [Z]))

    def test_the_bundle(self):
        out = os.path.join(self.dir.name, "e.zip")
        code, _, err = run("evidence", f"c-{X}", "--log", self.log, "--out", out)
        self.assertEqual(code, 0, err)
        files = self.open(out)
        self.assertEqual(list(files), ["README.txt", "events.jsonl", "timeline.txt", "chain.json", "SHA256SUMS"])
        for body, info in files.values():
            self.assertEqual(info.external_attr >> 16, 0o644)
        sums = dict(line.split("  ")[::-1] for line in files["SHA256SUMS"][0].decode().splitlines())
        for name, (body, _) in files.items():
            if name != "SHA256SUMS":
                self.assertEqual(sums[name], hashlib.sha256(body).hexdigest(), name)
        texts = files["events.jsonl"][0].decode().splitlines()
        whole = [line[line.index("{"):] for line in self.lines]
        self.assertTrue(set(texts) <= set(whole))                        # exactly as logged
        self.assertEqual({json.loads(t)["ip"] for t in texts}, {X, Y})
        chain = json.loads(files["chain.json"][0])
        self.assertEqual([e["hash"] for e in chain["events"]], [link(t) for t in texts])
        self.assertTrue(all(r["intact"] for r in chain["chains"].values()))
        self.assertEqual(chain["files"][0]["sha256"], hashlib.sha256(open(self.log, "rb").read()).hexdigest())
        readme = files["README.txt"][0].decode()
        self.assertIn(f"campaign c-{X}", readme)
        self.assertIn("intact", readme)
        self.assertIn(f"{Y} sent back the form token given to {X}", files["timeline.txt"][0].decode())
        self.assertNotIn(Z, files["timeline.txt"][0].decode() + files["events.jsonl"][0].decode())

    def test_never_overwrites(self):
        out = os.path.join(self.dir.name, "e.zip")
        with open(out, "w") as f:
            f.write("mine")
        code, _, err = run("evidence", X, "--log", self.log, "--out", out)
        self.assertEqual(code, 1)
        self.assertIn("never overwritten", err)
        with open(out) as f:
            self.assertEqual(f.read(), "mine")

    def test_a_broken_chain_is_said_loudly(self):
        lines = list(self.lines)
        lines[1] = lines[1].replace("/login", "/logon")
        path = write(self.dir.name, "changed.log", lines)
        out = os.path.join(self.dir.name, "e.zip")
        code, _, err = run("evidence", X, "--log", path, "--out", out)
        self.assertEqual(code, 0)
        self.assertIn("WARNING: the hash chain is NOT intact", err)
        self.assertIn("NOT intact", self.open(out)["README.txt"][0].decode())
        self.assertFalse(chain_state(scan([path]), [X, Y]))

    def test_a_log_with_no_chain(self):
        s, _, plain = shield(event_chain=False)
        s.check(Z, "GET", "/", "", {"User-Agent": "sqlmap/1.7"})
        path = write(self.dir.name, "plain.log", plain)
        out = os.path.join(self.dir.name, "e.zip")
        code, _, err = run("evidence", Z, "--log", path, "--out", out)
        self.assertEqual(code, 0)
        self.assertIn("carry no hash chain", err)
        self.assertIn("carry no chain", self.open(out)["README.txt"][0].decode())
        self.assertIsNone(chain_state(scan([path]), [Z]))

    def test_nothing_about_it(self):
        code, _, err = run("evidence", "192.0.2.200", "--log", self.log, "--out", os.path.join(self.dir.name, "x"))
        self.assertEqual(code, 1)
        self.assertIn("nothing about 192.0.2.200", err)
        self.assertFalse(os.path.exists(os.path.join(self.dir.name, "x")))

    def test_the_default_name(self):
        cwd = os.getcwd()
        os.chdir(self.dir.name)
        try:
            self.assertEqual(run("evidence", X, "--log", self.log)[0], 0)
        finally:
            os.chdir(cwd)
        made = [n for n in os.listdir(self.dir.name) if n.endswith(".zip")]
        self.assertEqual(len(made), 1)
        self.assertRegex(made[0], r"\Aevidence-c-203\.0\.113\.70-\d{8}T\d{6}Z\.zip\Z")

    def test_bundle_writes_in_one_place(self):
        s = scan([self.log])
        out = os.path.join(self.dir.name, "b.zip")
        made = bundle(s, find(s.log, Y), out, T0, version="1.0.0")
        self.assertEqual((made["campaign"], made["members"], made["intact"]), (f"c-{X}", [X, Y], True))
        self.assertEqual(sorted(os.listdir(self.dir.name)), ["b.zip", "shield.log"])


if __name__ == "__main__":
    unittest.main()
