"""Smuggling probes (Config.framing_probes): requests a server refused
because two servers could read where they end in two ways, as ARTEX's
desync_probe sends them (wire/attack_v2.go). The proxy's part, with ARTEX's
own bytes over real sockets, is in tests/test_proxy.py."""
import logging
import unittest
from datetime import datetime, timedelta, timezone

from artex_shield import Config, Engagement, Shield
from artex_shield.framing import FRAMING_KINDS, framing_kind
from artex_shield.proxy import ClientError, _framing, _parse_head

T0 = 1_800_000_000.0
logging.getLogger("artex_shield").disabled = True
CHROME = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
          "Chrome/131.0.0.0 Safari/537.36")
BROWSER = {"User-Agent": CHROME, "Accept": "text/html", "Accept-Language": "en-US,en;q=0.9"}
IP = "203.0.113.252"
TE, CL = b"Transfer-Encoding: chunked\r\n", b"Content-Length: 5\r\n"


def head(lines, first=b"POST /a HTTP/1.1"):
    return first + b"\r\nHost: shop.example\r\n" + lines + b"\r\n"


# What each head is refused for, if it is for its framing. spec/vectors.json holds these for the ports.
HEADS = [
    # ARTEX's six, in the order it sends them.
    ("cl-te", head(CL + TE + b"Connection: keep-alive\r\n")),
    ("cl-te", head(b"Content-Length: 4\r\n" + TE)),
    ("name-other", head(CL + b"Transfer-Encoding\x0b: chunked\r\n")),
    ("name-tab", head(CL + b"Transfer-Encoding\t: chunked\r\n")),
    ("name-space", head(CL + b"Transfer-Encoding : chunked\r\n")),
    ("cl-cl", head(b"Content-Length: 3\r\nContent-Length: 46\r\n")),
    # Other ways to say it.
    ("cl-te", head(TE + CL)), ("cl-te", head(b"transfer-encoding: identity\r\ncontent-length: 5\r\n")),
    ("cl-cl", head(CL + CL)), ("cl-cl", head(b"Content-Length: 5, 5\r\n")), ("cl-cl", head(b"Content-Length: 5,\r\n")),
    ("cl-value", head(b"Content-Length: +5\r\n")), ("cl-value", head(b"Content-Length: NaN\r\n")),
    ("cl-value", head(b"Content-Length:\r\n")), ("cl-value", head(b"Content-Length: 0x5\r\n")),
    ("cl-value", head(b"Content-Length: 1234567890123456789\r\n")), ("cl-value", head(b"Content-Length: 5\x00\r\n")),
    ("cl-value", head(b"Content-Length: \xb2\r\n")), ("cl-value", head(b"Content-Length: 5 5\r\n")),
    ("te-value", head(b"Transfer-Encoding: xchunked\r\n")), ("te-value", head(b"Transfer-Encoding: gzip, chunked\r\n")),
    ("te-value", head(TE + b"Transfer-Encoding: identity\r\n")), ("te-value", head(b"Transfer-Encoding: \x0bchunked\r\n")),
    ("te-value", head(b"Transfer-Encoding: \xa0chunked\r\n")), ("te-value", head(b"Transfer-Encoding: \x7fchunked\r\n")),
    ("te-http10", head(TE, b"POST /a HTTP/1.0")),
    ("name-space", head(b"Content-Length  : 5\r\n")), ("name-tab", head(b"Content-Length \t: 5\r\n")),
    ("name-other", head(b"\x00Transfer-Encoding: chunked\r\n")), ("name-other", head(b"Transfer\x01-Encoding: chunked\r\n")),
    ("name-other", head(b"Transfer-Encoding\xa0: chunked\r\n")), ("name-other", head(b"Transfer-Encoding\r\n")),
    ("line-break", head(CL + b" Transfer-Encoding: chunked\r\n")), ("line-break", head(b"X: 1\nTransfer-Encoding: chunked\r\n")),
    ("line-break", head(b"X: 1\rTransfer-Encoding: chunked\r\n")), ("line-break", head(b"Transfer-Encoding:\r\n chunked\r\n")),
    ("line-break", head(b"Content-Length: 5\r\n\t5\r\n")), ("line-break", head(b"Content-Length: 5\n\r\n")),
    ("line-break", head(b"Content-Length: 5\r\n 5\r\n 5\r\n")),
    ("name-space", head(b"Foo Bar: x\r\nTransfer-Encoding : chunked\r\n")),       # the first line of its kind decides
    # Nothing ambiguous in how long these are, whatever else is wrong with them.
    ("", head(CL)), ("", head(TE)), ("", head(b"Transfer-Encoding: Chunked \r\n")), ("", head(b"")),
    ("", head(b"Content-Length: \t5 \r\n")), ("", head(b"Transfer-Encoding:\r\n")), ("", head(b"Foo Bar: x\r\n" + CL)),
    ("", head(b"X: 1\r\n folded\r\n" + CL)), ("", head(b"X: 1\nY: 2\r\n" + CL)), ("", head(b"X-Content-Length: 5\r\n" + CL)),
    ("", head(b"X-Amz-Decoded-Content-Length: 9\r\n" + CL)), ("", head(b"X-Note : transfer-encoding: chunked\r\n" + CL)),
    ("", head(b"Cookie: a=\x01content-length: 5\r\n")), ("", head(b"nonsense\r\n")), ("", b""), ("", b"\x16\x03\x01\x02"),
    ("", b"GET / HTTP/1.1\r\n\r\nTransfer-Encoding : chunked\r\n"),              # past the head
    ("", head(b"Host: other.example\r\n")), ("", b"GET /a b HTTP/1.1\r\nHost: x\r\n\r\n"),
    ("cl-te", b"POST / HTTP/1.1\r\n" + CL + TE),                                  # cut off
]


class Clock:
    def __init__(self):
        self.t = T0

    def __call__(self):
        return self.t


def shield(**kw):
    clock = Clock()
    kw.setdefault("mode", "enforce")
    kw.setdefault("framing_probes", True)
    return Shield(Config(**kw), clock=clock), clock


class Kinds(unittest.TestCase):
    def test_each_head(self):
        for kind, raw in HEADS:
            self.assertEqual(framing_kind(raw), kind, raw)
        self.assertEqual({k for k, _ in HEADS} | {"header", "chunk"}, set(FRAMING_KINDS) | {""})


    def test_the_proxy_and_this_agree(self):
        """What the proxy reads is of no kind; what it will not read for its
        framing is of one."""
        for kind, raw in HEADS:
            if not raw.endswith(b"\r\n\r\n") or b" HTTP/1." not in raw:
                continue
            why = ""
            try:
                parsed = _parse_head(raw, request=True)
                _framing(parsed, parsed.first[2] == "HTTP/1.0", request=True)
            except ClientError as e:
                why = str(e)
            self.assertTrue(why or not kind, (kind, raw))
            self.assertTrue(kind or "Content-Length" not in why and "Transfer-Encoding" not in why, (why, raw))


class Refused(unittest.TestCase):
    def ask(self, s, ip=IP):
        d = s.check(ip, "GET", "/", headers=BROWSER)
        return d.action, round(d.score, 3), d.hits

    def test_off_by_default(self):
        self.assertIs(Config().framing_probes, False)
        s, _ = shield(framing_probes=False)
        for kind in FRAMING_KINDS:
            s.malformed(IP, kind)
        self.assertEqual(self.ask(s), ("pass", 0.0, []))

    def test_one_kind_is_soft_and_only_once(self):
        """A device that sends both lengths with everything it sends, for
        two hours: it is refused each time, and nobody at its address is."""
        for kind in FRAMING_KINDS:
            s, c = shield()
            s.malformed(IP, kind, "POST", "/ingest", "IoT/1.0")
            self.assertEqual(self.ask(s), ("pass", 20.0, []), kind)
            for _ in range(24 if kind in ("cl-te", "cl-value") else 0):
                c.t += 300
                s.malformed(IP, kind, "POST", "/ingest", "IoT/1.0")
                action, score, _ = self.ask(s)
                self.assertEqual((action, score <= 40.0), ("pass", True), kind)

    def test_a_second_kind_throttles_and_a_third_blocks(self):
        s, c = shield()
        s.malformed(IP, "cl-te")
        s.malformed(IP, "name-other")
        self.assertEqual(self.ask(s)[:2], ("throttle", 80.0))
        s.malformed(IP, "name-other")                        # again: nothing new
        s.malformed(IP, "cl-te")
        self.assertEqual(self.ask(s)[:2], ("throttle", 85.0))
        s.malformed(IP, "cl-cl")
        self.assertEqual(self.ask(s), ("block", 100.0, ["blocklist"]))

    def test_within_ten_minutes_of_the_first(self):
        for gap, action in ((600, "throttle"), (601, "pass")):
            s, c = shield()
            s.malformed(IP, "cl-te")
            c.t += gap
            s.malformed(IP, "cl-cl")
            self.assertEqual(self.ask(s)[0], action, gap)

    def test_a_kind_is_remembered_from_its_first_time(self):
        s, c = shield()
        s.malformed(IP, "cl-te")
        c.t += 400
        s.malformed(IP, "cl-te")
        c.t += 300
        s.malformed(IP, "cl-cl")                             # 700 s after the first cl-te: the only kind now, soft
        self.assertEqual(self.ask(s)[0], "pass")

    def test_with_hard_evidence_beside_it(self):
        s, _ = shield()
        s.check(IP, "GET", "/swagger.json", headers=BROWSER)
        s.observe(IP, "/swagger.json", 404)                  # 25
        s.observe(IP, "/swagger.json", 404)                  # 25
        s.malformed(IP, "te-value")
        self.assertEqual(self.ask(s)[:2], ("throttle", 70.0))

    def test_who_is_never_scored(self):
        now = datetime.fromtimestamp(T0, timezone.utc)
        agreed = Engagement("ACME-1", ["198.51.100.0/24"], now - timedelta(1), now + timedelta(1))
        s, _ = shield(allow_cidrs=["192.0.2.0/24"], exempt_paths=["/ingest"], engagements=[agreed])
        agent = "ARTEX-Assessment/1.0 (engagement=ACME-1)"
        for kind in FRAMING_KINDS:
            s.malformed("192.0.2.1", kind)                   # allowlisted
            s.malformed("198.51.100.1", kind, "POST", "/", agent)          # an engagement you agreed to
            s.malformed("203.0.113.1", kind, "POST", "/ingest/x")
        for ip in ("192.0.2.1", "198.51.100.1", "203.0.113.1"):
            self.assertEqual(self.ask(s, ip)[:2], ("pass", 0.0), ip)
        for kind in FRAMING_KINDS:                           # the same label from anywhere else
            s.malformed("203.0.113.2", kind, "POST", "/", agent)
        self.assertEqual(self.ask(s, "203.0.113.2")[0], "block")

    def test_a_blocked_client_adds_nothing(self):
        s, c = shield()
        s.check(IP, "GET", "/", headers={"User-Agent": "sqlmap/1.8"})
        for kind in FRAMING_KINDS:
            s.malformed(IP, kind)
        c.t += 3601
        self.assertEqual(self.ask(s)[:2], ("pass", 0.0))

    def test_ipv6_is_scored_by_its_64(self):
        s, _ = shield()
        for i, kind in enumerate(("cl-te", "cl-cl", "chunk")):
            s.malformed(f"2001:db8::{i + 1}", kind)
        self.assertEqual(self.ask(s, "2001:db8::9")[0], "block")

    def test_monitor_mode(self):
        s, _ = shield(mode="monitor")
        for kind in ("cl-te", "cl-cl", "chunk"):
            s.malformed(IP, kind)
        d = s.check(IP, "GET", "/", headers=BROWSER)
        self.assertEqual((d.action, d.stop), ("block", False))


class Making(unittest.TestCase):
    def test_a_kind_it_does_not_know(self):
        s, _ = shield()
        for bad in ("", "clte", "framing:cl-te", None):
            with self.assertRaises(ValueError):
                s.malformed(IP, bad)

    def test_no_one_client(self):
        s, _ = shield(trusted_proxies=["10.0.0.0/8"])
        for ip in ("10.0.0.1", "", "0.0.0.0"):               # your own proxy, or no address at all
            for kind in FRAMING_KINDS:
                s.malformed(ip, kind)
        self.assertEqual(s._tracks, {})

    def test_the_events(self):
        events = []
        s, _ = shield(on_event=events.append)
        for kind in ("cl-te", "cl-te", "name-tab", "cl-cl"):
            s.malformed(IP, kind, "POST", "/login", "ua")
        self.assertEqual([(e["action"], e["ip"], e["score"], e["hits"], e["method"], e["path"], e["ua"]) for e in events],
                         [("score", IP, 20.0, ["framing:cl-te"], "POST", "/login", "ua"),
                          ("score", IP, 80.0, ["framing:name-tab"], "POST", "/login", "ua"),
                          ("block", IP, 140.0, ["framing:cl-cl"], "POST", "/login", "ua")])


if __name__ == "__main__":
    unittest.main()
