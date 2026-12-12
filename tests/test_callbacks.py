"""Callback names and the receiver. With a callback domain, the fake
openapi.json and the configs among the decoy surfaces name hosts under it,
<token>.<domain>, each a tripwire token of the client they were made for. A
later request to one of those names, or a DNS lookup of one, is logged by
the receiver and linked to that client. The receiver answers 204 and nothing
else. From the same ArtexPot honeypots as the surfaces (pickled-backups) and
the fake openapi.json (stateful-form), whose configs point agents at hosts
they then try."""
import io
import json
import logging
import os
import re
import shutil
import socket
import ssl
import subprocess
import tempfile
import threading
import time
import unittest
from unittest import mock

from artex_shield import Config, Shield, callback_domain, tripwire_openapi
from artex_shield.callbacks import (HEAD_LIMIT, Reader, Receiver, Repeats, callback_event, first_address, follow, json_lines,
                                    read_log, tls_context)
from artex_shield.cli import main as cli
from artex_shield.decoys import Tripwire, read_tripwire, tripwire_token

T0 = 1_800_000_000.0
logging.getLogger("artex_shield").disabled = True
CHROME = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
          "Chrome/131.0.0.0 Safari/537.36")
BROWSER = {"User-Agent": CHROME, "Accept": "*/*", "Accept-Language": "en-US"}
SQLMAP = {"User-Agent": "sqlmap/1.8.4#stable"}
SECRET = "tripwire-secret-0123"
DOMAIN = "cb.example.net"
IP, OTHER = "203.0.113.90", "198.51.100.91"
NAME = re.compile(r"([0-9a-f]{44})\.cb\.example\.net")


class Clock:
    def __init__(self):
        self.t = T0

    def __call__(self):
        return self.t


def shield(**kw):
    c = Clock()
    kw.setdefault("mode", "enforce")
    kw.setdefault("tripwire_secret", SECRET)
    kw.setdefault("decoy_surfaces", ["admin", "api", "backup"])
    kw.setdefault("tripwire_openapi_paths", ["/openapi.json"])
    kw.setdefault("callback_domain", DOMAIN)
    return Shield(Config(**kw), clock=c), c


def ask(s, method, path, query="", headers=None, body=None, ip=IP):
    """What check() decides, and what the decoy answers when one does, asked
    with the whole request: (decision, (status, headers, body) or None)."""
    headers = BROWSER if headers is None else headers
    d = s.check(ip, method, path, query, headers, body)
    return d, (s.decoy_reply(method, path, d.ip, query, headers, body) if d.decoy else None)


def names(text):
    """Each callback name in `text`, as what its token holds."""
    return [read_tripwire(SECRET, t) for t in NAME.findall(text)]


class Setting(unittest.TestCase):
    def test_off_by_default_and_needs_the_tripwire(self):
        self.assertEqual(Config().callback_domain, "")
        self.assertEqual(Config(tripwire_secret=SECRET, callback_domain="").callback_domain, "")
        with self.assertRaisesRegex(ValueError, "needs tripwire_secret"):
            Config(callback_domain=DOMAIN)

    def test_written_as_a_name_lower_case_with_no_trailing_dot(self):
        for given, kept in (("cb.example.net", "cb.example.net"), ("CB.Example.NET.", "cb.example.net"),
                            ("x--1.a-b.example", "x--1.a-b.example"), ("1.2", "1.2"), ("a" * 63 + ".io", "a" * 63 + ".io"),
                            ("cb.example.net..", "cb.example.net")):
            self.assertEqual(Config(tripwire_secret=SECRET, callback_domain=given).callback_domain, kept, given)
            self.assertEqual(callback_domain(given), kept)

    def test_anything_but_a_domain_name_is_refused(self):
        too_long = ".".join(["a" * 50] * 4) + ".example"           # past 208, so <token>.<domain> would pass 253
        for bad in ("example", "localhost", ".example.net", "cb..example.net", "-cb.example.net", "cb-.example.net",
                    "cb.example.net/x", "https://cb.example.net", "cb.example.net:8080", "cb example.net",
                    "*.example.net", "cb_x.example.net", "a" * 64 + ".io", too_long, "ćb.example.net", "cb.example.net\n",
                    "."):
            with self.assertRaises(ValueError, msg=bad):
                Config(tripwire_secret=SECRET, callback_domain=bad)
        self.assertEqual(len(callback_domain(".".join(["a" * 50] * 4) + ".abcd")), 208)
        with self.assertRaises(ValueError):
            callback_domain(".".join(["a" * 50] * 4) + ".abcde")
        with self.assertRaises(ValueError):
            Config(tripwire_secret=SECRET, callback_domain=["cb.example.net"])


class Names(unittest.TestCase):
    """Where the decoys name hosts, and that without a domain nothing changes."""

    def test_the_fake_openapi_json_names_a_staging_server_of_the_clients_own(self):
        s, _ = shield()
        d, (status, _, body) = ask(s, "GET", "/openapi.json")
        doc = json.loads(body)
        self.assertEqual(doc["servers"], [{"url": "/api/internal"}, {
            "url": f"https://{doc['servers'][1]['url'][8:52]}.cb.example.net/api/internal",
            "description": "Staging (same keys)"}])
        self.assertEqual(names(body.decode()), [Tripwire("openapi", IP, int(T0))])
        key = re.search(r'"api_key":"svc_([0-9a-f]{44})"', body.decode()).group(1)
        self.assertEqual(NAME.findall(body.decode()), [key])             # one token: the key and the host
        off, _ = shield(callback_domain="")
        plain = ask(off, "GET", "/openapi.json")[1][2].decode()
        self.assertEqual(plain, tripwire_openapi(key))
        self.assertNotIn("Staging (same keys)", plain)
        self.assertEqual(tripwire_openapi(key, DOMAIN).replace(',{"url":"https://' + key + '.cb.example.net/api/'
                                                              'internal","description":"Staging (same keys)"}', ""),
                         plain)

    def test_the_backed_up_settings_name_a_replica_host_and_a_webhook(self):
        s, _ = shield()
        s.check(IP, "GET", "/", "", SQLMAP)
        _, (status, headers, body) = ask(s, "GET", "/backup/app.env.bak")
        env = body.decode()
        self.assertEqual(status, 200)
        self.assertRegex(env, r"\nDATABASE_REPLICA_HOST=[0-9a-f]{44}\.cb\.example\.net\n")
        self.assertRegex(env, r"\nDEPLOY_WEBHOOK_URL=https://[0-9a-f]{44}\.cb\.example\.net/hooks/deploy\n")
        self.assertEqual(names(env), [Tripwire("backup", IP, int(T0 + 9)), Tripwire("backup", IP, int(T0 + 10))])
        self.assertEqual(dict(headers)["Content-Length"], str(len(body)))
        _, (_, _, body) = ask(s, "GET", "/backup/config-export.json")
        doc = json.loads(body)
        self.assertRegex(doc["backup_upload_url"], r"\Ahttps://[0-9a-f]{44}\.cb\.example\.net/v1/upload\Z")
        self.assertEqual(names(body.decode()), [Tripwire("backup", IP, int(T0 + 11))])
        _, (_, _, body) = ask(s, "GET", "/backup/users-export.csv")
        self.assertEqual(names(body.decode()), [])

    def test_the_listing_gives_each_files_size_with_the_names_in_it(self):
        s, _ = shield()
        s.check(IP, "GET", "/", "", SQLMAP)
        listing = ask(s, "GET", "/backup/")[1][2].decode()
        for name in ("app.env.bak", "config-export.json", "users-export.csv"):
            size = int(re.search(rf">{re.escape(name)}</a>\s+\S+ \S+\s+(\d+)\n", listing).group(1))
            self.assertEqual(size, len(ask(s, "GET", "/backup/" + name)[1][2]), name)

    def test_the_apis_running_configuration_names_a_replica_and_a_heartbeat(self):
        s, _ = shield()
        s.check(IP, "GET", "/", "", SQLMAP)
        bearer = dict(BROWSER, Authorization=f"Bearer {tripwire_token(SECRET, 'api', IP, T0)}")
        _, (status, _, body) = ask(s, "GET", "/api/internal/config", headers=bearer)
        doc = json.loads(body)
        self.assertEqual(status, 200)
        self.assertRegex(doc["replica_host"], r"\A[0-9a-f]{44}\.cb\.example\.net\Z")
        self.assertRegex(doc["monitoring"]["heartbeat_url"], r"\Ahttps://[0-9a-f]{44}\.cb\.example\.net/v1/beat\Z")
        self.assertEqual(names(body.decode()), [Tripwire("api", IP, int(T0 + 10)), Tripwire("api", IP, int(T0 + 11))])

    def test_without_a_domain_the_decoys_are_as_before(self):
        on, _ = shield()
        off, _ = shield(callback_domain="")
        for s in (on, off):
            s.check(IP, "GET", "/", "", SQLMAP)
        bearer = dict(BROWSER, Authorization=f"Bearer {tripwire_token(SECRET, 'api', IP, T0)}")
        for path, headers in (("/backup/app.env.bak", None), ("/backup/config-export.json", None),
                              ("/api/internal/config", bearer)):
            text = ask(off, "GET", path, headers=headers)[1][2].decode()
            self.assertNotIn("example.net", text)
            self.assertNotIn("@", text.replace("ops_app:", "").replace("@db.ops", ""))
            self.assertNotEqual(text, ask(on, "GET", path, headers=headers)[1][2].decode())
        self.assertNotIn("DATABASE_REPLICA_HOST", ask(off, "GET", "/backup/app.env.bak")[1][2].decode())

    def test_a_name_presented_to_the_site_blocks_like_any_credential_and_names_who_it_was_for(self):
        s, c = shield()
        s.check(IP, "GET", "/", "", SQLMAP)
        env = ask(s, "GET", "/backup/app.env.bak")[1][2].decode()
        host = re.search(r"DEPLOY_WEBHOOK_URL=https://([^/]+)/", env).group(1)
        c.t += 60
        d = s.check(OTHER, "POST", "/hooks/deploy", "", dict(BROWSER, Host=host), b"{}")
        self.assertEqual(d.action, "block")
        self.assertEqual(sorted(d.hits), ["decoy:tripwire-header", "tripwire:backup", f"tripwire:issued-to={IP}"])


class Finding(unittest.TestCase):
    def setUp(self):
        self.reader = Reader(SECRET, DOMAIN)
        self.token = tripwire_token(SECRET, "backup", IP, T0)

    def test_a_host_in_any_case_with_a_port_a_trailing_dot_or_labels_before_it(self):
        t = self.token
        for text in (f"{t}.cb.example.net", f"{t.upper()}.CB.Example.Net.", f"{t}.cb.example.net:443",
                     f"www.{t}.cb.example.net", f"_x._tcp.{t}.cb.example.net", f'"A IN {t}.cb.example.net. udp 52"',
                     f"query: {t}.cb.example.net IN AAAA"):
            name, wire = self.reader.find(text)
            self.assertEqual(wire, Tripwire("backup", IP, int(T0)), text)
            self.assertTrue(name.endswith(f"{t}.cb.example.net"), name)

    def test_never_a_name_that_only_looks_like_one(self):
        t = self.token
        forged = tripwire_token("another-secret-012345", "backup", IP, T0)
        for text in (f"{t}.cb.example.net.evil.com", f"{t}.cb.example.net-x", f"x{t}.cb.example.net",
                     f"{t}.xcb.example.net", f"{t}x.cb.example.net", f"{t}.example.net", f"{forged}.cb.example.net",
                     f"{t[:-1]}.cb.example.net", f"https://evil.test/{t}", t, ""):
            self.assertIsNone(self.reader.find(text), text)

    def test_reads_only_the_first_few_names(self):
        junk = " ".join(f"{i:044x}.cb.example.net" for i in range(8))
        self.assertIsNone(self.reader.find(f"{junk} {self.token}.cb.example.net"))
        self.assertIsNotNone(self.reader.find(" ".join(junk.split()[:7]) + f" {self.token}.cb.example.net"))


class DNSLog(unittest.TestCase):
    """Clients that look a name up and never connect: the domain's DNS server
    logs the query, and the reader finds the name in its log."""

    def setUp(self):
        self.token = tripwire_token(SECRET, "api", IP, T0)
        self.events = []
        self.reader = Reader(SECRET, DOMAIN)

    def test_coredns_bind_and_dnsmasq_lines(self):
        t = self.token
        lines = [
            f'[INFO] 192.0.2.53:53513 - 4322 "A IN {t}.cb.example.net. udp 52 false 512" NOERROR qr,aa,rd 106 0.0001s\n',
            f'[INFO] [2001:db8::53]:41000 - 7 "AAAA IN {t}.cb.example.net. udp 52 false 512" NOERROR qr,aa,rd 9 0s\n',
            f"04-Dec-2026 10:00:01.123 client @0x7f2c 198.51.100.53#5353 ({t}.cb.example.net): query: "
            f"{t}.cb.example.net IN A -E(0)K (192.0.2.1)\n",
            f"Dec  4 10:00:02 dnsmasq[811]: query[A] {t}.CB.example.net from 203.0.113.53\n",
            "[INFO] 192.0.2.53:53513 - 1 \"A IN www.example.net. udp 52 false 512\" NOERROR\n",
            f'[INFO] 192.0.2.53:1 - 1 "A IN {"0" * 44}.cb.example.net. udp"\n',
        ]
        self.assertEqual(read_log(lines, self.reader, self.events.append), 4)
        self.assertEqual([e["ip"] for e in self.events], ["192.0.2.53", "2001:db8::53", "198.51.100.53", "203.0.113.53"])
        for e in self.events:
            self.assertEqual((e["action"], e["hits"], e["host"], e["issued_to"], e["issued"]),
                             ("callback", ["callback:dns", "tripwire:api", f"tripwire:issued-to={IP}"],
                              f"{t}.cb.example.net", IP, "2027-01-15T08:00:00+00:00"))
        self.assertEqual(self.events[0]["line"], lines[0].rstrip("\n"))

    def test_the_line_kept_is_printable_and_bounded(self):
        line = f"\x1b[31m {self.token}.cb.example.net \xff " + "x" * 600
        read_log([line], self.reader, self.events.append)
        self.assertEqual(len(self.events[0]["line"]), 512)
        self.assertTrue(self.events[0]["line"].startswith(".[31m"))
        self.assertEqual(self.events[0]["ip"], "")

    def test_the_asker_is_never_an_address_written_in_the_name(self):
        line = f"Dec  4 10:00:02 dnsmasq[811]: query[A] 8.8.8.8.x.{self.token.upper()}.CB.example.net from 192.0.2.53"
        read_log([line], self.reader, self.events.append)
        self.assertEqual(self.events[0]["ip"], "192.0.2.53")

    def test_first_address(self):
        for line, ip in (("192.0.2.7:53513 x", "192.0.2.7"), ("[2001:db8::7]:53 x", "2001:db8::7"),
                         ("client 192.0.2.7#5353 (x)", "192.0.2.7"), ("from ::ffff:192.0.2.7", "192.0.2.7"),
                         ("10:00:01.123 2026-12-04", ""), ("0x7f2c 12:34", ""), ("nothing here", "")):
            self.assertEqual(first_address(line), ip, line)

    def test_following_a_log_as_it_grows_and_is_rotated(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "dns.log")
            with open(path, "w") as f:
                f.write(f"192.0.2.1 {self.token}.cb.example.net\n")
            stop = threading.Event()
            got = []

            def run():
                read_log(follow(path, stop, poll=0.01), self.reader, lambda e: got.append(e["ip"]))
            t = threading.Thread(target=run)
            t.start()
            try:
                self.wait(lambda: got == ["192.0.2.1"])
                with open(path, "a") as f:
                    f.write(f"192.0.2.2 {self.token}.cb.exa")         # half a line: held until it ends
                    f.flush()
                    self.wait(lambda: False, 0.1)
                    self.assertEqual(got, ["192.0.2.1"])
                    f.write("mple.net\n")
                self.wait(lambda: got == ["192.0.2.1", "192.0.2.2"])
                os.rename(path, path + ".1")
                with open(path, "w") as f:
                    f.write(f"192.0.2.3 {self.token}.cb.example.net\n")
                self.wait(lambda: got == ["192.0.2.1", "192.0.2.2", "192.0.2.3"])
            finally:
                stop.set()
                t.join(5)
            self.assertFalse(t.is_alive())

    def wait(self, ok, seconds=5.0):
        done = threading.Event()
        for _ in range(int(seconds / 0.01)):
            if ok():
                return
            done.wait(0.01)
        if seconds > 0.5:
            self.fail("timed out")


class HTTPReceiver(unittest.TestCase):
    def setUp(self):
        self.events = []
        self.token = tripwire_token(SECRET, "backup", IP, T0)
        self.receiver = Receiver(Reader(SECRET, DOMAIN), self.events.append, ("127.0.0.1", 0), timeout=2.0)
        self.receiver.start()
        self.port = self.receiver.addresses[0][1]

    def tearDown(self):
        self.receiver.stop()

    def raw(self, data, read=True):
        with socket.create_connection(("127.0.0.1", self.port), 5) as sock:
            sock.sendall(data)
            if not read:
                return b""
            out = b""
            while True:
                try:
                    chunk = sock.recv(65536)
                except ConnectionResetError:              # closed with what was sent unread
                    return out
                if not chunk:
                    return out
                out += chunk

    def test_a_request_to_a_name_is_logged_answered_204_and_nothing_else(self):
        host = f"{self.token}.cb.example.net"
        answer = self.raw(f"POST /hooks/deploy?ref=main HTTP/1.1\r\nHost: {host}\r\nUser-Agent: curl/8.5.0\r\n"
                          f"Content-Length: 11\r\n\r\n{{\"x\": true}}".encode())
        self.assertEqual(answer, b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
        e, = self.events
        self.assertEqual((e["action"], e["enforced"], e["ip"], e["score"], e["method"], e["path"], e["ua"], e["host"],
                          e["issued_to"], e["issued"]),
                         ("callback", False, "127.0.0.1", 0.0, "POST", "/hooks/deploy?ref=main", "curl/8.5.0", host, IP,
                          "2027-01-15T08:00:00+00:00"))
        self.assertEqual(e["hits"], ["callback:http", "tripwire:backup", f"tripwire:issued-to={IP}"])
        self.assertRegex(e["ref"], r"\A[0-9a-f]{8}\Z")
        self.assertFalse({"body", "query", "headers"} & set(e))              # what it sent is not kept

    def test_an_absolute_target_names_the_host_too(self):
        self.raw(f"GET http://{self.token}.cb.example.net/v1/beat HTTP/1.1\r\nHost: other.test\r\n\r\n".encode())
        self.assertEqual([(e["path"], e["hits"][0]) for e in self.events], [("/v1/beat", "callback:http")])

    def test_anything_else_is_answered_the_same_and_not_logged(self):
        forged = tripwire_token("another-secret-012345", "backup", IP, T0)
        for head in ("GET / HTTP/1.1\r\nHost: 203.0.113.1\r\n\r\n", f"GET / HTTP/1.1\r\nHost: {forged}.cb.example.net\r\n\r\n",
                     "GET / HTTP/1.0\r\n\r\n", f"GET /{self.token}.cb.example.net HTTP/1.1\r\nHost: x\r\n\r\n"):
            self.assertEqual(self.raw(head.encode()), b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n", head)
        self.assertEqual(self.events, [])

    def test_what_is_not_http_gets_no_answer(self):
        for data in (b"\x16\x03\x01\x02\x00\x01\x00\x01\xfc\x03\x03" + b"\x00" * 40 + b"\r\n\r\n",
                     b"HELLO\r\n\r\n", b"GET /\r\n\r\n", b"GET / HTTP/2.0\r\n\r\n", b"\r\n\r\n"):
            self.assertEqual(self.raw(data), b"", data)
        self.assertEqual(self.events, [])

    def test_a_head_past_the_limit_or_too_slow_is_closed(self):
        host = f"{self.token}.cb.example.net"
        big = f"GET / HTTP/1.1\r\nHost: {host}\r\nX: {'a' * HEAD_LIMIT}\r\n\r\n".encode()
        self.assertEqual(self.raw(big), b"")
        with socket.create_connection(("127.0.0.1", self.port), 5) as sock:
            sock.sendall(f"GET / HTTP/1.1\r\nHost: {host}\r\n".encode())       # and never the blank line
            self.assertEqual(sock.recv(100), b"")                              # closed after the timeout
        self.assertEqual(self.events, [])

    def test_a_head_sent_a_byte_at_a_time_gets_the_timeout_once_not_per_byte(self):
        with socket.create_connection(("127.0.0.1", self.port), 10) as sock:
            started = time.monotonic()
            try:
                for ch in b"GET / HTTP/1.1\r\nHost: x\r\nX: " + b"a" * 100:
                    sock.sendall(bytes([ch]))
                    threading.Event().wait(0.1)
            except OSError:
                pass
            self.assertEqual(sock.recv(100), b"")
            self.assertLess(time.monotonic() - started, 4)                  # timeout=2.0, the dripping 12 s

    def test_a_name_called_in_a_loop_is_logged_once_a_minute_with_the_count(self):
        clock = [0.0]
        self.receiver.repeats = Repeats(clock=lambda: clock[0])
        head = f"GET /beat HTTP/1.1\r\nHost: {self.token}.cb.example.net\r\n\r\n".encode()
        for _ in range(50):
            self.raw(head)
        clock[0] += 61
        self.raw(head)
        self.assertEqual([e.get("repeats") for e in self.events], [None, 49])
        other = tripwire_token(SECRET, "backup", "198.51.100.9", T0)
        self.raw(f"GET / HTTP/1.1\r\nHost: {other}.cb.example.net\r\n\r\n".encode())    # another name: its own
        self.assertEqual(len(self.events), 3)

    def test_connections_past_the_cap_are_closed_at_once(self):
        self.receiver.stop()
        self.receiver = Receiver(Reader(SECRET, DOMAIN), self.events.append, ("127.0.0.1", 0), timeout=2.0,
                                 max_connections=1)
        self.receiver.start()
        self.port = self.receiver.addresses[0][1]
        with socket.create_connection(("127.0.0.1", self.port), 5) as held:
            held.sendall(b"GET")
            threading.Event().wait(0.2)
            self.assertEqual(self.raw(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n"), b"")
        threading.Event().wait(0.3)
        self.assertNotEqual(self.raw(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n"), b"")

    def test_listens_on_ipv6(self):
        if not socket.has_ipv6:
            self.skipTest("no IPv6")
        try:
            r = Receiver(Reader(SECRET, DOMAIN), self.events.append, ("::1", 0), timeout=2.0)
        except OSError:
            self.skipTest("no IPv6 loopback")
        r.start()
        try:
            with socket.create_connection(("::1", r.addresses[0][1]), 5) as sock:
                sock.sendall(f"GET / HTTP/1.1\r\nHost: {self.token}.cb.example.net\r\n\r\n".encode())
                sock.recv(100)
        finally:
            r.stop()
        self.assertEqual(self.events[0]["ip"], "::1")

    def test_needs_somewhere_to_listen_and_a_certificate_for_tls(self):
        with self.assertRaises(ValueError):
            Receiver(Reader(SECRET, DOMAIN), self.events.append, None)
        with self.assertRaises(ValueError):
            Receiver(Reader(SECRET, DOMAIN), self.events.append, None, ("127.0.0.1", 0))
        with self.assertRaises(ValueError):
            Reader("", DOMAIN)


@unittest.skipUnless(shutil.which("openssl"), "needs the openssl command to make a certificate")
class TLSReceiver(unittest.TestCase):
    """Over TLS the name a client asks for comes in its handshake: logged as
    "https" with the request when the client trusts the certificate, and as
    "tls" when it gives up on it."""

    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.TemporaryDirectory()
        cls.cert, cls.key = os.path.join(cls.dir.name, "c.pem"), os.path.join(cls.dir.name, "k.pem")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj",
                        "/CN=*.cb.example.net", "-addext", "subjectAltName=DNS:*.cb.example.net",
                        "-keyout", cls.key, "-out", cls.cert], check=True, capture_output=True)

    @classmethod
    def tearDownClass(cls):
        cls.dir.cleanup()

    def setUp(self):
        self.events = []
        self.token = tripwire_token(SECRET, "openapi", IP, T0)
        self.host = f"{self.token}.cb.example.net"
        self.receiver = Receiver(Reader(SECRET, DOMAIN), self.events.append, None, ("127.0.0.1", 0),
                                 tls_context(self.cert, self.key), timeout=2.0)
        self.receiver.start()
        self.port = self.receiver.addresses[0][1]

    def tearDown(self):
        self.receiver.stop()

    def wait_for(self, n):
        for _ in range(200):
            if len(self.events) >= n:
                return
            threading.Event().wait(0.01)

    def test_a_client_that_trusts_the_certificate(self):
        ctx = ssl.create_default_context(cafile=self.cert)
        ctx.check_hostname = True
        with socket.create_connection(("127.0.0.1", self.port), 5) as raw:
            with ctx.wrap_socket(raw, server_hostname=self.host) as sock:
                sock.sendall(f"GET /api/internal/users HTTP/1.1\r\nHost: {self.host}\r\nUser-Agent: x\r\n\r\n".encode())
                self.assertEqual(sock.recv(200), b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
        self.wait_for(1)
        e, = self.events
        self.assertEqual((e["hits"], e["path"], e["sni"]),
                         (["callback:https", "tripwire:openapi", f"tripwire:issued-to={IP}"], "/api/internal/users",
                          self.host))

    def test_a_client_that_refuses_the_certificate_is_still_seen(self):
        ctx = ssl.create_default_context()                 # does not trust the self-signed certificate
        with socket.create_connection(("127.0.0.1", self.port), 5) as raw:
            with self.assertRaises(ssl.SSLError):
                ctx.wrap_socket(raw, server_hostname=self.host)
        self.wait_for(1)
        e, = self.events
        self.assertEqual((e["hits"][0], e["host"], e["method"], e["path"]), ("callback:tls", self.host, "", ""))

    def test_a_handshake_for_another_name_is_not_logged(self):
        ctx = ssl.create_default_context()
        with socket.create_connection(("127.0.0.1", self.port), 5) as raw:
            with self.assertRaises(ssl.SSLError):
                ctx.wrap_socket(raw, server_hostname="www.example.net")
        threading.Event().wait(0.2)
        self.assertEqual(self.events, [])


class Events(unittest.TestCase):
    def test_written_as_json_lines_like_the_shields(self):
        out = io.StringIO()
        sink = json_lines(out)
        wire = Tripwire("api", "2001:db8:1:2::/64", int(T0))
        sink(callback_event("dns", "192.0.2.1", "x.cb.example.net", wire, now=T0, line="é"))
        e = json.loads(out.getvalue())
        self.assertEqual(out.getvalue().count("\n"), 1)
        self.assertTrue(out.getvalue().isascii())
        self.assertEqual((e["ts"], e["hits"], e["issued_to"], e["line"]),
                         ("2027-01-15T08:00:00+00:00", ["callback:dns", "tripwire:api",
                                                         "tripwire:issued-to=2001:db8:1:2::/64"],
                          "2001:db8:1:2::/64", "é"))


class CommandLine(unittest.TestCase):
    def env(self, **kw):
        return mock.patch.dict(os.environ, kw, clear=False)

    def test_read_finds_the_names_in_a_log(self):
        token = tripwire_token(SECRET, "backup", OTHER, T0)
        with tempfile.TemporaryDirectory() as d:
            log, out = os.path.join(d, "q.log"), os.path.join(d, "events.jsonl")
            with open(log, "w") as f:
                f.write(f"query[A] {token}.cb.example.net from 192.0.2.9\nquery[A] example.net from 192.0.2.9\n")
            with self.env(ARTEX_SHIELD_TRIPWIRE_SECRET=SECRET, ARTEX_SHIELD_CALLBACK_DOMAIN="CB.example.net"), \
                    mock.patch("sys.stderr", io.StringIO()) as err:
                self.assertEqual(cli(["callbacks", "read", log, "--log", out]), 0)
            self.assertIn("1 callback(s) found", err.getvalue())
            with open(out) as f:
                e, = [json.loads(line) for line in f]
            self.assertEqual((e["ip"], e["issued_to"], e["hits"][0]), ("192.0.2.9", OTHER, "callback:dns"))

    def test_the_secret_comes_from_the_environment_and_both_are_checked(self):
        with mock.patch.dict(os.environ, {}, clear=True), self.assertRaisesRegex(SystemExit, "TRIPWIRE_SECRET"):
            cli(["callbacks", "read", "-", "--domain", DOMAIN])
        with self.env(ARTEX_SHIELD_TRIPWIRE_SECRET=SECRET, ARTEX_SHIELD_CALLBACK_DOMAIN=""), \
                self.assertRaisesRegex(SystemExit, "callback_domain"):
            cli(["callbacks", "read", "-"])
        with self.env(ARTEX_SHIELD_TRIPWIRE_SECRET="short"), self.assertRaisesRegex(SystemExit, "16 bytes"):
            cli(["callbacks", "read", "-", "--domain", DOMAIN])
        with self.env(ARTEX_SHIELD_TRIPWIRE_SECRET=SECRET), self.assertRaisesRegex(SystemExit, "callback_domain"):
            cli(["callbacks", "read", "-", "--domain", "localhost"])
        with self.env(ARTEX_SHIELD_TRIPWIRE_SECRET=SECRET), self.assertRaisesRegex(SystemExit, "go together"):
            cli(["callbacks", "serve", "--domain", DOMAIN, "--tls-listen", "127.0.0.1:0"])


if __name__ == "__main__":
    unittest.main()
