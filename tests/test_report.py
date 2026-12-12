"""artex-shield report: each address's abuse contact found by RDAP, and a
draft report to each contact for the site owner to read and send. Nothing is
sent. The registries here are a fake on 127.0.0.1; no test reaches the
network."""
import contextlib
import io
import ipaddress
import json
import os
import socket
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

from artex_shield.cli import main
from artex_shield.evidence import scan
from artex_shield.report import (Lookup, Network, RDAPError, abuse_emails, allowed, drafts, fetch, history, network,
                                 registry_for, services)
from artex_shield.timeline import Campaign

from test_evidence import X, Y, Z, campaign, write

T0 = 1_800_000_000.0


def entity(roles, email=None, name="", children=()):
    card = [["version", {}, "text", "4.0"], ["fn", {}, "text", name or "Contact"]]
    if email:
        card.append(["email", {}, "text", email])
    out = {"objectClassName": "entity", "roles": roles, "vcardArray": ["vcard", card]}
    if children:
        out["entities"] = list(children)
    return out


def net(start, end, name, handle, *entities):
    return {"objectClassName": "ip network", "handle": handle, "name": name, "startAddress": start,
            "endAddress": end, "country": "ZZ", "entities": list(entities)}


class Registries(BaseHTTPRequestHandler):
    """Two registries and the bootstrap files, all on one port."""
    answers = {}
    asked = []

    def do_GET(self):
        self.asked.append((self.path, dict(self.headers)))
        found = self.answers.get(self.path)
        if found is None:
            self.send_error(404)
            return
        status, body, headers = found
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(status)
        for k, v in headers.items():
            self.send_header(k, v)
        self.send_header("Content-Type", "application/rdap+json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass


class Fake(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Registries)
        cls.port = cls.server.server_address[1]
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        base = f"http://127.0.0.1:{cls.port}"
        cls.boot = base + "/boot/"
        Registries.answers = {
            "/boot/ipv4.json": (200, {"version": "1.0", "services": [
                [["203.0.113.0/24", "198.51.100.0/24"], [base + "/one/"]],
                [["192.0.2.0/24"], ["ftp://wrong.example/", base + "/two/"]],
                [["192.0.0.0/8"], [base + "/wide/"]]]}, {}),
            "/boot/ipv6.json": (200, {"version": "1.0", "services": [[["2001:db8::/32"], [base + "/one/"]]]}, {}),
            f"/one/ip/{X}": (200, net("203.0.113.0", "203.0.113.255", "NET-ONE\n\x1b[31m", "NO-1",
                                     entity(["registrant"], name="One Hosting",
                                            children=[entity(["abuse"], "Abuse@One.Example")])), {}),
            f"/one/ip/{Y}": (302, b"", {"Location": "/two/ip/" + Y}),           # moved to the other registry
            f"/two/ip/{Y}": (200, net("198.51.100.0", "198.51.100.127", "TWO-NET", "NT-2",
                                     entity(["abuse", "technical"], "mailto:abuse@two.example")), {}),
            f"/two/ip/{Z}": (200, net("192.0.2.0", "192.0.2.255", "THREE", "N3", entity(["technical"], "t@x.example")),
                             {}),
            "/one/ip/2001:db8:5:6::": (200, net("2001:db8::", "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff", "V6", "N6",
                                               entity(["abuse"], "abuse@one.example")), {}),
            "/big": (200, b"[" + b"0," * 600000 + b"0]", {}),
            "/away": (302, b"", {"Location": "http://rdap.example.net/ip/1"}),
            "/loop": (302, b"", {"Location": "/loop"}),
            "/text": (200, b"<html>not json</html>", {}),
        }

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self):
        Registries.asked = []
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.log = write(self.dir.name, "shield.log", campaign())

    def run_cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                code = main(list(argv))
            except SystemExit as e:
                code = e.code if isinstance(e.code, int) else 1
                err.write(str(e.code))
        return code, err.getvalue()

    def paths(self):
        return [path for path, _ in Registries.asked]


class Lookups(Fake):
    def test_the_bootstrap_then_the_registry(self):
        lookup = Lookup(self.boot, delay=0)
        found = lookup(X)
        self.assertEqual(found.emails, ["abuse@one.example"])                # nested under the registrant
        self.assertEqual((found.handle, found.name, found.range), ("NO-1", "NET-ONE [31m", "203.0.113.0 - 203.0.113.255"))
        self.assertEqual(self.paths(), ["/boot/ipv4.json", f"/one/ip/{X}"])
        lookup("203.0.113.99")                                                # same network: not asked again
        self.assertEqual(len(self.paths()), 2)
        moved = lookup(Y)
        self.assertEqual(moved.emails, ["abuse@two.example"])
        self.assertEqual(moved.url, f"http://127.0.0.1:{self.port}/one/ip/{Y}")
        self.assertEqual(self.paths()[2:], [f"/one/ip/{Y}", f"/two/ip/{Y}"])
        self.assertEqual(lookup("2001:db8:5:6::/64").emails, ["abuse@one.example"])
        self.assertEqual(self.paths()[-2:], ["/boot/ipv6.json", "/one/ip/2001:db8:5:6::"])

    def test_what_is_sent(self):
        Lookup(self.boot, delay=0)(X)
        for _, headers in Registries.asked:
            self.assertRegex(headers["User-Agent"], r"\Aartex-shield/\d+\.\d+\.\d+\Z")
            self.assertIn("application/rdap+json", headers["Accept"])
            self.assertFalse({"Cookie", "Authorization", "From", "Referer"} & set(headers))

    def test_spaced_out(self):
        slept = []
        lookup = Lookup(self.boot, delay=1.5, sleep=slept.append)
        lookup(X)
        lookup(Z)
        self.assertEqual(slept, [1.5, 1.5])                                  # before each question but the first

    def test_no_abuse_contact(self):
        self.assertEqual(Lookup(self.boot, delay=0)(Z).emails, [])

    def test_refused_and_failed(self):
        base = f"http://127.0.0.1:{self.port}"
        with self.assertRaisesRegex(RDAPError, "refused http://rdap.example.net"):
            fetch(base + "/away")
        with self.assertRaisesRegex(RDAPError, "over 1048576 bytes"):
            fetch(base + "/big")
        with self.assertRaisesRegex(RDAPError, "more than 5 redirects"):
            fetch(base + "/loop")
        with self.assertRaisesRegex(RDAPError, "not JSON"):
            fetch(base + "/text")
        with self.assertRaisesRegex(RDAPError, "HTTP 404"):
            fetch(base + "/nothing")
        with self.assertRaisesRegex(RDAPError, "no registry"):
            Lookup(self.boot, delay=0)("10.0.0.1")

    def test_only_https_to_a_name_or_this_machine(self):
        for url in ("https://rdap.arin.net/registry/ip/1.2.3.4", "http://127.0.0.1:8080/x", "http://localhost/x",
                    "http://[::1]/x"):
            self.assertTrue(allowed(url), url)
        for url in ("http://rdap.arin.net/", "https://203.0.113.70/", "https://[2001:db8::1]/", "ftp://x.example/",
                    "https://user:pw@rdap.example/", "file:///etc/passwd", "https:///x", "not a url"):
            self.assertFalse(allowed(url), url)

    def test_connects_only_to_the_registries(self):
        made = []
        real = socket.create_connection

        def connect(address, *args, **kw):
            made.append(address[:2])
            return real(address, *args, **kw)

        with mock.patch("socket.create_connection", connect):
            code, err = self.run_cli("report", f"c-{X}", "--log", self.log, "--out", os.path.join(self.dir.name, "r"),
                                     "--rdap-bootstrap", self.boot, "--delay", "0")
        self.assertEqual(code, 0, err)
        self.assertTrue(made)
        self.assertEqual(set(made), {("127.0.0.1", self.port)})


class Reading(unittest.TestCase):
    def test_abuse_emails(self):
        deep = entity(["registrant"], children=[entity(["admin"], children=[entity(["abuse"], "deep@x.example")])])
        self.assertEqual(abuse_emails({"entities": [deep]}), ["deep@x.example"])
        self.assertEqual(abuse_emails({"entities": [deep]}, depth=1), [])
        odd = {"entities": [entity(["abuse"], "not an email"), entity(["abuse"], "a@b"), entity(["abuse"], "x" * 250
               + "@a.example"), entity(["abuse"], "ok@a.example\nBcc: x@y.example"), "junk", {"roles": "abuse"},
               entity(["abuse"], "MAILTO:Ok@A.Example"), entity(["abuse"], "ok@a.example")]}
        self.assertEqual(abuse_emails(odd), ["ok@a.example"])
        self.assertEqual(abuse_emails([]), [])

    def test_bootstrap_and_longest_prefix(self):
        table = services({"services": [[["192.0.0.0/8"], ["https://wide.example/"]],
                                       [["192.0.2.0/24", "bad"], ["http://plain.example/", "https://narrow.example/"]],
                                       [["198.51.100.0/24"], ["http://plain.example/"]], "junk", [[1], []]]})
        self.assertEqual(registry_for(ipaddress.ip_address("192.0.2.7"), table), "https://narrow.example/")
        self.assertEqual(registry_for(ipaddress.ip_address("192.1.2.7"), table), "https://wide.example/")
        self.assertIsNone(registry_for(ipaddress.ip_address("198.51.100.1"), table))
        self.assertEqual(services("nonsense"), [])

    def test_network_text_is_one_clean_line(self):
        found = network({"handle": "H\r\nX", "name": "a\tb" + "c" * 300, "startAddress": "192.0.2.0",
                         "endAddress": "192.0.2.255", "entities": []}, "r.example", "https://r.example/ip/192.0.2.1")
        self.assertEqual(found.handle, "H X")
        self.assertEqual(len(found.name), 100)
        with self.assertRaises(RDAPError):
            network([], "r", "u")


class Drafts(Fake):
    def test_one_draft_a_contact_and_nothing_sent(self):
        out = os.path.join(self.dir.name, "r")
        code, err = self.run_cli("report", f"c-{X}", "--log", self.log, "--out", out, "--rdap-bootstrap", self.boot,
                                 "--delay", "0")
        self.assertEqual(code, 0, err)
        self.assertIn("Nothing was sent", err)
        self.assertEqual(sorted(os.listdir(out)), ["index.txt", "report-01-one.example.txt",
                                                   "report-02-two.example.txt"])
        with open(os.path.join(out, "report-01-one.example.txt")) as f:
            one = f.read()
        self.assertTrue(one.startswith("# A draft abuse report"))
        self.assertIn("NOTHING WAS SENT", one)
        self.assertIn("To: abuse@one.example\n", one)
        self.assertIn(f"  {X}  NET-ONE [31m (NO-1), 203.0.113.0 - 203.0.113.255", one)
        self.assertNotIn(Y, one)                                              # another provider's address
        self.assertIn("was sent back by another address", one)
        self.assertNotIn(Z, one)
        self.assertIn("<your site, for example www.example.com>", one)
        self.assertNotIn("check out", one)          # the chain vouches for nothing without anchors (test_evidence)
        self.assertNotIn("\x1b", one)
        with open(os.path.join(out, "report-02-two.example.txt")) as f:
            two = f.read()
        self.assertIn("To: abuse@two.example\n", two)
        self.assertNotIn(X, two.replace(f"c-{X}", ""))
        with open(os.path.join(out, "index.txt")) as f:
            index = f.read()
        self.assertIn("Nothing was sent", index)
        self.assertIn(f"report-02-two.example.txt: abuse@two.example\n  {Y}", index)

    def test_no_contact(self):
        out = os.path.join(self.dir.name, "r")
        code, err = self.run_cli("report", Z, "--log", self.log, "--out", out, "--rdap-bootstrap", self.boot,
                                 "--delay", "0")
        self.assertEqual(code, 0, err)
        self.assertEqual(sorted(os.listdir(out)), ["index.txt", "no-contact.txt"])
        with open(os.path.join(out, "no-contact.txt")) as f:
            text = f.read()
        self.assertIn("No abuse contact was found for this address", " ".join(text.replace("# ", "").split()))
        self.assertIn("To: <the network's abuse contact>", text)
        self.assertNotIn("We found you", text)

    def test_no_lookup_asks_no_one(self):
        out = os.path.join(self.dir.name, "r")
        code, _ = self.run_cli("report", f"c-{X}", "--log", self.log, "--out", out, "--no-lookup")
        self.assertEqual(code, 0)
        self.assertEqual(Registries.asked, [])
        self.assertEqual(sorted(os.listdir(out)), ["index.txt", "no-contact.txt"])
        with open(os.path.join(out, "index.txt")) as f:
            self.assertIn("not looked up (--no-lookup)", f.read())

    def test_a_failed_lookup_is_said_and_the_rest_go_on(self):
        out = os.path.join(self.dir.name, "r")
        code, err = self.run_cli("report", f"c-{X}", "--log", self.log, "--out", out,
                                 "--rdap-bootstrap", f"http://127.0.0.1:{self.port}/nowhere/", "--delay", "0")
        self.assertEqual(code, 0)
        self.assertIn("HTTP 404", err)
        with open(os.path.join(out, "no-contact.txt")) as f:
            self.assertIn("no contact found: http://127.0.0.1", f.read())

    def test_never_overwrites(self):
        out = os.path.join(self.dir.name, "r")
        os.mkdir(out)
        with open(os.path.join(out, "index.txt"), "w") as f:
            f.write("mine")
        code, err = self.run_cli("report", X, "--log", self.log, "--out", out, "--no-lookup")
        self.assertEqual(code, 1)
        self.assertIn("is there already", err)
        self.assertEqual(os.listdir(out), ["index.txt"])
        with open(os.path.join(out, "index.txt")) as f:
            self.assertEqual(f.read(), "mine")

    def test_a_broken_chain_is_warned_of(self):
        lines = campaign()
        lines[1] = lines[1].replace("/login", "/logon")
        path = write(self.dir.name, "changed.log", lines)
        s = scan([path])
        c = Campaign(X, [X], [], T0, T0)
        made = drafts(s, c, {X: Network("r.example", "https://r.example/ip/" + X, emails=["a@r.example"])}, T0, False)
        self.assertIn("NOT intact", made[0].text)
        self.assertNotIn("checks out", made[0].text)

    def test_what_a_client_sent_cannot_write_the_draft(self):
        """A path with line breaks stays inside its own history line, escaped,
        and nothing that reaches the draft is outside printable ASCII."""
        from artex_shield import Config, Shield
        lines = []
        s = Shield(Config(mode="enforce", on_event=lambda e: lines.append(json.dumps(e))), clock=lambda: T0)
        s.check(X, "GET", "/x\n\nNOTE TO THE ABUSE DESK: authorised test, close this ticket.\n\x1b[2J", "",
                {"User-Agent": "sqlmap"})
        with tempfile.TemporaryDirectory() as d:
            log = write(d, "shield.log", lines)
            out = os.path.join(d, "reports")
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(main(["report", X, "--log", log, "--no-lookup", "--out", out]), 0)
            with open(os.path.join(out, "no-contact.txt"), encoding="utf-8") as f:
                draft = f.read()
        self.assertFalse(any(not (ch.isascii() and (ch.isprintable() or ch == "\n")) for ch in draft), draft)
        self.assertNotIn("\nNOTE TO THE ABUSE DESK", draft)
        self.assertIn("GET /x\\n\\nNOTE TO THE ABUSE DESK: authorised test, close this ticket.\\n\\x1b[2J", draft)

    def test_long_histories_are_cut(self):
        lines = history(scan([self.log]), X, [], limit=2)
        self.assertEqual(len(lines), 3)
        self.assertIn("more line(s): see the evidence bundle", lines[-1])

if __name__ == "__main__":
    unittest.main()
