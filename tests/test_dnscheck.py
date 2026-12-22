"""`artex-shield dns-check`: subdomains whose CNAME points at a service no one
has claimed, which ARTEX's bbot-recon skill goes looking for (its takeover
pass, baddns). A fake resolver, a fake service and a fake certificate
transparency search, all on 127.0.0.1."""
import contextlib
import errno
import http.server
import io
import json
import os
import socket
import socketserver
import struct
import tempfile
import threading
import unittest

from artex_shield import cli, dnscheck

# name -> ("CNAME", target) | ("A", address) | ("SERVFAIL",); anything else does not exist
ZONE = {
    "example.com": ("A", "127.0.0.1"),
    "www.example.com": ("A", "127.0.0.1"),
    "old.example.com": ("CNAME", "old-app.azurewebsites.net"),
    "gone.example.com": ("CNAME", "thing.example.net"),
    "docs.example.com": ("CNAME", "example-org.github.io"),
    "example-org.github.io": ("A", "127.0.0.1"),
    "blog.example.com": ("CNAME", "example-blog.github.io"),
    "example-blog.github.io": ("A", "127.0.0.1"),
    "shop.example.com": ("CNAME", "edge.example.net"),
    "edge.example.net": ("CNAME", "shops.myshopify.com"),
    "shops.myshopify.com": ("A", "127.0.0.1"),
    "broken.example.com": ("SERVFAIL",),
}
PAGES = {
    "docs.example.com": "<h1>404</h1><p>There isn't a GitHub Pages site here.</p>",
    "blog.example.com": "<h1>Our blog</h1>",
    "shop.example.com": "<p>Sorry, this shop is currently unavailable.</p>",
}


def _name(name):
    return b"".join(bytes([len(l)]) + l.encode() for l in name.split(".")) + b"\0"


def answer(query, truncate=False):
    """A recursive resolver's answer from ZONE: the CNAME chain, then the address or NXDOMAIN."""
    qid, _, _, _, _, _ = struct.unpack("!HHHHHH", query[:12])
    at, labels = 12, []
    while query[at]:
        labels.append(query[at + 1:at + 1 + query[at]].decode())
        at += 1 + query[at]
    qtype = struct.unpack("!H", query[at + 1:at + 3])[0]
    question = query[12:at + 5]
    name, records, rcode = ".".join(labels).lower(), [], 0
    for _ in range(10):
        entry = ZONE.get(name)
        if entry is None:
            rcode = 3
            break
        if entry[0] == "SERVFAIL":
            rcode = 2
            break
        if entry[0] == "CNAME":
            records.append(_name(name) + struct.pack("!HHIH", 5, 1, 60, len(_name(entry[1]))) + _name(entry[1]))
            name = entry[1]
            continue
        if qtype == 1:
            records.append(_name(name) + struct.pack("!HHIH", 1, 1, 60, 4) + socket.inet_aton(entry[1]))
        break
    flags = 0x8180 | rcode | (0x0200 if truncate else 0)
    head = struct.pack("!HHHHHH", qid, flags, 1, 0 if truncate else len(records), 0, 0)
    return head + question + (b"" if truncate else b"".join(records))


class FakeResolver:
    def __init__(self, truncate=False):
        self.asked = []
        while True:                                 # a port free for UDP may be another test's connection over TCP
            self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self.udp.bind(("127.0.0.1", 0))
            self.port = self.udp.getsockname()[1]
            self.tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                self.tcp.bind(("127.0.0.1", self.port))
                break
            except OSError as e:
                self.udp.close()
                self.tcp.close()
                if e.errno != errno.EADDRINUSE:
                    raise
        self.tcp.listen(8)
        self.truncate = truncate
        self.stop = False
        self.threads = [threading.Thread(target=self._udp, daemon=True),
                        threading.Thread(target=self._tcp, daemon=True)]
        for t in self.threads:
            t.start()

    def _note(self, query):
        at, labels = 12, []
        while query[at]:
            labels.append(query[at + 1:at + 1 + query[at]].decode())
            at += 1 + query[at]
        self.asked.append(".".join(labels).lower())

    def _udp(self):
        while not self.stop:
            try:
                query, peer = self.udp.recvfrom(512)
            except OSError:
                return
            self._note(query)
            self.udp.sendto(answer(query, self.truncate), peer)

    def _tcp(self):
        while not self.stop:
            try:
                conn, _ = self.tcp.accept()
            except OSError:
                return
            with conn:
                size = struct.unpack("!H", conn.recv(2))[0]
                query = b""
                while len(query) < size:
                    query += conn.recv(size - len(query))
                reply = answer(query)
                conn.sendall(struct.pack("!H", len(reply)) + reply)

    def close(self):
        self.stop = True
        self.udp.close()
        self.tcp.close()


class Site(http.server.BaseHTTPRequestHandler):
    seen = []

    def do_GET(self):
        host = self.headers.get("Host", "")
        Site.seen.append((host, self.path))
        if self.path.startswith("/ct"):                          # the fake certificate transparency search
            body = json.dumps([{"name_value": "www.example.com\n*.example.com"},
                               {"name_value": "old.example.com"}, {"name_value": "docs.example.com\nother.org"},
                               {"name_value": "not a name"}, {"id": 7}]).encode()
        else:
            body = PAGES.get(host, "<p>hello</p>").encode()
        self.send_response(404 if host in ("docs.example.com", "shop.example.com") else 200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


class DNSCheck(unittest.TestCase):
    NAMES = ["example.com", "www.example.com", "old.example.com", "gone.example.com", "docs.example.com",
             "blog.example.com", "shop.example.com", "nothing.example.com", "broken.example.com"]

    def setUp(self):
        self.dns = FakeResolver()
        self.addCleanup(self.dns.close)
        self.http = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Site)
        self.http.daemon_threads = True
        threading.Thread(target=self.http.serve_forever, daemon=True).start()
        self.addCleanup(self.http.server_close)
        self.addCleanup(self.http.shutdown)
        Site.seen = []

    def resolver(self, **kw):
        return dnscheck.Resolver(("127.0.0.1", self.dns.port), timeout=2.0, **kw)

    def findings(self, http=True):
        found = dnscheck.check(self.NAMES, self.resolver(), http=http, http_port=self.http.server_address[1])
        return {f.name: f for f in found}

    def test_each_kind_of_name(self):
        f = self.findings()
        self.assertEqual({n: x.status for n, x in f.items()}, {
            "example.com": "ok", "www.example.com": "ok", "old.example.com": "dangling",
            "gone.example.com": "dangling", "docs.example.com": "unclaimed", "blog.example.com": "ok",
            "shop.example.com": "unclaimed", "nothing.example.com": "no-record", "broken.example.com": "error"})
        self.assertEqual((f["old.example.com"].service, f["old.example.com"].chain),
                         ("Azure", ["old-app.azurewebsites.net"]))
        self.assertIn("lets anyone create a resource with that name", f["old.example.com"].detail)
        self.assertEqual(f["gone.example.com"].service, "")
        self.assertIn("if anyone can register thing.example.net", f["gone.example.com"].detail)
        self.assertEqual(f["docs.example.com"].service, "GitHub Pages")
        self.assertEqual(f["shop.example.com"].chain, ["edge.example.net", "shops.myshopify.com"])
        self.assertEqual(f["shop.example.com"].service, "Shopify")
        self.assertEqual((f["blog.example.com"].service, f["blog.example.com"].flagged), ("GitHub Pages", False))
        self.assertEqual(f["www.example.com"].addresses, ["127.0.0.1"])
        self.assertEqual([n for n, x in f.items() if x.flagged],
                         ["old.example.com", "gone.example.com", "docs.example.com", "shop.example.com"])

    def test_one_get_to_each_name_known_by_its_page_and_nothing_else(self):
        self.findings()
        self.assertEqual(sorted(Site.seen), [("blog.example.com", "/"), ("docs.example.com", "/"),
                                             ("shop.example.com", "/")])

    def test_dns_only(self):
        f = self.findings(http=False)
        self.assertEqual(Site.seen, [])
        self.assertEqual((f["docs.example.com"].status, f["old.example.com"].status), ("ok", "dangling"))

    def test_it_asks_about_the_names_given_and_what_they_point_at_only(self):
        self.findings()
        allowed = set(self.NAMES) | {"example-blog.github.io", "example-org.github.io", "shops.myshopify.com"}
        self.assertLessEqual(set(self.dns.asked), allowed)

    def test_a_cut_answer_is_asked_again_over_tcp(self):
        self.dns.truncate = True
        f = dnscheck.look_up(self.resolver(), "old.example.com")
        self.assertEqual((f.status, f.chain), ("dangling", ["old-app.azurewebsites.net"]))

    def test_no_answer_is_an_error_not_a_finding(self):
        silent = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        silent.bind(("127.0.0.1", 0))
        self.addCleanup(silent.close)
        f = dnscheck.look_up(dnscheck.Resolver(silent.getsockname(), timeout=0.2, tries=1), "www.example.com")
        self.assertEqual((f.status, f.flagged), ("error", False))

    def test_names(self):
        keep, out = dnscheck.read_names(["www.example.com", "  # a comment", "*.api.example.com  # wildcard",
                                         "WWW.Example.COM.", "example.org", "evil-example.com", "not a name", ""],
                                        "example.com")
        self.assertEqual(keep, ["www.example.com", "api.example.com", "www.example.com"])
        self.assertEqual(out, ["example.org", "evil-example.com", "not a name"])
        for bad in ("", "com", "-a.example.com", "a..b", "a" * 64 + ".com", "http://example.com"):
            with self.assertRaises(ValueError, msg=bad):
                dnscheck.hostname(bad)
        self.assertEqual(dnscheck.resolver_address("192.0.2.53"), ("192.0.2.53", 53))
        self.assertEqual(dnscheck.resolver_address("192.0.2.53:5353"), ("192.0.2.53", 5353))
        self.assertEqual(dnscheck.resolver_address("[2001:db8::53]:5353"), ("2001:db8::53", 5353))
        self.assertEqual(dnscheck.resolver_address("2001:db8::53"), ("2001:db8::53", 53))
        for bad in ("ns.example.com", "192.0.2.53:0", "192.0.2.53:x"):
            with self.assertRaises(ValueError, msg=bad):
                dnscheck.resolver_address(bad)

    def test_certificate_transparency(self):
        url = f"http://127.0.0.1:{self.http.server_address[1]}/ct?q={{domain}}"
        self.assertEqual(dnscheck.ct_names("example.com", url),
                         ["docs.example.com", "example.com", "old.example.com", "www.example.com"])
        self.assertEqual(Site.seen, [(f"127.0.0.1:{self.http.server_address[1]}", "/ct?q=example.com")])

    def test_the_services(self):
        for target, name in (("bucket.s3.amazonaws.com", "AWS S3"), ("b.s3-website-us-east-1.amazonaws.com", "AWS S3"),
                             ("b.s3.eu-west-1.amazonaws.com", "AWS S3"), ("x.herokudns.com", "Heroku"),
                             ("app.cloudapp.azure.com", "Azure"), ("env.eu-west-1.elasticbeanstalk.com",
                                                                   "AWS Elastic Beanstalk"),
                             ("proxy-ssl.webflow.com", "Webflow")):
            self.assertEqual(dnscheck.service_of([target]).name, name, target)
        for target in ("github.io.example.com", "notgithub.io", "amazonaws.com", "ec2.amazonaws.com"):
            self.assertIsNone(dnscheck.service_of([target]), target)

    def test_the_command(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "names.txt")
            with open(path, "w") as f:
                f.write("gone.example.com\nexample.org\nnothing.example.com\n")
            argv = ["dns-check", "example.com", "--names", path, "--ct", "--no-http", "--resolver",
                    f"127.0.0.1:{self.dns.port}", "--ct-url", f"http://127.0.0.1:{self.http.server_address[1]}/ct"]
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                self.assertEqual(cli.main(argv), 1)
            lines = out.getvalue().splitlines()
            self.assertEqual([l.split()[:2] for l in lines if l and not l.startswith("checked")],
                             [["DANGLING", "gone.example.com"], ["DANGLING", "old.example.com"]])
            self.assertIn("checked 6 name(s) under example.com: 2 to fix", out.getvalue())
            self.assertIn("left out 1 name(s) not under example.com, such as example.org", err.getvalue())
            out = io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(cli.main(argv + ["--json", "--all"]), 1)
            rows = [json.loads(l) for l in out.getvalue().splitlines()]
            self.assertEqual(len(rows), 6)
            self.assertEqual({r["name"]: r["flagged"] for r in rows}["old.example.com"], True)
            with open(path, "w") as f:
                f.write("www.example.com\n")
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(cli.main(argv[:4] + argv[6:-2]), 0)            # nothing to fix
            for bad in (["dns-check", "example.com", "--resolver", "127.0.0.1"],              # no names
                        ["dns-check", "not a domain", "--ct", "--resolver", "127.0.0.1"],
                        ["dns-check", "example.com", "--ct", "--resolver", "ns.example.com"]):
                with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
                    cli.main(bad)


if __name__ == "__main__":
    unittest.main()
