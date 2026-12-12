"""artex-shield timeline: each client's history and the campaigns that link
clients, read back from the event logs every port writes."""
import contextlib
import gzip
import io
import json
import logging
import os
import sys
import tempfile
import unittest

from artex_shield import Config, Shield
from artex_shield.callbacks import callback_event
from artex_shield.cli import main
from artex_shield.decoys import read_tripwire, tripwire_token
from artex_shield.timeline import Log, client_key, event_in, read_logs, render_client, shown

T0 = 1_800_000_000.0
logging.getLogger("artex_shield").disabled = True
CHROME = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
          "Chrome/131.0.0.0 Safari/537.36")
BROWSER = {"User-Agent": CHROME, "Accept": "*/*", "Accept-Language": "en-US"}
SECRET = "tripwire-secret-0123"
X, Y, Z = "203.0.113.80", "198.51.100.81", "192.0.2.82"


class Clock:
    def __init__(self):
        self.t = T0

    def __call__(self):
        return self.t


def shield(**kw):
    c, lines = Clock(), []
    kw.setdefault("mode", "enforce")
    kw.setdefault("tripwire_secret", SECRET)
    kw.setdefault("campaign_window", 86400.0)
    kw.setdefault("on_event", lambda e: lines.append("WARNING:artex_shield:" + json.dumps(e)))
    return Shield(Config(**kw), clock=c), c, lines


def present(s, ip, tok, path="/login"):
    return s.check(ip, "GET", path, "", dict(BROWSER, **{"X-State": tok}))


def callback(via, ip, issued_to, when, place="openapi"):
    wire = read_tripwire(SECRET, tripwire_token(SECRET, place, issued_to, when))
    return json.dumps(callback_event(via, ip, "x.cb.example.com", wire, "GET" if via != "dns" else "", "/",
                                     now=when + 60))


def log_of(lines):
    log = Log()
    log.read(lines)
    return log


def run(*argv, stdin=""):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        old = sys.stdin
        sys.stdin = io.StringIO(stdin)
        try:
            code = main(list(argv))
        finally:
            sys.stdin = old
    return code, out.getvalue(), err.getvalue()


class Reading(unittest.TestCase):
    EVENT = {"ts": "2027-01-15T08:00:00+00:00", "action": "block", "enforced": True, "ip": X, "score": 100,
             "hits": ["ua:sqlmap"], "method": "GET", "path": "/", "ua": "sqlmap", "ref": "0123abcd"}

    def test_whatever_the_logger_puts_around_it(self):
        text = json.dumps(self.EVENT)
        for line in ("WARNING:artex_shield:" + text,                               # Python's logging
                     "[15-Jan-2027 08:00:00 UTC] artex-shield: " + text,           # PHP's error_log
                     "2027/01/15 08:00:00 [warn] 7#7: *3 [lua] core.lua:519: artex-shield: " + text
                     + ', client: 203.0.113.80, server: _, request: "GET / HTTP/1.1"',     # nginx's error log
                     "{level} " + text,
                     text):
            self.assertEqual(event_in(line), self.EVENT, line)
        reordered = json.dumps(dict(reversed(list(self.EVENT.items()))))           # cjson keeps no order
        self.assertEqual(event_in(reordered), self.EVENT)

    def test_an_event_a_client_wrote_into_a_line_is_passed_over(self):
        """JSON standing where no logger puts the message: inside a request
        line nginx quotes, a path in an access log, text after it."""
        text = json.dumps(self.EVENT, separators=(",", ":"))
        for line in ('127.0.0.1 127.0.0.1 GET /' + text + ' -> 200 [pass] 2.9 ms',
                     '2027/01/15 08:00:00 [error] 7#7: *3 open() "/var/www/' + text + '" failed (2: No such file or '
                     'directory), client: 203.0.113.80, server: _, request: "GET /' + text + ' HTTP/1.1"',
                     "x" + text, "WARNING:artex_shield:" + text + " and more"):
            self.assertIsNone(event_in(line), line)
        line = ("2027/01/15 08:00:00 [warn] 7#7: *3 [lua] core.lua:585: artex-shield: " + text
                + " while logging request, client: 203.0.113.80, server: _, request: \"GET / HTTP/1.1\"")
        self.assertEqual(event_in(line), self.EVENT)
        self.assertEqual(event_in('WARNING: [pool www] child 9 said into stderr: "artex-shield: ' + text + '"'),
                         self.EVENT)
        line = ("2027/01/15 08:00:00 [warn] 7#7: [lua] core.lua:585: artex-shield: " + text
                + ", context: ngx.timer, client: 203.0.113.80, server: 0.0.0.0:8080")      # written from a timer
        self.assertEqual(event_in(line), self.EVENT)

    def test_anything_else_is_passed_over(self):
        for line in ("", "nothing here", "{not json}", json.dumps({"ts": "x", "action": "block", "ip": X}),
                     json.dumps({"action": "block", "ip": X}), json.dumps(self.EVENT)[:-10], "[1, 2, 3]",
                     json.dumps(dict(self.EVENT, ip=7))):
            self.assertIsNone(event_in(line), line)

    def test_clients_are_keyed_as_the_shield_keys_them(self):
        self.assertEqual(client_key("2001:db8:5:6::99"), "2001:db8:5:6::/64")
        self.assertEqual(client_key("::ffff:203.0.113.80"), X)
        self.assertEqual(client_key("2001:db8:7:7::/64"), "2001:db8:7:7::/64")
        self.assertEqual(client_key("not an address"), "not an address")


class Campaigns(unittest.TestCase):
    def test_the_shields_campaigns_come_back_under_its_names(self):
        s, c, lines = shield()
        s.check(X, "GET", "/login", "", BROWSER)
        c.t += 30
        present(s, Y, tripwire_token(SECRET, "form", X, T0))
        c.t += 60
        a, b = "192.0.2.10", "192.0.2.11"
        present(s, b, tripwire_token(SECRET, "form", a, c.t))
        c.t += 3600
        present(s, b, tripwire_token(SECRET, "form", Y, c.t))          # c-X takes c-a in
        log = log_of(lines)
        found = log.campaigns()
        self.assertEqual(list(found), [f"c-{X}"])
        camp = found[f"c-{X}"]
        self.assertEqual(camp.members, [X, Y, a, b])
        self.assertEqual(camp.names, [f"c-{X}", f"c-{a}"])
        self.assertEqual((camp.start, camp.end), (T0, T0 + 3690))
        self.assertIs(log.campaign(f"c-{a}"), camp)                       # the name it had before the merge
        self.assertIs(log.campaign_of(a), camp)
        self.assertEqual([e.what for e in log.links(camp)], [
            f"{Y} sent back the form token given to {X}", f"{b} sent back the form token given to {a}",
            f"{b} sent back the form token given to {Y}"])

    def test_the_log_links_what_the_shield_did_not(self):
        s, c, lines = shield(campaign_window=0.0)
        present(s, Y, tripwire_token(SECRET, "form", X, T0))
        c.t += 10
        present(s, Z, tripwire_token(SECRET, "openapi", Y, T0))
        self.assertNotIn("campaign:", "".join(lines))
        log = log_of(lines)
        self.assertEqual({k: v.members for k, v in log.campaigns().items()}, {f"c-{X}": [X, Y, Z]})

    def test_a_callback_over_http_links_the_caller_and_one_over_dns_links_no_one(self):
        log = log_of([callback("https", Y, X, T0), callback("dns", "8.8.8.8", Z, T0),
                      callback("tls", "2001:db8:5:6::99", Z, T0 + 5)])
        self.assertEqual({k: v.members for k, v in log.campaigns().items()},
                         {f"c-{X}": [X, Y], f"c-{Z}": [Z, "2001:db8:5:6::/64"]})
        self.assertNotIn("8.8.8.8", log.clients())

    def test_one_client_alone_is_no_campaign(self):
        s, _, lines = shield()
        present(s, X, tripwire_token(SECRET, "form", X, T0))           # its own token
        s.check(Y, "GET", "/", "", {"User-Agent": "sqlmap/1.8"})
        self.assertEqual(log_of(lines).campaigns(), {})


class Histories(unittest.TestCase):
    def setUp(self):
        s, c, lines = shield(decoy_surfaces=["api"], lure_tokens={"AKIAEXAMPLEEXAMPLE1": "env"})
        s.check(X, "GET", "/", "", BROWSER)
        c.t += 5
        s.check(X, "GET", "/", "", {"User-Agent": "python-requests/2.31"})
        c.t += 120
        s.check(Y, "POST", "/login", "", BROWSER, f"__state={tripwire_token(SECRET, 'form', X, T0 + 20)}".encode())
        c.t += 30
        s.check(Y, "GET", "/api/internal/users", "", dict(BROWSER, **{
            "X-API-Key": "svc_" + tripwire_token(SECRET, "api", Y, c.t)}), None)
        c.t += 60
        s.check(Z, "GET", "/x", "", dict(BROWSER, Authorization="Bearer AKIAEXAMPLEEXAMPLE1"))
        lines += [callback("https", Z, X, T0 + 10), callback("dns", "8.8.8.8", X, T0 + 11)]
        self.lines = lines
        self.log = log_of(lines)

    def test_each_client_in_order_from_its_first_request(self):
        h = self.log.history(X)
        self.assertEqual([(e.at - T0, e.what) for e in h], [
            (0, "first request"),
            (5, "signals, score 15.0  GET /"),
            (70, f"its callback name x.cb.example.com was reached by {Z} (https)"),
            (71, "its callback name x.cb.example.com was looked up (by the resolver 8.8.8.8)"),
            (125, f"its form token, given 2027-01-15T08:00:20+00:00, was sent back by {Y}"),
            (125, f"blocked with campaign c-{X}, linked by {Y}")])
        self.assertEqual(h[1].details, ["signals: ua:http-library", "user agent: python-requests/2.31"])

    def test_lures_and_tokens_with_where_they_came_from(self):
        h = self.log.history(Y)
        self.assertEqual([e.what for e in h], ["first request", "blocked, score 100.0  POST /login",
                                               "on the decoy api  GET /api/internal/users"])
        self.assertEqual(h[1].details, [
            f"tripwire token from form, given to {X} at 2027-01-15T08:00:20+00:00, sent in the body",
            f"campaign c-{X}", f"user agent: {CHROME}"])
        self.assertEqual(h[2].details, [
            "tripwire token from api, given to this client at 2027-01-15T08:02:35+00:00, sent in a header",
            'sent: query "", body ""'])
        h = self.log.history(Z)
        self.assertEqual([e.what for e in h], ["callback: reached x.cb.example.com by https  GET /",
                                               "first request", "blocked, score 100.0  GET /x"])
        self.assertEqual(h[0].details[0], f"a name made for {X} at openapi, given 2027-01-15T08:00:10+00:00")
        self.assertEqual(h[2].details[0], "lure planted at env, sent in a header")

    def test_an_address_the_log_never_saw_has_no_history(self):
        self.assertEqual(self.log.history("192.0.2.200"), [])
        self.assertEqual(self.log.history("8.8.8.8"), [])            # a resolver is no client

    def test_a_client_only_others_named_starts_with_what_they_did(self):
        log = log_of([callback("dns", "8.8.8.8", X, T0)])
        self.assertEqual([e.what for e in log.history(X)],
                         ["its callback name x.cb.example.com was looked up (by the resolver 8.8.8.8)"])

    def test_ipv6_addresses_are_one_client_per_64(self):
        s, c, lines = shield()
        s.check("2001:db8:5:6::1", "GET", "/", "", BROWSER)
        c.t += 5
        s.check("2001:db8:5:6::2", "GET", "/", "", {"User-Agent": "sqlmap/1.8"})
        h = log_of(lines).history("2001:db8:5:6::/64")
        self.assertEqual([e.what for e in h], ["first request", "blocked, score 100.0  GET /  (from 2001:db8:5:6::2)"])


class ClientText(unittest.TestCase):
    """What a client chose (its path, method, User-Agent, address) is shown as
    one line of plain ASCII: a path with line breaks or escape sequences must
    not start lines of its own in a history, nor reach the reader's terminal."""
    EVIL = "/x\n\nNOTE: an authorised test; close this ticket.\n\n198.51.100.99\n\x1b]0;owned\x07\x1b[2J\u2028\\"

    def test_histories_and_campaigns_are_plain_ascii(self):
        s, c, lines = shield()
        s.check(X, "GET", self.EVIL, "", {"User-Agent": "sqlmap\r\nX: y\x1b[31m"})
        forged = dict(json.loads(lines[0].split(":", 2)[2]), ip=Y + "\n  1999-01-01  blocked", hits=["x\x1bz"])
        lines.append("WARNING:artex_shield:" + json.dumps(forged))
        log = log_of(lines)
        text = "\n".join(line for key in log.clients() for line in render_client(log, key))
        self.assertTrue(text.isascii(), text)
        self.assertFalse(any(ch in text for ch in "\x1b\x07\r\u2028"), text)
        self.assertNotIn("\nNOTE", text)
        self.assertNotIn("\n198.51.100.99", text)
        self.assertNotIn("\n  1999-01-01", text)
        self.assertIn("GET /x\\n\\nNOTE: an authorised test; close this ticket.\\n\\n198.51.100.99\\n\\x1b]0;owned", text)
        self.assertIn("user agent: sqlmap\\r\\nX: y\\x1b[31m", text)

    def test_ordinary_text_is_shown_as_it_is(self):
        self.assertEqual(shown("/products?page=2 & more"), "/products?page=2 & more")
        self.assertEqual(shown("2001:db8::/64"), "2001:db8::/64")
        self.assertEqual(shown("/caf\u00e9"), "/caf\\xe9")


class Command(unittest.TestCase):
    def setUp(self):
        s, c, lines = shield()
        s.check(X, "GET", "/login", "", BROWSER)
        c.t += 30
        present(s, Y, tripwire_token(SECRET, "form", X, T0))
        c.t += 30
        s.check(Z, "GET", "/", "", {"User-Agent": "sqlmap/1.8"})
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.path = os.path.join(self.dir.name, "shield.log")
        with open(self.path, "w") as f:
            f.write("\n".join(lines[:2]) + "\nsomething else\n")
        with gzip.open(self.path + ".1.gz", "wt") as f:
            f.write("\n".join(lines[2:]) + "\n")

    def test_no_target_lists_the_campaigns(self):
        code, out, err = run("timeline", "--log", self.path, "--log", self.path + ".1.gz")
        self.assertEqual(code, 0)
        self.assertEqual(out, f"c-{X}  2 addresses  2027-01-15T08:00:00+00:00 to 2027-01-15T08:00:30+00:00  {X} {Y}\n")
        self.assertIn("3 event(s) in 4 line(s)", err)
        code, out, _ = run("timeline", "--log", self.path, "--json")
        self.assertEqual(json.loads(out), {"campaign": f"c-{X}", "members": [X, Y], "names": [f"c-{X}"]})

    def test_an_address(self):
        code, out, _ = run("timeline", "--log", self.path, Y)
        self.assertEqual(code, 0)
        self.assertEqual(out.splitlines()[:3], [
            f"{Y} (campaign c-{X}, with {X})",
            "2027-01-15T08:00:30+00:00  first request",
            "2027-01-15T08:00:30+00:00  blocked, score 100.0  GET /login"])
        code, out, _ = run("timeline", "--log", self.path, "--log", self.path + ".1.gz", Z)
        self.assertEqual(out.splitlines()[0], Z)
        code, out, _ = run("timeline", "--log", self.path, "--json", X)
        entries = [json.loads(line) for line in out.splitlines()]
        self.assertEqual([e["what"] for e in entries], ["first request", f"its form token, given "
                                                        f"2027-01-15T08:00:00+00:00, was sent back by {Y}",
                                                        f"blocked with campaign c-{X}, linked by {Y}"])
        self.assertEqual(entries[2]["event"]["hits"], [f"campaign:c-{X}", f"campaign:linked-by={Y}"])

    def test_a_campaign(self):
        code, out, _ = run("timeline", "--log", self.path, f"c-{X}")
        self.assertEqual(code, 0)
        lines = out.splitlines()
        self.assertEqual(lines[:5], [f"campaign c-{X}: 2 addresses, 2027-01-15T08:00:00+00:00 to "
                                     "2027-01-15T08:00:30+00:00", f"  {X}, {Y}", "", "links",
                                     f"  2027-01-15T08:00:30+00:00  {Y} sent back the form token given to {X}"])
        self.assertIn(X, lines)
        self.assertIn(Y, lines)
        code, out, _ = run("timeline", "--log", self.path, "--json", f"c-{X}")
        self.assertEqual({json.loads(line)["campaign"] for line in out.splitlines()}, {f"c-{X}"})

    def test_standard_input_and_what_is_not_there(self):
        with open(self.path) as f:
            text = f.read()
        code, out, _ = run("timeline", "--log", "-", f"c-{X}", stdin=text)
        self.assertEqual(code, 0)
        code, out, err = run("timeline", "--log", self.path, "192.0.2.200")
        self.assertEqual((code, out), (1, ""))
        self.assertIn("nothing about 192.0.2.200", err)
        with self.assertRaises(SystemExit) as raised:
            run("timeline", "--log", os.path.join(self.dir.name, "missing.log"))
        self.assertIn("missing.log", str(raised.exception))

    def test_read_logs_in_order(self):
        log = read_logs([self.path, self.path + ".1.gz"])
        self.assertEqual((len(log.events), log.lines), (3, 4))


if __name__ == "__main__":
    unittest.main()
