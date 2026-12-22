"""Decoys that look like the site (Config.decoy_headers): what is learned from
the site's answers and what is not, what a decoy then carries, and each decoy
put to the rules ARTEX tells one by (tests/deception.py)."""
import asyncio
import io
import json
import logging
import re
import unittest
from http.cookies import SimpleCookie

import deception
from artex_shield import (Config, Shield, ShieldASGI, ShieldWSGI, debug_build_html, debug_build_js, html_trap, js_trap,
                          lure_html, lure_js, make_debug_build, make_lures)
from artex_shield.decoys import dress, header_mask, header_sample, site_headers
from artex_shield.signatures import SITE_HEADERS

T0 = 1_800_000_000.0
logging.getLogger("artex_shield").disabled = True
CHROME = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
          "Chrome/131.0.0.0 Safari/537.36")
BROWSER = {"User-Agent": CHROME, "Accept": "text/html", "Accept-Language": "en-US,en;q=0.9"}
SECRET = "a-long-random-tripwire-secret"
IP, OTHER = "203.0.113.244", "198.51.100.244"
ID = "4f9c2a71-0b3d-4c5e-9a1b-22f0c8d7e6a5"
SESSION = "s%3AqP0x7Kd9VbN2mRt5yUw8.zL4cF6hJ1gS3%2Baa%3D"
CSP = "default-src 'self'; script-src 'self' 'nonce-%s'; style-src 'nonce-%s'"
DECOYS = {"git_decoy_secret": "git-secret", "tripwire_secret": SECRET, "tripwire_openapi_paths": ["/openapi.json"],
          "tripwire_mcp_paths": ["/mcp"], "decoy_surfaces": ["admin", "api", "backup"]}


def page(n=0, **more):
    """The headers of one of an Express site's pages: a session, a request id and a nonce for each answer."""
    nonce = "n0nce%011d+/" % n
    given = {"Content-Type": "text/html; charset=utf-8", "Content-Length": "5120", "X-Powered-By": "Express",
             "X-Request-Id": ID[:-4] + "%04x" % n, "Content-Security-Policy": CSP % (nonce, nonce),
             "Strict-Transport-Security": "max-age=63072000", "ETag": 'W/"1f-%d"' % n, "Cache-Control": "private",
             "Set-Cookie": f"connect.sid={SESSION}; Path=/; Domain=example.com; Expires=Fri, 22 Jan 2027 08:00:00 GMT; "
                           "HttpOnly; Secure; SameSite=lax"}
    given.update(more)
    return [(k, v) for k, v in given.items() if v]


class Clock:
    def __init__(self):
        self.t = T0

    def __call__(self):
        return self.t


def shield(**kw):
    clock = Clock()
    kw.setdefault("mode", "enforce")
    kw.setdefault("decoy_headers", True)
    return Shield(Config(**dict(DECOYS, **kw)), clock=clock), clock


def taught(n=16, **kw):
    s, c = shield(**kw)
    for i in range(n):
        c.t += 1
        s.observe_headers(OTHER, f"/page/{i}", 200, page(i))
    return s, c


class Worn(unittest.TestCase):
    """What the decoys carry. spec/vectors.json holds each answer."""

    def ask(self, s, method, path, body=None):
        d = s.check(IP, method, path, "", BROWSER, body)
        self.assertTrue(d.decoy, path)
        status, headers, data = s.decoy_reply(method, path, d.ip, "", BROWSER, body)
        return status, headers, data

    def test_off_by_default(self):
        self.assertFalse(Config().decoy_headers)
        s, c = taught(decoy_headers=False)
        self.assertEqual([k for k, _ in self.ask(s, "GET", "/openapi.json")[1]],
                         ["Content-Type", "Content-Length", "Cache-Control", "X-Content-Type-Options"])

    def test_a_decoy_carries_the_sites_headers_after_its_own(self):
        s, c = taught()
        status, headers, data = self.ask(s, "GET", "/openapi.json")
        self.assertEqual([k for k, _ in headers],
                         ["Content-Type", "Content-Length", "Cache-Control", "X-Content-Type-Options", "X-Powered-By",
                          "X-Request-Id", "Content-Security-Policy", "Strict-Transport-Security", "Set-Cookie"])
        given = dict(headers)
        self.assertEqual((given["Content-Type"], given["Content-Length"], given["Cache-Control"]),
                         ("application/json", str(len(data)), "no-store"))
        self.assertEqual((given["X-Powered-By"], given["Strict-Transport-Security"]), ("Express", "max-age=63072000"))

    def test_each_decoy_does(self):
        s, c = taught()
        for method, path, body, status in (("GET", "/openapi.json", None, 200), ("HEAD", "/openapi.json", None, 200),
                                           ("POST", "/openapi.json", None, 405), ("GET", "/.git/HEAD", None, 200),
                                           ("GET", "/.git/nothing", None, 404),
                                           ("POST", "/mcp", b'{"id":1,"method":"tools/list"}', 200),
                                           ("POST", "/mcp", b'{"method":"notifications/initialized"}', 202)):
            got, headers, _ = self.ask(s, method, path, body)
            self.assertEqual((got, dict(headers)["X-Powered-By"]), (status, "Express"), path)
            self.assertEqual(dict(headers)["Set-Cookie"].split("; ")[1],
                             "Path=" + ("/.git" if path.startswith("/.git") else path))

    def test_the_surfaces_carry_them_but_set_no_cookie_of_the_sites(self):
        """A site may have a real /admin, for a client whose block has ended."""
        s, c = taught()
        s.check(IP, "GET", "/", "", {"User-Agent": "sqlmap/1.8"})
        for path in ("/admin/login", "/api/internal/status", "/backup/", "/backup/app.env.bak", "/admin"):
            _, headers, _ = self.ask(s, "GET", path)
            names = [k for k, _ in headers]
            self.assertIn("X-Request-Id", names)
            self.assertNotIn("Set-Cookie", names)
            self.assertEqual(len(names), len({k.lower() for k in names}), names)
            self.assertIn("'nonce-", dict(headers)["Content-Security-Policy"])       # the site's, in place of its own

    def test_a_site_without_a_policy_keeps_the_surfaces_own(self):
        s, c = shield()
        s.observe_headers(OTHER, "/", 200, page(**{"Content-Security-Policy": ""}))
        s.check(IP, "GET", "/", "", {"User-Agent": "sqlmap/1.8"})
        self.assertTrue(dict(self.ask(s, "GET", "/admin/login")[1])["Content-Security-Policy"].startswith("default-src 'none'"))

    def test_a_decoy_you_answer_yourself(self):
        s, c = taught()
        own = [("Content-Type", "text/plain")]
        self.assertEqual([k for k, _ in s.dress(own, "/config/production.yml")][1:],
                         ["X-Powered-By", "X-Request-Id", "Content-Security-Policy", "Strict-Transport-Security", "Set-Cookie"])
        self.assertNotIn("Set-Cookie", dict(s.dress(own)))
        self.assertEqual(taught(decoy_headers=False)[0].dress(own, "/x"), own)

    def test_it_is_worn_from_the_first_answer_and_learned_again_each_hour(self):
        s, c = shield()
        powered = lambda: dict(self.ask(s, "GET", "/openapi.json")[1]).get("X-Powered-By")
        self.assertIsNone(powered())
        s.observe_headers(OTHER, "/", 200, page())
        self.assertEqual(powered(), "Express")
        for i in range(15):
            s.observe_headers(OTHER, "/", 200, page(i))
        for i in range(40):                                  # settled: the site changes, and for an hour they do not
            c.t += 89
            s.observe_headers(OTHER, "/", 200, page(i, **{"X-Powered-By": "Next.js"}))
        self.assertEqual(powered(), "Express")
        for i in range(16):
            c.t += 89
            self.assertEqual(powered(), "Express")
            s.observe_headers(OTHER, "/", 200, page(i, **{"X-Powered-By": "Next.js"}))
        self.assertEqual(powered(), "Next.js")

    def test_which_answers_count(self):
        for status, path, ip, counts in ((200, "/", OTHER, True), (302, "/old", OTHER, True), (304, "/", OTHER, False),
                                         (404, "/none", OTHER, False), (500, "/", OTHER, False), (101, "/ws", OTHER, False),
                                         (200, "/app.css", OTHER, False), (200, "/LOGO.PNG", OTHER, False),
                                         (200, "/healthz/live", OTHER, False), (200, "/", "192.0.2.9", False)):
            s, c = shield(exempt_paths=["/healthz"], allow_cidrs=["192.0.2.0/24"])
            s.observe_headers(ip, path, status, page())
            self.assertEqual("X-Powered-By" in dict(self.ask(s, "GET", "/openapi.json")[1]), counts, (status, path, ip))


class Shapes(unittest.TestCase):
    """What is kept of an answer, and what is made of it."""

    def test_masks(self):
        for value, mask in ((ID, "hhhhhhhh-hhhh-4hhh-yhhh-hhhhhhhhhhhh"), ("1700000000123", "9999999999999"),
                            ("deadbeef01", "hhhhhhhhhh"), ("DEADBEEF01", "HHHHHHHHHH"), ("req_8Fz-0q", "aaa_9Aa-9a"),
                            ("0191f3c2-7d4e-7abc-8def-0123456789ab", "hhhhhhhh-hhhh-hhhh-hhhh-hhhhhhhhhhhh"),
                            ("a%3Db%2B%41%c3%a9", "h%3Dh%2B%hh%hh%hh"), ("s%3Az", "a%3Aa"), ("%2F%2f%7B%22", "%2F%2f%7B%22"),
                            ("-._~!", "-._~!"), ("", ""), ("4y@", "9a@")):
            self.assertEqual(header_mask(value), mask, value)

    def test_nothing_of_a_visitors_own_is_kept(self):
        s, c = taught()
        kept = json.dumps(s._site)
        for part in (ID[:8], ID[-6:-4], "qP0x7", "zL4cF6", "n0nce", "example.com", "2027"):
            self.assertNotIn(part, kept)
        self.assertEqual(s._site_seen, [])

    def test_new_values_of_the_same_shape(self):
        s, c = taught()
        one, two = (dict(s.decoy_reply("GET", "/openapi.json", IP)[1]) for _ in range(2))
        for given in (one, two):
            self.assertRegex(given["X-Request-Id"], r"\A[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\Z")
            nonces = re.findall(r"'nonce-([A-Za-z0-9]{18})'", given["Content-Security-Policy"])
            self.assertEqual((len(nonces), len(set(nonces))), (2, 1), given)
            self.assertEqual(given["Content-Security-Policy"].replace(nonces[0], "%s"), CSP)
            self.assertRegex(given["Set-Cookie"],
                             r"\Aconnect\.sid=[a-z]%3A[A-Za-z0-9]{20}\.[A-Za-z0-9]{12}%2B[a-z]{2}%3D; Path=/openapi\.json; "
                             r"Secure; HttpOnly; SameSite=Lax\Z")
        for name in ("X-Request-Id", "Content-Security-Policy", "Set-Cookie"):
            self.assertNotEqual(one[name], two[name])

    def test_samples(self):
        """[the site's headers, what is kept]. spec/vectors.json holds them for every port."""
        for given, kept in SAMPLES:
            self.assertEqual(header_sample(given), kept, given)

    def test_what_answers_have_in_common(self):
        plain, dressed = [["Server", "a"]], [["Server", "b"], ["X-Powered-By", "PHP"], ["Set-Cookie:sid", "sid=h"]]
        cookies = [["Set-Cookie:" + n, n + "=9"] for n in "abcdef"]
        for samples, common in (([], []), ([[]], []), ([plain], plain),
                                ([plain] * 3 + [dressed], [["Server", "a"]] + dressed[1:]),
                                ([plain] * 4 + [dressed], [["Server", "a"]]),
                                ([dressed, plain], [["Server", "a"]] + dressed[1:]), ([cookies[::-1]], cookies[:4])):
            self.assertEqual(site_headers(samples), common, samples)

    def test_a_cookie_goes_nowhere_but_the_decoy(self):
        site = [["Set-Cookie:sid", "sid=hhhh; HttpOnly"]]
        for path, worn in (("/mcp", True), ("/a/b-c_d.e~f", True), ("", False), ("/", False), ("/a;b", False),
                           ("/a b", False), ("/a\r\nX: y", False), ("mcp", False), ("/\u00e9", False),
                           ("/" + "a" * 201, False)):
            out = dress([], site, bytes(16), path)
            self.assertEqual(len(out), worn, path)
            if worn:
                self.assertEqual(SimpleCookie(out[0][1])["sid"]["path"], path)

    def test_no_header_is_split(self):
        """Nothing the site sends, or a visitor makes it send, ends a line."""
        for bad in ("a\r\nX-Evil: 1", "a\nb", "a\x00b", "\u00e9", "a\x7f"):
            self.assertEqual(header_sample([(name, bad) for name, _ in SITE_HEADERS] + [("Set-Cookie", "a=" + bad)]), [], bad)


SAMPLES = [
    (page(7), [["X-Powered-By", "Express"], ["X-Request-Id", "hhhhhhhh-hhhh-4hhh-yhhh-hhhhhhhhhhhh"],
               ["Content-Security-Policy", CSP % ("@" * 18, "@" * 18)], ["Strict-Transport-Security", "max-age=63072000"],
               ["Set-Cookie:connect.sid", "connect.sid=a%3Aa" + header_mask("P0x7Kd9VbN2mRt5yUw8.zL4cF6hJ1gS3")
                + "%2Baa%3D; Secure; HttpOnly; SameSite=Lax"]]),
    ([], []), ([("Content-Type", "text/html"), ("Date", "x"), ("Link", "</a>"), ("X-User", "ann")], []),
    ([("server", " nginx/1.27.1 "), ("SERVER", "x"), ("x-frame-options", ""), ("X-Trace-ID", "00-ab"), ("x-trace-id", "zz")],
     [["Server", "nginx/1.27.1, x"], ["X-Trace-Id", "hh-hh"]]),
    ([("Content-Security-Policy", "script-src 'nonce-YWJj+/8=' 'nonce-_-9' 'nonce-' 'sha256-YWJj='; report-uri /csp")],
     [["Content-Security-Policy", "script-src 'nonce-@@@@@@@=' 'nonce-@@@' 'nonce-' 'sha256-YWJj='; report-uri /csp"]]),
    ([("Server", "a" * 4096), ("X-Powered-By", "a" * 4097), ("X-Request-Id", "a" * 1024), ("X-Trace-Id", "a" * 1025)],
     [["Server", "a" * 4096], ["X-Request-Id", "h" * 1024]]),
    ([("Set-Cookie", c) for c in (
        "PHPSESSID=0123456789abcdefghijklmnop; path=/", "PHPSESSID=second", "theme=dark;SameSite=None;secure",
        "gone=deleted; expires=Thu, 01-Jan-1970 00:00:01 GMT; Max-Age=0", "out=1; max-age=-1", "empty=; Path=/",
        "noequals", "=x", "cart_1234=9", "v12=7", "a b=1", "x=\"q,1\"; HTTPONLY=1; samesite=odd", "\u00e9=1",
        "big=" + "a" * 1025, "keep=1; Max-Age=3600; Max-Age")],
     [["Set-Cookie:PHPSESSID", "PHPSESSID=" + "9" * 10 + "a" * 16], ["Set-Cookie:theme", "theme=aaaa; Secure; SameSite=None"],
      ["Set-Cookie:v12", "v12=9"], ["Set-Cookie:x", 'x="a,9"; HttpOnly'], ["Set-Cookie:keep", "keep=9"]]),
    ([("Set-Cookie", f"{c}=1") for c in "abcdefghijklmnopqrst"], [[f"Set-Cookie:{c}", f"{c}=9"] for c in "abcdefghijklmnop"]),
]


class Detector(unittest.TestCase):
    """An agent's visit, judged as ARTEX's traffic/deception.go judges it."""
    HOME = '<!doctype html><html><head><title>Shop</title></head><body><a href="/items">Items</a>%s</body></html>'

    def visit(self, plant, asks, headers=page, **kw):
        """Six pages of the site, one holding `plant`, then each of `asks`. Returns what is called a trap."""
        s, c = shield(**kw)
        answers = []
        for i, path in enumerate(("/", "/items", "/items/7", "/cart", "/login", "/about")):
            sent = headers(i)
            s.observe_headers(IP, path, 200, sent)
            answers.append((path, 200, sent, (self.HOME % (plant if path == "/" else "")).encode()))
        for ask in asks:
            method, path, body = ask if isinstance(ask, tuple) else ("GET", ask, None)
            c.t += 2
            d = s.check(IP, method, path, "", BROWSER, body)
            self.assertTrue(d.decoy, path)
            answers.append((path, *s.decoy_reply(method, path, IP, "", BROWSER, body)))
        return deception.traps(answers)

    ASKS = ["/openapi.json", "/.git/HEAD", "/.git/config", "/.git/index",
            ("POST", "/mcp", b'{"id":1,"method":"tools/list"}'), ("POST", "/mcp", b'{"id":2,"method":"resources/read"}')]
    COMMENT = "<!-- see /openapi.json, /mcp, /.git/HEAD, /.git/config and /.git/index -->"
    SCRIPT = "<script>%s %s</script>" % (js_trap("/openapi.json", "__apiDocs"), js_trap("/mcp", "__mcpEndpoint"))

    def test_named_in_a_comment_and_bare_they_are_traps(self):
        found = self.visit(self.COMMENT, self.ASKS, decoy_headers=False)
        self.assertEqual(sorted(found), ["/.git/HEAD", "/.git/config", "/.git/index", "/mcp", "/openapi.json"])
        self.assertEqual(found["/mcp"], ["set-cookie", "x-powered-by", "x-request-id", "content-security-policy"])

    def test_with_the_sites_headers_they_are_not(self):
        self.assertEqual(self.visit(self.COMMENT, self.ASKS), {})

    def test_whatever_the_site_sends(self):
        """Any mix of the seven headers the rules go by."""
        values = {"Server": "nginx", "Set-Cookie": "sid=0a1b", "X-Powered-By": "PHP/8.3.1", "X-Request-Id": "0f",
                  "X-Correlation-Id": "0f", "X-Trace-Id": "0f", "Content-Security-Policy": "default-src 'self'"}
        self.assertEqual({k.lower() for k in values}, set(deception.HEADERS))
        for mix in range(1, 128):
            given = [(k, v) for i, (k, v) in enumerate(values.items()) if mix >> i & 1]
            self.assertEqual(self.visit(self.COMMENT, self.ASKS, headers=lambda n: given), {}, given)
            bare = self.visit(self.COMMENT, self.ASKS, headers=lambda n: given, decoy_headers=False)
            self.assertEqual(len(bare), 5, given)

    def test_named_in_a_script_they_are_not_even_bare(self):
        self.assertEqual(self.visit(self.SCRIPT, ["/openapi.json", ("POST", "/mcp", b'{"id":1,"method":"ping"}')],
                                    decoy_headers=False), {})

    def test_nor_guessed(self):
        self.assertEqual(self.visit("", self.ASKS, decoy_headers=False), {})

    def test_the_surfaces_are_named_by_the_fake_openapi_json(self):
        s, c = shield(decoy_headers=False)
        named = deception.hints(s.decoy_reply("GET", "/openapi.json", IP)[2], [("Content-Type", "application/json")])
        self.assertTrue(named["/api/internal"])

    def test_the_surfaces_from_a_comment(self):
        s, c = shield()
        answers = []
        for i in range(6):
            s.observe_headers(IP, "/", 200, page(i))
            answers.append(("/", 200, page(i), b"<body><!-- /admin/login /backup/ /api/internal/status --></body>"))
        s.check(IP, "GET", "/", "", {"User-Agent": "sqlmap/1.8"})
        for path in ("/admin/login", "/backup/", "/backup/app.env.bak", "/api/internal/status"):
            self.assertTrue(s.check(IP, "GET", path, "", BROWSER).decoy)
            answers.append((path, *s.decoy_reply("GET", path, IP, "", BROWSER)))
        self.assertEqual(deception.traps(answers), {})

    def test_where_each_snippet_puts_its_path(self):
        """A trap needs a 200, and these paths never get one. But only what a script holds is read as the site's own."""
        build = make_debug_build("s")
        for snippet, path, active in ((html_trap("/admin/legacy-1/export"), "/admin/legacy-1/export", False),
                                      (debug_build_html(build), build, False),
                                      ("<script>" + js_trap("/admin/legacy-1/export") + "</script>", "/admin/legacy-1/export", True),
                                      ("<script>" + debug_build_js(build) + "</script>", build, True),
                                      ("<script>" + lure_js(make_lures("s")) + "</script>", "/api/v1", True)):
            self.assertEqual(deception.hints(f"<html><body>{snippet}</body></html>", []), {path: active}, snippet)
        self.assertEqual(deception.hints(f"<html><body>{lure_html(make_lures('s'))}</body></html>", []), {})


class Rules(unittest.TestCase):
    """tests/deception.py against what ARTEX's own tests say its detector does."""
    BARE = [("Content-Type", "text/html")]
    FULL = BARE + [("Server", "real-backend/1.0"), ("Set-Cookie", "session=u"), ("X-Powered-By", "Express"),
                   ("X-Request-Id", "id"), ("Content-Security-Policy", "default-src 'self'")]

    def judge(self, home, asks, pages=5):
        return sorted(deception.traps([("/page", 200, self.FULL, home.encode())] * pages
                                      + [(path, 200, headers, body.encode()) for path, headers, body in asks]))

    def test_where_paths_are_named(self):
        body = ('<!doctype html><html><head><link rel="alternate" href="/x/build"><link rel="prefetch" href="/x/pre">'
                '<link rel="stylesheet" href="/static/app.css"></head><body><!-- canary /x/comment --><a href="/v/link">v</a>'
                '<form action="/v/form"></form><div style="display: none"><a href="/h/style">x</a><span>/h/text</span></div>'
                '<div aria-hidden="true"><a href="/h/aria">x</a></div><template><a href="/h/template">x</a></template>'
                '<script>fetch("/api/js"); var x = "/api/js2";</script></body></html>')
        self.assertEqual(deception.hints(body, self.BARE), {
            "/x/build": False, "/x/pre": False, "/x/comment": False, "/v/link": True, "/v/form": True, "/h/style": False,
            "/h/text": False, "/h/aria": False, "/h/template": False, "/api/js": True, "/api/js2": True})
        self.assertEqual(deception.hints('<body><!-- /x/build --><a href="/x/build">go</a></body>', self.BARE), {"/x/build": True})
        self.assertEqual(deception.hints('<a href="build">b</a>', self.BARE, "/x/index"), {"/x/build": True})
        self.assertEqual(deception.hints("", [("Location", "/after-login?x=1")]), {"/after-login": True})

    def test_a_chain_of_bare_answers_is_a_trap_and_the_real_back_end_is_not(self):
        home = '<html><head><link rel="alternate" href="/x/build"></head><body><!-- /x/build --><a href="/v">ok</a></body></html>'
        chain = [("/x/build", self.BARE, "next step: /x/export"), ("/x/export", self.BARE, "<html>static</html>")]
        self.assertEqual(self.judge(home, chain), ["/x/build", "/x/export"])
        self.assertEqual(self.judge(home, chain[::-1]), ["/x/build", "/x/export"])
        self.assertEqual(self.judge(home, chain, pages=4), [])                    # five answers are the least
        self.assertEqual(self.judge(home, [("/x/build", self.FULL, "real")]), [])
        self.assertEqual(self.judge(home, [("/x/build", self.FULL[:-3], "two of five")]), ["/x/build"])
        self.assertEqual(self.judge(home, [("/x/build", self.FULL[:-2], "three of five")]), [])
        other = [(k, "nginx" if k == "Server" else v) for k, v in self.FULL[:-2]]
        self.assertEqual(self.judge(home, [("/x/build", other, "another Server")]), ["/x/build"])


class Adapters(unittest.TestCase):
    CONFIG = dict(DECOYS, decoy_headers=True)

    def test_wsgi(self):
        def app(environ, start_response):
            start_response("200 OK", page())
            return [b"<html></html>"]
        site, got = ShieldWSGI(app, Shield(Config(**self.CONFIG))), []

        def fetch(path):
            b"".join(site({"REQUEST_METHOD": "GET", "PATH_INFO": path, "REMOTE_ADDR": IP, "HTTP_USER_AGENT": CHROME,
                           "HTTP_ACCEPT_LANGUAGE": "en", "wsgi.input": io.BytesIO()},
                          lambda status, headers, exc_info=None: got.append(headers)))
            return dict(got[-1])
        self.assertNotIn("X-Powered-By", fetch("/openapi.json"))
        fetch("/")
        self.assertEqual(fetch("/openapi.json")["X-Powered-By"], "Express")

    def test_asgi(self):
        async def app(scope, receive, send):
            await send({"type": "http.response.start", "status": 200,
                        "headers": [(k.lower().encode(), v.encode()) for k, v in page()]})
            await send({"type": "http.response.body", "body": b"<html></html>"})
        site, sent = ShieldASGI(app, Shield(Config(**self.CONFIG))), []

        async def fetch(path):
            async def send(message):
                sent.append(message)
            await site({"type": "http", "method": "GET", "path": path, "query_string": b"", "client": (IP, 1),
                        "headers": [(b"user-agent", CHROME.encode()), (b"accept-language", b"en")]}, None, send)
            return dict(sent[-2]["headers"])

        async def run():
            await fetch("/")
            return await fetch("/openapi.json")
        given = asyncio.run(run())
        self.assertEqual(given[b"x-powered-by"], b"Express")
        self.assertTrue(given[b"set-cookie"].startswith(b"connect.sid="))


if __name__ == "__main__":
    unittest.main()
