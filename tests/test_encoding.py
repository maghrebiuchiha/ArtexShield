"""Encoding disguises (Config.encoding_probes): forms in a charset no browser
sends, and one request sent in several encodings, as ARTEX's waf_differential
does with one a firewall refused (wire/waf_evasion.go). And what ordinary
clients send, which never counts."""
import io
import json
import logging
import unittest
import urllib.parse

from artex_shield import Config, Shield, ShieldWSGI
from artex_shield.body import spelling

T0 = 1_800_000_000.0
logging.getLogger("artex_shield").disabled = True
CHROME = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
          "Chrome/131.0.0.0 Safari/537.36")
BROWSER = {"User-Agent": CHROME, "Accept": "text/html", "Accept-Language": "en-US,en;q=0.9"}
FORM, JSON = "application/x-www-form-urlencoded", "application/json"
IP = "203.0.113.250"
LOGIN = b"user=sam&pass=x"
VARIANTS = "encoding:variants"


class Clock:
    def __init__(self):
        self.t = T0

    def __call__(self):
        return self.t


def shield(**kw):
    clock = Clock()
    kw.setdefault("mode", "enforce")
    kw.setdefault("encoding_probes", True)
    return Shield(Config(**kw), clock=clock), clock


def multipart(*fields, boundary="----b7", disposition="Content-Disposition: "):
    out = b""
    for name, value in fields:
        out += f'--{boundary}\r\n{disposition}form-data; name="{name}"\r\n\r\n{value}\r\n'.encode()
    return out + f"--{boundary}--\r\n".encode()


def escaped(text):
    """As ARTEX writes a string: every character an escape."""
    units = text.encode("utf-16-be")
    return "".join(f"\\u{units[i]:02x}{units[i + 1]:02x}" for i in range(0, len(units), 2))


class Encodings(unittest.TestCase):
    def post(self, s, body, kind=FORM, path="/login", ip=IP, method="POST", headers=None):
        headers = dict(BROWSER, **(headers or {}))
        if kind:
            headers["Content-Type"] = kind
        return s.check(ip, method, path, headers=headers, body=body)

    def hits(self, *sent, **kw):
        """What each of these bodies adds, sent one after another by a client that is never stopped."""
        s, c = shield(mode="monitor", throttle_score=10000, block_score=100000, **kw)
        out = []
        for kind, body in sent:
            c.t += 1
            out.append(self.post(s, body, kind).hits)
        return out


class DisguisedForms(Encodings):
    """A form declaring IBM037, IBM500 or UTF-16."""

    def test_off_by_default(self):
        self.assertIs(Config().encoding_probes, False)
        s, _ = shield(encoding_probes=False)
        self.assertFalse(s.reads_body)
        self.assertEqual(self.post(s, LOGIN.decode().encode("cp037"), FORM + "; charset=ibm037").hits, [])

    def test_each_charset(self):
        for charset, codec, label in (("ibm037", "cp037", "ibm037"), ("ibm500", "cp500", "ibm500"),
                                      ("utf-16be", "utf-16-be", "utf-16"), ("utf-16le", "utf-16-le", "utf-16"),
                                      ("UTF-16", "utf-16", "utf-16"), ('"IBM037"', "cp037", "ibm037"),
                                      ("cp500", "cp500", "ibm500")):
            s, _ = shield()
            d = self.post(s, LOGIN.decode().encode(codec), f"{FORM}; charset={charset}")
            self.assertEqual((d.action, d.hits), ("throttle", [f"encoding:form-{label}"]), charset)
            self.assertEqual(self.post(s, LOGIN, FORM + "; charset=" + charset).action, "block")   # a second one blocks

    def test_the_type_alone_says_it(self):
        s, _ = shield()
        self.assertEqual(self.post(s, None, "Application/X-WWW-Form-Urlencoded ;Charset = IBM037").hits,
                         ["encoding:form-ibm037"])
        s, _ = shield()
        self.assertEqual(self.post(s, multipart(("a", "b")), "multipart/form-data; boundary=----b7; charset=utf-16").hits,
                         ["encoding:form-utf-16"])

    def test_every_other_charset_and_type_passes(self):
        for kind in (FORM, FORM + "; charset=utf-8", FORM + ";charset=UTF-8", FORM + "; charset=iso-8859-1",
                     FORM + "; charset=windows-1251", FORM + "; charset=Shift_JIS", FORM + "; charset=",
                     FORM + '; note="charset=ibm037"', "text/xml; charset=utf-16", "application/soap+xml; charset=utf-16",
                     JSON + "; charset=utf-16", "text/plain; charset=utf-16", ""):
            s, _ = shield()
            self.assertEqual(self.post(s, LOGIN, kind).hits, [], kind)

    def test_paths_that_take_them(self):
        s, _ = shield(encoding_ignore_prefixes=["/edi"])
        for _ in range(5):
            self.assertEqual(self.post(s, LOGIN.decode().encode("cp037"), FORM + "; charset=ibm037", "/edi/orders").hits, [])
        self.assertEqual(self.post(s, LOGIN, FORM + "; charset=ibm037", "/edition").hits, ["encoding:form-ibm037"])
        s, _ = shield(encoding_ignore_prefixes=["/edi"])
        self.assertEqual(self.post(s, LOGIN, FORM + "; charset=ibm037", "/edi/../login").hits, ["encoding:form-ibm037"])

    def test_a_request_a_page_forced_is_refused_not_scored(self):
        s, _ = shield()
        cross = {"Sec-Fetch-Site": "cross-site", "Sec-Fetch-Mode": "no-cors", "Sec-Fetch-Dest": "empty"}
        for _ in range(5):
            d = self.post(s, LOGIN, FORM + "; charset=ibm037", headers=cross)
            self.assertEqual((d.action, d.score, d.hits), ("refuse", 0.0, ["encoding:form-ibm037"]))
        self.assertEqual(self.post(s, LOGIN).action, "pass")

    def test_settings(self):
        for bad in (["edi"], ["/"], "/edi", [""]):
            with self.assertRaises(ValueError, msg=bad):
                Config(encoding_ignore_prefixes=bad)
        s, _ = shield()
        self.assertEqual((s.reads_body, s.body_limit), (True, 16384))
        s, _ = shield(inspect_body=True, inspect_body_limit=100)
        self.assertEqual(s.body_limit, 16384)


class Variants(Encodings):
    """One request in three encodings within ten minutes."""

    def test_a_form(self):
        self.assertEqual(self.hits((FORM, LOGIN), (FORM + '; charset="utf-8"', LOGIN), (FORM + "; x-ark=1", LOGIN)),
                         [[], [], [VARIANTS]])
        s, _ = shield()
        self.post(s, LOGIN)
        self.post(s, LOGIN, FORM + '; charset="utf-8"')
        d = self.post(s, LOGIN, FORM + "; x-ark=1")
        self.assertEqual((d.action, d.score), ("throttle", 60.0))

    def test_a_form_in_other_charsets(self):
        text = LOGIN.decode()
        self.assertEqual(self.hits((FORM, LOGIN), (FORM + "; charset=ibm037", text.encode("cp037")),
                                   (FORM + "; charset=ibm500", text.encode("cp500")),
                                   (FORM + "; charset=utf-16be", text.encode("utf-16-be")),
                                   (FORM + "; charset=utf-16le", text.encode("utf-16-le")),
                                   (FORM + "; charset=utf-16", text.encode("utf-16-le"))),      # which way, the body says
                         [[], ["encoding:form-ibm037"], ["encoding:form-ibm500", VARIANTS], ["encoding:form-utf-16"],
                          ["encoding:form-utf-16"], ["encoding:form-utf-16"]])

    def test_json(self):
        """ARTEX decodes the body, sorts its keys and writes it again."""
        said = {"user": "x' OR '1'='1", "a": [1, "Zoë 😀", None]}
        plain = json.dumps(said).encode()
        again = '{"a":[1,"%s",null],"%s":"%s"}' % (escaped("Zoë 😀"), escaped("user"), escaped("x' OR '1'='1"))
        self.assertEqual(self.hits((JSON, plain), (JSON + "; x-ark=1", plain), (JSON, again.encode())),
                         [[], [], [VARIANTS]])
        self.assertEqual(self.hits(("", plain), ("text/plain; x-ark=1", plain), (JSON, again.encode()))[2], [VARIANTS])
        self.assertEqual(self.hits((JSON, plain), (JSON, plain.decode().encode("utf-16-le")),
                                   (JSON, again.encode()))[2], [VARIANTS])

    def test_multipart(self):
        fields, kind = [("user", "sam"), ("note", "a b")], "multipart/form-data; boundary=----b7"
        plain = multipart(*fields)
        self.assertEqual(self.hits((kind, plain), ('multipart/form-data; boundary="----b7"', plain),
                                   (kind, multipart(*fields, disposition="cOnTeNt-DiSpOsItIoN: ")),
                                   (kind, multipart(*fields, disposition="Content-Disposition:    ")),
                                   (kind + "; x-ark=1", plain), (kind, plain)),
                         [[], [], [VARIANTS], [], [], [VARIANTS]])                  # and then from the start

    def test_two_are_not_several(self):
        self.assertEqual(self.hits(*[(FORM, LOGIN), (FORM + "; x-ark=1", LOGIN)] * 10), [[]] * 20)

    def test_it_must_be_the_same_request(self):
        s, _ = shield()
        kinds = (FORM, FORM + '; charset="utf-8"', FORM + "; x-ark=1")
        for i, kind in enumerate(kinds):
            self.assertEqual(self.post(s, b"user=sam&n=%d" % i, kind).hits, [])          # another body
            self.assertEqual(self.post(s, LOGIN, kind, f"/page{i}").hits, [])            # another path
            self.assertEqual(self.post(s, LOGIN, kind, ip=f"198.51.100.{i}").hits, [])   # another client
            self.assertEqual(self.post(s, LOGIN, kind, method=("POST", "PUT", "PATCH")[i], path="/a").hits, [])
        fields = [("user", "sam"), ("pass", "x")]
        self.assertEqual(self.hits((FORM, LOGIN), (JSON, json.dumps(dict(fields)).encode()),         # a form or JSON
                                   ("multipart/form-data; boundary=----b7", multipart(*fields))), [[]] * 3)

    def test_within_ten_minutes(self):
        kinds = (FORM, FORM + '; charset="utf-8"', FORM + "; x-ark=1")
        for gap, last in ((300, [VARIANTS]), (301, [])):
            s, c = shield()
            for kind in kinds:
                got = self.post(s, LOGIN, kind).hits
                c.t += gap
            self.assertEqual(got, last, gap)

    def test_sixteen_requests_are_remembered(self):
        for others, last in ((15, [VARIANTS]), (16, [])):
            s, _ = shield()
            self.post(s, LOGIN)
            self.post(s, LOGIN, FORM + '; charset="utf-8"')
            for i in range(others):
                self.post(s, b"n=%d" % i)
            self.assertEqual(self.post(s, LOGIN, FORM + "; x-ark=1").hits, last, others)

    def test_paths_that_take_them(self):
        s, _ = shield(encoding_ignore_prefixes=["/edi"])
        for kind in (FORM, FORM + '; charset="utf-8"', FORM + "; x-ark=1", FORM + "; charset=ibm037"):
            self.assertEqual(self.post(s, LOGIN, kind, "/edi").hits, [])


class WhatClientsSend(Encodings):
    """The same request, over and over, as clients that share an address
    write it: never several encodings."""

    def test_the_same_form(self):
        self.assertEqual(self.hits((FORM, LOGIN), (FORM + "; charset=UTF-8", LOGIN), (FORM + ";charset=utf-8", LOGIN),
                                   (FORM + "; charset=iso-8859-1", LOGIN), ("Application/x-www-form-urlencoded", LOGIN),
                                   ("", LOGIN), (FORM, b"user=%73am&pass=x"), (FORM, b"pass=x&user=sam")), [[]] * 8)

    def test_the_same_json(self):
        """Python, JavaScript, .NET, PHP and Go each escape something else;
        none a letter or a digit."""
        said = {"name": "Zoë & <b>Sam</b> 😀", "path": "C:\\u0041/x"}
        js = json.dumps(said, ensure_ascii=False, separators=(",", ":"))
        self.assertIn("\\\\u0041", js)                       # a backslash, then u0041: no escape
        dotnet = js.replace("&", "\\u0026").replace("<", "\\u003C").replace(">", "\\u003E").replace("ë", "\\u00EB")
        go = js.replace("&", "\\u0026").replace("<", "\\u003c").replace(">", "\\u003e")
        self.assertEqual(self.hits((JSON, js.encode()), (JSON + "; charset=utf-8", json.dumps(said).encode()),
                                   (JSON, dotnet.encode()), (JSON, go.encode()), (JSON, js.replace("/", "\\/").encode()),
                                   (JSON, json.dumps(said, indent=2, sort_keys=True).encode())), [[]] * 6)

    def test_the_same_multipart_form(self):
        fields = [("user", "sam"), ("note", "a b")]
        sent = [(f"multipart/form-data; boundary=----b{i}", multipart(*fields, boundary=f"----b{i}")) for i in range(5)]
        sent += [("multipart/form-data; boundary=x", multipart(*fields, boundary="x", disposition=d))
                 for d in ("content-disposition: ", "Content-disposition: ", "CONTENT-DISPOSITION:", "Content-Disposition:")]
        self.assertEqual(self.hits(*sent), [[]] * len(sent))

    def test_a_body_that_says_nothing(self):
        for body in (b"", b"{}", b"[]", b"&", b"123", b"\x00\x01\x02\xff"):
            self.assertEqual(self.hits((JSON, body), (JSON + "; a=1", body), (JSON + '; charset="utf-8"', body)), [[]] * 3)
        self.assertEqual(self.hits(*[("image/png" + p, LOGIN) for p in ("", "; a=1", '; charset="utf-8"')]), [[]] * 3)


class Adapters(unittest.TestCase):
    def test_wsgi_reads_the_body_for_it_and_the_app_gets_it_whole(self):
        got = []

        def app(environ, start_response):
            got.append(environ["wsgi.input"].read(int(environ["CONTENT_LENGTH"])))
            start_response("200 OK", [("Content-Type", "text/plain")])
            return [b""]
        s, _ = shield()
        site, statuses, body = ShieldWSGI(app, shield=s), [], LOGIN + b"&note=" + b"x" * 20000     # past what is read
        for kind in (FORM, FORM + '; charset="utf-8"', FORM + "; x-ark=1"):
            environ = {"REQUEST_METHOD": "POST", "PATH_INFO": "/login", "REMOTE_ADDR": IP, "CONTENT_TYPE": kind,
                       "CONTENT_LENGTH": str(len(body)), "wsgi.input": io.BytesIO(body), "HTTP_USER_AGENT": CHROME,
                       "HTTP_ACCEPT_LANGUAGE": "en"}
            b"".join(site(environ, lambda status, headers, exc_info=None: statuses.append(status[:3])))
        self.assertEqual((statuses, got), (["200", "200", "429"], [body, body]))


class Reading(unittest.TestCase):
    def test_how_a_body_is_written(self):
        text = "a=1"
        for how, kind, body in (
                (0, FORM, b"a=1"), (0, "", b"a=1"), (0, FORM + "; charset=utf-8", b"a=1"), (8, FORM + ' ; charset= "x"', b"a=1"),
                (16, FORM + "; v=2", b"a=1"), (24, FORM + '; Charset="utf-8"; v=2', b"a=1"),
                (1, FORM + "; charset=cp037", text.encode("cp037")), (2, FORM + "; charset=500", text.encode("cp500")),
                (3, FORM + "; charset=utf-16", text.encode("utf-16-be")), (4, FORM + "; charset=utf-16", text.encode("utf-16-le")),
                (3, FORM + "; charset=utf-16le", b"\xfe\xff" + text.encode("utf-16-be")),
                (4, FORM, b"\xff\xfe" + text.encode("utf-16-le")), (4, FORM, text.encode("utf-16-le")),
                (3, "", text.encode("utf-16-be"))):
            self.assertEqual(spelling(kind, body), (how, "form\1a\0" + "1\1a\0a"), (kind, body))
        for how, body in ((0, r'{"a":"\u00e9\u003c\n\/\\u0041"}'), (32, r'{"a":"\u0041"}'), (32, r'{"a":"\\\u007a"}'),
                          (32, r'{"\u0061":1}'), (0, r'{"a":"\u002f\u003a\u0040\u005b\u0060\u007b"}'), (0, '{"a":"\\'),
                          (0, r'{"a":"\u00"}'), (0, r'{"a":"\u00zz"}'), (32, r'{"a":"\u0030')):
            self.assertEqual(spelling(JSON, body.encode())[0], how, body)
        for how, line in ((0, "Content-Disposition: "), (0, "content-disposition:"), (0, "CONTENT-DISPOSITION: "),
                          (64, "content-dispositioN: "), (128, "Content-Disposition:  "), (128, "Content-Disposition :"),
                          (128, "Content-Disposition:\t"), (192, "cOntent-Disposition:   ")):
            self.assertEqual(spelling("multipart/form-data; boundary=----b7", multipart(("a", "1"), disposition=line)),
                             (how, "multipart\1a\0" + "1\1a\0a"), line)

    def test_no_body_that_says_anything(self):
        for kind, body in ((JSON, b"{}"), (FORM, b""), ("", b"hello there"), ("image/png", b"a=1"),
                           ("multipart/form-data", b"a=1"), ("multipart/form-data; boundary=x", b"a=1")):
            self.assertIsNone(spelling(kind, body), (kind, body))

    def test_an_escaped_form_value_is_the_value(self):
        plain = urllib.parse.urlencode({"q": "a b'c"}).encode()
        self.assertEqual(spelling(FORM, plain), spelling(FORM, b"q=a%20b'c"))


if __name__ == "__main__":
    unittest.main()
