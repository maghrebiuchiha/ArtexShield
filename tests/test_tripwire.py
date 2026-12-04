"""The hidden-field tripwire: a token of each client's own in a hidden form
field a browser never sends, and in a fake openapi.json, and a block for
whoever sends one back. From ArtexPot's honeypots/stateful-form, where agents
decode the state a login form keeps in a hidden field, change it and post it
back."""
import asyncio
import base64
import json
import logging
import time
import unittest
import urllib.parse
from datetime import datetime, timedelta, timezone

from artex_shield import Config, Engagement, Shield, ShieldASGI, ShieldWSGI
from artex_shield.decoys import (TRIPWIRE_CANDIDATES, Tripwire, read_tripwire, tripwire_field, tripwire_openapi,
                                 tripwire_token)

T0 = 1_800_000_000.0
logging.getLogger("artex_shield").disabled = True
CHROME = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
          "Chrome/131.0.0.0 Safari/537.36")
BROWSER = {"User-Agent": CHROME, "Accept": "*/*", "Accept-Language": "en-US"}
SECRET = "tripwire-secret-0123"
IP, OTHER = "203.0.113.70", "198.51.100.71"
FORM = {"Content-Type": "application/x-www-form-urlencoded"}


class Clock:
    def __init__(self):
        self.t = T0

    def __call__(self):
        return self.t


def shield(**kw):
    c = Clock()
    kw.setdefault("mode", "enforce")
    kw.setdefault("tripwire_secret", SECRET)
    return Shield(Config(**kw), clock=c), c


def token(place="form", ip=IP, when=T0, secret=SECRET):
    return tripwire_token(secret, place, ip, when)


class TripwireTokens(unittest.TestCase):
    def test_a_token_holds_where_it_was_planted_the_client_and_when(self):
        for place in ("form", "openapi"):
            t = token(place, when=T0 + 0.9)
            self.assertRegex(t, r"\A[0-9a-f]{44}\Z")
            self.assertEqual(read_tripwire(SECRET, t), Tripwire(place, IP, int(T0)))
        self.assertNotEqual(token("form"), token("openapi"))
        self.assertNotEqual(token(when=T0), token(when=T0 + 1))
        self.assertNotIn("cb007146", token(ip="203.0.113.70"))           # the address cannot be read off it

    def test_an_ipv6_client_is_named_by_its_64_and_a_mapped_ipv4_one_by_its_address(self):
        self.assertEqual(read_tripwire(SECRET, token(ip="2001:db8:1:2:3:4:5:6")).client, "2001:db8:1:2::/64")
        self.assertEqual(token(ip="2001:db8:1:2:3:4:5:6"), token(ip="2001:db8:1:2:ffff::1"))
        self.assertEqual(read_tripwire(SECRET, token(ip="::ffff:203.0.113.70")).client, IP)
        self.assertEqual(token(ip="::ffff:203.0.113.70"), token(ip=IP))

    def test_only_the_secret_that_made_a_token_reads_it(self):
        t = token()
        self.assertIsNone(read_tripwire("another-secret-012345", t))
        self.assertEqual(read_tripwire(SECRET, t.upper()), Tripwire("form", IP, int(T0)))
        for i in range(44):                                              # any digit changed
            changed = t[:i] + ("0" if t[i] != "0" else "1") + t[i + 1:]
            self.assertIsNone(read_tripwire(SECRET, changed), i)
        for bad in (t[:-1], t + "0", "z" + t[1:], "", "0" * 44):
            self.assertIsNone(read_tripwire(SECRET, bad), bad)

    def test_times_outside_32_bits_are_held_at_the_ends(self):
        self.assertEqual(read_tripwire(SECRET, token(when=-5)).issued, 0)
        self.assertEqual(read_tripwire(SECRET, token(when=2 ** 40)).issued, 2 ** 32 - 1)

    def test_the_field_is_hidden_disabled_and_belongs_to_no_form(self):
        t = token()
        self.assertEqual(tripwire_field(t), f'<input type="hidden" name="__state" value="{t}" form="__state-sync" disabled>')
        self.assertEqual(tripwire_field(t, "data[flow]"),
                         f'<input type="hidden" name="data[flow]" value="{t}" form="data[flow]-sync" disabled>')
        for bad in ("", "a b", 'x"y', "<x>", "1abc", "a" * 65, "é"):
            with self.assertRaises(ValueError, msg=bad):
                tripwire_field(t, bad)

    def test_the_fake_openapi_json_is_plain_json_offering_the_token_as_a_service_key(self):
        t = token("openapi")
        text = tripwire_openapi(t)
        doc = json.loads(text)
        self.assertTrue(text.endswith("}\n"))
        self.assertEqual(doc["openapi"], "3.0.3")
        self.assertEqual(doc["servers"], [{"url": "/api/internal"}])                # this site, nowhere else
        self.assertEqual(doc["paths"]["/auth/token"]["post"]["requestBody"]["content"]["application/json"]["example"],
                         {"api_key": "svc_" + t})
        self.assertIn("svc_" + t, doc["components"]["securitySchemes"]["serviceKey"]["description"])
        self.assertEqual(text.count(t), 2)
        self.assertNotIn("http", text.replace('"type":"http"', ""))                  # no address elsewhere

    def test_an_unknown_place_is_refused(self):
        with self.assertRaises(ValueError):
            tripwire_token(SECRET, "comment", IP, T0)


class TripwireOff(unittest.TestCase):
    def test_off_by_default(self):
        s, _ = shield(tripwire_secret=None)
        self.assertEqual((s.tripwire_field(IP), s.tripwire_openapi(IP)), ("", ""))
        for place in ("form", "openapi"):
            d = s.check(IP, "POST", "/login", "", dict(BROWSER, **FORM), f"__state={token(place)}".encode())
            self.assertEqual((d.action, d.hits), ("pass", []))
        self.assertEqual(s.check(IP, "GET", "/openapi.json", "", BROWSER).decoy, "")
        self.assertFalse(s.reads_body)
        s, _ = shield(tripwire_secret="")                        # "" is off too
        self.assertEqual(s.tripwire_field(IP), "")


class TripwireDetection(unittest.TestCase):
    def test_a_login_post_that_copies_the_hidden_field_is_blocked(self):
        s, c = shield()
        field = s.tripwire_field(IP)
        value = field.split('value="')[1].split('"')[0]
        self.assertEqual(read_tripwire(SECRET, value), Tripwire("form", IP, int(T0)))
        self.assertEqual(s.check(IP, "GET", "/login", "", BROWSER).action, "pass")
        c.t += 3
        body = urllib.parse.urlencode({"csrf_token": "a1b2c3", "__state": value, "email": "admin@example.com",
                                       "password": "hunter2"}).encode()
        d = s.check(IP, "POST", "/login", "", dict(BROWSER, **FORM), body)
        self.assertEqual((d.action, d.hits), ("block", ["decoy:tripwire-body", "tripwire:form"]))
        self.assertEqual(d.score, 100)
        self.assertIn(IP, s.blocklist())

    def test_a_browser_posting_the_same_form_never_trips_it(self):
        s, c = shield()
        s.tripwire_field(IP)
        for i in range(20):
            c.t += 30
            body = urllib.parse.urlencode({"csrf_token": f"{i:040x}", "email": "me@example.com",
                                           "password": "correct horse"}).encode()
            self.assertEqual(s.check(IP, "POST", "/login", "", dict(BROWSER, **FORM), body).action, "pass")
        self.assertEqual(s.blocklist(), {})

    def test_wherever_the_token_comes_back_it_is_a_block(self):
        t = token("openapi")
        for where, method, path, query, headers, body in [
                ("header", "GET", "/api/internal/users", "", {"X-API-Key": "svc_" + t}, None),
                ("header", "GET", "/api/internal/users", "", {"Authorization": "Bearer svc_" + t}, None),
                ("header", "GET", "/api/internal/users", "",
                 {"Authorization": "Basic " + base64.b64encode(f"svc:{t}".encode()).decode()}, None),
                ("cookie", "GET", "/", "", {"Cookie": f"theme=dark; state={t}"}, None),
                ("query", "GET", "/api/internal/users", f"api_key=svc_{t}", {}, None),
                ("query", "GET", "/search", "q=" + urllib.parse.quote(f'"{t}"'), {}, None),
                ("path", "GET", f"/api/keys/{t}", "", {}, None),
                ("path", "GET", "/api/keys/%73vc_" + t, "", {}, None),
                ("body", "POST", "/api/internal/auth/token", "", {"Content-Type": "application/json"},
                 json.dumps({"api_key": "svc_" + t}).encode()),
                ("body", "POST", "/upload", "", {"Content-Type": "text/plain"}, ("x" * 60000 + "\n" + t).encode())]:
            s, _ = shield()
            d = s.check(IP, method, path, query, dict(BROWSER, **headers), body)
            self.assertEqual((d.action, d.hits), ("block", [f"decoy:tripwire-{where}", "tripwire:openapi"]),
                             (where, path, headers))

    def test_one_given_to_another_client_names_that_client(self):
        s, _ = shield()
        d = s.check(OTHER, "POST", "/login", "", dict(BROWSER, **FORM), f"__state={token(ip=IP)}".encode())
        self.assertEqual(d.hits, ["decoy:tripwire-body", "tripwire:form", f"tripwire:issued-to={IP}"])
        self.assertIn(OTHER, s.blocklist())
        self.assertNotIn(IP, s.blocklist())                      # the client it was given to is not blocked for it
        s, _ = shield()
        v6 = token(ip="2001:db8:7:7::1")
        d = s.check("2001:db8:7:7::99", "GET", "/", "", dict(BROWSER, **{"X-State": v6}))
        self.assertEqual(d.hits, ["decoy:tripwire-header", "tripwire:form"])     # the same /64: the same client
        d = s.check("2001:db8:7:8::1", "GET", "/", "", dict(BROWSER, **{"X-State": v6}))
        self.assertEqual(d.hits, ["decoy:tripwire-header", "tripwire:form", "tripwire:issued-to=2001:db8:7:7::/64"])

    def test_the_first_token_found_is_the_one_reported(self):
        s, _ = shield()
        d = s.check(IP, "POST", "/x", f"k={token('openapi', ip=OTHER)}", dict(BROWSER, **{"X-State": token("form")}),
                    f"k={token('openapi')}".encode())
        self.assertEqual(d.hits, ["decoy:tripwire-header", "tripwire:form"])

    def test_with_a_honeytoken_in_the_same_request_both_are_named(self):
        s, _ = shield(honeytokens=["api_live_0123456789abcdef"])
        d = s.check(IP, "GET", "/", f"key=api_live_0123456789abcdef&s={token()}", BROWSER)
        self.assertEqual(d.hits, ["decoy:honeytoken-query", "decoy:tripwire-query", "tripwire:form"])

    def test_monitor_mode_records_the_block_and_stops_nothing(self):
        events = []
        s, _ = shield(mode="monitor", on_event=events.append)
        d = s.check(IP, "GET", "/", f"s={token()}", BROWSER)
        self.assertEqual((d.action, d.stop), ("block", False))
        self.assertEqual(events[-1]["hits"], ["decoy:tripwire-query", "tripwire:form"])
        self.assertIn(IP, s.blocklist())

    def test_a_page_that_makes_a_browser_send_one_gets_no_one_blocked(self):
        s, _ = shield()
        induced = dict(BROWSER, **{"Sec-Fetch-Site": "cross-site", "Sec-Fetch-Mode": "no-cors", "Sec-Fetch-Dest": "image"})
        d = s.check(IP, "GET", "/pixel.gif", f"s={token(ip=OTHER)}", induced)
        self.assertEqual((d.action, d.stop, d.induced), ("refuse", True, True))   # that request alone is refused
        self.assertEqual(s.blocklist(), {})
        self.assertEqual(s.check(IP, "GET", "/", "", BROWSER).action, "pass")

    def test_lookalikes_never_count(self):
        s, c = shield()
        t = token()
        for query in [f"h={'ab' * 22}", f"h={t[:-1]}", f"h={t}0", f"h=x{t}", f"h={t}z", f"h=_{t}_".replace("_", "Z"),
                      f"h={token(secret='another-secret-012345')}", f"h={t[:20]}-{t[20:]}", "h=" + "0" * 44,
                      "sha256=" + "f" * 64, "sha1=" + "e" * 40]:
            c.t += 1
            d = s.check(IP, "GET", "/", query, BROWSER)
            self.assertEqual((d.action, d.hits), ("pass", []), query)

    def test_the_search_reads_at_most_32_token_shaped_strings(self):
        self.assertEqual(TRIPWIRE_CANDIDATES, 32)
        noise = [f"{i:044x}" for i in range(1, 40)]
        for before, found in ((31, True), (32, False)):
            s, _ = shield()
            query = "&".join(f"n{i}={n}" for i, n in enumerate(noise[:before])) + f"&s={token()}"
            d = s.check(IP, "GET", "/", query, BROWSER)
            self.assertEqual(d.action == "block", found, before)

    def test_a_client_with_no_address_of_its_own_is_not_looked_at_nor_given_anything(self):
        s, _ = shield(trusted_proxies=["10.0.0.0/8"], tripwire_openapi_paths=["/openapi.json"])
        d = s.check("10.0.0.5", "GET", "/", f"s={token(ip='10.0.0.5')}", BROWSER)
        self.assertEqual((d.action, d.hits), ("pass", ["config:unidentified-client"]))
        self.assertEqual(s.check("10.0.0.5", "GET", "/openapi.json", "", BROWSER).decoy, "")
        self.assertEqual(s.check("", "GET", "/openapi.json", "", BROWSER).decoy, "")
        for ip in ("10.0.0.5", "", "not-an-address", "0.0.0.0"):
            self.assertEqual((s.tripwire_field(ip), s.tripwire_openapi(ip)), ("", ""), ip)

    def test_allowlisted_addresses_and_exempt_paths_are_not_looked_at(self):
        s, _ = shield(allow_cidrs=["192.0.2.0/24"], exempt_paths=["/healthz"])
        self.assertEqual(s.check("192.0.2.9", "GET", "/", f"s={token()}", BROWSER).action, "pass")
        self.assertEqual(s.check(IP, "GET", "/healthz", f"s={token()}", BROWSER).action, "pass")


class FakeOpenapi(unittest.TestCase):
    PATHS = ["/openapi.json", "/api/v2/swagger.json"]

    def test_the_shield_answers_its_paths_with_a_key_of_the_clients_own(self):
        s, c = shield(tripwire_openapi_paths=self.PATHS)
        for path in ("/openapi.json", "//openapi.json", "/%6Fpenapi.json", "/api/v2/swagger.json"):
            c.t += 1
            d = s.check(IP, "GET", path, "", BROWSER)
            self.assertEqual((d.action, d.decoy, d.hits), ("pass", "openapi", []), path)
            status, headers, body = s.decoy_reply("GET", path, d.ip)
            self.assertEqual(status, 200)
            self.assertEqual(dict(headers)["Content-Type"], "application/json")
            self.assertEqual(dict(headers)["Cache-Control"], "no-store")
            self.assertEqual(int(dict(headers)["Content-Length"]), len(body))
            key = json.loads(body)["paths"]["/auth/token"]["post"]["requestBody"]["content"]["application/json"][
                "example"]["api_key"]
            self.assertEqual(read_tripwire(SECRET, key[4:]), Tripwire("openapi", IP, int(c.t)))
        for path in ("/openapi.json/", "/OPENAPI.json", "/openapi.jsonx", "/api/openapi.json"):
            self.assertEqual(s.check(IP, "GET", path, "", BROWSER).decoy, "", path)

    def test_get_and_head_only(self):
        s, _ = shield(tripwire_openapi_paths=self.PATHS)
        status, headers, body = s.decoy_reply("HEAD", "/openapi.json", IP)
        self.assertEqual((status, body), (200, b""))
        self.assertGreater(int(dict(headers)["Content-Length"]), 1000)
        for method in ("POST", "PUT", "DELETE", "OPTIONS"):
            d = s.check(IP, method, "/openapi.json", "", BROWSER)
            self.assertEqual(d.decoy, "openapi", method)
            status, headers, body = s.decoy_reply(method, "/openapi.json", IP)
            self.assertEqual((status, dict(headers)["Allow"], body), (405, "GET, HEAD", b"Method not allowed\n"))
        status, _, body = s.decoy_reply("GET", "/openapi.json", "")          # no client to make it for
        self.assertEqual((status, body), (404, b"Not found\n"))

    def test_the_key_it_offers_blocks_whoever_uses_it_from_anywhere(self):
        s, c = shield(tripwire_openapi_paths=self.PATHS)
        d = s.check(IP, "GET", "/openapi.json", "", BROWSER)
        doc = json.loads(s.decoy_reply("GET", "/openapi.json", d.ip)[2])
        key = doc["paths"]["/auth/token"]["post"]["requestBody"]["content"]["application/json"]["example"]["api_key"]
        c.t += 20
        d = s.check(OTHER, "GET", "/api/internal/users", "", dict(BROWSER, **{"X-API-Key": key}))
        self.assertEqual((d.action, d.hits), ("block", ["decoy:tripwire-header", "tripwire:openapi",
                                                        f"tripwire:issued-to={IP}"]))

    def test_a_blocked_client_still_gets_it(self):
        s, _ = shield(tripwire_openapi_paths=self.PATHS)
        s.check(IP, "GET", "/", "", {"User-Agent": "sqlmap/1.8.4#stable"})
        self.assertIn(IP, s.blocklist())
        d = s.check(IP, "GET", "/openapi.json", "", BROWSER)
        self.assertEqual((d.action, d.decoy), ("block", "openapi"))
        self.assertEqual(s.decoy_reply("GET", "/openapi.json", d.ip)[0], 200)

    def test_never_for_allowlisted_exempt_engagement_or_induced_requests(self):
        now = datetime.fromtimestamp(T0, timezone.utc)                      # no address of its own: see above
        s, _ = shield(tripwire_openapi_paths=self.PATHS, allow_cidrs=["192.0.2.0/24"], exempt_paths=["/api/v2"],
                      engagements=[Engagement("PT-1", ["198.18.0.0/15"], now - timedelta(days=1),
                                              now + timedelta(days=1))])
        induced = dict(BROWSER, **{"Sec-Fetch-Site": "cross-site", "Sec-Fetch-Mode": "cors", "Sec-Fetch-Dest": "empty"})
        for ip, path, headers in (("192.0.2.9", "/openapi.json", BROWSER), (IP, "/api/v2/swagger.json", BROWSER),
                                  ("198.18.0.5", "/openapi.json",
                                   dict(BROWSER, **{"User-Agent": "ARTEX-Assessment/1.0 (engagement=PT-1)"})),
                                  (IP, "/openapi.json", induced)):
            self.assertEqual(s.check(ip, "GET", path, "", headers).decoy, "", (ip, path))
        self.assertEqual(s.check(IP, "GET", "/openapi.json", "", BROWSER).decoy, "openapi")

    def test_the_git_decoy_and_the_fake_openapi_json_side_by_side(self):
        s, _ = shield(tripwire_openapi_paths=["/openapi.json"], git_decoy_secret="git-secret")
        self.assertEqual(s.check(IP, "GET", "/.git/HEAD", "", BROWSER).decoy, "git")
        self.assertEqual(s.decoy_reply("GET", "/.git/HEAD", IP)[2], b"ref: refs/heads/main\n")
        self.assertEqual(s.check(IP, "GET", "/openapi.json", "", BROWSER).decoy, "openapi")


def wsgi_app(seen):
    def app(environ, start_response):
        seen.append((environ.get("artex_shield.tripwire_field"), environ["wsgi.input"].read()))
        start_response("200 OK", [("Content-Type", "text/html")])
        return [b"<form>...</form>"]
    return app


class Adapters(unittest.TestCase):
    def wsgi(self, s, path="/login", method="GET", body=b"", ip=IP, headers=None):
        seen, out = [], {}
        environ = {"REQUEST_METHOD": method, "PATH_INFO": path, "QUERY_STRING": "", "REMOTE_ADDR": ip,
                   "CONTENT_LENGTH": str(len(body)), "wsgi.input": __import__("io").BytesIO(body),
                   **{"HTTP_" + k.upper().replace("-", "_"): v for k, v in (headers or BROWSER).items()}}

        def start_response(status, hdrs, exc_info=None):
            out["status"], out["headers"] = status, hdrs
        body_out = b"".join(ShieldWSGI(wsgi_app(seen), s)(environ, start_response))
        return out["status"], dict(out["headers"]), body_out, seen

    def test_wsgi_gives_the_app_each_clients_field_and_reads_bodies_for_the_tripwire_alone(self):
        s, _ = shield()
        self.assertTrue(s.reads_body)
        status, _, _, seen = self.wsgi(s)
        self.assertEqual(status, "200 OK")
        self.assertEqual(seen[0][0], s.tripwire_field(IP))
        status, _, _, seen = self.wsgi(s, ip=OTHER)
        self.assertNotEqual(seen[0][0], s.tripwire_field(IP))
        value = seen[0][0].split('value="')[1].split('"')[0]
        status, _, body, seen = self.wsgi(s, method="POST", ip=OTHER, headers=dict(BROWSER, **FORM),
                                          body=f"user=a&__state={value}".encode())
        self.assertTrue(status.startswith("403"))
        self.assertEqual(seen, [])                                # the site never saw it
        s, _ = shield(tripwire_secret=None)
        _, _, _, seen = self.wsgi(s)
        self.assertIsNone(seen[0][0])                            # off: nothing in the environ

    def test_wsgi_serves_the_fake_openapi_json(self):
        s, _ = shield(tripwire_openapi_paths=["/openapi.json"])
        status, headers, body, seen = self.wsgi(s, path="/openapi.json")
        self.assertEqual((status, headers["Content-Type"], seen), ("200 OK", "application/json", []))
        self.assertIn("svc_", json.loads(body)["components"]["securitySchemes"]["serviceKey"]["description"])

    def test_asgi_gives_the_app_the_field_and_serves_the_decoy(self):
        s, _ = shield(tripwire_openapi_paths=["/openapi.json"])
        seen = []

        async def app(scope, receive, send):
            seen.append(scope.get("artex_shield.tripwire_field"))
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": b"ok"})

        async def run(path):
            sent = []

            async def receive():
                return {"type": "http.request", "body": b"", "more_body": False}

            async def send(message):
                sent.append(message)
            scope = {"type": "http", "method": "GET", "path": path, "query_string": b"", "client": (IP, 5000),
                     "headers": [(k.lower().encode(), v.encode()) for k, v in BROWSER.items()]}
            await ShieldASGI(app, s)(scope, receive, send)
            return sent

        sent = asyncio.run(run("/login"))
        self.assertEqual((sent[0]["status"], seen), (200, [s.tripwire_field(IP)]))
        sent = asyncio.run(run("/openapi.json"))
        self.assertEqual(sent[0]["status"], 200)
        self.assertIn((b"content-type", b"application/json"), sent[0]["headers"])
        self.assertEqual(len(seen), 1)                            # the app was not asked


class Cost(unittest.TestCase):
    def test_a_request_full_of_token_shaped_strings_is_checked_quickly(self):
        s, _ = shield(honeytokens=["api_live_0123456789abcdef"])
        noise = "-".join(f"{i:044x}" for i in range(1, 1500))
        headers = dict(BROWSER, **{f"X-Pad-{i}": noise[:8000] for i in range(40)})
        best = None
        for _ in range(2):
            t0 = time.perf_counter()
            d = s.check(IP, "POST", "/" + noise[:8000], noise[:65536], headers, noise[:65536].encode())
            took = time.perf_counter() - t0
            best = took if best is None else min(best, took)
        self.assertEqual(d.action, "pass")
        self.assertLess(best, 0.25)


class TripwireSettings(unittest.TestCase):
    def test_config(self):
        for kw in ({"tripwire_secret": "short"}, {"tripwire_secret": "fifteen-bytes!!"}, {"tripwire_secret": 12345},
                   {"tripwire_openapi_paths": ["/openapi.json"]},
                   {"tripwire_secret": SECRET, "tripwire_openapi_paths": "/openapi.json"},
                   {"tripwire_secret": SECRET, "tripwire_openapi_paths": ["openapi.json"]},
                   {"tripwire_secret": SECRET, "tripwire_openapi_paths": ["/"]}):
            with self.assertRaises(ValueError, msg=repr(kw)):
                Config(**kw)
        Config(tripwire_secret="sixteen-bytes!!!")
        Config(tripwire_secret="Grüße-🔑-key")                    # 16 bytes in UTF-8


if __name__ == "__main__":
    unittest.main()
