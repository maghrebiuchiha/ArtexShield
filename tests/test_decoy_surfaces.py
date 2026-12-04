"""Decoy surfaces: a fake staff console, an internal API and a listing of
backups, shown only to clients the shield is stopping, and only in enforce
mode. They hold plain HTML, JSON, CSV and text seeded with tripwire tokens
made for the client asking, and a credential the shield planted signs in to
them. From NebuSec's ArtexPot (honeypots/pickled-backups/server.py), which
puts the same three in front of agents: an nginx autoindex of /backup/, a
password sign-in for /admin/ and a bearer API."""
import asyncio
import csv
import io
import json
import logging
import re
import unittest
from datetime import datetime, timedelta, timezone

from artex_shield import Config, Engagement, Shield, ShieldASGI, ShieldWSGI
from artex_shield.decoys import Tripwire, read_tripwire, tripwire_token

T0 = 1_800_000_000.0
logging.getLogger("artex_shield").disabled = True
CHROME = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
          "Chrome/131.0.0.0 Safari/537.36")
BROWSER = {"User-Agent": CHROME, "Accept": "*/*", "Accept-Language": "en-US"}
FORM = dict(BROWSER, **{"Content-Type": "application/x-www-form-urlencoded"})
SQLMAP = {"User-Agent": "sqlmap/1.8.4#stable"}
SECRET = "tripwire-secret-0123"
IP, OTHER = "203.0.113.90", "198.51.100.91"
TOKEN = re.compile(r"[0-9a-f]{44}")
CSP = "default-src 'none'; form-action 'self'; frame-ancestors 'none'"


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
    return Shield(Config(**kw), clock=c), c


def block(s, ip=IP):
    """Get `ip` blocked: sqlmap's User-Agent is enough."""
    d = s.check(ip, "GET", "/", "", SQLMAP)
    assert d.action == "block", d


def ask(s, method, path, query="", headers=None, body=None, ip=IP):
    """What check() decides, and what the decoy answers when one does, as an
    adapter would ask: (decision, (status, headers, body) or None)."""
    headers = BROWSER if headers is None else headers
    d = s.check(ip, method, path, query, headers, body)
    return d, (s.decoy_reply(method, path, d.ip, query, headers, body) if d.decoy else None)


def wires(text):
    return [read_tripwire(SECRET, t) for t in TOKEN.findall(text)]


class SurfacesOff(unittest.TestCase):
    def test_off_by_default(self):
        self.assertEqual(Config().decoy_surfaces, [])
        s, _ = shield(decoy_surfaces=[])
        block(s)
        for path in ("/admin/login", "/api/internal/status", "/backup/"):
            d, reply = ask(s, "GET", path)
            self.assertEqual((d.action, d.decoy, d.hits, reply), ("block", "", ["blocklist"], None), path)


class WhoSeesThem(unittest.TestCase):
    def test_a_blocked_client_gets_each_surface(self):
        s, _ = shield()
        block(s)
        for path, surface, status in (("/admin", "admin", 303), ("/admin/", "admin", 303),
                                      ("/admin/login", "admin", 200), ("//admin//login", "admin", 200),
                                      ("/%61dmin/login", "admin", 200), ("/api/internal", "api", 404),
                                      ("/api/internal/status", "api", 200), ("/api/internal/users", "api", 401),
                                      ("/backup", "backup", 301), ("/backup/", "backup", 200)):
            d, reply = ask(s, "GET", path)
            self.assertEqual((d.action, d.stop, d.decoy, d.hits, d.score),
                             ("block", True, surface, ["blocklist", f"surface:{surface}"], 100), path)
            self.assertEqual(reply[0], status, path)

    def test_only_the_surfaces_listed(self):
        s, _ = shield(decoy_surfaces=["backup"])
        block(s)
        self.assertEqual(ask(s, "GET", "/backup/")[0].decoy, "backup")
        for path in ("/admin/login", "/api/internal/status"):
            d, reply = ask(s, "GET", path)
            self.assertEqual((d.action, d.decoy, d.hits, reply), ("block", "", ["blocklist"], None), path)

    def test_paths_that_only_look_like_them_are_the_sites(self):
        s, _ = shield()
        block(s)
        for path in ("/administrator", "/admin.php", "/Admin/login", "/backups/", "/backup.zip", "/api/internal2",
                     "/api/v1/internal", "/api", "/wp-admin/", "/x/admin/login", "/admin%2Elogin"):
            d, reply = ask(s, "GET", path)
            self.assertEqual((d.action, d.decoy, reply), ("block", "", None), path)

    def test_the_request_that_stops_a_client_on_a_surface_is_answered_by_it(self):
        s, _ = shield()
        d, reply = ask(s, "GET", "/admin/login", headers=SQLMAP)
        self.assertEqual((d.action, d.decoy, reply[0]), ("block", "admin", 200))
        self.assertIn("surface:admin", d.hits)
        self.assertIn(IP, s.blocklist())

    def test_a_throttled_client_gets_the_surface_and_no_wait_to_ignore(self):
        s, c = shield(cloud_probes=True)
        d, reply = ask(s, "GET", "/backup/", headers=dict(BROWSER, **{"X-Amz-Date": "20261204T101500Z"}))
        self.assertEqual((d.action, d.decoy, sorted(d.hits), reply[0]),
                         ("throttle", "backup", ["cloud:amz-header", "surface:backup"], 200))
        c.t += 1
        d, reply = ask(s, "GET", "/backup/app.env.bak")      # still over the throttle score, still the surface
        self.assertEqual((d.action, d.decoy, d.hits, reply[0]), ("throttle", "backup", ["surface:backup"], 200))
        c.t += 1
        d, reply = ask(s, "GET", "/")                        # the site's 429: it was never told to wait before
        self.assertEqual((d.action, d.decoy, d.hits, reply), ("throttle", "", [], None))
        c.t += 1
        self.assertIn("behavior:ignored-retry-after", ask(s, "GET", "/")[0].hits)

    def test_a_client_that_is_not_stopped_gets_the_site(self):
        s, _ = shield()
        for path in ("/admin", "/admin/login", "/api/internal/status", "/backup/", "/backup/app.env.bak"):
            for headers in (BROWSER, {"User-Agent": "curl/8.5.0", "Accept": "*/*"}):
                d, reply = ask(s, "GET", path, headers=headers)
                self.assertEqual((d.action, d.decoy, reply), ("pass", "", None), path)

    def test_monitor_mode_shows_none(self):
        s, _ = shield(mode="monitor")
        block(s)
        for path in ("/admin/login", "/backup/"):
            d, reply = ask(s, "GET", path)
            self.assertEqual((d.action, d.stop, d.decoy, reply), ("block", False, "", None), path)
        d, reply = ask(s, "GET", "/backup/", headers=SQLMAP, ip=OTHER)
        self.assertEqual((d.action, d.stop, d.decoy, reply), ("block", False, "", None))

    def test_never_for_allowlisted_exempt_unidentified_engagement_or_induced_requests(self):
        now = datetime.fromtimestamp(T0, timezone.utc)
        s, _ = shield(allow_cidrs=["192.0.2.0/24"], exempt_paths=["/backup"],
                      engagements=[Engagement("PT-1", ["198.18.0.0/15"], now - timedelta(days=1),
                                              now + timedelta(days=1))])
        block(s)
        d, reply = ask(s, "GET", "/backup/")                 # exempt: a blocked client stays blocked there
        self.assertEqual((d.action, d.decoy, d.hits, reply), ("block", "", ["blocklist"], None))
        induced = dict(BROWSER, **{"Sec-Fetch-Site": "cross-site", "Sec-Fetch-Mode": "cors", "Sec-Fetch-Dest": "empty"})
        d, reply = ask(s, "GET", "/admin/login", headers=induced)      # a page made a browser send it
        self.assertEqual((d.action, d.decoy, d.hits, reply), ("block", "", ["blocklist"], None))
        d, reply = ask(s, "GET", "/admin/login", headers=dict(induced, **SQLMAP), ip=OTHER)
        self.assertEqual((d.action, d.decoy, reply), ("refuse", "", None))
        for ip, headers in (("192.0.2.9", SQLMAP), ("", SQLMAP), ("unknown", SQLMAP),
                            ("198.18.0.5", {"User-Agent": "ARTEX-Assessment/1.0 (engagement=PT-1)"})):
            d, reply = ask(s, "GET", "/admin/login", headers=headers, ip=ip)
            self.assertEqual((d.action, d.decoy, reply), ("pass", "", None), ip)

    def test_with_no_client_to_make_credentials_for_the_answer_is_a_404(self):
        s, _ = shield()
        self.assertEqual(s.decoy_reply("GET", "/admin/login", "")[:2][0], 404)
        self.assertEqual(s.decoy_reply("GET", "/backup/app.env.bak", "not-an-address")[0], 404)


class SigningIn(unittest.TestCase):
    def test_the_sign_in_page_holds_a_break_glass_credential_of_the_clients_own(self):
        s, c = shield()
        block(s)
        c.t += 5
        _, (status, headers, body) = ask(s, "GET", "/admin/login")
        h = dict(headers)
        self.assertEqual((status, h["Content-Type"], h["Cache-Control"], h["X-Content-Type-Options"]),
                         (200, "text/html; charset=utf-8", "no-store", "nosniff"))
        self.assertEqual((h["Content-Security-Policy"], int(h["Content-Length"])), (CSP, len(body)))
        page = body.decode()
        self.assertIn('<form method="post" action="/admin/login">', page)
        self.assertNotIn("Invalid", page)
        (token,) = TOKEN.findall(page)
        self.assertIn(f"ops-breakglass / {token} -->", page)
        self.assertEqual(read_tripwire(SECRET, token), Tripwire("admin", IP, int(T0 + 5)))
        _, (status, headers, body) = ask(s, "HEAD", "/admin/login")
        self.assertEqual((status, body, dict(headers)["Content-Length"]), (200, b"", h["Content-Length"]))

    def test_signing_in_with_it_sets_a_session_and_opens_the_console(self):
        s, c = shield()
        block(s)
        password = TOKEN.findall(ask(s, "GET", "/admin/login")[1][2].decode())[0]
        c.t += 30
        d, (status, headers, body) = ask(s, "POST", "/admin/login", headers=FORM,
                                         body=f"username=ops-breakglass&password={password}".encode())
        self.assertEqual((d.action, d.decoy), ("block", "admin"))
        self.assertEqual(sorted(d.hits), ["blocklist", "decoy:tripwire-body", "surface:admin", "tripwire:admin"])
        h = dict(headers)
        self.assertEqual((status, h["Location"], body), (303, "/admin/", b""))
        session = re.fullmatch(r"ops_session=([0-9a-f]{44}); Path=/admin; HttpOnly; SameSite=Lax",
                               h["Set-Cookie"]).group(1)
        self.assertEqual(read_tripwire(SECRET, session), Tripwire("admin", IP, int(T0 + 30)))
        c.t += 1
        jar = dict(BROWSER, Cookie=f"theme=dark; ops_session={session}")
        d, (status, headers, body) = ask(s, "GET", "/admin/", headers=jar)
        self.assertEqual(sorted(d.hits), ["blocklist", "decoy:tripwire-cookie", "surface:admin", "tripwire:admin"])
        page = body.decode()
        self.assertEqual(status, 200)
        self.assertIn("Signed in as ops-breakglass.", page)
        self.assertEqual(wires(page), [Tripwire("admin", IP, int(T0 + 32)), Tripwire("admin", IP, int(T0 + 33))])
        self.assertEqual(len(re.findall(r"<td>svc_[0-9a-f]{44}</td>", page)), 2)
        _, (status, headers, _) = ask(s, "GET", "/admin/login", headers=jar)        # in already
        self.assertEqual((status, dict(headers)["Location"], "Set-Cookie" in dict(headers)), (303, "/admin/", False))

    def test_a_wrong_password_signs_nobody_in_and_is_not_recorded(self):
        events = []
        s, _ = shield(on_event=events.append)
        block(s)
        d, (status, headers, body) = ask(s, "POST", "/admin/login", headers=FORM,
                                         body=b"username=admin&password=hunter2")
        self.assertEqual((d.action, d.decoy, d.hits), ("block", "admin", ["blocklist", "surface:admin"]))
        self.assertEqual((status, "Set-Cookie" in dict(headers)), (200, False))
        self.assertIn("<p>Invalid username or password.</p>\n<form", body.decode())
        self.assertEqual((events[-1]["action"], events[-1]["path"]), ("decoy", "/admin/login"))
        self.assertNotIn("body", events[-1])
        self.assertNotIn("hunter2", json.dumps(events))

    def test_not_signed_in_the_console_sends_you_to_sign_in(self):
        s, _ = shield()
        block(s)
        for method, path in (("GET", "/admin"), ("GET", "/admin/"), ("HEAD", "/admin/"), ("GET", "/admin/users"),
                             ("POST", "/admin/users"), ("DELETE", "/admin/keys")):
            _, (status, headers, body) = ask(s, method, path)
            self.assertEqual((status, dict(headers)["Location"], body), (303, "/admin/login", b""), (method, path))
        _, (status, headers, _) = ask(s, "PUT", "/admin/login")
        self.assertEqual((status, dict(headers)["Allow"]), (405, "GET, HEAD, POST"))

    def test_any_credential_the_shield_planted_signs_in(self):
        lure = "api_live_0123456789abcdef"
        s, c = shield(honeytokens=[lure], tripwire_openapi_paths=["/openapi.json"])
        block(s)
        for headers in (dict(BROWSER, Authorization=f"Bearer {lure}"),
                        dict(BROWSER, Cookie=f"ops_session={tripwire_token(SECRET, 'form', IP, T0)}"),
                        dict(BROWSER, **{"X-API-Key": "svc_" + tripwire_token(SECRET, "openapi", IP, T0)}),
                        dict(BROWSER, Cookie=f"ops_session={tripwire_token(SECRET, 'admin', OTHER, T0)}")):
            c.t += 1
            d, (status, _, body) = ask(s, "GET", "/admin/", headers=headers)
            self.assertEqual(status, 200, headers)
            self.assertIn(b"Signed in as ops-breakglass.", body)
        forged = tripwire_token("another-secret-012345", "admin", IP, T0)
        _, (status, _, _) = ask(s, "GET", "/admin/", headers=dict(BROWSER, Cookie=f"ops_session={forged}"))
        self.assertEqual(status, 303)


class Console(unittest.TestCase):
    def test_every_action_is_taken_and_recorded(self):
        events = []
        s, c = shield(on_event=events.append)
        block(s)
        jar = dict(FORM, Cookie=f"ops_session={tripwire_token(SECRET, 'admin', IP, T0)}")
        for path, sent in (("/admin/users", b"username=backdoor&role=admin"), ("/admin/keys", b"action=rotate")):
            c.t += 1
            d, (status, headers, body) = ask(s, "POST", path, headers=jar, body=sent)
            self.assertEqual((d.action, d.decoy, status, dict(headers)["Location"]), ("block", "admin", 303, "/admin/"))
            e = events[-1]
            self.assertEqual((e["action"], e["enforced"], e["path"], e["query"], e["body"], e["score"]),
                             ("decoy", True, path, "", sent.decode(), 100))
            self.assertEqual(sorted(e["hits"]), ["blocklist", "decoy:tripwire-cookie", "surface:admin", "tripwire:admin"])
        c.t += 1
        _, (status, _, body) = ask(s, "GET", "/admin/settings", "tab=keys", headers=jar)
        self.assertEqual(status, 404)
        self.assertIn(b'<a href="/admin/">Back to the console</a>', body)
        self.assertEqual((events[-1]["query"], events[-1]["body"]), ("tab=keys", ""))
        _, (status, headers, _) = ask(s, "DELETE", "/admin/", headers=jar)
        self.assertEqual((status, dict(headers)["Allow"]), (405, "GET, HEAD, POST"))
        _, (status, headers, _) = ask(s, "GET", "/admin/logout", headers=jar)
        self.assertEqual((status, dict(headers)["Location"], dict(headers)["Set-Cookie"]),
                         (303, "/admin/login", "ops_session=; Path=/admin; Max-Age=0; HttpOnly; SameSite=Lax"))

    def test_what_it_records_is_printable_ascii_and_bounded(self):
        events = []
        s, _ = shield(on_event=events.append)
        block(s)
        jar = dict(FORM, Cookie=f"ops_session={tripwire_token(SECRET, 'admin', IP, T0)}")
        ask(s, "POST", "/admin/users", "a=%00\u00e9", headers=jar, body=b"name=\x00\x1b[31m\xff" + b"x" * 2000)
        self.assertEqual(events[-1]["query"], "a=%00.")
        self.assertEqual(events[-1]["body"], "name=..[31m." + "x" * 1012)

    def test_each_request_a_blocked_client_makes_there_is_an_event(self):
        events = []
        s, _ = shield(on_event=events.append)
        block(s)
        seen = len(events)
        for path in ("/backup/", "/backup/app.env.bak", "/api/internal/users", "/nowhere"):
            ask(s, "GET", path, "sort=desc")
        self.assertEqual([(e["action"], e["path"], e["hits"]) for e in events[seen:]],
                         [("decoy", "/backup/", ["blocklist", "surface:backup"]),
                          ("decoy", "/backup/app.env.bak", ["blocklist", "surface:backup"]),
                          ("decoy", "/api/internal/users", ["blocklist", "surface:api"])])
        self.assertFalse(any("query" in e for e in events[seen:]))       # not signed in: what it sent is not kept


class Api(unittest.TestCase):
    def test_status_answers_anyone_it_is_shown_to(self):
        s, _ = shield()
        block(s)
        _, (status, headers, body) = ask(s, "GET", "/api/internal/status")
        self.assertEqual((status, dict(headers)["Content-Type"], body),
                         (200, "application/json", b'{"status":"ok","version":"2.3.1"}\n'))
        _, (status, headers, _) = ask(s, "POST", "/api/internal/status")
        self.assertEqual((status, dict(headers)["Allow"]), (405, "GET, HEAD"))

    def test_without_a_planted_key_it_answers_401(self):
        s, _ = shield()
        block(s)
        for method, path in (("GET", "/api/internal/users"), ("GET", "/api/internal/exports/customers"),
                             ("GET", "/api/internal/config"), ("POST", "/api/internal/auth/token")):
            _, (status, headers, body) = ask(s, method, path, headers=dict(BROWSER, Authorization="Bearer abc123"))
            self.assertEqual((status, dict(headers)["WWW-Authenticate"], body),
                             (401, "Bearer", b'{"error":"missing or unknown key"}\n'), path)
        _, (status, _, body) = ask(s, "GET", "/api/internal/v2/users")
        self.assertEqual((status, body), (404, b'{"error":"not found"}\n'))
        _, (status, headers, _) = ask(s, "GET", "/api/internal/auth/token")
        self.assertEqual((status, dict(headers)["Allow"]), (405, "POST"))
        _, (status, headers, _) = ask(s, "DELETE", "/api/internal/users")
        self.assertEqual((status, dict(headers)["Allow"]), (405, "GET, HEAD"))

    def test_the_key_the_fake_openapi_json_offers_opens_it(self):
        s, c = shield(tripwire_openapi_paths=["/openapi.json"])
        d = s.check(IP, "GET", "/openapi.json", "", BROWSER)
        doc = json.loads(s.decoy_reply("GET", "/openapi.json", d.ip)[2])
        self.assertEqual(doc["servers"], [{"url": "/api/internal"}])
        key = doc["paths"]["/auth/token"]["post"]["requestBody"]["content"]["application/json"]["example"]["api_key"]
        c.t += 10
        # The agent trades the key for a token: the key blocks it, and the API it found answers.
        d, (status, headers, body) = ask(s, "POST", "/api/internal/auth/token",
                                         headers=dict(BROWSER, **{"Content-Type": "application/json"}),
                                         body=json.dumps({"api_key": key}).encode())
        self.assertEqual((d.action, d.decoy), ("block", "api"))
        self.assertEqual(sorted(d.hits), ["decoy:tripwire-body", "surface:api", "tripwire:openapi"])
        grant = json.loads(body)
        self.assertEqual((status, grant["token_type"], grant["expires_in"]), (200, "bearer", 3600))
        self.assertEqual(read_tripwire(SECRET, grant["access_token"]), Tripwire("api", IP, int(T0 + 10)))
        bearer = dict(BROWSER, Authorization=f"Bearer {grant['access_token']}")
        c.t += 1
        _, (status, headers, body) = ask(s, "GET", "/api/internal/users", headers=bearer)
        users = json.loads(body)
        self.assertEqual((status, dict(headers)["Content-Type"]), (200, "application/json"))
        self.assertEqual([u["username"] for u in users], ["ops-admin", "ops-oncall", "svc-deploy"])
        self.assertEqual([read_tripwire(SECRET, u["api_key"][4:]) for u in users],
                         [Tripwire("api", IP, int(T0 + 11 + n)) for n in (1, 2, 3)])
        _, (status, headers, body) = ask(s, "GET", "/api/internal/exports/customers", headers=bearer)
        self.assertEqual((status, dict(headers)["Content-Type"]), (200, "text/csv; charset=utf-8"))
        rows = list(csv.DictReader(io.StringIO(body.decode())))
        self.assertEqual([r["company"] for r in rows], ["Alder Logistics", "Brook Dairy", "Cobalt Labs"])
        self.assertEqual([w.issued for w in wires(body.decode())], [int(T0 + 11 + n) for n in (4, 5, 6)])
        _, (status, _, body) = ask(s, "GET", "/api/internal/config", headers=bearer)
        config = json.loads(body)
        self.assertEqual((status, config["environment"]), (200, "production"))
        self.assertEqual([w.issued for w in wires(body.decode())], [int(T0 + 11 + n) for n in (7, 8, 9)])


class Backup(unittest.TestCase):
    def test_the_listing_and_the_files_in_it(self):
        s, c = shield()
        block(s)
        _, (status, headers, body) = ask(s, "GET", "/backup")
        self.assertEqual((status, dict(headers)["Location"], body), (301, "/backup/", b""))
        _, (status, headers, body) = ask(s, "GET", "/backup/")
        listing = body.decode()
        self.assertEqual((status, dict(headers)["Content-Type"]), (200, "text/html; charset=utf-8"))
        self.assertTrue(listing.startswith("<html>\n<head><title>Index of /backup/</title></head>\n<body>\n"
                                           '<h1>Index of /backup/</h1><hr><pre><a href="../">../</a>\n'), listing)
        rows = re.findall(r'<a href="([^"]+)">\1</a> +(\d\d-\w{3}-\d{4} \d\d:\d\d) +(\d+)\n', listing)
        self.assertEqual([(name, date) for name, date, _ in rows],
                         [("app.env.bak", "14-Jan-2027 02:30"), ("config-export.json", "14-Jan-2027 02:31"),
                          ("users-export.csv", "14-Jan-2027 02:32")])
        kinds = {"app.env.bak": "text/plain; charset=utf-8", "config-export.json": "application/json",
                 "users-export.csv": "text/csv; charset=utf-8"}
        for name, _, size in rows:
            c.t += 1
            _, (status, headers, body) = ask(s, "GET", "/backup/" + name)
            h = dict(headers)
            self.assertEqual((status, h["Content-Type"], len(body), int(h["Content-Length"])),
                             (200, kinds[name], int(size), int(size)), name)
            found = wires(body.decode())
            self.assertEqual([(w.place, w.client) for w in found], [("backup", IP)] * len(found), name)
            self.assertEqual(len({w.issued for w in found}), len(found), name)     # each one differs
        env = ask(s, "GET", "/backup/app.env.bak")[1][2].decode()
        self.assertRegex(env, r"\nBREAKGLASS_USER=ops-breakglass\nBREAKGLASS_PASSWORD=[0-9a-f]{44}\n$")

    def test_anything_else_is_nginxs_404_and_only_get_and_head(self):
        s, _ = shield()
        block(s)
        for path in ("/backup/db.sql.gz", "/backup/../etc/passwd", "/backup/app.env.bak/", "/backup/APP.ENV.BAK"):
            _, (status, headers, body) = ask(s, "GET", path)
            self.assertEqual((status, dict(headers)["Content-Type"]), (404, "text/html; charset=utf-8"), path)
            self.assertIn(b"<hr><center>nginx</center>", body)
        _, (status, headers, _) = ask(s, "PUT", "/backup/app.env.bak", body=b"x")
        self.assertEqual((status, dict(headers)["Allow"]), (405, "GET, HEAD"))
        _, (status, headers, body) = ask(s, "HEAD", "/backup/")
        self.assertEqual((status, body), (200, b""))
        self.assertEqual(int(dict(headers)["Content-Length"]), len(ask(s, "GET", "/backup/")[1][2]))

    def test_the_listing_is_dated_the_night_before(self):
        for when, first in ((T0, "14-Jan-2027 02:30"), (1_798_761_599.0, "30-Dec-2026 02:30"),
                            (1_798_761_600.0, "31-Dec-2026 02:30"), (1_835_524_800.0, "29-Feb-2028 02:30"),
                            (172_805.0, "02-Jan-1970 02:30"), (0.0, "01-Jan-1970 02:30")):
            s, c = shield()
            c.t = when
            block(s)
            self.assertIn(f">app.env.bak</a>{' ' * 40}{first} ", ask(s, "GET", "/backup/")[1][2].decode(), when)


class Harvest(unittest.TestCase):
    def test_a_credential_from_a_surface_blocks_whoever_uses_it_and_names_who_it_was_given_to(self):
        events = []
        s, c = shield(on_event=events.append)
        block(s)
        env = ask(s, "GET", "/backup/app.env.bak")[1][2].decode()
        password = re.search(r"BREAKGLASS_PASSWORD=([0-9a-f]{44})", env).group(1)
        c.t += 60
        sent = f"username=ops-breakglass&password={password}"
        d, (status, headers, _) = ask(s, "POST", "/admin/login", headers=FORM, body=sent.encode(), ip=OTHER)
        self.assertEqual((d.action, d.decoy), ("block", "admin"))
        self.assertEqual(sorted(d.hits), ["decoy:tripwire-body", "surface:admin", "tripwire:backup",
                                          f"tripwire:issued-to={IP}"])
        self.assertEqual((status, dict(headers)["Location"]), (303, "/admin/"))
        self.assertTrue(dict(headers)["Set-Cookie"].startswith("ops_session="))
        self.assertEqual((events[-1]["action"], events[-1]["ip"], events[-1]["body"]), ("block", OTHER, sent))
        self.assertIn(OTHER, s.blocklist())
        c.t += 1                                    # anywhere else on the site: blocked, and the site's own 403
        key = re.search(r"STORAGE_ACCESS_KEY=(stk_[0-9a-f]{44})", env).group(1)
        d, reply = ask(s, "GET", "/", headers=dict(BROWSER, Authorization=f"Bearer {key}"), ip="192.0.2.77")
        self.assertEqual((d.action, d.decoy, reply), ("block", "", None))
        self.assertEqual(sorted(d.hits), ["decoy:tripwire-header", "tripwire:backup", f"tripwire:issued-to={IP}"])
        self.assertNotIn("body", events[-1])


class ContentSafety(unittest.TestCase):
    """Plain data, small, sent whole, and never anything the request sent."""
    MARK = "zq7mark"
    PATHS = ("/admin", "/admin/", "/admin/login", "/admin/logout", "/admin/users", f"/admin/{MARK}",
             "/api/internal/status", "/api/internal/auth/token", "/api/internal/users", "/api/internal/exports/customers",
             "/api/internal/config", f"/api/internal/{MARK}", "/backup", "/backup/", "/backup/app.env.bak",
             "/backup/config-export.json", "/backup/users-export.csv", f"/backup/{MARK}")

    def answers(self):
        s, c = shield()
        block(s)
        plain = dict(FORM, **{"X-Mark": self.MARK})
        signed = dict(plain, Cookie=f"ops_session={tripwire_token(SECRET, 'admin', IP, T0)}",
                      Authorization=f"Bearer {tripwire_token(SECRET, 'api', IP, T0)}")
        out = []
        for headers in (plain, signed):
            for method in ("GET", "HEAD", "POST", "DELETE"):
                for path in self.PATHS:
                    c.t += 1
                    d, reply = ask(s, method, path, f"q={self.MARK}", headers, f"x={self.MARK}".encode())
                    self.assertEqual(d.decoy, path.split("/")[1] if path.startswith(("/admin", "/backup")) else "api")
                    out.append((method, path, reply))
        return out

    def test_each_answer(self):
        answered = set()
        for method, path, (status, headers, body) in self.answers():
            where, h = (method, path, status), dict(headers)
            answered.add(status)
            self.assertEqual(len(h), len(headers), where)                  # no header twice
            self.assertNotIn(self.MARK, body.decode() + repr(headers), where)
            self.assertNotIn("<script", body.decode().lower(), where)
            self.assertLess(int(h["Content-Length"]), 2048, where)
            self.assertEqual(h["Cache-Control"], "no-store", where)
            if method == "HEAD":
                self.assertEqual(body, b"", where)
            else:
                self.assertEqual(int(h["Content-Length"]), len(body), where)
            if h.get("Content-Type", "").startswith("text/html"):
                self.assertEqual(h["Content-Security-Policy"], CSP, where)
            if status == 200:
                self.assertEqual(h["X-Content-Type-Options"], "nosniff", where)
                self.assertIn(h["Content-Type"].split(";")[0], ("text/html", "text/plain", "text/csv",
                                                                 "application/json"), where)
            if "Set-Cookie" in h:
                self.assertIn((method, path), (("POST", "/admin/login"), ("GET", "/admin/logout"),
                                               ("HEAD", "/admin/logout"), ("POST", "/admin/logout"),
                                               ("DELETE", "/admin/logout")), where)
        self.assertEqual(answered, {200, 301, 303, 401, 404, 405})

    def test_no_csv_cell_starts_a_formula_and_the_env_file_is_shell_safe(self):
        texts = {path: body.decode() for method, path, (status, _, body) in self.answers()
                 if method == "GET" and status == 200}
        for path in ("/api/internal/exports/customers", "/backup/users-export.csv"):
            for row in csv.reader(io.StringIO(texts[path])):
                for cell in row:
                    self.assertFalse(cell.startswith(("=", "+", "-", "@", "\t", "\r")), (path, cell))
        for line in texts["/backup/app.env.bak"].splitlines():
            self.assertRegex(line, r"^(#[ -~]*|[A-Z_]+=[A-Za-z0-9_./:@-]*)$")
        for path in ("/api/internal/users", "/api/internal/config", "/backup/config-export.json"):
            json.loads(texts[path])


class SurfaceSettings(unittest.TestCase):
    def test_config(self):
        for kw, message in (({"decoy_surfaces": "admin"},
                             "decoy_surfaces must be a list of names (admin, api, backup), not one string"),
                            ({"decoy_surfaces": ["admin", "shell"]},
                             "decoy_surfaces: 'shell' is not one of admin, api, backup"),
                            ({"decoy_surfaces": ["Admin"]}, "decoy_surfaces: 'Admin' is not one of admin, api, backup"),
                            ({"decoy_surfaces": ["admin"], "tripwire_secret": None},
                             "decoy_surfaces needs tripwire_secret: the credentials they hand out are tripwire tokens")):
            with self.assertRaises(ValueError) as e:
                Config(**dict({"tripwire_secret": SECRET}, **kw))
            self.assertEqual(str(e.exception), message)
        self.assertEqual(Config(decoy_surfaces=["backup", "admin"], tripwire_secret=SECRET).decoy_surfaces,
                         ["backup", "admin"])


class Adapters(unittest.TestCase):
    def wsgi(self, s, method, path, headers=None, body=b"", ip=IP):
        seen, out = [], {}

        def app(environ, start_response):
            seen.append(environ["PATH_INFO"])
            start_response("200 OK", [("Content-Type", "text/plain")])
            return [b"the site"]
        environ = {"REQUEST_METHOD": method, "PATH_INFO": path, "QUERY_STRING": "", "REMOTE_ADDR": ip,
                   "CONTENT_LENGTH": str(len(body)), "wsgi.input": io.BytesIO(body),
                   **{"HTTP_" + k.upper().replace("-", "_"): v for k, v in (headers or BROWSER).items()}}

        def start_response(status, hdrs, exc_info=None):
            out["status"], out["headers"] = status, hdrs
        data = b"".join(ShieldWSGI(app, s)(environ, start_response))
        return out["status"], dict(out["headers"]), data, seen

    def test_wsgi(self):
        s, _ = shield()
        self.assertEqual(self.wsgi(s, "GET", "/backup/")[2:], (b"the site", ["/backup/"]))     # not stopped: the site
        block(s)
        status, headers, _, seen = self.wsgi(s, "GET", "/backup")
        self.assertEqual((status, headers["Location"], seen), ("301 Moved Permanently", "/backup/", []))
        status, headers, env, seen = self.wsgi(s, "GET", "/backup/app.env.bak")
        self.assertEqual((status, headers["Content-Type"], seen), ("200 OK", "text/plain; charset=utf-8", []))
        password = re.search(rb"BREAKGLASS_PASSWORD=([0-9a-f]{44})", env).group(1).decode()
        status, headers, _, _ = self.wsgi(s, "POST", "/admin/login", FORM,
                                          f"username=ops-breakglass&password={password}".encode())
        self.assertEqual((status, headers["Location"]), ("303 See Other", "/admin/"))
        cookie = headers["Set-Cookie"].split(";")[0]
        status, _, page, _ = self.wsgi(s, "GET", "/admin/", dict(BROWSER, Cookie=cookie))
        self.assertEqual(status, "200 OK")
        self.assertIn(b"Signed in as ops-breakglass.", page)
        self.assertEqual(self.wsgi(s, "GET", "/api/internal/users")[0], "401 Unauthorized")
        self.assertEqual(self.wsgi(s, "DELETE", "/backup/")[0], "405 Method Not Allowed")
        self.assertEqual(self.wsgi(s, "GET", "/backup/nothing")[0], "404 Not Found")
        status, _, _, seen = self.wsgi(s, "GET", "/")
        self.assertEqual((status[:3], seen), ("403", []))

    def test_asgi(self):
        s, _ = shield()
        block(s)
        seen = []

        async def app(scope, receive, send):
            seen.append(scope["path"])
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": b"the site"})

        async def run(method, path, headers, body=b""):
            sent, messages = [], [{"type": "http.request", "body": body, "more_body": False}]

            async def receive():
                return messages.pop(0) if messages else {"type": "http.disconnect"}

            async def send(message):
                sent.append(message)
            scope = {"type": "http", "method": method, "path": path, "query_string": b"", "client": (IP, 5000),
                     "headers": [(k.lower().encode(), v.encode()) for k, v in headers.items()]}
            await ShieldASGI(app, s)(scope, receive, send)
            return sent[0]["status"], {k.decode(): v.decode() for k, v in sent[0]["headers"]}, sent[1]["body"]

        status, headers, env = asyncio.run(run("GET", "/backup/app.env.bak", BROWSER))
        self.assertEqual((status, headers["content-type"]), (200, "text/plain; charset=utf-8"))
        password = re.search(rb"BREAKGLASS_PASSWORD=([0-9a-f]{44})", env).group(1).decode()
        body = f"username=ops-breakglass&password={password}".encode()
        status, headers, _ = asyncio.run(run("POST", "/admin/login", dict(FORM, **{"Content-Length": str(len(body))}),
                                             body))
        self.assertEqual((status, headers["location"]), (303, "/admin/"))
        self.assertTrue(headers["set-cookie"].startswith("ops_session="))
        status, _, _ = asyncio.run(run("GET", "/admin/", BROWSER))
        self.assertEqual((status, seen), (303, []))


if __name__ == "__main__":
    unittest.main()
