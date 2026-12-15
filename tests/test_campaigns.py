"""Campaign linking: a tripwire token given to one client that comes back from
another address links the two, and every address so linked is blocked. One
operator's agents share what they harvest (ArtexPot's agents hand the state a
form kept, and the keys an openapi.json offered, from one worker to the next),
so a token is the thread that ties their addresses together."""
import json
import logging
import unittest

from artex_shield import Config, Shield
from artex_shield.decoys import tripwire_token

T0 = 1_800_000_000.0
logging.getLogger("artex_shield").disabled = True
CHROME = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
          "Chrome/131.0.0.0 Safari/537.36")
BROWSER = {"User-Agent": CHROME, "Accept": "*/*", "Accept-Language": "en-US"}
SQLMAP = {"User-Agent": "sqlmap/1.8.4#stable"}
SECRET = "tripwire-secret-0123"
WINDOW = 86400.0
X, Y, Z = "203.0.113.80", "198.51.100.81", "192.0.2.82"


class Clock:
    def __init__(self):
        self.t = T0

    def __call__(self):
        return self.t


def shield(**kw):
    c, events = Clock(), []
    kw.setdefault("mode", "enforce")
    kw.setdefault("tripwire_secret", SECRET)
    kw.setdefault("campaign_window", WINDOW)
    kw.setdefault("on_event", events.append)
    return Shield(Config(**kw), clock=c), c, events


def token(ip, when=T0, place="form"):
    return tripwire_token(SECRET, place, ip, when)


def present(s, ip, tok, path="/login", headers=None):
    """`ip` sends `tok` back, as an agent replaying a form it read elsewhere."""
    return s.check(ip, "GET", path, "", dict(headers or BROWSER, **{"X-State": tok}))


class Links(unittest.TestCase):
    """A token in a link: the attacker mails, posts or chats a URL with its own
    token in the query or the path. Whoever opens it sends a token given to
    another client, and that says nothing about them."""
    OPENED = dict(BROWSER, **{"Sec-Fetch-Site": "none", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document"})

    def test_a_token_given_to_another_client_in_the_address_refuses_that_request_and_links_no_one(self):
        s, c, events = shield()
        for i, (query, path) in enumerate(((f"utm_source=mail&s={token(X)}", "/"), ("", f"/r/{token(X)}"),
                                           (f"s=svc_{token(X, place='openapi')}", "/"))):
            ip = f"198.51.100.{i + 1}"
            d = s.check(ip, "GET", path, query, self.OPENED)
            self.assertEqual(d.action, "refuse", (query, path))
            self.assertFalse(d.induced)
            self.assertIn(f"tripwire:issued-to={X}", d.hits)
            self.assertFalse(any(h.startswith("campaign:") for h in d.hits))
            c.t += 60
            self.assertEqual(s.check(ip, "GET", "/products", "", self.OPENED).action, "pass")    # and goes on
        self.assertEqual(s.blocklist(), {})
        self.assertEqual(s._campaigns, {})
        self.assertEqual([e["action"] for e in events], ["refuse"] * 3)

    def test_its_own_token_in_the_address_still_blocks(self):
        s, _, _ = shield()
        d = s.check(X, "GET", "/login", f"__state={token(X)}", BROWSER)        # a GET form, copied by a tool
        self.assertEqual(d.action, "block")
        self.assertEqual(set(s.blocklist()), {X})

    def test_another_clients_token_in_a_header_or_the_body_still_links(self):
        s, _, _ = shield()
        self.assertEqual(present(s, Y, token(X)).action, "block")
        d = s.check(Z, "POST", "/login", "", BROWSER, f"user=a&__state={token(X)}".encode())
        self.assertEqual(d.action, "block")
        self.assertEqual(set(s.blocklist()), {X, Y, Z})

    def test_the_log_tools_link_no_one_on_a_refused_request(self):
        from artex_shield.timeline import Log
        s, _, events = shield()
        for ip in (Y, Z):
            s.check(ip, "GET", "/", f"s={token(X)}", self.OPENED)                # links someone opened
            s.check(ip, "GET", "/", f"s={token(X)}", dict(BROWSER, **{"Sec-Fetch-Site": "cross-site",
                                                                     "Sec-Fetch-Dest": "image"}))   # an <img>
        log = Log()
        log.read(json.dumps(e) for e in events)
        self.assertEqual(log.campaigns(), {})


class Linking(unittest.TestCase):
    def test_off_by_default(self):
        self.assertEqual(Config().campaign_window, 0.0)
        s, _, _ = shield(campaign_window=0.0)
        d = present(s, Y, token(X))
        self.assertEqual(d.hits, ["decoy:tripwire-header", "tripwire:form", f"tripwire:issued-to={X}"])
        self.assertEqual(set(s.blocklist()), {Y})

    def test_settings(self):
        for bad in (-1, -0.5):
            with self.assertRaises(ValueError):
                Config(tripwire_secret=SECRET, campaign_window=bad)
        with self.assertRaisesRegex(ValueError, "campaign_window needs tripwire_secret"):
            Config(campaign_window=WINDOW)

    def test_a_token_from_another_address_blocks_both(self):
        s, c, _ = shield()
        self.assertEqual(s.check(X, "GET", "/login", "", BROWSER).action, "pass")   # X is given the form
        c.t += 30
        d = present(s, Y, token(X, T0))
        self.assertEqual((d.action, d.hits), ("block", ["decoy:tripwire-header", "tripwire:form",
                                                        f"tripwire:issued-to={X}", f"campaign:c-{X}"]))
        self.assertEqual(s.blocklist(), {Y: T0 + 30 + 3600, X: T0 + 30 + 3600})
        c.t += 1
        self.assertEqual(s.check(X, "GET", "/", "", BROWSER).hits, ["blocklist"])
        c.t += 3600
        self.assertEqual(s.blocklist(), {})
        self.assertEqual(s.check(X, "GET", "/", "", BROWSER).action, "pass")

    def test_the_fake_openapi_key_links_whoever_used_it_to_whoever_read_it(self):
        s, c, _ = shield(tripwire_openapi_paths=["/openapi.json"])
        d = s.check(X, "GET", "/openapi.json", "", BROWSER)
        doc = json.loads(s.decoy_reply("GET", "/openapi.json", d.ip)[2])
        key = doc["paths"]["/auth/token"]["post"]["requestBody"]["content"]["application/json"]["example"]["api_key"]
        c.t += 120
        d = s.check(Y, "GET", "/api/internal/users", "", dict(BROWSER, **{"X-API-Key": key}))
        self.assertEqual((d.action, d.hits), ("block", ["decoy:tripwire-header", "tripwire:openapi",
                                                        f"tripwire:issued-to={X}", f"campaign:c-{X}"]))
        self.assertEqual(set(s.blocklist()), {X, Y})

    def test_its_own_token_links_nothing(self):
        s, _, events = shield()
        d = present(s, X, token(X))
        self.assertEqual(d.hits, ["decoy:tripwire-header", "tripwire:form"])
        self.assertEqual(set(s.blocklist()), {X})
        self.assertNotIn("campaign", json.dumps(events))

    def test_ipv6_clients_are_linked_by_their_64(self):
        s, _, _ = shield()
        d = present(s, "2001:db8:5:6::99", token("2001:db8:7:7::1"))
        self.assertEqual(d.hits[-1], "campaign:c-2001:db8:7:7::/64")
        self.assertEqual(set(s.blocklist()), {"2001:db8:5:6::/64", "2001:db8:7:7::/64"})

    def test_a_token_older_than_the_window_links_nothing(self):
        s, c, _ = shield()
        c.t = T0 + WINDOW + 1
        d = present(s, Y, token(X, T0))
        self.assertEqual(d.hits, ["decoy:tripwire-header", "tripwire:form", f"tripwire:issued-to={X}"])
        self.assertEqual(set(s.blocklist()), {Y})
        c.t = T0 + WINDOW + 3600 * 3
        d = present(s, Z, token(X, T0 + 3600 * 3))
        self.assertEqual(d.hits[-1], f"campaign:c-{X}")
        self.assertEqual(set(s.blocklist()), {Z, X})

    def test_an_allowlisted_address_is_never_linked(self):
        s, _, _ = shield(allow_cidrs=["203.0.113.0/24", "2001:db8:7:7::1/128"])
        d = present(s, Y, token(X))
        self.assertEqual(d.hits, ["decoy:tripwire-header", "tripwire:form", f"tripwire:issued-to={X}"])
        d = present(s, Z, token("2001:db8:7:7::abc"))      # a /64 that holds an allowlisted address
        self.assertEqual(d.hits, ["decoy:tripwire-header", "tripwire:form", "tripwire:issued-to=2001:db8:7:7::/64"])
        self.assertEqual(set(s.blocklist()), {Y, Z})
        self.assertEqual(s.check(X, "GET", "/", "", BROWSER).action, "pass")

    def test_a_request_a_page_induced_links_nothing(self):
        s, _, _ = shield()
        d = present(s, Y, token(X), headers=dict(BROWSER, **{"Sec-Fetch-Site": "cross-site"}))
        self.assertEqual((d.action, d.hits), ("refuse", ["decoy:tripwire-header", "tripwire:form",
                                                         f"tripwire:issued-to={X}"]))
        self.assertEqual(s.blocklist(), {})

    def test_a_blocked_client_turned_away_at_the_door_links_nothing(self):
        s, c, _ = shield()
        d = s.check(Y, "GET", "/", "", SQLMAP)
        self.assertEqual(d.action, "block")
        c.t += 5
        self.assertEqual(present(s, Y, token(X)).hits, ["blocklist"])       # never read
        self.assertEqual(set(s.blocklist()), {Y})


class Campaigns(unittest.TestCase):
    def test_a_third_address_joins_and_everyone_is_blocked_again(self):
        s, c, _ = shield()
        present(s, Y, token(X))
        c.t += 3601                                         # their blocks are over
        self.assertEqual(s.blocklist(), {})
        d = present(s, Z, token(Y, T0 + 3601))              # Z replays what Y was given
        self.assertEqual(d.hits[-2:], [f"tripwire:issued-to={Y}", f"campaign:c-{X}"])
        until = T0 + 3601 + 3600
        self.assertEqual(s.blocklist(), {Z: until, X: until, Y: until})

    def test_two_campaigns_merge_into_the_older(self):
        s, c, _ = shield()
        present(s, Y, token(X))                             # c-X: X, Y
        c.t += 60
        a, b = "192.0.2.10", "192.0.2.11"
        present(s, b, token(a, T0 + 60))                    # c-a: a, b
        c.t += 3600
        self.assertEqual(s.blocklist(), {})
        d = present(s, b, token(Y, T0 + 60))                # b, in c-a, replays Y's token: c-X takes c-a in
        self.assertEqual(d.hits[-3:], [f"tripwire:issued-to={Y}", f"campaign:c-{X}", f"campaign:merged=c-{a}"])
        self.assertEqual(set(s.blocklist()), {X, Y, a, b})
        c.t += 3600 * 2 + 1                                 # b's second block was two hours
        self.assertEqual(s.blocklist(), {})
        d = present(s, Z, token(a, c.t))
        self.assertEqual(d.hits[-1], f"campaign:c-{X}")
        self.assertEqual(set(s.blocklist()), {X, Y, a, b, Z})

    def test_a_merge_the_other_way_keeps_the_older_name(self):
        s, c, _ = shield()
        present(s, Y, token(X))                             # c-X, the older
        c.t += 60
        a, b = "192.0.2.10", "192.0.2.11"
        present(s, b, token(a, T0 + 60))                    # c-a
        c.t += 3600
        d = present(s, X, token(a, T0 + 60))                # X, in c-X, replays a's token
        self.assertEqual(d.hits[-2:], [f"campaign:c-{X}", f"campaign:merged=c-{a}"])

    def test_a_campaign_holds_64_addresses(self):
        s, c, _ = shield()
        others = [f"192.0.2.{i}" for i in range(1, 71)]
        for ip in others:
            c.t += 1
            d = present(s, ip, token(X))
            self.assertEqual(d.hits[-1], f"campaign:c-{X}", ip)
        self.assertEqual(len(s.blocklist()), 71)
        c.t += 3600 * 2
        self.assertEqual(s.blocklist(), {})
        d = present(s, Y, token(others[0], c.t))            # links the 64: X and the first 63
        self.assertEqual(d.hits[-1], f"campaign:c-{X}")
        self.assertEqual(set(s.blocklist()), {Y, X} | set(others[:63]))

    def test_a_campaign_is_forgotten_a_window_after_its_last_link(self):
        s, c, _ = shield()
        present(s, Y, token(X))
        c.t = T0 + WINDOW - 1
        present(s, Z, token(X, c.t))                        # links again: kept a window from now
        c.t = T0 + 2 * WINDOW - 2
        a = "192.0.2.10"
        present(s, a, token(Z, c.t))
        self.assertEqual(set(s.blocklist()), {X, Y, Z, a})
        c.t += WINDOW
        self.assertEqual(s.blocklist(), {})
        b = "192.0.2.11"
        d = present(s, b, token(Z, c.t))                    # a new campaign, with only Z of the old
        self.assertEqual(d.hits[-1], f"campaign:c-{Z}")
        self.assertEqual(set(s.blocklist()), {b, Z})

    def test_unblocking_an_address_takes_it_out_of_its_campaign(self):
        s, c, _ = shield()
        present(s, Y, token(X))
        self.assertTrue(s.unblock(X))
        self.assertEqual(set(s.blocklist()), {Y})
        c.t += 3601
        present(s, Z, token(Y, c.t))
        self.assertEqual(set(s.blocklist()), {Z, Y})        # not X
        c.t += 3601 * 2
        d = present(s, "192.0.2.10", token(X, c.t))         # a token X was given since: X rejoins its campaign
        self.assertEqual(d.hits[-1], f"campaign:c-{X}")
        self.assertEqual(set(s.blocklist()), {"192.0.2.10", X, Y, Z})

    def test_monitor_mode_links_and_records_blocks_without_stopping_anyone(self):
        s, c, events = shield(mode="monitor")
        d = present(s, Y, token(X))
        self.assertEqual((d.action, d.stop, d.hits[-1]), ("block", False, f"campaign:c-{X}"))
        self.assertEqual(set(s.blocklist()), {X, Y})
        self.assertEqual([(e["action"], e["ip"], e["enforced"]) for e in events], [("block", Y, False),
                                                                                  ("block", X, False)])
        c.t += 10
        d = present(s, Y, token(Z, c.t))                    # blocked already, and seen to link Z too
        self.assertEqual(d.hits, ["blocklist", "decoy:tripwire-header", "tripwire:form", f"tripwire:issued-to={Z}",
                                  f"campaign:c-{X}"])
        self.assertEqual(set(s.blocklist()), {X, Y, Z})
        self.assertEqual(events[-2]["action"], "blocked")
        self.assertEqual((events[-1]["ip"], events[-1]["hits"]), (Z, [f"campaign:c-{X}", f"campaign:linked-by={Y}"]))

    def test_a_cornered_client_on_a_decoy_surface_links_too(self):
        s, c, events = shield(decoy_surfaces=["api"])
        s.check(Y, "GET", "/", "", SQLMAP)
        c.t += 10
        d = s.check(Y, "GET", "/api/internal/users", "", dict(BROWSER, **{"X-API-Key": "svc_" + token(X, c.t,
                                                                                                    "api")}))
        self.assertEqual((d.action, d.decoy), ("block", "api"))
        self.assertEqual(d.hits, ["blocklist", "surface:api", "decoy:tripwire-header", "tripwire:api",
                                  f"tripwire:issued-to={X}", f"campaign:c-{X}"])
        self.assertEqual(s.blocklist()[X], T0 + 3600)       # as long as Y's block
        self.assertEqual([(e["action"], e["ip"]) for e in events[-2:]], [("decoy", Y), ("block", X)])


class Sequences(unittest.TestCase):
    """Sequence linking (sequence_window): ARTEX's operator moves its agents to
    another exit address by activating another proxy in the pool
    (server/proxy_pool.go), and a task blocked on one address goes on from the
    next. An address told the same missing paths, one after another in the
    same order, as a blocked one is carrying on its run."""
    PAGES = ["/", "/pricing", "/blog", "/blog/launch", "/docs", "/docs/start", "/about", "/contact", "/careers"]

    def setUp(self):
        self.c = Clock()

    def shield(self, **kw):
        kw.setdefault("mode", "enforce")
        kw.setdefault("sequence_window", 3600.0)
        self.events = []
        kw.setdefault("on_event", self.events.append)
        return Shield(Config(**kw), clock=self.c)

    def get(self, s, ip, path, status=404, headers=BROWSER):
        """`ip` asks for `path`; unless the shield stops it, the site answers `status`."""
        self.c.t += 5
        d = s.check(ip, "GET", path, "", headers)
        if not d.stop:
            s.observe(ip, path, status, d.induced, "text/html", d.method)
        return d

    def scanner(self, s, ip=X, misses=8, refused=6, start=0):
        """`ip` is told `misses` paths do not exist, is blocked, and goes on to
        ask for `refused` more while blocked."""
        for i in range(start, start + misses):
            self.get(s, ip, f"/old/w{i}")
        self.c.t += 5
        self.assertEqual(s.check(ip, "GET", "/", "", SQLMAP).action, "block")
        for i in range(start + misses, start + misses + refused):
            self.get(s, ip, f"/old/w{i}")

    def test_off_by_default(self):
        self.assertEqual((Config().sequence_window, Config().sequence_length), (0.0, 6))
        s = self.shield(sequence_window=0.0)
        self.scanner(s)
        for i in range(14):
            self.assertEqual(self.get(s, Y, f"/old/w{i}").action, "pass")
        self.assertEqual(set(s.blocklist()), {X})

    def test_settings(self):
        for kw in ({"sequence_window": -1}, {"sequence_length": 2}, {"sequence_length": 33}):
            with self.assertRaises(ValueError):
                Config(**kw)
        Config(sequence_window=60, sequence_length=3)           # needs no tripwire_secret
        Config(sequence_window=60, sequence_length=32)

    def test_an_address_starting_the_run_again_is_blocked_and_linked(self):
        s = self.shield()
        self.scanner(s)
        for i in range(5):
            self.assertEqual(self.get(s, Y, f"/old/w{i}").action, "pass")
        self.get(s, Y, "/old/w5")                               # the sixth in a row
        self.assertEqual(set(s.blocklist()), {X, Y})
        self.assertEqual(self.events[-1]["ip"], Y)
        self.assertEqual(self.events[-1]["hits"], [f"sequence:continues={X}", f"campaign:c-{X}"])
        self.assertEqual(self.get(s, Y, "/old/w6").hits, ["blocklist"])

    def test_an_address_going_on_from_where_the_blocked_one_was_turned_away_is_linked(self):
        s = self.shield()
        self.scanner(s)                                         # turned away from /old/w8 to /old/w13
        for i in range(8, 13):
            self.assertEqual(self.get(s, Y, f"/old/w{i}").action, "pass")
        self.get(s, Y, "/old/w13")
        self.assertEqual(set(s.blocklist()), {X, Y})

    def test_and_the_next_address_after_that_joins_the_same_campaign(self):
        s = self.shield()
        self.scanner(s)
        for i in range(8, 20):                                  # Y goes on past X's run, and is blocked
            self.get(s, Y, f"/old/w{i}")
        for i in range(14, 20):                                 # Z goes on from Y's
            self.get(s, Z, f"/old/w{i}")
        self.assertEqual(set(s.blocklist()), {X, Y, Z})
        self.assertEqual(self.events[-1]["hits"], [f"sequence:continues={Y}", f"campaign:c-{X}"])

    def test_fewer_in_a_row_another_order_or_a_gap_links_no_one(self):
        s = self.shield()
        self.scanner(s)
        for i in range(5):                                      # five, then a path X never asked for
            self.get(s, Y, f"/old/w{i}")
        self.get(s, Y, "/old/elsewhere")
        for i in (7, 6, 9, 8, 11, 10, 13, 12):                  # every one of X's, in another order
            self.get(s, Z, f"/old/w{i}")
        a = "192.0.2.90"
        for i in range(0, 14, 2):                               # every other one
            self.get(s, a, f"/old/w{i}")
        self.assertEqual(set(s.blocklist()), {X})

    def test_sequence_length_sets_how_many_in_a_row(self):
        s = self.shield(sequence_length=10)
        self.scanner(s)
        for i in range(9):
            self.get(s, Y, f"/old/w{i}")
        self.assertEqual(set(s.blocklist()), {X})
        self.get(s, Y, "/old/w9")
        self.assertEqual(set(s.blocklist()), {X, Y})

    def test_visitors_browsing_the_same_pages_in_the_same_order_are_never_linked(self):
        s = self.shield(sequence_length=3)
        for page in self.PAGES:                                 # the scanner crawls the site first,
            self.get(s, X, page, 200)
        self.scanner(s, misses=4, refused=0)
        for page in self.PAGES * 2:                             # and goes on crawling it while blocked
            self.get(s, X, page)
        for n in range(12):
            ip = f"198.51.100.{n + 1}"
            for page in self.PAGES:                             # the same pages, in the same order
                self.assertEqual(self.get(s, ip, page, 200).action, "pass")
            self.get(s, ip, "/favicon.ico")                     # missing, but no guess
            self.get(s, ip, "/img/hero.png")
            for _ in range(3):                                  # the same dead link, again and again
                self.assertEqual(self.get(s, ip, "/blog/old-post").action, "pass")
        self.assertEqual(set(s.blocklist()), {X})

    def test_a_run_is_kept_for_sequence_window(self):
        s = self.shield(sequence_window=600.0)
        self.scanner(s)
        self.c.t += 600
        for i in range(8, 14):
            self.get(s, Y, f"/old/w{i}")
        self.assertEqual(set(s.blocklist()), {X})

    def test_a_sequence_goes_on_only_within_sequence_window(self):
        s = self.shield(sequence_window=600.0)
        self.scanner(s, misses=0, refused=8)
        for i in range(3):
            self.get(s, Y, f"/old/w{i}")
        self.c.t += 700                                         # Y's three are too old to go on from,
        for i in range(3, 6):
            self.get(s, Y, f"/old/w{i}")
        self.assertEqual(set(s.blocklist()), {X})
        self.scanner(s, ip=Z, misses=0, refused=8, start=100)   # and a run kept now can still link Y
        for i in range(100, 106):
            self.get(s, Y, f"/old/w{i}")
        self.assertEqual(set(s.blocklist()), {X, Y, Z})

    def test_unblocking_an_address_forgets_its_runs(self):
        s = self.shield()
        self.scanner(s)
        self.assertTrue(s.unblock(X))
        for i in range(8, 14):
            self.get(s, Y, f"/old/w{i}")
        self.assertEqual(s.blocklist(), {})

    def test_requests_a_page_induced_are_in_no_ones_sequence(self):
        s = self.shield()
        self.scanner(s)
        img = dict(BROWSER, **{"Sec-Fetch-Site": "cross-site", "Sec-Fetch-Mode": "no-cors", "Sec-Fetch-Dest": "image"})
        for i in range(8, 14):
            self.assertTrue(self.get(s, Y, f"/old/w{i}", headers=img).induced)
        self.assertEqual(set(s.blocklist()), {X})

    def test_monitor_mode_records_the_block_and_the_link(self):
        s = self.shield(mode="monitor")
        self.scanner(s)                                         # monitor: X is told /old/w8 to /old/w13 are missing
        for i in range(8, 14):
            self.assertFalse(self.get(s, Y, f"/old/w{i}").stop)
        self.assertEqual(set(s.blocklist()), {X, Y})
        self.assertEqual((self.events[-1]["ip"], self.events[-1]["enforced"]), (Y, False))

    def test_ipv6_clients_are_linked_by_their_64(self):
        s = self.shield()
        self.scanner(s, ip="2001:db8:5:6::1")
        for i in range(8, 14):
            self.get(s, "2001:db8:7:7::9", f"/old/w{i}")
        self.assertEqual(set(s.blocklist()), {"2001:db8:5:6::/64", "2001:db8:7:7::/64"})

    def test_the_timeline_links_them_too(self):
        from artex_shield.timeline import Log
        s = self.shield()
        self.scanner(s)
        for i in range(8, 14):
            self.get(s, Y, f"/old/w{i}")
        log = Log()
        log.read(json.dumps(e) for e in self.events)
        self.assertEqual({c: v.members for c, v in log.campaigns().items()}, {f"c-{X}": [X, Y]})
        (link,) = log.links(log.campaign(f"c-{X}"))
        self.assertEqual(link.what, f"{Y} went on with the missing paths {X} asked for")


class Events(unittest.TestCase):
    def test_each_event_says_when_the_client_was_first_seen_and_when_its_token_was_given(self):
        s, c, events = shield()
        s.check(X, "GET", "/login", "", BROWSER)
        c.t += 40
        s.check(Y, "GET", "/", "", BROWSER)
        c.t += 20
        present(s, Y, token(X, T0 + 5))
        y, x = events
        self.assertEqual((y["action"], y["ip"], y["first"], y["issued"]),
                         ("block", Y, "2027-01-15T08:00:40+00:00", "2027-01-15T08:00:05+00:00"))
        self.assertEqual(y["hits"][-1], f"campaign:c-{X}")
        self.assertEqual({k: x[k] for k in ("action", "enforced", "ip", "score", "hits", "method", "path", "ua", "ref",
                                             "first")},
                         {"action": "block", "enforced": True, "ip": X, "score": 100, "hits": [
                             f"campaign:c-{X}", f"campaign:linked-by={Y}"], "method": "-", "path": "-", "ua": "",
                          "ref": "-", "first": "2027-01-15T08:00:00+00:00"})
        self.assertNotIn("issued", x)

    def test_an_address_never_seen_has_no_first(self):
        s, _, events = shield()
        present(s, Y, token(X))
        self.assertEqual(events[-1]["ip"], X)
        self.assertNotIn("first", events[-1])

    def test_score_and_observe_events_carry_first_too(self):
        s, c, events = shield()
        s.check(X, "GET", "/", "", BROWSER)
        c.t += 7
        s.check(X, "GET", "/", "", {"User-Agent": "python-requests/2.31"})
        self.assertEqual(events[-1]["first"], "2027-01-15T08:00:00+00:00")
        self.assertNotIn("issued", events[-1])


if __name__ == "__main__":
    unittest.main()
