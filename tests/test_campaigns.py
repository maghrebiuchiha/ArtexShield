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
