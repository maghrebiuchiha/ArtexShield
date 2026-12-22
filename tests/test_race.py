"""Race bursts (Config.race_threshold): one state-changing request sent many
times at once, as ARTEX's RaceHTTP does by holding back the last byte of up
to 32 copies (wire/race.go). And what people and programs do that looks
like it, which never counts."""
import io
import json
import logging
import unittest

from artex_shield import Config, Shield, ShieldWSGI
from artex_shield.signatures import RELAY_HEADERS

T0 = 1_800_000_000.0
logging.getLogger("artex_shield").disabled = True
CHROME = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
          "Chrome/131.0.0.0 Safari/537.36")
# What an agent sends: a session's cookie and little else.
AGENT = {"User-Agent": CHROME, "Accept-Language": "en", "Cookie": "session=0a1b2c", "Content-Type": "application/json"}
# The site's own page, submitting a form or calling the API from a script.
PAGE = dict(AGENT, **{"Origin": "https://shop.example", "Referer": "https://shop.example/cart", "Host": "shop.example",
                      "Sec-Fetch-Site": "same-origin", "Sec-Fetch-Mode": "cors", "Sec-Fetch-Dest": "empty"})
COUPON = b'{"coupon":"WELCOME10"}'
IP = "203.0.113.251"
RACE = ["behavior:race-burst"]


class Clock:
    def __init__(self):
        self.t = T0

    def __call__(self):
        return self.t


def shield(**kw):
    clock = Clock()
    kw.setdefault("mode", "enforce")
    kw.setdefault("race_threshold", 10)
    return Shield(Config(**kw), clock=clock), clock


class Races(unittest.TestCase):
    def send(self, s, c, n, gap=0.002, ip=IP, method="POST", path="/api/redeem", query="", headers=AGENT, body=COUPON):
        """n copies, `gap` apart: what each was answered, and what it added."""
        out = []
        for i in range(n):
            c.t += gap if i else 0
            pick = [x(i) if callable(x) else x for x in (path, query, headers, body)]
            d = s.check(ip, method, pick[0], pick[1], pick[2], pick[3])
            out.append((d.action, d.hits))
        return out

    def quiet(self, **kw):
        """None of these adds anything."""
        s, c = shield(**{k: kw.pop(k) for k in ("race_threshold", "race_ignore_prefixes") if k in kw})
        n = kw.pop("n", 12)                             # two more than it takes
        self.assertEqual(self.send(s, c, n, **kw), [("pass", [])] * n)


class Bursts(Races):
    def test_off_by_default(self):
        self.assertEqual(Config().race_threshold, 0)
        s, _ = shield(race_threshold=0)
        self.assertFalse(s.reads_body)
        self.quiet(race_threshold=0)

    def test_the_tenth_copy_counts(self):
        s, c = shield()
        got = self.send(s, c, 10)
        self.assertEqual(got, [("pass", [])] * 9 + [("pass", RACE)])           # 40: a single burst of ten stops no one
        self.assertEqual(s.check(IP, "GET", "/", headers=AGENT).score, 40.0)

    def test_the_largest_burst_artex_sends_is_blocked(self):
        s, c = shield()
        got = [action for action, _ in self.send(s, c, 32)]
        self.assertEqual(got, ["pass"] * 19 + ["throttle"] * 5 + ["block"] * 8)

    def test_rounds(self):
        """RaceHTTP's `rounds`, with a request between them to set the state again."""
        s, c = shield()
        actions = []
        for _ in range(3):
            actions += [a for a, _ in self.send(s, c, 12)]
            c.t += 1.5
            s.check(IP, "GET", "/api/balance", headers=AGENT)
            c.t += 0.5
        self.assertEqual((actions[:12], actions[21], actions[-1]), (["pass"] * 12, "throttle", "block"))

    def test_each_method_that_changes_something(self):
        for method in ("POST", "PUT", "PATCH", "DELETE", "post"):
            s, c = shield()
            self.assertEqual(self.send(s, c, 10, method=method, body=None)[-1][1], RACE, method)
        for method in ("GET", "HEAD", "OPTIONS"):
            s, c = shield(method_matrix_threshold=0)
            self.assertEqual({tuple(h) for _, h in self.send(s, c, 32, method=method)}, {()}, method)

    def test_a_proxy_on_the_way_marks_each_one(self):
        """An X-Request-Id or CF-Ray of its own does not make a copy another request."""
        self.assertIn("x-request-id", RELAY_HEADERS)
        s, c = shield()
        got = self.send(s, c, 10, headers=lambda i: dict(AGENT, **{
            "X-Request-Id": f"{i:032x}", "CF-Ray": f"{i:x}-LHR", "X-Forwarded-For": f"203.0.113.251:{40000 + i}",
            "X-Amzn-Trace-Id": f"Root=1-{i}", "traceparent": f"00-{i:032x}-01"}))
        self.assertEqual(got[-1][1], RACE)

    def test_two_requests_raced_together(self):
        """`requests` instead of `single`: a transfer and a withdrawal, side by side."""
        s, c = shield()
        got = self.send(s, c, 20, path=lambda i: ("/api/transfer", "/api/withdraw")[i % 2])
        self.assertEqual([i for i, (_, h) in enumerate(got) if h], [18, 19])

    def test_among_eight_other_requests(self):
        for others, fires in ((7, True), (8, False)):
            s, c = shield()
            got = []
            for i in range(10):
                got += self.send(s, c, 1)
                for j in range(others):
                    self.send(s, c, 1, path=f"/other/{i}/{j}")
                c.t += 0.001
            self.assertEqual(got[-1][1], RACE if fires else [], others)

    def test_within_a_fifth_of_a_second(self):
        for gap, fires in ((0.0221, True), (0.0223, False), (0.05, False)):         # nine gaps between ten
            s, c = shield()
            self.assertEqual(any(h for _, h in self.send(s, c, 10 if gap < 0.03 else 40, gap=gap)), fires, gap)

    def test_the_window_slides(self):
        s, c = shield()
        self.send(s, c, 5)                                  # a few, long before: they do not count with the rest
        c.t += 0.25
        self.assertEqual([bool(h) for _, h in self.send(s, c, 10)], [False] * 9 + [True])
        s, c = shield()
        self.send(s, c, 1)                                  # one just before: it does not use up the window
        c.t += 0.19
        self.assertEqual([i for i, (_, h) in enumerate(self.send(s, c, 10)) if h], [9])

    def test_copies_out_of_order(self):
        """Threads and workers decide in another order than the copies came
        in: what counts is that ten lie within a fifth of a second."""
        for late, fires in ((0.5, False), (0.15, True)):
            s, c = shield()
            for i in range(9):
                c.t = T0 + late + i * 0.001
                self.assertEqual(s.check(IP, "POST", "/api/redeem", "", AGENT, COUPON).hits, [])
            c.t = T0                                         # the first to come is the last to be decided on
            self.assertEqual(s.check(IP, "POST", "/api/redeem", "", AGENT, COUPON).hits, RACE if fires else [], late)
            c.t = T0 + late + 0.01
            self.assertEqual(s.check(IP, "POST", "/api/redeem", "", AGENT, COUPON).hits, [] if fires else RACE, late)

    def test_the_threshold(self):
        for n in (8, 32):
            s, c = shield(race_threshold=n)
            self.assertEqual([i for i, (_, h) in enumerate(self.send(s, c, 32)) if h][0], n - 1)
        for bad in (-1, 1, 7, 33):
            with self.assertRaises(ValueError, msg=bad):
                Config(race_threshold=bad)
        for bad in (["graphql"], ["/"], "/graphql"):
            with self.assertRaises(ValueError, msg=bad):
                Config(race_ignore_prefixes=bad)

    def test_the_body_is_read_for_it(self):
        s, _ = shield()
        self.assertEqual((s.reads_body, s.body_limit), (True, 16384))

    def test_monitor_mode_only_says_so(self):
        s, c = shield(mode="monitor")
        self.assertFalse(any(s.check(IP, "POST", "/api/redeem", "", AGENT, COUPON).stop for _ in range(32)))


class ThePagesOfTheSite(Races):
    """A dashboard whose twelve widgets each ask the same GraphQL query, or
    a person hammering a button while the server stands still: soft."""

    def test_soft_and_never_more(self):
        s, c = shield()
        fired = 0
        for _ in range(12):                                  # the page loaded again and again, for twenty minutes
            got = self.send(s, c, 20, headers=PAGE, path="/graphql")
            self.assertEqual({a for a, _ in got}, {"pass"})
            fired += sum(h == RACE for _, h in got)
            c.t += 100
        self.assertGreater(fired, 1)
        self.assertLessEqual(fired, 2)                       # once a half-life

    def test_a_referer_says_it_too_on_plain_http(self):
        old = {k: v for k, v in PAGE.items() if not k.startswith("Sec-")}
        s, c = shield()
        for _ in range(5):
            self.assertEqual({a for a, _ in self.send(s, c, 32, headers=old)}, {"pass"})

    def test_hard_evidence_beside_it_counts(self):
        s, c = shield()
        s.check(IP, "GET", "/swagger.json", headers=AGENT)
        s.observe(IP, "/swagger.json", 404)                  # 25: a probe
        self.assertEqual(self.send(s, c, 10, headers=PAGE)[-1], ("throttle", RACE))

    def test_another_sites_page(self):
        """It made the browser send them: refused at most, and here not even that."""
        cross = dict(AGENT, **{"Sec-Fetch-Site": "cross-site", "Sec-Fetch-Mode": "no-cors", "Sec-Fetch-Dest": "empty"})
        s, c = shield()
        self.assertEqual({a for a, _ in self.send(s, c, 32, headers=cross)}, {"pass"})


class WhatNeverCounts(Races):
    def test_a_double_click(self):
        for headers in (AGENT, PAGE):
            for n, gap in ((2, 0.0), (2, 0.09), (3, 0.12), (30, 0.13)):            # and thirty as fast as one can
                self.quiet(n=n, gap=gap, headers=headers)

    def test_enter_held_down(self):
        self.quiet(n=60, gap=1 / 30)                         # a key repeats 30 times a second

    def test_trying_again(self):
        """A client gives up and tries again, seven times; the server stands
        still meanwhile and then reads them all at once."""
        self.quiet(n=7, gap=0.0)
        s, c = shield()
        for _ in range(20):
            self.assertEqual(self.send(s, c, 7, gap=0.0), [("pass", [])] * 7)
            c.t += 2

    def test_a_file_uploaded_in_parts(self):
        """Twelve parts at once, all zeros, as a disk image has them."""
        zeros = bytes(512)
        raw = dict(AGENT, **{"Content-Type": "application/octet-stream"})
        self.quiet(method="PUT", path="/upload/1", query=lambda i: f"partNumber={i}&uploadId=7", headers=raw, body=zeros)
        self.quiet(method="PUT", path="/upload/1", body=zeros,
                   headers=lambda i: dict(raw, **{"Content-Range": f"bytes {i * 512}-{i * 512 + 511}/6144"}))
        self.quiet(method="PATCH", path="/files/1", body=zeros, headers=lambda i: dict(raw, **{"Upload-Offset": str(i * 512)}))
        self.quiet(path="/upload", headers=lambda i: dict(raw, **{"Content-Type": f"multipart/form-data; boundary=----b{i}"}),
                   body=lambda i: b"------b%d\r\nContent-Disposition: form-data; name=\"f\"\r\n\r\n0\r\n------b%d--\r\n" % (i, i))

    def test_large_files_that_begin_alike(self):
        """Raw pictures of one size, one colour at the top: past what is read they differ, so nothing is said of them."""
        frame = b"BM" + b"w" * 16382                         # what the adapters hand over of each: the first 16 KB
        raw = dict(AGENT, **{"Content-Type": "image/bmp"})
        self.quiet(path="/frames", headers=raw, body=frame)
        self.quiet(path="/frames", headers=dict(raw, **{"Content-Length": "921654"}), body=frame[:500])    # cut short
        s, c = shield()                                      # one byte less is read whole
        self.assertEqual(self.send(s, c, 10, path="/frames", headers=raw, body=frame[:-1], gap=0.0)[-1][1], RACE)
        s, c = shield()
        self.assertEqual(self.send(s, c, 10, headers=dict(AGENT, **{"Content-Length": str(len(COUPON))}))[-1][1], RACE)

    def test_different_requests(self):
        self.quiet(body=lambda i: json.dumps({"item": i}).encode())
        self.quiet(path=lambda i: f"/api/items/{i}", method="DELETE", body=None)
        self.quiet(query=lambda i: f"item={i}")
        self.quiet(headers=lambda i: dict(AGENT, **{"Idempotency-Key": f"{i:032x}"}))
        self.quiet(headers=lambda i: dict(AGENT, Authorization=f"Bearer token-{i}"))

    def test_a_class_behind_one_address(self):
        """Twenty people press "buy" the moment the sale opens."""
        self.quiet(n=20, gap=0.0, headers=lambda i: dict(AGENT, Cookie=f"session={i:06x}"))

    def test_many_addresses(self):
        s, c = shield()
        for i in range(12):
            self.assertEqual(s.check(f"198.51.100.{i}", "POST", "/api/redeem", "", AGENT, COUPON).hits, [])

    def test_paths_where_it_is_normal(self):
        self.quiet(race_ignore_prefixes=["/graphql"], path="/graphql")
        self.quiet(race_ignore_prefixes=["/graphql"], path="/graphql/v2")
        s, c = shield(race_ignore_prefixes=["/graphql"])
        self.assertEqual(self.send(s, c, 10, path="/graphql/../api/redeem")[-1][1], RACE)


class Adapters(unittest.TestCase):
    def test_a_longer_prefix_with_honeytokens_set(self):
        s, _ = shield(honeytokens=["api_live_0123456789abcdef"])
        self.assertEqual(s.body_limit, 65536)
        for size, hits in ((16383, RACE), (16384, []), (60000, []), (65536, [])):
            for _ in range(10):
                d = s.check(IP, "POST", f"/{size}", "", AGENT, bytes(size))
            self.assertEqual(d.hits, hits, size)

    def test_wsgi(self):
        def app(environ, start_response):
            start_response("200 OK", [])
            return [environ["wsgi.input"].read()]
        s, c = shield()
        site, statuses = ShieldWSGI(app, shield=s), []
        for _ in range(20):
            c.t += 0.001
            out = b"".join(site({"REQUEST_METHOD": "POST", "PATH_INFO": "/api/redeem", "REMOTE_ADDR": IP,
                                 "CONTENT_TYPE": "application/json", "CONTENT_LENGTH": str(len(COUPON)),
                                 "wsgi.input": io.BytesIO(COUPON), "HTTP_USER_AGENT": CHROME, "HTTP_ACCEPT_LANGUAGE": "en"},
                                lambda status, headers, exc_info=None: statuses.append(status[:3])))
            self.assertTrue(out == COUPON or statuses[-1] == "429")
        self.assertEqual(statuses, ["200"] * 19 + ["429"])


if __name__ == "__main__":
    unittest.main()
