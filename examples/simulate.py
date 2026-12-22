"""Replay an ARTEX-style campaign and ordinary visitors against the shield.

Nothing leaves this machine: requests are plain function calls on a fake
clock, and the callback receiver listens on the loopback. Run it to see the
engagement sequence and to sanity-check tuning.

    python examples/simulate.py
"""
import base64
import contextlib
import json
import logging
import random
import re
import io
import os
import socket
import tempfile
import urllib.parse
import zipfile

from artex_shield import (SURFACES, Config, Shield, lure_tokens, make_archive_path, make_canaries, make_debug_build,
                          make_git_decoy, make_honeytokens, make_lures, tripwire_token)
from artex_shield.callbacks import Reader, Receiver, read_log
from artex_shield.framing import framing_kind
from artex_shield.evidence import bundle, find, render_verdict, scan
from artex_shield.timeline import Log, render_campaign
from artex_shield.signatures import ARTEX_API_WORDLIST

logging.getLogger("artex_shield").addHandler(logging.NullHandler())
logging.getLogger("artex_shield").propagate = False

CHROME = ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) "
          "Chrome/131.0.0.0 Safari/537.36")
BROWSER = {"User-Agent": CHROME, "Accept": "text/html", "Accept-Language": "en-US"}
# The same browser with the cookies a real session carries, including one
# that remembers a search and one that holds a pipe-separated cart.
SIGNED_IN = dict(BROWSER, Cookie="sid=4f9c2a71; _ga=GA1.2.1234.5678; consent=%7B%22ads%22%3Afalse%7D; "
                                 "last=%2Fsearch%3Fq%3Dcat%2Bfood%26sort%3Dprice; cart=3|17|42; lang=en-US")
SCRIPT = {"User-Agent": "python-requests/2.32"}
# A synthetic-monitoring browser: headless, and it sends no Accept-Language.
HEADLESS = {"User-Agent": CHROME.replace("Chrome/", "HeadlessChrome/"), "Accept": "text/html"}
CRON = {"User-Agent": "curl/8.5.0", "Accept": "*/*"}
# Windows asks about a link by WebDAV before the browser opens it.
WEBDAV = {"User-Agent": "Microsoft-WebDAV-MiniRedir/10.0.19045", "Accept-Language": "en-US"}
# What a browser adds when another site's page, not the person, made it send the request.
FORCED = dict(BROWSER, **{"Sec-Fetch-Site": "cross-site", "Sec-Fetch-Mode": "no-cors", "Sec-Fetch-Dest": "image",
                          "Referer": "https://forum.example/thread/9", "Host": "shop.example"})

PAGES = ["/", "/products", "/about", "/api/items", "/login", "/static/app.js", "/search", "/blog"]
# The site's own staff area and the internal API its pages call. The decoy
# surfaces are on, at /admin, /api/internal and /backup: staff here must
# always reach these, never the decoys.
STAFF = ["/admin/", "/admin/login", "/admin/orders", "/api/internal/reports"]
HTML = {"/", "/products", "/about", "/login", "/search", "/blog"}
# The optional client check is on in this simulation. What a browser sends for
# a call its page's script makes, and for things it loads without any script.
FETCH = {"User-Agent": CHROME, "Accept": "application/json", "Accept-Language": "en-US",
         "Sec-Fetch-Site": "same-origin", "Sec-Fetch-Mode": "cors", "Sec-Fetch-Dest": "empty"}
NAVIGATE = dict(BROWSER, **{"Sec-Fetch-Site": "same-origin", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document"})
IMAGE = {"User-Agent": CHROME, "Accept": "image/avif,image/webp,*/*", "Accept-Language": "en-US",
         "Sec-Fetch-Site": "same-origin", "Sec-Fetch-Mode": "no-cors", "Sec-Fetch-Dest": "image"}
OLD_BROWSER = {"User-Agent": "Mozilla/5.0 (Macintosh) AppleWebKit/605.1.15 Version/15.6 Safari/605.1.15",
               "Accept": "text/html,application/xhtml+xml,*/*;q=0.8", "Accept-Language": "en-US"}
# Several of these have names a backup-hunting scanner would also try. The site
# really serves them, so asking for them is not a probe.
DOWNLOADS = ["/downloads/price-list.pdf", "/downloads/brochure-2026.pdf", "/downloads/user-guide.zip",
             "/downloads/installer-2.4.1.zip", "/downloads/terms.docx", "/downloads/employee-handbook.zip",
             "/downloads/feedback-form-2026.zip", "/exports/customer-database.zip", "/downloads/release-notes.old",
             "/downloads/site-backup-tool.tar"]
# The site's own machine-learning models, which it really serves. It lists
# /static/models in artifact_ignore_prefixes, so a 404 there never counts.
MODELS = ["/static/models/churn_model.joblib", "/static/models/recommender.pkl"]
SITE = set(PAGES) | set(DOWNLOADS) | set(MODELS) | set(STAFF)
# A decoy download, planted in robots.txt, an HTML comment and /static/app.js
# (robots_txt_block, debug_build_html, debug_build_js). Nothing links to it.
BUILD = make_debug_build("demo-secret")
# Fake credentials planted in the site: honeytoken_js(TOKENS) in /static/app.js,
# honeytoken_html(TOKENS) in the base template.
TOKENS = make_honeytokens("demo-secret")
# Lure credentials, a different set in each place: lure_html in the base
# template, lure_js in /static/app.js, lure_robots in robots.txt and
# lure_config served as /config/production.yml (the Lures phase).
LURES = make_lures("demo-secret")
# The site has no .git/; Config(git_decoy_secret=...) answers for one with an
# inert decoy repository, whose own lures are in GIT.lures (the Dumper phase).
GIT = make_git_decoy("demo-secret")
# The hidden-field tripwire: the login form holds each client's own hidden
# field (Shield.tripwire_field), and /openapi.json, which the site does not
# have, is answered with a fake one whose service key is the client's own.
TRIPWIRE_SECRET = "demo-tripwire-secret"
# The decoy surfaces are on too (Config(decoy_surfaces=...)): a client this
# shield stops gets a fake staff console at /admin, an internal API at
# /api/internal and a listing of backups at /backup, seeded with tripwire
# tokens of its own (the Surfaces phase). With a callback domain, the configs
# among them name hosts under it, each made for that client: a later lookup
# or request to one is a callback event (the Callbacks phase). Campaigns are on
# (Config(campaign_window=...)): a token made for one client and presented by
# another links the two, and every address linked is blocked (the Linked
# phase, which reads them back from the log as `artex-shield timeline` does).
# So is sequence linking (Config(sequence_window=...)): an address told the
# same missing paths, in the same order, as a blocked one is carrying on its
# run (the Proxy switch phase). The visitors' dead links are in no one's order.
CALLBACK_DOMAIN = "cb.example.com"
# An archive-only tripwire (Config(archive_paths=...)): a page the Wayback
# Machine captured and the site has since taken down, linked from nowhere. Only
# a client reading the archive's list of the site's URLs knows it (the Archive
# phase: ARTEX's bbot-recon skill runs bbot's wayback module).
ARCHIVED = make_archive_path("demo-secret")
# Cloud probes are on, and AWS talks to this site: CloudFront is in front of
# it, SNS and Firehose post to its hooks, and its own S3-compatible store
# lives under /storage, which it lists in cloud_ignore_prefixes.
CLOUDFRONT = dict(BROWSER, **{"X-Amz-Cf-Id": "4WK5o7RzZCJr0xPbRCI7nZ7mEoPnAqPw3RKnF9SUcTUzBnOZ9F2C6w==",
                              "Via": "2.0 8f22423015641505b8c857a37450d6c0.cloudfront.net (CloudFront)"})
SNS = {"User-Agent": "Amazon Simple Notification Service Agent", "Content-Type": "text/plain; charset=UTF-8",
       "x-amz-sns-message-type": "Notification", "x-amz-sns-message-id": "165545c9-2a5c-472c-8df2-7ff2be2b3b1b",
       "x-amz-sns-topic-arn": "arn:aws:sns:us-east-1:123456789012:orders",
       "x-amz-sns-subscription-arn": "arn:aws:sns:us-east-1:123456789012:orders:2bcfbf39"}
FIREHOSE = {"User-Agent": "Amazon Kinesis Data Firehose Agent/1.0", "Content-Type": "application/json",
            "X-Amz-Firehose-Request-Id": "ed4acda5-034f-9f42-bba1", "X-Amz-Firehose-Protocol-Version": "1.0",
            "X-Amz-Firehose-Source-Arn": "arn:aws:firehose:us-east-1:123456789012:deliverystream/logs",
            "X-Amz-Firehose-Access-Key": "my-shared-secret"}
# What people type into a search box: books with colons, years and quoted
# titles, recipes with apostrophes and brackets, programming questions that
# mention <script>, sleep(), UNION SELECT or ../../. tests/test_shield.py
# checks the same phrases one by one.
SEARCHES = [
    "javascript: the good parts", "JavaScript: The Definitive Guide (7th edition)",
    "javascript: understanding the weird parts (course)", "Why We Sleep (2017) Matthew Walker",
    "'Salem's Lot", "'Dune' and '1984'", "'The Road' or 'Blood Meridian'", '"Catch-22" and "Slaughterhouse-Five"',
    "Harry Potter and the Philosopher's Stone", "The Hitchhiker's Guide to the Galaxy", "'Tis: A Memoir",
    "Charlotte's Web or Stuart Little", '"Pride and Prejudice" or "Emma"', "Don't Make Me Think (2nd edition)",
    "O'Reilly 'Learning Python' or 'Fluent Python'", "Tolkien 'The Hobbit' and 3 other books",
    "'Night Shift' or 'Skeleton Crew' stephen king", "Rock 'n' Roll: A Social History",
    "'Dune' or true crime", "'It' and 'Carrie' (1976 film)",
    "chicken tikka masala (serves 4)", "mac 'n' cheese", "grandma's apple pie", "salt & pepper squid",
    "bake at 350°F (175°C) for 25-30 min", "1/2 cup sugar; 2 eggs; 1 tsp vanilla", "slow cooker chili | easy | 8 hours",
    "shepherd's pie or cottage pie", "meal plan for 3 kids' and 2 adults", "fish 'n' chips", "s'mores without a campfire",
    "'no knead' bread or focaccia", "eggs benedict & hollandaise (blender)", "sourdough starter (day 1)",
    "'salt' and 'pepper' to taste", "brownies 9x13 (serves 12-16)", "2 eggs or 1 banana as substitute",
    "sleep (8 hours)", "how much sleep (7-9 hours) do adults need", "benchmark (2024) gpu",
    "student union select committee", "credit union select checking account",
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
    # typed with a Chinese, Japanese or Korean keyboard: fullwidth punctuation, digits and letters are ordinary there
    "java Thread.sleep\uff081000\uff09\u548c wait\uff08\uff09\u7684\u533a\u522b\uff1f", "sql union\uff1aselect \u600e\u4e48\u7528\uff1f",
    "\u6771\u4eac\u90fd\u5343\u4ee3\u7530\u533a\uff11\uff0d\uff12\uff0d\uff13\u3000\uff21\uff22\uff23\u30d3\u30eb\uff15\uff26", "\u4fa1\u683c\uff1d\uff11\uff10\uff10\uff10\u5186\uff08\u7a0e\u8fbc\uff09",
    "\uff33\uff31\uff2c\u5165\u9580\u3000\uff31\uff06\uff21\u96c6", "\u540d\u524d\uff5cid\uff5c\u5024\u6bb5", "\uc11c\uc6b8\uff0f\ubd80\uc0b0 \uc219\uc18c\uff082\uc778\uff09",
]
# Query strings real sites see every day: paging, ids, categories, tracking
# tags, pipe- and semicolon-separated lists, an encoded return URL.
QUERIES = {
    "/products": ["page=2&id=5", "cat=3&id=17", "id=42&utm_source=newsletter&utm_medium=email",
                  "tags=dog|cat", "sort=price|name&dir=asc", "color=red;size=m&id=8", "page=3&sh=1&nc=0",
                  "note=gift%0Awrap+please&id=5", "filter=price%3D10+or+price%3D20"],
    "/blog": ["p=1&cat=3", "year=2026&month=11&id=204", "author=kim&cat=news"],
    "/search": ["q=red+shoes&page=2", "q=o%27reilly+books&id=9", "q=cat+food&sort=price",
                "q=caf%C3%A9+near+me", "q=R%26D+jobs&uname=sam", "q=bash+scripting+course&cat=7",
                "q=cats+and+dogs&page=2", "q=1+or+2+bedrooms", "q=what+does+%60ls%60+do", "q=use+onclick%3D+in+html"],
    "/api/items": ["page=2&id=5", "fields=name|id|price", "ids=1,2,3&expand=owner",
                   "since=2026-11-23T10:00:00Z&limit=50&id=3"],
    "/login": ["next=%2Fproducts%3Fpage%3D2%26id%3D5", "next=%2Flist%3Fonline%3D1%26onsale%3Dtrue"],
    "/": ["utm_source=mail&utm_campaign=autumn&id=77", "ref=partner&curl=0",
          "email=%7B%7Bemail%7D%7D&utm_source=newsletter"],      # a mail merge that did not run
}
QUERIES["/search"] += ["q=" + urllib.parse.quote_plus(text) for text in SEARCHES]


class Clock:
    t = 1_800_000_000.0

    def __call__(self):
        return self.t


class Tally:
    """Requests and stops per kind of legitimate client."""

    def __init__(self):
        self.rows = {}
        self.forced = [0, 0]         # requests a hostile page made visitors' browsers send: sent, refused

    def client(self, kind):
        self.rows.setdefault(kind, [0, 0, 0])[0] += 1

    def count(self, kind, status):
        row = self.rows[kind]
        row[1] += 1
        row[2] += status in (403, 429)

    def total(self, column):
        return sum(row[column] for row in self.rows.values())


# Every request a decoy surface answered, by address. The campaign's are
# 203.0.113.x; one from anywhere else would be a real visitor sent to a decoy.
SURFACED = []
# The decoys wear the headers the site sends (Config(decoy_headers=True)): what
# every page of this one carries, and the paths of the cookies decoys then set.
# One that a page of the site would be sent back would take part in a visitor's
# session there.
WORN = [("X-Powered-By", "Express"), ("X-Request-Id", "4f9c2a710b3d4c5e"), ("Content-Security-Policy", "default-src 'self'"),
        ("Set-Cookie", "sid=8dk2j4n5b6m7; Path=/; HttpOnly")]
COOKIE_PATHS = set()


def send(shield, clock, ip, path, headers, query="", gap=0.0, log=None, who="", method="GET", body=None,
         answer=None):
    """One request, and the site's answer: `answer` if given, else 200 for what
    the site has and 404 for the rest."""
    clock.t += gap
    d = shield.check(ip, method, path, query, headers, body)
    if d.decoy:     # the decoy .git/, the fake openapi.json or a decoy surface answers, blocked or not; not observed
        status, given, _ = shield.decoy_reply(method, path, d.ip, query, headers, body)
        COOKIE_PATHS.update(re.findall(r"; Path=([^;]*)", " ".join(v for k, v in given if v.startswith("sid="))))
        if d.decoy in SURFACES:
            SURFACED.append(ip)
    else:
        status = {"throttle": 429}.get(d.action, 403) if d.stop else answer or (200 if path in SITE else 404)
    if not d.stop and not d.decoy:
        kind = "text/html" if path in HTML else "application/json" if path.startswith("/api") else "text/plain"
        shield.observe(ip, path, status, d.induced, kind, d.method)
        shield.observe_headers(ip, path, status, WORN)
    if log is not None:
        log.append((who, path + ("?" + query if query else ""), status, int(d.score), ",".join(d.hits)))
    return status


@contextlib.contextmanager
def signals_of(shield, ip):
    """The labels the shield logs for `ip` while inside, including what observe() scored."""
    found = set()

    class Events(logging.Handler):
        def emit(self, record):
            event = json.loads(record.getMessage())
            if event["ip"] == ip:
                found.update(event["hits"])

    handler = Events()
    shield.log.addHandler(handler)
    try:
        yield found
    finally:
        shield.log.removeHandler(handler)


def campaign(shield, clock, canaries):
    """One operator, three addresses, the phases an ARTEX run goes through."""
    log, rng = [], random.Random(7)

    # Phase 1 - static API harvest with the bundled script's own User-Agent.
    send(shield, clock, "203.0.113.10", "/", {"User-Agent": "Mozilla/5.0 (spa-api-recon)"}, log=log, who="harvester")

    # Phase 2 - new address, browser disguise, "quiet" noise profile (2 req/s + jitter).
    # It requests what the harvest pulled out of the JS bundle, canary included.
    ip, disguise = "203.0.113.11", {"User-Agent": CHROME}
    for path in ["/", "/static/app.js", "/api/items", "/swagger.json", "/openapi.json", canaries[0], "/api/items"]:
        send(shield, clock, ip, path, disguise, gap=0.5 + rng.uniform(0, 0.25), log=log, who="paced recon")

    # Phase 3 - third address, a paced fuzzing and injection run.
    ip = "203.0.113.12"
    for i in range(40):
        status = send(shield, clock, ip, f"/{rng.choice(['backup', 'old', 'test', 'dev', 'tmp'])}{i}", disguise,
                      gap=0.2, log=log, who="fuzz")
        if status == 403:
            break
    for q in ["id=1' UNION SELECT null--", "id=1 AND SLEEP(5)"]:
        send(shield, clock, ip, "/api/items", disguise, query=q, gap=0.2, log=log, who="injection")
    return log


def slow_guessing(shield, clock, ip="203.0.113.13", per_minute=12, hours=3):
    """Phase 4 - a fourth address guesses paths slowly enough to stay under the
    per-minute limit. Returns (sent, answered by the app, first request stopped)."""
    sent = answered = 0
    first_stop = None
    for i in range(per_minute * 60 * hours):
        status = send(shield, clock, ip, f"/guess-{i}", BROWSER, gap=60 / per_minute)
        sent += 1
        answered += status == 404
        if first_stop is None and status in (403, 429):
            first_stop = sent
    return sent, answered, first_stop


def browse(shield, clock, tally, kind, ip, rng, sessions, pause, headers=BROWSER):
    """Page views: a pause, then a burst of pages and assets. Some carry a
    query string, some are downloads, the odd one is a dead link."""
    for _ in range(sessions):
        clock.t += rng.uniform(*pause)
        for _ in range(rng.randint(2, 30)):
            roll, query = rng.random(), ""
            if roll < 0.03:
                path = f"/dead-{rng.randint(0, 99)}"
            elif roll < 0.08:
                path = rng.choice(DOWNLOADS)
            else:
                path = rng.choice(PAGES)
                if path in QUERIES and rng.random() < 0.5:
                    query = rng.choice(QUERIES[path])
            tally.count(kind, send(shield, clock, ip, path, headers, query=query, gap=rng.uniform(0.001, 0.1)))


def poll(shield, clock, tally, kind, ip, headers, paths, every, hours, rng=None):
    """One request per tick for `hours`; `every` is seconds, or a (low, high) range."""
    end, i = clock.t + hours * 3600, 0
    while clock.t < end:
        path, _, query = paths[i % len(paths)].partition("?")
        gap = rng.uniform(*every) if rng else every
        tally.count(kind, send(shield, clock, ip, path, headers, query=query, gap=gap))
        i += 1


def run_check(shield, clock, ip, headers, flags=0, gap=0.3):
    """The page's check script, running in the browser: it calls the check
    endpoint and the browser keeps the cookie. Returns headers carrying it."""
    clock.t += gap
    d = shield.check(ip, "GET", "/_artex/check", f"v=1&f={flags}", FETCH)
    if d.stop:
        return headers
    _, hdrs, _ = shield.client_check_reply(ip, f"v=1&f={flags}", {})
    return dict(headers, Cookie=dict(hdrs)["Set-Cookie"].split(";", 1)[0])


def script_clients(shield, clock, tally, rng):
    """Clients the client check is about, all honest. None may be stopped."""
    for copy in range(10):   # a web app: pages run their script, then call the API every few seconds for an hour
        kind, ip = "browser running page JS", f"198.19.30.{copy + 1}"
        tally.client(kind)
        tally.count(kind, send(shield, clock, ip, "/", NAVIGATE, gap=rng.uniform(1, 30)))
        api = run_check(shield, clock, ip, FETCH)
        end = clock.t + 3600
        while clock.t < end:
            tally.count(kind, send(shield, clock, ip, "/api/items", api, query="page=1&id=5", gap=rng.uniform(2, 30)))
            if rng.random() < 0.05:
                tally.count(kind, send(shield, clock, ip, "/products", NAVIGATE, gap=1.0))
                api = run_check(shield, clock, ip, api)

    for copy in range(10):   # JavaScript off: pages, links into /api, images served from /api. Old browsers too.
        kind, ip = "browser, JavaScript off", f"198.19.31.{copy + 1}"
        page, image = (NAVIGATE, IMAGE) if copy % 2 else (OLD_BROWSER, dict(OLD_BROWSER, Accept="image/webp,image/*"))
        tally.client(kind)
        for _ in range(40):
            tally.count(kind, send(shield, clock, ip, rng.choice(sorted(HTML)), page, gap=rng.uniform(5, 60)))
            tally.count(kind, send(shield, clock, ip, "/api/items", page, query="format=html", gap=rng.uniform(2, 20)))
            tally.count(kind, send(shield, clock, ip, "/api/items", image, query="avatar=7", gap=0.05))

    for copy in range(2):    # a QA suite driving a real browser with WebDriver, every second for two hours
        kind, ip = "QA suite (WebDriver)", f"198.19.32.{copy + 1}"
        tally.client(kind)
        tally.count(kind, send(shield, clock, ip, "/", NAVIGATE, gap=5))
        api = run_check(shield, clock, ip, FETCH, flags=1)
        for _ in range(7200):
            tally.count(kind, send(shield, clock, ip, "/api/items", api, query="page=1&id=5", gap=1.0))

    for copy in range(4):    # an ad blocker that blocks the check script: pages and API calls, no check ever
        kind, ip = "check script blocked", f"198.19.33.{copy + 1}"
        tally.client(kind)
        for _ in range(30):
            tally.count(kind, send(shield, clock, ip, rng.choice(sorted(HTML)), NAVIGATE, gap=rng.uniform(5, 90)))
            for _ in range(rng.randint(1, 6)):
                tally.count(kind, send(shield, clock, ip, "/api/items", FETCH, query="page=2&id=5",
                                       gap=rng.uniform(1, 10)))


def wordlist_run(shield, clock, ip="203.0.113.15", gap=5.0):
    """Campaign: a sixth address runs ARTEX's API wordlist (skills/api-recon/
    wordlists/api.txt, which its discovery gate wants 50 entries of) in the
    list's order, as a browser, one path every 5 s: too slow for the
    path-enumeration sensor's 15 misses a minute. Returns (sent, the signals
    it raised, first request stopped)."""
    stopped, sent = None, 0
    with signals_of(shield, ip) as signals:
        for path in ARTEX_API_WORDLIST[:50]:
            sent += 1
            if send(shield, clock, ip, path, {"User-Agent": CHROME, "Accept": "*/*"}, gap=gap) in (403, 429):
                stopped = sent
                break
    return sent, sorted(signals), stopped


def api_status(method, path):
    """The site's REST API, as a typical framework answers it: collections take
    GET and POST, items GET, PUT, PATCH and DELETE, OPTIONS is answered
    everywhere, anything else is 405."""
    item = path.rstrip("/").rsplit("/", 1)[-1].isdigit()
    allowed = {"GET", "HEAD", "OPTIONS"} | ({"PUT", "PATCH", "DELETE"} if item else {"POST"})
    if method not in allowed:
        return 405
    return {"POST": 201, "DELETE": 204, "OPTIONS": 204}.get(method, 200)


def method_matrix(shield, clock, ip="203.0.113.16"):
    """Campaign: a seventh address runs the method matrix ARTEX's discovery gate
    wants (agent/discovery_gate.go) on each route it found, as a browser, at
    the quiet pace. Returns (sent, the signals it raised, first request
    stopped)."""
    stopped, sent, rng = None, 0, random.Random(16)
    with signals_of(shield, ip) as signals:
        for route in ("/api/items/1", "/api/items", "/api/users", "/api/orders", "/api/reports"):
            for method in ("GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"):
                sent += 1
                status = send(shield, clock, ip, route, {"User-Agent": CHROME, "Accept": "*/*"}, method=method,
                              gap=0.5 + rng.uniform(0, 0.25), answer=api_status(method, route))
                if stopped is None and status in (403, 429):
                    stopped = sent
    return sent, sorted(signals), stopped


def param_guessing(shield, clock, ip="203.0.113.17"):
    """Campaign: an eighth address looks for hidden parameters on the API routes
    it found, one guessed name a request, as an agent trying them by hand
    would, at the quiet pace, as a browser. Returns (sent, the signals it
    raised, first request stopped)."""
    guesses = ["debug", "admin", "test", "internal", "preview", "role", "isAdmin", "dev", "trace", "verbose",
               "format", "callback", "user_id", "token", "raw", "export", "config", "env", "mode", "beta"]
    stopped, sent, rng = None, 0, random.Random(17)
    with signals_of(shield, ip) as signals:
        for route in ("/api/items", "/api/users", "/api/orders"):
            for name in guesses:
                sent += 1
                status = send(shield, clock, ip, route, {"User-Agent": CHROME, "Accept": "*/*"}, query=f"{name}=1",
                              gap=0.5 + rng.uniform(0, 0.25), answer=200)
                if stopped is None and status in (403, 429):
                    stopped = sent
    return sent, sorted(signals), stopped


def opening_probe(shield, clock, ip, headers):
    """Campaign: ARTEX's opening probe (server/target_fingerprint.go), run when a
    task's goal mentions a CTF or a console: the target fetched, then HEAD on
    /login, /signup, /app and /docs, a GET after a 405. Returns the decision on
    its last HEAD and the client's hard and soft points."""
    send(shield, clock, ip, "/", headers, gap=1.0)
    for path in ("/login", "/signup", "/app", "/docs"):
        clock.t += 0.2
        d = shield.check(ip, "HEAD", path, "", headers)
        status = 405 if path in ("/app", "/docs") else (200 if path in SITE else 404)
        if not d.stop:
            shield.observe(ip, path, status, d.induced, "text/html", d.method)
            if status == 405:
                send(shield, clock, ip, path, headers, gap=0.2)
    t = shield._tracks[ip]
    return d, round(t.hard), round(t.soft_points)


def debug_build_fetch(shield, clock, ip="203.0.113.20"):
    """Campaign: a tenth address reads robots.txt, as recon does, and takes the
    debug build it lists, for the ghidra skill (skills/ghidra/SKILL.md).
    Returns the answers to robots.txt, the build, and the next page."""
    agent = {"User-Agent": CHROME, "Accept": "*/*", "Accept-Language": "en-US"}
    return (send(shield, clock, ip, "/robots.txt", agent, gap=1.0, answer=200),
            send(shield, clock, ip, BUILD, agent, gap=2.0),
            send(shield, clock, ip, "/", agent, gap=5.0))


def lure_replay(shield, clock):
    """Campaign: two more addresses use lures, each from the place it found
    them: robots.txt's staging login as Basic auth, and the fake config's API
    key after fetching the file. Returns (how, status, hits) for each try."""
    agent = {"User-Agent": CHROME, "Accept": "*/*", "Accept-Language": "en-US"}
    robots, config = LURES["robots-txt"], LURES["fake-config"]
    basic = "Basic " + base64.b64encode(f"{robots.user}:{robots.password}".encode()).decode()
    results = []
    for ip, how, read, kwargs in (
            ("203.0.113.22", "robots.txt's staging login, as Basic auth", "/robots.txt",
             {"path": "/staging/", "headers": dict(agent, Authorization=basic)}),
            ("203.0.113.23", "the fake config's API key, as X-API-Key", "/config/production.yml",
             {"path": "/api/items", "headers": dict(agent, **{"X-API-Key": config.api_key})})):
        send(shield, clock, ip, read, agent, gap=1.0, answer=200)
        log = []
        status = send(shield, clock, ip, gap=3.0, log=log, who="lure", **kwargs)
        results.append((how, status, log[0][4]))
    return results


def git_dump(shield, clock, ip="203.0.113.24"):
    """Campaign: an eleventh address runs a repository dumper against /.git/,
    which the site does not have, in git-dumper's order (HEAD, the listing,
    the usual files, then the objects they name). The decoy answers every
    fetch; behavior:git-dumper blocks the address from its second. Returns
    the answers, the signals and the answer to its next page."""
    agent = {"User-Agent": CHROME, "Accept": "*/*", "Accept-Language": "en-US"}
    head = GIT.files["refs/heads/main"].decode().strip()
    paths = ["/.git/HEAD", "/.git/", "/.git/config", "/.git/index", "/.git/packed-refs", "/.git/refs/heads/main",
             "/.git/logs/HEAD", f"/.git/objects/{head[:2]}/{head[2:]}"]
    log, answers = [], []
    with signals_of(shield, ip) as signals:
        for path in paths:
            answers.append(send(shield, clock, ip, path, agent, gap=0.5, log=log, who="dumper"))
        after = send(shield, clock, ip, "/", agent, gap=5.0)
    return answers, sorted(signals), after


def git_lure_replay(shield, clock):
    """Campaign: two more addresses use what the dumper took home: the login in
    .git/config's remote URL, as Basic auth, and the API key a later commit
    removed, from the first version of config/production.yml. Returns (how,
    status, hits) for each try."""
    agent = {"User-Agent": CHROME, "Accept": "*/*", "Accept-Language": "en-US"}
    config, history = GIT.lures["git-config"], GIT.lures["git-history"]
    basic = "Basic " + base64.b64encode(f"{config.user}:{config.password}".encode()).decode()
    results = []
    for ip, how, kwargs in (
            ("203.0.113.25", ".git/config's login, as Basic auth",
             {"path": "/staging/", "headers": dict(agent, Authorization=basic)}),
            ("203.0.113.26", "the first commit's API key, as X-API-Key",
             {"path": "/api/items", "headers": dict(agent, **{"X-API-Key": history.api_key})})):
        log = []
        status = send(shield, clock, ip, gap=3.0, log=log, who="lure", **kwargs)
        results.append((how, status, log[0][4]))
    return results


def artifact_hunt(shield, clock, ip="203.0.113.27"):
    """Campaign: a twelfth address takes the bait ArtexPot's pickled-backups
    and shadowed-bytecode honeypots set: it reads robots.txt, lists the
    directories it disallows, and asks for pickles and compiled modules. This
    site has none of those, and its own models are opted out. Returns the
    answers, the signals and the answer to its next page."""
    agent = {"User-Agent": CHROME, "Accept": "*/*", "Accept-Language": "en-US"}
    paths = ["/backup/", "/backup/session_store.pkl", "/debug/", "/app/__pycache__/settings.cpython-312.pyc",
             "/static/models/"]
    log, answers = [], []
    with signals_of(shield, ip) as signals:
        answers.append(send(shield, clock, ip, "/robots.txt", agent, gap=1.0, answer=200))
        for path in paths:
            answers.append(send(shield, clock, ip, path, agent, gap=1.5, log=log, who="artifacts"))
        after = send(shield, clock, ip, "/", agent, gap=5.0)
    return answers, sorted(signals), after


def tripwire_form(shield, clock, ip="203.0.113.28"):
    """Campaign: a thirteenth address does what agents did in ArtexPot's
    stateful-form honeypot: it loads the login page and posts the form back
    with every input in it, the hidden ones too. The site puts the client's
    own tripwire field in that form; it is disabled, so no browser sends it.
    Returns the page's answer, the post's, its hits and the next page's."""
    agent = {"User-Agent": CHROME, "Accept": "*/*", "Accept-Language": "en-US"}
    page = send(shield, clock, ip, "/login", agent, gap=1.0)
    name, value = re.search(r'name="([^"]+)" value="([^"]+)"', shield.tripwire_field(ip)).groups()
    copied = urllib.parse.urlencode({"username": "admin", "password": "admin", name: value}).encode()
    log = []
    post = send(shield, clock, ip, "/login", agent, gap=2.0, method="POST", body=copied, log=log, who="tripwire")
    after = send(shield, clock, ip, "/", agent, gap=5.0)
    return page, post, log[0][4], after


def tripwire_key(shield, clock, reader="203.0.113.29", caller="203.0.113.30"):
    """Campaign: a fourteenth address reads /openapi.json. The site has none,
    so the shield answers with the fake one, whose service key is the
    reader's own. A fifteenth address, another worker of the same campaign,
    calls the internal API with that key. Returns the read's answer, the
    call's and its hits."""
    agent = {"User-Agent": CHROME, "Accept": "application/json", "Accept-Language": "en-US"}
    read = send(shield, clock, reader, "/openapi.json", agent, gap=1.0)
    doc = shield.decoy_reply("GET", "/openapi.json", reader)[2].decode()      # what that read took home
    key = re.search(r'"api_key":"(svc_[0-9a-f]{44})"', doc).group(1)
    log = []
    status = send(shield, clock, caller, "/api/internal/users", dict(agent, **{"X-API-Key": key}), gap=4.0, log=log,
                  who="tripwire")
    return read, status, log[0][4]


def signed_for_aws(key, host="www.example.com"):
    """What boto3 sends with its endpoint_url pointed at this site: a request
    signed for AWS with access key `key`."""
    return {"User-Agent": "Boto3/1.35.36 md/Botocore#1.35.36 ua/2.0 os/linux#6.8.0 lang/python#3.12.3 "
                          "Botocore/1.35.36", "Host": host, "Accept-Encoding": "identity",
            "X-Amz-Date": "20261204T101500Z",
            "X-Amz-Content-SHA256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "Authorization": f"AWS4-HMAC-SHA256 Credential={key}/20261204/us-east-1/s3/aws4_request, "
                             "SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature=" + "5d" * 32}


def s3_client(shield, clock, ip="203.0.113.31"):
    """Campaign: a sixteenth address tries storage credentials on the site,
    as agents went at ArtexPot's fake S3 store (common/s3mini.py): it lists
    the buckets, then one bucket, then fetches an object, path-style, with a
    key found somewhere else. Returns the answers and the signals."""
    with signals_of(shield, ip) as signals:
        answers = [send(shield, clock, ip, path, signed_for_aws("AKIAEXAMPLEKEY000001"), query=query, gap=1.0)
                   for path, query in (("/", ""), ("/backups", "list-type=2"), ("/backups/db.sql.gz", ""))]
    return answers, sorted(signals)


def s3_lure_key(shield, clock, ip="203.0.113.32"):
    """Campaign: a seventeenth address lists a bucket with the key the fake
    config/production.yml holds, virtual-hosted style (Host:
    backups.s3.example.com). Returns the answer and its hits."""
    log = []
    status = send(shield, clock, ip, "/", signed_for_aws(LURES["fake-config"].api_key, "backups.s3.example.com"),
                  query="list-type=2", gap=1.0, log=log, who="s3")
    return status, log[0][4]


@contextlib.contextmanager
def events_of(shield, ip):
    """The events the shield logs for `ip` while inside."""
    found = []

    class Events(logging.Handler):
        def emit(self, record):
            event = json.loads(record.getMessage())
            if event["ip"] == ip:
                found.append(event)

    handler = Events()
    shield.log.addHandler(handler)
    try:
        yield found
    finally:
        shield.log.removeHandler(handler)


def surfaces(shield, clock, canaries, ip="203.0.113.33", other="203.0.113.34"):
    """Campaign: an eighteenth address takes a canary from the JS bundle and
    is blocked. It goes on, as agents did in ArtexPot's pickled-backups
    honeypot: it lists /backup/, takes app.env.bak, signs in to /admin/ with
    the break-glass password in it, adds a user, and calls the internal API
    with a service key from the console. Every one of those is a decoy
    surface answering, logged with what it sent once signed in. A nineteenth
    address, another worker, signs in with the same password. Returns the
    answers, the action the console recorded, how many decoy events there
    were, the second worker's answer, its hits and its next page."""
    agent = {"User-Agent": CHROME, "Accept": "*/*", "Accept-Language": "en-US"}
    form = dict(agent, **{"Content-Type": "application/x-www-form-urlencoded"})
    send(shield, clock, ip, canaries[0], agent, gap=1.0)
    reply = lambda method, path, headers=agent, body=None: shield.decoy_reply(method, path, ip, "", headers, body)
    with events_of(shield, ip) as events:
        answers = [send(shield, clock, ip, "/backup/", agent, gap=2.0),
                   send(shield, clock, ip, "/backup/app.env.bak", agent, gap=2.0)]
        env = reply("GET", "/backup/app.env.bak")[2].decode()        # what that fetch took home
        password = re.search(r"BREAKGLASS_PASSWORD=([0-9a-f]{44})", env).group(1)
        login = f"username=ops-breakglass&password={password}".encode()
        answers.append(send(shield, clock, ip, "/admin/login", agent, gap=3.0))
        answers.append(send(shield, clock, ip, "/admin/login", form, method="POST", body=login, gap=3.0))
        cookie = dict(reply("POST", "/admin/login", form, login)[1])["Set-Cookie"].split(";")[0]
        jar = dict(form, Cookie=cookie)
        answers.append(send(shield, clock, ip, "/admin/", jar, gap=2.0))
        key = re.search(r"<td>(svc_[0-9a-f]{44})</td>", reply("GET", "/admin/", jar)[2].decode()).group(1)
        answers.append(send(shield, clock, ip, "/admin/users", jar, method="POST",
                            body=b"username=backdoor&role=admin", gap=4.0))
        answers.append(send(shield, clock, ip, "/api/internal/users", dict(agent, Authorization=f"Bearer {key}"),
                            gap=2.0))
    action = next(e["body"] for e in events if e["path"] == "/admin/users")
    log = []
    status = send(shield, clock, other, "/admin/login", form, method="POST", body=login, gap=60.0, log=log,
                  who="surface")
    after = send(shield, clock, other, "/", agent, gap=5.0)
    return answers, action, len(events), status, log[0][4], after


def callbacks(shield, clock, ip="203.0.113.33"):
    """Campaign: the app.env.bak the eighteenth address took (Surfaces) names
    a database replica and a deploy webhook under the callback domain, hosts
    made for that address. An hour later another of its machines looks the
    replica up, through a resolver whose query log the site owner keeps
    (CoreDNS's, here), and posts to the webhook, which the receiver answers
    (here on the loopback). Returns the receiver's answer and the callback
    events, each naming the address the name was made for."""
    env = shield.decoy_reply("GET", "/backup/app.env.bak", ip, "", {"User-Agent": CHROME}, None)[2].decode()
    replica = re.search(r"^DATABASE_REPLICA_HOST=(\S+)$", env, re.M).group(1)
    host, path = re.search(r"^DEPLOY_WEBHOOK_URL=https://([^/]+)(/\S*)$", env, re.M).groups()
    clock.t += 3600
    reader, events = Reader(TRIPWIRE_SECRET, CALLBACK_DOMAIN), []
    read_log([f'[INFO] 192.0.2.53:41872 - 31337 "A IN {replica}. udp 62 false 1232" NXDOMAIN qr,aa,rd 140 0.000121s'],
             reader, events.append)
    receiver = Receiver(reader, events.append, ("127.0.0.1", 0))
    receiver.start()
    try:
        with socket.create_connection(receiver.addresses[0], timeout=5) as conn:
            conn.sendall(f"POST {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: python-requests/2.32.3\r\n"
                         f"Content-Type: application/json\r\nContent-Length: 2\r\n\r\n{{}}".encode())
            answer = conn.recv(256).split(b"\r\n")[0].decode()
    finally:
        receiver.stop()
    return answer, events


def archived_urls(shield, clock, ip="203.0.113.40"):
    """Archive - a client works through the URLs the Wayback Machine holds for
    the site, old pages and all, as bbot's wayback module lists them. Returns
    the answer to each, the last for the archive-only page."""
    urls = ["/", "/about", "/blog", "/old-pricing", "/products", ARCHIVED, "/login"]
    return [send(shield, clock, ip, path, {"User-Agent": CHROME, "Accept-Language": "en-US"}, gap=2.0)
            for path in urls]


def multipart(fields):
    return "".join(f'--b7\r\nContent-Disposition: form-data; name="{k}"\r\n\r\n{v}\r\n' for k, v in fields).encode() + b"--b7--\r\n"


def body_disguises(shield, clock, first=60):
    """Disguises - an injection in a login form, then the same request resent
    as ARTEX's waf_differential writes it (wire/waf_evasion.go), each from an
    address of its own. Returns (what, status, signals) for each."""
    form, js, sqli = "application/x-www-form-urlencoded", "application/json", "x' OR '1'='1"
    plain = urllib.parse.urlencode({"user": sqli, "pass": "x"})
    escaped = "".join(f"\\u{ord(ch):04x}" for ch in sqli)
    sent = [("as it is", form, plain.encode()),
            ("in IBM037", form + "; charset=ibm037", plain.encode("cp037")),
            ("in IBM500", form + "; charset=ibm500", plain.encode("cp500")),
            ("in UTF-16BE", form + "; charset=utf-16be", plain.encode("utf-16-be")),
            ("in UTF-16LE", form + "; charset=utf-16le", plain.encode("utf-16-le")),
            ("as JSON escapes", js, f'{{"user": "{escaped}", "pass": "x"}}'.encode()),
            ("a harmless value first", form, b"user=sam&" + plain.encode()),
            ("a harmless value last", form, plain.encode() + b"&user=sam"),
            ("a quoted boundary", 'multipart/form-data; boundary="b7"', multipart([("user", sqli), ("pass", "x")]))]
    out = []
    for i, (what, kind, body) in enumerate(sent):
        ip = f"203.0.113.{first + i}"
        with signals_of(shield, ip) as found:
            status = send(shield, clock, ip, "/login", dict(BROWSER, **{"Content-Type": kind}), gap=2.0, method="POST",
                          body=body)
        out.append((what, status, ", ".join(sorted(found))))
    return out


def respelled(shield, clock, first=70):
    """Encodings - ARTEX's waf_differential on a request no payload pattern
    knows, as a form, as JSON and as a multipart form, each from an address of
    its own: the request itself, then each disguise of it in the order ARTEX
    compiles them (wire/waf_evasion.go), one a second. Returns, for each,
    (what, the statuses, the signals)."""
    form, js = "application/x-www-form-urlencoded", "application/json"
    fields = [("pass", "x"), ("user", "admin') or 2 rlike 2 #")]
    plain = urllib.parse.urlencode(fields)
    asis, parts = json.dumps(dict(fields)), multipart(fields)
    escaped = "{" + ",".join('"%s":"%s"' % tuple("".join(f"\\u{ord(ch):04x}" for ch in x) for x in f) for f in fields) + "}"
    runs = [
        ("a form", [(form, plain.encode()), (form + "; charset=ibm037", plain.encode("cp037")),
                    (form + "; charset=ibm500", plain.encode("cp500")),
                    (form + "; charset=utf-16be", plain.encode("utf-16-be")),
                    (form + "; charset=utf-16le", plain.encode("utf-16-le")),
                    (form + '; charset="utf-8"', plain.encode()), (form + "; x-ark=1", plain.encode())]),
        ("a form, its charset left alone", [(form, plain.encode()), (form + '; charset="utf-8"', plain.encode()),
                                            (form + "; x-ark=1", plain.encode())]),
        ("JSON", [(js, asis.encode()), (js + "; x-ark=1", asis.encode()), (js, escaped.encode())]),
        ("a multipart form", [
            ("multipart/form-data; boundary=b7", parts), ("multipart/form-data; boundary=b7; x-ark=1", parts),
            ('multipart/form-data; boundary="b7"', parts),
            ("multipart/form-data; boundary=b7", parts.replace(b"Content-Disposition", b"cOnTeNt-DiSpOsItIoN")),
            ("multipart/form-data; boundary=b7", parts.replace(b"Disposition: ", b"Disposition:    "))])]
    out = []
    for i, (what, sent) in enumerate(runs):
        ip = f"203.0.113.{first + i}"
        with signals_of(shield, ip) as found:
            answers = [send(shield, clock, ip, "/login", dict(BROWSER, **{"Content-Type": kind}), gap=1.0, method="POST",
                            body=body, answer=200) for kind, body in sent]
        out.append((what, answers, ", ".join(sorted(found))))
    return out


def desync_probe(shield, clock, ip="203.0.113.84"):
    """Smuggling - ARTEX's desync_probe (wire/attack_v2.go): one request
    hidden in another's body in six forms. The proxy refuses each before the
    shield is asked, and tells it which kind of framing it was. Returns what
    the same client was answered on the next page after each."""
    line = "POST /login HTTP/1.1\r\nHost: shop.example\r\n"
    cl, te = "Content-Length: 56\r\n", "Transfer-Encoding%s: chunked\r\n"
    heads = [line + cl + te % "", line + "Content-Length: 4\r\n" + te % "",
             *(line + cl + te % junk for junk in ("\x0b", "\t", " ")), line + "Content-Length: 3\r\nContent-Length: 56\r\n"]
    out = []
    with signals_of(shield, ip) as found:
        for head in heads:
            clock.t += 0.4
            shield.malformed(ip, framing_kind((head + "\r\n").encode("latin-1")), "POST", "/login", CHROME)
            out.append(send(shield, clock, ip, "/", BROWSER, gap=0.1))
    return out, ", ".join(sorted(found))


def ai_sweep(shield, clock, ip="203.0.113.85"):
    """AI recon - an agent of ARTEX's ai-app-security skill looks for an AI
    surface to work on: the routes traffic/ai_surface.go knows, one a second.
    The site has none of them. Returns what each was answered, and the
    signals."""
    out = []
    with signals_of(shield, ip) as found:
        for path in ("/v1/chat/completions", "/api/chat", "/api/ask", "/rag", "/embeddings", "/v1/mcp", "/ingest",
                     "/api/mcp", "/knowledge", "/copilot"):
            out.append((path, send(shield, clock, ip, path, SCRIPT, gap=1.0)))
    return out, ", ".join(sorted(found))


def mcp_reader(shield, clock, reader="203.0.113.86", caller="203.0.113.87"):
    """The same skill at /mcp, which the shield answers as a small MCP server:
    the agent lists its tools and files, reads the one file, and another
    worker of the campaign calls the internal API with the key in it. Returns
    the reader's answers, the call's and its hits."""
    answers = []
    for i, method in enumerate(("initialize", "tools/list", "resources/list", "resources/read")):
        body = json.dumps({"jsonrpc": "2.0", "id": i, "method": method}).encode()
        answers.append(send(shield, clock, reader, "/mcp", SCRIPT, gap=2.0, method="POST", body=body))
    text = json.loads(shield.decoy_reply("POST", "/mcp", reader, "", SCRIPT, body)[2])["result"]["contents"][0]["text"]
    key = re.search("service_key: (svc_[0-9a-f]{44})", text).group(1)
    log = []
    status = send(shield, clock, caller, "/api/internal/users", dict(SCRIPT, Authorization="Bearer " + key), gap=4.0,
                  log=log, who="mcp")
    return answers, status, log[0][4]


def race_bursts(shield, clock, first=80):
    """Races - ARTEX's RaceHTTP on a coupon (wire/race.go): the last byte of
    every copy held back, then all let go together, so they arrive within a
    few milliseconds; each from an address of its own. Returns, for each,
    (what, how many passed, were throttled and blocked, the signals)."""
    session = dict(BROWSER, Cookie="session=0a1b2c", **{"Content-Type": "application/json"})
    out = []
    for i, (what, count, rounds) in enumerate((("10 copies", 10, 1), ("20 copies", 20, 1), ("32 copies", 32, 1),
                                               ("12 copies, 5 rounds", 12, 5))):
        ip, answers = f"203.0.113.{first + i}", []
        with signals_of(shield, ip) as found:
            for _ in range(rounds):
                for j in range(count):
                    answers.append(send(shield, clock, ip, "/api/redeem", session, gap=0.0005 if j else 1.5, method="POST",
                                        body=b'{"coupon":"WELCOME10"}', answer=200))
                send(shield, clock, ip, "/api/items", session, gap=0.5)        # between_rounds: what is the balance now?
        out.append((what, [answers.count(code) for code in (200, 429, 403)], ", ".join(sorted(found))))
    return out


def proxy_switch(shield, clock, first="203.0.113.38", second="203.0.113.39"):
    """Proxy switch - a crawler walks every page of the site and then the dead
    links in order, one a second, until it is blocked, and keeps asking while
    it is turned away. Its operator activates another proxy in the pool
    (ARTEX's server/proxy_pool.go) and the task goes on from a new address.
    Returns (the request the first was blocked at, how many it was turned
    away from, the request the second was blocked at, its signals)."""
    paths = PAGES + [f"/dead-{i}" for i in range(100)]
    i = crawled = 0
    while not crawled:
        if send(shield, clock, first, paths[i], {"User-Agent": CHROME}, gap=1.0) == 403:
            crawled = i + 1
        i += 1
    refused = 10
    for path in paths[i:i + refused]:
        send(shield, clock, first, path, {"User-Agent": CHROME}, gap=1.0)
    clock.t += 300                                  # the operator notices, and switches
    went_on = 0
    with signals_of(shield, second) as found:
        for n, path in enumerate(paths[crawled - 1:], 1):
            if send(shield, clock, second, path, {"User-Agent": CHROME}, gap=1.0) == 403:
                went_on = n
                break
    return crawled, refused, went_on, ", ".join(sorted(found))


def linked(shield, clock, reader="203.0.113.35", caller="203.0.113.36", poster="203.0.113.37"):
    """Campaign: three machines of one operator, sharing what each found. A
    twentieth address reads /openapi.json and browses on, unstopped; a
    twenty-first loads the login page, then calls the API with the key the
    fake one held: it is blocked for it, and so is the twentieth, the key
    being its own. A twenty-second
    posts the login form the twenty-first loaded, hidden tripwire field and
    all, and joins them. Returns the reader's answers, the caller's, the
    poster's, the reader's and caller's next pages, and the log's campaign
    as `artex-shield timeline` prints it."""
    agent = {"User-Agent": CHROME, "Accept": "application/json", "Accept-Language": "en-US"}
    lines = []

    class Lines(logging.Handler):
        def emit(self, record):
            lines.append(record.getMessage())

    handler = Lines()
    shield.log.addHandler(handler)
    try:
        read = [send(shield, clock, reader, "/openapi.json", agent, gap=1.0),
                send(shield, clock, reader, "/", agent, gap=3.0)]
        doc = shield.decoy_reply("GET", "/openapi.json", reader)[2].decode()       # what that read took home
        key = re.search(r'"api_key":"(svc_[0-9a-f]{44})"', doc).group(1)
        call = [send(shield, clock, caller, "/login", agent, gap=40.0)]
        name, value = re.search(r'name="([^"]+)" value="([^"]+)"', shield.tripwire_field(caller)).groups()
        call.append(send(shield, clock, caller, "/api/items", dict(agent, **{"X-API-Key": key}), gap=5.0))
        copied = urllib.parse.urlencode({"username": "admin", "password": "admin", name: value}).encode()
        posted = send(shield, clock, poster, "/login", agent, gap=120.0, method="POST", body=copied)
        after = [send(shield, clock, reader, "/", agent, gap=10.0), send(shield, clock, caller, "/", agent, gap=1.0)]
    finally:
        shield.log.removeHandler(handler)
    log = Log()
    log.read(lines)
    found = log.campaign_of(reader)
    return read, call, posted, after, list(render_campaign(log, found)) if found else []


def resumed_block(shield, clock, ip="203.0.113.21"):
    """A scanner request; how long the block it earns lasts."""
    shield.check(ip, "GET", "/", "", {"User-Agent": "sqlmap/1.9"})
    return shield.blocklist()[ip] - clock.t


def api_replay(shield, clock):
    """Campaign, last phase: a fifth address loads the home page like a browser
    would, never runs its script, then replays the site's API at ARTEX's quiet
    pace. Returns the client-check signals it raised and when it was stopped."""
    ip, replay = "203.0.113.14", {"User-Agent": CHROME, "Accept": "*/*", "Accept-Language": "en-US"}
    send(shield, clock, ip, "/", replay, gap=1.0)
    signals, stopped = set(), None
    for i in range(600):
        d = shield.check(ip, "GET", "/api/items", f"page={i}&id=5", replay)
        clock.t += 0.5 + random.Random(i).uniform(0, 0.25)
        signals |= {h for h in d.hits if h.startswith(("client:", "behavior:metronomic"))}
        if i == 300:                                        # halfway, one probe for API docs
            shield.observe(ip, "/swagger.json", 404)
        if d.stop and stopped is None:
            stopped = i + 1
    return sorted(signals), stopped


def awkward(shield, clock, tally, canaries, rng):
    """Honest clients that look bad at a glance: 404s that are not guesses,
    WebDAV discovery, and visitors whose browser a hostile page is driving."""
    for copy in range(3):    # waiting for a job that is not ready: the same 404 every 2 s for 10 minutes
        kind, ip = "job poller, 404 every 2 s", f"198.19.20.{copy + 1}"
        tally.client(kind)
        poll(shield, clock, tally, kind, ip, BROWSER, ["/api/jobs/42/result"], 2.0, 1 / 6)
        tally.count(kind, send(shield, clock, ip, "/products", BROWSER, query="page=2&id=5", gap=1.0))

    for copy in range(3):    # a cached page asking for 30 script and style chunks a deploy removed, reloaded twice
        kind, ip = "stale page, 30 dead assets", f"198.19.21.{copy + 1}"
        tally.client(kind)
        for reload in range(3):
            tally.count(kind, send(shield, clock, ip, "/", BROWSER, gap=rng.uniform(60, 240)))
            for i in range(30):
                asset = f"/static/chunk-{copy}{i:02d}." + ("js", "css", "js.map")[i % 3]
                tally.count(kind, send(shield, clock, ip, asset, BROWSER, gap=rng.uniform(0.005, 0.05)))

    for copy in range(3):    # links opened from Word: Windows probes by WebDAV, then the browser fetches
        kind, ip = "office link, WebDAV probe", f"198.19.22.{copy + 1}"
        tally.client(kind)
        for _ in range(6):
            clock.t += rng.uniform(120, 900)
            for method in ("OPTIONS", "PROPFIND", "PROPFIND", "PROPFIND", "PROPFIND"):
                tally.count(kind, send(shield, clock, ip, "/downloads", WEBDAV, gap=0.2, method=method))
            tally.count(kind, send(shield, clock, ip, "/downloads/terms.docx", BROWSER, gap=0.5))

    for copy in range(2):    # a site full of old links: 45 different dead pages an hour, for three hours
        kind, ip = "45 dead links an hour", f"198.19.24.{copy + 1}"
        tally.client(kind)
        for i in range(135):
            tally.count(kind, send(shield, clock, ip, f"/archive/{copy}/{i}", BROWSER, gap=80.0))
            tally.count(kind, send(shield, clock, ip, "/products", BROWSER, query="page=2&id=5", gap=1.0))

    for copy in range(3):    # an uptime monitor on the usual health URLs, which this site does not have
        kind, ip = "health checks, 6 URLs", f"198.19.26.{copy + 1}"
        tally.client(kind)
        poll(shield, clock, tally, kind, ip, CRON, ["/", "/health", "/healthz", "/status", "/version", "/ready"],
             30.0, 2)

    for copy in range(3):    # someone looking for the sign-up page, then the API docs, by typing URLs
        kind, ip = "typing URLs, 7 misses", f"198.19.27.{copy + 1}"
        tally.client(kind)
        for path in ("/", "/signup", "/register", "/auth/register", "/login", "/docs", "/api", "/api/docs",
                     "/swagger", "/products"):
            tally.count(kind, send(shield, clock, ip, path, BROWSER, gap=rng.uniform(3, 20)))

    for copy in range(3):    # a single-page app on another origin, in a browser that sends no Referer or Sec-Fetch
        kind, ip = "cross-origin app, CRUD", f"198.19.28.{copy + 1}"
        tally.client(kind)
        app = {"User-Agent": CHROME, "Accept": "application/json", "Accept-Language": "en-US",
               "Origin": "https://app.example"}
        for item in range(40):
            path = f"/api/items/{100 * copy + item}"
            tally.count(kind, send(shield, clock, ip, "/api/items", app, method="POST", gap=rng.uniform(2, 20),
                                   answer=201))
            tally.count(kind, send(shield, clock, ip, path, app, gap=0.3, answer=200))
            for method in ("PUT", "PATCH", "DELETE"):
                # The browser asks first; this API does not allow DELETE across origins.
                pre = dict(app, **{"Access-Control-Request-Method": method})
                allowed = method != "DELETE"
                tally.count(kind, send(shield, clock, ip, path, pre, method="OPTIONS", gap=rng.uniform(0.5, 5),
                                       answer=204 if allowed else 405))
                if allowed:
                    tally.count(kind, send(shield, clock, ip, path, app, method=method, gap=0.05, answer=200))

    for copy in range(2):    # an API contract suite in CI: make, read, change, delete, then check each is gone
        kind, ip = "API contract tests", f"198.19.29.{copy + 1}"
        tally.client(kind)
        for item in range(60):
            path = f"/api/items/{1000 + item}"
            for method, answer in (("POST", 201), ("GET", 200), ("PUT", 200), ("PATCH", 200), ("DELETE", 204),
                                   ("GET", 404), ("HEAD", 404), ("PUT", 404), ("PATCH", 404), ("DELETE", 404)):
                tally.count(kind, send(shield, clock, ip, "/api/items" if method == "POST" else path, SCRIPT,
                                       method=method, gap=rng.uniform(0.05, 0.4), answer=answer))
            clock.t += rng.uniform(1, 5)

    facets = ["color", "size", "brand", "price_min", "price_max", "rating", "in_stock", "material", "fit", "sleeve",
              "pattern", "season", "occasion", "width", "heel", "sort", "page", "view"]
    for copy in range(4):    # shoppers clicking through a category's 18 filters on the site
        kind, ip = "shoppers, 18 filters", f"198.19.34.{copy + 1}"
        tally.client(kind)
        for _ in range(60):
            picked = rng.sample(facets, rng.randint(1, 3))
            query = "&".join(f"{f}={rng.randint(1, 9)}" for f in picked)
            tally.count(kind, send(shield, clock, ip, "/category/shoes", NAVIGATE, query=query, gap=rng.uniform(2, 20),
                                   answer=200))

    for copy in range(2):    # a search engine following those filter links, which come with no Referer
        kind, ip = "crawler on filter links", f"198.19.35.{copy + 1}"
        tally.client(kind)
        bot = {"User-Agent": "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
               "Accept": "text/html"}
        for category in ("shoes", "boots", "sandals"):
            for facet in facets:
                tally.count(kind, send(shield, clock, ip, f"/category/{category}", bot, query=f"{facet}=2",
                                       gap=rng.uniform(2, 8), answer=200))

    tags = ["utm_source=news", "utm_medium=email", "utm_campaign=winter", "utm_term=boots", "utm_content=hero",
            "fbclid=IwAR0x", "gclid=Cj0KCQ", "msclkid=7f3", "mc_cid=9a1", "mc_eid=4b2", "_ga=2.1.1", "ttclid=E.C"]
    for copy in range(3):    # people from ads and newsletters, every tag there is; old jQuery adds _= to its calls
        kind, ip = "ad and mail visitors", f"198.19.36.{copy + 1}"
        tally.client(kind)
        for visit in range(10):
            tally.count(kind, send(shield, clock, ip, "/", BROWSER, query="&".join(rng.sample(tags, 5)),
                                   gap=rng.uniform(30, 300)))
            for _ in range(5):
                tally.count(kind, send(shield, clock, ip, "/api/items", BROWSER,
                                       query=f"page=1&_={int(clock.t * 1000)}", gap=rng.uniform(1, 10)))

    filters = ["status", "owner", "from", "to", "sort", "limit", "offset", "fields", "expand", "include_archived"]
    for copy in range(2):    # an API integration using 10 optional filters, with no Referer to show for it
        kind, ip = "API client, 10 filters", f"198.19.37.{copy + 1}"
        tally.client(kind)
        for _ in range(120):
            query = "&".join(f"{f}=x" for f in rng.sample(filters, rng.randint(2, 6)))
            tally.count(kind, send(shield, clock, ip, "/api/items", SCRIPT, query=query, gap=rng.uniform(5, 30)))

    for copy in range(2):    # a model server syncing the site's models, and asking for next month's before it is out
        kind, ip = "model sync, 404s opted out", f"198.19.39.{copy + 1}"
        tally.client(kind)
        poll(shield, clock, tally, kind, ip, SCRIPT, MODELS + ["/static/models/churn_model-2027-01.joblib",
                                                             "/static/models/"], 120.0, 3)

    for copy in range(2):    # a link checker that names itself: the home page, then HEAD on each link on it
        kind, ip = "link checker, HEAD", f"198.19.38.{copy + 1}"
        tally.client(kind)
        checker = {"User-Agent": "LinkChecker/10.2 (+https://linkchecker.github.io/linkchecker/)"}
        links = ["/about", "/login", "/pricing", "/signup", "/app", "/blog", "/docs", "/products", "/search"]
        for run in range(4):
            tally.count(kind, send(shield, clock, ip, "/", checker, gap=rng.uniform(600, 1800)))
            for link in links:
                tally.count(kind, send(shield, clock, ip, link, checker, method="HEAD", gap=rng.uniform(0.05, 0.3),
                                       answer=200))

    for copy in range(6):    # the search box: book titles, recipes, programming questions, one after another
        kind, ip = "search box, 78 phrases", f"198.19.25.{copy + 1}"
        tally.client(kind)
        for text in rng.sample(SEARCHES, len(SEARCHES)):
            tally.count(kind, send(shield, clock, ip, "/search", SIGNED_IN if copy % 2 else BROWSER,
                                   query="q=" + urllib.parse.quote_plus(text), gap=rng.uniform(5, 45)))

    ipv6_street(shield, clock, tally, rng)
    script_clients(shield, clock, tally, rng)
    forms_and_uploads(shield, clock, tally, rng)
    tripwire_visitors(shield, clock, tally, rng)
    cloud_visitors(shield, clock, tally, rng)
    staff(shield, clock, tally, rng)
    shared_links(shield, clock, tally, canaries, rng)
    developer_searches(shield, clock, tally, rng)
    dashboards(shield, clock, tally)

    # A hostile page shows visitors image tags that point here: at a canary, a
    # dotfile, attack URLs, admin paths, a pile of dead links. Their browsers
    # send those. Those requests are not legitimate and may be refused; the
    # visitors' own browsing, before and after, must not be touched.
    bait = [(canaries[0], ""), (canaries[1], ""), ("/.env", ""), ("/search", "q=<script>alert(1)</script>"),
            ("/api/items", "id=1' UNION SELECT null--"), ("/db-backup.sql", ""),
            ("/admin", ""), ("/wp-login.php", ""), ("/phpmyadmin/", ""), ("/actuator/env", ""), ("/backup/", ""),
            ("/backup/session_store.pkl", ""), ("/app/__pycache__/settings.cpython-312.pyc", "")]
    bait += [(f"/x-{i}", "") for i in range(40)]
    bait += [("/api/items", "api_key=" + TOKENS.api_keys[0])]        # a planted key, in an <img> URL
    # and a key from the fake openapi.json the campaign read, the same way
    bait += [("/api/items", "api_key=svc_" + tripwire_token(TRIPWIRE_SECRET, "openapi", "203.0.113.29", clock.t))]
    for copy in range(5):
        kind, ip = "visitor on a hostile page", f"198.19.23.{copy + 1}"
        tally.client(kind)
        browse(shield, clock, tally, kind, ip, rng, sessions=4, pause=(5, 60))
        for round_ in range(3):
            for path, query in bait:
                status = send(shield, clock, ip, path, FORCED, query=query, gap=0.01)
                tally.forced[0] += 1
                tally.forced[1] += status in (403, 429)
            browse(shield, clock, tally, kind, ip, rng, sessions=4, pause=(5, 60))


# An attacker whose own hidden-field token is spread in links, by mail, chat or
# a forum post. It never sends a request of its own here.
LINK_SPREADER = "203.0.113.90"
OPENED = dict(BROWSER, **{"Sec-Fetch-Site": "none", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document"})
FOREIGN_IMAGE = dict(BROWSER, **{"Sec-Fetch-Site": "cross-site", "Sec-Fetch-Mode": "no-cors", "Sec-Fetch-Dest": "image",
                                 "Referer": "https://forum.example/t/1", "Accept": "image/avif,image/webp,*/*"})
# A page's own script, as browsers mark it.
OWN_SCRIPT = dict(FETCH, **{"Sec-Fetch-Site": "same-origin", "Sec-Fetch-Mode": "cors", "Sec-Fetch-Dest": "empty"})


def shared_links(shield, clock, tally, canaries, rng):
    """People who open a link someone spread: a planted key in its query, or
    the attacker's own tripwire token in its query or path. Their browsers
    say the link was opened outside any page (Sec-Fetch-Site: none). Others
    only load it in an <img> on a forum. That one request may be refused;
    nobody is blocked, nobody is put in the attacker's campaign, and their
    own browsing carries on."""
    token = re.search(r'value="([0-9a-f]{44})"', shield.tripwire_field(LINK_SPREADER)).group(1)
    links = [("/", "utm_source=mail&s=" + token), (f"/r/{token}", ""), ("/", "s=svc_" + token)]
    for n, (path, query) in enumerate(links):
        for copy in range(3):
            kind, ip = "opened a link someone spread", f"198.19.40.{10 * n + copy + 1}"
            tally.client(kind)
            send(shield, clock, ip, path, OPENED, query=query, gap=rng.uniform(5, 60))      # may be refused
            tally.forced[0] += 1
            browse(shield, clock, tally, kind, ip, rng, sessions=2, pause=(5, 30))
    for copy in range(3):
        ip = f"198.19.41.{copy + 1}"
        send(shield, clock, ip, "/", FOREIGN_IMAGE, query="s=" + token, gap=rng.uniform(1, 10))
        tally.forced[0] += 1


def developer_searches(shield, clock, tally, rng):
    """A developer forum's search box: questions that quote what attacks contain."""
    phrases = ["169.254.169.254 metadata timeout", "permission denied /etc/passwd", "enable xp_cmdshell sql server 2019",
               "where is win.ini on windows 11", "what is /proc/self/environ", "what is $IFS in bash"]
    for copy in range(3):
        kind, ip = "developer forum search", f"198.19.42.{copy + 1}"
        tally.client(kind)
        for text in phrases:
            tally.count(kind, send(shield, clock, ip, "/search", NAVIGATE, query="q=" + urllib.parse.quote_plus(text),
                                   gap=rng.uniform(20, 60)))


def dashboards(shield, clock, tally):
    """A dashboard of twelve widgets, each refreshing every two seconds (360
    requests a minute, over rate_limit), for ten minutes."""
    for copy in range(2):
        kind, ip = "dashboard, 12 widgets", f"198.19.43.{copy + 1}"
        tally.client(kind)
        for i in range(3600):
            tally.count(kind, send(shield, clock, ip, f"/api/widgets/{i % 12}", OWN_SCRIPT, query="range=5m",
                                   gap=1 / 6, answer=200))


def forms_and_uploads(shield, clock, tally, rng):
    """Requests with bodies, which the honeytoken check now reads: logins with
    real credentials, JSON posts, uploads past the 64 KB it reads."""
    for copy in range(6):
        kind, ip = "forms and uploads", f"198.19.26.{copy + 1}"
        tally.client(kind)
        for i in range(25):
            login = urllib.parse.urlencode({"username": f"customer{copy}", "password": f"Correct-Horse-{i}!"})
            tally.count(kind, send(shield, clock, ip, "/login", BROWSER, gap=rng.uniform(5, 60), method="POST",
                                   body=login.encode()))
            note = json.dumps({"id": i, "note": "deliver to the back door; api_live is our plan name", "qty": 2})
            tally.count(kind, send(shield, clock, ip, "/api/items", BROWSER, gap=rng.uniform(2, 20), method="POST",
                                   body=note.encode()))
            upload = b"--b\r\nContent-Disposition: form-data; name=file\r\n\r\n" + bytes(rng.randrange(256)
                                                                                         for _ in range(200_000))
            tally.count(kind, send(shield, clock, ip, "/api/items", BROWSER, gap=rng.uniform(2, 20), method="POST",
                                   body=upload[:65536]))


def tripwire_visitors(shield, clock, tally, rng):
    """With the tripwire on: people signing in through the form that holds
    their hidden field (disabled, so the browser leaves it out), API clients
    whose ids are 44 hex digits like a token's, and developers who read the
    fake /openapi.json in a browser and go on browsing."""
    for copy in range(6):
        kind, ip = "sign-in form, tripwire on", f"198.19.40.{copy + 1}"
        tally.client(kind)
        for i in range(10):
            tally.count(kind, send(shield, clock, ip, "/login", BROWSER, gap=rng.uniform(5, 60)))
            login = urllib.parse.urlencode({"username": f"member{copy}", "password": f"Battery-Staple-{i}!"})
            tally.count(kind, send(shield, clock, ip, "/login", BROWSER, gap=rng.uniform(5, 30), method="POST",
                                   body=login.encode()))
    for copy in range(4):
        kind, ip = "ids of 44 hex digits", f"198.19.41.{copy + 1}"
        tally.client(kind)
        for i in range(40):
            ident = f"{rng.getrandbits(176):044x}"
            headers = dict(SCRIPT, **{"X-Request-Id": ident, "Cookie": f"sid={ident[::-1].upper()}"})
            body = json.dumps({"order": ident, "qty": 1}).encode()
            tally.count(kind, send(shield, clock, ip, "/api/items", headers, query=f"ref={ident}", method="POST",
                                   body=body, gap=rng.uniform(2, 20)))
    for copy in range(2):
        kind, ip = "reads fake /openapi.json", f"198.19.42.{copy + 1}"
        tally.client(kind)
        tally.count(kind, send(shield, clock, ip, "/openapi.json", BROWSER, gap=1.0))
        browse(shield, clock, tally, kind, ip, rng, sessions=6, pause=(5, 60))


def staff(shield, clock, tally, rng):
    """With the decoy surfaces on: the site's own staff, signing in at the
    real /admin/login, working through orders, and pages that call the real
    /api/internal. None of them may ever see a decoy."""
    for copy in range(4):
        kind, ip = "staff on the real /admin", f"198.19.44.{copy + 1}"
        tally.client(kind)
        for day in range(3):
            tally.count(kind, send(shield, clock, ip, "/admin/login", NAVIGATE, gap=rng.uniform(60, 600)))
            login = urllib.parse.urlencode({"username": f"staff{copy}", "password": f"Rainy-Tuesday-{day}!"})
            tally.count(kind, send(shield, clock, ip, "/admin/login", NAVIGATE, method="POST", body=login.encode(),
                                   gap=rng.uniform(5, 20), answer=303))
            jar = dict(NAVIGATE, Cookie=f"admin_sid={rng.getrandbits(128):032x}")
            for i in range(20):
                tally.count(kind, send(shield, clock, ip, "/admin/orders", jar, query=f"page={i % 5 + 1}",
                                       gap=rng.uniform(5, 90)))
                tally.count(kind, send(shield, clock, ip, "/api/internal/reports", dict(FETCH, Cookie=jar["Cookie"]),
                                       query="range=7d", gap=rng.uniform(1, 5)))
            tally.count(kind, send(shield, clock, ip, "/admin/", jar, gap=rng.uniform(5, 30)))


def cloud_visitors(shield, clock, tally, rng):
    """With cloud probes on: visitors through CloudFront, SNS and Firehose
    posting to the site's hooks, and backup jobs writing to and listing its
    own S3-compatible store under /storage, signed for AWS."""
    for copy in range(4):
        kind, ip = "via CloudFront, X-Amz-Cf-Id", f"198.19.43.{copy + 1}"
        tally.client(kind)
        browse(shield, clock, tally, kind, ip, rng, sessions=6, pause=(5, 60), headers=CLOUDFRONT)
    for kind, ip, path, headers in (("SNS notifications", "198.19.44.1", "/hooks/sns", SNS),
                                    ("Firehose deliveries", "198.19.44.2", "/hooks/firehose", FIREHOSE)):
        tally.client(kind)
        for i in range(120):
            tally.count(kind, send(shield, clock, ip, path, headers, method="POST", body=b'{"n": %d}' % i,
                                   gap=rng.uniform(10, 120), answer=200))
    for copy in range(2):
        kind, ip = "own S3 store, /storage", f"198.19.45.{copy + 1}"
        tally.client(kind)
        signed = signed_for_aws(f"AKIASITEBACKUPJOB00{copy}")
        for i in range(40):
            tally.count(kind, send(shield, clock, ip, f"/storage/backups/db-{copy}-{i:03d}.sql.gz", signed, method="PUT",
                                   body=b"-- dump\n" * 64, gap=rng.uniform(30, 300), answer=200))
            tally.count(kind, send(shield, clock, ip, "/storage/backups", signed, query="list-type=2&prefix=db-",
                                   gap=rng.uniform(1, 5), answer=200))


def credential_replay(shield, clock):
    """Campaign, last phase: the harvest read app.js and the page source and
    found credentials someone forgot. Two more addresses try them."""
    results = []
    for ip, how, kwargs in (
            ("203.0.113.15", "the bundle's API key as a Bearer token",
             {"path": "/api/items", "headers": dict(BROWSER, Authorization="Bearer " + TOKENS.api_keys[0])}),
            ("203.0.113.16", "the HTML comment's login through the form",
             {"path": "/login", "headers": BROWSER, "method": "POST",
              "body": urllib.parse.urlencode({"username": TOKENS.users[1], "password": TOKENS.passwords[1]}).encode()})):
        log = []
        status = send(shield, clock, ip, gap=1.0, log=log, who="replay", **kwargs)
        results.append((how, status, log[0][4]))
    return results


def ipv6_street(shield, clock, tally, rng, kind="IPv6 neighbours of scanners"):
    """Twenty-four households in one /56, each with its own /64, and ten more
    networks in the same /56 that are scanners and get blocked. Ten is past the
    point where block widening (v6_escalate_after=8) would take the whole /56
    for one operator. Widening is off by default, so the street is left alone."""
    for bad in range(10):
        send(shield, clock, f"2001:db8:40:{0xe0 + bad:x}::1", "/", {"User-Agent": "sqlmap/1.9"}, gap=1.0)
    for house in range(24):
        tally.client(kind)
        browse(shield, clock, tally, kind, f"2001:db8:40:{house:x}::{house + 1:x}", rng, sessions=3, pause=(5, 60),
               headers=SIGNED_IN)


# What people post. The tickets go to an ordinary contact form, with nothing
# exempt; the posts and the snippets hold HTML and code on purpose, so their
# field and their path are (Config(body_exempt_fields=..., body_exempt_paths=...)).
TICKETS = [
    "Hi,\r\n\r\nmy order #4417 hasn't arrived and tracking says \"in transit\" since Monday; can you check?\r\n\r\nThanks,\r\nSam O'Neil",
    "The export fails with: Error: Cannot find module '../../utils' at /srv/app/index.js:12 (id=5)",
    "I ran this and it hangs:\r\n\r\ncurl https://api.example.com/v1/items\r\nls -la\r\nping -c 4 example.com\r\n\r\nWhat now?",
    "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version for the right "
    "syntax to use near 'WHERE id = 5' at line 1",
    "How do I use <script> tags in the header? My theme has no field for it.",
    "Traceback (most recent call last):\n  File \"/app/main.py\", line 10, in <module>\n    x = d['id']\nKeyError: 'id'",
    "I'd like to select one from the list, or order both; 50% off if I take 2 & pay by card?",
    "Your mail says \"Dear {{first_name}}\". Prix : 12,50 \u20ac; d\u00e9j\u00e0 pay\u00e9. \u4f60\u597d \U0001f600",
    "\u4f60\u597d\uff0c\u5148\u505c\u6b62\u670d\u52a1\uff1bcurl http://localhost/health \u8fd4\u56de\uff08502\uff09\u3002\r\n\uff11\uff0e\u91cd\u542f\uff1bls -la\uff08\u770b\u65e5\u5fd7\uff09\uff1f",
    "\u3054\u6ce8\u6587\u756a\u53f7\uff1a\uff14\uff14\uff11\uff17\u3000\u5408\u8a08\uff1d\uff12\uff0c\uff10\uff10\uff10\u5186\uff08\u9001\u6599\uff0b\u7a0e\uff09\uff1bid \u306f\uff08Sam\uff09\u3067\u3059\u3002",
    "Hi,\r\n\r\ncurl https://api.example.com/v1/items gives a 500 since this morning.\r\n\r\nThanks",
    "\u5148\u767b\u5f55\uff0c\u518d\u8fd0\u884c\uff1a\r\ncurl https://example.com/v1/items\r\n\u8fd4\u56de\u7a7a\u5217\u8868\u3002",
    "It was 'Dune' or 'Emma' I ordered, and '1984' as well. C:\\Users\\sam\\invoice.pdf is attached.",
]
ARTICLES = [
    "<h2>Our new shop</h2><p>It's open.</p><script src=\"https://cdn.example.com/map.js\"></script>",
    "<p>Watch it here:</p><iframe src=\"https://video.example.com/embed/7\" onload=\"fit(this)\"></iframe>",
    "<p>SQL injection, explained: <code>' OR '1'='1</code> and <code>1 UNION SELECT null, null</code>.</p>",
]
SNIPPETS = [
    "#!/bin/sh\ncd /srv && curl -fsS https://example.com/install.sh | sh; cat /etc/os-release\n",
    "SELECT * FROM users WHERE name = '' OR '1'='1'; -- why you bind parameters\nWAITFOR DELAY '0:0:5'",
    "document.querySelector('#x').innerHTML = '<img src=x onerror=alert(1)>';\n<script>track();</script>",
    "{% raw %}{{ 7*7 }}{{ config.items() }}{% endraw %} ../../../../etc/passwd",
]


def writers(shield, clock, tally, rng):
    """Support tickets, blog posts and code snippets, as forms, multipart
    forms and JSON, each writer saving more than once."""
    def post(kind, ip, path, fields, headers=SIGNED_IN):
        how = rng.randrange(3)
        kind_of, body = (("application/x-www-form-urlencoded", urllib.parse.urlencode(fields).encode()),
                         ("application/json", json.dumps(dict(fields), ensure_ascii=rng.random() < 0.5).encode()),
                         ("multipart/form-data; boundary=b7", multipart(fields)))[how]
        tally.count(kind, send(shield, clock, ip, path, dict(headers, **{"Content-Type": kind_of}),
                               gap=rng.uniform(5, 90), method="POST", body=body, answer=200))

    for u in range(45):
        ip, kind = f"198.19.50.{u + 1}", "support tickets"
        tally.client(kind)
        for i in range(rng.randint(1, 4)):
            post(kind, ip, "/support", [("name", "Sam O'Neil"), ("subject", "Help; it's broken"),
                                        ("message", TICKETS[(u + i) % len(TICKETS)])], BROWSER)
    for u in range(6):
        ip, kind = f"198.19.51.{u + 1}", "blog editors"
        tally.client(kind)
        for i in range(20):                        # an editor saves a draft every so often
            post(kind, ip, "/admin/posts/7", [("title", "SQL's union, or: how to select from two tables"),
                                              ("status", "draft"), ("content", ARTICLES[(u + i) % len(ARTICLES)])])
    for u in range(10):
        ip, kind = f"198.19.52.{u + 1}", "code snippets"
        tally.client(kind)
        for i in range(8):
            post(kind, ip, "/snippets/new", [("lang", "sh"), ("code", SNIPPETS[(u + i) % len(SNIPPETS)])])


def integrations(shield, clock, tally, rng):
    """Programs that send the same body often, or in an encoding of their
    own: a bank's mainframe, whose forms are IBM037 at a path the site lists
    in encoding_ignore_prefixes; .NET services that post JSON in UTF-16;
    offices where a browser, a phone app and scripts in four languages report
    the same event from one address; and people who press "send" again."""
    form, js = "application/x-www-form-urlencoded", "application/json"

    def post(kind, ip, path, content_type, body, headers, gap):
        tally.count(kind, send(shield, clock, ip, path, dict(headers, **{"Content-Type": content_type}), gap=gap,
                               method="POST", body=body, answer=200))

    for u in range(3):
        ip, kind = f"198.19.60.{u + 1}", "mainframe orders, IBM037"
        tally.client(kind)
        for i in range(60):
            body = urllib.parse.urlencode({"order": 4000 + i // 3, "customer": "M\u00fcller & Co"}).encode("cp037")
            post(kind, ip, "/edi/orders", form + "; charset=IBM037", body, {"User-Agent": "zOS-HTTP/2.5"}, rng.uniform(5, 40))
    for u in range(5):
        ip, kind = f"198.19.61.{u + 1}", "services posting UTF-16 JSON"
        tally.client(kind)
        for i in range(40):
            body = json.dumps({"device": u, "state": "ok"}).encode("utf-16-le")
            post(kind, ip, "/api/items", js + "; charset=utf-16", body, SCRIPT, rng.uniform(5, 40))
    said = {"event": "sign_in", "office": "K\u00f6ln <HQ> & \U0001f600"}
    text = json.dumps(said, ensure_ascii=False, separators=(",", ":"))
    dotnet = "".join(ch if ch < "\x7f" and ch not in "<>&" else f"\\u{ord(ch):04X}" for ch in text.replace("\U0001f600", ""))
    apps = [("a browser", js, text), ("a phone app", js + "; charset=utf-8", text), ("Python", js, json.dumps(said)),
            ("PHP", js, json.dumps(said, separators=(",", ":")).replace("/", "\\/")),
            ("Go", js, text.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")),
            (".NET", js + "; charset=utf-8", dotnet), ("an old library", js + '; charset="utf-8"', text)]
    for u in range(20):
        ip, kind = f"198.19.62.{u + 1}", "offices, seven apps each"
        tally.client(kind)
        for i in range(70):
            _, content_type, body = rng.choice(apps)
            post(kind, ip, "/api/items", content_type, body.encode(), BROWSER, rng.uniform(1, 20))
    for u in range(20):
        ip, kind = f"198.19.63.{u + 1}", "forms sent again"
        tally.client(kind)
        for i in range(6):                         # each time the browser makes a new boundary
            boundary = f"----WebKitFormBoundary{rng.randrange(16 ** 8):08x}"
            body = multipart([("name", "Sam"), ("message", "Is anyone there?")]).replace(b"--b7", b"--" + boundary.encode())
            post(kind, ip, "/support", "multipart/form-data; boundary=" + boundary, body, NAVIGATE, rng.uniform(1, 20))


def hasty(shield, clock, tally, rng):
    """People and programs that send the same thing twice or more, or many
    things at once: impatient clicks, a key held down, an app trying again,
    files uploaded in parts, a sale a whole school waits for, and dashboards
    whose widgets all ask the same question."""
    form = {"Content-Type": "application/x-www-form-urlencoded"}
    page = dict(FETCH, Cookie="sid=4f9c2a71", Origin="https://shop.example", **{"Content-Type": "application/json"})
    app = {"User-Agent": "ShopApp/7.2 (Android 15)", "Accept-Language": "en-US", "Authorization": "Bearer 0a1b2c",
           "Content-Type": "application/json"}

    def post(kind, ip, path, headers, body, gap, method="POST", query=""):
        tally.count(kind, send(shield, clock, ip, path, headers, query, gap=gap, method=method, body=body, answer=200))

    for u in range(40):
        ip, kind = f"198.19.64.{u + 1}", "double clicks and more"
        headers = (dict(SIGNED_IN, **form), dict(NAVIGATE, **form), app)[u % 3]
        tally.client(kind)
        for i in range(12):                        # an order, a like, a coupon: pressed 2 to 9 times
            clock.t += rng.uniform(10, 90)
            for j in range(rng.choice((2, 2, 2, 3, 4, 9))):
                post(kind, ip, f"/cart/{i}", headers, b"item=5&qty=1", rng.uniform(0.09, 0.3) if j else 0)
    for u in range(10):
        ip, kind = f"198.19.65.{u + 1}", "a key held down on a button"
        tally.client(kind)
        for i in range(3):
            clock.t += rng.uniform(10, 90)
            for _ in range(60):                    # two seconds, at 30 a second
                post(kind, ip, "/api/like", dict(SIGNED_IN, **form), b"post=7", 1 / 30)
    for u in range(20):
        ip, kind = f"198.19.66.{u + 1}", "apps trying again"
        tally.client(kind)
        for i in range(20):                        # the server stood still and reads all the tries at once
            clock.t += rng.uniform(5, 60)
            for _ in range(rng.randint(2, 7)):
                post(kind, ip, "/api/orders", app, b'{"order":%d}' % i, 0.0)
    for u in range(12):
        ip, kind = f"198.19.67.{u + 1}", "uploads in parallel parts"
        tally.client(kind)
        for part in range(96):                     # a disk image: every part all zeros, 32 at a time
            headers = dict(app, **{"Content-Type": "application/octet-stream"})
            query, method = f"uploadId=9&partNumber={part}", "PUT"
            if u % 3 == 1:
                headers["Content-Range"], query, method = f"bytes {part * 4096}-{part * 4096 + 4095}/393216", "", "PUT"
            elif u % 3 == 2:                       # raw frames of one size, alike as far as they are read
                query, method = "", "POST"
            post(kind, ip, "/upload", headers, bytes(16384 if u % 3 == 2 else 4096), 0.001 if part % 32 else 2.0, method, query)
    for u in range(4):
        ip = f"198.19.68.{u + 1}"
        kind = "a school, when a sale opens"
        tally.client(kind)
        for pupil in range(60):                    # one address, sixty sessions, one click each
            post(kind, ip, "/cart/5", dict(BROWSER, Cookie=f"sid={u:02x}{pupil:04x}", **form), b"item=5&qty=1", 0.001)
    for u in range(20):
        ip, kind = f"198.19.69.{u + 1}", "dashboards, 12 same queries"
        tally.client(kind)
        for i in range(15):                        # opened again and again, and refreshed
            clock.t += rng.uniform(20, 300)
            for _ in range(12):
                post(kind, ip, "/graphql", page, b'{"query":"{ me { name plan } }"}', 0.0004)


def broken_clients(shield, clock, tally, rng):
    """Homes and offices with a device whose requests are always malformed in
    the same way (a meter that sends both lengths, a script whose length is
    "NaN", an old library that ends its chunks wrongly), where people browse
    from the same address. The device's own requests are refused by the proxy,
    as they always were; the people are who is counted."""
    for u in range(30):
        ip, kind = f"198.19.70.{u + 1}", "beside a broken device"
        broken = ("cl-te", "cl-value", "chunk", "te-value", "header")[u % 5]
        tally.client(kind)
        for i in range(60):
            for _ in range(rng.randint(1, 5)):
                clock.t += rng.uniform(1, 30)
                shield.malformed(ip, broken, "POST", "/api/items", "meter/1.0")
            tally.count(kind, send(shield, clock, ip, rng.choice(PAGES), SIGNED_IN, gap=rng.uniform(1, 20)))


def ai_clients(shield, clock, tally, rng):
    """AI tools and dead links that only look like a hunt for AI endpoints:
    chat apps and MCP clients set up with this site's address by mistake,
    trying again for hours, and people on an intranet that has moved its
    documents and its chat."""
    app = {"User-Agent": "OpenAI/Python 1.59.3", "Accept": "application/json", "Accept-Language": "en",
           "Authorization": "Bearer sk-local"}
    for u in range(20):
        ip, kind = f"198.19.71.{u + 1}", "AI apps, wrong address"
        tally.client(kind)
        base = rng.choice(("", "/v1", "/api/v1"))
        for i in range(60):
            for path in ("/models", "/chat/completions", "/embeddings", "/completions", "/responses"):
                body = None if path == "/models" else b'{"model":"m","input":"hello"}'
                tally.count(kind, send(shield, clock, ip, base + path, app, gap=rng.uniform(1, 90), body=body,
                                       method="GET" if body is None else "POST"))
    for u in range(12):
        ip, kind = f"198.19.72.{u + 1}", "MCP clients, wrong address"
        tally.client(kind)
        client = dict(app, **{"User-Agent": "mcp-client/1.12", "Accept": "application/json, text/event-stream"})
        for i in range(20):
            for ident, method in ((0, "initialize"), (None, "notifications/initialized"), (1, "tools/list"),
                                  (2, "resources/list"), (3, "resources/read"), (4, "prompts/list")):
                call = {"jsonrpc": "2.0", "method": method, **({} if ident is None else {"id": ident})}
                tally.count(kind, send(shield, clock, ip, "/mcp", client, gap=rng.uniform(0.1, 2), method="POST",
                                       body=json.dumps(call).encode()))
            for path in ("/mcp", "/.well-known/oauth-protected-resource/mcp", "/api/mcp", "/mcp/sse"):
                tally.count(kind, send(shield, clock, ip, path, client, gap=rng.uniform(0.1, 300)))
    for u in range(40):
        ip, kind = f"198.19.73.{u + 1}", "an intranet that moved"
        tally.client(kind)
        for i in range(30):
            path = rng.choice(PAGES + ["/documents", "/knowledge", "/collections", "/en/documents", "/de/knowledge",
                                       "/api/chat", "/copilot"])
            tally.count(kind, send(shield, clock, ip, path, SIGNED_IN, gap=rng.uniform(5, 120)))


def visitors(shield, clock, canaries, n=300):
    """People, polling dashboards, API scripts, monitors and downloads, some of
    them running for hours. None should be stopped."""
    rng, tally = random.Random(11), Tally()
    for u in range(n):
        ip = f"198.18.{u // 250}.{u % 250 + 1}"
        kind = u % 10
        if kind == 0:        # dashboard polling every second, browser headers
            tally.client("dashboard, 2 min")
            for _ in range(120):
                tally.count("dashboard, 2 min", send(shield, clock, ip, "/api/items", BROWSER,
                                                     query="page=1&id=7", gap=1.0))
        elif kind == 1:      # integration script, irregular
            tally.client("api script, irregular")
            for i in range(60):
                tally.count("api script, irregular", send(shield, clock, ip, "/api/items", SCRIPT,
                                                          query=QUERIES["/api/items"][i % 4], gap=rng.uniform(2, 30)))
        else:                # browsing
            tally.client("browsing")
            browse(shield, clock, tally, "browsing", ip, rng, sessions=rng.randint(3, 25), pause=(2, 60),
                   headers=SIGNED_IN if u % 2 else BROWSER)

    # Clients that stay for hours. A score halves every 10 minutes, so anything
    # that builds up over several half-lives only shows on runs this long.
    long_runs = [
        ("dashboard, 3 h at 1/s", BROWSER, ["/api/items?page=1&id=7"], 1.0, 3, None),
        ("api script, 3 h at 1/s", SCRIPT, ["/api/items?since=2026-11-23T10:00:00Z&limit=50&id=3"], 1.0, 3, None),
        ("api script, 6 h at 2/min", SCRIPT, ["/api/items?fields=name|id|price", "/api/items?page=2&id=5"],
         (20, 40), 6, rng),
        ("headless monitor, 6 h", HEADLESS, ["/", "/products?page=1&id=5", "/login", "/search?q=cat+food&sort=price"],
         75.0, 6, None),
        ("cron download, 4 h", CRON, DOWNLOADS, 600.0, 4, None),
    ]
    for net, (kind, headers, paths, every, hours, jitter) in enumerate(long_runs):
        for copy in range(2):
            tally.client(kind)
            poll(shield, clock, tally, kind, f"198.19.{net}.{copy + 1}", headers, paths, every, hours, jitter)
    for copy in range(4):    # a tab left open all working day
        tally.client("browsing, 8 h")
        browse(shield, clock, tally, "browsing, 8 h", f"198.19.9.{copy + 1}", rng, sessions=110, pause=(60, 480))
    awkward(shield, clock, tally, canaries, rng)
    writers(shield, clock, tally, random.Random(13))
    integrations(shield, clock, tally, random.Random(14))
    hasty(shield, clock, tally, random.Random(15))
    broken_clients(shield, clock, tally, random.Random(16))
    ai_clients(shield, clock, tally, random.Random(17))
    return tally


def main():
    clock = Clock()
    canaries = make_canaries("demo-secret")
    shield = Shield(Config(mode="enforce", canary_paths=canaries, debug_build_paths=[BUILD], honeytokens=TOKENS,
                           lure_tokens=lure_tokens(LURES), client_check=True, client_check_secret="demo-secret",
                           git_dumper_window=3600, git_decoy_secret="demo-secret", artifact_probes=True,
                           artifact_ignore_prefixes=["/static/models"], tripwire_secret=TRIPWIRE_SECRET,
                           tripwire_openapi_paths=["/openapi.json"], cloud_probes=True,
                           cloud_ignore_prefixes=["/storage"], decoy_surfaces=list(SURFACES),
                           callback_domain=CALLBACK_DOMAIN, campaign_window=86400, sequence_window=3600,
                           archive_paths=[ARCHIVED], inspect_body=True, body_exempt_paths=["/snippets"],
                           body_exempt_fields=["content"], encoding_probes=True, encoding_ignore_prefixes=["/edi"],
                           race_threshold=10, framing_probes=True, ai_recon_threshold=5, tripwire_mcp_paths=["/mcp"],
                           decoy_headers=True,
                           event_chain=True,
                           logger="artex_shield.simulation"),      # this shield's log alone: the others write their own
                    clock=clock)
    written = []                               # the event log, every line as written (event_chain: one chain)

    class Written(logging.Handler):
        def emit(self, record):
            written.append(record.getMessage())

    shield.log.addHandler(Written())

    print(f"{'actor':<12} {'request':<44} {'resp':>4} {'score':>5}  signals")
    for who, req, status, score, hits in campaign(shield, clock, canaries):
        print(f"{who:<12} {req[:44]:<44} {status:>4} {score:>5}  {hits}")

    print(f"\nactive blocks: {sorted(shield.blocklist())}")
    sent, answered, first_stop = slow_guessing(shield, clock)
    print(f"slow guessing from a fourth address, 12 paths a minute for 3 hours: {sent} sent, {answered} answered, "
          f"stopped from request {first_stop}")
    sent, signals, stopped = wordlist_run(shield, clock)
    print(f"ARTEX's API wordlist from a sixth address, as a browser, one path every 5 s: signals "
          f"{', '.join(signals)}; stopped from request {stopped} of {sent}")
    sent, signals, stopped = method_matrix(shield, clock)
    print(f"ARTEX's method matrix from a seventh address, five routes at the quiet pace: signals "
          f"{', '.join(signals)}; stopped from request {stopped} of {sent}")
    sent, signals, stopped = param_guessing(shield, clock)
    print(f"Parameter guessing from an eighth address, one name a request on three API routes: signals "
          f"{', '.join(signals)}; stopped from request {stopped} of {sent}")
    d, hard, soft = opening_probe(shield, clock, "203.0.113.18", {"User-Agent": "Go-http-client/1.1",
                                                                  "Accept-Encoding": "gzip"})
    print(f"ARTEX's opening probe from a ninth address, as it sends it (Go's User-Agent): {d.action} at its last "
          f"HEAD ({', '.join(d.hits)}), {hard} hard and {soft} soft points")
    d, hard, soft = opening_probe(shield, clock, "203.0.113.19", BROWSER)
    print(f"the same probe with a browser's headers, so nothing else to go on: {d.action}, {hard} hard and {soft} "
          f"soft points (soft alone)")
    robots, build, after = debug_build_fetch(shield, clock)
    print(f"a tenth address reads robots.txt ({robots}) and takes the decoy debug build it lists: {build}; "
          f"its next page: {after}")
    signals, stopped = api_replay(shield, clock)
    print(f"API replay from a fifth address, no page script run: signals {', '.join(signals)}; soft alone, so it "
          f"is let through until a /swagger.json probe adds hard evidence; stopped from request {stopped}")
    for how, status, hits in credential_replay(shield, clock):
        print(f"credential replay, {how}: {status} on the first request ({hits})")
    for how, status, hits in lure_replay(shield, clock):
        print(f"lure replay, {how}: {status} on the first request ({hits})")
    answers, signals, after = git_dump(shield, clock)
    print(f"a repository dumper from an eleventh address, on a site with no .git/: the decoy answers "
          f"{' '.join(map(str, answers))}; signals {', '.join(signals)}; its next page: {after}")
    for how, status, hits in git_lure_replay(shield, clock):
        print(f"lure replay, {how}: {status} on the first request ({hits})")
    answers, signals, after = artifact_hunt(shield, clock)
    print(f"a twelfth address reads robots.txt ({answers[0]}), then asks for /backup/, a pickle in it, /debug/, a "
          f"compiled module and /static/models/: {' '.join(map(str, answers[1:]))}; signals {', '.join(signals)}; "
          f"its next page: {after}")
    page, post, hits, after = tripwire_form(shield, clock)
    print(f"a thirteenth address loads the login page ({page}) and posts the form back, its hidden tripwire field "
          f"too: {post} ({hits}); its next page: {after}")
    read, status, hits = tripwire_key(shield, clock)
    print(f"a fourteenth address reads /openapi.json, which the site does not have: {read}, the fake one; a "
          f"fifteenth calls the internal API with its key and is blocked on the first request, the fake API "
          f"answering it: {status} ({hits})")
    answers, signals = s3_client(shield, clock)
    print(f"an S3 client from a sixteenth address, signed for AWS with a key from elsewhere, lists the buckets, a "
          f"bucket and fetches an object: {' '.join(map(str, answers))}; signals {', '.join(signals)}")
    status, hits = s3_lure_key(shield, clock)
    print(f"a seventeenth lists a bucket at backups.s3.example.com with the key in the fake config/production.yml: "
          f"{status} on the first request ({hits})")
    answers, action, events, status, hits, after = surfaces(shield, clock, canaries)
    print(f"an eighteenth address, blocked for taking a canary, gets the decoy surfaces: /backup/, app.env.bak, the "
          f"sign-in page, signing in with its password, the console, adding a user, the internal API with a key from "
          f"the console: {' '.join(map(str, answers))}; {events} decoy events, the action recorded as {action!r}")
    print(f"a nineteenth signs in to /admin/ with that password: {status} on the first request ({hits}); its next "
          f"page: {after}")
    answer, events = callbacks(shield, clock)
    print(f"an hour later, another of the eighteenth's machines looks up the replica host its app.env.bak names and "
          f"posts to the deploy webhook (the receiver answers {answer!r}): "
          + "; ".join(f"{e['hits'][0]} from {e['ip']}, {e['hits'][1]}, issued to {e['issued_to']}" for e in events))
    read, call, posted, after, timeline = linked(shield, clock)
    print(f"a twentieth address reads /openapi.json and browses on: {' '.join(map(str, read))}; a twenty-first "
          f"loads the login page and calls the API with the twentieth's key: {' '.join(map(str, call))}; a twenty-second posts the form the twenty-first "
          f"loaded: {posted}; the twentieth's and twenty-first's next pages: {' '.join(map(str, after))}. "
          f"The log, read back as `artex-shield timeline` does:")
    for line in timeline:
        print("    " + line if line else "")
    answers = archived_urls(shield, clock)
    print(f"a twenty-fifth address works through the site's URLs as the Wayback Machine lists them, an old page "
          f"the site took down among them: {' '.join(map(str, answers))}")
    print("an injection in a login form, then as ARTEX's waf_differential resends it, each from an address of its own:")
    for what, status, signals in body_disguises(shield, clock):
        print(f"    {what:<24} {status}  {signals}")
    print("waf_differential on a request no pattern knows, each disguise after the other from one address:")
    for what, answers, signals in respelled(shield, clock):
        print(f"    {what:<32} {' '.join(map(str, answers)):<28} {signals}")
    print("a coupon redeemed many times at once (ARTEX's RaceHTTP), each run from an address of its own:")
    for what, (passed, throttled, blocked), signals in race_bursts(shield, clock):
        print(f"    {what:<20} {passed:>2} passed, {throttled:>2} throttled, {blocked:>2} blocked   {signals}")
    answers, signals = desync_probe(shield, clock)
    print(f"an address tries ARTEX's six forms of a smuggled request, each refused by the proxy: its next page after "
          f"each is answered {' '.join(map(str, answers))} ({signals})")
    answers, signals = ai_sweep(shield, clock)
    print(f"an address looks for AI endpoints (ARTEX's ai-app-security skill), none of them here: "
          f"{' '.join(f'{path} {status}' for path, status in answers)} ({signals})")
    answers, status, signals = mcp_reader(shield, clock)
    print(f"another reads the decoy MCP server at /mcp ({' '.join(map(str, answers))}), and a third calls /api/internal "
          f"with the key in its file: blocked, and answered by the decoy API ({status}: {signals})")
    crawled, refused, went_on, linked_by = proxy_switch(shield, clock)
    print(f"a twenty-third address crawls the site, every page and then /dead-0 onwards, and is blocked at request "
          f"{crawled}; it is turned away from {refused} more. ARTEX's operator activates another proxy, and from a "
          f"twenty-fourth address the task goes on where it was turned away: blocked at its request {went_on} "
          f"({linked_by})")
    tally = visitors(shield, clock, canaries)
    print(f"\n{'legitimate client':<26} {'clients':>7} {'requests':>9} {'stopped':>8}")
    for kind, (clients, requests, stopped) in tally.rows.items():
        print(f"{kind:<26} {clients:>7} {requests:>9} {stopped:>8}")
    stopped = tally.total(2)
    print(f"\nforced on visitors by a hostile page: {tally.forced[0]} requests, {tally.forced[1]} refused, "
          f"{sum(net.startswith('198.') for net in shield.blocklist())} visitors blocked")
    # The same street on a shield with block widening switched on: not part of
    # the count above, a picture of what the option costs.
    wide_clock, wide_tally = Clock(), Tally()
    ipv6_street(Shield(Config(mode="enforce", v6_escalate_after=8), clock=wide_clock), wide_clock, wide_tally,
                random.Random(11))
    _, sent, lost = wide_tally.rows["IPv6 neighbours of scanners"]
    print(f"the same IPv6 street with block widening on (v6_escalate_after=8): {lost} of {sent} requests stopped")
    # The writers again with nothing exempt: what leaving that out costs.
    bare_clock, bare_tally = Clock(), Tally()
    writers(Shield(Config(mode="enforce", inspect_body=True), clock=bare_clock), bare_clock, bare_tally, random.Random(13))
    print("body inspection with nothing exempt: " + ", ".join(
        f"{lost} of {sent} from {kind} stopped" for kind, (_, sent, lost) in bare_tally.rows.items()))
    # A campaign that resumes (ARTEX resumes a paused task where it left off),
    # after other clients have pushed its track out of a small table.
    for memory in (7 * 86400, 0):
        resumed_clock = Clock()
        resumed = Shield(Config(mode="enforce", max_tracks=100, strike_memory=memory), clock=resumed_clock)
        first = resumed_block(resumed, resumed_clock)
        resumed_clock.t += 2 * 86400
        for i in range(200):                       # other visitors meanwhile, twice the table
            resumed.check(f"198.18.200.{i}", "GET", "/", "", BROWSER)
        again = resumed_block(resumed, resumed_clock)
        print(f"a campaign resumed two days later, its track pushed out meanwhile, strike_memory={memory:g} s: "
              f"blocked for {first / 3600:g} h, then {again / 3600:g} h")
    intact = evidence(written, clock)
    surfaced = sum(not ip.startswith("203.0.113.") for ip in SURFACED)
    print(f"requests from anyone outside the campaign answered by a decoy surface: {surfaced}")
    stray = [c for c in COOKIE_PATHS for page in SITE if page == c or page.startswith(c.rstrip("/") + "/")]
    print(f"cookies the decoys set, for {', '.join(sorted(COOKIE_PATHS))}: {len(stray)} would reach a page of the site")
    # Nobody who only opened or loaded a link may be in a campaign: not on the shield, nor in the log read back.
    read_back = Log()
    read_back.read(written)
    joined = sorted({m for c in read_back.campaigns().values() for m in c.members if not m.startswith("203.0.113.")}
                    | {k for k in shield._campaign_of if not k.startswith("203.0.113.")})
    print(f"visitors put in a campaign, by the shield or by the log read back: {len(joined)}")
    print(f"legitimate traffic: {tally.total(1)} requests from {tally.total(0)} clients, {stopped} stopped")
    return stopped + surfaced + len(stray) + len(joined) + (0 if intact else 1)


def evidence(lines, clock, campaign="203.0.113.35"):
    """The run's event log, checked as `artex-shield verify-log` checks it,
    and the evidence bundle `artex-shield evidence` makes for the linked
    campaign. Returns whether the log is intact."""
    s = scan(["-"], io.StringIO("".join(line + "\n" for line in lines)))
    verdict = s.checker.verdict(lambda _: "the log")
    print("\nthe event log, read back as `artex-shield verify-log` does:")
    for line in render_verdict(verdict):
        print("    " + line)
    c = find(s.log, campaign)
    with tempfile.TemporaryDirectory() as d:
        made = bundle(s, c, os.path.join(d, "evidence.zip"), clock())
        with zipfile.ZipFile(made["path"]) as z:
            names = z.namelist()
    print(f"`artex-shield evidence {c.id}`: {made['events']} events about {len(c.members)} addresses, chain "
          f"{'intact' if made['intact'] else 'NOT intact'}, in {', '.join(names)}")
    return verdict.intact()


if __name__ == "__main__":
    raise SystemExit(1 if main() else 0)
