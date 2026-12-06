"""examples/static.conf as a site would run it: OpenResty serving the files in
tests/static-site, with the shield in enforce mode. nginx's own 404s for
missing files must reach the shield as an app's would.

    docker run -d --name static -p 8085:8080 \\
      -e ARTEX_SHIELD_MODE=enforce -e ARTEX_SHIELD_CANARY_SECRET=ci-only-canary-secret \\
      -e ARTEX_SHIELD_TRUSTED_PROXIES=172.16.0.0/12 \\
      -e ARTEX_SHIELD_ARTIFACT_PROBES=1 -e ARTEX_SHIELD_ARTIFACT_IGNORE_PREFIXES=/assets/models \\
      -e ARTEX_SHIELD_CLOUD_PROBES=1 -e ARTEX_SHIELD_CLOUD_IGNORE_HOSTS=s3.media.example \\
      -e ARTEX_SHIELD_TRIPWIRE_SECRET=ci-only-tripwire-secret -e ARTEX_SHIELD_TRIPWIRE_OPENAPI_PATHS=/openapi.json \\
      -e ARTEX_SHIELD_DECOY_SURFACES=admin,api,backup -e ARTEX_SHIELD_CALLBACK_DOMAIN=cb.example.net \\
      -e ARTEX_SHIELD_CAMPAIGN_WINDOW=86400 \\
      -v "$PWD/ports/openresty/lib:/opt/artex-shield/lib:ro" \\
      -v "$PWD/ports/openresty/examples/artex_settings.lua:/opt/artex-shield/artex_settings.lua:ro" \\
      -v "$PWD/ports/openresty/examples/static.conf:/usr/local/openresty/nginx/conf/nginx.conf:ro" \\
      -v "$PWD/ports/openresty/tests/static-site:/var/www/site:ro" openresty/openresty:1.27.1.2-bookworm-fat
    ARTEX_SHIELD_CANARY_SECRET=ci-only-canary-secret ARTEX_SHIELD_ARTIFACT_PROBES=1 \\
      ARTEX_SHIELD_ARTIFACT_IGNORE_PREFIXES=/assets/models ARTEX_SHIELD_TRIPWIRE_SECRET=ci-only-tripwire-secret \\
      ARTEX_SHIELD_TRIPWIRE_OPENAPI_PATHS=/openapi.json ARTEX_SHIELD_CLOUD_PROBES=1 \\
      ARTEX_SHIELD_CLOUD_IGNORE_HOSTS=s3.media.example ARTEX_SHIELD_DECOY_SURFACES=admin,api,backup \\
      ARTEX_SHIELD_CALLBACK_DOMAIN=cb.example.net ARTEX_SHIELD_CAMPAIGN_WINDOW=86400 \\
      python3 ports/openresty/tests/static.py http://127.0.0.1:8085

Visitors' addresses travel in X-Forwarded-For from Docker's bridge, which
the container trusts. Standard library only; the canary paths come from the
Python reference in src/, which also reads back the fake openapi.json's key
and the credentials a decoy surface hands out.
Exits 1 on any failure.
"""
import os
import re
import sys
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "..", "src"))
from artex_shield import make_canaries, make_debug_build, read_tripwire  # noqa: E402

BASE = (sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8085").rstrip("/")
SECRET = os.environ.get("ARTEX_SHIELD_CANARY_SECRET", "")
ARTIFACTS = os.environ.get("ARTEX_SHIELD_ARTIFACT_PROBES", "") in ("1", "true", "yes")
SERVED = (os.environ.get("ARTEX_SHIELD_ARTIFACT_IGNORE_PREFIXES", "").replace(",", " ").split() or [""])[0]
TRIPWIRE = os.environ.get("ARTEX_SHIELD_TRIPWIRE_SECRET", "")
OPENAPI = (os.environ.get("ARTEX_SHIELD_TRIPWIRE_OPENAPI_PATHS", "").replace(",", " ").split() or [""])[0]
CLOUD = os.environ.get("ARTEX_SHIELD_CLOUD_PROBES", "") in ("1", "true", "yes")
CLOUD_HOST = (os.environ.get("ARTEX_SHIELD_CLOUD_IGNORE_HOSTS", "").replace(",", " ").split() or [""])[0]
SURFACES = os.environ.get("ARTEX_SHIELD_DECOY_SURFACES", "").replace(",", " ").split()
CALLBACK = os.environ.get("ARTEX_SHIELD_CALLBACK_DOMAIN", "")
CAMPAIGNS = float(os.environ.get("ARTEX_SHIELD_CAMPAIGN_WINDOW", "") or 0) > 0
BROWSER = {"User-Agent": "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0",
           "Accept": "text/html,application/xhtml+xml,*/*;q=0.8", "Accept-Language": "en-GB,en;q=0.7"}
failures = []


def expect(what, ok, detail=""):
    print(("ok    " if ok else "FAIL  ") + what)
    if not ok:
        failures.append(what)
        if detail:
            print("      " + str(detail)[:300])


def fetch(path, ip, headers=BROWSER, method="GET"):
    req = urllib.request.Request(BASE + path, headers={**headers, "X-Forwarded-For": ip}, method=method)
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, r.headers.get("Content-Type", ""), r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.headers.get("Content-Type", ""), e.read().decode("utf-8", "replace")


status, ctype, body = fetch("/", "198.51.100.1")
expect(f"the site's page is served ({status})", status == 200 and "A static site" in body and ctype.startswith("text/html"))
status, ctype, _ = fetch("/robots.txt", "198.51.100.1")
expect(f"and its robots.txt ({status})", status == 200 and ctype.startswith("text/plain"))
status, _, _ = fetch("/_artex/health", "198.51.100.1")
expect(f"the health check answers before the shield ({status})", status == 204)

codes = {fetch(f"/assets/photo-{i}.png", "198.51.100.2")[0] for i in range(25)}
status, _, _ = fetch("/", "198.51.100.2")
expect(f"25 missing images cost a visitor nothing ({sorted(codes)}, then {status})", codes == {404} and status == 200)

codes = {fetch(f"/backup-{i}", "203.0.113.20")[0] for i in range(30)}
status, headers_type, body = fetch("/", "203.0.113.20")
expect(f"30 guessed paths, answered by nginx's own 404s, get the guesser throttled ({sorted(codes)}, then {status})",
       codes == {404} and status == 429 and body.startswith("Too many requests. Reference: "), body)

canaries = make_canaries(SECRET) if SECRET else []
expect("a canary secret was given", bool(canaries))
if canaries:
    status, _, body = fetch(canaries[0], "203.0.113.30")
    expect(f"a canary path is a block ({status})", status == 403 and body.startswith("Request blocked. Reference: "))
    status, _, body = fetch("/", "203.0.113.30")
    expect(f"and the page is not served to that address again ({status})", status == 403 and "A static site" not in body)
    # The decoy debug build, from the same secret: a file nginx would answer 404 for, decided before that.
    status, _, body = fetch(make_debug_build(SECRET), "203.0.113.31")
    expect(f"the decoy debug build is a block ({status})",
           status == 403 and body.startswith("Request blocked. Reference: "))

expect("artifact probes were turned on, with a path where the site serves such files", ARTIFACTS and bool(SERVED))
if ARTIFACTS and SERVED:
    status = fetch(SERVED + "/churn_model.joblib", "203.0.113.50")[0]
    time.sleep(0.2)                     # the statuses go back to the shield in a timer after each response
    after = fetch("/", "203.0.113.50")[0]
    expect(f"a missing model under {SERVED}, where the site serves them, costs nothing ({status}, then {after})",
           status == 404 and after == 200)
    codes = [fetch(path, "203.0.113.51")[0] for path in ("/backup/", "/debug/")]
    time.sleep(0.2)
    status, _, body = fetch("/", "203.0.113.51")
    expect(f"listings of /backup/ and /debug/, answered by nginx's own 404s, get the client blocked ({codes}, then "
           f"{status})", codes == [404, 404] and status == 403 and body.startswith("Request blocked. Reference: "), body)
    # One missing pickle or compiled module is 60 points: the client's next request is throttled, not served.
    for ip, path in (("203.0.113.52", "/backup/session_store.pkl"),
                     ("203.0.113.53", "/app/__pycache__/views.cpython-312.pyc")):
        code = fetch(path, ip)[0]
        time.sleep(0.2)
        status, _, body = fetch("/", ip)
        expect(f"{path}, answered by nginx's own 404, gets the client throttled ({code}, then {status})",
               code == 404 and status == 429 and body.startswith("Too many requests. Reference: "), body)

expect("the tripwire was turned on, with a fake openapi.json", bool(TRIPWIRE and OPENAPI))
if TRIPWIRE and OPENAPI:
    status, ctype, body = fetch(OPENAPI, "203.0.113.60")
    key = re.search(r'"api_key":"svc_([0-9a-f]{44})"', body)
    wire = read_tripwire(TRIPWIRE, key.group(1)) if key else None
    expect(f"the fake openapi.json, a file the site does not have, is answered by the edge with a key of the "
           f"client's own ({status})", status == 200 and ctype == "application/json" and wire is not None
           and (wire.place, wire.client) == ("openapi", "203.0.113.60"), body[:200])
    staging = re.search(r'"url":"https://([0-9a-f]{44})\.' + re.escape(CALLBACK) + r'/api/internal"', body)
    expect("with a callback domain, it names a staging host under it, the client's own key as its name",
           not CALLBACK or (staging is not None and staging.group(1) == (key.group(1) if key else "")), body[:400])
    status = fetch("/", "203.0.113.60")[0]
    expect(f"and costs the client nothing ({status})", status == 200)
    status, _, body = fetch("/", "203.0.113.61", {**BROWSER, "X-API-Key": "svc_" + (key.group(1) if key else "")})
    expect(f"its key, presented, is a block ({status})", status == 403 and body.startswith("Request blocked. Reference: "))
    status = fetch("/", "203.0.113.60")[0]
    expect(f"with campaigns, the client it was made for is blocked too, and without, it is not ({status})",
           status == (403 if CAMPAIGNS else 200))

expect("cloud probes were turned on, with a host name the site takes AWS requests at", CLOUD and bool(CLOUD_HOST))
if CLOUD and CLOUD_HOST:
    # What boto3 sends for ListBuckets with an endpoint_url pointed at the site.
    s3 = {"User-Agent": "Boto3/1.35.36 md/Botocore#1.35.36 ua/2.0 os/linux#6.8.0 lang/python#3.12.3 Botocore/1.35.36",
          "Host": "backups.s3.example.org", "X-Amz-Date": "20261204T101500Z",
          "X-Amz-Content-SHA256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
          "Authorization": "AWS4-HMAC-SHA256 Credential=AKIAEXAMPLEKEY000001/20261204/us-east-1/s3/aws4_request, "
                           "SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature=" + "5d" * 32}
    codes = [fetch("/", "203.0.113.70", {**BROWSER, "X-Amz-Cf-Id": "f2Cp9yXwQ-HnvZ8kTq1mL0aB3cD4eF5gH6iJ7kL8mN9oP0qR1sT2u=="})[0],
             fetch("/", "203.0.113.70", {**s3, "Host": "files." + CLOUD_HOST})[0], fetch("/", "203.0.113.70")[0]]
    expect(f"CloudFront's own header, and a host name the site takes AWS requests at, cost nothing ({codes})",
           codes == [200, 200, 200])
    status, _, body = fetch("/", "203.0.113.71", s3)
    expect(f"an S3 client's signed request is stopped ({status})",
           status == 429 and body.startswith("Too many requests. Reference: "), body)

expect("the decoy surfaces were turned on, with the tripwire's secret", "backup" in SURFACES and bool(TRIPWIRE))
if "backup" in SURFACES and TRIPWIRE:
    status = fetch("/backup/", "198.51.100.3")[0]
    expect(f"a visitor the edge is not stopping gets the site's own answer at /backup/ ({status})", status == 404)
    fetch("/", "203.0.113.80", {"User-Agent": "sqlmap/1.8.4#stable"})
    status, ctype, body = fetch("/backup/", "203.0.113.80")
    expect(f"a client it has blocked gets a fake listing there instead ({status})", status == 200
           and ctype == "text/html; charset=utf-8" and '<a href="app.env.bak">app.env.bak</a>' in body, body[:300])
    status, _, body = fetch("/backup/app.env.bak", "203.0.113.80")
    saved = re.search(r"BREAKGLASS_PASSWORD=([0-9a-f]{44})", body)
    wire = read_tripwire(TRIPWIRE, saved.group(1)) if saved else None
    expect(f"and files in it holding credentials made for that client ({status})", status == 200 and wire is not None
           and (wire.place, wire.client) == ("backup", "203.0.113.80"), body[:300])
    if CALLBACK:
        hook = re.search(r"^DEPLOY_WEBHOOK_URL=https://([0-9a-f]{44})\." + re.escape(CALLBACK) + r"/hooks/deploy$", body,
                         re.M)
        wire = read_tripwire(TRIPWIRE, hook.group(1)) if hook else None
        expect("with a callback domain, a webhook host under it made for that client", wire is not None
               and (wire.place, wire.client) == ("backup", "203.0.113.80"), body[:400])
        status = fetch("/", "203.0.113.81", {**BROWSER, "Host": f"{hook.group(1) if hook else ''}.{CALLBACK}"})[0]
        expect(f"a request to that name reaching the site from elsewhere is a block ({status})", status == 403)

status, _, body = fetch("/", "203.0.113.40", {"User-Agent": "sqlmap/1.8.4#stable"})
expect(f"a scanner gets no page ({status})", status == 403 and "A static site" not in body)
status, _, _ = fetch("/", "203.0.113.40", method="HEAD")
expect(f"nor a HEAD of one ({status})", status == 403)

print("all good" if not failures else f"{len(failures)} failed")
sys.exit(1 if failures else 0)
