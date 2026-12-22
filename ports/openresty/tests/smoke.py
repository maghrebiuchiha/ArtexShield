"""The edge module in real nginx, as a site runs it: tests/nginx/smoke.conf,
four workers in enforce mode in front of an origin that counts what reaches
it. What the vector harness cannot show: blocks shared by every worker, the
statuses fed back after the response (in a timer) building a block, internal
redirects decided on once, bodies read from memory and from a temporary file,
the fake config lure, a repository dumper and the decoy .git/, serialized
artifacts the origin does not have, an S3 client's signed request (stopped
before the origin; CloudFront's own header never counts, nor a path or host
name the site takes them at), the hidden-field tripwire (the field the
site is handed, a client's own dropped in either spelling) and the fake
openapi.json, the client check's endpoints and the admin location.

    python3 ports/openresty/tests/smoke.py [http://127.0.0.1:8499]

Each request goes on a new connection, so the four workers share the work.
Standard library only; exits 1 on any failure.
"""
import json
import re
import socket
import sys
import time
import urllib.parse

URL = urllib.parse.urlsplit(sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8499")
BROWSER = {"User-Agent": "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0",
           "Accept": "text/html,application/xhtml+xml,*/*;q=0.8", "Accept-Language": "en-GB,en;q=0.7"}
TOKEN = "api_live_smoke0123456789"
failures = []


def expect(what, ok, detail=""):
    print(("ok    " if ok else "FAIL  ") + what)
    if not ok:
        failures.append(what)
        if detail:
            print("      " + str(detail)[:400])


def raw(request: bytes, host=None, port=None):
    """Send one request on a new connection; (status, headers, body)."""
    with socket.create_connection((host or URL.hostname, port or URL.port), timeout=10) as s:
        s.sendall(request)
        data = b""
        while True:
            chunk = s.recv(65536)
            if not chunk:
                break
            data += chunk
    head, _, body = data.partition(b"\r\n\r\n")
    lines = head.decode("latin-1").split("\r\n")
    headers = {}
    for line in lines[1:]:
        k, _, v = line.partition(":")
        headers.setdefault(k.strip().lower(), []).append(v.strip())
    if "chunked" in headers.get("transfer-encoding", []):
        plain = b""
        while True:
            size, _, rest = body.partition(b"\r\n")
            size = int(size.split(b";")[0], 16)
            if size == 0:
                break
            plain, body = plain + rest[:size], rest[size + 2:]
        body = plain
    return int(lines[0].split()[1]), {k: v[0] if len(v) == 1 else v for k, v in headers.items()}, body


def fetch(path, ip, headers=BROWSER, method="GET", body=None, target=None):
    lines = [f"{method} {target or path} HTTP/1.1", f"Host: {headers.get('Host', 'shop.example')}",
             f"X-Forwarded-For: {ip}", "Connection: close"]
    lines += [f"{k}: {v}" for k, v in headers.items() if k != "Host"]
    if body is not None:
        lines.append(f"Content-Length: {len(body)}")
    return raw(("\r\n".join(lines) + "\r\n\r\n").encode("latin-1") + (body or b""))


def events():
    status, _, body = raw(b"GET /__events HTTP/1.1\r\nHost: shop.example\r\nConnection: close\r\n\r\n")
    return json.loads(body) if status == 200 else []


def origin_saw(ip):
    _, _, body = raw(f"GET /__origin/seen?ip={ip} HTTP/1.1\r\nHost: o\r\nConnection: close\r\n\r\n".encode(),
                     port=8498)
    return int(body or b"0")


def settle():
    time.sleep(0.2)                     # the statuses go back to the shield in a timer after each response


# ---- decoys that look like the site: the headers of what it answers, learned by all workers together --------
# First of all, since what they wear is learned from the first 16 answers and then kept for an hour.
for _ in range(16):
    status, shop, _ = fetch("/shop", "198.51.100.243")
status, headers, body = fetch("/openapi.json", "203.0.113.243")
expect("a decoy carries what the site behind nginx sends with its pages, each value new",
       headers.get("x-powered-by") == "PHP/8.3.1" and re.fullmatch("[0-9a-f]{16}", headers.get("x-request-id", ""))
       and headers["x-request-id"] != shop["x-request-id"]
       and re.fullmatch(r"shop=[0-9a-f]{8}; Path=/openapi\.json; HttpOnly\|theme=[a-z]{4}; Path=/openapi\.json",
                        "|".join(headers.get("set-cookie", []))) and "0f0f0f0f" not in headers["set-cookie"][0], headers)
expect("nginx's own headers once, and none it hides", headers.get("x-frame-options") == "DENY"
       and headers.get("server") == shop.get("server") and "x-generator" not in headers, headers)
status, headers, body = fetch("/config/production.yml", "203.0.113.243")
expect(f"the fake config file too ({status})", status == 200 and headers.get("x-powered-by") == "PHP/8.3.1"
       and int(headers["content-length"]) == len(body) > 0, headers)

# ---- a visitor --------------------------------------------------------------------------------
status, headers, body = fetch("/", "198.51.100.1")
expect(f"a page is served through the edge ({status})", status == 200 and b"page" in body)
expect("the origin saw it", origin_saw("198.51.100.1") == 1)

# ---- a scanner, and the block every worker holds ------------------------------------------------
status, _, body = fetch("/", "203.0.113.10", {"User-Agent": "sqlmap/1.8.4#stable"})
expect(f"a scanner is blocked ({status})", status == 403 and body.startswith(b"Request blocked. Reference: "), body)
workers, codes = set(), set()
for _ in range(40):
    status, headers, _ = fetch("/", "203.0.113.10")
    codes.add(status)
    workers.add(headers.get("x-worker"))
expect(f"its address stays blocked on every later request ({sorted(codes)})", codes == {403})
expect(f"by every worker that answered ({len(workers)} of 4)", len(workers) >= 3, workers)
expect("none of it reached the origin", origin_saw("203.0.113.10") == 0)
status, headers, body = fetch("/", "203.0.113.10", method="HEAD")
expect(f"a HEAD from it is blocked too, without a body ({status})", status == 403 and body == b"")

# ---- one client, many workers at once: no update is lost -------------------------------------------
import threading
barrier, results = threading.Barrier(40), []


def hit():
    barrier.wait()
    results.append(fetch("/", "203.0.113.70", target="/item?id=1%27%20or%20%271%27%3D%271")[0])


threads = [threading.Thread(target=hit) for _ in range(40)]
for th in threads:
    th.start()
for th in threads:
    th.join()
expect(f"40 payloads at once from one address: only the first passes ({sorted(set(results))}, "
       f"{results.count(200)} passed)", results.count(200) == 1 and len(results) == 40)

# ---- a race: the last byte of 32 copies held back, then let go at once (ARTEX's wire/race.go) -------


def race(ip, bodies):
    socks = []
    for body in bodies:
        s = socket.create_connection((URL.hostname, URL.port), timeout=10)
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        head = "\r\n".join(["POST /redeem HTTP/1.1", "Host: shop.example", f"X-Forwarded-For: {ip}", "Connection: close",
                            "Cookie: session=1", f"Content-Length: {len(body)}"]
                           + [f"{k}: {v}" for k, v in BROWSER.items()])
        s.sendall(head.encode() + b"\r\n\r\n" + body[:-1])
        socks.append(s)
    time.sleep(0.1)
    for s, body in zip(socks, bodies):
        s.sendall(body[-1:])
    codes = []
    for s in socks:
        codes.append(int(s.makefile("rb").readline().split()[1]))
        s.close()
    return codes


codes = race("203.0.113.230", [b"coupon=WELCOME10"] * 32)
expect(f"32 copies of one request at once, over four workers: 19 pass, then it is stopped ({sorted(set(codes))}, "
       f"{codes.count(200)} passed)", codes.count(200) == 19 and codes.count(403) == 8, codes)
codes = race("198.51.100.230", [b"item=%03d" % i for i in range(32)])
expect("32 different requests as close together all pass", codes == [200] * 32, codes)

# ---- smuggling: what nginx refuses for its framing, by itself (ARTEX's wire/attack_v2.go) ---------------


def desync(ip):
    base = (f"POST /login HTTP/1.1\r\nHost: shop.example\r\nX-Forwarded-For: {ip}\r\n"
            + "".join(f"{k}: {v}\r\n" for k, v in BROWSER.items())).encode()
    hidden = b"GET /admin HTTP/1.1\r\nHost: shop.example\r\n\r\n"
    chunked, inner = b"3\r\na=1\r\n0\r\n\r\n" + hidden, b"a=1" + hidden
    line, end = b"%x\r\n" % len(inner), b"Connection: keep-alive\r\n\r\n"
    cl, te = b"Content-Length: %d\r\n", b"Transfer-Encoding%s: chunked\r\n"
    yield base + cl % len(chunked) + te % b"" + end + chunked
    yield base + cl % len(line) + te % b"" + end + line + inner + b"\r\n0\r\n\r\n"
    for junk in (b"\x0b", b"\t", b" "):
        yield base + cl % len(chunked) + te % junk + end + chunked
    yield base + cl % 3 + cl % len(inner) + end + inner


after = []
for probe in desync("203.0.113.231"):
    status = raw(probe)[0]
    settle()
    after.append((status, fetch("/", "203.0.113.231")[0]))
expect("ARTEX's six forms of a smuggled request are each refused by nginx, and the client is blocked at the last",
       [a[0] for a in after] == [400] * 6 and [a[1] for a in after] == [200, 200, 429, 429, 429, 403], after)
seen = [e["hits"] for e in events() if e.get("ip") == "203.0.113.231" and e["ref"] == "-"]
expect("each kind is named once", seen == [["framing:cl-te"], ["framing:header"], ["framing:cl-cl"]], seen)
expect("the hidden request never reached the origin", origin_saw("203.0.113.231") == 2)
for _ in range(8):
    raw(next(desync("198.51.100.231")))
settle()
expect("one kind of it, over and over, stops no one", fetch("/", "198.51.100.231")[0] == 200)
for bad in (b"Cookie: " + b"a" * 300000 + b"\r\n", b"Foo Bar: x\r\n", b"Host: again\r\n"):
    try:
        raw(b"GET / HTTP/1.1\r\nHost: shop.example\r\nX-Forwarded-For: 198.51.100.232\r\n" + bad + b"\r\n")
    except OSError:
        pass                                            # closed on what was still being sent
settle()
seen = [e["hits"] for e in events() if e.get("ip") == "198.51.100.232"]
expect("nor is any other refusal scored", seen == [], seen)

# ---- hostile header text costs no more than any other -------------------------------------------
started = time.perf_counter()
status, _, _ = fetch("/", "198.51.100.80", {**BROWSER, "X-Pad": "a" + " " * 7000 + "x",
                                            "Cookie": "artex_check=a" + '"' * 7000 + "x"})
took = time.perf_counter() - started
expect(f"7 KB runs of spaces and quotes in headers are read in linear time ({status}, {took * 1000:.0f} ms)",
       status == 200 and took < 0.1)

started = time.perf_counter()
codes = [fetch("/", f"198.51.100.{90 + i}", {**BROWSER, "User-Agent": atom * (30000 // len(atom))},
               target="/search?q=" + urllib.parse.quote(atom * (20000 // len(atom))))[0]   # 64 KB once encoded
         for i, atom in enumerate(("a", "mozilla/5.0 ", "' or "))]
took = time.perf_counter() - started
expect(f"30 KB of hostile text in a header, and 20 KB in the URL, are decided on ({codes}, {took * 1000:.0f} ms)",
       all(c in (200, 403, 429) for c in codes) and took < 1)

status, _, body = raw(b"GET /__patterns HTTP/1.1\r\nHost: shop.example\r\nConnection: close\r\n\r\n")
matrix = json.loads(body) if status == 200 else {}
expect(f"in nginx, every pattern gets through the hostile 30 KB inputs on the JIT stack configure() sets "
       f"({matrix.get('count')} patterns, {matrix.get('jit_stack')} out of stack)",
       matrix.get("jit_stack") == 0 and matrix.get("failed") in ([], {}) and matrix.get("slow") in ([], {}), matrix)

# ---- 404s fed back after the response build a block --------------------------------------------
codes = [fetch(f"/missing/guess-{i}", "203.0.113.20")[0] for i in range(10)]
settle()
status, _, _ = fetch("/", "203.0.113.20")
seen = [e for e in events() if e["ip"] == "203.0.113.20"]
expect(f"ten missing paths, fed back after each response, get the client throttled ({status})",
       codes == [404] * 10 and status == 429
       and [e["hits"] for e in seen[:2]] == [["behavior:path-enumeration"]] * 2, seen)
codes = []
while len(codes) < 10 and (not codes or codes[-1] == 429):
    codes.append(fetch("/", "203.0.113.20")[0])
# 85 now, +5 for each request inside its Retry-After, less a little decay: a block on the fourth or fifth
expect(f"asking again while told to wait ends in a block ({codes})", codes[-1] == 403 and 4 <= len(codes) <= 5)

# ---- the path as sent, not as nginx resolved it --------------------------------------------------
status, _, _ = fetch("/", "203.0.113.30", target="/a/b/../../etc/passwd")
seen = [e for e in events() if e["ip"] == "203.0.113.30"]
expect("a traversal nginx would resolve away is still seen",
       any("payload:traversal" in e["hits"] for e in seen), seen)
status, _, _ = fetch("/", "203.0.113.31", target="http://other.example/.git/config")
seen = [e for e in events() if e["ip"] == "203.0.113.31"]
expect(f"an absolute-form request is read by its path ({status})",
       any("decoy:sensitive-file-probe" in e["hits"] for e in seen), seen)

# ---- internal redirects: decided on once ---------------------------------------------------------
for where, ip in (("/named/", "203.0.113.40"), ("/uri/", "203.0.113.41")):
    status, _, _ = fetch("/", ip, target=where + "item?id=1%27%20or%20%271%27%3D%271")
    seen = [e for e in events() if e["ip"] == ip]
    expect(f"a request redirected inside nginx ({where}) is decided on once ({status}, {len(seen)} event)",
           status == 200 and len(seen) == 1 and "payload:sqli" in seen[0]["hits"], seen)
for where, ip in (("/named/", "203.0.113.42"), ("/uri/", "203.0.113.43")):
    codes = {fetch("/", ip, target=f"{where}missing/guess-{i}")[0] for i in range(5)}
    settle()
    seen = [e for e in events() if e["ip"] == ip]
    expect(f"404s after a redirect inside nginx ({where}) are fed back under the paths asked for ({sorted(codes)})",
           codes == {404} and len(seen) == 1 and "behavior:path-enumeration" in seen[0]["hits"]
           and seen[0]["path"] == f"{where}missing/guess-4", seen)

# ---- honeytokens in bodies, from memory and from a temporary file ---------------------------------
form = {"Content-Type": "application/x-www-form-urlencoded", **BROWSER}
status, _, _ = fetch("/login", "203.0.113.50", form, "POST", f"user=a&key={TOKEN}".encode())
expect(f"a planted key in a small body is blocked ({status})", status == 403)
big = b"x" * 1000 + TOKEN.encode() + b"y" * 99000
status, _, _ = fetch("/upload", "203.0.113.51", form, "POST", big)
expect(f"in a 100 KB body nginx kept in a file, too ({status})", status == 403)
late = b"x" * 70000 + TOKEN.encode()
status, _, _ = fetch("/upload", "203.0.113.52", form, "POST", late)
expect(f"past the first 64 KiB it is not looked for, as the reference does ({status})", status == 200)
expect("blocked bodies never reached the origin", origin_saw("203.0.113.50") + origin_saw("203.0.113.51") == 0)

# ---- the fake config lure, served by the edge, and its credentials ----------------------------------
status, headers, body = fetch("/config/production.yml", "198.51.100.70")
found = re.search(rb'password: "([^"]+)"', body)
expect(f"the fake config is served as plain text ({status})", status == 200 and found is not None
       and headers.get("content-type") == "text/plain; charset=utf-8" and b"api_key: api_live_" in body, body)
expect("by the edge, not the origin", origin_saw("198.51.100.70") == 0)
status = fetch("/config/production.yml", "198.51.100.70", method="POST", body=b"x")[0]
expect(f"to GET and HEAD only ({status})", status == 405)
login = urllib.parse.urlencode({"user": "ops", "password": found.group(1).decode() if found else ""}).encode()
status, _, _ = fetch("/login", "203.0.113.71", form, "POST", login)
seen = [e for e in events() if e.get("ip") == "203.0.113.71"]
expect(f"its password, presented, is blocked ({status})", status == 403)
expect("and the event says where it was harvested", seen and seen[0]["hits"] == ["decoy:honeytoken-body",
                                                                                    "lure:fake-config"], seen)

# ---- a repository dumper, and the decoy .git/ answered by the edge ---------------------------------
answers = [fetch(path, "203.0.113.80") for path in ("/.git/HEAD", "/.git/", "/.git/config", "/.git/index")]
codes = [a[0] for a in answers]
expect(f"git-dumper's first requests get the decoy .git/, from any worker ({codes})", codes == [200, 404, 200, 200]
       and answers[0][2] == b"ref: refs/heads/main\n" and answers[1][2] == b"Not found\n"
       and answers[2][2].startswith(b"[core]\n") and answers[3][2].startswith(b"DIRC"), answers)
expect("as plain bytes, never cached, with no Retry-After",
       all(a[1].get("cache-control") == "no-store" and "retry-after" not in a[1] for a in answers)
       and answers[0][1].get("content-type") == "application/octet-stream", [a[1] for a in answers])
expect("none of it from the origin", origin_saw("203.0.113.80") == 0)
status = fetch("/", "203.0.113.80")[0]
expect(f"the dumper is blocked from the site ({status})", status == 403)
seen = [e for e in events() if e.get("ip") == "203.0.113.80"]
expect("and its event names git-dumper", any("behavior:git-dumper" in e["hits"] for e in seen), seen)
found = re.search(rb"https://[^:/]+:([^@]+)@git\.ops\.internal/", answers[2][2])
login = urllib.parse.urlencode({"user": "ops", "password": urllib.parse.unquote(found.group(1).decode())
                                if found else ""}).encode()
status, _, _ = fetch("/login", "203.0.113.81", form, "POST", login)
seen = [e for e in events() if e.get("ip") == "203.0.113.81"]
expect(f"the password in its .git/config, presented, is blocked ({status})", status == 403)
expect("and the event says where it was harvested", seen and seen[0]["hits"] == ["decoy:honeytoken-body",
                                                                                    "lure:git-config"], seen)

# ---- serialized artifacts: the origin's 404s, fed back --------------------------------------------
codes = [fetch(path, "203.0.113.85")[0] for path in ("/missing/models/churn_model.joblib", "/missing/models/encoder.pkl")]
settle()
status = fetch("/", "203.0.113.85")[0]
seen = [e for e in events() if e.get("ip") == "203.0.113.85"]
expect(f"missing models under /missing/models, opted out, count for nothing ({codes}, then {status})",
       codes == [404, 404] and status == 200 and seen == [], seen)
# One at a time. Each file is 60, this config's throttle line, so a request checked the moment the first
# one's 60 lands would be throttled, not scored. After the settle it has decayed just below the line.
codes = []
for path in ("/missing/session_store.pkl", "/missing/app/__pycache__/views.cpython-312.pyc"):
    codes.append(fetch(path, "203.0.113.86")[0])
    settle()
status = fetch("/", "203.0.113.86")[0]
seen = [e for e in events() if e.get("ip") == "203.0.113.86"]
expect(f"a missing pickle and compiled module, fed back from any worker, get the client blocked ({codes}, then "
       f"{status})", codes == [404, 404] and status == 403
       and sorted(e["path"] for e in seen if "recon:serialized-artifact" in e["hits"])
       == ["/missing/app/__pycache__/views.cpython-312.pyc", "/missing/session_store.pkl"], seen)

# ---- cloud-credential misuse: an S3 client pointed at the site ------------------------------------
# What boto3 sends for ListBuckets with an endpoint_url pointed at the site.
s3 = {"User-Agent": "Boto3/1.35.36 md/Botocore#1.35.36 ua/2.0 os/linux#6.8.0 lang/python#3.12.3 Botocore/1.35.36",
      "Host": "backups.s3.example.org", "X-Amz-Date": "20261204T101500Z",
      "X-Amz-Content-SHA256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
      "Authorization": "AWS4-HMAC-SHA256 Credential=AKIAEXAMPLEKEY000001/20261204/us-east-1/s3/aws4_request, "
                       "SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature=" + "5d" * 32}
codes = [fetch("/", "203.0.113.87", {**BROWSER, "X-Amz-Cf-Id": "f2Cp9yXwQ-HnvZ8kTq1mL0aB3cD4eF5gH6iJ7kL8mN9oP0qR1sT2u=="})[0],
         fetch("/storage/backups/db.sql.gz", "203.0.113.87", s3, "PUT", b"")[0],
         fetch("/", "203.0.113.87", {**s3, "Host": "files.s3.media.example"})[0]]
seen = [e for e in events() if e.get("ip") == "203.0.113.87"]
expect(f"CloudFront's own header, and a path and host name the site takes AWS requests at, count for nothing ({codes})",
       codes == [200, 200, 200] and seen == [] and origin_saw("203.0.113.87") == 3, seen)
status, headers, _ = fetch("/", "203.0.113.88", s3)
seen = [e for e in events() if e.get("ip") == "203.0.113.88"]
expect(f"an S3 client's signed request is stopped before the origin ({status})",
       status == 429 and origin_saw("203.0.113.88") == 0
       and seen and sorted(seen[0]["hits"]) == ["cloud:amz-header", "cloud:aws-signature", "cloud:s3-host"], seen)

# ---- the hidden-field tripwire, and the fake openapi.json answered by the edge ---------------------
# The client sends a field of its own in both spellings: CGI and FastCGI would read either as the edge's.
mine = {**BROWSER, "X-Artex-Tripwire-Field": "mine", "X_Artex_Tripwire_Field": "mine-too"}
status, _, body = fetch("/tripwire-echo", "203.0.113.90", mine)
handed = json.loads(body) if status == 200 else []
field = re.fullmatch(r'<input type="hidden" name="__state" value="([0-9a-f]{44})" form="__state-sync" disabled>',
                     handed[0][1]) if len(handed) == 1 else None
expect(f"the site is handed the client's own hidden field, and neither of the client's ({status})",
       field is not None and handed[0][0] == "X-Artex-Tripwire-Field", handed)
token = field.group(1) if field else ""
status = fetch("/login", "203.0.113.90", form, "POST", b"user=ops&password=hunter2")[0]
expect(f"a browser's post of the form, which never carries the disabled field, goes through ({status})",
       status == 200)
copied = urllib.parse.urlencode({"user": "ops", "password": "hunter2", "__state": token}).encode()
status = fetch("/login", "203.0.113.91", form, "POST", copied)[0]
expect(f"a post that copies every hidden field is blocked, from any address ({status})", status == 403)
status = fetch("/", "203.0.113.91")[0]
expect(f"and stays blocked ({status})", status == 403)
seen = [e for e in events() if e.get("ip") == "203.0.113.91"]
expect("the event names the form and the client the field was given to", seen and seen[0]["hits"] == [
    "decoy:tripwire-body", "tripwire:form", "tripwire:issued-to=203.0.113.90"], seen)
late = b"note=" + b"x" * 1000 + b"&__state=" + token.encode() + b"&rest=" + b"y" * 99000
status = fetch("/upload", "203.0.113.92", form, "POST", late)[0]
expect(f"in a 100 KB body nginx kept in a file, too ({status})", status == 403)
expect("none of them reached the origin", origin_saw("203.0.113.91") + origin_saw("203.0.113.92") == 0)
status, headers, body = fetch("/openapi.json", "203.0.113.93")
key = re.search(rb'"api_key":"svc_([0-9a-f]{44})"', body)
expect(f"the fake openapi.json is JSON, never cached, with a key of the client's own ({status})",
       status == 200 and key is not None and headers.get("content-type") == "application/json"
       and headers.get("cache-control") == "no-store" and headers.get("x-content-type-options") == "nosniff",
       [headers, body[:200]])
status = fetch("/openapi.json", "203.0.113.93", method="POST", body=b"{}")[0]
expect(f"to GET and HEAD only ({status})", status == 405)
expect("from the edge, not the origin", origin_saw("203.0.113.93") == 0)
api = {**BROWSER, "Accept": "application/json", "X-API-Key": "svc_" + (key.group(1).decode() if key else "")}
status, headers, body = fetch("/api/internal/users", "203.0.113.94", api)
expect(f"its key, presented, blocks: on the API it describes, the decoy surface answers ({status})",
       status == 200 and headers.get("content-type") == "application/json" and b'"api_key":"usr_' in body, body[:200])
status = fetch("/", "203.0.113.94")[0]
expect(f"and the site is closed to it ({status})", status == 403)
seen = [e for e in events() if e.get("ip") in ("203.0.113.93", "203.0.113.94")]
expect("the event says it came from the openapi.json given to another client", [e["hits"] for e in seen] == [
    ["decoy:tripwire-header", "tripwire:openapi", "tripwire:issued-to=203.0.113.93", "surface:api"]], seen)

# ---- the decoy MCP server, and a sweep of AI paths counted by all workers together ---------------------------
def rpc(body, ip="203.0.113.240"):
    return fetch("/mcp", ip, {**BROWSER, "Content-Type": "application/json"}, "POST", body)


status, headers, body = rpc(b'{"jsonrpc":"2.0","id":"a","method":"initialize"}')
expect(f"the decoy MCP server answers a call with its id ({status})", status == 200 and json.loads(body)["id"] == "a"
       and headers.get("content-type") == "application/json" and headers.get("cache-control") == "no-store", body[:200])
status, headers, body = rpc(b'{"method":"notifications/initialized"}')
expect(f"takes a notification with an empty 202 ({status})", status == 202 and body == b"", [headers, body])
status, headers, body = rpc(b"not json")
expect(f"and refuses what is no call as JSON-RPC does ({status})", status == 400 and b'"code":-32600' in body, body[:200])
status, headers, _ = fetch("/mcp", "203.0.113.240")
expect(f"a GET is told to POST ({status})", status == 405 and headers.get("allow") == "POST", headers)
_, _, body = rpc(b'{"id":1,"method":"resources/read","params":{"uri":"file:///etc/passwd"}}')
key = re.search(rb"service_key: svc_([0-9a-f]{44})", body)
status = fetch("/", "203.0.113.241", {**BROWSER, "X-API-Key": "svc_" + (key.group(1).decode() if key else "")})[0]
expect(f"the key in its file blocks whoever uses it ({status})", key is not None and status == 403, body[:300])
expect("none of it reached the origin", origin_saw("203.0.113.240") + origin_saw("203.0.113.241") == 0)
seen = [e["hits"] for e in events() if e.get("ip") in ("203.0.113.240", "203.0.113.241")]
expect("reading it is no event; using the key names the reader", seen == [
    ["decoy:tripwire-header", "tripwire:mcp", "tripwire:issued-to=203.0.113.240"]], seen)
codes = []
for path in ("/v1/chat/completions", "/api/chat", "/api/mcp", "/rag", "/embeddings"):
    codes.append(fetch("/missing" + path, "203.0.113.242")[0])
    settle()
status = fetch("/", "203.0.113.242")[0]
seen = [e["hits"] for e in events() if e.get("ip") == "203.0.113.242"]
expect(f"five missing AI paths of three kinds are a sweep, whichever worker answered ({codes}, then {status})",
       codes == [404] * 5 and status == 403             # 60, and 40 for five missing paths: enum_404_threshold is 5 here
       and seen[:1] == [["behavior:path-enumeration", "recon:ai-endpoints"]], seen)

# ---- the decoy surfaces, for a client every worker is stopping -----------------------------------------------
status = fetch("/admin/", "198.51.100.100")[0]
expect(f"a visitor the edge is not stopping gets the site's /admin/ ({status})",
       status == 200 and origin_saw("198.51.100.100") == 1)
status = fetch("/", "203.0.113.100", {"User-Agent": "sqlmap/1.8.4#stable"})[0]
expect(f"a scanner is blocked ({status})", status == 403)
answers, workers = set(), set()
for _ in range(12):
    status, headers, listing = fetch("/backup/", "203.0.113.100")
    answers.add((status, b'<a href="app.env.bak">app.env.bak</a>' in listing))
    workers.add(headers.get("x-worker"))
expect(f"then every worker answers /backup/ with the fake listing ({sorted(answers)}, {len(workers)} of 4)",
       answers == {(200, True)} and len(workers) >= 3)
status, _, saved = fetch("/backup/app.env.bak", "203.0.113.100")
password = re.search(rb"BREAKGLASS_PASSWORD=([0-9a-f]{44})", saved)
expect(f"a backup in it holds a password made for the client ({status})", status == 200 and password is not None, saved)
login = urllib.parse.urlencode({"username": "ops-breakglass", "password": password.group(1).decode() if password else ""})
status, headers, _ = fetch("/admin/login", "203.0.113.100", form, "POST", login.encode())
session = re.fullmatch(r"(ops_session=[0-9a-f]{44}); Path=/admin; HttpOnly; SameSite=Lax", headers.get("set-cookie", ""))
expect(f"which signs in to the fake console ({status})", status == 303 and headers.get("location") == "/admin/"
       and session is not None, headers)
inside = {**form, "Cookie": session.group(1) if session else ""}
status, headers, page = fetch("/admin/", "203.0.113.100", inside)
expect(f"the console, from any worker, with the cookie it set ({status})", status == 200
       and b"Signed in as ops-breakglass." in page and headers.get("content-security-policy")
       == "default-src 'none'; form-action 'self'; frame-ancestors 'none'", headers)
status = fetch("/admin/users", "203.0.113.100", inside, "POST", b"username=zq7user&role=admin")[0]
expect(f"an action is taken ({status})", status == 303)
expect("the origin saw none of it", origin_saw("203.0.113.100") == 0)
seen = [e for e in events() if e.get("ip") == "203.0.113.100" and e["action"] == "decoy"]
expect("each request there is a decoy event, and what it did in the console is kept",
       len(seen) == 16 and seen[-1]["path"] == "/admin/users" and seen[-1]["body"] == "username=zq7user&role=admin"
       and "surface:admin" in seen[-1]["hits"], seen[-3:])

# ---- the client check, answered by the edge ---------------------------------------------------------
status, headers, body = fetch("/_artex/check.js", "198.51.100.60")
expect(f"the check script is served ({status})", status == 200 and b'"/_artex/check"' in body
       and headers.get("content-type", "").startswith("text/javascript"))
status, headers, _ = fetch("/_artex/check", "198.51.100.60", target="/_artex/check?v=1&f=0")
cookie = headers.get("set-cookie", "")
expect(f"the check answers 204 with a signed cookie ({status})",
       status == 204 and cookie.startswith("artex_check=1.") and "HttpOnly" in cookie, cookie)
expect("the origin saw neither", origin_saw("198.51.100.60") == 0)

# ---- the admin location ----------------------------------------------------------------------------
# smoke.conf sets admin_token: without it, or with another, the location answers 401 and lifts nothing.
TOKEN = b"Authorization: Bearer smoke-admin-token-0123456789\r\n"
form_body = b"ip=203.0.113.10"
unblock = (b"POST /_artex/admin HTTP/1.1\r\nHost: shop.example\r\nConnection: close\r\n%s"
           b"Content-Type: application/x-www-form-urlencoded\r\nContent-Length: %d\r\n\r\n%s")
for label, auth in (("no token", b""), ("another token", b"Authorization: Bearer smoke-admin-token-0123456788\r\n"),
                    ("a token in the wrong scheme", b"Authorization: Basic smoke-admin-token-0123456789\r\n")):
    status, headers, body = raw(b"GET /_artex/admin HTTP/1.1\r\nHost: shop.example\r\nConnection: close\r\n%s\r\n" % auth)
    expect(f"with {label}, the admin location answers 401 ({status})", status == 401 and b"203.0.113" not in body, body)
    status, _, body = raw(unblock % (auth, len(form_body), form_body))
    expect(f"and lifts no block ({status})", status == 401, body)
status, _, body = raw(b"GET /_artex/admin HTTP/1.1\r\nHost: shop.example\r\nConnection: close\r\n%s\r\n" % TOKEN)
listed = [b["network"] for b in json.loads(body).get("blocks", [])] if status == 200 else []
expect(f"with admin_token, the admin location lists the blocks ({status})",
       "203.0.113.10" in listed and "203.0.113.20" in listed, body)
status, _, body = raw(unblock % (TOKEN, len(form_body), form_body))
expect(f"and unblocks one ({status})", status == 200 and json.loads(body).get("unblocked") is True, body)
status, _, _ = fetch("/", "203.0.113.10")
expect(f"which every worker then lets through ({status})", status == 200)

print("all good" if not failures else f"{len(failures)} failed")
sys.exit(1 if failures else 0)
