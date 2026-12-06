"""Cloud-credential misuse: AWS storage credentials, or an S3 client, tried on
a site that has no storage API. From the request shapes the fake S3 store in
NebuSec's ArtexPot answers (common/s3mini.py): an AWS signature in
Authorization, X-Amz-* headers, and a Host naming an S3 endpoint."""
import io
import logging
import time
import unittest

from artex_shield import Config, Shield, ShieldWSGI
from artex_shield.decoys import lure_tokens, make_lures

T0 = 1_800_000_000.0
logging.getLogger("artex_shield").disabled = True
CHROME = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
          "Chrome/131.0.0.0 Safari/537.36")
BROWSER = {"User-Agent": CHROME, "Accept": "*/*", "Accept-Language": "en-US", "Host": "www.example.com"}
IP = "203.0.113.80"
BOTO = ("Boto3/1.35.36 md/Botocore#1.35.36 ua/2.0 os/linux#6.8.0 md/arch#x86_64 lang/python#3.12.3 "
        "md/pyimpl#CPython cfg/retry-mode#legacy Botocore/1.35.36")
SIG = "AWS4-HMAC-SHA256 Credential=AKIAEXAMPLEKEY000001/20261204/us-east-1/s3/aws4_request, " \
      "SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature=" + "5d" * 32
EMPTY = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
# What boto3 sends for ListBuckets with an endpoint_url pointed at the site.
S3_CLIENT = {"User-Agent": BOTO, "Host": "www.example.com", "Accept-Encoding": "identity",
             "X-Amz-Date": "20261204T101500Z", "X-Amz-Content-SHA256": EMPTY, "Authorization": SIG,
             "amz-sdk-invocation-id": "7b8e1c52-6f0a-4d47-9d0e-2f1c8a1b5e33", "amz-sdk-request": "attempt=1; max=5"}


class Clock:
    def __init__(self):
        self.t = T0

    def __call__(self):
        return self.t


def shield(**kw):
    c = Clock()
    kw.setdefault("mode", "enforce")
    kw.setdefault("cloud_probes", True)
    return Shield(Config(**kw), clock=c), c


# One sign of an S3 client each: headers to add to a browser's, and the label.
SIGNS = [
    ({"Authorization": SIG}, "cloud:aws-signature"),
    ({"Authorization": "AWS4-ECDSA-P256-SHA256 Credential=AKIAEXAMPLEKEY000001/20261204/s3/aws4_request, "
                       "SignedHeaders=host;x-amz-date;x-amz-region-set, Signature=3045022100ab"}, "cloud:aws-signature"),
    ({"Authorization": "AWS AKIAEXAMPLEKEY000001:frJIUN8DYpKDtOLCwo//yllqDzg="}, "cloud:aws-signature"),
    ({"Authorization": "aws4-hmac-sha256 Credential=minioadmin/20261204/us-east-1/s3/aws4_request"},
     "cloud:aws-signature"),
    ({"Authorization": " AWS4-HMAC-SHA256,Credential=x"}, "cloud:aws-signature"),
    ({"Authorization": "AWS4-HMAC-SHA256"}, "cloud:aws-signature"),
    ({"Authorization": "AWS\tminioadmin:c2lnbmF0dXJl"}, "cloud:aws-signature"),
    ({"X-Amz-Date": "20261204T101500Z"}, "cloud:amz-header"),
    ({"X-Amz-Security-Token": "IQoJb3JpZ2luX2VjEXAMPLE"}, "cloud:amz-header"),
    ({"X-AMZ-CONTENT-SHA256": EMPTY}, "cloud:amz-header"),
    ({"x-amz-acl": "public-read"}, "cloud:amz-header"),
    ({"X_Amz_Date": "20261204T101500Z"}, "cloud:amz-header"),                  # CGI and FastCGI read X-Amz-Date
    ({"X-Amz-Cfx": "1", "x-amz-target": "DynamoDB_20120810.ListTables"}, "cloud:amz-header"),
    ({"Host": "s3.example.org"}, "cloud:s3-host"),
    ({"Host": "s3.us-east-1.amazonaws.com"}, "cloud:s3-host"),
    ({"Host": "backups.s3.amazonaws.com"}, "cloud:s3-host"),
    ({"Host": "my.backups.s3.eu-west-1.amazonaws.com:443"}, "cloud:s3-host"),
    ({"Host": "S3.Example.Org:9000"}, "cloud:s3-host"),
    ({"Host": "s3.example.org."}, "cloud:s3-host"),
]


class CloudOff(unittest.TestCase):
    def test_off_by_default(self):
        s, c = shield(cloud_probes=False)
        for extra, _ in SIGNS + [(S3_CLIENT, "")]:
            c.t += 1
            d = s.check(IP, "GET", "/", "", dict(BROWSER, **extra))
            self.assertEqual((d.action, [h for h in d.hits if h.startswith("cloud:")]), ("pass", []), extra)


class CloudProbes(unittest.TestCase):
    def test_an_s3_client_with_credentials_is_throttled_then_blocked(self):
        s, c = shield()
        d = s.check(IP, "GET", "/", "", S3_CLIENT)                          # ListBuckets
        self.assertEqual((d.action, sorted(d.hits), d.score), ("throttle", ["cloud:amz-header", "cloud:aws-signature"], 60))
        c.t += 200                                                          # it waited, then listed a bucket
        d = s.check(IP, "GET", "/backups", "list-type=2&prefix=&delimiter=%2F&encoding-type=url", S3_CLIENT)
        self.assertEqual(d.action, "block")
        self.assertIn(IP, s.blocklist())

    def test_each_sign_on_its_own_is_a_hard_signal(self):
        for extra, label in SIGNS:
            s, _ = shield()
            d = s.check(IP, "GET", "/", "", dict(BROWSER, **extra))
            self.assertEqual((d.action, d.hits, d.score), ("throttle", [label], 60), extra)

    def test_one_signal_however_many_signs_a_request_shows(self):
        s, _ = shield()
        d = s.check(IP, "GET", "/backups/db.sql.gz", "", dict(S3_CLIENT, Host="backups.s3.example.org"))
        self.assertEqual(sorted(d.hits), ["cloud:amz-header", "cloud:aws-signature", "cloud:s3-host"])
        self.assertEqual((d.action, d.score), ("throttle", 60))

    def test_any_method_and_path(self):
        for method, path in (("HEAD", "/backups/db.sql.gz"), ("PUT", "/uploads/x.txt"), ("DELETE", "/backups/a"),
                             ("POST", "/?delete")):
            s, _ = shield()
            d = s.check(IP, method, path, "", dict(BROWSER, Authorization=SIG))
            self.assertIn("cloud:aws-signature", d.hits, (method, path))

    def test_lookalikes_never_count(self):
        s, c = shield()
        for extra in [{"Authorization": "Bearer AWS4-HMAC-SHA256 Credential=x"}, {"Authorization": "AWS4-HMAC-SHA256X"},
                      {"Authorization": "AWS4-HMAC-SHA512 Credential=x"}, {"Authorization": "AWS token"},
                      {"Authorization": "AWSX key:signature"}, {"Authorization": "AWS :signature"},
                      {"Authorization": "Basic QVdTNC1ITUFDLVNIQTI1Ng=="}, {"X-Auth": SIG},
                      {"Host": "s3cure.example.org"}, {"Host": "mys3.example.org"}, {"Host": "s3-backup.example.org"},
                      {"Host": "example.s3"}, {"Host": "s3"}, {"Host": "s3."}, {"Host": "s3.:9000"},
                      {"Host": "203.0.113.5"}, {"Host": "[2001:db8::53]:443"}, {"Host": "www.s3x.example.org"},
                      {"X-Amzn-Trace-Id": "Root=1-67891233-abcdef012345678912345678"},
                      {"X-Amzn-Oidc-Data": "eyJhbGciOiJFUzI1NiJ9"}, {"X-Amz": "1"}, {"X-Amzdate": "1"},
                      {"Amz-Sdk-Invocation-Id": "7b8e1c52"}, {"Cookie": "x-amz-date=1; X-Amz-Security-Token=2"},
                      {"Referer": "https://backups.s3.amazonaws.com/?X-Amz-Date=1"},
                      {"X-Original-Host": "s3.example.org"}]:
            c.t += 1
            d = s.check(IP, "GET", "/", "", dict(BROWSER, **extra))
            self.assertEqual((d.action, d.hits), ("pass", []), extra)

    def test_a_cors_preflight_naming_amz_headers_does_not_count(self):
        s, _ = shield()
        preflight = dict(BROWSER, Origin="https://app.example.com", **{
            "Access-Control-Request-Method": "PUT",
            "Access-Control-Request-Headers": "authorization,x-amz-content-sha256,x-amz-date"})
        self.assertEqual(s.check(IP, "OPTIONS", "/uploads/x.txt", "", preflight).hits, [])

    def test_a_presigned_url_is_left_alone(self):
        # An app's own links can carry one, even unencoded inside another parameter.
        s, c = shield()
        query = ("X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIAEXAMPLEKEY000001%2F20261204%2Fus-east-1%2Fs3"
                 "%2Faws4_request&X-Amz-Date=20261204T101500Z&X-Amz-Expires=900&X-Amz-SignedHeaders=host"
                 "&X-Amz-Signature=" + "7c" * 32)
        for path, q in (("/reports/q3.pdf", query), ("/download", "to=https://files.example.com/q3.pdf?" + query)):
            c.t += 1
            self.assertEqual(s.check(IP, "GET", path, q, BROWSER).hits, [], path)

    def test_what_aws_sends_to_ordinary_sites_never_counts(self):
        s, c = shield()
        cloudfront = dict(BROWSER, **{"X-Amz-Cf-Id": "4WK5o7RzZCJr0xPbRCI7nZ7mEoPnAqPw3RKnF9SUcTUzBnOZ9F2C6w==",
                                      "Via": "2.0 8f22423015641505b8c857a37450d6c0.cloudfront.net (CloudFront)"})
        for i in range(30):
            c.t += 7
            self.assertEqual(s.check(IP, "GET", f"/products/{i}", "", cloudfront).action, "pass")
        sns = {"User-Agent": "Amazon Simple Notification Service Agent", "Host": "www.example.com",
               "Content-Type": "text/plain; charset=UTF-8", "x-amz-sns-message-type": "Notification",
               "x-amz-sns-message-id": "165545c9-2a5c-472c-8df2-7ff2be2b3b1b",
               "x-amz-sns-topic-arn": "arn:aws:sns:us-east-1:123456789012:orders",
               "x-amz-sns-subscription-arn": "arn:aws:sns:us-east-1:123456789012:orders:2bcfbf39"}
        firehose = {"User-Agent": "Amazon Kinesis Data Firehose Agent/1.0", "Host": "www.example.com",
                    "Content-Type": "application/json", "X-Amz-Firehose-Request-Id": "ed4acda5-034f-9f42-bba1",
                    "X-Amz-Firehose-Source-Arn": "arn:aws:firehose:us-east-1:123456789012:deliverystream/logs",
                    "X-Amz-Firehose-Protocol-Version": "1.0", "X-Amz-Firehose-Access-Key": "my-shared-secret"}
        for i in range(30):
            c.t += 11
            self.assertEqual(s.check("198.51.100.81", "POST", "/hooks/sns", "", sns).action, "pass")
            self.assertEqual(s.check("198.51.100.82", "POST", "/hooks/firehose", "", firehose).action, "pass")

    def test_with_a_lure_key_the_lure_block_names_the_place(self):
        lures = make_lures("lure-secret-0123")
        key = lures["fake-config"].api_key
        s, _ = shield(lure_tokens=lure_tokens(lures))
        sig = f"AWS4-HMAC-SHA256 Credential={key}/20261204/us-east-1/s3/aws4_request, Signature=" + "5d" * 32
        d = s.check(IP, "GET", "/", "", dict(S3_CLIENT, Authorization=sig))
        self.assertEqual((d.action, sorted(d.hits)), ("block", ["cloud:amz-header", "cloud:aws-signature",
                                                                "decoy:honeytoken-header", "lure:fake-config"]))

    def test_monitor_mode_records_it_and_stops_nothing(self):
        events = []
        s, _ = shield(mode="monitor", on_event=events.append)
        d = s.check(IP, "GET", "/", "", S3_CLIENT)
        self.assertEqual((d.action, d.stop), ("throttle", False))
        self.assertEqual(events[-1]["hits"], ["cloud:aws-signature", "cloud:amz-header"])

    def test_a_page_that_makes_a_browser_send_one_gets_no_one_blocked(self):
        s, _ = shield()
        induced = dict(BROWSER, **{"Sec-Fetch-Site": "cross-site", "Sec-Fetch-Mode": "cors", "Sec-Fetch-Dest": "empty",
                                   "X-Amz-Date": "20261204T101500Z"})
        d = s.check(IP, "GET", "/api/items", "", induced)
        self.assertEqual((d.action, d.induced, d.hits), ("refuse", True, ["cloud:amz-header"]))
        self.assertEqual(s.blocklist(), {})

    def test_allowlisted_exempt_and_unidentified_clients_are_not_looked_at(self):
        s, _ = shield(allow_cidrs=["192.0.2.0/24"], exempt_paths=["/healthz"])
        self.assertEqual(s.check("192.0.2.9", "GET", "/", "", S3_CLIENT).action, "pass")
        self.assertEqual(s.check(IP, "GET", "/healthz", "", S3_CLIENT).action, "pass")
        d = s.check("", "GET", "/", "", S3_CLIENT)                          # no address that stands for one client
        self.assertEqual((d.action, d.hits), ("pass", ["config:unidentified-client"]))


class CloudOptOut(unittest.TestCase):
    def test_paths_where_the_site_takes_signed_requests_are_left_alone(self):
        s, c = shield(cloud_ignore_prefixes=["/storage", "/api/sigv4/"])
        for path in ("/storage", "/storage/", "/storage/backups/db.sql.gz", "/api/sigv4/items"):
            c.t += 1
            d = s.check(IP, "PUT", path, "", dict(S3_CLIENT, Host="s3.example.org"))
            self.assertEqual((d.action, d.hits), ("pass", []), path)
        for path in ("/storage-admin", "/", "/storage/../admin", "/storage/%2e%2e/admin", "/Storage/x"):
            s, _ = shield(cloud_ignore_prefixes=["/storage"])
            self.assertIn("cloud:aws-signature", s.check(IP, "GET", path, "", S3_CLIENT).hits, path)

    def test_hosts_the_site_serves_and_the_names_under_them_are_left_alone(self):
        s, c = shield(cloud_ignore_hosts=["s3.example.org", "Storage.Example.Net."])
        for host in ("s3.example.org", "backups.s3.example.org", "S3.EXAMPLE.ORG.:9000", "storage.example.net",
                     "a.b.storage.example.net:443"):
            c.t += 1
            d = s.check(IP, "GET", "/backups/db.sql.gz", "", dict(S3_CLIENT, Host=host))
            self.assertEqual((d.action, d.hits), ("pass", []), host)
        for host, signs in (("s3.example.org.evil.test", ["cloud:amz-header", "cloud:aws-signature", "cloud:s3-host"]),
                            ("evil-s3.example.org", ["cloud:amz-header", "cloud:aws-signature"]),
                            ("xs3.example.org", ["cloud:amz-header", "cloud:aws-signature"]),
                            ("s3.example.com", ["cloud:amz-header", "cloud:aws-signature", "cloud:s3-host"]),
                            ("www.example.org", ["cloud:amz-header", "cloud:aws-signature"])):
            s, _ = shield(cloud_ignore_hosts=["s3.example.org"])
            d = s.check(IP, "GET", "/", "", dict(S3_CLIENT, Host=host))
            self.assertEqual(sorted(d.hits), signs, host)


class Adapters(unittest.TestCase):
    def test_wsgi_hands_the_host_and_every_header_to_the_shield(self):
        events = []
        s, _ = shield(on_event=events.append)
        seen = []

        def site(environ, start_response):
            seen.append(environ["PATH_INFO"])
            start_response("200 OK", [("Content-Type", "text/plain")])
            return [b"ok"]
        environ = {"REQUEST_METHOD": "GET", "PATH_INFO": "/", "QUERY_STRING": "", "REMOTE_ADDR": IP,
                   "wsgi.input": io.BytesIO(b""), "HTTP_HOST": "backups.s3.example.org", "HTTP_USER_AGENT": BOTO,
                   "HTTP_X_AMZ_DATE": "20261204T101500Z", "HTTP_AUTHORIZATION": SIG}
        status = []
        b"".join(ShieldWSGI(site, s)(environ, lambda st, headers, exc_info=None: status.append(st)))
        self.assertTrue(status[0].startswith("429"), status)
        self.assertEqual((seen, events[-1]["hits"]), ([], ["cloud:aws-signature", "cloud:amz-header", "cloud:s3-host"]))


class Cost(unittest.TestCase):
    def test_huge_cloud_headers_are_checked_quickly(self):
        s, _ = shield(cloud_ignore_hosts=["s3.example.org"], cloud_ignore_prefixes=["/storage"])
        headers = dict(BROWSER, Authorization="AWS " + "a" * 60000, Host="a." * 30000 + "s3",
                       **{f"X-Amz-Cf-Pad-{i}": "x" for i in range(200)})
        best = None
        for _ in range(2):
            t0 = time.perf_counter()
            d = s.check(IP, "GET", "/" + "storage-x/" * 1000 + "!", "", headers)
            took = time.perf_counter() - t0
            best = took if best is None else min(best, took)
        self.assertEqual(d.hits, [])
        self.assertLess(best, 0.25)


class CloudSettings(unittest.TestCase):
    def test_config(self):
        for kw in ({"cloud_ignore_prefixes": "/storage"}, {"cloud_ignore_prefixes": ["storage"]},
                   {"cloud_ignore_prefixes": ["/"]}, {"cloud_ignore_hosts": "s3.example.org"},
                   {"cloud_ignore_hosts": ["https://s3.example.org"]}, {"cloud_ignore_hosts": ["s3.example.org/"]},
                   {"cloud_ignore_hosts": ["s3.example.org:9000"]}, {"cloud_ignore_hosts": ["*.example.org"]},
                   {"cloud_ignore_hosts": [""]}, {"cloud_ignore_hosts": ["."]}, {"cloud_ignore_hosts": ["s3..example.org"]},
                   {"cloud_ignore_hosts": [".example.org"]}, {"cloud_ignore_hosts": [42]},
                   {"cloud_ignore_hosts": ["a" * 254]}):
            with self.assertRaises(ValueError, msg=repr(kw)):
                Config(**kw)
        Config(cloud_ignore_hosts=["S3.Example.Org.", "localhost", "203.0.113.5", "a" * 253])
        Config(cloud_probes=True, cloud_ignore_prefixes=["/storage/"])


if __name__ == "__main__":
    unittest.main()
