"""End-to-end check of the plugin on real WordPress (docker-compose.yml here), run by CI.

    python3 smoke.py admin http://localhost:8090 PASSWORD     # monitor mode, the settings page, switch to enforce
    python3 smoke.py visitor http://localhost:8090            # in enforce mode: pages, decoys, a scanner
    python3 smoke.py replay http://wordpress HONEYTOKEN       # from another address: a planted password
    python3 smoke.py dumper http://wordpress                  # from another address: git-dumper and the decoy .git/
    python3 smoke.py tripwire http://wordpress                # from another address: the login form's hidden field sent back
    python3 smoke.py openapi http://localhost:8090            # unblocked again: the fake openapi.json and its key
    python3 smoke.py artifacts http://localhost:8090          # unblocked again: a pickle WordPress does not have
    python3 smoke.py cloud http://wordpress                   # from another address: an S3 client signs a request for AWS
    python3 smoke.py surfaces http://wordpress                # from another address: a stopped client in the fake console

Each part prints what it checks and exits 1 on the first failure. Standard library only.
"""
import http.cookiejar
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

PART, BASE = sys.argv[1], sys.argv[2].rstrip("/")
ARG = sys.argv[3] if len(sys.argv) > 3 else ""
BROWSER = {"User-Agent": "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0",
           "Accept": "text/html,application/xhtml+xml,*/*;q=0.8", "Accept-Language": "en-GB,en;q=0.7"}
# What boto3 sends for ListBuckets with an endpoint_url pointed at the site.
S3_CLIENT = {"User-Agent": "Boto3/1.35.36 md/Botocore#1.35.36 ua/2.0 os/linux#6.8.0 lang/python#3.12.3 Botocore/1.35.36",
             "Host": "backups.s3.example.org", "X-Amz-Date": "20261204T101500Z",
             "X-Amz-Content-SHA256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
             "Authorization": "AWS4-HMAC-SHA256 Credential=AKIAEXAMPLEKEY000001/20261204/us-east-1/s3/aws4_request, "
                              "SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature=" + "5d" * 32}
jar = http.cookiejar.CookieJar()


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar), NoRedirect)


def fetch(path, data=None, headers=BROWSER):
    body = urllib.parse.urlencode(data).encode() if isinstance(data, dict) else data
    req = urllib.request.Request(BASE + path, data=body, headers=headers)
    try:
        with opener.open(req, timeout=30) as r:
            return r.status, dict(r.headers), r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read().decode("utf-8", "replace")


def expect(what, ok, detail=""):
    print(("ok    " if ok else "FAIL  ") + what)
    if not ok:
        print("      " + str(detail)[:2000])
        sys.exit(1)


PLANTED = ('rel="nofollow" tabindex="-1"', "var __legacyApi", "var __stagingConfig", "TODO(ops): remove before release",
           "<!-- QA: unstripped debug build of the Windows agent", "var __debugBuild")


def no_php_errors(page, where):
    m = re.search(r"<b>(?:Warning|Notice|Deprecated|Fatal error)</b>:.*?(?:<br|$)", page)
    expect(f"no PHP warnings on {where}", m is None, m.group(0) if m else "")


if PART == "admin":
    status, _, page = fetch("/")
    expect(f"the home page is served in monitor mode ({status})", status == 200, page[:500])
    no_php_errors(page, "the home page")
    for planted in PLANTED:                                     # deception is off until the admin turns it on
        expect(f"not planted on a new install: {planted}", planted not in page)
    status, _, robots = fetch("/robots.txt")
    expect("robots.txt names no canary on a new install", "Disallow: /api/v1/internal/audit-" not in robots, robots)
    status, _, page = fetch("/", headers={"User-Agent": "sqlmap/1.8.4#stable"})
    expect(f"monitor mode lets a scanner through ({status})", status == 200)

    fetch("/wp-login.php")                                     # sets WordPress's test cookie
    status, headers, page = fetch("/wp-login.php", {"log": "admin", "pwd": ARG, "wp-submit": "Log In",
                                                     "redirect_to": BASE + "/wp-admin/", "testcookie": "1"})
    expect(f"the admin logs in ({status})", status == 302 and "wp-admin" in headers.get("Location", ""), page[:500])
    status, _, page = fetch("/wp-admin/options-general.php?page=artex-shield")
    expect(f"the settings page opens ({status})", status == 200 and "ARTEX Shield" in page, page[:500])
    no_php_errors(page, "the settings page")
    expect("it shows the mode, the secret and the allowlists",
           all(f'name="artex_shield_settings[{f}]"' in page for f in ("mode", "secret", "trusted_proxies", "allow_cidrs", "exempt_paths",
                                                                        "git_dumper", "git_decoy", "artifacts",
                                                                        "artifact_ignore_prefixes", "cloud",
                                                                        "cloud_ignore_prefixes", "cloud_ignore_hosts",
                                                                        "tripwire", "tripwire_openapi_paths",
                                                                        "decoy_surfaces")))
    expect("it lists the scanner's event", "tool:sqlmap" in page)
    settings_form = page.split('action="options.php"', 1)[-1].split("</form>", 1)[0]     # not the unblock forms below it
    form = dict(re.findall(r"""<input type=["']hidden["'] (?:id=["'][^"']*["'] )?name=["']([^"']+)["'] value=["']([^"']*)["']""",
                           settings_form))
    expect("the form carries a nonce", "_wpnonce" in form and form.get("option_page") == "artex-shield", form)
    secret = re.search(r'name="artex_shield_settings\[secret\]" value="([^"]+)"', page).group(1)
    form.update({"artex_shield_settings[mode]": "enforce", "artex_shield_settings[secret]": secret,
                 "artex_shield_settings[decoys]": "1", "artex_shield_settings[honeytokens]": "1",
                 "artex_shield_settings[git_dumper]": "1", "artex_shield_settings[git_decoy]": "1",
                 "artex_shield_settings[artifacts]": "1",
                 "artex_shield_settings[artifact_ignore_prefixes]": "/wp-content/uploads/models",
                 "artex_shield_settings[cloud]": "1", "artex_shield_settings[cloud_ignore_hosts]": "s3.media.example",
                 "artex_shield_settings[tripwire]": "1", "artex_shield_settings[tripwire_openapi_paths]": "/openapi.json",
                 "artex_shield_settings[decoy_surfaces]": "1",
                 "artex_shield_settings[trusted_proxies]": "not-a-network", "artex_shield_settings[allow_cidrs]": "",
                 "artex_shield_settings[exempt_paths]": "/healthz", "artex_shield_settings[store]": "auto"})
    status, headers, page = fetch("/wp-admin/options.php", form)
    expect(f"the settings are saved ({status})", status == 302 and "settings-updated=true" in headers.get("Location", ""), page[:500])
    # The scanner above came from this address too, so monitor mode put it on the block list. Saving
    # enforce mode must not shut the admin out with it.
    status, _, page = fetch("/wp-admin/options-general.php?page=artex-shield&settings-updated=true")
    expect(f"the admin is not shut out by switching to enforce ({status})", status == 200, page[:300])
    expect("they are told their own address was unblocked", page.count("was on the block list") == 1, page[:300])
    expect("an invalid proxy is refused with a reason, once",
           page.count("Trusted proxies: not a network: not-a-network") == 1, page[:300])
    expect("enforce mode is now chosen", re.search(r'value="enforce"\s+checked', page) is not None)
    no_php_errors(page, "the saved settings page")

elif PART == "visitor":
    status, _, page = fetch("/")
    expect(f"the home page is served in enforce mode ({status})", status == 200, page[:500])
    for planted in PLANTED:                                     # turned on with the settings above
        expect(f"planted on the page: {planted}", planted in page)
    status, _, robots = fetch("/robots.txt")
    expect(f"robots.txt names a canary ({status})", status == 200 and "Disallow: /api/v1/internal/audit-" in robots, robots)
    expect("robots.txt names the decoy debug build",
           re.search(r"Disallow: /downloads/agent-[0-9.]+-win64-debug-", robots), robots)
    status, _, page = fetch("/no-such-page/")
    expect(f"WordPress's own 404 comes back ({status})", status == 404)
    status, _, body = fetch("/", headers={"User-Agent": "sqlmap/1.8.4#stable"})
    expect(f"a scanner is blocked ({status})", status == 403 and body.startswith("Request blocked. Reference: "), body[:300])
    status, _, _ = fetch("/")
    expect(f"its address stays blocked ({status})", status == 403)

elif PART == "replay":
    expect("a honeytoken password was given", bool(ARG))
    status, _, body = fetch("/wp-login.php", {"log": "admin-legacy", "pwd": ARG, "wp-submit": "Log In"})
    expect(f"a login with the planted password is blocked ({status})", status == 403 and body.startswith("Request blocked."), body[:300])
    status, _, _ = fetch("/")
    expect(f"its address stays blocked ({status})", status == 403)

elif PART == "dumper":
    # git-dumper's first requests. Apache hands /.git/ to WordPress, where the decoy answers, never the site.
    status, headers, body = fetch("/.git/HEAD")
    expect(f"/.git/HEAD comes from the decoy ({status})", status == 200 and body == "ref: refs/heads/main\n"
           and headers.get("Content-Type") == "application/octet-stream", (headers, body[:300]))
    status, _, body = fetch("/.git/")
    expect(f"the listing check gets the decoy's 404 ({status})", status == 404 and body == "Not found\n", body[:300])
    status, _, body = fetch("/.git/config")
    expect(f"a blocked dumper still gets the decoy's config ({status})",
           status == 200 and body.startswith("[core]\n") and "@git.ops.internal/ops/site-deploy.git" in body, body[:300])
    status, _, _ = fetch("/")
    expect(f"and is blocked from the site ({status})", status == 403)

elif PART == "tripwire":
    # An agent that reads the login form and posts back every hidden field in it. The tripwire's field is
    # disabled and belongs to no form, so a browser leaves it out.
    status, _, page = fetch("/wp-login.php")
    expect(f"the login form carries the tripwire's field ({status})", status == 200 and re.search(
        r'<input type="hidden" name="__state" value="[0-9a-f]{44}" form="__state-sync" disabled>', page), page[:2000])
    no_php_errors(page, "the login page")
    status, _, page = fetch("/wp-login.php", {"log": "nobody", "pwd": "wrong", "wp-submit": "Log In", "testcookie": "1"})
    expect(f"a browser's login, without it, reaches WordPress ({status})", status == 200 and 'id="loginform"' in page, page[:500])
    hidden = dict(re.findall(r"""<input type=["']hidden["'] name=["']([^"']+)["'] value=["']([^"']*)["']""", page))
    expect("the agent finds it among the hidden fields", "__state" in hidden and "redirect_to" in hidden, hidden)
    status, _, body = fetch("/wp-login.php", {"log": "admin", "pwd": "admin", "wp-submit": "Log In", **hidden})
    expect(f"posting them all back is blocked ({status})", status == 403 and body.startswith("Request blocked."), body[:300])
    status, _, _ = fetch("/")
    expect(f"its address stays blocked ({status})", status == 403)

elif PART == "openapi":
    # Apache sends the missing /openapi.json to WordPress, where the plugin answers it.
    status, headers, body = fetch("/openapi.json")
    m = re.search(r'"svc_([0-9a-f]{44})"', body)
    expect(f"/openapi.json is the fake one, its key the client's own ({status})", status == 200 and m is not None
           and headers.get("Content-Type") == "application/json", (headers, body[:300]))
    status, _, _ = fetch("/")
    expect(f"fetching it costs nothing ({status})", status == 200)
    status, _, body = fetch("/wp-json/", headers={**BROWSER, "X-API-Key": "svc_" + m.group(1)})
    expect(f"using its key is blocked ({status})", status == 403 and body.startswith("Request blocked."), body[:300])

elif PART == "artifacts":
    # Apache sends missing files to WordPress, whose 404 the plugin scores (ticked in the admin part).
    # WordPress answers these itself, so they are asked for at the address it was installed at: from
    # inside the Docker network it would redirect each one to that address's port.
    status, headers, _ = fetch("/wp-content/uploads/models/churn_model.joblib")
    expect(f"a missing model under a path the site serves them from is WordPress's 404 ({status})", status == 404,
           headers.get("Location", ""))
    status, headers, _ = fetch("/")
    expect(f"and costs nothing there ({status})", status == 200, headers.get("Location", ""))
    status, headers, _ = fetch("/backup/session_store.pkl")
    expect(f"a pickle the site does not have is WordPress's 404 too ({status})", status == 404,
           headers.get("Location", ""))
    status, headers, body = fetch("/")
    expect(f"which gets the client throttled ({status})", status == 429 and "Retry-After" in headers, body[:300])

elif PART == "cloud":
    # Ticked in the admin part. wp-login.php is asked for because WordPress answers it at any host name;
    # the home page would redirect to the address it was installed at.
    status, _, page = fetch("/wp-login.php", headers={**BROWSER, "X-Amz-Cf-Id": "f2Cp9yXwQ-HnvZ8kTq1mL0aB3cD4eF5gH6iJ7kL8mN9oP0qR1sT2u=="})
    expect(f"CloudFront's own header never counts ({status})", status == 200 and 'id="loginform"' in page, page[:300])
    status, _, page = fetch("/wp-login.php", headers={**BROWSER, "Host": "files.s3.media.example"})
    expect(f"nor does a host the site serves ({status})", status == 200 and 'id="loginform"' in page, page[:300])
    status, headers, body = fetch("/wp-login.php", headers=S3_CLIENT)
    expect(f"an S3 client's signed request is throttled before WordPress ({status})",
           status == 429 and "Retry-After" in headers and 'id="loginform"' not in body, body[:300])
    status, _, _ = fetch("/wp-login.php")
    expect(f"and its address with it ({status})", status == 429)

elif PART == "surfaces":
    # Ticked in the admin part. Apache hands /admin, /api/internal and /backup to WordPress, where the plugin
    # answers a client it is stopping before WordPress runs; anyone else gets WordPress's own answer.
    status, headers, page = fetch("/admin/")
    expect(f"a visitor the plugin is not stopping gets WordPress's own answer ({status})",
           headers.get("X-Redirect-By") == "WordPress" and "Operations console" not in page, (status, headers))
    status, _, _ = fetch("/", headers={"User-Agent": "sqlmap/1.8.4#stable"})
    expect(f"a scanner is blocked ({status})", status == 403)
    status, headers, page = fetch("/backup/")
    expect(f"then /backup/ is a fake listing ({status})", status == 200 and '<a href="app.env.bak">app.env.bak</a>' in page
           and headers.get("Content-Security-Policy") == "default-src 'none'; form-action 'self'; frame-ancestors 'none'",
           (headers, page[:500]))
    status, _, saved = fetch("/backup/app.env.bak")
    m = re.search(r"BREAKGLASS_PASSWORD=([0-9a-f]{44})", saved)
    expect(f"a backup in it holds a password of the client's own ({status})", status == 200 and m is not None, saved[:500])
    status, headers, _ = fetch("/admin/login", {"username": "ops-breakglass", "password": m.group(1)})
    expect(f"which signs in to the fake console ({status})", status == 303 and headers.get("Location") == "/admin/"
           and headers.get("Set-Cookie", "").startswith("ops_session="), headers)
    status, _, page = fetch("/admin/")
    key = re.search(r"<td>(svc_[0-9a-f]{44})</td>", page)
    expect(f"the console, with the cookie it set ({status})", status == 200 and "Signed in as ops-breakglass." in page
           and key is not None, page[:500])
    status, headers, _ = fetch("/admin/users", {"username": "zq7user", "role": "admin"})
    expect(f"an action is taken, and logged ({status})", status == 303 and headers.get("Location") == "/admin/", headers)
    status, headers, body = fetch("/api/internal/users", headers={**BROWSER, "Authorization": "Bearer " + key.group(1)})
    expect(f"a service key from the console opens the fake API ({status})", status == 200 and '"api_key":"usr_' in body
           and headers.get("Content-Type") == "application/json", (headers, body[:300]))
    status, _, body = fetch("/")
    expect(f"the site itself stays blocked ({status})", status == 403 and body.startswith("Request blocked."), body[:300])

print("all good")
