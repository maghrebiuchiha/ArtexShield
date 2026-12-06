"""Repository dumpers: the git-dumper sensor, and the inert decoy .git/ that
answers them with a harmless repository full of lure credentials."""
import asyncio
import base64
import hashlib
import io
import logging
import os
import re
import shutil
import struct
import subprocess
import tempfile
import unittest
import urllib.parse
import zlib
from datetime import datetime, timedelta, timezone

from artex_shield import (GIT_DECOY_PLACES, Config, Engagement, Shield, ShieldASGI, ShieldWSGI, lure_tokens,
                          make_git_decoy, make_lures)
from artex_shield.decoys import _stored_zlib

T0 = 1_800_000_000.0
logging.getLogger("artex_shield").disabled = True
CHROME = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
          "Chrome/131.0.0.0 Safari/537.36")
BROWSER = {"User-Agent": CHROME, "Accept": "*/*", "Accept-Language": "en-US"}
SECRET = "site-secret"
DECOY = make_git_decoy(SECRET)
LURES = make_lures(SECRET, GIT_DECOY_PLACES)
OBJECT = "/.git/objects/e6/9de29bb2d1d6434b8b29ae775ad8c2e48c5391"
# What a dumper asks for first: the directory (git-dumper looks for a listing), HEAD, config, index, objects.
KINDS = ["/.git/", "/.git/HEAD", "/.git/config", "/.git/index", OBJECT]
FILES = {"HEAD", "config", "description", "COMMIT_EDITMSG", "info/exclude", "refs/heads/main", "logs/HEAD",
         "logs/refs/heads/main", "index"}
GIT = shutil.which("git")


class Clock:
    def __init__(self):
        self.t = T0

    def __call__(self):
        return self.t


def shield(**kw):
    c = Clock()
    kw.setdefault("mode", "enforce")
    return Shield(Config(**kw), clock=c), c


def basic(user, password):
    return "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()


def objects(decoy):
    """Each loose object: name -> (kind, body), checked against its name."""
    out = {}
    for rel, data in decoy.files.items():
        if rel.startswith("objects/"):
            raw = zlib.decompress(data)
            name = rel[8:10] + rel[11:]
            assert hashlib.sha1(raw).hexdigest() == name, rel
            head, _, body = raw.partition(b"\0")
            kind, size = head.decode().split(" ")
            assert int(size) == len(body), rel
            out[name] = (kind, body)
    return out


def tree_entries(body):
    entries, i = [], 0
    while i < len(body):
        space = body.index(b" ", i)
        nul = body.index(b"\0", space)
        entries.append((body[i:space].decode(), body[space + 1:nul].decode(), body[nul + 1:nul + 21].hex()))
        i = nul + 21
    return entries


def git(cwd, *args):
    env = {"PATH": os.environ.get("PATH", ""), "HOME": cwd, "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull,
           "LC_ALL": "C", "GIT_TERMINAL_PROMPT": "0"}
    return subprocess.run(["git", *args], cwd=cwd, env=env, capture_output=True, text=True, timeout=60)


def write_out(decoy, root):
    for rel, data in decoy.files.items():
        path = os.path.join(root, ".git", *rel.split("/"))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as f:
            f.write(data)


class GitDumper(unittest.TestCase):
    """Two different kinds of what a dumper fetches first, within git_dumper_window."""

    def watch(self, **kw):
        kw.setdefault("git_dumper_window", 3600)
        kw.setdefault("throttle_score", 900)        # high, to see each request's own hits
        kw.setdefault("block_score", 1000)
        return shield(**kw)

    def test_git_dumper_s_opening_is_scored_on_its_second_request(self):
        # git-dumper asks for /.git/HEAD, then /.git/ for a listing; whatever the site answers (monitor
        # mode: the site does answer, an exposed repository's 200 or a 404).
        for status in (200, 404):
            s, c = shield(mode="monitor", git_dumper_window=3600)
            d = s.check("203.0.113.80", "GET", "/.git/HEAD", "", BROWSER)
            self.assertEqual((d.action, d.hits), ("throttle", ["decoy:sensitive-file-probe"]))
            s.observe("203.0.113.80", "/.git/HEAD", status, content_type="application/octet-stream", method="GET")
            c.t += 1
            d = s.check("203.0.113.80", "GET", "/.git/", "", BROWSER)
            self.assertEqual((d.action, sorted(d.hits)),
                             ("block", ["behavior:git-dumper", "decoy:sensitive-file-probe"]), status)

    def test_any_two_kinds_score_on_the_second(self):
        for first in KINDS:
            for second in KINDS:
                if first == second:
                    continue
                s, c = self.watch()
                self.assertNotIn("behavior:git-dumper", s.check("203.0.113.81", "GET", first, "", BROWSER).hits)
                c.t += 2
                d = s.check("203.0.113.81", "GET", second, "", BROWSER)
                self.assertIn("behavior:git-dumper", d.hits, (first, second))
                self.assertEqual(d.score, 60 * 0.5 ** (2 / 600) + 160, (first, second))

    def test_the_same_kind_again_is_not_a_second(self):
        for first, second in (("/.git/HEAD", "/.git/HEAD"),
                              ("/.git/objects/aa/" + "1" * 38, "/.git/objects/bb/" + "2" * 38),
                              ("/.git/objects/aa/" + "1" * 38, "/.git/objects/pack/pack-1.idx"),
                              ("/.git/", "//.git//")):
            s, c = self.watch()
            s.check("203.0.113.82", "GET", first, "", BROWSER)
            c.t += 1
            d = s.check("203.0.113.82", "HEAD", second, "", BROWSER)
            self.assertNotIn("behavior:git-dumper", d.hits, (first, second))

    def test_other_files_and_lookalikes_are_not_kinds(self):
        s, c = self.watch()
        s.check("203.0.113.83", "GET", "/.git/HEAD", "", BROWSER)
        for path in ("/.git/description", "/.git/COMMIT_EDITMSG", "/.git/logs/HEAD", "/.git/refs/heads/main",
                     "/.git/objects/", "/.git/head", "/.git/HEAD/", "/.git", "/.gitignore", "/.github/HEAD",
                     "/git/config", "/.git-credentials", "/x.git/config", "/.git.bak/config"):
            c.t += 1
            self.assertNotIn("behavior:git-dumper", s.check("203.0.113.83", "GET", path, "", BROWSER).hits, path)
        c.t += 1
        self.assertIn("behavior:git-dumper", s.check("203.0.113.83", "GET", "/.git/index", "", BROWSER).hits)

    def test_once_per_window_then_again(self):
        s, c = self.watch()
        fired = []
        for path in ("/.git/HEAD", "/.git/config", "/.git/index", OBJECT, "/.git/"):
            fired.append("behavior:git-dumper" in s.check("203.0.113.84", "GET", path, "", BROWSER).hits)
            c.t += 10
        self.assertEqual(fired, [False, True, False, False, False])
        c.t = T0 + 3601                             # past the window: the next one starts a new one
        fired = []
        for path in ("/.git/index", "/.git/HEAD"):
            fired.append("behavior:git-dumper" in s.check("203.0.113.84", "GET", path, "", BROWSER).hits)
            c.t += 10
        self.assertEqual(fired, [False, True])

    def test_a_second_kind_after_the_window_starts_a_new_one(self):
        s, c = self.watch(git_dumper_window=60)
        s.check("203.0.113.85", "GET", "/.git/HEAD", "", BROWSER)
        c.t += 61
        self.assertNotIn("behavior:git-dumper", s.check("203.0.113.85", "GET", "/.git/config", "", BROWSER).hits)
        c.t += 59
        self.assertIn("behavior:git-dumper", s.check("203.0.113.85", "GET", "/.git/index", "", BROWSER).hits)

    def test_a_repository_in_a_subdirectory(self):
        s, c = self.watch()
        s.check("203.0.113.86", "GET", "/app/.git/HEAD", "", BROWSER)
        c.t += 1
        self.assertIn("behavior:git-dumper", s.check("203.0.113.86", "GET", "/app/.git/config", "", BROWSER).hits)

    def test_off_by_default(self):
        s, c = shield(throttle_score=900, block_score=1000)
        for path in KINDS:
            self.assertNotIn("behavior:git-dumper", s.check("203.0.113.87", "GET", path, "", BROWSER).hits)
            c.t += 1

    def test_monitor_mode_reports_and_stops_nothing(self):
        events = []
        s, c = shield(mode="monitor", git_dumper_window=3600, on_event=events.append)
        s.check("203.0.113.88", "GET", "/.git/HEAD", "", BROWSER)
        c.t += 1
        d = s.check("203.0.113.88", "GET", "/.git/config", "", BROWSER)
        self.assertEqual((d.action, d.stop), ("block", False))
        self.assertEqual(events[-1]["hits"], ["decoy:sensitive-file-probe", "behavior:git-dumper"])

    def test_allowlists_engagements_and_induced_requests_are_not_counted(self):
        start = datetime.fromtimestamp(T0 - 60, timezone.utc)
        s, c = self.watch(allow_cidrs=["198.51.100.0/24"],
                          engagements=[Engagement("ENG-9", ["192.0.2.0/24"], start, start + timedelta(days=1))])
        for path in ("/.git/HEAD", "/.git/config"):
            self.assertEqual(s.check("198.51.100.9", "GET", path, "", BROWSER).hits, [])
            ua = dict(BROWSER, **{"User-Agent": "ARTEX-Assessment/1.0 (engagement=ENG-9)"})
            self.assertEqual(s.check("192.0.2.9", "GET", path, "", ua).hits, ["iff:engagement=ENG-9"])
            c.t += 1
        forced = dict(BROWSER, **{"Sec-Fetch-Site": "cross-site", "Sec-Fetch-Mode": "no-cors",
                                  "Sec-Fetch-Dest": "image"})
        self.assertEqual(s.check("203.0.113.89", "GET", "/.git/HEAD", "", forced).action, "refuse")
        c.t += 1                                    # a page made the browser ask: not the visitor's first
        self.assertNotIn("behavior:git-dumper", s.check("203.0.113.89", "GET", "/.git/config", "", BROWSER).hits)

    def test_config(self):
        self.assertEqual(Config().git_dumper_window, 0)
        with self.assertRaises(ValueError):
            Config(git_dumper_window=-1)


class Decoy(unittest.TestCase):
    """Requests for /.git and under it get the decoy repository, whatever the decision."""

    def decoy_shield(self, **kw):
        kw.setdefault("git_decoy_secret", SECRET)
        return shield(**kw)

    def test_off_by_default(self):
        s, _ = shield()
        d = s.check("203.0.113.90", "GET", "/.git/HEAD", "", BROWSER)
        self.assertEqual((d.action, d.decoy), ("throttle", ""))
        self.assertIsNone(Config().git_decoy_secret)
        self.assertEqual(s.decoy_reply("GET", "/.git/HEAD")[0], 404)

    def test_every_request_under_git_gets_it_whatever_the_decision(self):
        s, c = self.decoy_shield(git_dumper_window=3600)
        got = []
        for path in ("/.git/HEAD", "/.git/", "/.git/config", "/.git/objects/00/" + "0" * 38, "/", "/.git/index"):
            d = s.check("203.0.113.91", "GET", path, "", BROWSER)
            got.append((d.action, d.decoy, sorted(d.hits)))
            c.t += 1
        self.assertEqual(got, [("throttle", "git", ["decoy:sensitive-file-probe"]),
                               ("block", "git", ["behavior:git-dumper", "decoy:sensitive-file-probe"]),
                               ("block", "git", ["blocklist"]), ("block", "git", ["blocklist"]),
                               ("block", "", ["blocklist"]), ("block", "git", ["blocklist"])])

    def test_monitor_mode_serves_it_too(self):
        s, c = self.decoy_shield(mode="monitor")
        d = s.check("203.0.113.92", "GET", "/.git/HEAD", "", BROWSER)
        self.assertEqual((d.action, d.stop, d.decoy), ("throttle", False, "git"))
        c.t += 1
        d = s.check("203.0.113.92", "GET", "/.git/config", "", BROWSER)
        self.assertEqual((d.action, d.stop, d.decoy), ("block", False, "git"))
        c.t += 1
        d = s.check("203.0.113.92", "GET", "/.git/logs/HEAD", "", BROWSER)
        self.assertEqual((d.action, d.decoy), ("block", "git"))
        self.assertEqual(sorted(d.hits), ["blocklist", "decoy:sensitive-file-probe"])

    def test_only_at_the_root(self):
        s, c = self.decoy_shield(throttle_score=900, block_score=1000)
        for path, want in (("/.git", "git"), ("//.git//HEAD", "git"), ("/%2egit/HEAD", "git"),
                           ("/.git/../index.php", "git"), ("/app/.git/HEAD", ""), ("/.gitignore", ""),
                           ("/.github/workflows/ci.yml", ""), ("/.GIT/HEAD", ""), ("/git/HEAD", ""), ("/", "")):
            self.assertEqual(s.check("203.0.113.93", "GET", path, "", BROWSER).decoy, want, path)
            c.t += 1

    def test_never_for_allowlists_exempt_paths_engagements_or_induced_requests(self):
        start = datetime.fromtimestamp(T0 - 60, timezone.utc)
        s, _ = self.decoy_shield(allow_cidrs=["198.51.100.0/24"], exempt_paths=["/.git/info"],
                                 engagements=[Engagement("ENG-9", ["192.0.2.0/24"], start, start + timedelta(days=1))])
        self.assertEqual(s.check("198.51.100.9", "GET", "/.git/HEAD", "", BROWSER).decoy, "")
        self.assertEqual(s.check("203.0.113.94", "GET", "/.git/info/refs", "", BROWSER).decoy, "")
        ua = dict(BROWSER, **{"User-Agent": "ARTEX-Assessment/1.0 (engagement=ENG-9)"})
        d = s.check("192.0.2.9", "GET", "/.git/HEAD", "", ua)
        self.assertEqual((d.friendly, d.decoy), (True, ""))
        forced = dict(BROWSER, **{"Sec-Fetch-Site": "cross-site", "Sec-Fetch-Mode": "no-cors",
                                  "Sec-Fetch-Dest": "image"})
        d = s.check("203.0.113.95", "GET", "/.git/HEAD", "", forced)
        self.assertEqual((d.action, d.decoy), ("refuse", ""))

    def test_a_client_that_cannot_be_told_apart_gets_it_too(self):
        s, _ = self.decoy_shield(trusted_proxies=["10.0.0.0/8"])
        d = s.check("10.0.0.1", "GET", "/.git/HEAD", "", BROWSER)
        self.assertEqual((d.action, d.hits, d.decoy), ("pass", ["config:unidentified-client"], "git"))

    def test_a_decoy_answer_leaves_no_retry_after_to_ignore(self):
        for secret, want in ((SECRET, ["decoy:sensitive-file-probe"]),
                             (None, ["behavior:ignored-retry-after", "decoy:sensitive-file-probe"])):
            s, c = shield(git_decoy_secret=secret)
            self.assertEqual(s.check("203.0.113.96", "GET", "/.git/HEAD", "", BROWSER).action, "throttle")
            c.t += 5
            d = s.check("203.0.113.96", "GET", "/.git/description", "", BROWSER)
            self.assertEqual((d.action, sorted(d.hits)), ("block", want), secret)

    def test_its_lures_block_and_name_their_place(self):
        config, repo, history = (LURES[p] for p in GIT_DECOY_PLACES)
        url = re.search(r"url = https://([^:]+):([^@]+)@", DECOY.files["config"].decode())
        self.assertEqual(urllib.parse.unquote(url.group(2)), config.password)
        s, _ = self.decoy_shield()
        for ip, query, headers, body, want in (
                ("203.0.113.97", "", {"Authorization": basic(config.user, config.password)}, None,
                 ["decoy:honeytoken-header", "lure:git-config"]),
                ("203.0.113.98", "pwd=" + url.group(2), {}, None, ["decoy:honeytoken-query", "lure:git-config"]),
                ("203.0.113.99", "", {}, f"log={repo.user}&pwd={urllib.parse.quote(repo.password)}".encode(),
                 ["decoy:honeytoken-body", "lure:git-repo"]),
                ("203.0.113.100", "", {"Authorization": f"Bearer {history.api_key}"}, None,
                 ["decoy:honeytoken-header", "lure:git-history"])):
            d = s.check(ip, "POST" if body else "GET", "/staging/login", query, dict(BROWSER, **headers), body)
            self.assertEqual((d.action, d.hits), ("block", want), ip)

    def test_replies(self):
        s, _ = self.decoy_shield()
        head = DECOY.files["HEAD"]
        self.assertEqual(head, b"ref: refs/heads/main\n")
        octets = [("Content-Type", "application/octet-stream"), ("Content-Length", str(len(head))),
                  ("Cache-Control", "no-store")]
        self.assertEqual(s.decoy_reply("GET", "/.git/HEAD"), (200, octets, head))
        self.assertEqual(s.decoy_reply("HEAD", "/.git/HEAD"), (200, octets, b""))
        self.assertEqual(s.decoy_reply("get", "//.git//HEAD"), (200, octets, head))
        name = next(rel for rel in DECOY.files if rel.startswith("objects/"))
        self.assertEqual(s.decoy_reply("GET", "/.git/" + name)[2], DECOY.files[name])
        missing = [("Content-Type", "text/plain; charset=utf-8"), ("Content-Length", "10"), ("Cache-Control", "no-store")]
        for path in ("/.git", "/.git/", "/.git/info/refs", "/.git/packed-refs", "/.git/hooks/post-checkout",
                     "/.git/objects/info/packs", "/.git/../index.php", "/app/.git/HEAD"):
            self.assertEqual(s.decoy_reply("GET", path), (404, missing, b"Not found\n"), path)
            self.assertEqual(s.decoy_reply("HEAD", path), (404, missing, b""), path)
        refused = [("Content-Type", "text/plain; charset=utf-8"), ("Content-Length", "19"), ("Allow", "GET, HEAD"),
                   ("Cache-Control", "no-store")]
        for method in ("POST", "PUT", "DELETE", "OPTIONS", "PROPFIND"):
            self.assertEqual(s.decoy_reply(method, "/.git/HEAD"), (405, refused, b"Method not allowed\n"), method)

    def test_config(self):
        tokens = lure_tokens(LURES)
        self.assertEqual(Config(git_decoy_secret=SECRET).lure_tokens, tokens)
        self.assertEqual(set(Config(git_decoy_secret=SECRET).honeytokens), set(tokens))
        own = {"api_live_" + "x" * 32: "pricing-page", LURES["git-repo"].password: "my-place"}
        cfg = Config(git_decoy_secret=SECRET, lure_tokens=own)
        self.assertEqual(cfg.lure_tokens, {**tokens, **own})     # a value given with its own place keeps it
        self.assertEqual(Config(git_decoy_secret="").lure_tokens, {})
        with self.assertRaises(ValueError):
            Config(git_decoy_secret=5)


class Making(unittest.TestCase):
    """The decoy itself: a repository git reads, with nothing in it that runs."""

    def test_stable_and_belongs_to_the_secret(self):
        self.assertEqual(make_git_decoy(SECRET), DECOY)
        other = make_git_decoy("another-secret")
        self.assertNotEqual(other.files["config"], DECOY.files["config"])
        self.assertNotEqual(other.files["refs/heads/main"], DECOY.files["refs/heads/main"])
        self.assertEqual(DECOY.lures, LURES)
        self.assertFalse({v for l in LURES.values() for v in (l.api_key, l.password)}
                         & set(lure_tokens(make_lures(SECRET))))

    def test_files_and_objects(self):
        names = set(DECOY.files) - FILES
        self.assertEqual(set(DECOY.files) & FILES, FILES)
        for rel in names:
            self.assertRegex(rel, r"^objects/[0-9a-f]{2}/[0-9a-f]{38}$")
        found = objects(DECOY)
        self.assertEqual(sorted(kind for kind, _ in found.values()), ["blob"] * 4 + ["commit"] * 2 + ["tree"] * 5)
        head = DECOY.files["refs/heads/main"].decode().strip()
        self.assertEqual(found[head][0], "commit")
        self.assertLess(sum(len(v) for v in DECOY.files.values()), 8192)

    def test_nothing_in_it_runs(self):
        # No hooks, attributes, submodules, alternates or packs, and no refs git clone could use.
        for rel in DECOY.files:
            self.assertNotRegex(rel, r"^(hooks/|info/(refs|attributes|alternates|grafts)|packed-refs|modules/|"
                                     r"objects/(info|pack)/|FETCH_HEAD|ORIG_HEAD|shallow|commondir)")
        # The config holds these settings and no other: none of them makes git run a program.
        section, keys = None, set()
        for line in DECOY.files["config"].decode().splitlines():
            if line.startswith("["):
                section = line
            else:
                self.assertRegex(line, r"^\t[a-z]+ = \S+$")
                keys.add((section, line.strip().split(" = ")[0]))
        self.assertEqual(keys, {("[core]", "repositoryformatversion"), ("[core]", "filemode"), ("[core]", "bare"),
                                ("[core]", "logallrefupdates"), ('[remote "origin"]', "url"),
                                ('[remote "origin"]', "fetch"), ('[branch "main"]', "remote"),
                                ('[branch "main"]', "merge")})
        # Trees: plain files and directories only (no symlinks, executables or submodules), no dot-files.
        for kind, body in objects(DECOY).values():
            if kind == "tree":
                for mode, name, _ in tree_entries(body):
                    self.assertIn(mode, ("100644", "40000"))
                    self.assertIn(name, ("README.md", "config", "deploy", "production.yml", "staging.md"))
            else:
                text = body.decode("ascii")
                self.assertTrue(text.replace("\n", "").isprintable(), text)
        # Stored deflate blocks: never bigger unpacked than on the wire.
        for rel, data in DECOY.files.items():
            if rel.startswith("objects/"):
                raw = zlib.decompress(data)
                self.assertEqual(data[:2], b"\x78\x01")
                self.assertEqual(len(data), len(raw) + 2 + 5 + 4)
        for rel in FILES - {"index"}:
            self.assertTrue(DECOY.files[rel].decode("ascii").replace("\n", "").replace("\t", "").isprintable(), rel)

    def test_the_index(self):
        data = DECOY.files["index"]
        self.assertEqual(hashlib.sha1(data[:-20]).digest(), data[-20:])
        self.assertEqual(data[:12], b"DIRC" + struct.pack(">II", 2, 3))
        entries, at = [], 12
        for _ in range(3):
            fixed = struct.unpack(">10I20sH", data[at:at + 62])
            name = data[at + 62:at + 62 + fixed[11]].decode()
            entries.append((name, fixed[6], fixed[10].hex(), fixed[9]))
            at += (62 + len(name) + 8) // 8 * 8
        self.assertEqual(at, len(data) - 20)
        found = objects(DECOY)
        self.assertEqual([e[0] for e in entries], ["README.md", "config/production.yml", "deploy/staging.md"])
        for name, mode, obj, size in entries:
            self.assertEqual((mode, found[obj][0], len(found[obj][1])), (0o100644, "blob", size))

    def test_each_lure_is_in_its_place_alone(self):
        texts = {rel: data for rel, data in DECOY.files.items() if not rel.startswith("objects/") and rel != "index"}
        texts.update({name: body for name, (kind, body) in objects(DECOY).items() if kind == "blob"})
        config, repo, history = (LURES[p] for p in GIT_DECOY_PLACES)
        encoded = config.password.replace("@", "%40").replace("#", "%23")
        self.assertEqual([k for k, t in texts.items() if encoded.encode() in t], ["config"])
        self.assertEqual([k for k, t in texts.items() if config.api_key.encode() in t], [])     # not planted
        for lure in (repo, history):
            for value in (lure.password, lure.api_key):
                where = [k for k, t in texts.items() if value.encode() in t]
                self.assertEqual(len(where), 1, (lure.place, value))
                self.assertIn(b"staging" if lure is repo else b"password: \"" + history.password.encode(),
                              texts[where[0]])

    @unittest.skipUnless(GIT, "git is not installed")
    def test_git_reads_it_and_checks_out_three_text_files(self):
        with tempfile.TemporaryDirectory() as root:
            write_out(DECOY, root)
            for args in (("fsck", "--full", "--strict", "--no-dangling"), ("checkout", ".")):
                done = git(root, *args)
                self.assertEqual(done.returncode, 0, done.stderr)
            self.assertEqual(git(root, "log", "--format=%an <%ae>|%s").stdout.splitlines(),
                             ["svc-deploy <svc-deploy@ops.internal>|Read production secrets from the environment",
                              "svc-deploy <svc-deploy@ops.internal>|Initial import of the deploy settings"])
            work = sorted(os.path.relpath(os.path.join(d, f), root) for d, sub, fs in os.walk(root)
                          if ".git" not in d.split(os.sep) for f in fs)
            self.assertEqual(work, ["README.md", os.path.join("config", "production.yml"),
                                    os.path.join("deploy", "staging.md")])
            self.assertEqual(git(root, "status", "--porcelain").stdout, "")
            with open(os.path.join(root, "config", "production.yml")) as f:
                self.assertIn('"${DB_PASSWORD}"', f.read())
            old = git(root, "show", "HEAD~1:config/production.yml").stdout
            self.assertIn(LURES["git-history"].password, old)
            with open(os.path.join(root, "deploy", "staging.md")) as f:
                self.assertIn(LURES["git-repo"].password, f.read())
            url = git(root, "config", "--get", "remote.origin.url").stdout.strip()
            self.assertEqual(urllib.parse.unquote(urllib.parse.urlsplit(url).password), LURES["git-config"].password)
            self.assertEqual(urllib.parse.urlsplit(url).hostname, "git.ops.internal")

    def test_stored_blocks_hold_any_length(self):
        for size in (0, 1, 65535, 65536, 140000):
            data = bytes(i % 251 for i in range(size))
            packed = _stored_zlib(data)
            self.assertEqual(zlib.decompress(packed), data)
            self.assertEqual(len(packed), size + 2 + 5 * max(1, -(-size // 65535)) + 4)

    def test_a_nan_window_is_refused(self):
        with self.assertRaises(ValueError):
            Config(git_dumper_window=float("nan"))


class Adapters(unittest.TestCase):
    def test_wsgi_answers_from_the_decoy_without_the_app_or_observe(self):
        s, _ = shield(git_decoy_secret=SECRET)
        observed, called = [], []
        s.observe = lambda *a, **k: observed.append(a)

        def app(environ, start_response):
            called.append(environ["PATH_INFO"])
            start_response("200 OK", [("Content-Type", "text/html")])
            return [b"<html>"]

        wrapped = ShieldWSGI(app, s)

        def call(method, path):
            env = {"REQUEST_METHOD": method, "PATH_INFO": path, "QUERY_STRING": "", "REMOTE_ADDR": "203.0.113.101",
                   "wsgi.input": io.BytesIO(b"")}
            for k, v in BROWSER.items():
                env["HTTP_" + k.upper().replace("-", "_")] = v
            out = {}
            body = b"".join(wrapped(env, lambda st, h, e=None: out.update(status=st, headers=h)))
            return out["status"], dict(out["headers"]), body

        self.assertEqual(call("GET", "/.git/HEAD"), ("200 OK", {"Content-Type": "application/octet-stream",
                                                                 "Content-Length": "21", "Cache-Control": "no-store"},
                                                     b"ref: refs/heads/main\n"))
        self.assertEqual(call("GET", "/.git/")[0], "404 Not Found")            # blocked now, still the decoy
        self.assertEqual(call("POST", "/.git/config")[0], "405 Method Not Allowed")
        self.assertEqual(call("GET", "/.git/config")[2], DECOY.files["config"])
        self.assertEqual(call("GET", "/")[0], "403 Forbidden")
        self.assertEqual((called, observed), ([], []))

    def test_asgi_the_same_and_a_websocket_is_closed(self):
        s, _ = shield(git_decoy_secret=SECRET, mode="monitor")
        called = []

        async def app(scope, receive, send):
            called.append(scope["path"])
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": b"site"})

        async def call(path, kind="http"):
            sent = []
            messages = [{"type": "websocket.connect"} if kind == "websocket" else {"type": "http.request"}]

            async def receive():
                return messages.pop(0) if messages else {"type": "http.disconnect"}

            async def send(message):
                sent.append(message)

            scope = {"type": kind, "method": "GET", "path": path, "query_string": b"", "client": ("203.0.113.102", 1),
                     "headers": [(k.lower().encode(), v.encode()) for k, v in BROWSER.items()]}
            await ShieldASGI(app, s)(scope, receive, send)
            return sent

        sent = asyncio.run(call("/.git/HEAD"))
        self.assertEqual((sent[0]["status"], sent[1]["body"]), (200, b"ref: refs/heads/main\n"))
        self.assertIn((b"content-type", b"application/octet-stream"), sent[0]["headers"])
        self.assertEqual(asyncio.run(call("/.git/HEAD", "websocket")), [{"type": "websocket.close", "code": 1008}])
        self.assertEqual(asyncio.run(call("/about"))[1]["body"], b"site")         # monitor mode: the site answers
        self.assertEqual(called, ["/about"])

    def test_without_the_decoy_git_paths_reach_the_site_as_before(self):
        s, _ = shield(mode="monitor")
        called = []

        def app(environ, start_response):
            called.append(environ["PATH_INFO"])
            start_response("404 Not Found", [("Content-Type", "text/html")])
            return [b"<html>"]

        env = {"REQUEST_METHOD": "GET", "PATH_INFO": "/.git/HEAD", "QUERY_STRING": "", "REMOTE_ADDR": "203.0.113.103",
               "wsgi.input": io.BytesIO(b"")}
        b"".join(ShieldWSGI(app, s)(env, lambda st, h, e=None: None))
        self.assertEqual(called, ["/.git/HEAD"])


if __name__ == "__main__":
    unittest.main()
