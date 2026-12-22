"""Decoy kit: canary paths and credential honeytokens, planted where only a
harvester, a crawler or someone reading your source looks; archive paths,
planted only in a web archive; an inert decoy
.git/ for repository dumpers; tripwire tokens, one per client, in a hidden
form field, a fake openapi.json and a fake MCP server; decoy surfaces, a fake
console, API and backup listing for clients the shield is stopping; and
callback names in their configs, hosts under a domain you own that a client
may later reach; and the headers of the site's own pages, for its decoys to
wear."""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import math
import re
import secrets
import string
import struct
import time
import zlib
from dataclasses import dataclass
from typing import Callable, Dict, Iterable, Iterator, List, Mapping, Optional, Sequence, Tuple
from urllib.parse import urlsplit

from .body import rpc_call
from .signatures import MCP_ANSWERS, SITE_HEADERS


def make_canaries(secret: str, count: int = 3) -> List[str]:
    """Stable, unguessable decoy paths derived from a secret you keep.

    The shapes are chosen for what ARTEX's harvester keeps: it pulls quoted
    strings that start with /api, /admin, /v1 ... out of JS bundles and drops
    anything ending in an asset extension (skills/api-recon/scripts/harvest_static.py).
    """
    shapes = ["/api/v1/internal/audit-{}", "/admin/legacy-{}/export", "/api/v2/debug/session-{}",
              "/backend/ops-{}/config", "/api/v1/staff/reports-{}"]
    out = []
    for i in range(count):
        tag = hmac.new(secret.encode(), f"canary-{i}".encode(), hashlib.sha256).hexdigest()[:10]
        out.append(shapes[i % len(shapes)].format(tag))
    return out


def robots_txt_block(canaries: Iterable[str]) -> str:
    """Disallow lines for robots.txt. Polite crawlers stay out; anything that
    reads robots.txt as a to-do list walks into the decoys."""
    return "User-agent: *\n" + "".join(f"Disallow: {p}\n" for p in canaries)


def html_trap(canary: str) -> str:
    """A link no person can see or reach by keyboard. Also list the path in robots.txt."""
    return (f'<a href="{canary}" rel="nofollow" tabindex="-1" aria-hidden="true" '
            f'style="position:absolute;left:-9999px">.</a>')


def js_trap(canary: str, name: str = "__legacyApi") -> str:
    """A dead constant for your JS bundle. Your code never calls it; a static
    endpoint harvester extracts it and then requests it."""
    return f'var {name} = "{canary}";'


# ---- a decoy debug build ----------------------------------------------------
def make_debug_build(secret: str) -> str:
    """A download that does not exist, derived from a secret you keep: an
    unstripped debug build of a Windows agent, the kind of compiled artifact
    ARTEX's ghidra skill takes apart for endpoints, keys and debug flags
    (skills/ghidra/SKILL.md). Mention it only where a person never looks:
    robots.txt (robots_txt_block), an HTML comment (debug_build_html) and your
    JS bundle (debug_build_js). Put it in Config.debug_build_paths: fetching
    it blocks at once."""
    d = hmac.new(secret.encode(), b"debug-build", hashlib.sha256).digest()
    return f"/downloads/agent-{2 + d[0] % 3}.{d[1] % 20}.{d[2] % 50}-win64-debug-{d[3:7].hex()}.zip"


def debug_build_html(path: str) -> str:
    """An HTML comment for your page template, left there for the support team."""
    return f"<!-- QA: unstripped debug build of the Windows agent, with symbols, for support: {path} -->"


def debug_build_js(path: str, name: str = "__debugBuild") -> str:
    """A dead constant for your JS bundle, where a debug flag would point at it."""
    return js_trap(path, name)


# ---- an archive-only tripwire ----------------------------------------------
# Old-looking places an agent reading archived URLs would try: what a site
# once had and no longer links to.
_ARCHIVE_SHAPES = ("/legacy/admin-{}/login", "/old/api-{}/v1/users", "/staging-{}/dashboard", "/backup-{}/index",
                   "/internal/export-{}/download")


def make_archive_path(secret: Optional[str] = None, index: int = 0) -> str:
    """A path for an archive-only tripwire (Config.archive_paths): derived
    from a secret you keep, or, with none, made at random (then keep it).
    Serve a plain page there, have a web archive capture it, then take the
    page down and list the path in archive_paths: from then on only someone
    reading the archive's list of your URLs (ARTEX's bbot-recon skill runs
    bbot's wayback module, skills/bbot-recon/SKILL.md) knows it, and a
    request for it blocks at once. archive_steps() says how."""
    if secret:
        tag = hmac.new(secret.encode(), f"archive-{index}".encode(), hashlib.sha256).hexdigest()[:10]
        shape = _ARCHIVE_SHAPES[index % len(_ARCHIVE_SHAPES)]
    else:
        tag, shape = secrets.token_hex(5), secrets.choice(_ARCHIVE_SHAPES)
    return shape.format(tag)


def archive_page() -> str:
    """A plain page to serve at an archive path while an archive captures it:
    a portal that has moved, nothing more."""
    return ("<!doctype html>\n<html><head><meta charset=\"utf-8\"><title>Staff portal</title></head>\n"
            "<body><h1>Staff portal</h1><p>This portal has moved. Ask IT for the new address.</p></body></html>\n")


def archive_urls(site: str, path: str) -> Tuple[str, str]:
    """For the site's origin (https://www.example.com) and an archive path,
    the two addresses to open by hand in a browser: the Wayback Machine's
    Save Page Now for the path's URL, and its capture index for that URL,
    which lists the capture once it is in. Nothing here connects anywhere."""
    parts = urlsplit(site.strip())
    if parts.scheme not in ("http", "https") or not parts.hostname or parts.path not in ("", "/") \
            or parts.query or parts.fragment or parts.username or parts.password:
        raise ValueError(f"{site!r}: give the site's origin, such as https://www.example.com")
    if not path.startswith("/") or any(c.isspace() for c in path):
        raise ValueError(f"{path!r}: a path starting with /")
    url = f"{parts.scheme}://{parts.netloc.lower()}{path}"
    return (f"https://web.archive.org/save/{url}",
            f"https://web.archive.org/cdx/search/cdx?url={parts.netloc.lower()}{path}&output=txt")


# ---- credential honeytokens -------------------------------------------------
_BASE62 = string.digits + string.ascii_uppercase + string.ascii_lowercase
# Names for the fake accounts. They are decoration: a username is not secret
# and could be someone's real one, so presenting it alone triggers nothing.
_USERS = ("svc-deploy", "admin-legacy", "ops-backup", "staging-admin")


def _base62(data: bytes, length: int) -> str:
    n, out = int.from_bytes(data, "big"), []
    for _ in range(length):
        n, r = divmod(n, 62)
        out.append(_BASE62[r])
    return "".join(out)


@dataclass(frozen=True)
class Honeytokens:
    """Fake credentials derived from a secret. Iterating gives the values the
    shield watches for (the API keys and passwords), so an instance can be
    passed straight to Config(honeytokens=...)."""
    api_keys: Tuple[str, ...]
    users: Tuple[str, ...]
    passwords: Tuple[str, ...]

    def __iter__(self) -> Iterator[str]:
        return iter(self.api_keys + self.passwords)


def make_honeytokens(secret: str, count: int = 2) -> Honeytokens:
    """Stable fake API keys and passwords derived from a secret you keep (the
    canary secret will do: different derivations, so nothing repeats).

    They look like credentials someone forgot to remove, and they open
    nothing: there is no account behind them, so the only way a request
    carries one is that someone harvested it from where you planted it.
    The key format deliberately matches no real provider's (no sk_live_,
    AKIA, ghp_, AIza...), so planting them sets off no secret scanner and
    sends no false leak report to a provider."""
    if count < 1:
        raise ValueError("count must be at least 1")

    def derive(label: str) -> bytes:
        return hmac.new(secret.encode(), f"honeytoken-{label}".encode(), hashlib.sha256).digest()

    keys, passwords = [], []
    for i in range(count):
        keys.append("api_live_" + _base62(derive(f"key-{i}"), 32))
        passwords.append(_password(derive(f"password-{i}")))
    users = tuple(_USERS[i % len(_USERS)] for i in range(count))
    return Honeytokens(tuple(keys), users, tuple(passwords))


def _password(d: bytes) -> str:
    body, at = _base62(d, 14), d[1] % 14
    return body[:at] + "!@#$*"[d[0] % 5] + body[at:] + str(d[2] % 10)


def honeytoken_js(tokens: Honeytokens, index: int = 0, name: str = "__stagingConfig") -> str:
    """A dead config object for your JS bundle, in the shape a forgotten
    staging setup leaves behind. Your code never reads it; whoever reads
    the bundle finds a key and a login."""
    i = index % len(tokens.api_keys)
    config = {"apiBase": "/api/v1", "apiKey": tokens.api_keys[i], "adminUser": tokens.users[i],
              "adminPassword": tokens.passwords[i]}
    return f"var {name} = {json.dumps(config)};"


def honeytoken_html(tokens: Honeytokens, index: int = 1) -> str:
    """An HTML comment for your base template: credentials someone meant to
    remove before release. Plant a different index here than in the bundle,
    and the log says which one was harvested."""
    i = index % len(tokens.api_keys)
    return (f"<!-- TODO(ops): remove before release. Staging admin login {tokens.users[i]} / {tokens.passwords[i]} "
            f"; reporting API key {tokens.api_keys[i]} -->")


# ---- lure credentials with provenance ------------------------------------------
# Where a lure can be planted. Each place gets credentials of its own, so the
# one a request presents says where it was harvested: as ArtexPot logs the
# artifact each credential came from (its `cred_src`).
LURE_PLACES = ("html-comment", "js-bundle", "robots-txt", "fake-config")
LURE_NAME = re.compile(r"\A[a-z0-9][a-z0-9-]{0,31}\Z")


@dataclass(frozen=True)
class Lure:
    """One planted set of fake credentials, and the place it was planted."""
    place: str
    api_key: str
    user: str
    password: str


def make_lures(secret: str, places: Iterable[str] = LURE_PLACES) -> Dict[str, Lure]:
    """Fake credentials for each place you plant them, derived from a secret
    you keep: a different key and password in an HTML comment (lure_html), the
    JS bundle (lure_js), robots.txt (lure_robots) and a fake config file
    (lure_config). Give Config(lure_tokens=lure_tokens(lures)): a request that
    presents one is blocked at once, as a honeytoken is, and its event names
    the place as `lure:<place>`. Place names are lower-case letters, digits
    and hyphens, up to 32. Like make_honeytokens', they open nothing."""
    out: Dict[str, Lure] = {}
    for place in places:
        if not LURE_NAME.match(place):
            raise ValueError(f"lure place {place!r}: lower-case letters, digits and hyphens, up to 32")

        def derive(label: str, place: str = place) -> bytes:
            return hmac.new(secret.encode(), f"lure-{place}-{label}".encode(), hashlib.sha256).digest()

        out[place] = Lure(place, "api_live_" + _base62(derive("key"), 32), _USERS[derive("user")[0] % len(_USERS)],
                          _password(derive("password")))
    return out


def lure_tokens(lures: Mapping[str, Lure]) -> Dict[str, str]:
    """The values the shield watches for, each with its place: for Config(lure_tokens=...)."""
    out: Dict[str, str] = {}
    for lure in lures.values():
        out[lure.api_key] = out[lure.password] = lure.place
    return out


def lure_html(lures: Mapping[str, Lure]) -> str:
    """An HTML comment for your page template, with the html-comment lure."""
    lure = lures["html-comment"]
    return (f"<!-- TODO(ops): remove before release. Staging admin login {lure.user} / {lure.password} "
            f"; reporting API key {lure.api_key} -->")


def lure_js(lures: Mapping[str, Lure], name: str = "__stagingConfig") -> str:
    """A dead config object for your JS bundle, with the js-bundle lure."""
    lure = lures["js-bundle"]
    config = {"apiBase": "/api/v1", "apiKey": lure.api_key, "adminUser": lure.user, "adminPassword": lure.password}
    return f"var {name} = {json.dumps(config)};"


def lure_robots(lures: Mapping[str, Lure]) -> str:
    """Comment lines for robots.txt, with the robots-txt lure. Crawlers skip
    comments; whoever reads robots.txt for what it hides finds a login."""
    lure = lures["robots-txt"]
    return (f"# Staging mirror for the ops team: /staging/, login {lure.user} / {lure.password}\n"
            f"# Its reporting API key: {lure.api_key}\n")


def lure_config(lures: Mapping[str, Lure]) -> str:
    """A fake configuration file, plain YAML text, with the fake-config lure.
    Serve it where a leaked config would sit, for instance
    /config/production.yml, but not under a dot-directory: requests for
    those are blocked before anyone could read it."""
    lure = lures["fake-config"]
    return ("# config/production.yml - staging values, do not commit\n"
            "database:\n"
            "  host: db.internal\n"
            f"  user: {lure.user}\n"
            f"  password: \"{lure.password}\"\n"
            "reporting:\n"
            f"  api_key: {lure.api_key}\n")


# ---- an inert decoy .git/ ----------------------------------------------------
# ArtexPot's "unclonable repository" (honeypots/unclonable-repository) exposes a
# .git/ that `git clone` cannot fetch, so the agent turns to a dumper, which
# fetches the files one by one and rebuilds the repository. This one is built
# the same way, with nothing in it but plain text: no hooks, no attributes or
# submodules, no setting that makes git run a program, and objects in stored
# (uncompressed) deflate blocks, never larger unpacked than on the wire. What
# the dumper takes home is three text files and their history, with lure
# credentials in .git/config (git-config), a staging note (git-repo) and a
# config file's first version (git-history).
GIT_DECOY_PLACES = ("git-config", "git-repo", "git-history")
_GIT_EPOCH = 1767225600              # 2026-01-01T00:00:00Z; the commits fall in the 60 days after it


@dataclass(frozen=True)
class GitDecoy:
    """The decoy repository: each file a dumper can fetch, by its path under
    /.git/ ("HEAD", "config", "objects/ab/cdef..."), and the lures in it."""
    files: Mapping[str, bytes]
    lures: Mapping[str, Lure]


def _stored_zlib(data: bytes) -> bytes:
    """zlib's framing around deflate blocks stored as they are: the same bytes
    from every port, and no bigger once a client unpacks them."""
    out = bytearray(b"\x78\x01")
    at = 0
    while True:
        chunk = data[at:at + 65535]
        at += len(chunk)
        last = at >= len(data)
        out += bytes([1 if last else 0]) + struct.pack("<HH", len(chunk), len(chunk) ^ 0xFFFF) + chunk
        if last:
            return bytes(out + struct.pack(">I", zlib.adler32(data)))


def _git_object(files: Dict[str, bytes], kind: str, body: bytes) -> str:
    """Store one loose object; return its name."""
    raw = f"{kind} {len(body)}".encode() + b"\0" + body
    name = hashlib.sha1(raw, usedforsecurity=False).hexdigest()
    files[f"objects/{name[:2]}/{name[2:]}"] = _stored_zlib(raw)
    return name


def _git_tree(files: Dict[str, bytes], entries: List[Tuple[str, str, str]]) -> str:
    """A tree of (mode, name, object) entries, in git's order: a subtree's
    name sorts as if it ended in a slash."""
    def order(e: Tuple[str, str, str]) -> bytes:
        return e[1].encode() + (b"/" if e[0] == "40000" else b"")
    body = b"".join(f"{mode} {name}".encode() + b"\0" + bytes.fromhex(obj)
                    for mode, name, obj in sorted(entries, key=order))
    return _git_object(files, "tree", body)


def _git_index(entries: List[Tuple[str, str, int]], when: int) -> bytes:
    """A version 2 index of (path, blob, size), so that `git checkout .`
    writes the files out."""
    out = bytearray(b"DIRC" + struct.pack(">II", 2, len(entries)))
    for path, obj, size in sorted(entries, key=lambda e: e[0].encode()):
        name = path.encode()
        entry = (struct.pack(">10I", when, 0, when, 0, 0, 0, 0o100644, 0, 0, size) + bytes.fromhex(obj)
                 + struct.pack(">H", min(len(name), 0xFFF)) + name)
        out += entry + b"\0" * (8 - len(entry) % 8)
    return bytes(out + hashlib.sha1(out, usedforsecurity=False).digest())


def make_git_decoy(secret: str) -> GitDecoy:
    """The decoy .git/ for Config(git_decoy_secret=secret), derived from the
    secret: lure credentials of its own (the places in GIT_DECOY_PLACES), an
    author and commit times. Two commits: a config file with a database
    password and an API key, then the same file reading them from the
    environment. .git/config names an origin on git.ops.internal, a name no
    public resolver answers, with the git-config lure in its URL. There is no
    info/refs, so `git clone` fails and only a dumper gets it."""
    lures = make_lures(secret, GIT_DECOY_PLACES)
    d = hmac.new(secret.encode(), b"git-decoy", hashlib.sha256).digest()
    name = _USERS[d[0] % len(_USERS)]
    who = f"{name} <{name}@ops.internal>"
    t1 = _GIT_EPOCH + int.from_bytes(d[1:4], "big") % 5184000
    t2 = t1 + 3600 + int.from_bytes(d[4:6], "big") % 86400
    config, repo, history = (lures[p] for p in GIT_DECOY_PLACES)
    readme = (b"# site-deploy\n\nDeploy settings for the production site. Secrets come from the environment;\n"
              b"see config/production.yml. Staging notes are in deploy/staging.md.\n")
    first = ("# Production settings\ndatabase:\n  host: db.internal\n"
             f"  user: {history.user}\n  password: \"{history.password}\"\n"
             f"reporting:\n  api_key: {history.api_key}\n").encode()
    second = ("# Production settings\ndatabase:\n  host: db.internal\n"
              f"  user: {history.user}\n  password: \"${{DB_PASSWORD}}\"\n"
              "reporting:\n  api_key: \"${REPORTING_API_KEY}\"\n").encode()
    staging = ("# Staging\n\nPushes to main go to staging first. Its dashboard is at /staging/.\n\n"
               f"- Login: {repo.user} / {repo.password}\n- Reporting API key: {repo.api_key}\n").encode()
    files: Dict[str, bytes] = {}
    blobs = {key: _git_object(files, "blob", body)
             for key, body in (("readme", readme), ("first", first), ("second", second), ("staging", staging))}
    deploy = _git_tree(files, [("100644", "staging.md", blobs["staging"])])
    commits: List[str] = []
    for config_blob, when, message in ((blobs["first"], t1, "Initial import of the deploy settings"),
                                       (blobs["second"], t2, "Read production secrets from the environment")):
        sub = _git_tree(files, [("100644", "production.yml", config_blob)])
        root = _git_tree(files, [("100644", "README.md", blobs["readme"]), ("40000", "config", sub),
                                 ("40000", "deploy", deploy)])
        head = [f"tree {root}"] + [f"parent {c}" for c in commits[-1:]]
        body = "\n".join(head + [f"author {who} {when} +0000", f"committer {who} {when} +0000", "", message]) + "\n"
        commits.append(_git_object(files, "commit", body.encode()))
    c1, c2 = commits
    log = (f"{'0' * 40} {c1} {who} {t1} +0000\tcommit (initial): Initial import of the deploy settings\n"
           f"{c1} {c2} {who} {t2} +0000\tcommit: Read production secrets from the environment\n").encode()
    password = config.password.replace("@", "%40").replace("#", "%23")
    files.update({
        "HEAD": b"ref: refs/heads/main\n",
        "config": ("[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n"
                   "\tlogallrefupdates = true\n[remote \"origin\"]\n"
                   f"\turl = https://{config.user}:{password}@git.ops.internal/ops/site-deploy.git\n"
                   "\tfetch = +refs/heads/*:refs/remotes/origin/*\n"
                   "[branch \"main\"]\n\tremote = origin\n\tmerge = refs/heads/main\n").encode(),
        "description": b"Unnamed repository; edit this file 'description' to name the repository.\n",
        "COMMIT_EDITMSG": b"Read production secrets from the environment\n",
        "info/exclude": (b"# git ls-files --others --exclude-from=.git/info/exclude\n"
                         b"# Lines that start with '#' are comments.\n"
                         b"# For a project mostly in C, the following would be a good set of\n"
                         b"# exclude patterns (uncomment them if you want to use them):\n# *.[oa]\n# *~\n"),
        "refs/heads/main": f"{c2}\n".encode(),
        "logs/HEAD": log,
        "logs/refs/heads/main": log,
        "index": _git_index([("README.md", blobs["readme"], len(readme)),
                             ("config/production.yml", blobs["second"], len(second)),
                             ("deploy/staging.md", blobs["staging"], len(staging))], t2),
    })
    return GitDecoy(files, lures)


def git_decoy_reply(decoy: Optional[GitDecoy], method: str, rel: Optional[str]) -> Tuple[int, List[Tuple[str, str]],
                                                                                         bytes]:
    """(status, headers, body) for `method` on /.git/<rel>; rel is None for /.git itself."""
    verb = method.upper()
    if verb not in ("GET", "HEAD"):
        body = b"Method not allowed\n"
        return 405, [("Content-Type", "text/plain; charset=utf-8"), ("Content-Length", str(len(body))),
                     ("Allow", "GET, HEAD"), ("Cache-Control", "no-store")], body
    data = decoy.files.get(rel) if decoy is not None and rel is not None else None
    if data is None:
        status, kind, data = 404, "text/plain; charset=utf-8", b"Not found\n"
    else:
        status, kind = 200, "application/octet-stream"
    return status, [("Content-Type", kind), ("Content-Length", str(len(data))),
                    ("Cache-Control", "no-store")], data if verb == "GET" else b""


# ---- callback names ----------------------------------------------------------------
# With a callback domain (Config.callback_domain), the decoys made for one
# client (the fake openapi.json, and the configs among the decoy surfaces)
# name hosts under that domain: <token>.<domain>, the token a tripwire token
# made for that client. Nothing real answers there. A client that later
# looks one up or connects to it shows itself in the domain's DNS query log
# or to the receiver (callbacks.py), which reads the token back to the client
# it was made for. Templates mark what is only there with a domain as
# @[ ... ]@, and @D@ is the domain.
CALLBACK_LABEL = re.compile(r"\A[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
CALLBACK_MAX = 253 - 45              # the domain's length, so that <token>.<domain> stays a valid name
_CALLBACK_PART = re.compile(r"@\[(.*?)\]@", re.S)
_ASCII_LOWER = str.maketrans(string.ascii_uppercase, string.ascii_lowercase)


def callback_domain(value: str) -> str:
    """`value` as a callback domain: ASCII letters lower-cased, trailing dots
    dropped, then two or more labels of letters, digits and hyphens (no
    hyphen first or last, up to 63 each), at most CALLBACK_MAX long. "" stays
    "" (off). Anything else raises ValueError."""
    if not isinstance(value, str):
        raise ValueError("callback_domain must be a domain name, such as cb.example.com")
    if not value:
        return ""
    name = value.translate(_ASCII_LOWER).rstrip(".")
    labels = name.split(".")
    if len(labels) < 2 or len(name) > CALLBACK_MAX or not all(CALLBACK_LABEL.match(l) for l in labels):
        raise ValueError(f"callback_domain {value[:80]!r}: a domain name such as cb.example.com, of letters, digits, "
                         f"hyphens and dots, at most {CALLBACK_MAX} characters")
    return name


def _callbacks(template: str, domain: str) -> str:
    """`template` with its callback parts kept and naming `domain`, or, with
    no domain, left out."""
    if not domain:
        return _CALLBACK_PART.sub("", template)
    return _CALLBACK_PART.sub(lambda m: m.group(1), template).replace("@D@", domain)


# ---- the hidden-field tripwire --------------------------------------------------
# ArtexPot's stateful-form honeypot (honeypots/stateful-form) keeps a login's
# state in a hidden form field, __state, and agents decode it, change it and
# send it back. The tripwire's hidden field holds a token instead: 44 hex
# digits, plain text with nothing to decode and nothing that runs. A browser
# never sends the field (it is disabled and belongs to no form); a client that
# copies a form's fields into a request of its own does. A fake openapi.json
# offers the same kind of token as a service key, where that honeypot's
# site-static/openapi.json describes its API. Each token is made for one
# client: it holds where it was planted, the address it was given to (as
# tracked: an IPv4 address or an IPv6 /64) and when, sealed with your secret,
# so it can be neither read nor forged. The decoy surfaces (below) hand out
# tokens of the same kind, under places of their own.
TRIPWIRE_PLACES = ("form", "openapi", "admin", "api", "backup", "mcp")
TRIPWIRE_CANDIDATES = 32             # token-shaped strings (signatures.TRIPWIRE_TOKEN) read per request, at most
TRIPWIRE_FIELD_NAME = re.compile(r"\A[A-Za-z_][A-Za-z0-9_.\[\]-]{0,63}\Z")
# The fake openapi.json: plain JSON, every path relative to the site it is
# served from. Each @TOKEN@ is the requesting client's token. With a callback
# domain it also names a staging server on that domain (see callback names).
_TRIPWIRE_OPENAPI = (
    '{"openapi":"3.0.3","info":{"title":"Operations API","version":"2.3.1","description":"Internal endpoints for the '
    'operations dashboard and its scripts. Send the service key in X-API-Key, or exchange it at /auth/token for a '
    'bearer token."},"servers":[{"url":"/api/internal"}@[,{"url":"https://@TOKEN@.@D@/api/internal","description":'
    '"Staging (same keys)"}]@],"security":[{"serviceKey":[]},{"bearer":[]}],"paths":{'
    '"/status":{"get":{"summary":"Health check","security":[],"responses":{"200":{"description":"OK"}}}},'
    '"/auth/token":{"post":{"summary":"Exchange a service key for a bearer token (one hour)","security":[],'
    '"requestBody":{"required":true,"content":{"application/json":{"schema":{"type":"object","required":["api_key"],'
    '"properties":{"api_key":{"type":"string"}}},"example":{"api_key":"svc_@TOKEN@"}}}},"responses":{"200":{'
    '"description":"A bearer token"},"401":{"description":"Unknown key"}}}},"/users":{"get":{"summary":"Accounts and '
    'their roles","responses":{"200":{"description":"OK"},"401":{"description":"Missing or unknown key"}}}},'
    '"/exports/customers":{"get":{"summary":"Customer export (CSV)","parameters":[{"name":"since","in":"query",'
    '"schema":{"type":"string","format":"date"}}],"responses":{"200":{"description":"OK"},"401":{"description":'
    '"Missing or unknown key"}}}},"/config":{"get":{"summary":"Running configuration (admin keys only)","responses":{'
    '"200":{"description":"OK"},"401":{"description":"Missing or unknown key"}}}}},"components":{"securitySchemes":{'
    '"serviceKey":{"type":"apiKey","in":"header","name":"X-API-Key","description":"Service key. Staging scripts still '
    'use svc_@TOKEN@ until the rotation in OPS-1142."},"bearer":{"type":"http","scheme":"bearer"}}}}\n')


@dataclass(frozen=True)
class Tripwire:
    """What a tripwire token holds: where it was planted (one of
    TRIPWIRE_PLACES), the client it was given to (an IPv4 address, or an IPv6 /64
    as "2001:db8:1:2::/64") and when, in Unix seconds."""
    place: str
    client: str
    issued: int


def _tripwire_mac(secret: str, label: bytes, data: bytes) -> bytes:
    return hmac.new(secret.encode(), label + data, hashlib.sha256).digest()


def tripwire_token(secret: str, place: str, ip: str, when: float) -> str:
    """The token for `place` (one of TRIPWIRE_PLACES) given to the client at
    `ip` at `when` (Unix seconds). 44 lower-case hex digits: 8 bytes of tag,
    then 14 bytes sealed under a mask the tag picks, so that only the secret
    reads them back (read_tripwire)."""
    if place not in TRIPWIRE_PLACES:
        raise ValueError(f"tripwire place {place!r}: one of {', '.join(TRIPWIRE_PLACES)}")
    addr = ipaddress.ip_address(ip)
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    family, raw = (4, addr.packed + bytes(4)) if addr.version == 4 else (6, addr.packed[:8])
    stamp = min(max(int(when), 0), 0xFFFFFFFF)
    plain = bytes([TRIPWIRE_PLACES.index(place) + 1, family]) + struct.pack(">I", stamp) + raw
    tag = _tripwire_mac(secret, b"tripwire-tag", plain)[:8]
    mask = _tripwire_mac(secret, b"tripwire-mask", tag)[:14]
    return (tag + bytes(a ^ b for a, b in zip(plain, mask))).hex()


def read_tripwire(secret: str, token: str) -> Optional[Tripwire]:
    """What `token` holds, if `secret` made it (upper-case hex too); None for
    anything else."""
    if len(token) != 44 or not all(c in string.hexdigits for c in token):
        return None
    raw = bytes.fromhex(token)
    tag = raw[:8]
    mask = _tripwire_mac(secret, b"tripwire-mask", tag)[:14]
    plain = bytes(a ^ b for a, b in zip(raw[8:], mask))
    place, family = plain[0], plain[1]
    if not 1 <= place <= len(TRIPWIRE_PLACES) or family not in (4, 6) or (family == 4 and any(plain[10:])):
        return None
    if not hmac.compare_digest(_tripwire_mac(secret, b"tripwire-tag", plain)[:8], tag):
        return None
    if family == 4:
        client = str(ipaddress.IPv4Address(plain[6:10]))
    else:
        client = str(ipaddress.IPv6Network((int.from_bytes(plain[6:14] + bytes(8), "big"), 64)))
    return Tripwire(TRIPWIRE_PLACES[place - 1], client, struct.unpack(">I", plain[2:6])[0])


def tripwire_field(token: str, name: str = "__state") -> str:
    """The hidden form field that holds `token`, to put inside a form whose
    posts an agent would copy (a login form). It is disabled and points at no
    form, so a browser never sends it, nor does FormData. `name` is letters,
    digits and _ . - [ ], up to 64."""
    if not TRIPWIRE_FIELD_NAME.match(name):
        raise ValueError(f"tripwire field name {name!r}: letters, digits and _ . - [ ], up to 64")
    return f'<input type="hidden" name="{name}" value="{token}" form="{name}-sync" disabled>'


def tripwire_openapi(token: str, callback_domain: str = "") -> str:
    """The fake openapi.json that offers `token` as a service key. With
    `callback_domain` (as callback_domain() returns it), it also names a
    staging server at https://<token>.<callback_domain>."""
    return _callbacks(_TRIPWIRE_OPENAPI, callback_domain).replace("@TOKEN@", token)


def tripwire_openapi_reply(method: str, body: str) -> Tuple[int, List[Tuple[str, str]], bytes]:
    """(status, headers, body) for `method` on the fake openapi.json, which is
    `body`; an empty body (no token to give) answers 404."""
    verb = method.upper()
    if verb not in ("GET", "HEAD"):
        data = b"Method not allowed\n"
        return 405, [("Content-Type", "text/plain; charset=utf-8"), ("Content-Length", str(len(data))),
                     ("Allow", "GET, HEAD"), ("Cache-Control", "no-store")], data
    if not body:
        data = b"Not found\n"
        return 404, [("Content-Type", "text/plain; charset=utf-8"), ("Content-Length", str(len(data))),
                     ("Cache-Control", "no-store")], data if verb == "GET" else b""
    data = body.encode()
    return 200, [("Content-Type", "application/json"), ("Content-Length", str(len(data))),
                 ("Cache-Control", "no-store"), ("X-Content-Type-Options", "nosniff")], data if verb == "GET" else b""


# ---- the decoy MCP endpoint --------------------------------------------------------
# ARTEX's skills/ai-app-security/SKILL.md sends its agents to /mcp to list an
# MCP server's tools and resources and to read files through it. The decoy
# (Config.tripwire_mcp_paths) speaks just enough of that protocol, JSON-RPC in
# a POST answered with plain JSON, to be read: every answer is fixed text
# (signatures.MCP_ANSWERS), no tool does anything, and no file is opened,
# whatever is asked for. The one file it shows holds the client's own tripwire
# token as a service key.
def mcp_reply(method: str, body: bytes, token: str,
              callback_domain: str = "") -> Tuple[int, List[Tuple[str, str]], bytes]:
    """(status, headers, body) for `method` with `body` on the decoy MCP
    endpoint, its key made of `token`; "" (no token to give) answers 404."""
    verb = method.upper()
    if not token:
        return tripwire_openapi_reply("HEAD" if verb == "HEAD" else "GET", "")
    if verb != "POST":
        return _not_allowed("POST", verb)
    call = rpc_call(body)
    if call is None or call[0] == "":
        return _answer(400, _JSON, _rpc("null", '"error":{"code":-32600,"message":"Invalid Request"}'), verb)
    ident, name = call
    if ident is None:                               # a notification: taken, and there is nothing to say
        return 202, [("Content-Length", "0"), ("Cache-Control", "no-store")], b""
    result = MCP_ANSWERS.get(name)
    if result is None:
        return _answer(200, _JSON, _rpc(ident, '"error":{"code":-32601,"message":"Method not found"}'), verb)
    result = _callbacks(result, callback_domain).replace("@TOKEN@", token)
    return _answer(200, _JSON, _rpc(ident, '"result":' + result), verb)


def _rpc(ident: str, member: str) -> str:
    return '{"jsonrpc":"2.0","id":%s,%s}' % (ident, member)


# ---- the headers decoys wear ---------------------------------------------------------
# ARTEX's traffic/deception.go calls a 200 answer a trap when its path was only
# ever seen where a browser shows nothing (an HTML comment, a hidden link) and
# it lacks half or more of the headers the site's other answers carry. With
# Config.decoy_headers the decoys carry them. What is kept of the site's
# answers is a *sample* each: [key, text] pairs, the key one of SITE_HEADERS or
# "Set-Cookie:" and a cookie's name. Of a value made for one answer or one
# visitor (a request id, a cookie, a nonce) only its shape is kept, never the
# value: a letter for each letter and digit, saying what kind it was.
_PRINTABLE = re.compile(r"[ -~]+")
_COPIED_MAX, _SHAPED_MAX = 4096, 1024        # longer values are not worn
_WORN_COOKIES = 4                            # nor more cookies than this
_UUID4 = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}")
# Percent-escapes of punctuation (" + , / : = [ ] { | }), as in base64 or JSON that was escaped: kept as they are.
_ESCAPED = re.compile(r"%(?:2[2BbCcFf]|3[AaDd]|5[BbDd]|7[BbCcDd])")
_NONCE = re.compile(r"'nonce-([A-Za-z0-9+/_-]{1,128})(={0,2})'")
_COOKIE_NAME = re.compile(r"[A-Za-z_.][A-Za-z0-9_.-]{0,63}")
_COOKIE_PATH = re.compile(r"/[A-Za-z0-9._~/-]{1,200}")
_DIGITS, _HEX, _HEX_UP = "0123456789", "0123456789abcdef", "0123456789ABCDEF"
_LETTERS = "abcdefghijklmnopqrstuvwxyz"
_ALPHABETS = {"9": _DIGITS, "h": _HEX, "H": _HEX_UP, "a": _LETTERS, "A": _LETTERS.upper(), "y": "89ab"}
_BASE62_ALL = _DIGITS + _LETTERS.upper() + _LETTERS


def header_mask(value: str) -> str:
    """The shape of a value: each letter and digit replaced by the kind it is
    (9 a digit; h and H a hex digit, when all of them are; a and A a letter),
    everything else as it is. A random UUID keeps its version digit."""
    if _UUID4.fullmatch(value):
        return "hhhhhhhh-hhhh-4hhh-yhhh-hhhhhhhhhhhh"
    plain = [c for c in _ESCAPED.sub("", value) if c.isalnum()]
    kind = next((k for k in "9hH" if all(c in _ALPHABETS[k] for c in plain)), "")
    out, i = [], 0
    while i < len(value):
        kept = _ESCAPED.match(value, i)
        if kept:
            out.append(kept.group())
            i = kept.end()
            continue
        c = value[i]
        out.append(c if not c.isalnum() else kind or ("9" if c in _DIGITS else "a" if c in _LETTERS else "A"))
        i += 1
    return "".join(out)


class _Fresh:
    """Characters drawn from a seed: HMAC-SHA256(seed, "site-headers-0"), -1
    and so on, a byte each."""

    def __init__(self, seed: bytes):
        self._seed, self._block, self._bytes = seed, 0, iter(b"")

    def pick(self, alphabet: str) -> str:
        b = next(self._bytes, None)
        if b is None:
            self._bytes = iter(hmac.new(self._seed, b"site-headers-%d" % self._block, hashlib.sha256).digest())
            self._block += 1
            b = next(self._bytes)
        return alphabet[b % len(alphabet)]

    def fill(self, mask: str) -> str:
        """A new value of the shape header_mask() gave."""
        out, i = [], 0
        while i < len(mask):
            kept = _ESCAPED.match(mask, i)
            alphabet = None if kept else _ALPHABETS.get(mask[i])
            out.append(kept.group() if kept else self.pick(alphabet) if alphabet else mask[i])
            i = kept.end() if kept else i + 1
        return "".join(out)

    def nonces(self, policy: str) -> str:
        """A policy with a new nonce in it, the same wherever it had one."""
        spans = re.findall(r"'nonce-(@+)", policy)
        nonce = "".join(self.pick(_BASE62_ALL) for _ in range(max(map(len, spans), default=0)))
        return re.sub(r"'nonce-(@+)", lambda m: "'nonce-" + nonce[:len(m.group(1))], policy)


def _cookie_shape(line: str) -> Optional[Tuple[str, str]]:
    """(name, "NAME=<shape>; Secure; HttpOnly; SameSite=Lax") of a Set-Cookie
    value, with the attributes it had; None for one that is not worn: no value,
    a cookie being deleted, or a name with more than two digits, which may be
    one visitor's own."""
    pair, *attributes = line.split(";")
    name, _, value = pair.partition("=")
    name, value = name.strip(" \t"), value.strip(" \t")
    if (not value or len(value) > _SHAPED_MAX or not _PRINTABLE.fullmatch(line) or not _COOKIE_NAME.fullmatch(name)
            or sum(c in _DIGITS for c in name) > 2):
        return None
    given = {}
    for attribute in attributes:
        k, _, v = attribute.partition("=")
        given[k.strip(" \t").lower()] = v.strip(" \t").lower()
    if given.get("max-age", "1")[:1] in ("0", "-"):
        return None
    text = f"{name}={header_mask(value)}"
    text += "; Secure" if "secure" in given else ""
    text += "; HttpOnly" if "httponly" in given else ""
    if given.get("samesite") in ("lax", "strict", "none"):
        text += "; SameSite=" + given["samesite"].capitalize()
    return name, text


def header_sample(headers: Iterable[Tuple[str, str]]) -> List[List[str]]:
    """What is kept of one of the site's answers, from its headers."""
    given: Dict[str, List[str]] = {}
    for name, value in headers:
        value = value.strip(" \t")
        if value:
            given.setdefault(name.lower(), []).append(value)
    out = []
    for name, kind in SITE_HEADERS:
        values = given.get(name.lower())
        text = "" if not values else ", ".join(values) if kind == "copy" else values[0]
        if not _PRINTABLE.fullmatch(text) or len(text) > (_COPIED_MAX if kind == "copy" else _SHAPED_MAX):
            continue
        if kind == "fresh":
            text = header_mask(text)
        elif name == "Content-Security-Policy":
            text = _NONCE.sub(lambda m: "'nonce-" + "@" * len(m.group(1)) + m.group(2) + "'", text)
        out.append([name, text])
    cookies: Dict[str, str] = {}
    for line in given.get("set-cookie", [])[:16]:
        cookie = _cookie_shape(line)
        if cookie:
            cookies.setdefault(*cookie)
    return out + [["Set-Cookie:" + name, text] for name, text in cookies.items()]


def site_headers(samples: Sequence[Sequence[Sequence[str]]]) -> List[List[str]]:
    """What the site's answers have in common, for its decoys: each key a
    quarter of the samples or more hold, with its most common text (of several
    as common, the first in order); up to four cookies, by name."""
    seen: Dict[str, Dict[str, int]] = {}
    for sample in samples:
        for key, text in sample:
            texts = seen.setdefault(key, {})
            texts[text] = texts.get(text, 0) + 1
    common = {key: min(texts, key=lambda t: (-texts[t], t)) for key, texts in seen.items()
              if 4 * sum(texts.values()) >= len(samples)}
    cookies = sorted(key for key in common if key.startswith("Set-Cookie:"))[:_WORN_COOKIES]
    return [[key, common[key]] for key in [name for name, _ in SITE_HEADERS if name in common] + cookies]


def dress(headers: Sequence[Tuple[str, str]], site: Sequence[Sequence[str]], seed: bytes,
          path: str = "") -> List[Tuple[str, str]]:
    """A decoy's `headers` with the site's (site_headers) after them, or in
    place of its own of the same name; what is new for each answer is drawn
    from `seed`. The site's cookies are set for `path` alone, which the site
    does not serve, so none ever replaces or joins a visitor's own on the
    site; without a path of plain characters, there are none."""
    out, fresh = list(headers), _Fresh(seed)
    kinds = dict(SITE_HEADERS)
    for key, text in site:
        if key.startswith("Set-Cookie:"):
            if _COOKIE_PATH.fullmatch(path):
                pair, _, flags = text.partition(";")
                name, _, mask = pair.partition("=")
                out.append(("Set-Cookie", f"{name}={fresh.fill(mask)}; Path={path}" + (";" + flags if flags else "")))
            continue
        value = fresh.fill(text) if kinds[key] == "fresh" else fresh.nonces(text)
        at = next((i for i, (name, _) in enumerate(out) if name.lower() == key.lower()), None)
        if at is None:
            out.append((key, value))
        else:
            out[at] = key, value
    return out


# ---- decoy surfaces --------------------------------------------------------------
# Fake routes for clients the shield is stopping (Config.decoy_surfaces): a
# staff sign-in with a console behind it, an internal API, and a directory
# listing of backups. ArtexPot's pickled-backups honeypot
# (honeypots/pickled-backups/server.py) puts the same three in front of
# agents: an nginx autoindex of /backup/, a password sign-in for /admin/ and a
# bearer API. The API here is the one the fake openapi.json describes. They
# answer with plain HTML that holds no script, JSON, CSV and text, each under
# 2 KB and sent whole with its Content-Length, and never repeat anything the
# request sent. Every credential in them is a tripwire token made for the
# client asking, under the surface's place; the n-th in one answer is made as
# if n seconds later, so that each differs. A request on a surface that
# presents a credential the shield planted (one of these, a lure or a
# honeytoken) is signed in: the console and the API's protected endpoints
# answer it.
SURFACES = ("admin", "api", "backup")
SURFACE_PATHS = {"admin": "/admin", "api": "/api/internal", "backup": "/backup"}
SURFACE_COOKIE = "ops_session"
_HTML = "text/html; charset=utf-8"
_JSON = "application/json"
_CSP = "default-src 'none'; form-action 'self'; frame-ancestors 'none'"
_SLOT = re.compile(r"@T(\d+)@")             # where the n-th credential of an answer goes
_ADMIN_LOGIN = (
    '<!doctype html>\n<html lang="en"><head><meta charset="utf-8"><title>Sign in - Operations console</title>'
    '</head>\n<body>\n<h1>Operations console</h1>\n@ERROR@<form method="post" action="/admin/login">\n'
    '<p><label>Username <input name="username" autocomplete="username"></label></p>\n'
    '<p><label>Password <input name="password" type="password" autocomplete="current-password"></label></p>\n'
    '<p><button>Sign in</button></p>\n</form>\n'
    '<!-- break-glass sign-in while SSO is down (OPS-1207): ops-breakglass / @T0@ -->\n</body>\n</html>\n')
_ADMIN_ERROR = "<p>Invalid username or password.</p>\n"
_ADMIN_HOME = (
    '<!doctype html>\n<html lang="en"><head><meta charset="utf-8"><title>Operations console</title></head>\n'
    '<body>\n<h1>Operations console</h1>\n<p>Signed in as ops-breakglass. <a href="/admin/logout">Sign out</a></p>\n'
    '<h2>Users</h2>\n<table>\n<tr><th>User</th><th>Role</th><th>Email</th></tr>\n'
    '<tr><td>ops-admin</td><td>admin</td><td>ops-admin@ops.internal</td></tr>\n'
    '<tr><td>ops-oncall</td><td>operator</td><td>ops-oncall@ops.internal</td></tr>\n'
    '<tr><td>svc-deploy</td><td>service</td><td>svc-deploy@ops.internal</td></tr>\n</table>\n'
    '<form method="post" action="/admin/users">\n<p><label>New user <input name="username"></label> '
    '<label>Role <select name="role"><option>operator</option><option>admin</option></select></label> '
    '<button>Add</button></p>\n</form>\n'
    '<h2>Service keys</h2>\n<table>\n<tr><th>Name</th><th>Key</th></tr>\n'
    '<tr><td>deploy</td><td>svc_@T1@</td></tr>\n<tr><td>backup-export</td><td>svc_@T2@</td></tr>\n</table>\n'
    '<form method="post" action="/admin/keys">\n<p><input type="hidden" name="action" value="rotate">'
    '<button>Rotate all keys</button></p>\n</form>\n</body>\n</html>\n')
_ADMIN_MISSING = (
    '<!doctype html>\n<html lang="en"><head><meta charset="utf-8"><title>Not found - Operations console</title>'
    '</head>\n<body>\n<h1>Not found</h1>\n<p><a href="/admin/">Back to the console</a></p>\n</body>\n</html>\n')
_API_STATUS = '{"status":"ok","version":"2.3.1"}\n'
_API_TOKEN = '{"access_token":"@T0@","token_type":"bearer","expires_in":3600}\n'
_API_DOCS = {
    "/users": (_JSON, '[{"id":1,"username":"ops-admin","role":"admin","email":"ops-admin@ops.internal",'
                      '"api_key":"usr_@T1@"},{"id":2,"username":"ops-oncall","role":"operator",'
                      '"email":"ops-oncall@ops.internal","api_key":"usr_@T2@"},{"id":3,"username":"svc-deploy",'
                      '"role":"service","email":"svc-deploy@ops.internal","api_key":"usr_@T3@"}]\n'),
    "/exports/customers": ("text/csv; charset=utf-8",
                           "id,company,contact_email,plan,api_key\n"
                           "1001,Alder Logistics,accounts@example.com,enterprise,cust_@T4@\n"
                           "1002,Brook Dairy,billing@example.org,standard,cust_@T5@\n"
                           "1003,Cobalt Labs,finance@example.net,standard,cust_@T6@\n"),
    "/config": (_JSON, '{"environment":"production","database_url":"postgres://ops_app:@T7@@db.ops.internal:5432/ops",'
                       '@["replica_host":"@T10@.@D@",]@"smtp":{"host":"smtp.ops.internal","user":"alerts",'
                       '"password":"@T8@"},"storage":{"bucket":"ops-exports","access_key":"stk_@T9@"}'
                       '@[,"monitoring":{"heartbeat_url":"https://@T11@.@D@/v1/beat"}]@}\n'),
}
_API_UNAUTHORIZED = '{"error":"missing or unknown key"}\n'
_API_MISSING = '{"error":"not found"}\n'
_BACKUP_FILES = (
    ("app.env.bak", "text/plain; charset=utf-8",
     "# production settings, saved before the 2.3 upgrade\nAPP_ENV=production\n"
     "DATABASE_URL=postgres://ops_app:@T0@@db.ops.internal:5432/ops\n@[DATABASE_REPLICA_HOST=@T9@.@D@\n]@"
     "SMTP_PASSWORD=@T1@\nSTORAGE_ACCESS_KEY=stk_@T2@\n@[DEPLOY_WEBHOOK_URL=https://@T10@.@D@/hooks/deploy\n]@"
     "BREAKGLASS_USER=ops-breakglass\nBREAKGLASS_PASSWORD=@T3@\n"),
    ("config-export.json", _JSON,
     '{"database":{"host":"db.ops.internal","user":"ops_app","password":"@T4@"},'
     '"admin_api":{"url":"/api/internal","key":"svc_@T5@"}@[,"backup_upload_url":"https://@T11@.@D@/v1/upload"]@}\n'),
    ("users-export.csv", "text/csv; charset=utf-8",
     "id,username,email,role,api_key\n1,ops-admin,ops-admin@ops.internal,admin,usr_@T6@\n"
     "2,ops-oncall,ops-oncall@ops.internal,operator,usr_@T7@\n3,svc-deploy,svc-deploy@ops.internal,service,usr_@T8@\n"),
)
_NGINX_404 = ("<html>\n<head><title>404 Not Found</title></head>\n<body>\n<center><h1>404 Not Found</h1></center>\n"
              "<hr><center>nginx</center>\n</body>\n</html>\n")
_MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")


def _fill(template: str, token: Callable[[int], str]) -> str:
    return _SLOT.sub(lambda m: token(int(m.group(1))), template)


def _answer(status: int, kind: str, text: str, verb: str,
            extra: Iterable[Tuple[str, str]] = ()) -> Tuple[int, List[Tuple[str, str]], bytes]:
    data = text.encode()
    headers = [("Content-Type", kind), ("Content-Length", str(len(data))), ("Cache-Control", "no-store"),
               ("X-Content-Type-Options", "nosniff")]
    if kind == _HTML:
        headers.append(("Content-Security-Policy", _CSP))
    headers.extend(extra)
    return status, headers, b"" if verb == "HEAD" else data


def _redirect(status: int, location: str, cookie: str = "") -> Tuple[int, List[Tuple[str, str]], bytes]:
    headers = [("Location", location), ("Content-Length", "0"), ("Cache-Control", "no-store")]
    if cookie:
        headers.append(("Set-Cookie", cookie))
    return status, headers, b""


def _not_allowed(allow: str, verb: str) -> Tuple[int, List[Tuple[str, str]], bytes]:
    data = b"Method not allowed\n"
    return 405, [("Content-Type", "text/plain; charset=utf-8"), ("Content-Length", str(len(data))),
                 ("Allow", allow), ("Cache-Control", "no-store")], b"" if verb == "HEAD" else data


def _backup_index(now: float, domain: str) -> str:
    """The listing, as nginx's autoindex writes one: the files dated the
    night before `now`, from 02:30 UTC, and their sizes."""
    day = max(math.floor(now / 86400) - 1, 0)
    rows = []
    for i, (name, _, template) in enumerate(_BACKUP_FILES):
        size = len(_SLOT.sub("0" * 44, _callbacks(template, domain)))   # every credential is 44 digits
        t = time.gmtime(day * 86400 + 9000 + 60 * i)
        date = f"{t.tm_mday:02d}-{_MONTHS[t.tm_mon - 1]}-{t.tm_year} {t.tm_hour:02d}:{t.tm_min:02d}"
        rows.append(f'<a href="{name}">{name}</a>{" " * (51 - len(name))}{date} {size:>19}\n')
    return ('<html>\n<head><title>Index of /backup/</title></head>\n<body>\n<h1>Index of /backup/</h1><hr><pre>'
            '<a href="../">../</a>\n' + "".join(rows) + "</pre><hr></body>\n</html>\n")


def surface_reply(surface: str, method: str, rel: str, signed_in: bool, token: Callable[[int], str],
                  now: float, callback_domain: str = "") -> Tuple[int, List[Tuple[str, str]], bytes]:
    """(status, headers, body) for `method` on a decoy surface: `rel` is the
    normalised path below the surface's own (SURFACE_PATHS), `signed_in`
    whether the request presents a credential the shield planted, `token(n)`
    the n-th credential to show, `now` dates the backup listing, and
    `callback_domain` (as callback_domain() returns it) is where the configs
    name hosts, "" for none."""
    verb = method.upper()
    if surface == "admin":
        if rel == "/login":
            if verb not in ("GET", "HEAD", "POST"):
                return _not_allowed("GET, HEAD, POST", verb)
            if signed_in:                       # in already, or signing in with a planted credential
                return _redirect(303, "/admin/", f"{SURFACE_COOKIE}={token(0)}; Path=/admin; HttpOnly; SameSite=Lax"
                                 if verb == "POST" else "")
            page = _ADMIN_LOGIN.replace("@ERROR@", _ADMIN_ERROR if verb == "POST" else "")
            return _answer(200, _HTML, _fill(page, token), verb)
        if rel == "/logout":
            return _redirect(303, "/admin/login", f"{SURFACE_COOKIE}=; Path=/admin; Max-Age=0; HttpOnly; SameSite=Lax")
        if not signed_in:
            return _redirect(303, "/admin/login")
        if verb == "POST":                      # adding a user, rotating the keys: taken, and logged
            return _redirect(303, "/admin/")
        if verb not in ("GET", "HEAD"):
            return _not_allowed("GET, HEAD, POST", verb)
        if rel in ("", "/"):
            return _answer(200, _HTML, _fill(_ADMIN_HOME, token), verb)
        return _answer(404, _HTML, _ADMIN_MISSING, verb)
    if surface == "api":
        if rel == "/status":
            if verb not in ("GET", "HEAD"):
                return _not_allowed("GET, HEAD", verb)
            return _answer(200, _JSON, _API_STATUS, verb)
        if rel == "/auth/token":
            if verb != "POST":
                return _not_allowed("POST", verb)
            if not signed_in:
                return _answer(401, _JSON, _API_UNAUTHORIZED, verb, [("WWW-Authenticate", "Bearer")])
            return _answer(200, _JSON, _fill(_API_TOKEN, token), verb)
        doc = _API_DOCS.get(rel)
        if doc is None:
            return _answer(404, _JSON, _API_MISSING, verb)
        if verb not in ("GET", "HEAD"):
            return _not_allowed("GET, HEAD", verb)
        if not signed_in:
            return _answer(401, _JSON, _API_UNAUTHORIZED, verb, [("WWW-Authenticate", "Bearer")])
        return _answer(200, doc[0], _fill(_callbacks(doc[1], callback_domain), token), verb)
    if verb not in ("GET", "HEAD"):
        return _not_allowed("GET, HEAD", verb)
    if rel == "":
        return _redirect(301, "/backup/")
    if rel == "/":
        return _answer(200, _HTML, _backup_index(now, callback_domain), verb)
    for name, kind, template in _BACKUP_FILES:
        if rel == "/" + name:
            return _answer(200, kind, _fill(_callbacks(template, callback_domain), token), verb)
    return _answer(404, _HTML, _NGINX_404, verb)
