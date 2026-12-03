"""Decoy kit: canary paths and credential honeytokens, planted where only a
harvester, a crawler or someone reading your source looks."""
from __future__ import annotations

import hashlib
import hmac
import json
import re
import string
from dataclasses import dataclass
from typing import Dict, Iterable, Iterator, List, Mapping, Tuple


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
