"""Abuse-report drafts: who answers for a campaign's addresses, and a report
to each, for the site owner to read and send.

    artex-shield report c-203.0.113.35 --log shield.log --out reports/

For each address it asks RDAP (the registries' WHOIS, over HTTPS) for the
network it is in and that network's abuse contact: first the IANA bootstrap
files, which say which registry holds each block of addresses
(https://data.iana.org/rdap/ipv4.json and ipv6.json), then that registry. It
asks registries only, never the addresses themselves, and tells them nothing
but the address looked up. A registry may send it to another (a block moved
between registries); it follows https only, at most 5 times, and never to a
host written as an address. Answers are read as data, capped at 1 MB.

Then it writes, into a new folder, one draft a contact: the addresses that
contact answers for, what each did and when (from the log), and <...> blanks
for what only the site knows; one file for the addresses with no contact
found; and index.txt. It sends nothing. The site owner reads the drafts,
fills them in and sends them, or does not.
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import ssl
import textwrap
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Callable, Dict, Iterable, List, Optional, Sequence, Tuple, Union

from .evidence import Scan
from .timeline import Campaign, _iso, render_history, shown

BOOTSTRAP = "https://data.iana.org/rdap/"      # holds ipv4.json and ipv6.json (RFC 9224)
MAX_BYTES = 1 << 20
TIMEOUT = 15.0
MAX_REDIRECTS = 5
HISTORY_LINES = 30                             # of one address's history, in a draft
_REDIRECTS = (301, 302, 303, 307, 308)
_EMAIL = re.compile(r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
                    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+\Z")
_Net = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]


class RDAPError(Exception):
    """A lookup that gave no answer to use."""


def _agent() -> str:
    from . import __version__
    return f"artex-shield/{__version__}"


def _clean(value: object, limit: int = 200) -> str:
    """A registry's text, as one printable line."""
    if not isinstance(value, str):
        return ""
    text = "".join(ch if ch.isprintable() else " " for ch in value)
    return " ".join(text.split())[:limit]


def _loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def allowed(url: str) -> bool:
    """Whether the lookup may fetch `url`: https to a host name, or http to
    this machine (a test registry)."""
    try:
        parts = urllib.parse.urlsplit(url)
        host = parts.hostname or ""
    except ValueError:
        return False
    if not host or parts.username or parts.password:
        return False
    if _loopback(host):
        return parts.scheme in ("http", "https")
    try:
        ipaddress.ip_address(host)
        return False                            # registries have names; an address could be anyone's
    except ValueError:
        pass
    return parts.scheme == "https"


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D102 - each redirect is checked by fetch()
        return None


def fetch(url: str, timeout: float = TIMEOUT, limit: int = MAX_BYTES) -> object:
    """The JSON at `url`, following redirects the same way."""
    for _ in range(MAX_REDIRECTS + 1):
        if not allowed(url):
            raise RDAPError(f"refused {_clean(url)}: only https to a registry's name")
        local = _loopback(urllib.parse.urlsplit(url).hostname or "")
        opener = urllib.request.build_opener(
            _NoRedirect, urllib.request.ProxyHandler({} if local else None),
            urllib.request.HTTPSHandler(context=ssl.create_default_context()))
        req = urllib.request.Request(url, headers={"Accept": "application/rdap+json, application/json;q=0.8",
                                                   "User-Agent": _agent()})
        try:
            with opener.open(req, timeout=timeout) as resp:
                body = _read(resp, timeout, limit)
        except urllib.error.HTTPError as e:
            location = e.headers.get("Location") if e.code in _REDIRECTS else None
            e.close()
            if not location:
                raise RDAPError(f"{_clean(url)}: HTTP {e.code}")
            url = urllib.parse.urljoin(url, location)
            continue
        except (OSError, ValueError) as e:
            raise RDAPError(f"{_clean(url)}: {_clean(str(e))}")
        try:
            return json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            raise RDAPError(f"{_clean(url)}: the answer is not JSON")
    raise RDAPError(f"more than {MAX_REDIRECTS} redirects")


def _read(resp, timeout: float, limit: int) -> bytes:
    deadline = time.monotonic() + 2 * timeout
    chunks, size = [], 0
    while True:
        chunk = resp.read(65536)
        if not chunk:
            return b"".join(chunks)
        size += len(chunk)
        if size > limit:
            raise RDAPError(f"the answer is over {limit} bytes")
        if time.monotonic() > deadline:
            raise RDAPError("the answer is too slow")
        chunks.append(chunk)


# ---- reading RDAP -----------------------------------------------------------------
def services(bootstrap: object) -> List[Tuple[_Net, str]]:
    """The (block, registry base URL) pairs of an IANA bootstrap file."""
    out = []
    entries = bootstrap.get("services") if isinstance(bootstrap, dict) else None
    for entry in entries if isinstance(entries, list) else ():
        if not (isinstance(entry, list) and len(entry) >= 2 and isinstance(entry[0], list)
                and isinstance(entry[1], list)):
            continue
        urls = [u for u in entry[1] if isinstance(u, str) and allowed(u)]
        urls.sort(key=lambda u: not u.startswith("https:"))
        if not urls:
            continue
        for block in entry[0]:
            try:
                out.append((ipaddress.ip_network(block, strict=False), urls[0]))
            except (TypeError, ValueError):
                continue
    return out


def registry_for(addr: Union[ipaddress.IPv4Address, ipaddress.IPv6Address],
                 table: Sequence[Tuple[_Net, str]]) -> Optional[str]:
    """The registry of the longest block in `table` holding `addr`."""
    best: Optional[Tuple[int, str]] = None
    for net, url in table:
        if net.version == addr.version and addr in net and (best is None or net.prefixlen > best[0]):
            best = (net.prefixlen, url)
    return best[1] if best else None


def abuse_emails(rdap: object, depth: int = 5) -> List[str]:
    """The abuse contacts' email addresses in an RDAP answer: entities with
    the role "abuse", however deeply they are nested (up to `depth`)."""
    found: List[str] = []

    def walk(node: object, level: int) -> None:
        if level > depth or not isinstance(node, dict):
            return
        entities = node.get("entities")
        for entity in entities if isinstance(entities, list) else ():
            if not isinstance(entity, dict):
                continue
            roles = entity.get("roles")
            if isinstance(roles, list) and "abuse" in roles:
                for email in _vcard_emails(entity.get("vcardArray")):
                    if email not in found:
                        found.append(email)
            walk(entity, level + 1)

    walk(rdap, 0)
    return found


def _vcard_emails(vcard: object) -> List[str]:
    out = []
    if isinstance(vcard, list) and len(vcard) == 2 and isinstance(vcard[1], list):
        for prop in vcard[1]:
            if isinstance(prop, list) and len(prop) >= 4 and prop[0] == "email" and isinstance(prop[3], str):
                email = prop[3].strip()
                if email.lower().startswith("mailto:"):
                    email = email[7:]
                if len(email) <= 254 and _EMAIL.match(email):
                    out.append(email.lower())
    return out


def _range(rdap: dict) -> Optional[List[_Net]]:
    try:
        start = ipaddress.ip_address(rdap["startAddress"])
        end = ipaddress.ip_address(rdap["endAddress"])
        return list(ipaddress.summarize_address_range(start, end))
    except (KeyError, TypeError, ValueError):
        return None


@dataclass
class Network:
    """What RDAP says about the network an address is in."""
    registry: str
    url: str
    handle: str = ""
    name: str = ""
    range: str = ""
    country: str = ""
    emails: List[str] = field(default_factory=list)
    nets: List[_Net] = field(default_factory=list)

    def describe(self) -> str:
        parts = [p for p in (self.name, self.handle) if p]
        return " ".join(parts[:1] + [f"({p})" for p in parts[1:]]) + (f", {self.range}" if self.range else "")


def network(rdap: object, registry: str, url: str) -> Network:
    if not isinstance(rdap, dict):
        raise RDAPError(f"{_clean(url)}: the answer is not an RDAP object")
    nets = _range(rdap) or []
    span = f"{rdap.get('startAddress')} - {rdap.get('endAddress')}" if nets else ""
    return Network(registry, url, _clean(rdap.get("handle"), 100), _clean(rdap.get("name"), 100), _clean(span, 100),
                   _clean(rdap.get("country"), 8), abuse_emails(rdap), nets)


class Lookup:
    """RDAP lookups for one run: the bootstrap files fetched once, each
    network's answer kept for the other addresses in it."""

    def __init__(self, bootstrap: str = BOOTSTRAP, delay: float = 1.0,
                 fetcher: Callable[[str], object] = fetch, sleep: Callable[[float], None] = time.sleep):
        self.bootstrap = bootstrap if bootstrap.endswith("/") else bootstrap + "/"
        self.delay, self.fetcher, self.sleep = delay, fetcher, sleep
        self._tables: Dict[int, List[Tuple[_Net, str]]] = {}
        self._known: List[Network] = []
        self._asked = False

    def _get(self, url: str) -> object:
        if self._asked and self.delay > 0:
            self.sleep(self.delay)              # one question at a time, spaced out
        self._asked = True
        return self.fetcher(url)

    def _table(self, version: int) -> List[Tuple[_Net, str]]:
        if version not in self._tables:
            self._tables[version] = services(self._get(f"{self.bootstrap}ipv{version}.json"))
        return self._tables[version]

    def __call__(self, member: str) -> Network:
        """The network of the client `member` (an address, or a network such as
        an IPv6 /64, looked up by its first address)."""
        addr = ipaddress.ip_network(member, strict=False).network_address
        for known in self._known:
            if any(addr in net for net in known.nets):
                return known
        base = registry_for(addr, self._table(addr.version))
        if base is None:
            raise RDAPError(f"no registry in the bootstrap file holds {addr}")
        url = f"{base if base.endswith('/') else base + '/'}ip/{addr}"
        found = network(self._get(url), urllib.parse.urlsplit(base).hostname or base, url)
        if any(addr in net for net in found.nets):
            self._known.append(found)
        return found


# ---- drafts ----------------------------------------------------------------------
def _others(text: str, others: Iterable[str]) -> str:
    """`text` with the addresses in `others` (the campaign's addresses on other
    networks) written as "another address": a provider is told only of its own."""
    for other in others:
        text = re.sub(r"(?<![0-9A-Za-z.:-])" + re.escape(shown(other)) + r"(?![0-9A-Za-z.:/])", "another address", text)
    return text


def history(s: Scan, member: str, others: Sequence[str], limit: int = HISTORY_LINES) -> List[str]:
    lines = [_others(line, others) for line in render_history(s.log, member, "  ")]
    if len(lines) > limit:
        lines = lines[:limit] + [f"  ... {len(lines) - limit} more line(s): see the evidence bundle"]
    return lines


@dataclass
class Draft:
    name: str
    text: str
    members: List[str]
    emails: List[str]


def drafts(s: Scan, c: Campaign, found: Dict[str, Union[Network, str]], now: float, intact: Optional[bool],
           version: str = "", anchored: bool = False) -> List[Draft]:
    """One draft a contact; the addresses with none in "no-contact.txt".
    `found` maps each member to its Network, or to why there is none."""
    groups: Dict[Tuple[str, ...], List[str]] = {}
    for member in c.members:
        net = found.get(member)
        key = tuple(net.emails) if isinstance(net, Network) and net.emails else ()
        groups.setdefault(key, []).append(member)
    out = []
    for n, (emails, members) in enumerate(sorted(groups.items(), key=lambda g: (not g[0], g[0])), 1):
        if emails:
            domain = re.sub(r"[^a-z0-9.-]", "_", emails[0].rsplit("@", 1)[1])[:60]
            name = f"report-{n:02d}-{domain}.txt"
        else:
            name = "no-contact.txt"
        others = [m for m in c.members if m not in members]
        out.append(Draft(name, _draft(s, c, members, others, list(emails), found, now, intact, version, anchored),
                         members, list(emails)))
    return out


def _wrap(text: str, prefix: str = "") -> List[str]:
    """`text` in lines of at most 76 characters, a <...> blank kept on one."""
    held = re.sub(r"<[^<>]*>", lambda m: m.group(0).replace(" ", "\0"), text)
    return [line.replace("\0", " ") for line in
            textwrap.wrap(held, 76, initial_indent=prefix, subsequent_indent=prefix, break_on_hyphens=False)]


def _draft(s: Scan, c: Campaign, members: List[str], others: List[str], emails: List[str],
           found: Dict[str, Union[Network, str]], now: float, intact: Optional[bool], version: str,
           anchored: bool = False) -> str:
    times = [entry.at for m in members for entry in s.log.history(m)] or [c.start]
    start, end = _iso(min(times)), _iso(max(times))
    some = f"{len(members)} address{'es' if len(members) > 1 else ''}"
    these = "these addresses" if len(members) > 1 else "this address"
    note = (f"A draft abuse report, written by {'artex-shield ' + version if version else 'artex-shield'} at "
            f"{_iso(now)}. NOTHING WAS SENT. Read it, check it against your own logs, fill in or delete every "
            f"<...>, take out these # lines, and send it yourself if you decide to. Its readers see only what "
            f"you send.")
    if not emails:
        note += (f" No abuse contact was found for {these} (see why below): look the network up yourself, in its "
                 f"registry's RDAP or WHOIS, before you send this to anyone.")
    if intact is False:
        note += (" WARNING: the hash chain of the log these events come from is NOT intact (artex-shield "
                 "verify-log): find out why before you rely on them.")
    lines = _wrap(note, "# ") + [
        "",
        "To: " + (", ".join(emails) if emails else "<the network's abuse contact>"),
        f"Subject: Automated attack traffic from {some} on your network, {start[:10]} to {end[:10]} (UTC)",
        "",
        "Hello,",
        ""]
    lines += _wrap(f"Between {start} and {end} (UTC), {these} on a network you are the abuse contact for ran an "
                   f"automated penetration-testing tool (ARTEX-style scanning and attacks) against <your site, for "
                   f"example www.example.com>. We did not ask for or authorize this testing. <Check that this is "
                   f"true before you send it.>")
    lines.append("")
    for m in members:
        net = found.get(m)
        if isinstance(net, Network):
            lines.append(f"  {shown(m)}  {net.describe()}".rstrip())
        else:
            lines.append(f"  {shown(m)}" + (f"  (no contact found: {shown(net)})" if net else ""))
    if others:
        lines.append("")
        lines += _wrap(f"{'They' if len(members) > 1 else 'It'} acted together with {len(others)} other "
                       f"address{'es' if len(others) > 1 else ''} on other networks, written below as "
                       f"\"another address\".")
    lines += ["", "What each address did, from our logs (times are UTC):"]
    for m in members:
        lines += ["", shown(m)] + history(s, m, others)
    nets = [found.get(m) for m in members]
    lookups = sorted({f"{n.registry} ({n.url.rsplit('/ip/', 1)[0]}/)" for n in nets if isinstance(n, Network)})
    close = ""
    if lookups and emails:
        close = f"We found you as the abuse contact through RDAP at {', '.join(lookups)}, on {_iso(now)[:10]}. "
    # Only a chain checked against hashes kept apart from the log says these lines are the shield's: without
    # them, anyone who can write to the log can add a chain of their own that checks out.
    close += ("Our log is hash-chained, and these events check out against hashes we keep apart from it. "
              if intact and anchored else "")
    close += "We can send the log lines themselves on request."
    lines += [""] + _wrap(close) + [
        "<Anything else they should know: what it cost you, other reports you have made.>",
        "",
        "Please look into this traffic and stop it.",
        "",
        "<Your name>",
        "<Your organisation, and how to reach you>",
        ""]
    return "\n".join(lines)


def index(c: Campaign, found: Dict[str, Union[Network, str]], made: List[Draft], now: float) -> str:
    lines = [f"artex-shield report: {'campaign' if len(c.members) > 1 else 'client'} {shown(c.id)}, {_iso(now)}",
             "Nothing was sent. Each draft below is for you to read, finish and send, or not.", ""]
    for d in made:
        lines.append(f"{d.name}: " + (", ".join(d.emails) if d.emails else "no contact found"))
        for m in d.members:
            net = found.get(m)
            if isinstance(net, Network):
                lines.append(f"  {shown(m)}  {net.describe()}  {shown(net.url)}".rstrip())
            else:
                lines.append(f"  {shown(m)}  {shown(net or 'not looked up (--no-lookup)')}")
    return "\n".join(lines) + "\n"


def write(out: str, files: Dict[str, str]) -> None:
    """Write `files` into the folder `out` (made if it is not there), never
    over a file that is there."""
    os.makedirs(out, exist_ok=True)
    there = [name for name in files if os.path.exists(os.path.join(out, name))]
    if there:
        raise FileExistsError(f"{os.path.join(out, there[0])} is there already: give a new --out folder")
    for name, text in files.items():
        with open(os.path.join(out, name), "x", encoding="utf-8", errors="replace") as f:
            f.write(text)
