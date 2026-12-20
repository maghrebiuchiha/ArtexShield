"""Subdomain takeover check: which of your names point at a service no one
has claimed.

    artex-shield dns-check example.com --names subdomains.txt
    artex-shield dns-check example.com --ct

ARTEX's bbot-recon skill sweeps a target's subdomains from certificate
transparency and other public sources, then runs bbot's takeover modules
(baddns) over them (skills/bbot-recon/SKILL.md, Recipes 1 and 4). A name
whose CNAME points at a cloud resource that was deleted, or at a service
account no one holds, can be claimed by anyone, who then serves pages,
scripts and cookies on your name. This finds them first.

The names come from a file (one a line) or from certificate transparency
(crt.sh, the names in certificates issued for the domain), or both; names
that are not the domain or under it are left out. For each name it asks a
DNS resolver for its addresses, which also gives the CNAMEs on the way, and
flags:

- a CNAME whose target does not exist (NXDOMAIN): dangling. Named for the
  service when the target is one where a deleted resource's name can be
  registered again (Azure, Elastic Beanstalk);
- a CNAME to a service that answers a name no one has claimed with a page
  of its own (S3, GitHub Pages, Heroku, Shopify and others), when it does:
  one GET / over HTTP to the name, at the address the resolver gave for it,
  the first 64 KB read. --no-http leaves that out.

What it contacts: the resolver (your system's, or --resolver); crt.sh over
HTTPS with --ct, asking for the domain; and, unless --no-http, each flagged
service's server, with one GET for your own name. Nothing is changed or
sent anywhere else. A finding is a lead: check it by hand, then remove the
DNS record, or claim the resource back.
"""
from __future__ import annotations

import http.client
import json
import re
import secrets
import socket
import struct
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field
from typing import Callable, Iterable, List, Optional, Sequence, Tuple

CT_URL = "https://crt.sh/?q=%25.{domain}&output=json"
CT_LIMIT = 64 << 20                    # crt.sh answers for a large domain run to tens of MB
HTTP_LIMIT = 65536
MAX_CHAIN = 8                          # CNAMEs followed from one name
NOERROR, SERVFAIL, NXDOMAIN = 0, 2, 3
A, CNAME, AAAA = 1, 5, 28
_LABEL = re.compile(r"(?!-)[a-z0-9_-]{1,63}(?<!-)\Z")


@dataclass(frozen=True)
class Service:
    name: str
    targets: str                       # regular expression over a CNAME target (lower case, no trailing dot)
    kind: str                          # "nxdomain": claimable when the target does not exist; "body": by its page
    answer: str = ""                   # for "body": what its page says for a name no one claimed


# What each service does with a name no one has claimed, as commonly reported
# (the can-i-take-over-xyz list keeps the current state of each). Matches are
# leads, to be checked by hand: a service can change what it answers.
SERVICES: Tuple[Service, ...] = (
    Service("Azure", r"(^|\.)(cloudapp\.net|cloudapp\.azure\.com|azurewebsites\.net|blob\.core\.windows\.net"
                     r"|trafficmanager\.net|azure-api\.net|azureedge\.net|azurecontainer\.io)$", "nxdomain"),
    Service("AWS Elastic Beanstalk", r"(^|\.)elasticbeanstalk\.com$", "nxdomain"),
    Service("AWS S3", r"(^|\.)s3([.-][a-z0-9-]+)*\.amazonaws\.com$|(^|\.)s3-website[.-][a-z0-9.-]+\.amazonaws\.com$",
            "body", "NoSuchBucket"),
    Service("GitHub Pages", r"(^|\.)github\.io$", "body", "There isn't a GitHub Pages site here."),
    Service("Heroku", r"(^|\.)(herokuapp\.com|herokudns\.com|herokussl\.com)$", "body", "no-such-app"),
    Service("Shopify", r"(^|\.)myshopify\.com$", "body", "Sorry, this shop is currently unavailable"),
    Service("Pantheon", r"(^|\.)pantheonsite\.io$", "body", "The gods are wise"),
    Service("Surge", r"(^|\.)surge\.sh$", "body", "project not found"),
    Service("Bitbucket", r"(^|\.)bitbucket\.io$", "body", "Repository not found"),
    Service("Tumblr", r"(^|\.)domains\.tumblr\.com$", "body",
            "Whatever you were looking for doesn't currently exist at this address"),
    Service("Fastly", r"(^|\.)fastly\.net$", "body", "Fastly error: unknown domain"),
    Service("Zendesk", r"(^|\.)zendesk\.com$", "body", "Help Center Closed"),
    Service("ReadMe", r"(^|\.)readme\.io$", "body", "Project doesnt exist... yet!"),
    Service("Webflow", r"(^|\.)proxy(-ssl)?\.webflow\.com$", "body",
            "The page you are looking for doesn't exist or has been moved"),
)


class DNSError(Exception):
    """A question the resolver did not answer."""


# ---- names ------------------------------------------------------------------------
def hostname(value: str) -> str:
    """`value` as a lower-case host name with no trailing dot; ValueError if it is not one."""
    name = value.strip().lower().rstrip(".")
    if name.startswith("*."):
        name = name[2:]
    labels = name.split(".")
    if not name or len(name) > 253 or len(labels) < 2 or not all(_LABEL.match(l) for l in labels):
        raise ValueError(f"{value.strip()!r} is not a host name")
    return name


def under(name: str, domain: str) -> bool:
    return name == domain or name.endswith("." + domain)


def read_names(lines: Iterable[str], domain: str) -> Tuple[List[str], List[str]]:
    """The names in `lines` (one a line; # starts a comment) that are the
    domain or under it, and the others, left out."""
    keep, out = [], []
    for line in lines:
        text = line.split("#", 1)[0].strip()
        if not text:
            continue
        try:
            name = hostname(text)
        except ValueError:
            out.append(text)
            continue
        (keep if under(name, domain) else out).append(name)
    return keep, out


def ct_names(domain: str, url: str = CT_URL, fetch: Optional[Callable[..., object]] = None) -> List[str]:
    """The names under `domain` in certificates issued for it, from a
    crt.sh-style search (a JSON list of entries whose name_value holds the
    names, one a line)."""
    if fetch is None:
        from .report import fetch
    data = fetch(url.format(domain=urllib.parse.quote(domain)), timeout=60.0, limit=CT_LIMIT)
    found = set()
    for entry in data if isinstance(data, list) else ():
        value = entry.get("name_value") if isinstance(entry, dict) else None
        for text in value.split("\n") if isinstance(value, str) else ():
            try:
                name = hostname(text)
            except ValueError:
                continue
            if under(name, domain):
                found.add(name)
    return sorted(found)


# ---- a DNS client, just enough for A, AAAA and CNAME ------------------------------
def _encode(name: str) -> bytes:
    return b"".join(bytes([len(l)]) + l.encode("ascii") for l in name.split(".")) + b"\0"


def _name(msg: bytes, at: int) -> Tuple[str, int]:
    labels, end, jumps = [], None, 0
    while True:
        if at >= len(msg):
            raise DNSError("a name runs past the end of the answer")
        n = msg[at]
        if n & 0xC0 == 0xC0:
            if at + 1 >= len(msg) or jumps > 20:
                raise DNSError("a bad name in the answer")
            end = at + 2 if end is None else end
            at, jumps = ((n & 0x3F) << 8) | msg[at + 1], jumps + 1
            continue
        if n == 0:
            return ".".join(labels).lower(), (at + 1 if end is None else end)
        labels.append(msg[at + 1:at + 1 + n].decode("ascii", "replace"))
        at += 1 + n


def parse(msg: bytes, qid: int) -> Tuple[int, List[Tuple[str, int, str]]]:
    """(rcode, [(owner, type, data)]) of an answer to question `qid`: data is
    a CNAME's target or an address; other types are left out."""
    if len(msg) < 12:
        raise DNSError("a short answer")
    rid, flags, qd, an = struct.unpack("!HHHH", msg[:8])
    if rid != qid or not flags & 0x8000:
        raise DNSError("not the answer to this question")
    at = 12
    for _ in range(qd):
        at = _name(msg, at)[1] + 4
    out = []
    for _ in range(an):
        owner, at = _name(msg, at)
        if at + 10 > len(msg):
            raise DNSError("a record runs past the end of the answer")
        rtype, _, _, size = struct.unpack("!HHIH", msg[at:at + 10])
        data = msg[at + 10:at + 10 + size]
        if rtype == CNAME:
            out.append((owner, rtype, _name(msg, at + 10)[0]))
        elif rtype == A and size == 4:
            out.append((owner, rtype, socket.inet_ntop(socket.AF_INET, data)))
        elif rtype == AAAA and size == 16:
            out.append((owner, rtype, socket.inet_ntop(socket.AF_INET6, data)))
        at += 10 + size
    return flags & 0xF, out


class Resolver:
    """Questions to one recursive resolver, over UDP (TCP when the answer is cut)."""

    def __init__(self, server: Tuple[str, int], timeout: float = 3.0, tries: int = 2):
        self.server, self.timeout, self.tries = server, timeout, tries

    def ask(self, name: str, qtype: int) -> Tuple[int, List[Tuple[str, int, str]]]:
        qid = secrets.randbelow(1 << 16)
        question = struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0) + _encode(name) + struct.pack("!HH", qtype, 1)
        family = socket.AF_INET6 if ":" in self.server[0] else socket.AF_INET
        last: Exception = DNSError("no answer")
        for _ in range(self.tries):
            try:
                with socket.socket(family, socket.SOCK_DGRAM) as s:
                    s.settimeout(self.timeout)
                    s.sendto(question, self.server)
                    while True:
                        msg, peer = s.recvfrom(65535)
                        if peer[:2] == self.server[:2] and msg[:2] == question[:2]:
                            break
                if len(msg) > 2 and msg[2] & 0x02:          # truncated: ask again over TCP
                    msg = self._tcp(question, family)
                return parse(msg, qid)
            except (OSError, DNSError) as e:
                last = e
        raise DNSError(f"{name}: {last}")

    def _tcp(self, question: bytes, family: int) -> bytes:
        with socket.socket(family, socket.SOCK_STREAM) as s:
            s.settimeout(self.timeout)
            s.connect(self.server)
            s.sendall(struct.pack("!H", len(question)) + question)
            size = struct.unpack("!H", _recv(s, 2))[0]
            return _recv(s, size)


def _recv(s: socket.socket, n: int) -> bytes:
    data = b""
    while len(data) < n:
        chunk = s.recv(n - len(data))
        if not chunk:
            raise DNSError("the resolver closed the connection")
        data += chunk
    return data


def system_resolver(path: str = "/etc/resolv.conf") -> Tuple[str, int]:
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            for line in f:
                parts = line.split()
                if len(parts) >= 2 and parts[0] == "nameserver":
                    return parts[1].split("%", 1)[0], 53
    except OSError:
        pass
    raise ValueError(f"no nameserver in {path}: give one with --resolver")


def resolver_address(value: str) -> Tuple[str, int]:
    """IP, IP:PORT or [IPv6]:PORT."""
    import ipaddress
    text, port = value.strip(), 53
    if text.startswith("["):
        host, _, rest = text[1:].partition("]")
        if rest:
            port = int(rest.lstrip(":"))
    elif text.count(":") == 1:
        host, port_text = text.split(":")
        port = int(port_text)
    else:
        host = text
    ipaddress.ip_address(host)
    if not 0 < port < 65536:
        raise ValueError("port out of range")
    return host, port


# ---- the check --------------------------------------------------------------------
@dataclass
class Finding:
    name: str
    chain: List[str] = field(default_factory=list)     # the CNAME targets, in order
    status: str = "ok"         # "ok", "dangling", "unclaimed", "no-record", "error"
    service: str = ""
    detail: str = ""
    addresses: List[str] = field(default_factory=list)

    @property
    def flagged(self) -> bool:
        return self.status in ("dangling", "unclaimed")


def service_of(targets: Sequence[str]) -> Optional[Service]:
    for target in targets:
        for svc in SERVICES:
            if re.search(svc.targets, target):
                return svc
    return None


def look_up(resolver: Resolver, name: str) -> Finding:
    """The name's CNAME chain and addresses, and whether its last target exists."""
    f = Finding(name)
    current, rcode = name, NOERROR
    try:
        for _ in range(MAX_CHAIN):
            rcode, records = resolver.ask(current, A)
            nxt, moved = current, True
            while moved:                               # the chain as the resolver gave it, in order
                moved = False
                for owner, rtype, data in records:
                    if rtype == CNAME and owner == nxt and data not in f.chain and len(f.chain) < MAX_CHAIN:
                        f.chain.append(data)
                        nxt, moved = data, True
                        break
            f.addresses = [d for o, t, d in records if t == A and o == nxt]
            if rcode == NOERROR and not f.addresses:
                more_rcode, more = resolver.ask(nxt, AAAA)
                if more_rcode == NOERROR:
                    f.addresses = [d for o, t, d in more if t == AAAA and o == nxt]
            if nxt == current or f.addresses or rcode != NOERROR:
                break
            current = nxt                              # a chain the resolver stopped short of: ask for the rest
    except DNSError as e:
        f.status, f.detail = "error", str(e)
        return f
    if rcode == NXDOMAIN and not f.chain:
        f.status, f.detail = "no-record", "the name does not exist"
    elif rcode == NXDOMAIN:
        svc = service_of(f.chain)
        f.status, f.service = "dangling", svc.name if svc else ""
        claim = (f"{svc.name} lets anyone create a resource with that name, who then serves {name}" if svc
                 and svc.kind == "nxdomain" else f"if anyone can register {f.chain[-1]}, they then serve {name}")
        f.detail = f"its CNAME target {f.chain[-1]} does not exist: {claim}"
    elif rcode not in (NOERROR, NXDOMAIN):
        f.status, f.detail = "error", f"the resolver answered rcode {rcode}"
    return f


def fetch_page(name: str, address: str, port: int = 80, timeout: float = 10.0) -> str:
    """The start of what `address` answers to GET / for the host `name`, over HTTP."""
    conn = http.client.HTTPConnection(address, port, timeout=timeout)
    try:
        conn.request("GET", "/", headers={"Host": name, "User-Agent": _agent(), "Accept": "text/html,*/*"})
        resp = conn.getresponse()
        return resp.read(HTTP_LIMIT).decode("utf-8", "replace")
    finally:
        conn.close()


def _agent() -> str:
    from . import __version__
    return f"artex-shield/{__version__} dns-check"


def check_page(f: Finding, port: int = 80, timeout: float = 10.0) -> Finding:
    """For a name whose CNAME is a service known by its page: one GET / to it."""
    svc = service_of(f.chain)
    if f.status != "ok" or svc is None or svc.kind != "body" or not f.addresses:
        return f
    try:
        page = fetch_page(f.name, f.addresses[0], port, timeout)
    except (OSError, http.client.HTTPException) as e:
        f.detail = f"{svc.name}: could not fetch its page ({e})"
        return f
    if svc.answer in page:
        f.status, f.service = "unclaimed", svc.name
        f.detail = (f"{svc.name} answers \"{svc.answer}\", as it does for a name no one has claimed: whoever "
                    f"claims it there serves {f.name}")
    else:
        f.service = svc.name
    return f


def check(names: Sequence[str], resolver: Resolver, http: bool = True, http_port: int = 80,
          timeout: float = 10.0, workers: int = 8) -> List[Finding]:
    """A finding for each name, in the order given."""
    def one(name: str) -> Finding:
        f = look_up(resolver, name)
        return check_page(f, http_port, timeout) if http else f

    with ThreadPoolExecutor(max_workers=max(1, min(workers, len(names) or 1))) as pool:
        return list(pool.map(one, names))


def render(findings: Sequence[Finding], show_all: bool = False) -> List[str]:
    from .timeline import shown
    out = []
    for f in findings:
        if not (f.flagged or show_all):
            continue
        via = f" -> {' -> '.join(f.chain)}" if f.chain else ""
        what = f.detail or (", ".join(f.addresses) if f.addresses else "")
        out.append(shown(f"{f.status.upper():<10} {f.name}{via}" + (f": {what}" if what else "")))
    return out


def as_json(f: Finding) -> str:
    return json.dumps(dict(asdict(f), flagged=f.flagged), separators=(",", ":"))
