"""Address, path and decoding helpers."""
from __future__ import annotations

import functools
import ipaddress
import json
import os
import re
import secrets
import urllib.parse
from contextlib import contextmanager
from datetime import datetime
from typing import Dict, Iterable, List, Optional

def _ts(dt: datetime) -> float:
    return dt.timestamp()


def _nets(cidrs: Iterable[str]):
    return [ipaddress.ip_network(c, strict=False) for c in cidrs]


def _valid_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _usable_ip(value: str) -> bool:
    """An address that can stand for one client: parseable and not 0.0.0.0 / ::."""
    try:
        addr = ipaddress.ip_address(value)
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    return not addr.is_unspecified


def _hop_ip(hop: str) -> Optional[str]:
    """The address in one X-Forwarded-For entry, or None. Some proxies append
    the source port: `203.0.113.7:44321`, `[2001:db8::7]:443`."""
    h = hop.strip().strip('"')
    if h.startswith("["):
        end = h.find("]")
        if end > 0:
            h = h[1:end]
    elif h.count(":") == 1:
        h = h.split(":", 1)[0]
    return h if _valid_ip(h) else None


def _in_nets(ip: str, nets) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    return any(addr.version == n.version and addr in n for n in nets)


def _key_in_nets(key: str, nets) -> bool:
    """Whether track key `key` is in `nets`: an IPv4 address that is, or an
    IPv6 /64 that holds any address that is."""
    if "/" not in key:
        return _in_nets(key, nets)
    net = ipaddress.ip_network(key)
    return any(n.version == 6 and n.overlaps(net) for n in nets)


def _is_network(value) -> bool:
    try:
        ipaddress.ip_network(value)
        return isinstance(value, str)
    except ValueError:
        return False


def _wider(key: str) -> Optional[str]:
    """The next wider IPv6 prefix a block can grow to: /64 -> /56 -> /48.
    None for IPv4 and for anything already that wide."""
    if ":" not in key:
        return None
    net = ipaddress.ip_network(key)
    step = {64: 56, 56: 48}.get(net.prefixlen)
    return str(net.supernet(new_prefix=step)) if step else None


@functools.lru_cache(maxsize=4096)     # asked on every request and every answer; parsing IPv6 takes ~14 µs
def _track_key(ip: str) -> str:
    """IPv4 by address; IPv6 by /64, since one host owns the whole prefix."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return "invalid"
    if isinstance(addr, ipaddress.IPv6Address):
        if addr.ipv4_mapped:
            return str(addr.ipv4_mapped)
        return str(ipaddress.ip_network(f"{addr}/64", strict=False))
    return str(addr)


def _norm_path(path: str) -> str:
    p = urllib.parse.unquote(path or "/")
    p = re.sub(r"/{2,}", "/", p)
    return p if p.startswith("/") else "/" + p


def _prefixes(entries: Iterable[str], field: str) -> List[str]:
    """Validate a list of path prefixes and drop trailing slashes. An entry
    must name something below the root: "" or "/" would cover every request."""
    if isinstance(entries, str):
        raise ValueError(f"{field} must be a list of paths, not one string")
    out = []
    for entry in entries:
        if not isinstance(entry, str) or not entry.startswith("/") or not entry.strip("/"):
            raise ValueError(f"{field}: {entry!r} must start with '/' and name a path below it")
        out.append(re.sub(r"/{2,}", "/", entry).rstrip("/"))
    return out


_HOST_NAME = re.compile(r"[a-z0-9-]+(?:\.[a-z0-9-]+)*")
_ASCII_LOWER = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")


def _hosts(entries: Iterable[str], field: str) -> List[str]:
    """Validate a list of host names: letters, digits, hyphens and dots, as
    in s3.example.com. Returned in lower case, without a trailing dot."""
    if isinstance(entries, str):
        raise ValueError(f"{field} must be a list of host names, not one string")
    out = []
    for entry in entries:
        name = entry.translate(_ASCII_LOWER).rstrip(".") if isinstance(entry, str) else ""
        if len(name) > 253 or not _HOST_NAME.fullmatch(name):
            raise ValueError(f"{field}: {entry!r} must be a host name, such as s3.example.com")
        out.append(name)
    return out


def _host_under(host: str, names: List[str]) -> bool:
    """True when the name a Host header holds is one of `names` or lies below
    one: "s3.example.com" covers "bucket.s3.example.com". Its port and a
    trailing dot are left out, and letters compared in ASCII lower case."""
    if not names:
        return False
    name = host.strip(" \t").split(":", 1)[0].rstrip(".").translate(_ASCII_LOWER)
    return any(name == n or name.endswith("." + n) for n in names)


def _climbs(segment: str) -> bool:
    """Is this path segment a step up, as some server reads it? "..", and also
    "..;param" (Tomcat, Jetty and Spring drop the parameter), ".." cut short by
    a NUL, and dots and spaces after it, which some servers trim away."""
    for stop in (";", "\x00"):
        cut = segment.find(stop)
        if cut >= 0:
            segment = segment[:cut]
    return segment.startswith("..") and not segment.strip(". ")


def _under(path: str, prefixes: List[str]) -> bool:
    """True when `path` is one of `prefixes` or lies below one: whole segments
    only, so "/static" covers "/static/app.js" and not "/static-admin". `path`
    is taken as the app will route it, without decoding it further, and a path
    that climbs (see _climbs) at any depth of encoding is under nothing."""
    if not prefixes:
        return False
    p = re.sub(r"/{2,}", "/", path or "/")
    if any(_climbs(segment) for segment in _decode(p).replace("\\", "/").split("/")):
        return False
    return any(p == prefix or p.startswith(prefix + "/") for prefix in prefixes)


def _extension(path: str) -> str:
    """Lower-case extension of the last path segment, without the dot."""
    name = path.rsplit("/", 1)[-1]
    return name.rsplit(".", 1)[-1].lower() if "." in name else ""


def _induced(h: Dict[str, str]) -> bool:
    """Did a web page, not the person, make the browser send this request?

    Browsers say so themselves in the Sec-Fetch-* headers. Induced: anything
    started from another site (`cross-site`, `same-site`), and anything a
    page of this site embeds (an image, a frame, a stylesheet). Not induced:
    an address typed or bookmarked (`none`), a navigation inside the site, and
    the site's own scripts (`same-origin` with dest `document`, `empty` or
    `websocket`).
    Browsers too old to send these, and plain-HTTP sites, fall back to the
    Origin and the Referer: either from another host (or an Origin of "null")
    means another site started the request. A client that sends none of
    these is taken to be acting for itself."""
    site = h.get("sec-fetch-site", "").strip().lower()
    if site in ("cross-site", "same-site"):
        return True
    if site == "same-origin":       # a WebSocket, like a fetch, is opened by the site's own script
        return h.get("sec-fetch-dest", "").strip().lower() not in ("", "document", "empty", "websocket")
    if site:
        return False
    host = h.get("host", "").strip().lower()
    if not host:
        return False
    # Browsers send Origin with a form a page posts, also over plain HTTP where there are no Sec-Fetch-* headers
    # and the page can withhold the Referer: "null" from an opaque origin, else the page's own.
    sent = h.get("origin", "").strip().lower()
    if sent == "null":
        return True
    for header in (sent, h.get("referer", "")):
        if not header:
            continue
        try:
            origin = urllib.parse.urlsplit(header.strip()).netloc
        except ValueError:
            return False
        origin = origin.rsplit("@", 1)[-1].lower()
        if origin and origin != host:
            return True
    return False


def _own_page(h: Dict[str, str]) -> bool:
    """Did a page of this site send it: a link followed, a form, the site's own
    script? Browsers say `Sec-Fetch-Site: same-origin`; older ones, or plain
    HTTP, give a Referer from the same host. The client's word, like
    _induced's."""
    site = h.get("sec-fetch-site", "").strip().lower()
    if site:
        return site == "same-origin"
    referer, host = h.get("referer", ""), h.get("host", "").strip().lower()
    if not referer or not host:
        return False
    try:
        origin = urllib.parse.urlsplit(referer.strip()).netloc
    except ValueError:
        return False
    return origin.rsplit("@", 1)[-1].lower() == host


def _param_names(query: str) -> List[str]:
    """The distinct query parameter names, decoded as the payload scan decodes
    them, in the order they came: at most 64."""
    names: List[str] = []
    seen = set()
    for pair in query.split("&"):
        if pair:
            name = _decode(pair.partition("=")[0])
            if name and name not in seen:
                seen.add(name)
                names.append(name)
                if len(names) == 64:
                    break
    return names


def _decode(text: str) -> str:
    """Undo up to two layers of URL encoding so %2527-style double encoding
    does not hide a payload."""
    if "%" not in text and "+" not in text:     # nothing to undo: most query parts, and a query of thousands is cheap
        return text
    for _ in range(2):
        nxt = urllib.parse.unquote_plus(text)
        if nxt == text:
            break
        text = nxt
    return text


def _strip_sql_comments(text: str) -> str:
    """`UNION/**/SELECT` with the comments turned into spaces, as a database
    reads it. MySQL runs what is inside `/*!50000 ... */`, so that is kept.
    Returns `text` itself when there is nothing to strip. One pass with
    str.find: a pattern for this would rescan from every unclosed `/*`."""
    if "/*" not in text:
        return text
    out, i = [], 0
    while True:
        a = text.find("/*", i)
        if a < 0:
            out.append(text[i:])
            break
        out.append(text[i:a])
        out.append(" ")
        b = text.find("*/", a + 2)
        if b < 0:
            break
        if text.startswith("!", a + 2):
            out.append(text[a + 3:b].lstrip("0123456789"))
            out.append(" ")
        i = b + 2
    return "".join(out)


# The fullwidth forms of the printable ASCII characters, and the space that
# goes with them; and those that Chinese and Japanese prose is typed with.
_FULLWIDTH = re.compile("[\u3000\uff01-\uff5e]+")
_FULLWIDTH_PROSE = "\u3000\uff01\uff08\uff09\uff0c\uff1a\uff1b\uff1f\uff5e"      # space ! ( ) , : ; ? ~
_FROM_FULLWIDTH = {0x3000: 0x20, **{code: code - 0xFEE0 for code in range(0xFF01, 0xFF5F)}}


def _halfwidth(text: str) -> str:
    """`text` with fullwidth characters as the ASCII ones they stand for, as
    an app or a database reads them that brings text to one form (NFKC, or a
    best-fit conversion to an older charset). A run of nothing but the marks
    prose is typed with stays: `\uff1bcurl https://...` is a sentence going on, not
    a second command. Returns `text` itself when there is nothing to change."""
    if text.isascii():
        return text
    return _FULLWIDTH.sub(lambda m: m.group().translate(_FROM_FULLWIDTH) if m.group().strip(_FULLWIDTH_PROSE)
                          else m.group(), text)


def _url_texts(path: str, query: str) -> List[str]:
    """What the client sent in the URL, for payload matching: the decoded path,
    then each decoded query name and value, separated by NUL. The `?`, `&` and
    `=` that hold a query string together are left out, so `page=2&id=5` is
    read as four words and not as text containing `&id`. A `&` or `=` the
    client encoded is data and stays in.

    With SQL comments in it, the same twice more, the comments as spaces: once
    taken over the whole, since an app may put two values into one query and a
    comment between them (`a=1 union/*&b=*/select`), and once in each part
    alone, since a `/*` in one value hides nothing of the next
    (`a=/*&id=1 union/**/select`). And with fullwidth characters in it, all
    of these again with the ASCII they stand for."""
    parts = [_decode(path)]
    for pair in query.split("&"):
        if pair:
            name, _, value = pair.partition("=")
            parts += (_decode(name), _decode(value))
    texts: List[str] = []
    for some in (parts, list(map(_halfwidth, parts))):
        text = "\x00".join(some)
        if text in texts:                           # nothing fullwidth in it
            break
        texts.append(text)
        if "/*" in text:
            texts += dict.fromkeys((_strip_sql_comments(text), "\x00".join(map(_strip_sql_comments, some))))
    return texts


# ---- the exported block file, shared by every worker process ---------------
# Files are opened without following a symbolic link at their own name: in a
# directory someone else can write to, a link planted there would point the
# write at a file of their choosing.
_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)


@contextmanager
def _file_lock(path: str):
    """Hold an exclusive lock on `path` across processes. Where the platform
    has no fcntl the writers are not coordinated, as before."""
    try:
        import fcntl
    except ImportError:
        yield
        return
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | _NOFOLLOW, 0o666)
    with os.fdopen(fd, "a") as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(f, fcntl.LOCK_UN)


def _read_state(path: str) -> Dict[str, float]:
    """network -> expiry, as last written. Anything unreadable, and any entry
    that is not a network with a numeric expiry, is dropped."""
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError):
        return {}
    if not isinstance(data, dict):
        return {}
    return {k: float(v) for k, v in data.items()
            if isinstance(v, (int, float)) and not isinstance(v, bool) and _is_network(k)}


def _write_atomic(path: str, text: str) -> None:
    """Write `path` whole or not at all. The temporary file has a name no one
    can guess, and is created new (O_EXCL): a link planted in its place makes
    the write fail instead of landing somewhere else. Its permissions are the
    usual ones for a new file (the umask's), so nginx can read the block file."""
    tmp = f"{path}.{os.getpid()}.{secrets.token_hex(8)}.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _NOFOLLOW, 0o666)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
