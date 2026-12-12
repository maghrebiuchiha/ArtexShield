"""The callback receiver: where the names the decoys hand out lead.

With Config.callback_domain set, the fake openapi.json and the configs among
the decoy surfaces name hosts <token>.<domain>, the token a tripwire token
made for the client they were given to. Nothing real lives there. Point the
domain's DNS at this receiver (a wildcard record), and a request to one of
those names, made later by whoever read the decoy, is logged as a
"callback" event that names the client the name was made for. The receiver
answers 204 with no body, or closes the connection, and nothing else: it
never connects anywhere, never passes a request on, and serves no content.

Over TLS it logs the name a client asks for in its handshake (SNI) even when
the client then refuses the certificate, so a self-signed one is enough to
see HTTPS callbacks; with a certificate the client trusts, the request is
logged too. Clients that only look a name up show in the DNS server's query
log, which read_log() reads the same way.

    artex-shield callbacks serve --listen 0.0.0.0:8080
    artex-shield callbacks read /var/log/coredns.log
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import secrets
import socket
import socketserver
import ssl
import threading
import time
from datetime import datetime, timezone
from collections import OrderedDict
from typing import Callable, Dict, Iterable, Iterator, List, Optional, TextIO, Tuple

from .chain import Chain
from .decoys import Tripwire, read_tripwire

HEAD_LIMIT = 16384                   # bytes of request head read, at most
TIMEOUT = 10.0                       # seconds a client gets for its handshake and its request head, all of it
REPEAT_WINDOW = 60.0                 # one event a minute per address, name and way it came; the rest are counted
REPEAT_MEMORY = 10000                # (address, name, way) remembered for that, the least recently seen let go
MAX_CONNECTIONS = 256                # connections handled at once; more are closed at once
NAMES_PER_TEXT = 8                   # callback-shaped names read per request or log line, at most
_ANSWER = b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n"
_METHOD = re.compile(r"\A[!#$%&'*+.^_`|~0-9A-Za-z-]{1,32}\Z")
_ADDRESS_PART = re.compile(r"[0-9A-Fa-f:.]+")

Sink = Callable[[Dict[str, object]], None]


def _names(domain: str) -> "re.Pattern[str]":
    """Names under `domain` whose leftmost label after any prefix is 44 hex
    digits, in any case, with an optional trailing dot."""
    return re.compile(r"(?<![0-9A-Za-z_.-])((?:[0-9A-Za-z_-]+\.)*?)([0-9A-Fa-f]{44})\." + re.escape(domain)
                      + r"\.?(?![0-9A-Za-z_.-]*[0-9A-Za-z_-])", re.I)


class Reader:
    """Finds callback names in text for one secret and domain (as
    decoys.callback_domain() returns it)."""

    def __init__(self, secret: str, domain: str):
        if not secret or not domain:
            raise ValueError("a callback reader needs the tripwire secret and the callback domain")
        self.secret, self.domain, self._names = secret, domain, _names(domain)

    def find(self, text: str) -> Optional[Tuple[str, Tripwire]]:
        """The first name in `text` whose token the secret made: the name
        (lower-case, no trailing dot) and what its token holds."""
        for i, m in enumerate(self._names.finditer(text)):
            if i == NAMES_PER_TEXT:
                break
            wire = read_tripwire(self.secret, m.group(2))
            if wire:
                return (m.group(1) + m.group(2) + "." + self.domain).lower(), wire
        return None


def _iso(when: float) -> str:
    return datetime.fromtimestamp(when, timezone.utc).isoformat(timespec="seconds")


def callback_event(via: str, ip: str, name: str, wire: Tripwire, method: str = "", path: str = "", ua: str = "",
                   now: Optional[float] = None, **extra: object) -> Dict[str, object]:
    """A "callback" event, as the shield's events are written: `ip` reached
    `name` by `via` ("http", "https", "tls" or "dns"), and the name was made
    for `wire.client`, at `wire.place`, at `wire.issued`."""
    event: Dict[str, object] = {
        "ts": _iso(time.time() if now is None else now), "action": "callback", "enforced": False, "ip": ip,
        "score": 0.0, "hits": [f"callback:{via}", f"tripwire:{wire.place}", f"tripwire:issued-to={wire.client}"],
        "method": method, "path": path[:512], "ua": ua[:256], "ref": secrets.token_hex(4),
        "host": name, "issued_to": wire.client, "issued": _iso(wire.issued)}
    event.update(extra)
    return event


def json_lines(out: TextIO, chain: Optional[Chain] = None) -> Sink:
    """A sink that writes each event to `out` as one JSON line, flushed;
    sealed into `chain` (the tamper-evident log, chain.py) when given."""
    lock = threading.Lock()

    def put(line: str) -> None:
        out.write(line + "\n")
        out.flush()

    def write(event: Dict[str, object]) -> None:
        if chain is not None:
            chain.write(dict(event), put)
            return
        line = json.dumps(event, ensure_ascii=True, separators=(",", ":"))
        with lock:
            put(line)
    return write


# ---- DNS query logs --------------------------------------------------------------
class Repeats:
    """One event per window for each (way, address, name); the requests in
    between are counted, and the next event logged carries how many as
    `repeats`. A client that calls a name in a loop costs one line a minute."""

    def __init__(self, window: float = REPEAT_WINDOW, memory: int = REPEAT_MEMORY,
                 clock: Callable[[], float] = time.monotonic):
        self.window, self.memory, self.clock = window, memory, clock
        self.lock = threading.Lock()
        self.seen: "OrderedDict[Tuple[str, str, str], List[float]]" = OrderedDict()    # key -> [last logged, held]

    def admit(self, key: Tuple[str, str, str]) -> Optional[int]:
        """None to leave this one out; else how many were left out before it."""
        now = self.clock()
        with self.lock:
            entry = self.seen.get(key)
            if entry is not None and now - entry[0] < self.window:
                entry[1] += 1
                self.seen.move_to_end(key)
                return None
            held = int(entry[1]) if entry is not None else 0
            self.seen[key] = [now, 0]
            self.seen.move_to_end(key)
            while len(self.seen) > self.memory:
                self.seen.popitem(last=False)
            return held


def first_address(line: str, skip: str = "") -> str:
    """The first IP address written in `line` (as CoreDNS, BIND and dnsmasq
    write the address that asked: 192.0.2.7:53513, [2001:db8::7]:53513,
    192.0.2.7#53513, from 192.0.2.7), leaving out the text `skip`; an
    IPv4-mapped IPv6 address as its IPv4 address; "" for none."""
    if skip:                                    # the name is matched in any case: so is what is left out
        line = re.sub(re.escape(skip), " ", line, flags=re.I)
    for part in _ADDRESS_PART.findall(line):
        part = part.rstrip(".:")
        if part.startswith(":") and not part.startswith("::"):
            part = part[1:]
        for candidate in (part, part.rsplit(":", 1)[0] if part.count(":") == 1 else ""):
            if not candidate:
                continue
            try:
                addr = ipaddress.ip_address(candidate)
            except ValueError:
                continue
            if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
                addr = addr.ipv4_mapped
            return str(addr)
    return ""


def read_log(lines: Iterable[str], reader: Reader, sink: Sink) -> int:
    """Read a DNS server's query log: each line that names a callback is a
    "callback" event by "dns", from the first address on the line (the
    resolver that asked, which is often not the client itself), with the
    line kept (printable ASCII, up to 512 characters). Returns how many."""
    count = 0
    for line in lines:
        line = line.rstrip("\r\n")
        found = reader.find(line)
        if not found:
            continue
        name, wire = found
        kept = re.sub(r"[^\x20-\x7e]", ".", line[:512])
        sink(callback_event("dns", first_address(line, name), name, wire, line=kept))
        count += 1
    return count


def follow(path: str, stop: threading.Event, poll: float = 1.0) -> Iterator[str]:
    """The lines of the file at `path`, then each line added to it, until
    `stop` is set. A file that is replaced or cut short (log rotation) is
    read again from its start."""
    while not stop.is_set():
        try:
            f = open(path, encoding="utf-8", errors="replace")
        except FileNotFoundError:
            stop.wait(poll)
            continue
        with f:
            st = os.fstat(f.fileno())
            ident, pending = (st.st_dev, st.st_ino), ""
            while not stop.is_set():
                chunk = f.readline()
                if chunk:
                    pending += chunk
                    if pending.endswith("\n"):
                        yield pending
                        pending = ""
                    continue
                try:
                    now = os.stat(path)
                except FileNotFoundError:
                    break
                if (now.st_dev, now.st_ino) != ident or now.st_size < f.tell():
                    break                       # rotated or cut: open it again
                stop.wait(poll)


# ---- the HTTP and HTTPS receiver ---------------------------------------------------
class _Server(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True
    block_on_close = False

    def __init__(self, address: Tuple[str, int], receiver: "Receiver", tls: Optional[ssl.SSLContext]):
        self.receiver, self.tls = receiver, tls
        family = socket.AF_INET6 if ":" in address[0] else socket.AF_INET
        self.address_family = family
        super().__init__(address, _Handler)

    def process_request(self, request, client_address):
        if not self.receiver._slots.acquire(blocking=False):     # too many at once: close it, answer nothing
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self.receiver._slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.receiver._slots.release()

    def handle_error(self, request, client_address):
        pass                                    # a client that misbehaves is not the operator's problem


class _Handler(socketserver.BaseRequestHandler):
    server: _Server

    def handle(self) -> None:
        self.server.receiver._handle(self.request, self.client_address[0], self.server.tls)


class Receiver:
    """Listens for callbacks: plain HTTP on `listen`, and HTTPS on
    `tls_listen` when given with `tls_context` (see tls_context()). Each
    request to a name the reader recognises is an event in `sink`; every
    HTTP request gets 204 and nothing else, anything else is closed."""

    def __init__(self, reader: Reader, sink: Sink, listen: Optional[Tuple[str, int]] = ("0.0.0.0", 8080),
                 tls_listen: Optional[Tuple[str, int]] = None, tls_context: Optional[ssl.SSLContext] = None,
                 timeout: float = TIMEOUT, max_connections: int = MAX_CONNECTIONS,
                 repeats: Optional[Repeats] = None):
        if tls_listen is not None and tls_context is None:
            raise ValueError("tls_listen needs a certificate and key (tls_context)")
        if listen is None and tls_listen is None:
            raise ValueError("nothing to listen on")
        self.reader, self.sink, self.timeout = reader, sink, timeout
        self.repeats = repeats if repeats is not None else Repeats()
        self._slots = threading.BoundedSemaphore(max(1, max_connections))
        self._local = threading.local()
        self.servers: List[_Server] = []
        if tls_context is not None:
            tls_context.sni_callback = self._sni
        if listen is not None:
            self.servers.append(_Server(listen, self, None))
        if tls_listen is not None:
            self.servers.append(_Server(tls_listen, self, tls_context))
        self._threads: List[threading.Thread] = []

    @property
    def addresses(self) -> List[Tuple[str, int]]:
        """Where each server listens, plain HTTP first: (host, port)."""
        return [s.server_address[:2] for s in self.servers]

    def start(self) -> None:
        for server in self.servers:
            t = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.2}, daemon=True)
            t.start()
            self._threads.append(t)

    def stop(self) -> None:
        for server in self.servers:
            server.shutdown()
            server.server_close()

    def _sni(self, sock, name, context) -> None:
        self._local.sni = name or ""
        return None

    def _log(self, via: str, ip: str, found: Tuple[str, Tripwire], *args: str, **extra: object) -> None:
        held = self.repeats.admit((via, ip, found[0]))
        if held is None:
            return
        if held:
            extra["repeats"] = held
        self.sink(callback_event(via, ip, found[0], found[1], *args, **extra))

    def _handle(self, sock: socket.socket, ip: str, tls: Optional[ssl.SSLContext]) -> None:
        ip = _plain_address(ip)
        deadline = time.monotonic() + self.timeout
        sock.settimeout(self.timeout)
        sni = ""
        if tls is not None:
            self._local.sni = ""
            try:
                sock = tls.wrap_socket(sock, server_side=True)
            except (OSError, ValueError):
                sni = self._local.sni
                found = self.reader.find(sni) if sni else None
                if found:                       # it asked for the name, then gave up on the certificate
                    self._log("tls", ip, found)
                return
            sni = self._local.sni
        try:
            head = _read_head(sock, deadline)
            request = _parse(head) if head is not None else None
            via = "http" if tls is None else "https"
            if request is None:
                found = self.reader.find(sni) if sni else None
                if found:
                    self._log("tls", ip, found)
                return
            method, target, host, ua = request
            path, target_host = _split_target(target)
            found = (self.reader.find(host) or (self.reader.find(target_host) if target_host else None)
                     or (self.reader.find(sni) if sni else None))
            if found:
                extra = {"sni": sni} if sni else {}
                self._log(via, ip, found, method, path, ua, **extra)
            sock.sendall(_ANSWER)
        except OSError:
            pass
        finally:
            try:
                sock.close()
            except OSError:
                pass


def _plain_address(ip: str) -> str:
    try:
        addr = ipaddress.ip_address(ip.split("%", 1)[0])
    except ValueError:
        return ip
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
        return str(addr.ipv4_mapped)
    return str(addr)


def _read_head(sock: socket.socket, deadline: Optional[float] = None) -> Optional[bytes]:
    """The request head, up to its blank line; None if the client sends more
    than HEAD_LIMIT bytes without one, closes, or runs out of time. The time
    is for the whole head (by `deadline`), not each read: a byte now and then
    must not hold a slot for hours."""
    data = b""
    while b"\r\n\r\n" not in data and b"\n\n" not in data:
        if len(data) >= HEAD_LIMIT:
            return None
        try:
            if deadline is not None:
                left = deadline - time.monotonic()
                if left <= 0:
                    return None
                sock.settimeout(left)
            chunk = sock.recv(HEAD_LIMIT - len(data))
        except (OSError, ValueError):
            return None
        if not chunk:
            return None
        data += chunk
    return data


def _parse(head: bytes) -> Optional[Tuple[str, str, str, str]]:
    """(method, target, Host, User-Agent) of an HTTP/1.x request head, or None."""
    text = head.decode("latin-1")
    lines = text.replace("\r\n", "\n").split("\n")
    parts = lines[0].split(" ")
    if len(parts) != 3 or not _METHOD.match(parts[0]) or not parts[2].startswith("HTTP/1.") or not parts[1]:
        return None
    host = ua = ""
    for line in lines[1:]:
        if not line:
            break
        name, sep, value = line.partition(":")
        if not sep:
            continue
        name = name.strip().lower()
        if name == "host" and not host:
            host = value.strip()
        elif name == "user-agent" and not ua:
            ua = value.strip()
    return parts[0], parts[1], host, ua


def _split_target(target: str) -> Tuple[str, str]:
    """(path, host) of a request target: the host only in absolute form."""
    m = re.match(r"(?i)\Ahttps?://([^/?#]*)(.*)\Z", target)
    if not m:
        return target, ""
    return m.group(2) or "/", m.group(1)


def tls_context(cert: str, key: str) -> ssl.SSLContext:
    """A server context for the receiver's HTTPS listener, from PEM files.
    A wildcard certificate for *.<domain> that clients trust lets their
    requests through; any other still shows the names they ask for."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(cert, key)
    return context
