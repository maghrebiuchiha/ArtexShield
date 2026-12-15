"""The timeline: each client's history and the campaigns that tie clients
together, read back from the shield's event log.

    artex-shield timeline --log /var/log/artex-shield.log               # the campaigns found
    artex-shield timeline --log shield.log --log callbacks.log 198.51.100.81
    artex-shield timeline --log shield.log c-203.0.113.80

It reads the events every port writes, one JSON object a line whatever the
logger puts around it (a Python logger's prefix, PHP's error_log, nginx's
error log), rotated files compressed with gzip too, and the callback events of
`artex-shield callbacks`. A client's history, in order: its first request,
the signals it scored, the lures and tripwire tokens it presented and where
each came from, the callbacks, its throttles and blocks, and what other
clients did with what it was given.

Campaigns are rebuilt from the log: the addresses the shield put in one
(campaign:<id>, campaign:merged=<id>), and any two that a tripwire token
links, given to one and presented by the other (tripwire:issued-to), or a
callback name, made for one and reached over HTTP, HTTPS or TLS by the other,
and two where one went on with the missing paths the other, blocked, had
asked for (sequence:continues). A DNS lookup of a callback name comes from a resolver, not the client, so it
is shown in the history of the client the name was made for and links no one.
The log can link clients the shield did not (campaign_window off, or a token
older than it): a campaign only the log links is named as the shield would
name it, c-<the address whose token first linked it>.

Nothing here connects anywhere: it reads files.
"""
from __future__ import annotations

import gzip
import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Dict, Iterable, Iterator, List, Optional, Set, TextIO, Tuple

from .util import _track_key

MAX_LINE = 65536                     # characters of a line looked at; an event is a few KB at most
_TRIES = 8                           # "{" in a line tried as the start of an event
_DECODER = json.JSONDecoder()
_WHERE = {"header": "a header", "cookie": "a cookie", "query": "the query", "path": "the path", "body": "the body"}
_PROVENANCE = re.compile(r"\A(?:lure|tripwire|campaign|surface|callback):|\Adecoy:(?:honeytoken|tripwire)-|\Ablocklist\Z")


def shown(value: object) -> str:
    """`value` as one line of plain ASCII for a terminal or a text file: each
    character outside printable ASCII, and the backslash, written as Python
    writes it in a string (\\n, \\x1b, \\u2028). Log fields come from clients:
    printed as they are, a path could start new lines in a report or send
    escape sequences to the reader's terminal."""
    text = value if isinstance(value, str) else str(value)
    if text.isascii() and text.isprintable() and "\\" not in text:
        return text
    return text.encode("unicode_escape").decode("ascii")


def _iso(t: float) -> str:
    return datetime.fromtimestamp(t, timezone.utc).isoformat(timespec="seconds")


def _time(value: object) -> Optional[float]:
    if not isinstance(value, str):
        return None
    try:
        dt = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


# Where an event can stand in a line: at its start, or after the logger's
# prefix (a space or a colon before it); and what can follow it: nothing, a
# quote (PHP-FPM's "child said into stderr"), or nginx's own suffix (", client: ...",
# ", context: ngx.timer, ...", " while logging request, ..."). A JSON
# object anywhere else (inside a request line nginx quotes, a path in an
# access log) was written by a client, not by the shield.
_BEFORE = (" ", "\t", ":")
_AFTER = re.compile(r'\s*"?\s*\Z|, [a-z_]{1,20}: | while [a-z ]{1,40}, [a-z_]{1,20}: ')


def event_span(line: str) -> Optional[Tuple[dict, str]]:
    """The shield event written in `line` and its JSON text exactly as it is
    there, or None: the first JSON object in it with a time, an action and an
    address, standing where a logger puts the message (see _BEFORE and
    _AFTER)."""
    line = line[:MAX_LINE].rstrip("\r\n")
    start = line.find("{")
    for _ in range(_TRIES):
        if start < 0:
            return None
        try:
            obj, end = _DECODER.raw_decode(line, start)
        except ValueError:
            obj = None
        if (isinstance(obj, dict) and isinstance(obj.get("action"), str) and isinstance(obj.get("ip"), str)
                and _time(obj.get("ts")) is not None and (start == 0 or line[start - 1] in _BEFORE)
                and _AFTER.match(line, end)):
            return obj, line[start:end]
        start = line.find("{", start + 1)
    return None


def event_in(line: str) -> Optional[dict]:
    """The shield event written in `line`, or None (see event_span())."""
    found = event_span(line)
    return found[0] if found else None


def client_key(ip: str) -> str:
    """The client an address belongs to, as the shield keys clients: an IPv4
    address, or an IPv6 /64; a network (a campaign member, a wider block) as
    it is written."""
    if "/" in ip:
        return ip
    key = _track_key(ip)
    return ip if key == "invalid" else key


def open_log(path: str) -> TextIO:
    """A log file to read as text, gunzipped if it ends in .gz."""
    if path.endswith(".gz"):
        return gzip.open(path, "rt", encoding="utf-8", errors="replace")
    return open(path, encoding="utf-8", errors="replace")


def _labels(e: dict) -> List[str]:
    hits = e.get("hits")
    return [h for h in hits if isinstance(h, str)] if isinstance(hits, list) else []


def _value(labels: List[str], prefix: str) -> Optional[str]:
    for label in labels:
        if label.startswith(prefix):
            return label[len(prefix):]
    return None


def _dns(e: dict) -> bool:
    return e.get("action") == "callback" and "callback:dns" in _labels(e)


@dataclass
class Entry:
    """One moment in a client's history."""
    at: float
    client: str
    what: str
    details: List[str] = field(default_factory=list)
    event: Optional[dict] = None

    def as_dict(self) -> Dict[str, object]:
        out: Dict[str, object] = {"at": _iso(self.at), "client": self.client, "what": self.what,
                                  "details": self.details}
        if self.event is not None:
            out["event"] = self.event
        return out


@dataclass
class Campaign:
    """Clients the log ties together, in the order they first appear."""
    id: str
    members: List[str]
    names: List[str]                 # the shield's own names for it, merged ones included
    start: float
    end: float


class Log:
    """Events read from one or more logs, in the order read."""

    def __init__(self) -> None:
        self.events: List[Tuple[float, dict]] = []
        self.sources: List[Tuple[str, int, str]] = []     # each event's file, line number and JSON text
        self.lines = 0
        self._parent: Dict[str, str] = {}
        self._built: Optional[Dict[str, Campaign]] = None

    def read(self, lines: Iterable[str], name: str = "") -> int:
        """Take in the events in `lines` (from the file `name`); returns how many."""
        found = 0
        for number, line in enumerate(lines, 1):
            self.lines += 1
            span = event_span(line)
            if span is not None and self.add(span[0], (name, number, span[1])):
                found += 1
        return found

    def add(self, e: dict, source: Tuple[str, int, str] = ("", 0, "")) -> bool:
        """Take in one event read from `source` (file, line number, its JSON
        text); False for one about no one client."""
        if e.get("action") == "unidentified":
            return False
        self.events.append((_time(e["ts"]), e))
        self.sources.append(source)
        self._built = None
        return True

    # ---- campaigns ---------------------------------------------------------
    def _find(self, node: str) -> str:
        parent = self._parent.setdefault(node, node)
        while parent != node:
            grand = self._parent.setdefault(parent, parent)
            self._parent[node] = grand
            node, parent = parent, grand
        return node

    def _union(self, a: str, b: str) -> None:
        ra, rb = self._find(a), self._find(b)
        if ra != rb:
            self._parent[rb] = ra

    def campaigns(self) -> Dict[str, Campaign]:
        """Every campaign in the log, by name, earliest first."""
        if self._built is not None:
            return self._built
        self._parent = {}
        first_seen: Dict[str, Tuple[float, str]] = {}      # the shield's name for a campaign -> first seen
        merged_away: Set[str] = set()                       # names of campaigns another took in
        issuer_link: List[Tuple[float, str]] = []           # (when, issuer) for each link the log makes
        seen: Dict[str, Tuple[float, float, int]] = {}      # client -> first and last time in the log, order

        def note(key: str, at: float, first: float) -> None:
            lo, hi, order = seen.get(key, (first, at, len(seen)))
            seen[key] = (min(lo, first), max(hi, at), order)
            self._find(key)

        for at, e in sorted(self.events, key=lambda pair: pair[0]):
            labels = _labels(e)
            key, issued_to = client_key(e["ip"]), _value(labels, "tripwire:issued-to=")
            if _dns(e):
                continue
            continues = _value(labels, "sequence:continues=")
            if issued_to:                               # the issuer first: of two seen at once, it came first
                note(issued_to, at, at)
            if continues:                               # so is the client whose missing paths this one went on with
                note(continues, at, at)
            note(key, at, min(at, _time(e.get("first")) or at))
            cid = _campaign(labels)
            if cid:
                self._union("@" + cid, key)
                first_seen.setdefault("@" + cid, (at, cid))
                for label in labels:
                    if label.startswith("campaign:merged="):
                        old = label[len("campaign:merged="):]
                        self._union("@" + cid, "@" + old)
                        first_seen.setdefault("@" + old, (at, old))
                        merged_away.add(old)
            if issued_to and e.get("action") != "refuse":   # refused: a page or a link sent it, not the client
                self._union(issued_to, key)
                issuer_link.append((at, issued_to))
            if continues:
                self._union(continues, key)
                issuer_link.append((at, continues))
        groups: Dict[str, Set[str]] = {}
        for node in list(self._parent):
            groups.setdefault(self._find(node), set()).add(node)
        built: List[Campaign] = []
        for nodes in groups.values():
            members = sorted((n for n in nodes if not n.startswith("@")), key=lambda k: seen[k][::2])
            if len(members) < 2:
                continue
            names = sorted(first_seen[n] for n in nodes if n.startswith("@"))
            kept = [name for _, name in names if name not in merged_away]
            if kept or names:
                cid = (kept or [names[0][1]])[0]
            else:
                cid = "c-" + min(link for link in issuer_link if link[1] in nodes)[1]
            built.append(Campaign(cid, members, [name for _, name in names], min(seen[k][0] for k in members),
                                  max(seen[k][1] for k in members)))
        self._built = {c.id: c for c in sorted(built, key=lambda c: (c.start, c.id))}
        return self._built

    def campaign(self, name: str) -> Optional[Campaign]:
        """The campaign called `name` by the log or by the shield (a name it
        merged into another counts)."""
        for c in self.campaigns().values():
            if name == c.id or name in c.names:
                return c
        return None

    def campaign_of(self, key: str) -> Optional[Campaign]:
        for c in self.campaigns().values():
            if key in c.members:
                return c
        return None

    def links(self, c: Campaign) -> List[Entry]:
        """What ties the campaign together, in order: each token or callback
        name one client was given that another presented or reached, and each
        client that went on with the missing paths another had asked for."""
        out = []
        members = set(c.members)
        for at, e in self.events:
            labels = _labels(e)
            issued_to, key = _value(labels, "tripwire:issued-to="), client_key(e["ip"])
            continues = _value(labels, "sequence:continues=")
            if continues and key in members and not _dns(e):
                out.append(Entry(at, key, f"{shown(key)} went on with the missing paths {shown(continues)} asked for",
                                 [], e))
            if not issued_to or _dns(e) or key not in members or e.get("action") == "refuse":
                continue
            if e.get("action") == "callback":
                via = _value(labels, "callback:") or "?"
                what = (f"{shown(key)} reached {shown(e.get('host', '?'))}, a callback name made for {shown(issued_to)} "
                        f"({shown(via)})")
            else:
                what = f"{shown(key)} sent back the {shown(_place(labels))} token given to {shown(issued_to)}"
            out.append(Entry(at, key, what, [], e))
        return sorted(out, key=lambda entry: entry.at)

    # ---- histories ---------------------------------------------------------
    def clients(self) -> List[str]:
        return sorted({client_key(e["ip"]) for _, e in self.events if not _dns(e)})

    def history(self, key: str) -> List[Entry]:
        """Everything the log says about the client `key`, in order."""
        out: List[Entry] = []
        first: Optional[float] = None
        earliest: Optional[float] = None
        ua = None
        for at, e in sorted(self.events, key=lambda pair: pair[0]):
            labels = _labels(e)
            mine = client_key(e["ip"]) == key and not _dns(e)
            if mine:
                earliest = at if earliest is None else min(earliest, at)
                given = _time(e.get("first"))
                if given is not None:
                    first = given if first is None else min(first, given)
                entry = self._entry(at, key, e, labels)
                if e.get("ua") and e.get("ua") != ua and e.get("method") not in ("", "-", None):
                    ua = e["ua"]
                    entry.details.append(f"user agent: {shown(ua)}")
                out.append(entry)
            elif _value(labels, "tripwire:issued-to=") == key:
                out.append(self._given(at, key, e, labels))
        if earliest is None and not out:
            return []
        if first is not None:
            out.insert(0, Entry(first, key, "first request"))
        elif earliest is not None:
            out.insert(0, Entry(earliest, key, "first seen (the log holds nothing earlier)"))
        return sorted(out, key=lambda entry: entry.at)

    def _entry(self, at: float, key: str, e: dict, labels: List[str]) -> Entry:
        action, score = e.get("action"), e.get("score")
        linked_by = _value(labels, "campaign:linked-by=")
        if action == "block" and linked_by:
            what = f"blocked with campaign {shown(_campaign(labels))}, linked by {shown(linked_by)}"
        elif action == "block" and "behavior:network-rotation" in labels:
            what = "blocked: the whole prefix, for addresses rotated inside it"
        elif action in ("score", "throttle", "block"):
            what = {"score": "signals", "throttle": "throttled", "block": "blocked"}[action] + f", score {score}"
        elif action == "blocked":
            what = "seen while blocked (monitor mode)"
        elif action == "refuse":
            what = "refused: a page made the browser send it"
        elif action == "decoy":
            what = f"on the decoy {shown(_value(labels, 'surface:') or 'surface')}"
        elif action == "friendly":
            what = "verified assessment: " + shown(_value(labels, "iff:engagement=") or "")
        elif action == "callback":
            what = f"callback: reached {shown(e.get('host', '?'))} by {shown(_value(labels, 'callback:') or '?')}"
        else:
            what = shown(action)
        if e.get("method") not in ("", "-", None):
            what += f"  {shown(e['method'])} {shown(e.get('path', ''))}"
        if e.get("ip") != key:
            what += f"  (from {shown(e['ip'])})"
        if action == "callback":
            details = [f"a name made for {shown(e.get('issued_to', '?'))} at {shown(_place(labels))}, "
                       f"given {shown(e.get('issued', '?'))}"]
        else:
            details = _provenance(e, labels, key)
        signals = [l for l in labels if not _PROVENANCE.match(l) and not l.startswith("iff:")
                   and l != "behavior:network-rotation"]
        if signals:
            details.insert(0, "signals: " + ", ".join(shown(l) for l in signals))
        if "query" in e or "body" in e:
            details.append(f"sent: query {shown(json.dumps(e.get('query', '')))}, body {shown(json.dumps(e.get('body', '')))}")
        return Entry(at, key, what, details, e)

    def _given(self, at: float, key: str, e: dict, labels: List[str]) -> Entry:
        """Another client used something `key` was given."""
        if _dns(e):
            what = f"its callback name {shown(e.get('host', '?'))} was looked up (by the resolver {shown(e.get('ip'))})"
        elif e.get("action") == "callback":
            what = (f"its callback name {shown(e.get('host', '?'))} was reached by {shown(client_key(e['ip']))} "
                    f"({shown(_value(labels, 'callback:') or '?')})")
        else:
            what = (f"its {shown(_place(labels))} token, given {shown(e.get('issued', '?'))}, was sent back by "
                    f"{shown(client_key(e['ip']))}")
        return Entry(at, key, what, [], e)


def _campaign(labels: List[str]) -> Optional[str]:
    """The campaign:<id> an event names, if any."""
    return next((l[len("campaign:"):] for l in labels if l.startswith("campaign:")
                 and not l.startswith(("campaign:merged=", "campaign:linked-by="))), None)


def _place(labels: List[str]) -> str:
    return next((l[len("tripwire:"):] for l in labels
                 if l.startswith("tripwire:") and not l.startswith("tripwire:issued-to=")), "?")


def _provenance(e: dict, labels: List[str], key: str) -> List[str]:
    """Where each lure and tripwire token the request presented came from."""
    out = []
    lure = _value(labels, "lure:")
    for label in labels:
        if label.startswith("decoy:honeytoken-"):
            where = _WHERE.get(label[len("decoy:honeytoken-"):], label)
            out.append(f"lure planted at {shown(lure)}, sent in {shown(where)}" if lure else f"honeytoken, sent in {shown(where)}")
        elif label.startswith("decoy:tripwire-"):
            where = _WHERE.get(label[len("decoy:tripwire-"):], label)
            to = _value(labels, "tripwire:issued-to=") or "this client"
            when = f" at {e['issued']}" if isinstance(e.get("issued"), str) else ""
            out.append(f"tripwire token from {shown(_place(labels))}, given to {shown(to)}{shown(when)}, sent in {shown(where)}")
    cid = _campaign(labels)
    if cid and not _value(labels, "campaign:linked-by="):
        merged = [l[len("campaign:merged="):] for l in labels if l.startswith("campaign:merged=")]
        out.append(f"campaign {shown(cid)}" + (f", which took in {', '.join(map(shown, merged))}" if merged else ""))
    return out


def read_logs(paths: Iterable[str], stdin: Optional[TextIO] = None) -> Log:
    """A Log of the files at `paths` ("-" for `stdin`), in that order."""
    log = Log()
    for path in paths:
        if path == "-":
            log.read(stdin or iter(()), "-")
            continue
        with open_log(path) as f:
            log.read(f, path)
    return log


def render_history(log: Log, key: str, indent: str = "") -> Iterator[str]:
    pad = " " * 27
    for entry in log.history(key):
        yield f"{indent}{_iso(entry.at)}  {entry.what}"
        for detail in entry.details:
            yield f"{indent}{pad}{detail}"


def render_campaign(log: Log, c: Campaign) -> Iterator[str]:
    yield (f"campaign {shown(c.id)}: {len(c.members)} addresses, {_iso(c.start)} to {_iso(c.end)}"
           + (f" (the shield's name{'s' if len(c.names) > 1 else ''}: {', '.join(map(shown, c.names))})"
              if c.names and c.names != [c.id] else ""))
    yield "  " + ", ".join(map(shown, c.members))
    yield ""
    yield "links"
    for entry in log.links(c):
        yield f"  {_iso(entry.at)}  {entry.what}"
    for member in c.members:
        yield ""
        yield shown(member)
        yield from render_history(log, member, "  ")


def render_client(log: Log, key: str) -> Iterator[str]:
    c = log.campaign_of(key)
    others = [m for m in c.members if m != key] if c else []
    yield shown(key) + (f" (campaign {shown(c.id)}, with {', '.join(map(shown, others))})" if c else "")
    yield from render_history(log, key)


def render_list(log: Log) -> Iterator[str]:
    found = log.campaigns()
    if not found:
        yield "no campaigns in the log"
    for c in found.values():
        yield f"{shown(c.id)}  {len(c.members)} addresses  {_iso(c.start)} to {_iso(c.end)}  {' '.join(map(shown, c.members))}"
