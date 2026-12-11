"""Evidence: checking the tamper-evident event log (chain.py), and a
campaign's evidence bundle.

    artex-shield verify-log shield.log.1.gz shield.log
    artex-shield evidence c-203.0.113.35 --log shield.log --out evidence.zip

verify-log takes the events of every file given, groups them by chain and
puts each chain in seq order, wherever its lines are (several workers write
to one file, and rotated files can be given in any order). In each chain,
every event's prev must be the hash of the one before it, seq 0's must be
zeros, and no seq may be missing or appear twice. Events with no chain fields
are counted apart: they are not covered. What it cannot see is lines taken
off the end of a chain, so it prints each chain's last hash to keep
somewhere else.

An evidence bundle is a zip of plain text files about one campaign (or one
client): the events about its addresses exactly as logged, its timeline, and
the chain those events belong to, checked over the whole log, with each
event's hash, so anyone can check that the events in it are the logged ones.
Events about other clients are left out.

Nothing here connects anywhere: it reads logs and writes one file.
"""
from __future__ import annotations

import contextlib
import gzip
import hashlib
import io
import json
import os
import re
import zipfile
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Callable, Dict, Iterable, Iterator, List, Optional, Set, TextIO, Tuple

from .chain import ZERO, link
from .timeline import (Campaign, Log, _iso, _labels, _value, client_key, event_span, render_campaign,
                       render_client, shown)

_ID = re.compile(r"[0-9a-f]{16}\Z")
_HEX = re.compile(r"[0-9a-f]{64}\Z")
LISTED = 20                          # problems, or unchained events, listed per chain before "and N more"
_Record = Tuple[str, str, int, int]  # prev, own hash, file index, line number


@dataclass
class ChainReport:
    """One chain, as the files hold it."""
    id: str
    first: int
    last: int
    events: int
    last_hash: str
    problems: List[str] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)
    broken_links: int = 0            # a prev that is not the hash of the line before: changed, or another secret
    anchored: bool = False           # reaches the end kept in the anchors, with the same hash

    @property
    def intact(self) -> bool:
        return not self.problems

    def as_dict(self) -> Dict[str, object]:
        return {"first": self.first, "last": self.last, "events": self.events, "intact": self.intact,
                "anchored": self.anchored, "problems": self.problems, "notes": self.notes, "last_hash": self.last_hash}


@dataclass
class Verdict:
    files: List[str]
    events: int
    chains: Dict[str, ChainReport]
    unchained: List[str]             # where each event with no chain fields is
    malformed: List[str]             # events whose chain fields are not a chain's

    def intact(self, allow_unchained: bool = False) -> bool:
        return (all(c.intact for c in self.chains.values()) and not self.malformed
                and (allow_unchained or not self.unchained))


Anchors = Dict[str, Tuple[int, int, str]]     # chain -> (its first seq kept, its last, that line's hash)


def read_anchors(lines: Iterable[str]) -> Anchors:
    """Anchors as `verify-log --save-anchors` writes them: one chain a line,
    "<chain> <first seq> <last seq> <hash of the last>", with # comments and
    blank lines left out."""
    out: Anchors = {}
    for n, line in enumerate(lines, 1):
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        if (len(parts) != 4 or not _ID.match(parts[0]) or not all(p.isascii() and p.isdigit() for p in parts[1:3])
                or int(parts[1]) > int(parts[2]) or not _HEX.match(parts[3])):
            raise ValueError(f"anchors line {n}: want <chain> <first seq> <last seq> <hash>, as --save-anchors "
                             f"writes them")
        first, last = int(parts[1]), int(parts[2])
        if parts[0] not in out or last > out[parts[0]][1]:
            out[parts[0]] = (min(first, out.get(parts[0], (first,))[0]), last, parts[3])
    return out


def anchors_text(v: "Verdict", now: float) -> str:
    """The anchors of every chain in `v`: where each one starts and ends."""
    lines = [f"# artex-shield anchors, {_iso(now)}: keep this file away from the logs it checks",
             "# <chain> <first seq> <last seq> <hash of the last>"]
    lines += [f"{c.id} {c.first} {c.last} {c.last_hash}" for c in v.chains.values() if c.events]
    return "\n".join(lines) + "\n"


class Checker:
    """Takes in events one at a time, then checks their chains. With
    `anchors` (the end of each chain, kept apart from the logs), each chain
    kept must be there and reach its anchor with the same hash, and a chain
    not kept counts against the logs unless `allow_unanchored`."""

    def __init__(self, secret: str = "", anchors: Optional[Anchors] = None, allow_unanchored: bool = False):
        self.anchors, self.allow_unanchored = anchors, allow_unanchored
        self.secret = secret
        self.files: List[str] = []
        self.events = 0
        self._unchained: List[Tuple[int, int]] = []
        self._malformed: List[Tuple[int, int]] = []
        self._chains: Dict[str, Dict[int, List[_Record]]] = {}

    def file(self, name: str) -> int:
        self.files.append(name)
        return len(self.files) - 1

    def add(self, fi: int, number: int, e: dict, text: str) -> Optional[Tuple[str, int, str]]:
        """Take in the event `e`, whose JSON text is `text`, from line `number`
        of file `fi`. Returns its chain, seq and hash, or None for an event
        that is in no chain."""
        self.events += 1
        cid, seq, prev = e.get("chain"), e.get("seq"), e.get("prev")
        if cid is None and seq is None and prev is None:
            self._unchained.append((fi, number))
            return None
        if not (isinstance(cid, str) and _ID.match(cid) and type(seq) is int and seq >= 0
                and isinstance(prev, str) and _HEX.match(prev)):
            self._malformed.append((fi, number))
            return None
        own = link(text, self.secret)
        self._chains.setdefault(cid, {}).setdefault(seq, []).append((prev, own, fi, number))
        return cid, seq, own

    def verdict(self, name: Callable[[str], str] = lambda path: path) -> Verdict:
        """The chains checked; file names written as `name` makes them."""
        def where(r: _Record) -> str:
            return f"{name(self.files[r[2]])}:{r[3]}"

        chains = {cid: self._check(cid, recs, where) for cid, recs in self._chains.items()}
        if self.anchors is not None:
            for cid, (start, seq, digest) in self.anchors.items():
                c = chains.get(cid)
                if c is None:
                    chains[cid] = ChainReport(cid, -1, -1, 0, "", [
                        "kept in the anchors, but not in these files: taken out, or a file not given"])
                    continue
                if c.first > start:
                    c.problems.append(f"seq {start} to {min(c.first, seq + 1) - 1}, kept in the anchors, are not in "
                                      f"these files: taken out, or an older file not given")
                if seq not in self._chains[cid]:
                    c.problems.append(f"seq {seq}, where the anchors say it reached, is not in these files: lines "
                                      f"taken off the end, or a file not given")
                elif not any(r[1] == digest for r in self._chains[cid][seq]):
                    c.problems.append(f"seq {seq} is not the line the anchors kept: its hash differs")
                else:
                    c.anchored = True
            if not self.allow_unanchored:
                for cid, c in chains.items():
                    if cid not in self.anchors:
                        c.problems.append("not in the anchors: written after they were kept, or not by the shield "
                                          "(--allow-unanchored lets it pass)")
        return Verdict([name(f) for f in self.files], self.events, chains,
                       [f"{name(self.files[fi])}:{n}" for fi, n in self._unchained],
                       [f"{name(self.files[fi])}:{n}" for fi, n in self._malformed])

    @staticmethod
    def _check(cid: str, recs: Dict[int, List[_Record]], where: Callable[[_Record], str]) -> ChainReport:
        seqs = sorted(recs)
        problems: List[str] = []
        broken = 0
        for seq in seqs:
            if len(recs[seq]) > 1:
                problems.append(f"seq {seq} appears {len(recs[seq])} times: " + ", ".join(map(where, recs[seq])))
        first, last = seqs[0], seqs[-1]
        notes = []
        if first:
            notes.append(f"starts at seq {first}: the lines before it are not in these files")
        elif recs[0][0][0] != ZERO:
            problems.append(f"seq 0 ({where(recs[0][0])}) does not start a chain: its prev is not zeros")
        for a, b in zip(seqs, seqs[1:]):
            if b != a + 1:
                gone = f"seq {a + 1}" if b == a + 2 else f"seq {a + 1} to {b - 1}"
                problems.append(f"{gone} missing, between {where(recs[a][0])} and {where(recs[b][0])}: taken out, "
                                f"or in a file not given")
            elif not any(rb[0] == ra[1] for ra in recs[a] for rb in recs[b]):
                broken += 1
                problems.append(f"seq {b} ({where(recs[b][0])}) does not follow seq {a} ({where(recs[a][0])}): its prev "
                                f"is not that line's hash, so one of the two was changed")
        events = sum(len(r) for r in recs.values())
        return ChainReport(cid, first, last, events, recs[last][-1][1], problems, notes, broken)


def render_verdict(v: Verdict, allow_unchained: bool = False, keyed: bool = False) -> Iterator[str]:
    yield f"{v.events} event(s) in {len(v.files)} file(s), {len(v.chains)} chain(s)"
    for c in v.chains.values():
        state = ("intact" + (", anchored" if c.anchored else "")) if c.intact else f"BROKEN, {len(c.problems)} problem(s)"
        span = f"seq {c.first} to {c.last}" if c.events else "no events"
        yield f"chain {c.id}: {span}, {c.events} event(s): {state}"
        for problem in c.problems[:LISTED]:
            yield "  " + problem
        if len(c.problems) > LISTED:
            yield f"  ... and {len(c.problems) - LISTED} more"
        for note in c.notes:
            yield "  " + note
        if c.events:
            yield f"  ends at seq {c.last}, hash {c.last_hash}: keep it elsewhere (--save-anchors) to tell later " \
                  f"whether lines were taken off the end"
    if v.malformed:
        yield (f"{len(v.malformed)} event(s) whose chain, seq or prev is not a chain's: "
               + ", ".join(v.malformed[:LISTED]) + (" ..." if len(v.malformed) > LISTED else ""))
    if v.unchained:
        yield (f"{len(v.unchained)} event(s) carry no chain (written with event_chain off, or added since)"
               + (", allowed" if allow_unchained else "") + ": " + ", ".join(v.unchained[:LISTED])
               + (" ..." if len(v.unchained) > LISTED else ""))
    if any(c.events > 1 and c.broken_links >= c.events - 1 for c in v.chains.values()):
        yield ("no line of a chain follows the one before: the log may have been written with "
               + ("another event_chain_secret, or none" if keyed else
                  "event_chain_secret; set ARTEX_SHIELD_EVENT_CHAIN_SECRET to it"))
    yield "result: " + ("intact" if v.intact(allow_unchained) else "NOT intact")


# ---- reading -----------------------------------------------------------------------
@dataclass
class Scan:
    """Logs read once: their events for the timeline, their chains checked."""
    log: Log
    checker: Checker
    digests: List[Tuple[str, str, int]]              # each file: name, SHA-256 of its bytes, lines
    sealed: Dict[int, Tuple[str, int, str]]          # an event's place in log.events -> chain, seq, hash


def _digest(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def read_text(path: str) -> TextIO:
    """A log file as text, gunzipped if it ends in .gz; bytes that are not
    UTF-8 come back as they were written (surrogateescape), so they hash
    as written."""
    if path.endswith(".gz"):
        return gzip.open(path, "rt", encoding="utf-8", errors="surrogateescape", newline="")
    return open(path, encoding="utf-8", errors="surrogateescape", newline="")


def scan(paths: Iterable[str], stdin: Optional[TextIO] = None, secret: str = "", anchors: Optional[Anchors] = None,
         allow_unanchored: bool = False) -> Scan:
    """Read the logs at `paths` ("-" for `stdin`, best opened with
    errors="surrogateescape"), in that order, checked against `anchors` when
    given (see Checker)."""
    log, checker = Log(), Checker(secret, anchors, allow_unanchored)
    digests: List[Tuple[str, str, int]] = []
    sealed: Dict[int, Tuple[str, int, str]] = {}
    for path in paths:
        fi = checker.file(path)
        whole = hashlib.sha256()
        digest = "" if path == "-" else _digest(path)
        count = 0
        source = contextlib.nullcontext(stdin or io.StringIO()) if path == "-" else read_text(path)
        with source as f:
            for count, line in enumerate(f, 1):
                if path == "-":
                    whole.update(line.encode("utf-8", "surrogateescape"))
                span = event_span(line)
                if span is None:
                    continue
                e, text = span
                got = checker.add(fi, count, e, text)
                if log.add(e, (path, count, text)) and got is not None:
                    sealed[len(log.events) - 1] = got
        log.lines += count
        digests.append((path, digest or whole.hexdigest(), count))
    return Scan(log, checker, digests, sealed)


def find(log: Log, name: str) -> Optional[Campaign]:
    """The campaign called `name`, the one the address `name` is in, or that
    client alone; None if the log holds nothing about it."""
    c = log.campaign(name)
    if c is not None:
        return c
    key = client_key(name.strip())
    c = log.campaign_of(key)
    if c is not None:
        return c
    times = [entry.at for entry in log.history(key)]
    if not times:
        return None
    return Campaign(key, [key], [], min(times), max(times))


def about(log: Log, members: Set[str]) -> List[int]:
    """The places in log.events of the events about `members`: theirs, and
    others' use of what they were given."""
    out = []
    for i, (_, e) in enumerate(log.events):
        given = e.get("issued_to") if isinstance(e.get("issued_to"), str) else None
        if (client_key(e["ip"]) in members or given in members
                or _value(_labels(e), "tripwire:issued-to=") in members):
            out.append(i)
    return out


def chain_state(s: Scan, members: Iterable[str]) -> Optional[bool]:
    """Whether the events about `members` are all in chains the logs hold
    intact; None when none of them is in a chain."""
    picked = about(s.log, set(members))
    used = {s.sealed[i][0] for i in picked if i in s.sealed}
    if not used:
        return None
    chains = s.checker.verdict().chains
    return all(chains[cid].intact for cid in used) and all(i in s.sealed for i in picked)


def chain_anchored(s: Scan, members: Iterable[str]) -> bool:
    """Whether every event about `members` is in a chain that reaches the end
    kept in the anchors: only then does the chain say who wrote them."""
    picked = about(s.log, set(members))
    if not picked or any(i not in s.sealed for i in picked):
        return False
    chains = s.checker.verdict().chains
    return all(chains[s.sealed[i][0]].intact and chains[s.sealed[i][0]].anchored for i in picked)


# ---- the bundle -----------------------------------------------------------------------
def default_name(c: Campaign, now: float) -> str:
    stamp = datetime.fromtimestamp(now, timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    return "evidence-" + re.sub(r"[^A-Za-z0-9.-]", "_", c.id) + f"-{stamp}.zip"


def bundle(s: Scan, c: Campaign, out: str, now: float, keyed: bool = False, version: str = "") -> Dict[str, object]:
    """Write the evidence bundle for `c` to the new file `out` (never over an
    existing one). Returns what it holds."""
    picked = about(s.log, set(c.members))
    verdict = s.checker.verdict(os.path.basename)
    texts, lines, unsealed, used = [], [], [], {}
    for n, i in enumerate(picked, 1):
        texts.append(s.log.sources[i][2])
        got = s.sealed.get(i)
        if got is None:
            unsealed.append(n)
            continue
        cid, seq, own = got
        lines.append({"line": n, "chain": cid, "seq": seq, "hash": own})
        used.setdefault(cid, verdict.chains[cid])
    timeline = render_campaign(s.log, c) if len(c.members) > 1 else render_client(s.log, c.members[0])
    intact = all(r.intact for r in used.values())
    anchored = chain_anchored(s, c.members)
    chain = {"checked": _iso(now), "keyed": keyed, "anchored": anchored,
             "files": [{"name": os.path.basename(p), "sha256": d, "lines": n} for p, d, n in s.digests],
             "chains": {cid: r.as_dict() for cid, r in used.items()}, "events": lines, "unchained": unsealed}
    files = {        # events.jsonl holds the lines' bytes as logged; the rest is UTF-8 text
        "README.txt": _readme(c, s, len(picked), used, unsealed, keyed, now, version, anchored).encode("utf-8",
                                                                                                       "replace"),
        "events.jsonl": "".join(t + "\n" for t in texts).encode("utf-8", "surrogateescape"),
        "timeline.txt": "".join(line + "\n" for line in timeline).encode("utf-8", "replace"),
        "chain.json": (json.dumps(chain, indent=1) + "\n").encode("utf-8"),
    }
    files["SHA256SUMS"] = "".join(f"{hashlib.sha256(body).hexdigest()}  {name}\n"
                                  for name, body in files.items()).encode("utf-8")
    stamp = datetime.fromtimestamp(now, timezone.utc).timetuple()[:6]
    with open(out, "xb") as f, zipfile.ZipFile(f, "w", zipfile.ZIP_DEFLATED) as z:
        for name, body in files.items():
            info = zipfile.ZipInfo(name, date_time=stamp)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16           # a plain file, never executable
            z.writestr(info, body)
    return {"path": out, "campaign": c.id, "members": c.members, "events": len(picked), "chains": len(used),
            "intact": intact and not unsealed, "unchained": len(unsealed), "anchored": anchored}


def _readme(c: Campaign, s: Scan, count: int, used: Dict[str, ChainReport], unsealed: List[int], keyed: bool,
            now: float, version: str, anchored: bool = False) -> str:
    what = f"campaign {shown(c.id)}" if len(c.members) > 1 else f"client {shown(c.id)}"
    out = [f"artex-shield evidence: {what}", "",
           f"Made {_iso(now)} by artex-shield {version}".rstrip() + " from these event logs:"]
    for path, digest, lines in s.digests:
        out.append(f"  {shown(os.path.basename(path))}  {lines} lines  sha256 {digest}")
    out += ["", f"Addresses ({len(c.members)}): " + ", ".join(map(shown, c.members)),
            f"Activity: {_iso(c.start)} to {_iso(c.end)} (UTC)", "",
            "Files",
            f"  events.jsonl  the {count} events about these addresses, exactly as logged, in log order",
            "  timeline.txt  what each address did, in order, as `artex-shield timeline` shows it",
            "  chain.json    the hash chain those events belong to, checked over the whole logs",
            "  SHA256SUMS    the SHA-256 of each file here: sha256sum -c SHA256SUMS", "",
            "The hash chain"]
    if not used:
        out.append("  These events carry no chain: the log was written with event_chain off.")
    else:
        for cid, r in used.items():
            state = "intact" if r.intact else f"NOT intact ({len(r.problems)} problem(s): see chain.json)"
            out.append(f"  chain {cid}: seq {r.first} to {r.last} in the logs, {state}")
        if unsealed:
            out.append(f"  {len(unsealed)} of the events here carry no chain: they are not covered.")
        out.append("  Checked against the chains' ends kept apart from the log (anchors): " + ("yes." if anchored else
                   "no. Without them, a chain shows only that the lines agree with each other."))
        how = ("HMAC-SHA256, under a secret the site keeps, of" if keyed else "SHA-256 of")
        out += ["",
                "  Each event carries chain, seq and prev. prev is the " + how + " the event line before it in",
                "  its chain, as written. chain.json gives each event's seq and its own hash. "
                + ("Anyone can check that" if not keyed else "The site can show that"),
                "  an event here hashes to what chain.json says, and that the next one in its chain, when it is",
                "  here too, names that hash as prev. The events between them are about other clients and are",
                "  left out. The site keeps the whole logs and checks them with `artex-shield verify-log`."]
    out += ["", "Times are UTC. Nothing in this bundle is executable: it is plain text and JSON."]
    return "\n".join(out) + "\n"
