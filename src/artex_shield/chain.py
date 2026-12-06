"""The tamper-evident event log (Config.event_chain).

Each event a writer writes carries three more fields, last: `chain` (16 hex
digits, made at random when the writer starts), `seq` (0, 1, 2, ... in that
chain) and `prev` (64 hex digits: zeros for seq 0, otherwise the link of the
event before it in the chain). An event's link is the SHA-256 of its line,
the JSON text exactly as written, as UTF-8; with a secret, the HMAC-SHA256 of
it under the secret. Changing, adding or taking out a line breaks the chain
from there on, which `artex-shield verify-log` (evidence.py) finds. Only the
event's JSON is covered, not what a logger writes around it.

A writer is one process here (each worker of a server has its own chain);
the PHP port keeps one chain in its store for every PHP worker, and the
OpenResty port one per nginx worker.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import threading
from typing import Callable, Optional

ZERO = "0" * 64


def link(text: str, secret: str = "") -> str:
    """The link of the event line `text`: its SHA-256, or with `secret` its
    HMAC-SHA256, in lower-case hex. A line read back with
    errors="surrogateescape" hashes as the bytes that were written."""
    data = text.encode("utf-8", "surrogateescape")     # a line read back with bytes that were not UTF-8 hashes as written
    if secret:
        return hmac.new(secret.encode("utf-8"), data, hashlib.sha256).hexdigest()
    return hashlib.sha256(data).hexdigest()


class Chain:
    """One writer's chain."""
    __slots__ = ("id", "seq", "prev", "secret", "lock")

    def __init__(self, secret: str = "", cid: Optional[str] = None):
        self.id = cid or secrets.token_hex(8)
        self.seq = -1
        self.prev = ZERO
        self.secret = secret
        self.lock = threading.Lock()

    def seal(self, event: dict) -> str:
        """Add chain, seq and prev to `event` and return its line. The caller
        writes the lines in the order they were sealed (see write())."""
        self.seq += 1
        event["chain"], event["seq"], event["prev"] = self.id, self.seq, self.prev
        text = json.dumps(event, separators=(",", ":"))
        self.prev = link(text, self.secret)
        return text

    def write(self, event: dict, out: Callable[[str], None]) -> str:
        """Seal `event` and hand its line to `out`, one event at a time."""
        with self.lock:
            text = self.seal(event)
            out(text)
        return text
