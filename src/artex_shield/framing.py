"""Why a server refused a request for its framing: whether two servers could
have read where it ends in two ways (Config.framing_probes).

ARTEX's desync_probe (wire/attack_v2.go) sends one request with another
hidden in its body in six forms: Content-Length beside Transfer-Encoding,
twice; Transfer-Encoding with a vertical tab, a tab or a space before the
colon; and two Content-Length headers. A server that refuses such a request
answers it before any app or middleware runs, so the server has to say so:
artex-shield-proxy does. What it says is a kind, one of FRAMING_KINDS, worked
out here from the request's head as it came.
"""
from __future__ import annotations

import re
from typing import List

from .signatures import FRAMING_KINDS

__all__ = ["FRAMING_KINDS", "framing_kind"]

_NAMES = (b"transfer-encoding", b"content-length")
_NOT_TOKEN = re.compile(rb"[^!#$%&'*+.^_`|~0-9A-Za-z-]+")
_CONTROL = re.compile(rb"[\x00-\x08\x0a-\x1f\x7f]")


def _names_framing(line: bytes) -> bool:
    """Whether this line's name is one of _NAMES once what no header name may
    hold is taken out of it."""
    return _NOT_TOKEN.sub(b"", line.partition(b":")[0]).lower() in _NAMES


def framing_kind(head: bytes) -> str:
    """The kind of ambiguity in a request's head, or "" for none: a request
    refused for anything else. `head` is the request line and the headers as
    they came; what follows the first empty line is not read. The first line
    that cannot be a Transfer-Encoding or Content-Length header, but would be
    one to a server that looks less closely, decides; without one, what the
    two headers say does."""
    lines = head.split(b"\r\n")
    coding: List[bytes] = []
    lengths: List[bytes] = []
    before = b""
    for line in lines[1:]:
        if not line:
            break
        name, colon, value = line.partition(b":")
        low = name.lower()
        folded = line[:1] in (b" ", b"\t")
        if folded or b"\r" in line or b"\n" in line:
            if any(_names_framing(piece) for piece in re.split(rb"[\r\n]", line)) or folded and _names_framing(before):
                return "line-break"
        elif low in _NAMES and colon:
            if _CONTROL.search(value):
                return "te-value" if low == _NAMES[0] else "cl-value"
            (coding if low == _NAMES[0] else lengths).append(value.strip(b" \t"))
        elif _names_framing(line):
            after = low[len(_NAMES[0]):] if low.startswith(_NAMES[0]) else (
                low[len(_NAMES[1]):] if low.startswith(_NAMES[1]) else b"?")
            return ("name-other" if not colon or not after or after.strip(b" \t") else
                    "name-tab" if b"\t" in after else "name-space")
        if not folded:
            before = line
    codings = [c.strip(b" \t").lower() for value in coding for c in value.split(b",") if c.strip(b" \t")]
    if codings:
        if lengths:
            return "cl-te"
        if lines[0].endswith(b" HTTP/1.0"):
            return "te-http10"
        return "" if codings == [b"chunked"] else "te-value"
    if len(lengths) > 1 or lengths and b"," in lengths[0]:
        return "cl-cl"
    return "cl-value" if lengths and not re.fullmatch(rb"[0-9]{1,18}", lengths[0]) else ""
