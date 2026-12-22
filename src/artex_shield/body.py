"""What a request body says, as the app behind the shield would read it, for
payload matching (Config.inspect_body), and in which encoding it says it, for
Config.encoding_probes.

ARTEX's waf_differential tool resends a request a filter blocked in up to 16
disguises (wire/waf_evasion.go): a form body in IBM037, IBM500 or UTF-16 with
the charset declared, JSON strings written as \\uXXXX escapes, a multipart
form with a quoted boundary, odd spacing or odd case, a parameter sent twice
with a harmless value first or last. So a body is read the way a server reads
it before anything is matched: the charset undone, then the escapes, then
each field on its own and repeated ones joined as well.

Nothing here fails on a broken or cut-off body: it reads what is there. A
real JSON parser would not do. It drops all but one of a repeated key, and
it reads nothing of a body cut at inspect_body_limit.
"""
from __future__ import annotations

import re
from typing import Callable, Dict, List, Optional, Tuple

from .signatures import BODY_CHARSETS, EBCDIC
from .util import _decode, _halfwidth

_Entry = Tuple[str, str]             # the field a text belongs to ("" for none), and the text
_STRUCTURE = re.compile(r'["{}\[\],]')
_STRING_STOP = re.compile(r'["\\]')
_HEX4 = re.compile(r"[0-9A-Fa-f]{4}")
_ESCAPES = {"b": "\b", "f": "\f", "n": "\n", "r": "\r", "t": "\t"}
_BLANK = " \t\r\n"
_BREAKS = re.compile(r"[\r\n]")
_NOT_PRINTED = re.compile(r"[^\x21-\x7e]")
FORM, MULTIPART = "application/x-www-form-urlencoded", "multipart/form-data"
# How a body is written, for spelling(): one of these charsets, or 0, plus a bit for each thing that is unusual.
_CHARSET_CODES = {"ibm037": 1, "ibm500": 2, "utf-16be": 3, "utf-16le": 4}
_QUOTED, _EXTRA, _ESCAPED, _CASE, _BLANKS = 8, 16, 32, 64, 128
_QUOTED_PARAM = re.compile(r';[ \t]*(?:charset|boundary)[ \t]*=[ \t]*"', re.I)
_JSON_ESCAPE = re.compile(r"\\(?:u00([3-7][0-9A-Fa-f])|[\s\S])")
_DISPOSITION = re.compile(rb"(?:^|\n)(content-disposition)([ \t]*):([ \t]*)", re.I)
_ODD_CASE = re.compile(rb"[a-z][A-Z]")


def header_params(value: str) -> Tuple[str, Dict[str, str]]:
    """`form-data; name="a"; filename="b"` as ("form-data", {"name": "a",
    "filename": "b"}): names in lower case, the first of a repeated one kept.
    A `;` inside quotes is part of the value; splitting on it would let
    `x="; filename=y"` pass a field off as an upload."""
    base, _, rest = value.partition(";")
    params: Dict[str, str] = {}
    i, n = 0, len(rest)
    while i < n:
        semi, eq = rest.find(";", i), rest.find("=", i)
        if eq < 0:
            break
        if 0 <= semi < eq:                          # words with no value: on to the one that has one
            i = rest.rfind(";", i, eq) + 1
        name = rest[i:eq].strip(_BLANK).lower()
        i = eq + 1
        while i < n and rest[i] in _BLANK:
            i += 1
        if i < n and rest[i] == '"':
            out, i = [], i + 1
            while i < n and rest[i] != '"':
                if rest[i] == "\\" and i + 1 < n and rest[i + 1] in '"\\':
                    i += 1
                out.append(rest[i])
                i += 1
            text = "".join(out)
            end = rest.find(";", i)
        else:
            end = rest.find(";", i)
            text = rest[i:end if end >= 0 else n].strip(_BLANK)
        if name:
            params.setdefault(name, text)
        if end < 0:
            break
        i = end + 1
    return base.strip(_BLANK).lower(), params


def charset_name(charset: str) -> str:
    """The charset a body can be disguised in that a client means by
    `charset` (signatures.BODY_CHARSETS), or "" for any other."""
    return BODY_CHARSETS.get(re.sub(r"[^a-z0-9]", "", charset.lower()), "")


def readings(data: bytes, charset: str) -> List[str]:
    """`data` as text: as UTF-8 always, since an app may ignore the charset
    it was told, and as the charset named, when it is one that disguises.
    UTF-16 with no byte order named is read both ways. With no such charset,
    UTF-16 is recognised by its byte order mark, or by a zero byte in the
    first two, as JSON parsers do."""
    out = [data.decode("utf-8", "replace")]
    name = charset_name(charset)
    if name in EBCDIC:
        table = EBCDIC[name]
        out.append("".join([table[b] for b in data]))
        return out
    head = data[:2]
    if head in (b"\xff\xfe", b"\xfe\xff"):
        orders, data = ["le" if head == b"\xff\xfe" else "be"], data[2:]
    elif name == "utf-16":
        orders = ["be", "le"]
    elif name:
        orders = [name[-2:]]
    elif len(head) == 2 and (head[0] == 0) != (head[1] == 0):
        orders = ["be" if head[0] == 0 else "le"]
    else:
        return out
    return out + [data.decode("utf-16-" + order, "replace") for order in orders]


def _json_string(text: str, i: int) -> Tuple[str, int]:
    """The string whose opening quote is before `i`, escapes undone, and where
    it ends. One that never closes runs to the end of the text."""
    out, n = [], len(text)
    while True:
        m = _STRING_STOP.search(text, i)
        if m is None:
            out.append(text[i:])
            return "".join(out), n
        out.append(text[i:m.start()])
        i = m.end()
        if m.group() == '"':
            return "".join(out), i
        if i >= n:
            return "".join(out), n
        c = text[i]
        i += 1
        if c != "u":
            out.append(_ESCAPES.get(c, c))
            continue
        h = _HEX4.match(text, i)
        if h is None:                               # not an escape: read on as it stands
            out.append("u")
            continue
        code = int(h.group(), 16)
        i += 4
        if 0xD800 <= code < 0xDC00 and text.startswith("\\u", i):
            low = _HEX4.match(text, i + 2)
            if low is not None and 0xDC00 <= int(low.group(), 16) < 0xE000:
                code = 0x10000 + ((code - 0xD800) << 10) + int(low.group(), 16) - 0xDC00
                i += 6
        out.append("\ufffd" if 0xD800 <= code < 0xE000 else chr(code))


def _json(text: str, exempt: Callable[[str], bool]) -> List[_Entry]:
    """Every key and string of a JSON text, each with the key it is under.
    What is under an exempt key, however deep, is left out."""
    out: List[_Entry] = []
    # One per open { or [: is it an object, is everything in it exempt, the key being read, is that key exempt.
    stack: List[list] = []
    i, n = 0, len(text)
    while True:
        m = _STRUCTURE.search(text, i)
        if m is None:
            return out
        i, c = m.end(), m.group()
        top = stack[-1] if stack else None
        if c == '"':
            s, i = _json_string(text, i)
            if top is None:
                out.append(("", s))
                continue
            if top[0]:
                j = i
                while j < n and text[j] in _BLANK:
                    j += 1
                if j < n and text[j] == ":":
                    top[2], top[3], i = s, exempt(s), j + 1
                    if not top[1]:
                        out.append((s, s))
                    continue
            if not top[1] and not top[3]:
                out.append((top[2], s))
        elif c in "{[":
            stack.append([c == "{", top is not None and (top[1] or top[3]), top[2] if top is not None else "", False])
        elif c == ",":
            if top is not None and top[0]:
                top[2], top[3] = "", False
        elif stack:
            stack.pop()


def _joined(values: Dict[str, List[str]]) -> List[_Entry]:
    """Each field sent more than once, its values joined with commas, as
    ASP.NET hands them to the app: half a payload in each is one there."""
    return [(name, ",".join(sent)) for name, sent in values.items() if len(sent) > 1]


def _form(text: str, exempt: Callable[[str], bool]) -> List[_Entry]:
    out: List[_Entry] = []
    values: Dict[str, List[str]] = {}
    for pair in text.split("&"):
        if not pair:
            continue
        name, _, value = pair.partition("=")
        name = _decode(name)
        out.append((name, name))
        if not exempt(name):
            value = _decode(value)
            out.append((name, value))
            values.setdefault(name, []).append(value)
    return out + _joined(values)


def _multipart(data: bytes, boundary: str, exempt: Callable[[str], bool]) -> List[_Entry]:
    """The fields of a multipart form. A part with a file name is an upload:
    its name is read, what is in it is not."""
    out: List[_Entry] = []
    values: Dict[str, List[str]] = {}
    delim = b"--" + boundary.encode("latin-1", "replace")
    at = 0 if data.startswith(delim) else data.find(b"\n" + delim) + 1
    if at == 0 and not data.startswith(delim):
        return out
    while True:
        start = at + len(delim)
        if data[start:start + 2] == b"--":
            break
        after = data.find(b"\n" + delim, start)
        part = data[start:after if after >= 0 else len(data)]
        lines: List[List[str]] = []
        i = part.find(b"\n") + 1
        value: Optional[bytes] = None
        while i > 0:
            end = part.find(b"\n", i)
            if end < 0:                             # the headers never end: cut off
                break
            line = part[i:end].rstrip(b"\r").decode("utf-8", "replace")
            i = end + 1
            if not line:
                value = part[i:]
                break
            if line[0] in " \t" and lines:          # a folded line goes on with the one before
                lines[-1].append(line)
            else:
                lines.append([line])
        if value is not None:
            if after >= 0 and value.endswith(b"\r"):
                value = value[:-1]
            head: Dict[str, str] = {}
            for pieces in lines:
                key, _, text = "".join(pieces).partition(":")
                head.setdefault(key.strip(_BLANK).lower(), text)
            params = header_params(head.get("content-disposition", ""))[1]
            name = params.get("name", "")
            out.append((name, name))
            if "filename" in params:
                out.append((name, params["filename"]))
            elif not exempt(name):
                texts = readings(value, header_params(head.get("content-type", ""))[1].get("charset", ""))
                out += [(name, text) for text in texts]
                values.setdefault(name, []).append(texts[-1])
        if after < 0:
            break
        at = after + 1
    return out + _joined(values)


def flat(text: str) -> str:
    """`text` with its line breaks as spaces, but for the first when what
    comes before it can be one value. A shell takes a line break for a
    separator, and `127.0.0.1` followed by a line `id -a` is an injection; a
    message with a line `curl https://...` is someone saying what they ran.
    So the break stays after ASCII with no space or tab in it that does not
    end like a sentence or a greeting ("Hi,"); a line in a script written
    without spaces is no value either. Fullwidth characters count as the
    ASCII they stand for, as payloads are read."""
    m = _BREAKS.search(text)
    if m is None:
        return text
    at = m.start()
    head = _halfwidth(text[:at])
    if head.isascii() and " " not in head and "\t" not in head and not head.endswith((",", ".", ":", ";", "!", "?")):
        while at < len(text) and text[at] in "\r\n":
            at += 1
        return text[:at] + _BREAKS.sub(" ", text[at:])
    return _BREAKS.sub(" ", text)


def field_label(name: str) -> str:
    """The field's name for an event: 64 characters, printable ASCII."""
    return _NOT_PRINTED.sub(".", name)[:64]


def exempts(fields: List[str]) -> Callable[[str], bool]:
    """Whether a field name is exempt: the whole of it, or any part between
    dots and brackets (`post[content]` for `content`), whatever its case."""
    names = {f.lower() for f in fields}
    if not names:
        return lambda name: False

    def exempt(name: str) -> bool:
        low = name.lower()
        return low in names or any(part in names for part in re.split(r"[\[\].]", low) if part)
    return exempt


_RPC_INT = re.compile(r"-?(?:0|[1-9][0-9]{0,14})(?=[ \t\r\n,}])")
_RPC_TEXT = re.compile(r"[ !#-\[\]-~]{1,64}")


def rpc_call(data: bytes) -> Optional[Tuple[Optional[str], str]]:
    """The id and method of a JSON-RPC request, for the decoy MCP endpoint
    (decoys.mcp_reply); None for anything else. The id is as it goes back in
    the answer: a whole number of up to 15 digits, or a string of up to 64
    printable ASCII characters without " and \\, in its quotes; "" for one that
    is none of these, None when there is none (a notification). Only the
    object's own members are read, the first of each name."""
    text = data.decode("utf-8", "replace").strip(_BLANK)
    if text[:1] != "{":
        return None
    ident: Optional[str] = None
    method: Optional[str] = None
    i, n, depth = 1, len(text), 1
    while depth:
        m = _STRUCTURE.search(text, i)
        if m is None:
            break
        i, c = m.end(), m.group()
        if c != '"':
            depth += {"{": 1, "[": 1, "}": -1, "]": -1}.get(c, 0)
            continue
        name, i = _json_string(text, i)
        if depth != 1:
            continue
        j = i
        while j < n and text[j] in _BLANK:
            j += 1
        if j >= n or text[j] != ":":
            continue                                # a value
        j += 1
        while j < n and text[j] in _BLANK:
            j += 1
        i = j
        if name == "method" and method is None:
            method = ""
            if text[j:j + 1] == '"':
                method, i = _json_string(text, j + 1)
        elif name == "id" and ident is None:
            ident = ""
            number = _RPC_INT.match(text, j)
            if text[j:j + 1] == '"':
                value, i = _json_string(text, j + 1)
                ident = f'"{value}"' if _RPC_TEXT.fullmatch(value) else ""
            elif number:
                ident = number.group()
    return (ident, method) if method else None


def _known(base: str) -> Optional[str]:
    """What a body of this type holds: "json", "form", "" when it has to be
    looked at to tell, or None for nothing that is read."""
    return ("json" if "json" in base else "form" if base == FORM else "" if base in ("", "text/plain") else None)


def _looks(text: str) -> str:
    bare = text.strip(_BLANK + "\ufeff")
    return ("json" if bare[:1] in ("{", "[") and bare else
            "form" if "=" in bare and not any(c in bare for c in _BLANK) else "")


def entries(content_type: str, data: bytes, exempt: Callable[[str], bool]) -> List[_Entry]:
    """The texts in a form, multipart or JSON body, each with its field, in
    order. A body that says it is none of these holds none; one that says
    nothing, or text/plain, is taken for JSON or a form if it looks like one."""
    base, params = header_params(content_type)
    if base == MULTIPART:
        boundary = params.get("boundary", "")
        found = _multipart(data, boundary, exempt) if boundary else []
    else:
        found = []
        known = _known(base)
        if known is None:
            return found
        for text in readings(data, params.get("charset", "")):
            kind = known or _looks(text)
            if kind:
                found += _json(text, exempt) if kind == "json" else _form(text, exempt)
    return [(name, flat(text)) for name, text in found if text]


def _needless_escape(text: str) -> bool:
    """Whether a JSON text writes an ASCII letter or digit as an escape.
    Libraries escape quotes, <, >, & and what is not ASCII; none does this."""
    return any(m.group(1) and chr(int(m.group(1), 16)).isalnum() for m in _JSON_ESCAPE.finditer(text))


def spelling(content_type: str, data: bytes) -> Optional[Tuple[int, str]]:
    """How a form, multipart or JSON body is written, and what it says: two
    bodies that say the same in two encodings differ in the first alone. None
    when it is neither, or says nothing.

    How: the charset it is read in, and whether its type has a quoted charset
    or boundary, or a parameter that is neither; whether JSON escapes letters
    or digits; whether a multipart part's Content-Disposition has odd case or
    blanks around its colon. What ordinary clients differ in is left out: a
    charset of utf-8 or none, the boundary, header names in lower or upper
    case. So are the order of the fields, spaces in JSON and its other
    escapes, which are not part of what it says."""
    base, params = header_params(content_type)
    how = _QUOTED if _QUOTED_PARAM.search(content_type) else 0
    if any(name not in ("charset", "boundary") for name in params):
        how |= _EXTRA
    if base == MULTIPART:
        kind, boundary = "multipart", params.get("boundary", "")
        found = _multipart(data, boundary, _none) if boundary else []
        for m in _DISPOSITION.finditer(data):
            how |= (_CASE if _ODD_CASE.search(m.group(1)) else 0) | (
                _BLANKS if m.group(2) or m.group(3) not in (b"", b" ") else 0)
    else:
        known = _known(base)
        if known is None:
            return None
        texts = readings(data, params.get("charset", ""))
        text, name = texts[-1], charset_name(params.get("charset", ""))
        if name in EBCDIC:
            how |= _CHARSET_CODES[name]
        elif len(texts) > 1:                        # UTF-16: which bytes come first, the body says best
            head = data[:2]
            big = (head == b"\xfe\xff" or head != b"\xff\xfe" and
                   (name == "utf-16be" or name != "utf-16le" and head[:1] == b"\0"))
            text = texts[1] if big else text
            how |= _CHARSET_CODES["utf-16be" if big else "utf-16le"]
        kind = known or _looks(text)
        if not kind:
            return None
        found = _json(text, _none) if kind == "json" else _form(text, _none)
        if kind == "json" and _needless_escape(text):
            how |= _ESCAPED
    said = sorted(f"{name}\0{text}" for name, text in found if text)
    return (how, "\1".join([kind] + said)) if said else None


def _none(name: str) -> bool:
    return False
