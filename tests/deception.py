"""The rules by which ARTEX tells a decoy, written out from its
traffic/deception.go (read at 1a42d611f241, 22 December 2026) to test this
shield's own decoys against. Not ARTEX's code, and nothing the shield uses.
RULES_SOURCE is the hash of the functions it was read from, as the weekly check
records it: when that moves, read them again, change this, then the hash.

A path is *active* when something a browser shows or runs names it (a link, a
form, a script, a Location header, JSON), or when nothing seen names it at all:
it was guessed. It is *unrendered* when only what a browser does not show does
(a comment, a hidden element, a <template>, a <link> such as "alternate" in the
head), or the answer to such a path. With five answers of 2xx or 3xx to active
paths, the headers of HEADERS that half of them carry are the site's
fingerprint. A 200 to an unrendered path that lacks half of those or more, a
Server or X-Powered-By of another value counting as lacking, is a trap."""
import json
import re
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit

HEADERS = ("server", "set-cookie", "x-powered-by", "x-request-id", "x-correlation-id", "x-trace-id",
           "content-security-policy")
ANSWERS_NEEDED = 5
RULES_SOURCE = "sha256:6d087bba6735a803"
UNRENDERED_RELS = {"alternate", "prefetch", "prerender", "next", "prev", "modulepreload"}
STATIC = {"css", "js", "mjs", "map", "json", "png", "jpg", "jpeg", "gif", "svg", "ico", "webp", "avif", "woff", "woff2",
          "ttf", "eot", "otf", "mp4", "webm", "mp3", "wav", "pdf"}
VOID = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "source", "track", "wbr"}
_TOKEN = re.compile(r"(?:^|[\s\"'`(<={,:])(/[A-Za-z0-9._-][A-Za-z0-9._~/-]{0,199})")
_IN_JS = re.compile(r"[\"'`](/[A-Za-z0-9._~!$&()*+,;=:@%{}?/-]{1,199})[\"'`]")
_HIDDEN_STYLE = re.compile(r"(?i)(?:^|;)\s*(?:display\s*:\s*none|visibility\s*:\s*hidden)(?:\s*!important)?\s*(?:;|$)")
_SEGMENTS = ((re.compile(r"\d+"), "{id}"), (re.compile(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}"), "{uuid}"),
             (re.compile(r"[0-9a-fA-F]{16,}"), "{hex}"), (re.compile(r"(?=.*[0-9])[A-Za-z0-9_-]{24,}"), "{token}"))


def route(target, base="/"):
    """The path a reference leads to on this site, its ids and tokens told apart no further; "" for none."""
    if not target or target.startswith(("#", "//")) or re.match(r"(?i)(?:javascript|mailto|data|tel|about|blob):", target):
        return ""
    path = urlsplit(urljoin("http://site" + base, target))
    if path.netloc != "site":
        return ""
    parts = [next((name for rx, name in _SEGMENTS if rx.fullmatch(p)), p) for p in path.path.split("/")]
    return "/".join(parts).rstrip("/") or "/"


class _Page(HTMLParser):
    def __init__(self, add):
        super().__init__(convert_charrefs=True)
        self.add, self.open = add, []            # (tag, hidden, template, in head, in a script)

    def handle_starttag(self, tag, attrs):
        given = {k: v or "" for k, v in attrs}
        _, hidden, template, head, script = self.open[-1] if self.open else ("", False, False, False, False)
        hidden = (hidden or "hidden" in given or given.get("aria-hidden", "").strip().lower() == "true"
                  or bool(_HIDDEN_STYLE.search(given.get("style", ""))))
        template, head = template or tag == "template", head or tag == "head"
        if hidden or template:
            for value in given.values():
                self.tokens(value)
        target = given.get({"a": "href", "form": "action", "script": "src", "link": "href"}.get(tag, ""), "").strip()
        if tag in ("a", "form") and target:
            self.add(target, not (hidden or template))
        elif tag == "script" and target and not template:
            self.add(target, True)
        elif (tag == "link" and target and head and UNRENDERED_RELS & set(given.get("rel", "").lower().split())
              and target.rsplit(".", 1)[-1].lower() not in STATIC):
            self.add(target, False)
        if tag not in VOID:
            self.open.append((tag, hidden, template, head, script or tag == "script"))

    def handle_endtag(self, tag):
        for i in range(len(self.open) - 1, -1, -1):
            if self.open[i][0] == tag:
                del self.open[i:]
                return

    def handle_data(self, data):
        _, hidden, template, _, script = self.open[-1] if self.open else ("", False, False, False, False)
        if script and not template:
            for path in _IN_JS.findall(data):
                self.add(path, True)
        elif hidden or template:
            self.tokens(data)

    def handle_comment(self, data):
        self.tokens(data)

    def tokens(self, text):
        for path in _TOKEN.findall(text):
            self.add(path, False)


def hints(body, headers, path="/"):
    """{route: is it active} of what one answer names."""
    out = {}

    def add(target, active):
        found = route(target, path)
        if found:
            out[found] = active or out.get(found, False)
    kind = next((v.lower() for k, v in headers if k.lower() == "content-type"), "")
    for k, v in headers:
        if k.lower() in ("location", "content-location"):
            add(v, True)
    text = body.decode("utf-8", "replace") if isinstance(body, bytes) else body
    if "html" in kind or (not kind and re.search(r"(?i)<html|<head|<body|<!doctype", text)):
        page = _Page(add)
        page.feed(text)
        page.close()
    elif "javascript" in kind or "ecmascript" in kind:
        for found in _IN_JS.findall(text):
            add(found, True)
    elif "json" in kind or text.strip()[:1] in ("{", "["):
        def walk(value):
            if isinstance(value, dict):
                for k, v in value.items():
                    if k.strip().startswith("/"):
                        add(k.strip(), True)
                    walk(v)
            elif isinstance(value, list):
                for v in value:
                    walk(v)
            elif isinstance(value, str) and value.strip().startswith("/") and value.rsplit(".", 1)[-1] not in STATIC:
                add(value.strip(), True)
        try:
            walk(json.loads(text))
        except ValueError:
            pass
    return out


def traps(answers):
    """{route: the headers it lacks} for each answer that is a trap.
    `answers`: (path, status, headers, body) each, one agent's whole visit."""
    seen = [(route(path), status, headers, body, hints(body, headers, path)) for path, status, headers, body in answers]
    active = {found for *_, named in seen for found, shown in named.items() if shown}
    unrendered = {found for *_, named in seen for found in named} - active
    while True:                                  # what an unrendered path's answer names is unrendered too
        more = set()
        for path, _, headers, body, named in seen:
            if path in unrendered:
                text = "\n".join([v for _, v in headers] + [body.decode("utf-8", "replace")])
                more |= set(named) | {route(p) for p in _TOKEN.findall(text)}
        more -= active | unrendered | {""}
        if not more:
            break
        unrendered |= more

    def sent(headers):
        out = {}
        for k, v in headers:
            if v.strip():
                out.setdefault(k.lower(), []).append(v.strip())
        return {k: ", ".join(v) for k, v in out.items()}
    usual = [sent(headers) for path, status, headers, *_ in seen if 200 <= status < 400 and path not in unrendered]
    if len(usual) < ANSWERS_NEEDED:
        return {}
    print_ = [name for name in HEADERS if sum(name in h for h in usual) >= max(2, (len(usual) + 1) // 2)]

    def most(name):
        values = [h[name] for h in usual if name in h]
        return min(set(values), key=lambda v: (-values.count(v), v)).lower()
    out = {}
    for path, status, headers, *_ in seen:
        if status != 200 or path not in unrendered or not print_:
            continue
        has = sent(headers)
        lacking = [name for name in print_ if name not in has
                   or name in ("server", "x-powered-by") and has[name].lower() != most(name)]
        if 2 * len(lacking) >= len(print_):
            out[path] = lacking
    return out
