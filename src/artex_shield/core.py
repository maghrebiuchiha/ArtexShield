"""Configuration, tracking, sensors and fire control."""
from __future__ import annotations

import base64
import binascii
import json
import logging
import math
import re
import secrets
import statistics
import threading
import time
from array import array
from collections import OrderedDict
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Callable, Dict, Iterable, List, Mapping, Optional, Set, Tuple

from . import client_check as _cc
from .body import FORM, MULTIPART, charset_name, entries, exempts, field_label, header_params, spelling
from .chain import Chain
from .decoys import (GIT_DECOY_PLACES, LURE_NAME, SURFACES, SURFACE_PATHS, TRIPWIRE_CANDIDATES, GitDecoy, Tripwire,
                     callback_domain, dress, git_decoy_reply, header_sample, lure_tokens, make_git_decoy, make_lures,
                     mcp_reply, read_tripwire, site_headers, surface_reply, tripwire_field, tripwire_openapi,
                     tripwire_openapi_reply, tripwire_token)
from .signatures import (AI_PATHS, AMZ_HEADER_PREFIX, AMZ_HEADER_SKIP, ARTIFACT_LISTING, ASSESSMENT_UA, AWS_SIGNATURE,
                         BROWSER_UA, CACHE_BUSTER_NAME, CACHE_BUSTER_PARAMS, CRAWLER_UA, FRAMING_KINDS, HARD_UA,
                         MATRIX_METHODS, MISSING_SENSITIVE, ODD_METHODS, OOB, OPENING_PROBE_PATHS, PAYLOADS,
                         RACE_METHODS, RECON_PATHS, RELAY_HEADERS, S3_HOST, SEARCH_PARAMS, SEARCH_PATH, SENSITIVE_PATHS,
                         SERIALIZED_ARTIFACT, SOFT_METHODS, SOFT_UA, TRACKING_PARAMS, TRACKING_PARAM_PREFIXES,
                         TRIPWIRE_TOKEN, WORDLIST_PATHS)
from .util import (_ASCII_LOWER, _decode, _extension, _file_lock, _halfwidth, _host_under, _hosts, _hop_ip, _in_nets,
                   _induced, _is_network, _key_in_nets, _nets, _norm_path, _own_page, _param_names, _prefixes,
                   _read_state, _strip_sql_comments, _track_key, _ts, _under, _url_texts, _usable_ip, _wider,
                   _write_atomic)

_Hit = Tuple[str, float, bool]       # label, points, soft?
_UNPRINTABLE = re.compile(r"[^\x20-\x7e]")
_MISSING_MEMORY = 128                # missing paths remembered per client, so repeats are not recounted
_NOT_FOUND_MEMORY = 512              # newly missing paths' times kept for the enumeration window
_MATRIX_MEMORY = 64                  # paths per client whose methods are being watched
_MATRIX_REFUSED = (404, 405, 501)    # answers that turn a method down
_PARAM_MEMORY = 16                   # paths per client whose parameter names are being counted
_PARAM_TEACH = 16                    # names a request from the site's own pages makes known
_KNOWN_MEMORY = 4096                 # parameter names known to be the site's, most recently made known kept
_KNOWN_TTL = 7 * 86400.0             # how long a name stays known after a page of the site last sent it
_KNOWN_REFRESH = 86400.0             # a known name's time is renewed at most once a day
# What a repository dumper fetches first under a .git/: the directory itself (for
# a listing), HEAD, config and index; anything under objects/ is 16.
_GIT_KINDS = {"": 1, "HEAD": 2, "config": 4, "index": 8}
_GIT_FIRED = 32                      # behavior:git-dumper has fired in this window
_ENCODING_BODY = 16384               # how much of a body is read to tell what it says (Config.encoding_probes)
_ENCODING_MEMORY = 16                # requests with a body per client whose encodings are being told apart
_ENCODING_WINDOW = 600.0             # for this long
_RACE_LEAST, _RACE_MOST = 8, 32      # what Config.race_threshold may be
_RACE_BODY = 16384                   # a body this long or longer is not told apart from another
_RACE_MEMORY = 8                     # requests per client whose copies are being counted
_RACE_WINDOW = 0.2                   # copies this close together arrive "at once"
_FRAMING_WINDOW = 600.0              # how long a kind of refused framing is remembered (Config.framing_probes)
_AI_LEAST, _AI_MEMORY = 3, 16        # what Config.ai_recon_threshold may be, and AI paths remembered per client
_AI_WINDOW = 600.0                   # for this long
_SITE_SAMPLES, _SITE_TTL = 16, 3600.0    # the site's answers its decoys' headers are learned from, and for how long
_CAMPAIGN_SIZE = 64                  # addresses one campaign holds
_SEQ_MEMORY = 32                     # paths in a client's sequence (Config.sequence_window)


def _printable(data: "Optional[str | bytes]", limit: int = 1024) -> str:
    """The first `limit` characters (bytes, for a body) of what a client sent,
    each one outside printable ASCII written as ".", for an event."""
    if not data:
        return ""
    text = data[:limit].decode("latin-1") if isinstance(data, bytes) else data[:limit]
    return _UNPRINTABLE.sub(".", text)


def _iso(t: float) -> str:
    return datetime.fromtimestamp(t, timezone.utc).isoformat(timespec="seconds")


def _sent(query: str, body: Optional[bytes]) -> Dict[str, str]:
    """What a client signed in to a decoy surface sent, for its event."""
    return {"query": _printable(query), "body": _printable(body)}


def _push(times: "array", t: float, cap: int) -> None:
    """Append to a history, dropping the oldest entries past `cap`."""
    if len(times) >= cap:
        del times[:len(times) - cap + 1]
    times.append(t)


@dataclass
class Engagement:
    """An authorised assessment. ARTEX's own docs say a matching User-Agent
    alone must never justify an allowlist entry, so all three facts must hold:
    the reference, the source range, and the time window."""
    reference: str
    cidrs: List[str]
    start: datetime
    end: datetime

    def covers(self, ref: str, ip: str, now: float) -> bool:
        if ref != self.reference:
            return False
        if not (_ts(self.start) <= now < _ts(self.end)):
            return False
        return _in_nets(ip, _nets(self.cidrs))


@dataclass
class Config:
    mode: str = "monitor"            # "monitor" logs what it would do; "enforce" does it
    throttle_score: float = 50.0
    block_score: float = 100.0
    half_life: float = 600.0         # seconds for a score to halve
    block_ttl: float = 3600.0        # first block; doubles per repeat offence
    max_block_ttl: float = 86400.0
    # Minimum Retry-After. ARTEX's governor gives up on a request when Retry-After
    # exceeds its profile's MaxDelay (10 s / 30 s / 60 s in egress/egress.go).
    retry_after: int = 120
    ignored_throttle_points: float = 5.0
    trusted_proxies: List[str] = field(default_factory=list)   # CIDRs allowed to set X-Forwarded-For
    allow_cidrs: List[str] = field(default_factory=list)       # never scored (monitors, partners)
    exempt_paths: List[str] = field(default_factory=list)      # these paths and what is under them: never scored
    engagements: List[Engagement] = field(default_factory=list)
    canary_paths: List[str] = field(default_factory=list)      # see make_canaries()
    # Decoy downloads (see make_debug_build()): fetching one blocks at once,
    # whatever block_score is.
    debug_build_paths: List[str] = field(default_factory=list)
    # Archive-only tripwires, off unless listed (see make_archive_path()):
    # paths a web archive captured and your site no longer has or links to.
    # Only someone reading the archive's list of your URLs knows them, so a
    # request for one is a hard signal (decoy:archive-url, 100).
    archive_paths: List[str] = field(default_factory=list)
    # Body inspection, off by default: attack payloads in form, multipart and
    # JSON bodies, matched as those in the URL are, in the first
    # inspect_body_limit bytes. The body is read as the app would read it
    # first (see body.py): IBM037, IBM500 and UTF-16 decoded, JSON escapes
    # undone, repeated fields joined; the contents of uploaded files are not
    # looked at. The first kind of payload in a body scores 50 (body:sqli,
    # body:xss, ...) and any other 0, so one body never blocks on its own.
    # body:field=<name> says where it was. Where people write code or HTML
    # on purpose (an editor, a snippet, a developer's ticket), list the path
    # in body_exempt_paths or the field in body_exempt_fields: the whole name,
    # or any part between dots and brackets, and any key above it in JSON.
    # Every byte is matched, at up to 1.5 ms a KB: a larger limit lets one
    # client's bodies take more of everyone's time.
    inspect_body: bool = False
    inspect_body_limit: int = 16384
    body_exempt_paths: List[str] = field(default_factory=list)
    body_exempt_fields: List[str] = field(default_factory=list)
    # Encoding disguises, off by default: two hard signals, 60 points each.
    # A form (application/x-www-form-urlencoded or multipart/form-data) whose
    # Content-Type declares the charset IBM037, IBM500 or UTF-16
    # (encoding:form-ibm037, -ibm500, -utf-16): no browser sends one, and a
    # filter that does not decode it reads noise. And one request sent in
    # three different encodings by one client within ten minutes
    # (encoding:variants), told by what its body says: the charset, quoted or
    # added Content-Type parameters, letters written as JSON escapes, odd
    # multipart headers. The first 16 KB of a body are read for it. A site
    # that does take such forms, from a mainframe say, lists where in
    # encoding_ignore_prefixes: neither counts there.
    encoding_probes: bool = False
    encoding_ignore_prefixes: List[str] = field(default_factory=list)
    # Race bursts, off unless set: how many times a client may send one and the
    # same POST, PUT, PATCH or DELETE within a fifth of a second before it
    # counts as an attempt to win a race (behavior:race-burst, 40, hard). The
    # same means everything is: path, query, headers (cookies too) and body;
    # one whose body is not seen whole, or is 16 KB or longer, never counts.
    # From 8 to 32: people clicking, clients trying again and uploads in
    # parallel stay well below that, and ARTEX sends 32 at most. 10 is a
    # reasonable setting. One burst stops no one by itself, and what a page of
    # the site says it sent is soft evidence only: some pages send the same
    # query many times at once. This sees a race; it does not prevent one.
    # That takes idempotency keys and locking in the app. Where many identical
    # requests at once are normal (a GraphQL endpoint that programs call),
    # list the path in race_ignore_prefixes.
    race_threshold: int = 0
    race_ignore_prefixes: List[str] = field(default_factory=list)
    # Smuggling probes, off by default: requests that the server in front
    # refused because two servers could read where they end in two ways
    # (Content-Length beside Transfer-Encoding, two lengths, a disguised
    # header name; framing.py). artex-shield-proxy says so by itself, the
    # Node and OpenResty ports when set up to; under a WSGI or ASGI server
    # no one does, as the server answers them. The first kind from a client
    # is a soft signal, 20, however often it comes: a broken client is always
    # broken the same way. Each other kind within ten minutes of it is hard,
    # 60. Nothing changes in what is refused.
    framing_probes: bool = False
    # Sweeps of AI endpoints, off unless set: a client told 404 for this many
    # different paths of an AI surface (signatures.AI_PATHS, from ARTEX's
    # traffic/ai_surface.go) within ten minutes scores 60, a hard signal, when
    # they are of at least two of its kinds (an LLM API, RAG, an MCP server)
    # and at least two of them mean nothing else. From 3 to 16; 5 is a
    # reasonable setting. An LLM or MCP client set up with your address by
    # mistake asks for one kind; dead links to /documents or /collections are
    # of no kind for sure. Paths your site serves never count, nor those under
    # enum_ignore_prefixes; those of the decoy MCP endpoint do.
    ai_recon_threshold: int = 0
    enum_404_threshold: int = 15     # different paths answered 404 inside enum_window
    enum_window: float = 60.0
    rate_limit: int = 240            # requests inside rate_window
    rate_window: float = 60.0
    # Requests the site's own scripts make (Sec-Fetch-Site: same-origin,
    # Sec-Fetch-Mode: cors or same-origin, Sec-Fetch-Dest: empty): a page of
    # widgets refreshing every few seconds sends more than a person browsing.
    # They are counted apart, against this many per rate_window, and left out
    # of the cadence sensor (polling is even by design). 0 counts them with
    # every other request.
    script_rate_limit: int = 960
    cadence_samples: int = 30        # evenly spaced requests = machine pacing
    cadence_min_mean: float = 0.15   # faster than this is the flood sensor's job
    cadence_max_mean: float = 2.0
    cadence_max_cv: float = 0.35
    tls_header: Optional[str] = None           # e.g. "X-JA4", set by your edge proxy
    tls_denylist: Iterable[str] = ()           # fingerprints you captured yourself
    max_tracks: int = 50000
    blocklist_export_path: Optional[str] = None
    blocklist_export_format: str = "nginx"     # "nginx" or "plain"
    logger: str = "artex_shield"
    on_event: Optional[Callable[[dict], None]] = None
    # Most that soft signals (scored once per half-life) can hold between them.
    # Kept below throttle_score so they cannot stop a request without hard
    # evidence beside them. None means 80% of throttle_score.
    soft_cap: Optional[float] = None
    # 404s that never count as path enumeration: under these paths (routes that
    # answer 404 for "no such item"), or with these extensions (a page asking
    # for assets that are gone is not guessing). Recon and dump names still score.
    enum_ignore_prefixes: List[str] = field(default_factory=list)
    enum_ignore_extensions: Iterable[str] = ("js", "mjs", "css", "map", "png", "jpg", "jpeg", "gif", "svg", "webp",
                                             "avif", "ico", "woff", "woff2", "ttf", "otf", "eot", "mp3", "mp4", "webm")
    # False: a request that a web page made the visitor's browser send (see
    # util._induced) is never held against the visitor; if it trips a hard
    # signal that one request is refused. True: score it like any other, which
    # lets anyone who can show your visitors an image tag get them blocked.
    score_induced: bool = False
    # A client can say a page made it send its requests (Sec-Fetch-Site:
    # cross-site, a Referer from elsewhere) and so never be scored. Each
    # address gets this many induced requests answered 404, or refused for a
    # hard signal, per induced_window, counted apart for those that claim the
    # site's own pages embed them (Sec-Fetch-Site: same-origin) and the rest;
    # and 20 times as many induced requests in all. Past either, its induced
    # requests of that kind are refused (behavior:induced-over-budget) until
    # the window ends. Nothing is ever scored or blocked for it, so a page
    # full of dead image links costs a visitor only those images. 0 is off.
    induced_budget: int = 60
    induced_window: float = 600.0
    # Events that can come with every request a client sends (score,
    # throttle, blocked in monitor mode, refuse, decoy): at most this many per
    # address per half_life. The first one after a window carries how many
    # were held back as "held". Blocks are always logged. 0 is no limit.
    event_budget: int = 100
    max_blocks: int = 100000         # most blocks held; past it the ones nearest expiry go first
    # Each block doubles the next one's length (block_ttl, up to max_block_ttl).
    # An address's count of blocks is kept until this long after its last block
    # ends, also when its track is pushed out of the table, so a campaign that
    # resumes days later starts where it left off. Then it is forgotten and the
    # next block is a first one again. unblock() forgets it at once.
    strike_memory: float = 7 * 86400.0
    max_strike_memory: int = 100000  # most addresses remembered; past it the earliest remembered go first
    # IPv6 block widening, off by default. One host can own a /56 or a /48 and
    # move to a fresh /64 for every request. Set this to N (8 is a reasonable
    # start) and when N /64s inside one /56 are blocked at once the /56 is
    # blocked, and the same again from /56 to /48. Off, because a /56 or /48
    # can also be a provider's pool shared by hundreds of customers, who would
    # all be blocked together. 0 is off; 1 is refused.
    v6_escalate_after: int = 0
    # Guessing below enum_404_threshold a minute used to cost nothing for ever.
    # A client gets this many newly missing paths per slow_enum_window; each one
    # past that scores slow_enum_points. 0 switches it off.
    slow_enum_budget: int = 60
    slow_enum_window: float = 3600.0
    slow_enum_points: float = 10.0
    # ARTEX's API recon wordlist (signatures.ARTEX_API_WORDLIST): a client
    # told 404 for this many different paths from it inside wordlist_window
    # scores 60, a hard signal. Only 404s count, so paths your site serves
    # never do, however ordinary (/login, /health). 0 switches it off.
    wordlist_threshold: int = 8
    wordlist_window: float = 600.0
    # The method matrix ARTEX runs on each route it finds: a client trying this
    # many different methods (GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS) on
    # one path within method_matrix_window, most of them answered 404, 405 or
    # 501, scores 40, a hard signal. A method answered otherwise on that path
    # is not turned down, so REST clients never count, and CORS preflights are
    # left out. 0 switches it off.
    method_matrix_threshold: int = 4
    method_matrix_window: float = 300.0
    # Parameter guessing: a client sending this many different query parameter
    # names to one path within param_guess_window, none of them names the
    # site's own pages use, scores 40, a hard signal. Names are learnt from
    # requests the site's pages send (Sec-Fetch-Site: same-origin, or a Referer
    # from the same host). Tracking tags (utm_*, fbclid, gclid, ...),
    # cache-busters and search requests never count. 0 switches it off; at
    # most 64.
    param_guess_threshold: int = 12
    param_guess_window: float = 600.0
    # ARTEX's opening probe: a page fetched, then HEAD on /login, /signup,
    # /app and /docs (signatures.OPENING_PROBE_PATHS), all within this many
    # seconds. 40 points: soft when it is all the client has shown, hard with
    # any other signal (hard points, another soft signal in the last
    # half-life, or one on the same request). 0 switches it off.
    opening_probe_window: float = 10.0
    # Optional client-side check, off by default; see client_check.py. Put
    # client_check_tag(config) on every HTML page first. API requests (under
    # client_check_api_prefixes) that a page's script made then score, softly,
    # when the client loaded pages but never completed the check
    # ("client:no-check"), or when it reported browser automation
    # ("client:automation-reported"). Navigations and image loads are never
    # scored, so visitors without JavaScript are not affected.
    client_check: bool = False
    # Signs the cookie. Give every worker the same secret; None makes a random
    # one per process, which a client's cookie only matches on the worker that set it.
    client_check_secret: Optional[str] = None
    client_check_path: str = "/_artex/check"          # the script is served at this path + ".js"
    client_check_cookie: str = "artex_check"
    client_check_api_prefixes: List[str] = field(default_factory=lambda: ["/api"])
    client_check_grace: float = 30.0   # after a client's first page, how long its API calls may run unchecked
    client_check_ttl: float = 86400.0  # how long a check cookie is good for
    client_check_points: float = 20.0
    # Credential honeytokens (see make_honeytokens): fake API keys and
    # passwords you planted. A request presenting one, in any header (Basic
    # auth included), a cookie, the query, the path or the body, is blocked
    # on the spot. Bodies are read up to honeytoken_body_limit bytes, and
    # only when honeytokens are set.
    honeytokens: Iterable[str] = ()
    honeytoken_body_limit: int = 65536
    # Lure credentials with provenance (see make_lures and lure_tokens): each
    # planted value mapped to the place it was planted. They are watched as
    # honeytokens are, and join them; a request presenting one also gets
    # `lure:<place>` among its hits, so its event says where it was harvested.
    lure_tokens: Mapping[str, str] = field(default_factory=dict)
    # Serialized and bytecode artifact probes, off unless switched on. A 404
    # for a pickle, a joblib bundle or a compiled module under __pycache__/
    # (*.pkl, *.pickle, *.joblib, __pycache__/*.pyc) scores 60, and a 404 for
    # a listing of /backup/, /debug/ or /static/models/ (or of a directory
    # below one) scores 40, both hard. A site that really serves such files
    # lists where in artifact_ignore_prefixes: 404s there never count.
    artifact_probes: bool = False
    artifact_ignore_prefixes: List[str] = field(default_factory=list)
    # git-dumper and the like: a client asking for two of /.git/ (git-dumper's
    # second request, looking for a listing), /.git/HEAD, /.git/config,
    # /.git/index and anything under /.git/objects/ within this many seconds
    # scores 100, a hard signal, on the second request, whatever the site
    # answers. A repository in a subdirectory counts too (/app/.git/HEAD).
    # Once per window. 0 switches it off; 3600 is a reasonable setting.
    git_dumper_window: float = 0.0
    # An inert decoy .git/ (see make_git_decoy), off unless set. Requests for
    # /.git and under it are answered from a fake repository derived from this
    # secret instead of the site, whatever the decision: a client blocked for
    # fetching it still gets the rest, and takes home lure credentials, which
    # join lure_tokens under the places git-config, git-repo and git-history.
    # Allowlisted addresses, exempt paths, verified engagements and requests a
    # page induced are never given the decoy. Decision.decoy says when the
    # adapter answers with decoy_reply().
    git_decoy_secret: Optional[str] = None
    # The hidden-field tripwire (see Shield.tripwire_field), off unless set: a
    # secret of 16 bytes or more. Each client is given tokens of its own,
    # plain text sealed with it, in a hidden form field a browser never sends
    # and in a fake openapi.json. A request carrying one anywhere (a header, a
    # cookie, the query, the path or the body) is blocked on the spot, and its
    # event says where the token was planted (tripwire:form or
    # tripwire:openapi) and, when it was given to another client, which one
    # (tripwire:issued-to=<address>). Bodies are read up to
    # honeytoken_body_limit bytes.
    tripwire_secret: Optional[str] = None
    # Paths where the shield answers with the fake openapi.json itself, never
    # your site: ones your site does not serve, such as /openapi.json or
    # /api/v2/swagger.json. Needs tripwire_secret. Allowlisted addresses,
    # exempt paths, verified engagements, requests a page induced and clients
    # with no address of their own are never given it.
    tripwire_openapi_paths: List[str] = field(default_factory=list)
    # Paths where the shield answers as a small MCP server, never your site:
    # ones your site does not serve, such as /mcp. Fixed JSON: it runs no tool
    # and opens no file. The one file it shows holds a service key, the asking
    # client's own tripwire token, so whoever uses it is blocked
    # (tripwire:mcp). Needs tripwire_secret; given to and kept from the same
    # clients as the fake openapi.json.
    tripwire_mcp_paths: List[str] = field(default_factory=list)
    # Cloud-credential misuse, off unless switched on: for a site that is no
    # cloud service. A request whose Authorization holds an AWS signature
    # (AWS4-HMAC-SHA256, AWS4-ECDSA-P256-SHA256, or the older "AWS <key
    # id>:<signature>"), that carries an X-Amz-* header, or whose Host names an
    # S3 endpoint (s3.<domain> or <bucket>.s3.<domain>) scores 60, a hard
    # signal, once however many of these it shows: someone is trying storage
    # credentials, or an S3 client, on a site with no storage API. The headers
    # AWS sends to ordinary sites never count: CloudFront's X-Amz-Cf-*, SNS's
    # X-Amz-Sns-* and Firehose's X-Amz-Firehose-*. A site that does take such
    # requests says where: cloud_ignore_prefixes (paths, and what is under
    # them) and cloud_ignore_hosts (host names, and the names under them).
    cloud_probes: bool = False
    cloud_ignore_prefixes: List[str] = field(default_factory=list)
    cloud_ignore_hosts: List[str] = field(default_factory=list)
    # Decoy surfaces (see decoys.surface_reply), off unless listed: "admin" (a
    # staff sign-in at /admin/login and a console behind it), "api" (the
    # internal API at /api/internal that the fake openapi.json describes) and
    # "backup" (a listing at /backup/ and the files in it). Only clients the
    # shield is stopping see them, and only in enforce mode: a request there
    # that would be answered 403 or 429 gets the surface's answer instead, so
    # a client that was caught goes on exploring a fake site while everyone
    # else reaches yours. They hold plain HTML, JSON, CSV and text, seeded
    # with tripwire tokens made for that client. A credential the shield
    # planted signs in to the console and opens the API, and each request a
    # blocked client makes on a surface is logged as a "decoy" event, with
    # what it sent once it is signed in. Needs tripwire_secret.
    decoy_surfaces: List[str] = field(default_factory=list)
    # Callback names, off unless set: a domain of yours where nothing real
    # lives, such as cb.example.com. The fake openapi.json and the configs
    # among the decoy surfaces then name hosts under it, <token>.<domain>,
    # each a tripwire token of the client they were made for. A client that
    # later looks one up or connects to it is seen by the domain's DNS query
    # log or by the receiver (artex-shield callbacks), which links it back to
    # that client. Letters are lower-cased and trailing dots dropped. Needs
    # tripwire_secret.
    callback_domain: str = ""
    # Decoys that look like the site, off by default. ARTEX calls an answer a
    # trap when its path was only seen where a browser shows nothing and it
    # lacks the headers the site's other answers carry
    # (traffic/deception.go). With this on, every decoy the shield answers
    # carries them (signatures.SITE_HEADERS and cookies), learned from what the
    # adapters see the site answer: 16 answers, then again an hour later.
    # Request ids, nonces and cookie values are never copied: a decoy gets new
    # ones of the same shape, and its cookies are for its own path alone, so
    # they never reach your site. The decoy surfaces set none of the site's.
    decoy_headers: bool = False
    # Campaign linking, off unless set: a number of seconds. A tripwire token
    # given to one client that comes back from another address within this
    # long of being given puts both in one campaign, and every address in it is
    # blocked, as long as the one that presented it. Campaigns merge when an
    # address in one presents a token of an address in another; the older one
    # keeps its name, c-<the address whose token first linked it>. Up to 64
    # addresses a campaign; one is kept until this long after its last link.
    # Allowlisted addresses are never linked, nor is a request a page induced.
    # Needs tripwire_secret; 86400 is a reasonable setting.
    campaign_window: float = 0.0
    # Sequence linking, off unless set: a number of seconds. Each client's
    # sequence is the paths it was told do not exist, in order (those the
    # enumeration sensor counts: not under enum_ignore_prefixes, not with an
    # extension in enum_ignore_extensions), and, while it is blocked in
    # enforce mode, those it asks for. When an address is blocked, the runs of
    # sequence_length paths in a row in its sequence are kept for this long,
    # and so is each run its sequence ends with as it goes on while blocked.
    # Another address told that sequence_length paths, one after another,
    # do not exist, in the same order as one kept, is carrying on where the
    # blocked one left off: it is blocked (sequence:continues=<the other>),
    # and both join one campaign (as campaign_window says). Pages the site
    # serves are never in anyone's sequence, so visitors browsing the same
    # pages, in whatever order, are never linked. ARTEX's operator moves its
    # agents to another exit address by activating another proxy in its pool;
    # 3600 is a reasonable setting. Needs no tripwire_secret.
    sequence_window: float = 0.0
    # How many missing paths in a row must match, from 3 to 32: more is
    # stricter. A run never holds the same path twice.
    sequence_length: int = 6
    # A tamper-evident event log, off unless set: each event also carries
    # chain (this process's chain, 16 hex digits), seq (its place in it) and
    # prev (the SHA-256 of the event line before it, all zeros for the first),
    # so changing, adding or taking out a line breaks the chain from there.
    # `artex-shield verify-log` checks it. With event_chain_secret, prev is an
    # HMAC-SHA256 under that secret instead, which only its holder can make
    # or check. Each process has a chain of its own.
    event_chain: bool = False
    event_chain_secret: str = ""

    def __post_init__(self):
        if self.mode not in ("monitor", "enforce"):
            raise ValueError("mode must be 'monitor' or 'enforce'")
        for name, least in (("rate_limit", 1), ("cadence_samples", 2), ("enum_404_threshold", 1), ("max_tracks", 1),
                            ("max_blocks", 1), ("max_strike_memory", 1), ("v6_escalate_after", 0),
                            ("slow_enum_budget", 0), ("induced_budget", 0), ("script_rate_limit", 0),
                            ("event_budget", 0),
                            ("wordlist_threshold", 0), ("method_matrix_threshold", 0), ("param_guess_threshold", 0)):
            if getattr(self, name) < least:
                raise ValueError(f"{name} must be at least {least}")
        if self.v6_escalate_after == 1:
            raise ValueError("v6_escalate_after must be 0 (off) or at least 2")
        if self.method_matrix_threshold == 1:
            raise ValueError("method_matrix_threshold must be 0 (off) or at least 2")
        if self.param_guess_threshold == 1 or self.param_guess_threshold > 64:
            raise ValueError("param_guess_threshold must be 0 (off) or from 2 to 64")
        if not self.opening_probe_window >= 0:
            raise ValueError("opening_probe_window must be 0 (off) or positive")
        if not self.git_dumper_window >= 0:
            raise ValueError("git_dumper_window must be 0 (off) or positive")
        if not self.campaign_window >= 0:
            raise ValueError("campaign_window must be 0 (off) or positive")
        if not self.sequence_window >= 0:
            raise ValueError("sequence_window must be 0 (off) or positive")
        if not 3 <= self.sequence_length <= _SEQ_MEMORY:
            raise ValueError(f"sequence_length must be from 3 to {_SEQ_MEMORY}")
        if not self.strike_memory >= 0:
            raise ValueError("strike_memory must be 0 or more")
        for name in ("half_life", "rate_window", "enum_window", "slow_enum_window", "block_ttl", "wordlist_window",
                     "induced_window",
                     "method_matrix_window", "param_guess_window"):
            if not getattr(self, name) > 0:
                raise ValueError(f"{name} must be positive")
        _prefixes(self.exempt_paths, "exempt_paths")
        _prefixes(self.enum_ignore_prefixes, "enum_ignore_prefixes")
        _prefixes(self.artifact_ignore_prefixes, "artifact_ignore_prefixes")
        _prefixes(self.cloud_ignore_prefixes, "cloud_ignore_prefixes")
        _hosts(self.cloud_ignore_hosts, "cloud_ignore_hosts")
        if isinstance(self.honeytokens, str):
            raise ValueError("honeytokens must be a list of values (or make_honeytokens(...)), not one string")
        if isinstance(self.debug_build_paths, str):
            raise ValueError("debug_build_paths must be a list, not one string")
        if isinstance(self.archive_paths, str):
            raise ValueError("archive_paths must be a list, not one string")
        _prefixes(self.archive_paths, "archive_paths")
        _prefixes(self.body_exempt_paths, "body_exempt_paths")
        _prefixes(self.encoding_ignore_prefixes, "encoding_ignore_prefixes")
        _prefixes(self.race_ignore_prefixes, "race_ignore_prefixes")
        if self.race_threshold and not _RACE_LEAST <= self.race_threshold <= _RACE_MOST:
            raise ValueError(f"race_threshold must be 0 (off) or from {_RACE_LEAST} to {_RACE_MOST}: fewer can be a "
                             "person clicking or a client trying again")
        if isinstance(self.body_exempt_fields, str):
            raise ValueError("body_exempt_fields must be a list, not one string")
        for name in self.body_exempt_fields:
            if not isinstance(name, str) or not name.strip():
                raise ValueError("body_exempt_fields: each must be a field's name")
        if self.inspect_body_limit < 1:
            raise ValueError("inspect_body_limit must be at least 1")
        if isinstance(self.lure_tokens, (str, bytes)) or not isinstance(self.lure_tokens, Mapping):
            raise ValueError("lure_tokens must map each planted value to its place (lure_tokens(make_lures(...)))")
        self.lure_tokens = {str(token): str(place) for token, place in self.lure_tokens.items()}
        if self.git_decoy_secret is not None and not isinstance(self.git_decoy_secret, str):
            raise ValueError("git_decoy_secret must be a string")
        if self.tripwire_secret is not None and not isinstance(self.tripwire_secret, str):
            raise ValueError("tripwire_secret must be a string")
        if self.tripwire_secret and len(self.tripwire_secret.encode()) < 16:
            raise ValueError("tripwire_secret must be at least 16 bytes: tokens sealed with a short one could be forged")
        _prefixes(self.tripwire_openapi_paths, "tripwire_openapi_paths")
        if self.tripwire_openapi_paths and not self.tripwire_secret:
            raise ValueError("tripwire_openapi_paths needs tripwire_secret")
        _prefixes(self.tripwire_mcp_paths, "tripwire_mcp_paths")
        if self.tripwire_mcp_paths and not self.tripwire_secret:
            raise ValueError("tripwire_mcp_paths needs tripwire_secret")
        if self.ai_recon_threshold and not _AI_LEAST <= self.ai_recon_threshold <= _AI_MEMORY:
            raise ValueError(f"ai_recon_threshold must be 0 (off) or from {_AI_LEAST} to {_AI_MEMORY}: fewer can be a "
                             "client set up with the wrong address")
        if isinstance(self.decoy_surfaces, str):
            raise ValueError("decoy_surfaces must be a list of names (admin, api, backup), not one string")
        for name in self.decoy_surfaces:
            if name not in SURFACES:
                raise ValueError(f"decoy_surfaces: {name!r} is not one of {', '.join(SURFACES)}")
        if self.decoy_surfaces and not self.tripwire_secret:
            raise ValueError("decoy_surfaces needs tripwire_secret: the credentials they hand out are tripwire tokens")
        self.callback_domain = callback_domain(self.callback_domain)
        if self.callback_domain and not self.tripwire_secret:
            raise ValueError("callback_domain needs tripwire_secret: the names it makes hold tripwire tokens")
        if self.campaign_window and not self.tripwire_secret:
            raise ValueError("campaign_window needs tripwire_secret: campaigns are linked by tripwire tokens")
        if self.event_chain_secret and not self.event_chain:
            raise ValueError("event_chain_secret needs event_chain")
        if self.git_decoy_secret:                   # the decoy repository's lures, unless the same value is given
            for token, place in lure_tokens(make_lures(self.git_decoy_secret, GIT_DECOY_PLACES)).items():
                self.lure_tokens.setdefault(token, place)
        for place in self.lure_tokens.values():
            if not LURE_NAME.match(place):
                raise ValueError(f"lure place {place!r}: lower-case letters, digits and hyphens, up to 32")
        self.honeytokens = tuple(dict.fromkeys([str(t) for t in self.honeytokens] + list(self.lure_tokens)))
        for token in self.honeytokens:
            if len(token) < 12 or any(c.isspace() for c in token):
                raise ValueError(f"honeytoken {token[:4]}... must be at least 12 characters with no whitespace: "
                                 "anything shorter could turn up in ordinary requests")
        if self.honeytoken_body_limit < 0:
            raise ValueError("honeytoken_body_limit must not be negative")
        _prefixes(self.client_check_api_prefixes, "client_check_api_prefixes")
        _prefixes([self.client_check_path], "client_check_path")
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", self.client_check_cookie):
            raise ValueError("client_check_cookie must be 1 to 64 letters, digits, - or _")
        for name in ("client_check_ttl", "client_check_points"):
            if not getattr(self, name) > 0:
                raise ValueError(f"{name} must be positive")
        if self.client_check_grace < 0:
            raise ValueError("client_check_grace must not be negative")
        if not 0 < self.throttle_score <= self.block_score:
            raise ValueError("need 0 < throttle_score <= block_score")
        if self.soft_cap is None:
            self.soft_cap = 0.8 * self.throttle_score
        if not 0 <= self.soft_cap < self.throttle_score:
            raise ValueError("need 0 <= soft_cap < throttle_score")
        for e in self.engagements:
            if e.start.tzinfo is None or e.end.tzinfo is None:
                raise ValueError("engagement start/end must be timezone-aware")


@dataclass
class Decision:
    # "pass" | "throttle" (429, the client may retry later) | "block" (403, the address is blocked)
    # | "refuse" (403 for this one request; nothing is held against the address)
    action: str
    enforced: bool                   # False in monitor mode
    score: float
    hits: List[str]
    ref: str                         # incident reference shown to the client
    ip: str
    retry_after: int = 0
    friendly: bool = False
    induced: bool = False            # a web page, not the person, made the browser send it; pass on to observe()
    method: str = ""                 # the method, as observe() wants it: "" for a CORS preflight and for methods
                                     # outside the method matrix; pass on to observe()
    decoy: str = ""                  # "git", "openapi", "mcp" or a decoy surface ("admin", "api", "backup"): answer
                                     # with Shield.decoy_reply(), not the site and not 403/429, and do not call
                                     # observe()

    @property
    def stop(self) -> bool:
        return self.enforced and self.action != "pass"


class _Track:
    """One client's state. A table holds up to Config.max_tracks of these, and
    whoever controls a /48 can fill it, so they are kept small: each history
    is an array of 8-byte times, oldest first, not a deque of float objects.
    With its entry in the table a track takes about 2 KB after one request,
    and at most about 19 KB with every sensor's memory of it full, so 50,000
    take 100 to 950 MB."""
    __slots__ = ("hard", "soft_points", "updated", "times", "not_found", "slow", "missing_keys", "missing_at",
                 "wordlist_ids", "wordlist_at", "matrix_keys", "matrix_at", "matrix_ok", "matrix_no", "param_keys",
                 "param_at", "param_names", "probe_at", "probe_seen", "git", "enc", "race", "framing", "ai", "soft",
                 "strikes", "strikes_until", "throttled_until", "page_at", "checked_at", "automation_at", "first",
                 "ind_at", "ind_n", "ind_last", "script_at", "script_n", "ev_at", "ev_n", "ev_held", "seq", "seq_at")

    def __init__(self, now: float):
        self.first = now             # its first request, as far as this table remembers
        self.hard = 0.0              # points from signals that repeat on every hit
        self.soft_points = 0.0       # points from once-per-half-life signals, capped at Config.soft_cap
        self.updated = now
        self.times = array("d")      # recent requests; as many as the flood limit needs (Shield._history)
        self.not_found = array("d")  # when each newly missing path was first asked for
        self.slow = array("d")       # the same, kept for the hourly allowance (slow_enum_budget of them)
        self.missing_keys = array("q")   # missing paths already counted (hashes), least recently asked first,
        self.missing_at = array("d")     # and when each was last asked for
        self.wordlist_ids = array("H")   # ARTEX wordlist paths answered 404 (places in WORDLIST_PATHS),
        self.wordlist_at = array("d")    # and when each was first, oldest first
        self.matrix_keys = array("q")    # paths whose methods are watched (hashes), oldest first,
        self.matrix_at = array("d")      # when each began,
        self.matrix_ok = array("B")      # the methods answered there (bits in MATRIX_METHODS' order),
        self.matrix_no = array("B")      # and those turned down
        self.param_keys = array("q")     # paths whose parameter names are counted (hashes), oldest first,
        self.param_at = array("d")       # when each began,
        self.param_names: List[array] = []   # and the names not the site's sent there (hashes)
        self.probe_at = 0.0              # the page fetch that may open ARTEX's opening probe (0: none),
        self.probe_seen = 0              # and the probe paths sent HEAD since (bits in OPENING_PROBE_PATHS' order)
        # When the first .git/ file a dumper asks for came, and which kinds since (_GIT_KINDS, 16 for objects/,
        # _GIT_FIRED).
        self.git: Optional[Tuple[float, int]] = None
        # Its requests with a body (encoding_probes), oldest first: a hash of what each says, when it was first
        # sent, its encoding then (body.spelling), and the second one, the same as the first until there is one.
        self.enc: Optional[Tuple[array, array, array, array]] = None
        # Its POSTs, PUTs, PATCHes and DELETEs of the last moment (race_threshold), the last one sent last: a hash of
        # each, and when its copies came.
        self.race: Optional[List[Tuple[int, array]]] = None
        self.framing: Optional[Dict[str, float]] = None  # kinds of framing refused (framing_probes), and when first
        # AI paths it was told do not exist (ai_recon_threshold), oldest first: a hash of each, when, its kind, and
        # whether it means nothing else.
        self.ai: Optional[List[Tuple[int, float, str, bool]]] = None
        self.soft: Dict[str, float] = {}
        self.strikes = 0                 # blocks so far, each doubling the next one's length,
        self.strikes_until = 0.0         # counted until then: strike_memory after the last block ends
        self.throttled_until = 0.0
        self.page_at: Optional[float] = None         # first HTML page served to this client (client check)
        self.checked_at: Optional[float] = None      # last time it completed the client check
        self.automation_at: Optional[float] = None   # last time that check reported automation
        self.ind_at = 0.0                # when this induced_window began (0: none),
        self.ind_n = [0, 0, 0, 0]        # induced requests in it (embedded by the site's own pages, the rest), then
                                         # those of each answered 404 or refused for a hard signal,
        self.ind_last = 0                # and the kind of the last one, for observe()
        self.script_at = 0.0             # when this rate_window of the site's own scripts' requests began (0: none),
        self.script_n = 0                # and how many came in it
        self.ev_at = 0.0                 # when this half-life of its events began (0: none),
        self.ev_n = 0                    # the events logged in it (Config.event_budget),
        self.ev_held = 0                 # and those held back
        self.seq: Optional[array] = None  # its sequence (sequence_window): missing paths (hashes), oldest first,
        self.seq_at = 0.0                # and when the last was added

    @property
    def score(self) -> float:
        return self.hard + self.soft_points


class _Campaign:
    """Addresses linked by tripwire tokens one presented and another was given
    (Config.campaign_window), or by one carrying on another's sequence
    (Config.sequence_window): up to _CAMPAIGN_SIZE track keys, first linked
    first."""
    __slots__ = ("id", "created", "linked", "members")

    def __init__(self, cid: str, now: float):
        self.id = cid
        self.created = now           # when it was made: of two that merge, the older keeps its name
        self.linked = now            # its last link: it is kept until the longer window after
        self.members: List[str] = []


def _own_script(h: Dict[str, str]) -> bool:
    """A request the site's own script made, as the browser says: fetch or
    XHR from one of its pages."""
    return (h.get("sec-fetch-site", "").strip().lower() == "same-origin"
            and h.get("sec-fetch-mode", "").strip().lower() in ("cors", "same-origin")
            and h.get("sec-fetch-dest", "").strip().lower() == "empty")


def _relayed(lured: List[_Hit]) -> bool:
    """Whether the tripwire token these hits found was given to another
    client and came in the query or the path, where a link carries it."""
    labels = {label for label, _, _ in lured}
    return (bool(labels & {"decoy:tripwire-query", "decoy:tripwire-path"})
            and any(label.startswith("tripwire:issued-to=") for label in labels))


def _ignored_param(name: str) -> bool:
    """A tracking tag or a cache-buster: never a guess."""
    low = name.lower()
    return (low.startswith(TRACKING_PARAM_PREFIXES) or low in TRACKING_PARAMS or low in CACHE_BUSTER_PARAMS
            or bool(CACHE_BUSTER_NAME.search(name)))


class Shield:
    def __init__(self, config: Optional[Config] = None, clock: Callable[[], float] = time.time):
        self.cfg = config or Config()
        self.clock = clock
        self.log = logging.getLogger(self.cfg.logger)
        self._lock = threading.RLock()
        self._local = threading.local()             # what this thread queued under the lock: see _state()
        self._tracks: "OrderedDict[str, _Track]" = OrderedDict()
        self._history = max(self.cfg.rate_limit, self.cfg.cadence_samples)
        self._blocks: Dict[str, float] = {}         # network -> expiry
        self._members: Dict[str, Set[str]] = {}     # wider IPv6 prefix -> blocked networks inside it
        self._wide = 0                              # blocks wider than a /64 now held
        self._pruned = self.clock()
        self._export_lock = threading.Lock()        # one writer of the block file per process
        self._export_due: Optional[float] = None    # when the earliest entry in that file expires
        self._timer: Optional[threading.Timer] = None
        self._trusted = _nets(self.cfg.trusted_proxies)
        self._allowed = _nets(self.cfg.allow_cidrs)
        self._exempt = _prefixes(self.cfg.exempt_paths, "exempt_paths")
        self._enum_skip = _prefixes(self.cfg.enum_ignore_prefixes, "enum_ignore_prefixes")
        self._enum_skip_ext = {str(e).lower().lstrip(".") for e in self.cfg.enum_ignore_extensions}
        self._artifact_skip = _prefixes(self.cfg.artifact_ignore_prefixes, "artifact_ignore_prefixes")
        self._cloud_skip = _prefixes(self.cfg.cloud_ignore_prefixes, "cloud_ignore_prefixes")
        self._cloud_hosts = _hosts(self.cfg.cloud_ignore_hosts, "cloud_ignore_hosts")
        self._canaries = {_norm_path(p) for p in self.cfg.canary_paths}
        self._builds = {_norm_path(p) for p in self.cfg.debug_build_paths}
        self._archive = {_norm_path(p) for p in self.cfg.archive_paths}
        self._body_skip = _prefixes(self.cfg.body_exempt_paths, "body_exempt_paths")
        self._body_exempt = exempts(self.cfg.body_exempt_fields)
        self._encoding_skip = _prefixes(self.cfg.encoding_ignore_prefixes, "encoding_ignore_prefixes")
        self._race_skip = _prefixes(self.cfg.race_ignore_prefixes, "race_ignore_prefixes")
        self._wordlist = {p: i for i, p in enumerate(WORDLIST_PATHS)}
        self._matrix_bits = {m: 1 << i for i, m in enumerate(MATRIX_METHODS)}
        self._probe_bits = {p: 1 << i for i, p in enumerate(OPENING_PROBE_PATHS)}
        self._known: "OrderedDict[int, float]" = OrderedDict()   # parameter names the site's pages send -> when
        # Honeytokens in the order they are looked for: lure values first, sorted, so a request with two names
        # the same place on every port; then the rest.
        self._tokens = tuple(sorted(self.cfg.lure_tokens)) + tuple(
            t for t in self.cfg.honeytokens if t not in self.cfg.lure_tokens)
        # Strike counts outliving their tracks: key -> (strikes, until when they count), earliest remembered first.
        self._strikes: "OrderedDict[str, Tuple[int, float]]" = OrderedDict()
        # Campaigns (Config.campaign_window): id -> campaign, least recently linked first, and key -> its campaign.
        self._campaigns: "OrderedDict[str, _Campaign]" = OrderedDict()
        self._campaign_of: Dict[str, str] = {}
        self._campaign_life = max(self.cfg.campaign_window, self.cfg.sequence_window)
        # Runs of the sequences of blocked clients (Config.sequence_window): run -> (key, until when), earliest first.
        self._runs: "OrderedDict[Tuple[int, ...], Tuple[str, float]]" = OrderedDict()
        self._tls_deny = {str(v).lower() for v in self.cfg.tls_denylist}
        secret = self.cfg.client_check_secret
        self._check_key = secret.encode() if secret else secrets.token_bytes(32)
        self._check_path = _prefixes([self.cfg.client_check_path], "client_check_path")[0]
        self._check_api = _prefixes(self.cfg.client_check_api_prefixes, "client_check_api_prefixes")
        secret = self.cfg.git_decoy_secret
        self._git: Optional[GitDecoy] = make_git_decoy(secret) if secret else None
        self._tripwire: Optional[str] = self.cfg.tripwire_secret or None
        self._mcp = frozenset(_prefixes(self.cfg.tripwire_mcp_paths, "tripwire_mcp_paths"))
        self._openapi = frozenset(_prefixes(self.cfg.tripwire_openapi_paths, "tripwire_openapi_paths"))
        # decoy_headers: what the site's answers have in common and when that was learned, the answers seen since,
        # and what the values new for each answer are drawn from.
        self._site: Optional[List[List[str]]] = None
        self._site_at = 0.0
        self._site_seen: List[List[List[str]]] = []
        self._seed = lambda: secrets.token_bytes(16)
        self._surfaces = tuple((name, SURFACE_PATHS[name]) for name in SURFACES if name in self.cfg.decoy_surfaces)
        self.stats = {"requests": 0, "throttled": 0, "blocked": 0, "friendly": 0, "unidentified": 0, "refused": 0}
        self._unidentified_warned: Optional[float] = None
        self._chain: Optional[Chain] = Chain(self.cfg.event_chain_secret) if self.cfg.event_chain else None

    # ---- lock and delivery ----------------------------------------------
    @contextmanager
    def _state(self):
        """Hold the lock for bookkeeping. Events and block-file writes asked for
        inside are queued and carried out once it is released: a slow log
        handler, callback or disk must not make every other request wait."""
        local = self._local
        with self._lock:
            local.depth = getattr(local, "depth", 0) + 1
            try:
                yield
            finally:
                local.depth -= 1
        if not local.depth:
            self._deliver()

    def _deliver(self) -> None:
        local = self._local
        events, local.events = getattr(local, "events", None), None
        forget, local.export = getattr(local, "export", None), None
        for event in events or ():
            if self._chain is not None:             # sealed and written one at a time, in order
                self._chain.write(event, self.log.warning)
            else:
                self.log.warning(json.dumps(event, separators=(",", ":")))
            if self.cfg.on_event:
                try:
                    self.cfg.on_event(event)
                except Exception:                   # a broken hook must not take the site down
                    self.log.exception("on_event callback failed")
        if forget is not None:
            self._export_safely(forget)

    def _want_export(self, forget: Iterable[str] = ()) -> None:
        """Rewrite the block file once the lock is released, leaving out `forget`."""
        if self.cfg.blocklist_export_path:
            local = self._local
            local.export = (getattr(local, "export", None) or set()) | set(forget)

    # ---- client address -------------------------------------------------
    def client_ip(self, remote_addr: str, forwarded_for: Optional[str] = None) -> str:
        """X-Forwarded-For is believed only when the direct peer is one of your
        own proxies; otherwise anyone could get a stranger blocked by forging it.

        When the header names no client, the peer is returned: a proxy's own
        address, or 0.0.0.0 when there is none (a unix socket). check() does
        not score those, because every visitor would arrive under them. To take
        X-Forwarded-For from a unix-socket peer, trust "0.0.0.0/32"."""
        remote = (remote_addr or "").strip() or "0.0.0.0"
        if forwarded_for and _in_nets(remote, self._trusted):
            for hop in reversed([h.strip() for h in forwarded_for.split(",") if h.strip()]):
                addr = _hop_ip(hop)
                if addr is None:
                    break
                if not _in_nets(addr, self._trusted):
                    return addr
        return remote

    def _identified(self, ip: str) -> bool:
        """False when `ip` cannot stand for one client: missing, unparseable,
        or one of the operator's own proxies."""
        return _usable_ip(ip) and not _in_nets(ip, self._trusted)

    # ---- before the app runs --------------------------------------------
    def check(self, ip: str, method: str, path: str, query: str = "",
              headers: Optional[Dict[str, str]] = None, body: Optional[bytes] = None) -> Decision:
        """Decide on one request before the app sees it. `body` is only looked
        at for honeytokens and, with Config.inspect_body, for payloads, or with
        Config.encoding_probes, for its encoding, or with
        Config.race_threshold, to tell copies of it: pass its first
        Shield.body_limit bytes (the adapters do)."""
        h = {k.lower(): v for k, v in (headers or {}).items()}
        verb = method.upper()
        # A CORS preflight is the browser asking, not the client trying a method.
        if verb not in self._matrix_bits or (verb == "OPTIONS" and "origin" in h
                                             and "access-control-request-method" in h):
            verb = ""
        d = self._decide(ip, method, path, query, h, body, verb)
        d.method = verb
        return d

    def _decide(self, ip: str, method: str, path: str, query: str, h: Dict[str, str], body: Optional[bytes],
                verb: str) -> Decision:
        cfg, now = self.cfg, self.clock()
        ua = h.get("user-agent", "")
        key = _track_key(ip)
        ref = secrets.token_hex(4)
        enforce = cfg.mode == "enforce"
        npath = _norm_path(path)
        allowed = _in_nets(ip, self._allowed)
        exempt = not allowed and _under(path, self._exempt)
        induced = not cfg.score_induced and _induced(h)
        decoy = "openapi" if npath in self._openapi else "mcp" if npath in self._mcp else (
            "git" if self._git is not None and (npath == "/.git" or npath.startswith("/.git/")) else "")
        # A decoy surface answers in enforce mode, only a client the shield is
        # stopping, and never a request some page made a browser send.
        surface = "" if decoy or not enforce or induced else self._surface(npath)
        m = ASSESSMENT_UA.search(ua)
        hits: List[_Hit] = []
        cornered = False

        with self._state():
            self.stats["requests"] += 1
            if self._export_due is not None and now >= self._export_due:
                self._export_due = None             # an entry in the block file has expired: one rewrite, not one per request
                self._want_export()

            # IFF 1: operator allowlists. An allowlisted address is never scored.
            # Nor is a request for an exempt path, but a client blocked for what
            # it did elsewhere stays blocked there too.
            if allowed:
                return Decision("pass", enforce, 0.0, [], ref, ip)
            if exempt:
                if self._blocked(key, now):
                    return Decision("block", enforce, cfg.block_score, ["blocklist"], ref, ip)
                return Decision("pass", enforce, 0.0, [], ref, ip)

            # No address that stands for this client alone: scoring it would
            # score everyone behind the same proxy or socket. Let it through
            # and tell the operator, once per half-life.
            if not self._identified(ip):
                self.stats["unidentified"] += 1
                labels = ["config:unidentified-client"]
                if self._unidentified_warned is None or now - self._unidentified_warned >= cfg.half_life:
                    self._unidentified_warned = now
                    self._emit("unidentified", ip, 0.0, labels, method, path, ua, ref, enforce)
                # The decoy .git/ is the same for everyone; the fake openapi.json
                # and MCP server hold a token for one client, and this is no one client.
                return Decision("pass", enforce, 0.0, labels, ref, ip, decoy=decoy if decoy == "git" else "")

            # IFF 2: self-declared ARTEX assessment. Verified -> friend. Unverified -> foe.
            if m:
                eref = m.group(1) or ""
                if any(e.covers(eref, ip, now) for e in cfg.engagements):
                    self.stats["friendly"] += 1
                    t = self._track(key, now)
                    if self._soft_due(t, "friendly", now):
                        self._emit("friendly", ip, 0.0, [f"iff:engagement={eref}"], method, path, ua, ref, enforce,
                                   self._info(key))
                    return Decision("pass", enforce, 0.0, [f"iff:engagement={eref}"], ref, ip, friendly=True)
                hits.append(("artex:unverified-assessment-label", 100.0, False))

            # Already blocked: no need to look further. (Monitor mode did not
            # stop the client, so there it keeps looking: see below.) On a
            # decoy surface the surface answers it, once out of the lock.
            if enforce and self._blocked(key, now):
                if cfg.sequence_window and not induced and self._guess(path, npath):
                    self._sequence(self._track(key, now), key, npath, now, True)
                if not surface:
                    return Decision("block", enforce, cfg.block_score, ["blocklist"], ref, ip, decoy=decoy)
                cornered = True
        if cornered:
            lured, wire = self._lure_hits(npath, query, h, body, key)
            return self._cornered(ip, key, now, method, path, query, body, ua, ref, surface, lured,
                                  None if _relayed(lured) else wire)

        # Reading the request needs no shared state, so it is done without the
        # lock: a large request must not make every other one wait.
        seen = self._scan(method, npath, query, h, ua)
        if body and cfg.inspect_body:
            seen += self._body_hits(path, h.get("content-type", ""), body)
        spelt = None
        if cfg.encoding_probes and not _under(path, self._encoding_skip):
            kind = h.get("content-type", "")
            seen += self._charset_hits(kind)
            if body:
                spelt = spelling(kind, body[:_ENCODING_BODY])
        raced = None
        if cfg.race_threshold and not _under(path, self._race_skip):
            raced = self._race_key(method, npath, query, h, body or b"")
        if cfg.cloud_probes:
            seen += self._cloud_hits(path, h)
        lured, wire = self._lure_hits(npath, query, h, body, key)
        seen += lured
        # A token given to another client, in the address: a link someone was given can carry it, so it says
        # nothing about who followed the link. That one request is refused, nothing is held against the address,
        # and no one is linked.
        relayed = _relayed(lured)
        if relayed:
            wire = None
        checked = self._client_request(path, h, now)

        with self._state():
            if self._blocked(key, now):
                if enforce:                         # blocked by another request in the meantime
                    if surface:
                        return self._cornered(ip, key, now, method, path, query, body, ua, ref, surface, lured, wire)
                    return Decision("block", enforce, cfg.block_score, ["blocklist"], ref, ip, decoy=decoy)
                # Monitor mode: enforce would be refusing this address, so its
                # score stays frozen, but what it goes on to do is the evidence
                # the operator needs. Report requests that carry a hard signal,
                # and the rest once per half-life.
                campaign, linked = self._link(key, wire, now)
                labels = ["blocklist"] + [l for l, _, _ in hits + seen] + linked
                loud = any(not soft for _, _, soft in hits + seen)
                t = self._track(key, now)
                if loud or self._soft_due(t, "blocked", now):
                    due = self._event_due(t, now)
                    if due is not None:
                        self._emit("blocked", ip, cfg.block_score, labels, method, path, ua, ref, enforce,
                                   dict(self._info(key, wire), **due))
                if campaign is not None:
                    self._fan_out(campaign, key, now)
                return Decision("block", enforce, cfg.block_score, labels, ref, ip, decoy=decoy)

            # A page made the browser send this, so it says nothing about the
            # visitor: no score. If it carries a hard signal it is refused, and
            # a client claiming every request is so gets only the induced budget.
            if induced or relayed:
                labels = [l for l, _, soft in hits + seen if not soft]
                if induced and cfg.induced_budget:
                    kind = 0 if h.get("sec-fetch-site", "").strip().lower() == "same-origin" else 1
                    t = self._track(key, now)
                    if not t.ind_at or now - t.ind_at >= cfg.induced_window:
                        t.ind_at, t.ind_n = now, [0, 0, 0, 0]
                    t.ind_n[kind] += 1
                    t.ind_last = kind
                    if labels:                          # refused for a hard signal: one more miss
                        t.ind_n[2 + kind] += 1
                    if t.ind_n[2 + kind] >= cfg.induced_budget or t.ind_n[kind] > 20 * cfg.induced_budget:
                        labels.append("behavior:induced-over-budget")
                if not labels:
                    return Decision("pass", enforce, 0.0, [], ref, ip, induced=True)
                self.stats["refused"] += 1
                due = self._event_due(self._track(key, now), now)
                if due is not None:
                    self._emit("refuse", ip, 0.0, labels, method, path, ua, ref, enforce, dict(self._info(key, wire), **due))
                return Decision("refuse", enforce, 0.0, labels, ref, ip, induced=induced)

            t = self._track(key, now)
            self._decay(t, now)
            # A method that is not GET or HEAD starts watching the path's
            # methods, so that what the app accepts there is known if it later
            # turns some down: a REST client deleting what it made is not
            # trying methods.
            if verb and verb not in ("GET", "HEAD") and cfg.method_matrix_threshold:
                self._matrix_record(t, npath, now, True)
            script = bool(cfg.script_rate_limit) and _own_script(h)
            hits += self._radar(t, now, seen, script)
            hits += self._client_hits(t, now, checked)
            hits += self._param_hits(t, path, npath, query, h, now)
            hits += self._git_hits(t, npath, now)
            if spelt is not None:
                hits += self._variant_hits(t, f"{method.upper()} {npath}\0{spelt[1]}", spelt[0], now)
            if raced is not None:
                hits += self._race_hits(t, raced, _own_page(h), now)
            if decoy == "mcp" and cfg.ai_recon_threshold:        # the site has no such path
                hits += self._ai_hits(t, npath, now)
            hits += self._probe_hits(t, method, npath, hits, now)
            if not script:
                _push(t.times, now, self._history)

            # A throttled client that keeps coming inside Retry-After is not backing off.
            # Only if it was told: in monitor mode nobody sent it a Retry-After.
            if enforce and t.throttled_until > now:
                hits.append(("behavior:ignored-retry-after", cfg.ignored_throttle_points, False))

            self._add(t, hits)
            # A token given to another client links the two (campaign_window).
            # The request is blocked for it, and then so is everyone linked.
            campaign, linked = self._link(key, wire, now)
            d = self._engage(t, key, ip, now, [l for l, _, _ in hits] + linked, method, path, ua, ref, enforce,
                             decoy, surface, _sent(query, body) if surface and lured else None, self._info(key, wire))
            if campaign is not None:
                self._fan_out(campaign, key, now)
            return d

    # ---- after the app answered -------------------------------------------
    def observe(self, ip: str, path: str, status: int, induced: bool = False, content_type: str = "",
                method: str = "") -> None:
        """Feed the app's status code back in. 404s drive the enumeration,
        recon and missing-dump sensors, so what your site really serves never
        counts against anyone. Pass `induced` and `method` from the Decision
        check() gave: a 404 for a request some page forced is not the
        visitor's guess, and the method matrix needs to know which method each
        answer was for (a CORS preflight's never counts). Pass the response's
        Content-Type for the client check: it needs to know which clients have
        been served HTML pages."""
        cfg = self.cfg
        if (cfg.client_check and not induced and 200 <= status < 300
                and content_type.split(";", 1)[0].strip().lower() in ("text/html", "application/xhtml+xml")):
            self._client_page(ip)
        bit = self._matrix_bits.get(method.upper()) if method and cfg.method_matrix_threshold else None
        missing = status == 404
        if induced:                                 # never held against the address: counted in its induced budget
            if missing and cfg.induced_budget:
                with self._state():
                    t = self._tracks.get(_track_key(ip))
                    if t is not None and t.ind_at and self.clock() - t.ind_at < cfg.induced_window:
                        t.ind_n[2 + t.ind_last] += 1
            return
        if not (missing or bit):
            return
        key = _track_key(ip)
        refused = status in _MATRIX_REFUSED
        if not refused:
            # Only adds to a path already watched, and most clients have none.
            t = self._tracks.get(key)
            if t is None or not t.matrix_keys:
                return
        now = self.clock()
        npath = _norm_path(path)
        if _under(path, self._exempt) or _in_nets(ip, self._allowed):
            return
        hits: List[_Hit] = []
        if missing and RECON_PATHS.search(npath):
            hits.append(("recon:probe-404", 25.0, False))
        # not twice for /.env.bak
        if missing and MISSING_SENSITIVE.search(npath) and not SENSITIVE_PATHS.search(npath):
            hits.append(("decoy:sensitive-file-probe", 60.0, False))
        # Pickles, joblib bundles, compiled modules, and listings of where they are kept.
        if missing and cfg.artifact_probes and not _under(path, self._artifact_skip):
            if SERIALIZED_ARTIFACT.search(npath):
                hits.append(("recon:serialized-artifact", 60.0, False))
            elif ARTIFACT_LISTING.search(npath):
                hits.append(("recon:artifact-listing", 40.0, False))
        guess = missing and self._guess(path, npath)
        with self._state():
            t = self._tracks.get(key)
            if t is None:
                return
            if self._blocked(key, now):
                if guess and cfg.sequence_window:   # what it asks for while blocked goes on in its sequence
                    self._sequence(t, key, npath, now, True)
                return
            self._decay(t, now)
            # Carrying on a blocked client's sequence of missing paths.
            other = self._sequence(t, key, npath, now, False) if guess and cfg.sequence_window else None
            if other is not None:
                hits.append((f"sequence:continues={other}", cfg.block_score, False))
            # Enumeration is many different missing paths. Asking again for one
            # already counted (polling, a reload, the same dead link on every
            # page) adds nothing, however often it happens.
            if guess and self._newly_missing(t, npath, now):
                _push(t.not_found, now, _NOT_FOUND_MEMORY)
                # The allowance for the longer window: full, and its oldest
                # entry still inside the window, means this one is past it.
                if cfg.slow_enum_budget:
                    if len(t.slow) == cfg.slow_enum_budget and now - t.slow[0] <= cfg.slow_enum_window:
                        hits.append(("behavior:slow-enumeration", cfg.slow_enum_points, False))
                    _push(t.slow, now, cfg.slow_enum_budget)
            if missing:
                stale = 0
                while stale < len(t.not_found) and now - t.not_found[stale] > cfg.enum_window:
                    stale += 1
                del t.not_found[:stale]
                if len(t.not_found) >= cfg.enum_404_threshold:
                    hits.append(("behavior:path-enumeration", 40.0, False))
                    del t.not_found[:]
            # ARTEX's API wordlist: many different paths from it, all missing here.
            place = self._wordlist.get(npath) if guess and cfg.wordlist_threshold else None
            if place is not None:
                stale = 0
                while stale < len(t.wordlist_at) and now - t.wordlist_at[stale] > cfg.wordlist_window:
                    stale += 1
                del t.wordlist_at[:stale]
                del t.wordlist_ids[:stale]
                if place not in t.wordlist_ids:
                    t.wordlist_ids.append(place)
                    t.wordlist_at.append(now)
                    if len(t.wordlist_ids) >= cfg.wordlist_threshold:
                        hits.append(("artex:api-wordlist", 60.0, False))
                        del t.wordlist_ids[:]
                        del t.wordlist_at[:]
            if guess and cfg.ai_recon_threshold:
                hits += self._ai_hits(t, npath, now)
            # The method matrix: many methods tried on one path, most turned
            # down. A method the app answered there at any point is not.
            if bit:
                i = self._matrix_record(t, npath, now, refused)
                if i is not None:
                    if refused:
                        t.matrix_no[i] |= bit
                    else:
                        t.matrix_ok[i] |= bit
                    ok, no = t.matrix_ok[i], t.matrix_no[i]
                    tried, down = bin(ok | no).count("1"), bin(no & ~ok).count("1")
                    if tried >= cfg.method_matrix_threshold and 2 * down > tried:
                        hits.append(("behavior:method-matrix", 40.0, False))
                        for a in (t.matrix_keys, t.matrix_at, t.matrix_ok, t.matrix_no):
                            del a[i]
            if not hits:
                return
            self._add(t, hits)
            labels = [l for l, _, _ in hits]
            campaign, linked = self._unite(key, other, now) if other is not None else (None, [])
            if self._settle(t, key, ip, now, labels + linked, "-", path, "") and campaign is not None:
                self._fan_out(campaign, key, now)

    def _settle(self, t: _Track, key: str, ip: str, now: float, labels: List[str], method: str, path: str,
                ua: str) -> bool:
        """After points were added with no request to answer: block, or log
        what was scored. True if it blocked."""
        enforce = self.cfg.mode == "enforce"
        score = t.score
        if score >= self.cfg.block_score:
            self._block(t, key, now)
            self._emit("block", ip, score, labels, method, path, ua, "-", enforce, self._info(key))
            return True
        due = self._event_due(t, now)
        if due is not None:
            self._emit("score", ip, score, labels, method, path, ua, "-", enforce, dict(self._info(key), **due))
        return False

    # ---- AI endpoints ------------------------------------------------------------
    def _ai_hits(self, t: _Track, npath: str, now: float) -> List[_Hit]:
        """`npath` does not exist here. 60 when it makes ai_recon_threshold
        different AI paths within _AI_WINDOW, of two kinds or more, two or
        more of them sure signs. Then they are forgotten."""
        low = npath.translate(_ASCII_LOWER).rstrip("/")
        found = next((e for e in AI_PATHS if (e[0] in low if e[0].endswith("/") else low.endswith(e[0]))), None)
        if found is None:
            return []
        k = hash(low)
        t.ai = [r for r in t.ai or [] if now - r[1] <= _AI_WINDOW]
        if any(r[0] == k for r in t.ai):
            return []
        t.ai = t.ai[1 - _AI_MEMORY:] + [(k, now, found[1], found[2])]
        if (len(t.ai) < self.cfg.ai_recon_threshold or len({r[2] for r in t.ai}) < 2
                or sum(r[3] for r in t.ai) < 2):
            return []
        t.ai = None
        return [("recon:ai-endpoints", 60.0, False)]

    # ---- requests the server refused --------------------------------------------
    def malformed(self, ip: str, kind: str, method: str = "", path: str = "", user_agent: str = "") -> None:
        """Tell the shield that the server refused a request from `ip` because
        its framing was ambiguous (Config.framing_probes): `kind` is one of
        framing.FRAMING_KINDS. The rest is what could be read of the request,
        for the log, exempt paths and engagements. The request is refused
        whatever this does; what it adds counts from the client's next one."""
        if kind not in FRAMING_KINDS:
            raise ValueError(f"malformed: {kind!r} is not one of {', '.join(FRAMING_KINDS)}")
        cfg = self.cfg
        if (not cfg.framing_probes or _in_nets(ip, self._allowed) or path and _under(path, self._exempt)
                or not self._identified(ip)):
            return
        now, key = self.clock(), _track_key(ip)
        m = ASSESSMENT_UA.search(user_agent)
        if m and any(e.covers(m.group(1) or "", ip, now) for e in cfg.engagements):
            return
        with self._state():
            if self._blocked(key, now):
                return
            t = self._track(key, now)
            self._decay(t, now)
            t.framing = {k: at for k, at in (t.framing or {}).items() if now - at <= _FRAMING_WINDOW}
            if kind in t.framing:
                return
            label, first = f"framing:{kind}", not t.framing
            t.framing[kind] = now
            if first and not self._soft_due(t, label, now):
                return
            self._add(t, [(label, 20.0, True) if first else (label, 60.0, False)])
            self._settle(t, key, ip, now, [label], method or "-", path, user_agent)

    # ---- repository dumpers ------------------------------------------------------
    def _git_hits(self, t: _Track, npath: str, now: float) -> List[_Hit]:
        """Two different kinds of what a dumper fetches first (the directory,
        HEAD, config, index, objects/...) under a .git/ within git_dumper_window."""
        window = self.cfg.git_dumper_window
        at = npath.find("/.git/") if window else -1
        if at < 0:
            return []
        rest = npath[at + 6:]
        kind = _GIT_KINDS.get(rest) or (16 if rest.startswith("objects/") and len(rest) > 8 else 0)
        if not kind:
            return []
        if t.git is None or now - t.git[0] > window:
            t.git = now, kind
            return []
        at, kinds = t.git
        if kinds & (_GIT_FIRED | kind):              # fired already in this window, or the same kind again
            return []
        t.git = at, kinds | kind | _GIT_FIRED
        return [("behavior:git-dumper", 100.0, False)]

    def observe_headers(self, ip: str, path: str, status: int, headers: Iterable[Tuple[str, str]]) -> None:
        """Tell the shield the headers the site answered `path` with, each a
        (name, value) pair, for its decoys to wear (Config.decoy_headers). Only
        2xx and 3xx answers count, but for 304, and not those to an allowlisted
        address, under an exempt path or for a static file
        (enum_ignore_extensions). The adapters call it."""
        if (not self.cfg.decoy_headers or not 200 <= status < 400 or status == 304
                or _extension(_norm_path(path)) in self._enum_skip_ext or _under(path, self._exempt)
                or _in_nets(ip, self._allowed)):
            return
        now = self.clock()
        with self._lock:
            if self._site is not None and 0 <= now - self._site_at < _SITE_TTL:
                return
            self._site_seen.append(header_sample(headers))
            if len(self._site_seen) >= _SITE_SAMPLES:
                self._site, self._site_at, self._site_seen = site_headers(self._site_seen), now, []

    def dress(self, headers: List[Tuple[str, str]], path: str = "") -> List[Tuple[str, str]]:
        """The headers of a decoy you answer yourself at `path`, with the
        site's own added (Config.decoy_headers); as they are with it off. The
        site's cookies are set for `path` alone, which your site must not
        serve; without one there are none."""
        if not self.cfg.decoy_headers:
            return headers
        with self._lock:
            site = self._site if self._site is not None else site_headers(self._site_seen)
        return dress(headers, site, self._seed(), path)

    def decoy_reply(self, method: str, path: str, ip: str = "", query: str = "",
                    headers: Optional[Dict[str, str]] = None,
                    body: Optional[bytes] = None) -> Tuple[int, List[Tuple[str, str]], bytes]:
        """The answer to a request check() gave a Decision.decoy:
        (status, headers, body). Call it instead of the site, with the request
        check() was given, and do not pass its status to observe().

        "git": GET or HEAD of a file in the decoy .git/ gets it (200,
        application/octet-stream), anything else there 404, and other
        methods 405. "openapi": GET or HEAD gets the fake openapi.json made
        for the client at `ip` (Decision.ip), other methods 405. "mcp": a
        JSON-RPC call in a POST gets the decoy MCP server's answer
        (decoys.mcp_reply), other methods 405. A decoy
        surface answers as decoys.surface_reply says, with credentials made
        for that client; the query, headers and body say whether the request
        presents one the shield planted, which signs it in. With
        Config.decoy_headers, each carries the site's own headers too."""
        npath = _norm_path(path)
        status, out, data = self._decoy_reply(method, npath, ip, query, headers, body)
        return status, self.dress(out, "" if self._surface(npath) else npath if npath in self._openapi
                                  or npath in self._mcp else "/.git"), data

    def _decoy_reply(self, method: str, npath: str, ip: str, query: str, headers: Optional[Dict[str, str]],
                     body: Optional[bytes]) -> Tuple[int, List[Tuple[str, str]], bytes]:
        if npath in self._openapi:
            return tripwire_openapi_reply(method, self.tripwire_openapi(ip))
        if npath in self._mcp:
            token = (tripwire_token(self._tripwire, "mcp", ip, self.clock())
                     if self._tripwire and self._identified(ip) else "")
            return mcp_reply(method, body or b"", token, self.cfg.callback_domain)
        surface = self._surface(npath)
        if surface:
            if not self._tripwire or not self._identified(ip):     # no one client to make credentials for
                return tripwire_openapi_reply("GET", "")
            h = {k.lower(): v for k, v in (headers or {}).items()}
            signed_in = bool(self._lure_hits(npath, query, h, body, _track_key(ip))[0])
            secret, now = self._tripwire, self.clock()
            return surface_reply(surface, method, npath[len(SURFACE_PATHS[surface]):], signed_in,
                                 lambda n: tripwire_token(secret, surface, ip, now + n), now, self.cfg.callback_domain)
        return git_decoy_reply(self._git, method, npath[6:] if npath.startswith("/.git/") else None)

    # ---- decoy surfaces ----------------------------------------------------------
    def _surface(self, npath: str) -> str:
        """The decoy surface whose path `npath` is, or lies below; "" for none."""
        for name, prefix in self._surfaces:
            if npath == prefix or npath.startswith(prefix + "/"):
                return name
        return ""

    def _cornered(self, ip: str, key: str, now: float, method: str, path: str, query: str, body: Optional[bytes],
                  ua: str, ref: str, surface: str, lured: List[_Hit], wire: Optional[Tripwire]) -> Decision:
        """A blocked client on a decoy surface: the surface answers it, and the
        request is logged as a "decoy" event. One that presents a credential
        the shield planted is signed in there, so what it sends (the query
        and the start of the body, printable ASCII only) is logged too; a
        token given to another client links the two (campaign_window)."""
        with self._state():
            campaign, linked = self._link(key, wire, now)
            labels = ["blocklist", f"surface:{surface}"] + [l for l, _, _ in lured] + linked
            info = self._info(key, wire)
            if lured:
                info.update(_sent(query, body))
            due = self._event_due(self._tracks.get(key), now)
            if due is not None:
                self._emit("decoy", ip, self.cfg.block_score, labels, method, path, ua, ref, True, dict(info, **due))
            if campaign is not None:
                self._fan_out(campaign, key, now)
            return Decision("block", True, self.cfg.block_score, labels, ref, ip, decoy=surface)

    # ---- cloud-credential misuse -------------------------------------------------
    def _cloud_hits(self, path: str, h: Dict[str, str]) -> List[_Hit]:
        """Storage credentials, or an S3 client, on a site with no storage API
        (Config.cloud_probes): an AWS signature in Authorization, an X-Amz-*
        header (not one AWS sends to any site), a Host naming an S3 endpoint.
        One hard signal however many of these the request shows; each is
        named. Called without the lock."""
        host = h.get("host", "")
        if _under(path, self._cloud_skip) or _host_under(host, self._cloud_hosts):
            return []
        labels = []
        if AWS_SIGNATURE.search(h.get("authorization", "")):
            labels.append("cloud:aws-signature")
        for name in h:
            name = name.replace("_", "-")
            if name.startswith(AMZ_HEADER_PREFIX) and not name.startswith(AMZ_HEADER_SKIP):
                labels.append("cloud:amz-header")
                break
        if S3_HOST.search(host):
            labels.append("cloud:s3-host")
        return [(label, 60.0 if not i else 0.0, False) for i, label in enumerate(labels)]

    # ---- ARTEX's opening probe -------------------------------------------------
    def _probe_hits(self, t: _Track, method: str, npath: str, hits: List[_Hit], now: float) -> List[_Hit]:
        """A page fetched, then HEAD on each of OPENING_PROBE_PATHS within
        opening_probe_window. Hard if the client has shown anything else: hard
        points, another soft signal in the last half-life, or a signal on this
        request. Its own earlier soft points do not count."""
        window = self.cfg.opening_probe_window
        if not window:
            return []
        verb, bit = method.upper(), self._probe_bits.get(npath)
        armed = t.probe_at > 0 and now - t.probe_at <= window
        if verb == "GET" and not armed:
            t.probe_at, t.probe_seen = now, 0        # the fetch that opens it; a GET after a 405 does not reopen it
        elif verb == "HEAD" and bit is not None and armed:
            t.probe_seen |= bit
            if t.probe_seen == (1 << len(OPENING_PROBE_PATHS)) - 1:
                t.probe_at, t.probe_seen = 0.0, 0
                other = hits or t.hard > 0 or any(
                    ":" in label and label != "artex:opening-probe" and now - at < self.cfg.half_life
                    for label, at in t.soft.items())
                if other:
                    return [("artex:opening-probe", 40.0, False)]
                if self._soft_due(t, "artex:opening-probe", now):
                    return [("artex:opening-probe", 40.0, True)]
        return []

    # ---- parameter guessing ---------------------------------------------------
    def _param_hits(self, t: _Track, path: str, npath: str, query: str, h: Dict[str, str], now: float) -> List[_Hit]:
        """Query parameter names sent to one path that the site's own pages do
        not use. A request from those pages makes its names known instead."""
        cfg = self.cfg
        if (not cfg.param_guess_threshold or not query or _under(path, self._enum_skip)
                or _extension(npath) in self._enum_skip_ext):
            return []
        names = [n for n in _param_names(query) if not _ignored_param(n)]
        if not names:
            return []
        if _own_page(h):
            for name in names[:_PARAM_TEACH]:
                k = hash(name)
                last = self._known.get(k)
                if last is None or now - last > _KNOWN_REFRESH:
                    self._known[k] = now
                    self._known.move_to_end(k)
                    if len(self._known) > _KNOWN_MEMORY:
                        self._known.popitem(last=False)
            return []
        if SEARCH_PATH.search(npath) or any(n.lower() in SEARCH_PARAMS for n in names):
            return []
        i = None
        for name in names:
            k = hash(name)
            last = self._known.get(k)
            if last is not None and now - last <= _KNOWN_TTL:
                continue
            if i is None:
                i = self._param_record(t, npath, now)
            seen = t.param_names[i]
            if k in seen:
                continue
            seen.append(k)
            if len(seen) >= cfg.param_guess_threshold:
                for a in (t.param_keys, t.param_at, t.param_names):
                    del a[i]
                return [("behavior:parameter-guessing", 40.0, False)]
        return []

    def _param_record(self, t: _Track, npath: str, now: float) -> int:
        """Where the names sent to `npath` are counted in the track, after
        dropping records older than param_guess_window; one is begun if there
        is none, pushing out the oldest past _PARAM_MEMORY."""
        stale = 0
        while stale < len(t.param_at) and now - t.param_at[stale] > self.cfg.param_guess_window:
            stale += 1
        for a in (t.param_keys, t.param_at, t.param_names):
            del a[:stale]
        k = hash(npath)
        try:
            return t.param_keys.index(k)
        except ValueError:
            pass
        if len(t.param_keys) >= _PARAM_MEMORY:
            for a in (t.param_keys, t.param_at, t.param_names):
                del a[0]
        t.param_keys.append(k)
        t.param_at.append(now)
        t.param_names.append(array("q"))
        return len(t.param_keys) - 1

    def _matrix_record(self, t: _Track, npath: str, now: float, start: bool) -> Optional[int]:
        """Where the record of methods tried on `npath` is in the track, after
        dropping records older than method_matrix_window. If there is none,
        one is begun when `start`, pushing out the oldest past _MATRIX_MEMORY."""
        stale = 0
        while stale < len(t.matrix_at) and now - t.matrix_at[stale] > self.cfg.method_matrix_window:
            stale += 1
        k = hash(npath)
        for a in (t.matrix_keys, t.matrix_at, t.matrix_ok, t.matrix_no):
            del a[:stale]
        try:
            return t.matrix_keys.index(k)
        except ValueError:
            if not start:
                return None
        if len(t.matrix_keys) >= _MATRIX_MEMORY:
            for a in (t.matrix_keys, t.matrix_at, t.matrix_ok, t.matrix_no):
                del a[0]
        t.matrix_keys.append(k)
        t.matrix_at.append(now)
        t.matrix_ok.append(0)
        t.matrix_no.append(0)
        return len(t.matrix_keys) - 1

    def _newly_missing(self, t: _Track, npath: str, now: float) -> bool:
        """True the first time this client is told `npath` does not exist, and
        again only after a half-life without asking for it."""
        k, last = hash(npath), None
        try:
            i = t.missing_keys.index(k)
        except ValueError:
            pass
        else:                                       # asked before: move it to the most recent end
            last = t.missing_at[i]
            del t.missing_keys[i]
            del t.missing_at[i]
        t.missing_keys.append(k)
        t.missing_at.append(now)
        if len(t.missing_keys) > _MISSING_MEMORY:
            del t.missing_keys[0]
            del t.missing_at[0]
        return last is None or now - last > self.cfg.half_life

    # ---- honeytokens and tripwire tokens ----------------------------------------
    def _places(self, npath: str, query: str, h: Dict[str, str],
                body: Optional[bytes]) -> Iterable[Tuple[str, str]]:
        """Where a planted value is looked for, in order, as (where, text):
        each header but the Referer (it is the browser repeating an address),
        the credentials in Basic auth, the query, the path and the body."""
        for name, value in h.items():
            if name == "referer":
                continue
            value = value[:16384]
            yield ("cookie" if name == "cookie" else "header"), value
            if name in ("authorization", "proxy-authorization"):
                m = re.match(r"\s*basic\s+([A-Za-z0-9+/_=-]{4,8192})", value, re.I)
                if m:
                    try:
                        raw = base64.b64decode(m.group(1) + "===", altchars=b"-_" if "-" in m.group(1) or "_" in m.group(1) else None)
                    except (ValueError, binascii.Error):
                        raw = b""
                    yield "header", raw.decode("latin-1")
        yield "query", query[:65536]
        yield "path", npath
        if body and self.cfg.honeytoken_body_limit:
            yield "body", body[:self.cfg.honeytoken_body_limit].decode("latin-1")

    def _honeytoken(self, npath: str, query: str, h: Dict[str, str],
                    body: Optional[bytes]) -> Optional[Tuple[str, str]]:
        """Where a planted credential turns up in this request, and which one,
        or None. Each place is searched as sent and URL-decoded."""
        tokens = self._tokens

        def has(text: str) -> Optional[str]:
            if not text:
                return None
            for t in tokens:
                if t in text:
                    return t
            decoded = _decode(text)
            if decoded != text:
                for t in tokens:
                    if t in decoded:
                        return t
            return None

        for where, text in self._places(npath, query, h, body):
            token = has(text)
            if token:
                return where, token
        return None

    def _lure_hits(self, npath: str, query: str, h: Dict[str, str], body: Optional[bytes],
                   key: str) -> Tuple[List[_Hit], Optional[Tripwire]]:
        """The hits for a credential the shield planted, if this request
        presents one: a honeytoken (and the place of a lure), then a tripwire
        token (its place, and the client it was made for when that is not
        `key`). Each is worth a block on its own, whatever block_score is.
        Also the tripwire token's contents, or None."""
        cfg, hits, wire = self.cfg, [], None
        if cfg.honeytokens:
            found = self._honeytoken(npath, query, h, body)
            if found:
                where, token = found
                hits.append((f"decoy:honeytoken-{where}", max(100.0, cfg.block_score), False))
                place = cfg.lure_tokens.get(token)
                if place:                            # where it was harvested: no points, it is the event's record
                    hits.append((f"lure:{place}", 0.0, False))
        if self._tripwire:
            tripped = self._tripwire_find(npath, query, h, body)
            if tripped:
                where, wire = tripped
                hits.append((f"decoy:tripwire-{where}", max(100.0, cfg.block_score), False))
                hits.append((f"tripwire:{wire.place}", 0.0, False))
                if wire.client != key:               # given to another client: the event names it
                    hits.append((f"tripwire:issued-to={wire.client}", 0.0, False))
        return hits, wire

    def _tripwire_find(self, npath: str, query: str, h: Dict[str, str],
                       body: Optional[bytes]) -> Optional[Tuple[str, Tripwire]]:
        """The first tripwire token this request carries, and where, or None.
        The places are those honeytokens are looked for, each as sent and then
        URL-decoded; at most TRIPWIRE_CANDIDATES token-shaped strings are read
        per request, so a request full of them costs little."""
        secret, left = self._tripwire or "", TRIPWIRE_CANDIDATES
        for where, text in self._places(npath, query, h, body):
            if not text:
                continue
            decoded = _decode(text)
            for t in (text, decoded) if decoded != text else (text,):
                for m in TRIPWIRE_TOKEN.finditer(t):
                    if left <= 0:
                        return None
                    left -= 1
                    wire = read_tripwire(secret, m.group(0))
                    if wire:
                        return where, wire
        return None

    def tripwire_field(self, ip: str, name: str = "__state") -> str:
        """The hidden form field for the client at `ip`, holding a token of its
        own: put it inside a form whose posts an agent would copy, such as a
        login form. A browser never sends it (it is disabled and belongs to no
        form); a client that sends it back is blocked. "" when the tripwire is
        off or `ip` cannot stand for one client. The adapters give the app the
        field for each request (see the README)."""
        if not self._tripwire or not self._identified(ip):
            return ""
        return tripwire_field(tripwire_token(self._tripwire, "form", ip, self.clock()), name)

    def tripwire_openapi(self, ip: str) -> str:
        """The fake openapi.json for the client at `ip`, its service key a
        token of the client's own; "" when the tripwire is off or `ip` cannot
        stand for one client. The shield serves it itself at
        tripwire_openapi_paths."""
        if not self._tripwire or not self._identified(ip):
            return ""
        return tripwire_openapi(tripwire_token(self._tripwire, "openapi", ip, self.clock()), self.cfg.callback_domain)

    @property
    def reads_body(self) -> bool:
        """Whether check() looks at the body: for honeytokens, tripwire tokens,
        payloads, encodings or copies. The adapters read its first body_limit bytes then."""
        return self.body_limit > 0

    @property
    def body_limit(self) -> int:
        """How much of the start of a body check() looks at."""
        cfg = self.cfg
        return max(cfg.honeytoken_body_limit if cfg.honeytokens or self._tripwire else 0,
                   cfg.inspect_body_limit if cfg.inspect_body else 0,
                   _ENCODING_BODY if cfg.encoding_probes else 0,
                   _RACE_BODY if cfg.race_threshold else 0)

    # ---- client check (optional) --------------------------------------------
    def client_check_reply(self, ip: str, query: str, headers: Optional[Dict[str, str]] = None,
                           secure: bool = False) -> Tuple[int, List[Tuple[str, str]], bytes]:
        """Answer the check script's call: record what it reported and set the
        signed cookie. Returns (status, headers, body); the adapters call this
        for requests to Config.client_check_path."""
        now = self.clock()
        params = dict(p.partition("=")[::2] for p in query.split("&") if p)
        flags = int(params["f"]) & _cc.FLAGS if _cc.digits(params.get("f", "")) and len(params["f"]) < 6 else 0
        if self._identified(ip):
            with self._state():
                t = self._track(_track_key(ip), now)
                t.checked_at = now
                if flags:
                    t.automation_at = now
        value = _cc.sign(self._check_key, int(now), flags)
        attrs = f"Path=/; Max-Age={int(self.cfg.client_check_ttl)}; HttpOnly; SameSite=Lax"
        hdrs = [("Set-Cookie", f"{self.cfg.client_check_cookie}={value}; {attrs}" + ("; Secure" if secure else "")),
                ("Cache-Control", "no-store"), ("Content-Length", "0")]
        return 204, hdrs, b""

    def client_check_asset(self) -> Tuple[int, List[Tuple[str, str]], bytes]:
        """The check script itself, served at Config.client_check_path + ".js"."""
        body = _cc.script(self._check_path).encode()
        return 200, [("Content-Type", "text/javascript; charset=utf-8"), ("Content-Length", str(len(body))),
                     ("Cache-Control", "public, max-age=3600"), ("X-Content-Type-Options", "nosniff")], body

    def client_check_route(self, path: str) -> Optional[str]:
        """"check" or "script" when `path` is one of the client check's own
        endpoints and the check is on; None otherwise."""
        if not self.cfg.client_check:
            return None
        npath = _norm_path(path)
        return "check" if npath == self._check_path else "script" if npath == self._check_path + ".js" else None

    def _client_page(self, ip: str) -> None:
        if not self._identified(ip):
            return
        now = self.clock()
        with self._state():
            t = self._tracks.get(_track_key(ip))
            if t is not None and t.page_at is None:
                t.page_at = now

    def _client_request(self, path: str, h: Dict[str, str], now: float) -> Optional[Tuple[bool, int]]:
        """For an API request a page's script made, with the check on:
        (cookie valid?, flags it reports). None when the check does not apply."""
        if not self.cfg.client_check or not _under(path, self._check_api) or not _cc.script_made(h):
            return None
        value = _cc.cookie(h.get("cookie", ""), self.cfg.client_check_cookie)
        flags = _cc.verify(self._check_key, value, now, self.cfg.client_check_ttl)
        return (flags is not None, flags or 0)

    def _client_hits(self, t: _Track, now: float, checked: Optional[Tuple[bool, int]]) -> List[_Hit]:
        """Soft signals from the client check, at most once per half-life each."""
        if checked is None:
            return []
        cfg, (valid, flags), hits = self.cfg, checked, []
        reported = flags or (t.automation_at is not None and now - t.automation_at < cfg.client_check_ttl)
        if reported and self._soft_due(t, "client:automation-reported", now):
            hits.append(("client:automation-reported", cfg.client_check_points, True))
        # Never completed the check: loaded pages (and has had time to run
        # their script) but no check from this client has ever come back.
        if (not valid and t.checked_at is None and t.page_at is not None and now - t.page_at >= cfg.client_check_grace
                and self._soft_due(t, "client:no-check", now)):
            hits.append(("client:no-check", cfg.client_check_points, True))
        return hits

    # ---- sensors ----------------------------------------------------------
    def _scan(self, method: str, npath: str, query: str, h: Dict[str, str], ua: str) -> List[_Hit]:
        """Signals that depend on this request alone. Called without the lock."""
        cfg = self.cfg
        hits: List[_Hit] = []

        # Decoys: a canary path has no legitimate visitor at all.
        if npath in self._canaries:
            hits.append(("decoy:canary-path", 100.0, False))
        elif SENSITIVE_PATHS.search(npath):
            hits.append(("decoy:sensitive-file-probe", 60.0, False))
        # Known only from a web archive's list of the site's URLs.
        if npath in self._archive:
            hits.append(("decoy:archive-url", 100.0, False))
        if npath in self._builds:                   # worth a block on its own, whatever block_score is
            hits.append(("decoy:debug-build", max(100.0, cfg.block_score), False))

        # Signatures.
        hard = next(((l, p) for rx, p, l in HARD_UA if rx.search(ua)), None)
        if hard:
            hits.append((hard[0], float(hard[1]), False))
        else:
            for rx, pts, label in SOFT_UA:
                if rx.search(ua):
                    hits.append((label, float(pts), True))
            if not ua.strip():
                hits.append(("ua:empty", 20.0, True))
            # A "browser" that sends no Accept-Language is a client library
            # wearing a browser User-Agent (rotating-UA scanners do this).
            if BROWSER_UA.search(ua) and not CRAWLER_UA.search(ua) and not h.get("accept-language"):
                hits.append(("shape:browser-ua-without-browser-headers", 20.0, True))

        verb = method.upper()
        if verb in ODD_METHODS or verb in SOFT_METHODS:
            hits.append((f"method:{verb}", 30.0, verb in SOFT_METHODS))

        # Payloads in the URL; out-of-band markers in headers as well.
        texts = _url_texts(npath, query)            # as it came, and UNION/**/SELECT as UNION SELECT
        found = [label for rx, label in PAYLOADS + OOB if any(rx.search(text) for text in texts)]
        head_blob = _decode(" ".join(h.values()))   # every header, whole, cookies included
        found += [label for rx, label in OOB if label not in found and rx.search(head_blob)]
        hits += [(label, 50.0, False) for label in found]

        # TLS fingerprint handed down by the edge (optional).
        if cfg.tls_header and self._tls_deny:
            fp = h.get(cfg.tls_header.lower(), "").lower()
            if fp and fp in self._tls_deny:
                hits.append(("tls:denylisted-fingerprint", 40.0, True))
        return hits

    def _body_hits(self, path: str, content_type: str, body: bytes) -> List[_Hit]:
        """Payloads in the body (Config.inspect_body): 50 for the first kind,
        0 for the rest, then the field the first was found in. Called without
        the lock."""
        if _under(path, self._body_skip):
            return []
        found = []
        for name, text in entries(content_type, body[:self.cfg.inspect_body_limit], self._body_exempt):
            found.append((name, text))
            half = _halfwidth(text)
            if half != text:
                found.append((name, half))
        if not found:
            return []

        # Each text as it is and with SQL comments as spaces, and both again with fullwidth characters as the ASCII
        # they stand for, one text at a time: a `/*` in one field must not hide the next. All of them joined say quickly that there is nothing; what they say there is has to be
        # in one text to count.
        plain = [_strip_sql_comments(text) for _, text in found]
        whole = {"\x00".join(text for _, text in found), "\x00".join(plain)}
        hits: List[_Hit] = []
        where = ""
        for rx, label in PAYLOADS + OOB:
            if not any(rx.search(text) for text in whole):
                continue
            name = next((name for (name, text), bare in zip(found, plain) if rx.search(text) or rx.search(bare)), None)
            if name is not None:
                where = where if hits else name
                hits.append((label.replace("payload:", "body:", 1), 0.0 if hits else 50.0, False))
        if where:
            hits.append((f"body:field={field_label(where)}", 0.0, False))
        return hits

    @staticmethod
    def _charset_hits(content_type: str) -> List[_Hit]:
        """A form declaring a charset no browser sends one in
        (Config.encoding_probes)."""
        base, params = header_params(content_type)
        name = charset_name(params.get("charset", "")) if base in (FORM, MULTIPART) else ""
        name = name[:6]                             # utf-16, whichever byte comes first
        return [(f"encoding:form-{name}", 60.0, False)] if name else []

    def _variant_hits(self, t: _Track, said: str, how: int, now: float) -> List[_Hit]:
        """The request `said`, in the encoding `how`: 60 when it is the third
        encoding this client sends it in within _ENCODING_WINDOW."""
        if t.enc is None:
            t.enc = (array("q"), array("d"), array("B"), array("B"))
        keys, at, first, second = t.enc
        stale = 0
        while stale < len(at) and now - at[stale] > _ENCODING_WINDOW:
            stale += 1
        for a in t.enc:
            del a[:stale]
        k = hash(said)
        try:
            i = keys.index(k)
        except ValueError:
            if len(keys) >= _ENCODING_MEMORY:
                for a in t.enc:
                    del a[0]
            for a, x in zip(t.enc, (k, now, how, how)):
                a.append(x)
            return []
        if how in (first[i], second[i]):
            return []
        if first[i] == second[i]:
            second[i] = how
            return []
        for a in t.enc:
            del a[i]
        return [("encoding:variants", 60.0, False)]

    @staticmethod
    def _race_key(method: str, npath: str, query: str, h: Dict[str, str], body: bytes) -> Optional[int]:
        """One request, as a number its exact copies share; None for one that
        changes nothing, or whose whole body is not at hand."""
        verb = method.upper()
        if verb not in RACE_METHODS or len(body) >= _RACE_BODY or (
                h.get("content-length", str(len(body))).strip() != str(len(body))):
            return None
        headers = tuple(sorted((k, v) for k, v in h.items() if k not in RELAY_HEADERS))
        return hash((verb, npath, query, headers, bytes(body)))

    def _race_hits(self, t: _Track, k: int, own: bool, now: float) -> List[_Hit]:
        """40 when this is the race_threshold-th copy within _RACE_WINDOW;
        soft when a page of the site sent it (`own`). Then counting starts
        again."""
        times = array("d", sorted([now, *next((times for key, times in t.race or [] if key == k), ())]))
        while times[-1] - times[0] > _RACE_WINDOW:  # so all of them lie within one window, in whatever order they came
            del times[0]
        t.race = [r for r in t.race or [] if r[0] != k and now - r[1][-1] <= _RACE_WINDOW][1 - _RACE_MEMORY:]
        if len(times) < self.cfg.race_threshold:
            t.race.append((k, times))               # last: the one copied longest ago is forgotten first
            return []
        if own and not self._soft_due(t, "behavior:race-burst", now):
            return []
        return [("behavior:race-burst", 40.0, own)]

    def _radar(self, t: _Track, now: float, seen: List[_Hit], script: bool = False) -> List[_Hit]:
        """What counts against this client now: the request's own signals, with
        soft ones limited to once per half-life, plus volume and cadence. A
        request the site's own script made counts against script_rate_limit
        instead, in a window of its own."""
        cfg = self.cfg
        hits = [hit for hit in seen if not hit[2] or self._soft_due(t, hit[0], now)]
        if script:
            if not t.script_at or now - t.script_at > cfg.rate_window:
                t.script_at, t.script_n = now, 0
            t.script_n += 1
            if t.script_n > cfg.script_rate_limit:
                hits.append(("behavior:request-flood", 30.0, False))
                t.script_at, t.script_n = now, 0
            return hits

        # Volume.
        recent = [x for x in t.times if now - x <= cfg.rate_window]
        if len(recent) + 1 > cfg.rate_limit:
            hits.append(("behavior:request-flood", 30.0, False))
            del t.times[:]
        # Cadence: ARTEX's noise profiles and paced scanners (-rate N) space
        # requests evenly. People and browsers arrive in bursts and pauses.
        elif len(t.times) >= cfg.cadence_samples:
            seq = list(t.times)[-cfg.cadence_samples:] + [now]
            gaps = [b - a for a, b in zip(seq, seq[1:])]
            mean = statistics.fmean(gaps)
            if cfg.cadence_min_mean <= mean <= cfg.cadence_max_mean:
                cv = statistics.pstdev(gaps) / mean
                if cv <= cfg.cadence_max_cv and self._soft_due(t, "behavior:metronomic-cadence", now):
                    hits.append(("behavior:metronomic-cadence", 20.0, True))
        return hits

    def _add(self, t: _Track, hits: List[_Hit]) -> None:
        """Soft points fill a capped bucket; everything else adds without limit."""
        for _, points, soft in hits:
            if soft:
                t.soft_points = min(self.cfg.soft_cap, t.soft_points + points)
            else:
                t.hard += points

    # ---- fire control ----------------------------------------------------
    def _engage(self, t, key, ip, now, labels, method, path, ua, ref, enforce, decoy="", surface="",
                sent=None, info=None) -> Decision:
        cfg = self.cfg
        score = t.score
        if surface and score >= cfg.throttle_score:  # stopped, on a decoy surface: the surface answers
            decoy, labels = surface, labels + [f"surface:{surface}"]
        else:
            sent = None
        if sent:
            info = dict(info or {}, **sent)
        if score >= cfg.block_score:
            self._block(t, key, now)
            self._emit("block", ip, score, labels, method, path, ua, ref, enforce, info)
            return Decision("block", enforce, score, labels, ref, ip, decoy=decoy)
        if score >= cfg.throttle_score:
            # Tell the truth: wait at least as long as the score needs to decay.
            decay = cfg.half_life * math.log2(score / cfg.throttle_score)
            wait = max(cfg.retry_after, math.ceil(decay) + 1)
            if not decoy:                           # the decoy answers with no Retry-After: nothing to ignore
                t.throttled_until = now + wait
            self.stats["throttled"] += 1
            due = self._event_due(t, now)
            if due is not None:
                self._emit("throttle", ip, score, labels, method, path, ua, ref, enforce, dict(info or {}, **due))
            return Decision("throttle", enforce, score, labels, ref, ip, retry_after=wait, decoy=decoy)
        t.throttled_until = 0.0
        if labels:
            due = self._event_due(t, now)
            if due is not None:
                self._emit("score", ip, t.score, labels, method, path, ua, ref, enforce, dict(info or {}, **due))
        return Decision("pass", enforce, t.score, labels, ref, ip, decoy=decoy)

    def _block(self, t: _Track, key: str, now: float) -> None:
        if t.strikes_until <= now:                  # its last block ended more than strike_memory ago
            t.strikes = 0
        t.strikes += 1
        self.stats["blocked"] += 1
        ttl = min(self.cfg.block_ttl * (2 ** (t.strikes - 1)), self.cfg.max_block_ttl)
        t.strikes_until = now + ttl + self.cfg.strike_memory
        self._strikes[key] = (t.strikes, t.strikes_until)
        self._strikes.move_to_end(key)
        while self._strikes and (len(self._strikes) > self.cfg.max_strike_memory
                                 or next(iter(self._strikes.values()))[1] <= now):
            self._strikes.popitem(last=False)
        if now - self._pruned >= 60 or len(self._blocks) >= self.cfg.max_blocks:
            self._prune_blocks(now)
        self._set_block(key, now + ttl)
        t.hard = t.soft_points = 0.0     # served its sentence when the block expires
        t.throttled_until = 0.0
        del t.not_found[:]
        if t.seq and now - t.seq_at <= self.cfg.sequence_window:
            n = self.cfg.sequence_length
            for i in range(len(t.seq) - n + 1):
                self._keep_run(tuple(t.seq[i:i + n]), key, now)
        self._want_export(self._escalate(key, now))

    def _escalate(self, key: str, now: float) -> List[str]:
        """Enough blocked networks inside one wider IPv6 prefix: block the prefix
        and let that one entry stand for them. Returns the entries it replaced."""
        replaced: List[str] = []
        need, parent = self.cfg.v6_escalate_after, _wider(key)
        while need and parent and len(self._members.get(parent, ())) >= need:
            for inside in list(self._members[parent]):
                self._drop_block(inside)
                replaced.append(inside)
            self._set_block(parent, now + self.cfg.block_ttl)
            self._emit("block", parent, self.cfg.block_score, ["behavior:network-rotation"], "-", "-", "", "-",
                       self.cfg.mode == "enforce")
            parent = _wider(parent)
        return replaced

    def _set_block(self, key: str, until: float) -> None:
        if key not in self._blocks:
            parent = _wider(key)
            if parent:
                self._members.setdefault(parent, set()).add(key)
            self._wide += not key.endswith("/64") and ":" in key
        self._blocks[key] = until

    def _drop_block(self, key: str) -> bool:
        if self._blocks.pop(key, None) is None:
            return False
        parent = _wider(key)
        inside = self._members.get(parent) if parent else None
        if inside is not None:
            inside.discard(key)
            if not inside:
                del self._members[parent]
        self._wide -= not key.endswith("/64") and ":" in key
        return True

    def _prune_blocks(self, now: float) -> None:
        """Drop expired blocks, and when the table is full make room by dropping
        the tenth nearest to expiry: they have served most of their time."""
        self._pruned = now
        for key in [k for k, until in self._blocks.items() if until <= now]:
            self._drop_block(key)
        over = len(self._blocks) - self.cfg.max_blocks + 1
        if over > 0:
            nearest = sorted(self._blocks.items(), key=lambda kv: kv[1])
            for key, _ in nearest[:max(over, self.cfg.max_blocks // 10)]:
                self._drop_block(key)

    # ---- campaigns -------------------------------------------------------------
    def _link(self, key: str, wire: Optional[Tripwire], now: float) -> Tuple[Optional[_Campaign], List[str]]:
        """Put `key` in one campaign with the client the tripwire token it
        presented was given to: when that is another client, the token was
        given no more than campaign_window ago, and that client is not
        allowlisted. Returns the campaign and the labels for the request,
        campaign:<id> and, when two campaigns merged, campaign:merged=<the
        one taken in>; (None, []) when nothing is linked."""
        window = self.cfg.campaign_window
        if (not window or wire is None or wire.client == key or now - wire.issued > window
                or _key_in_nets(wire.client, self._allowed)):
            return None, []
        return self._unite(key, wire.client, now)

    def _unite(self, key: str, other: str, now: float) -> Tuple[_Campaign, List[str]]:
        """Put `key` in one campaign with `other`, whose token it presented or
        whose sequence it carried on; as _link says."""
        self._prune_campaigns(now)
        theirs, mine = self._campaign_for(other), self._campaign_for(key)
        labels = []
        if theirs is None and mine is None:
            c = self._campaigns[f"c-{other}"] = _Campaign(f"c-{other}", now)
        elif theirs is None or mine is None or theirs is mine:
            c = theirs or mine
        else:                                       # two campaigns: the older one takes the other in
            c, gone = sorted((theirs, mine), key=lambda x: (x.created, x.id))
            del self._campaigns[gone.id]
            for member in gone.members:
                del self._campaign_of[member]
                self._join(c, member)
            labels.append(f"campaign:merged={gone.id}")
        self._join(c, other)
        self._join(c, key)
        c.linked = now
        self._campaigns.move_to_end(c.id)
        return c, [f"campaign:{c.id}"] + labels

    def _campaign_for(self, key: str) -> Optional[_Campaign]:
        """The campaign `key` is in or, failing that, the one named after it
        (which it left when it was unblocked)."""
        return self._campaigns.get(self._campaign_of.get(key) or f"c-{key}")

    def _join(self, c: _Campaign, key: str) -> None:
        """Add `key` to `c`, unless it is there already or `c` is full."""
        if key not in c.members and len(c.members) < _CAMPAIGN_SIZE:
            c.members.append(key)
            self._campaign_of[key] = c.id

    def _prune_campaigns(self, now: float) -> None:
        """Forget campaigns not linked within the longer of campaign_window and
        sequence_window, and the least recently linked while the addresses in
        them outnumber max_tracks."""
        window, campaigns = self._campaign_life, self._campaigns
        while campaigns:
            c = next(iter(campaigns.values()))
            if c.linked + window > now and len(self._campaign_of) <= self.cfg.max_tracks:
                break
            del campaigns[c.id]
            for member in c.members:
                del self._campaign_of[member]

    # ---- sequences -------------------------------------------------------------
    def _guess(self, path: str, npath: str) -> bool:
        """Whether a missing `path` is one the enumeration sensor counts."""
        return not _under(path, self._enum_skip) and _extension(npath) not in self._enum_skip_ext

    def _sequence(self, t: _Track, key: str, npath: str, now: float, blocked: bool) -> Optional[str]:
        """Add `npath` to the client's sequence (Config.sequence_window),
        unless it is one of the last sequence_length - 1 there, so that no run
        holds a path twice. A blocked client's run its sequence now ends with
        is kept; for any other, returns the blocked client one kept that run,
        if any: it is carrying on where that one left off."""
        cfg, n = self.cfg, self.cfg.sequence_length
        if t.seq is None or now - t.seq_at > cfg.sequence_window:     # none yet, or too long ago to go on from
            t.seq = array("q")
        h = hash(npath)
        if h in t.seq[len(t.seq) - n + 1:]:
            return None
        if len(t.seq) >= _SEQ_MEMORY:
            del t.seq[0]
        t.seq.append(h)
        t.seq_at = now
        if len(t.seq) < n:
            return None
        run = tuple(t.seq[-n:])
        if blocked:
            self._keep_run(run, key, now)
            return None
        kept = self._runs.get(run)
        if kept is None or kept[1] <= now or kept[0] == key or _key_in_nets(kept[0], self._allowed):
            return None
        return kept[0]

    def _keep_run(self, run: Tuple[int, ...], key: str, now: float) -> None:
        """Keep `run`, from the sequence of the blocked client `key`, for
        sequence_window; at most max_tracks runs, the earliest dropped first."""
        runs = self._runs
        runs[run] = (key, now + self.cfg.sequence_window)
        runs.move_to_end(run)
        while runs and (len(runs) > self.cfg.max_tracks or next(iter(runs.values()))[1] <= now):
            runs.popitem(last=False)

    def _fan_out(self, c: _Campaign, key: str, now: float) -> None:
        """Block every address in `c` not blocked already, until the block on
        `key`, whose request linked it, ends."""
        until = max((self._blocks.get(k, 0.0) for k in self._covering(key, wide=True)), default=0.0)
        if until <= now:
            return
        if len(self._blocks) + len(c.members) >= self.cfg.max_blocks:
            self._prune_blocks(now)
        enforce, blocked = self.cfg.mode == "enforce", False
        for member in c.members:
            if member == key or _key_in_nets(member, self._allowed) or self._blocked(member, now):
                continue
            self._set_block(member, until)
            self.stats["blocked"] += 1
            blocked = True
            self._emit("block", member, self.cfg.block_score, [f"campaign:{c.id}", f"campaign:linked-by={key}"],
                       "-", "-", "", "-", enforce, self._info(member))
        if blocked:
            self._want_export()

    def _event_due(self, t: Optional[_Track], now: float) -> Optional[Dict[str, int]]:
        """Whether an event that can come with every request may be logged
        for this track (Config.event_budget): None to hold it back, else what
        it carries besides: {"held": n} on the first after a window in which
        n were held back."""
        budget = self.cfg.event_budget
        if not budget or t is None:
            return {}
        out = {}
        if not t.ev_at or now - t.ev_at >= self.cfg.half_life:
            if t.ev_held:
                out["held"] = t.ev_held
            t.ev_at, t.ev_n, t.ev_held = now, 0, 0
        if t.ev_n >= budget:
            t.ev_held += 1
            return None
        t.ev_n += 1
        return out

    def _info(self, key: str, wire: Optional[Tripwire] = None) -> Dict[str, str]:
        """What an event about a client carries besides its request: when the
        client was first seen, if its track is still held, and when the
        tripwire token it presented, if any, was given."""
        info = {}
        t = self._tracks.get(key)
        if t is not None:
            info["first"] = _iso(t.first)
        if wire is not None:
            info["issued"] = _iso(wire.issued)
        return info

    # ---- command post ------------------------------------------------------
    def blocklist(self) -> Dict[str, float]:
        """Active blocks: network -> expiry (unix time)."""
        now = self.clock()
        with self._lock:
            for key in [k for k, until in self._blocks.items() if until <= now]:
                self._drop_block(key)
            return dict(self._blocks)

    def unblock(self, ip: str) -> bool:
        """Lift the block on `ip`, including a wider IPv6 prefix that covers it,
        forget its score and its past blocks, take it out of its campaign,
        and forget the runs of its sequence kept to link others."""
        with self._state():
            key = _track_key(ip)
            self._tracks.pop(key, None)
            for run in [r for r, (k, _) in self._runs.items() if k == key]:
                del self._runs[run]
            self._strikes.pop(key, None)            # its next block, if any, is a first one again
            c = self._campaigns.get(self._campaign_of.pop(key, ""))
            if c is not None:
                c.members.remove(key)
                if not c.members:
                    del self._campaigns[c.id]
            dropped = [k for k in self._covering(key, wide=True) if self._drop_block(k)]
            if dropped:
                self._want_export(dropped)
            return bool(dropped)

    def export_blocklist(self, path: str, fmt: str = "nginx") -> int:
        """Write active blocks for the edge to enforce (nginx: `include` the file
        inside http/server and reload). Returns the number of entries written.

        Every worker process writes the same file, so each one merges: entries
        other workers wrote stay until they expire. Expiry times are kept next
        to it in `<path>.state`, and writers take turns on `<path>.lock`. Both
        files are replaced atomically."""
        return self._export(path, fmt, ())

    def _export(self, path: str, fmt: str, forget: Iterable[str]) -> int:
        mine, now, forget = self.blocklist(), self.clock(), set(forget)
        with self._export_lock, _file_lock(path + ".lock"):
            merged = {k: until for k, until in _read_state(path + ".state").items()
                      if until > now and k not in forget}
            for key, until in mine.items():
                if _is_network(key):
                    merged[key] = max(until, merged.get(key, 0.0))
            _write_atomic(path + ".state", json.dumps(merged, sort_keys=True))
            lines = [f"deny {key};" if fmt == "nginx" else key for key in sorted(merged)]
            _write_atomic(path, "\n".join(lines) + ("\n" if lines else ""))
            if path == self.cfg.blocklist_export_path:
                self._export_due = min(merged.values(), default=None)
                self._arm_timer()
        return len(merged)

    def _export_safely(self, forget: Iterable[str] = ()) -> None:
        try:
            self._export(self.cfg.blocklist_export_path, self.cfg.blocklist_export_format, forget)
        except OSError as e:
            self.log.error("blocklist export failed: %s", e)
            self._export_due = self.clock() + 60    # try again in a minute, not on every request

    def _arm_timer(self) -> None:
        """Rewrite the file when its earliest entry expires, even if no request
        arrives to notice. Needs a real clock; with an injected one the check
        at the top of check() does the same on the next request."""
        if self._timer is not None:
            self._timer.cancel()
            self._timer = None
        if self._export_due is None or self.clock is not time.time:
            return
        self._timer = threading.Timer(max(self._export_due - time.time(), 0.0) + 0.05, self._export_safely)
        self._timer.daemon = True
        self._timer.start()

    def _emit(self, action, ip, score, labels, method, path, ua, ref, enforced, extra=None) -> None:
        event = {"ts": _iso(self.clock()),
                 "action": action, "enforced": enforced, "ip": ip, "score": round(score, 1),
                 "hits": labels, "method": method, "path": path[:512], "ua": ua[:256], "ref": ref}
        if extra:
            event.update(extra)
        local = self._local
        if getattr(local, "events", None) is None:
            local.events = []
        local.events.append(event)
        if not getattr(local, "depth", 0):          # not under the lock: nothing to wait for
            self._deliver()

    # ---- tracking ------------------------------------------------------------
    def _track(self, key: str, now: float) -> _Track:
        t = self._tracks.get(key)
        if t is None:
            t = self._tracks[key] = _Track(now)
            remembered = self._strikes.get(key)
            if remembered is not None and remembered[1] > now:   # back after its track was pushed out
                t.strikes, t.strikes_until = remembered
            while len(self._tracks) > self.cfg.max_tracks:
                self._tracks.popitem(last=False)
        else:
            self._tracks.move_to_end(key)
        return t

    def _covering(self, key: str, wide: bool = False) -> List[str]:
        """`key` and, for IPv6, the wider prefixes a block on it could sit under.
        Those cost two address computations, so they are skipped while no wide
        block exists unless `wide` asks for them."""
        keys = [key]
        if ":" in key and (wide or self._wide):
            while keys[-1]:
                keys.append(_wider(keys[-1]))
            keys.pop()
        return keys

    def _blocked(self, key: str, now: float) -> bool:
        for k in self._covering(key):
            until = self._blocks.get(k)
            if until is None:
                continue
            if until > now:
                return True
            self._drop_block(k)
        return False

    def _decay(self, t: _Track, now: float) -> None:
        dt = now - t.updated
        if dt > 0:
            factor = 0.5 ** (dt / self.cfg.half_life)
            t.hard *= factor
            t.soft_points *= factor
            if t.score < 0.5:
                t.hard = t.soft_points = 0.0
        t.updated = now

    def _soft_due(self, t: _Track, label: str, now: float) -> bool:
        """Soft signals count once per half-life, so a legitimate script or
        monitor cannot talk itself into a block just by existing."""
        last = t.soft.get(label)
        if last is not None and now - last < self.cfg.half_life:
            return False
        t.soft[label] = now
        return True
