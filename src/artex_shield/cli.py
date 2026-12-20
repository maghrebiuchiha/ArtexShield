"""artex-shield: the tools that go with the shield.

    artex-shield callbacks serve [--listen HOST:PORT] [--tls-listen HOST:PORT --tls-cert FILE --tls-key FILE]
    artex-shield callbacks read [--follow] FILE...
    artex-shield timeline --log FILE [--log FILE]... [--json] [IP | CAMPAIGN]
    artex-shield verify-log [--allow-unchained] [--json] [--anchors FILE [--allow-unanchored]] [--save-anchors FILE] FILE...
    artex-shield evidence --log FILE [--log FILE]... [--anchors FILE] [--out FILE.zip] IP | CAMPAIGN
    artex-shield report --log FILE [--log FILE]... [--anchors FILE] [--out DIR] [--no-lookup] IP | CAMPAIGN
    artex-shield archive-tripwire [--index N] SITE
    artex-shield dns-check [--names FILE]... [--ct] [--resolver IP[:PORT]] [--no-http] [--all] [--json]
                           DOMAIN

The callbacks tools read the tripwire secret from ARTEX_SHIELD_TRIPWIRE_SECRET (never from
the command line, where other users of the machine can see it) and the
callback domain from --domain or ARTEX_SHIELD_CALLBACK_DOMAIN: the same two
settings the shield was given. Events go to standard output as JSON lines,
or to --log, appended.

The timeline reads the shield's event logs (and the callbacks' events): with
no address or campaign it lists the campaigns it finds; with an address, that
client's history; with a campaign, how its addresses are linked and each
one's history. See artex_shield.timeline.

verify-log checks the hash chain of logs written with event_chain (--save-anchors keeps
where each chain ends, --anchors checks the logs against that later);
evidence writes a zip of what the logs hold about a campaign or an address,
with that chain; report looks up each of its addresses' abuse contacts by
RDAP and writes a draft report to each, sending nothing. A log written with
event_chain_secret is checked with the secret in ARTEX_SHIELD_EVENT_CHAIN_SECRET.
`callbacks serve|read --chain` chain the callback events the same way. See
artex_shield.evidence and artex_shield.report.

archive-tripwire makes a path for an archive-only tripwire (Config.archive_paths)
and prints the steps to get it into the Wayback Machine and then off your
site: the page to serve there, and the addresses to open by hand. With
ARTEX_SHIELD_ARCHIVE_SECRET set the path comes from it (the same each time);
without, it is made at random. It connects nowhere.

dns-check lists your subdomains (from --names files, from certificate
transparency with --ct, or both) and flags each whose CNAME points at a
service no one has claimed: a target that does not exist, or a service whose
own page says no one has claimed the name. It asks only about names under the
domain given. See artex_shield.dnscheck.
"""
from __future__ import annotations

import argparse
import json
import os
import io
import signal
import sys
import threading
import time
from typing import Dict, List, Optional, TextIO, Union

from . import __version__
from .callbacks import MAX_CONNECTIONS, Reader, Receiver, follow, json_lines, read_log, tls_context
from .chain import Chain
from .core import Config
from .decoys import archive_page, archive_urls, make_archive_path
from .evidence import (Scan, anchors_text, bundle, chain_anchored, chain_state, default_name, find, read_anchors,
                       render_verdict, scan)
from .proxy import _host_port
from .report import BOOTSTRAP, Lookup, Network, RDAPError, drafts, index, write
from .timeline import client_key, read_logs, render_campaign, render_client, render_list, shown

SECRET_ENV = "ARTEX_SHIELD_EVENT_CHAIN_SECRET"


def _reader(args: argparse.Namespace) -> Reader:
    secret = os.environ.get("ARTEX_SHIELD_TRIPWIRE_SECRET", "")
    domain = args.domain or os.environ.get("ARTEX_SHIELD_CALLBACK_DOMAIN", "")
    if not secret:
        raise SystemExit("artex-shield callbacks: set ARTEX_SHIELD_TRIPWIRE_SECRET to the shield's tripwire_secret")
    if not domain:
        raise SystemExit("artex-shield callbacks: give the shield's callback_domain, with --domain or "
                         "ARTEX_SHIELD_CALLBACK_DOMAIN")
    try:
        cfg = Config(tripwire_secret=secret, callback_domain=domain)     # checked as the shield checks them
    except ValueError as e:
        raise SystemExit(f"artex-shield callbacks: {e}")
    return Reader(secret, cfg.callback_domain)


def _out(args: argparse.Namespace) -> TextIO:
    if args.log:
        return open(args.log, "a", encoding="utf-8")
    return sys.stdout


def _sink(args: argparse.Namespace):
    """Where the callback events go: JSON lines, chained with --chain."""
    chain = Chain(os.environ.get(SECRET_ENV, "")) if args.chain else None
    return json_lines(_out(args), chain)


def _serve(args: argparse.Namespace) -> int:
    reader = _reader(args)
    tls = None
    if args.tls_listen or args.tls_cert or args.tls_key:
        if not (args.tls_listen and args.tls_cert and args.tls_key):
            raise SystemExit("artex-shield callbacks: --tls-listen, --tls-cert and --tls-key go together")
        tls = tls_context(args.tls_cert, args.tls_key)
    try:
        listen = _host_port(args.listen) if args.listen != "off" else None
        tls_listen = _host_port(args.tls_listen) if args.tls_listen else None
    except ValueError as e:
        raise SystemExit(f"artex-shield callbacks: {e}")
    receiver = Receiver(reader, _sink(args), listen, tls_listen, tls, max_connections=args.max_connections)
    stop = threading.Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda *_: stop.set())
    receiver.start()
    where = ", ".join(f"{h}:{p}" for h, p in receiver.addresses)
    print(f"artex-shield callbacks: listening on {where} for names under {reader.domain}; answering 204, "
          f"logging callbacks", file=sys.stderr, flush=True)
    stop.wait()
    receiver.stop()
    return 0


def _read(args: argparse.Namespace) -> int:
    reader = _reader(args)
    sink = _sink(args)
    if args.follow:
        if len(args.files) != 1 or args.files[0] == "-":
            raise SystemExit("artex-shield callbacks: --follow reads one file")
        stop = threading.Event()
        for sig in (signal.SIGINT, signal.SIGTERM):
            signal.signal(sig, lambda *_: stop.set())
        read_log(follow(args.files[0], stop), reader, sink)
        return 0
    found = 0
    for name in args.files:
        if name == "-":
            found += read_log(sys.stdin, reader, sink)
            continue
        with open(name, encoding="utf-8", errors="replace") as f:
            found += read_log(f, reader, sink)
    print(f"artex-shield callbacks: {found} callback(s) found", file=sys.stderr)
    return 0


def _timeline(args: argparse.Namespace) -> int:
    try:
        log = read_logs(args.log, sys.stdin)
    except OSError as e:
        raise SystemExit(f"artex-shield timeline: {e}")
    print(f"artex-shield timeline: {len(log.events)} event(s) in {log.lines} line(s)", file=sys.stderr)
    target = (args.target or "").strip()
    if not target:
        if args.json:
            for c in log.campaigns().values():
                print(json.dumps({"campaign": c.id, "members": c.members, "names": c.names}))
        else:
            for line in render_list(log):
                print(line)
        return 0
    c = log.campaign(target)
    if c is not None:
        if args.json:
            for member in c.members:
                for entry in log.history(member):
                    print(json.dumps(dict(entry.as_dict(), campaign=c.id), separators=(",", ":")))
        else:
            for line in render_campaign(log, c):
                print(line)
        return 0
    key = client_key(target)
    if not log.history(key):
        print(f"artex-shield timeline: nothing about {target} in the log", file=sys.stderr)
        return 1
    if args.json:
        for entry in log.history(key):
            print(json.dumps(entry.as_dict(), separators=(",", ":")))
    else:
        for line in render_client(log, key):
            print(line)
    return 0


def _stdin() -> TextIO:
    """Standard input, its bytes kept as they are (see evidence.read_text)."""
    buffer = getattr(sys.stdin, "buffer", None)
    if buffer is None:
        return sys.stdin
    return io.TextIOWrapper(buffer, encoding="utf-8", errors="surrogateescape", newline="")


def _scan(paths: List[str], tool: str, args: Optional[argparse.Namespace] = None) -> Scan:
    anchors = None
    if args is not None and getattr(args, "anchors", None):
        try:
            with open(args.anchors, encoding="utf-8") as f:
                anchors = read_anchors(f)
        except (OSError, ValueError) as e:
            raise SystemExit(f"artex-shield {tool}: {e}")
    try:
        return scan(paths, _stdin() if "-" in paths else None, os.environ.get(SECRET_ENV, ""), anchors,
                    bool(getattr(args, "allow_unanchored", False)))
    except OSError as e:
        raise SystemExit(f"artex-shield {tool}: {e}")


def _verify(args: argparse.Namespace) -> int:
    keyed = bool(os.environ.get(SECRET_ENV))
    s = _scan(args.files, "verify-log", args)
    verdict = s.checker.verdict()
    ok = verdict.intact(args.allow_unchained)
    if args.save_anchors:
        if not ok:
            print("artex-shield verify-log: not intact, so no anchors were saved", file=sys.stderr)
        else:
            try:
                with open(args.save_anchors, "x", encoding="utf-8") as f:
                    f.write(anchors_text(verdict, time.time()))
            except OSError as e:
                raise SystemExit(f"artex-shield verify-log: {e}")
    if args.json:
        print(json.dumps({"intact": ok, "events": verdict.events, "files": verdict.files, "keyed": keyed,
                          "chains": {cid: r.as_dict() for cid, r in verdict.chains.items()},
                          "unchained": verdict.unchained, "malformed": verdict.malformed}, indent=1))
    else:
        for line in render_verdict(verdict, args.allow_unchained, keyed):
            print(line)
    return 0 if ok else 1


def _target(s: Scan, target: str, tool: str):
    c = find(s.log, target.strip())
    if c is None:
        raise SystemExit(f"artex-shield {tool}: nothing about {target} in the log")
    return c


def _evidence(args: argparse.Namespace) -> int:
    s = _scan(args.log, "evidence", args)
    c = _target(s, args.target, "evidence")
    now = time.time()
    out = args.out or default_name(c, now)
    try:
        made = bundle(s, c, out, now, bool(os.environ.get(SECRET_ENV)), __version__)
    except FileExistsError:
        raise SystemExit(f"artex-shield evidence: {out} is there already; it is never overwritten")
    print(f"artex-shield evidence: wrote {out}: {made['events']} event(s) about {len(c.members)} address(es) of "
          f"{shown(c.id)}", file=sys.stderr)
    if made["chains"] == 0:
        print("artex-shield evidence: these events carry no hash chain (the log was written with event_chain off)",
              file=sys.stderr)
    elif not made["intact"]:
        print("artex-shield evidence: WARNING: the hash chain is NOT intact, or some events carry none: see "
              "chain.json in the bundle and run artex-shield verify-log", file=sys.stderr)
    return 0


def _report(args: argparse.Namespace) -> int:
    s = _scan(args.log, "report", args)
    c = _target(s, args.target, "report")
    now = time.time()
    found: Dict[str, Union[Network, str]] = {}
    if not args.no_lookup:
        lookup = Lookup(args.rdap_bootstrap, args.delay)
        for member in c.members:
            try:
                found[member] = lookup(member)
            except RDAPError as e:
                found[member] = str(e)
            except ValueError:
                found[member] = "not an address"
            net = found[member]
            print(f"artex-shield report: {shown(member)}: " + (", ".join(net.emails) or "no abuse contact" if
                                                         isinstance(net, Network) else shown(net)), file=sys.stderr)
    made = drafts(s, c, found, now, chain_state(s, c.members), __version__, chain_anchored(s, c.members))
    out = args.out or "reports-" + default_name(c, now)[len("evidence-"):-len(".zip")]
    files = {d.name: d.text for d in made}
    files["index.txt"] = index(c, found, made, now)
    try:
        write(out, files)
    except FileExistsError as e:
        raise SystemExit(f"artex-shield report: {e}")
    except OSError as e:
        raise SystemExit(f"artex-shield report: {e}")
    print(f"artex-shield report: wrote {len(made)} draft(s) and index.txt to {out}. Nothing was sent: read each "
          f"draft, fill in its <...> parts, and send it yourself if you decide to.", file=sys.stderr)
    return 0


def _archive(args: argparse.Namespace) -> int:
    secret = os.environ.get("ARTEX_SHIELD_ARCHIVE_SECRET", "")
    if secret and len(secret.encode()) < 16:
        raise SystemExit("artex-shield archive-tripwire: ARTEX_SHIELD_ARCHIVE_SECRET must be at least 16 bytes")
    path = make_archive_path(secret or None, args.index)
    try:
        save, index = archive_urls(args.site, path)
    except ValueError as e:
        raise SystemExit(f"artex-shield archive-tripwire: {e}")
    url = save[len("https://web.archive.org/save/"):]
    print(f"""An archive-only tripwire for {url}

path: {path}{"" if secret else "   (made at random: keep it)"}

1. Serve this page at that path, and link to it from nowhere (a static file is enough):

{archive_page()}
2. Open this in your browser, to have the Wayback Machine capture it:

   {save}

3. Open this now and then until it lists a capture. That takes minutes to days, and
   tools that read the archive see the URL only once it does:

   {index}

4. Take the page down (your site then answers that path as any missing page), and
   add the path to archive_paths:

   Python:      Config(archive_paths=["{path}"], ...)
   the proxy:   archive_paths = ["{path}"] under [shield]  (ARTEX_SHIELD_ARCHIVE_PATHS)
   PHP:         ARTEX_SHIELD_ARCHIVE_PATHS={path}  (WordPress: "Archive paths" in the settings)
   OpenResty:   ARTEX_SHIELD_ARCHIVE_PATHS={path}
   Node:        archivePaths: ["{path}"]

From then on a request for it blocks the address at once (decoy:archive-url). Nothing
here was sent anywhere: the archive hears of the page only when you open step 2.""")
    return 0


def _dns_check(args: argparse.Namespace) -> int:
    from . import dnscheck
    from .report import RDAPError
    try:
        domain = dnscheck.hostname(args.domain)
        server = dnscheck.resolver_address(args.resolver) if args.resolver else dnscheck.system_resolver()
    except ValueError as e:
        raise SystemExit(f"artex-shield dns-check: {e}")
    if not args.names and not args.ct:
        raise SystemExit("artex-shield dns-check: give --names FILE, --ct, or both")
    names, left_out = [domain], []
    for path in args.names or ():
        try:
            with (sys.stdin if path == "-" else open(path, encoding="utf-8", errors="replace")) as f:
                keep, out = dnscheck.read_names(f, domain)
        except OSError as e:
            raise SystemExit(f"artex-shield dns-check: {e}")
        names += keep
        left_out += out
    if args.ct:
        try:
            names += dnscheck.ct_names(domain, args.ct_url)
        except RDAPError as e:
            raise SystemExit(f"artex-shield dns-check: certificate transparency: {e}")
    names = list(dict.fromkeys(names))
    if left_out:
        print(f"artex-shield dns-check: left out {len(left_out)} name(s) not under {domain}, such as "
              f"{shown(left_out[0])}", file=sys.stderr)
    findings = dnscheck.check(names, dnscheck.Resolver(server, timeout=args.timeout), http=not args.no_http,
                              timeout=args.timeout)
    flagged = [f for f in findings if f.flagged]
    if args.json:
        for f in findings:
            if f.flagged or args.all:
                print(dnscheck.as_json(f))
    else:
        for line in dnscheck.render(findings, args.all):
            print(line)
        errors = sum(f.status == "error" for f in findings)
        print(f"\nchecked {len(names)} name(s) under {domain}: {len(flagged)} to fix"
              + (f", {errors} not answered (see --all)" if errors else "")
              + (". Check each by hand, then remove its DNS record or claim the resource back." if flagged else "."))
    return 1 if flagged else 0


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(prog="artex-shield", description="Tools that go with artex-shield.")
    tools = ap.add_subparsers(dest="tool", required=True)
    cb = tools.add_parser("callbacks", help="log requests and DNS lookups of the callback names the decoys hand out")
    what = cb.add_subparsers(dest="what", required=True)
    serve = what.add_parser("serve", help="listen for requests to the callback names; answer 204, log each one")
    serve.add_argument("--listen", default="0.0.0.0:8080",
                       help="host:port for plain HTTP (default 0.0.0.0:8080), or off")
    serve.add_argument("--tls-listen", help="host:port for HTTPS, with --tls-cert and --tls-key")
    serve.add_argument("--tls-cert", help="PEM certificate chain, ideally for *.<callback domain>")
    serve.add_argument("--tls-key", help="PEM private key")
    serve.add_argument("--max-connections", type=int, default=MAX_CONNECTIONS,
                       help=f"connections handled at once; more are closed (default {MAX_CONNECTIONS})")
    read = what.add_parser("read", help="find lookups of the callback names in a DNS server's query log")
    read.add_argument("files", nargs="+", help="log files, or - for standard input")
    read.add_argument("--follow", action="store_true", help="keep reading the file as it grows, like tail -f")
    for p in (serve, read):
        p.add_argument("--domain", help="the callback domain (default: ARTEX_SHIELD_CALLBACK_DOMAIN)")
        p.add_argument("--log", help="append events to this file instead of standard output")
        p.add_argument("--chain", action="store_true",
                       help=f"chain the events, as the shield's event_chain does (key: {SECRET_ENV}, if set)")
    tl = tools.add_parser("timeline", help="each client's history, and the campaigns that link clients, from the logs")
    tl.add_argument("target", nargs="?", help="an address or a campaign (c-...); none lists the campaigns")
    tl.add_argument("--log", action="append", required=True,
                    help="an event log (repeat for more; .gz is read too; - for standard input)")
    tl.add_argument("--json", action="store_true", help="one JSON object a line instead of text")
    vl = tools.add_parser("verify-log", help="check the hash chain of event logs written with event_chain")
    vl.add_argument("files", nargs="+", help="event logs, in any order (.gz is read too; - for standard input)")
    vl.add_argument("--allow-unchained", action="store_true",
                    help="do not fail for events that carry no chain (written before event_chain was on)")
    vl.add_argument("--json", action="store_true", help="the result as JSON")
    vl.add_argument("--save-anchors", metavar="FILE",
                    help="when intact, write where each chain ends to FILE (a new file), to keep away from the logs")
    vl.add_argument("--allow-unanchored", action="store_true",
                    help="with --anchors: do not fail for chains the anchors do not hold (started since)")
    ev = tools.add_parser("evidence", help="write a zip of what the logs hold about a campaign or an address")
    rp = tools.add_parser("report", help="draft an abuse report to each address's provider, found by RDAP; "
                                         "sends nothing")
    for p in (vl, ev, rp):
        p.add_argument("--anchors", metavar="FILE",
                       help="where each chain ended, as --save-anchors wrote it: each must be there, with that hash")
    for p in (ev, rp):
        p.add_argument("target", help="a campaign (c-...) or an address")
        p.add_argument("--log", action="append", required=True,
                       help="an event log (repeat for more; .gz is read too; - for standard input)")
    ev.add_argument("--out", help="the zip to write (default evidence-<campaign>-<UTC time>.zip); never overwritten")
    rp.add_argument("--out", help="the folder for the drafts (default reports-<campaign>-<UTC time>); "
                                  "no file in it is overwritten")
    rp.add_argument("--no-lookup", action="store_true", help="look nothing up: one draft, the contact left blank")
    rp.add_argument("--rdap-bootstrap", default=BOOTSTRAP,
                    help=f"where the RDAP bootstrap files ipv4.json and ipv6.json are (default {BOOTSTRAP})")
    rp.add_argument("--delay", type=float, default=1.0, help="seconds between two RDAP questions (default 1)")
    ar = tools.add_parser("archive-tripwire", help="make a path for an archive-only tripwire, and print the steps to "
                                                    "get it archived and then off your site; connects nowhere")
    ar.add_argument("site", help="your site's origin, such as https://www.example.com")
    ar.add_argument("--index", type=int, default=0,
                    help="which path, with ARTEX_SHIELD_ARCHIVE_SECRET set (0, 1, ...; default 0)")
    dc = tools.add_parser("dns-check", help="flag your subdomains whose CNAME points at a service no one has claimed; "
                                            "asks only about names under the domain")
    dc.add_argument("domain", help="your domain, such as example.com")
    dc.add_argument("--names", action="append", metavar="FILE",
                    help="a file of host names, one a line (repeat for more; - for standard input)")
    dc.add_argument("--ct", action="store_true", help="also the names in certificates issued for the domain (crt.sh)")
    dc.add_argument("--ct-url", default="https://crt.sh/?q=%25.{domain}&output=json",
                    help="a crt.sh-style search, {domain} in it (default crt.sh)")
    dc.add_argument("--resolver", help="the DNS resolver to ask, IP or IP:PORT (default: /etc/resolv.conf's first)")
    dc.add_argument("--no-http", action="store_true",
                    help="DNS only: do not GET / from names whose service is known by its page")
    dc.add_argument("--timeout", type=float, default=5.0, help="seconds for each question (default 5)")
    dc.add_argument("--all", action="store_true", help="list every name, not only those to fix")
    dc.add_argument("--json", action="store_true", help="one JSON object a line")
    args = ap.parse_args(argv)
    if args.tool == "dns-check":
        return _dns_check(args)
    if args.tool == "archive-tripwire":
        return _archive(args)
    if args.tool == "timeline":
        return _timeline(args)
    if args.tool == "verify-log":
        return _verify(args)
    if args.tool == "evidence":
        return _evidence(args)
    if args.tool == "report":
        return _report(args)
    return _serve(args) if args.what == "serve" else _read(args)


if __name__ == "__main__":
    raise SystemExit(main())
