"""artex-shield: the tools that go with the shield.

    artex-shield callbacks serve [--listen HOST:PORT] [--tls-listen HOST:PORT --tls-cert FILE --tls-key FILE]
    artex-shield callbacks read [--follow] FILE...
    artex-shield timeline --log FILE [--log FILE]... [--json] [IP | CAMPAIGN]

The callbacks tools read the tripwire secret from ARTEX_SHIELD_TRIPWIRE_SECRET (never from
the command line, where other users of the machine can see it) and the
callback domain from --domain or ARTEX_SHIELD_CALLBACK_DOMAIN: the same two
settings the shield was given. Events go to standard output as JSON lines,
or to --log, appended.

The timeline reads the shield's event logs (and the callbacks' events): with
no address or campaign it lists the campaigns it finds; with an address, that
client's history; with a campaign, how its addresses are linked and each
one's history. See artex_shield.timeline.
"""
from __future__ import annotations

import argparse
import json
import os
import signal
import sys
import threading
from typing import List, Optional, TextIO

from .callbacks import MAX_CONNECTIONS, Reader, Receiver, follow, json_lines, read_log, tls_context
from .core import Config
from .proxy import _host_port
from .timeline import client_key, read_logs, render_campaign, render_client, render_list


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
    out = _out(args)
    receiver = Receiver(reader, json_lines(out), listen, tls_listen, tls, max_connections=args.max_connections)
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
    sink = json_lines(_out(args))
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
    tl = tools.add_parser("timeline", help="each client's history, and the campaigns that link clients, from the logs")
    tl.add_argument("target", nargs="?", help="an address or a campaign (c-...); none lists the campaigns")
    tl.add_argument("--log", action="append", required=True,
                    help="an event log (repeat for more; .gz is read too; - for standard input)")
    tl.add_argument("--json", action="store_true", help="one JSON object a line instead of text")
    args = ap.parse_args(argv)
    if args.tool == "timeline":
        return _timeline(args)
    return _serve(args) if args.what == "serve" else _read(args)


if __name__ == "__main__":
    raise SystemExit(main())
