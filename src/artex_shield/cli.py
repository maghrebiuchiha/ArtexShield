"""artex-shield: the tools that go with the shield.

    artex-shield callbacks serve [--listen HOST:PORT] [--tls-listen HOST:PORT --tls-cert FILE --tls-key FILE]
    artex-shield callbacks read [--follow] FILE...

Both read the tripwire secret from ARTEX_SHIELD_TRIPWIRE_SECRET (never from
the command line, where other users of the machine can see it) and the
callback domain from --domain or ARTEX_SHIELD_CALLBACK_DOMAIN: the same two
settings the shield was given. Events go to standard output as JSON lines,
or to --log, appended.
"""
from __future__ import annotations

import argparse
import os
import signal
import sys
import threading
from typing import List, Optional, TextIO

from .callbacks import MAX_CONNECTIONS, Reader, Receiver, follow, json_lines, read_log, tls_context
from .core import Config
from .proxy import _host_port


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
    args = ap.parse_args(argv)
    return _serve(args) if args.what == "serve" else _read(args)


if __name__ == "__main__":
    raise SystemExit(main())
