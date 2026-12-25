"""Command line entry point."""

import argparse
import sqlite3
import sys
from collections.abc import Sequence
from datetime import datetime
from pathlib import Path

from tooltripwire.audit import AuditLog, default_path, recent
from tooltripwire.proxy import EXIT_PROXY_FAILURE, Proxy


def main(argv: Sequence[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if args[:1] == ["log"]:
        return show_log(args[1:])
    return run_proxy(args)


def run_proxy(args: list[str]) -> int:
    split = args.index("--") if "--" in args else len(args)
    own, command = args[:split], args[split + 1 :]
    parser = argparse.ArgumentParser(
        prog="tooltripwire",
        usage="tooltripwire [options] -- <server command>\n       tooltripwire log [options]",
        description="Run an MCP stdio server behind an auditing proxy.",
    )
    parser.add_argument("--db", type=Path, default=default_path(), help="audit database file")
    parser.add_argument(
        "--metadata-only", action="store_true", help="log methods and timings, not message bodies"
    )
    options = parser.parse_args(own)
    if not command:
        parser.error("put the server command after --")

    try:
        audit = AuditLog(options.db, command, bodies=not options.metadata_only)
    except (OSError, sqlite3.Error) as error:
        print(f"tooltripwire: cannot open audit log {options.db}: {error}", file=sys.stderr)
        return EXIT_PROXY_FAILURE
    try:
        proxy = Proxy(command, audit)
    except OSError as error:
        print(f"tooltripwire: cannot start {command[0]}: {error}", file=sys.stderr)
        audit.close()
        return 127
    try:
        return proxy.run()
    finally:
        audit.close()


def show_log(args: list[str]) -> int:
    parser = argparse.ArgumentParser(
        prog="tooltripwire log", description="Show the most recent audited messages."
    )
    parser.add_argument("--db", type=Path, default=default_path(), help="audit database file")
    parser.add_argument("-n", type=int, default=50, metavar="COUNT", help="how many to show")
    options = parser.parse_args(args)
    try:
        rows = recent(options.db, options.n)
    except sqlite3.Error as error:
        print(f"tooltripwire: cannot read {options.db}: {error}", file=sys.stderr)
        return 1
    for row in rows:
        at = datetime.fromtimestamp(row["at"]).strftime("%H:%M:%S.%f")[:-3]
        what = " ".join(filter(None, (row["method"], row["tool"]))) or "-"
        took = f"{row['latency_ms']:.1f} ms" if row["latency_ms"] is not None else ""
        print(
            # Names come from an untrusted server, so escape terminal control codes.
            f"{at}  {row['session_id'][:6]}  {row['sender']:<6}  {row['kind']:<12}  "
            f"{ascii(what)[1:-1]:<34}  {row['size']:>7} B  {took}".rstrip()
        )
    return 0
