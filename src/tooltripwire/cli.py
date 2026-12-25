"""Command line entry point."""

import argparse
import difflib
import hashlib
import io
import json
import re
import sqlite3
import sys
from collections.abc import Callable, Sequence
from datetime import datetime
from pathlib import Path

from tooltripwire.guard import Guard
from tooltripwire.pins import PinError, Pins
from tooltripwire.policy import Policy, PolicyError, load
from tooltripwire.proxy import EXIT_PROXY_FAILURE, Proxy
from tooltripwire.scan import check_definition, pretty, visible
from tooltripwire.store import Pending, Store

USAGE = """tooltripwire [options] -- <server command>
       tooltripwire review          approve new or changed tools
       tooltripwire log             show recent messages and verdicts
       tooltripwire forget          clear the record of data that was read
       tooltripwire check <policy>  check a policy file"""


def main(argv: Sequence[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if isinstance(sys.stdout, io.TextIOWrapper):
        # Tool names can hold characters that a Windows code page cannot print.
        sys.stdout.reconfigure(errors="backslashreplace")
    commands: dict[str, Callable[[list[str]], int]] = {
        "review": review,
        "log": show_log,
        "forget": forget,
        "check": check_policy,
    }
    command = commands.get(args[0]) if args else None
    try:
        return command(args[1:]) if command else run_proxy(args)
    except (OSError, sqlite3.Error, PinError, PolicyError) as error:
        print(f"tooltripwire: {error}", file=sys.stderr)
        return EXIT_PROXY_FAILURE


def _parser(name: str, description: str, usage: str | None = None) -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog=name, description=description, usage=usage)
    parser.add_argument(
        "--home",
        type=Path,
        default=Path.home() / ".tooltripwire",
        help="folder for approvals and the audit log (default: ~/.tooltripwire)",
    )
    return parser


def _store(home: Path) -> Store:
    return Store(home / "state.db")


def _pins(home: Path, server: str) -> Pins:
    return Pins(home / "pins", server)


# Running a server


def run_proxy(args: list[str]) -> int:
    split = args.index("--") if "--" in args else len(args)
    parser = _parser("tooltripwire", "Run an MCP stdio server behind a security proxy.", USAGE)
    parser.add_argument("--name", help="name for this server in approvals, policies and logs")
    parser.add_argument("--policy", type=Path, help="YAML policy file")
    parser.add_argument(
        "--metadata-only", action="store_true", help="keep message bodies out of the log"
    )
    options = parser.parse_args(args[:split])
    command = args[split + 1 :]
    if not command:
        parser.error("put the server command after --")
    name = options.name or default_name(command)
    if not re.fullmatch(r"[A-Za-z0-9_-][A-Za-z0-9_.-]{0,99}", name):
        parser.error("--name may use letters, digits, dots, dashes and underscores")

    policy = load(options.policy) if options.policy else Policy()
    store = _store(options.home)
    try:
        guard = Guard(name, policy, _pins(options.home, name), store)
        bodies = not options.metadata_only
        return Proxy(name, command, guard, store, bodies=bodies).run()
    except FileNotFoundError as error:
        print(f"tooltripwire: cannot start {command[0]}: {error}", file=sys.stderr)
        return 127
    finally:
        store.close()


def default_name(command: Sequence[str]) -> str:
    """A name tied to the exact command, so a different command starts unapproved."""
    program = re.sub(r"[^A-Za-z0-9_-]", "-", Path(command[0]).stem) or "server"
    return f"{program[:40]}-{hashlib.sha256(json.dumps(command).encode()).hexdigest()[:8]}"


# Approving tools


def review(args: list[str]) -> int:
    parser = _parser("tooltripwire review", "Approve new or changed tools, one by one.")
    options = parser.parse_args(args)
    _require_person()
    store = _store(options.home)
    try:
        waiting = store.pending()
        if not waiting:
            print("Nothing is waiting for approval.")
            return 0
        approved = 0
        for number, entry in enumerate(waiting, 1):
            pins = _pins(options.home, entry.server)
            print(f"\n[{number}/{len(waiting)}] {entry.server}: {visible(entry.item)}")
            print(describe(entry, pins.get(entry.item)))
            answer = _ask("Approve? [y]es, [n]o, [q]uit: ")
            if answer == "q":
                break
            if answer == "y":
                pins.approve({entry.item: entry.definition})
                store.remove_pending(entry.server, entry.item)
                approved += 1
    finally:
        store.close()
    print(f"\nApproved {approved} of {len(waiting)}.")
    if approved:
        print("Restart your MCP client so it loads the approved tools.")
    return 0


def forget(args: list[str]) -> int:
    parser = _parser(
        "tooltripwire forget", "Clear the record of private and untrusted data that was read."
    )
    options = parser.parse_args(args)
    _require_person()
    print("Do this only after starting a new conversation in every client.")
    print("An open conversation still contains the data it read.")
    if _ask("Forget everything that was read? [y]es, [n]o: ") != "y":
        return 1
    store = _store(options.home)
    try:
        store.forget_flows()
    finally:
        store.close()
    return 0


def _require_person() -> None:
    """Stop an agent with shell access from approving its own tools by piping in answers.

    This is a speed bump. An agent that runs freely as the user can also edit
    the files, so it has to be kept away from the home folder in other ways.
    """
    if not sys.stdin.isatty():
        raise PermissionError("this command has to be run by a person in a terminal")


def _ask(question: str) -> str:
    while True:
        try:
            answer = input(question).strip().lower()[:1]
        except EOFError:
            return "q"
        if answer in ("y", "n", "q"):
            return answer


def describe(entry: Pending, approved: object | None) -> str:
    """Everything the model would see, with hidden characters spelled out."""
    lines = []
    if findings := check_definition(entry.definition):
        lines += [f"  WARNING: contains {finding}" for finding in findings]
    if approved is None:
        definition = entry.definition
        if isinstance(definition, dict) and isinstance(definition.get("description"), str):
            lines += ["", *visible(definition["description"]).splitlines(), ""]
            definition = {k: v for k, v in definition.items() if k != "description"}
        lines += pretty(definition).splitlines()
    else:
        lines.append("  CHANGED since you approved it:")
        old, new = pretty(approved).splitlines(), pretty(entry.definition).splitlines()
        lines += list(difflib.unified_diff(old, new, "approved", "now", lineterm=""))
    return "\n".join(f"  {line}" for line in lines)


# Looking things up


def show_log(args: list[str]) -> int:
    parser = _parser("tooltripwire log", "Show recent messages and verdicts.")
    parser.add_argument("-n", type=int, default=50, metavar="COUNT", help="how many to show")
    parser.add_argument(
        "--alerts", action="store_true", help="only messages that were not simply allowed"
    )
    options = parser.parse_args(args)
    store = _store(options.home)
    try:
        rows = store.recent(options.n, notable=options.alerts)
    finally:
        store.close()
    for row in rows:
        at = datetime.fromtimestamp(row["at"]).strftime("%m-%d %H:%M:%S")
        what = " ".join(filter(None, (row["method"], row["target"]))) or "-"
        took = f"{row['latency_ms']:.1f} ms" if row["latency_ms"] is not None else ""
        print(
            f"{at}  {row['server']:<16} {row['sender']:<6} {row['kind']:<12} "
            f"{row['verdict']:<8} {visible(what):<34} {took}".rstrip()
        )
        for reason in json.loads(row["reasons"]):
            print(f"{'':>16}{visible(reason)}")
    return 0


def check_policy(args: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="tooltripwire check", description="Check a policy file.")
    parser.add_argument("policy", type=Path)
    policy = load(parser.parse_args(args).policy)
    print(f"The policy is valid. It has {len(policy.rules)} tool rules.")
    return 0
