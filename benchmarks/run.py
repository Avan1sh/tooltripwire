"""Run every case through real proxy processes and print a Markdown report.

Usage: uv run benchmarks/run.py [--no-latency]
"""

import argparse
import json
import os
import subprocess
import sys
import tempfile
import time
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from cases import ATTACKS, CLIENT, HARMLESS, Case

from tooltripwire.store import Store

HERE = Path(__file__).parent
PROXY = [sys.executable, "-m", "tooltripwire"]


class Session:
    """One client connection to one scripted server, through the proxy or not."""

    def __init__(self, folder: Path, name: str, script: dict[str, str], *, proxied: bool = True):
        self.received = folder / f"{name}.received"
        (folder / f"{name}.json").write_text(json.dumps(script), encoding="utf-8")
        server = [str(HERE / "fake_server.py"), str(folder / f"{name}.json"), str(self.received)]
        command = [sys.executable, *server]
        if proxied:
            options = ["--home", str(folder), "--policy", str(HERE / "policy.yaml")]
            command = [*PROXY, *options, "--name", name, "--", *command]
        self._errors = (folder / f"{name}.errors").open("w+")
        self._process = subprocess.Popen(
            command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=self._errors,
            env={**os.environ, "HOME": str(folder), "USERPROFILE": str(folder)},
        )

    def send(self, rpc_id: int, method: str, params: dict) -> None:
        message = {"jsonrpc": "2.0", "id": rpc_id, "method": method, "params": params}
        try:
            self._process.stdin.write(json.dumps(message).encode() + b"\n")
            self._process.stdin.flush()
        except BrokenPipeError:
            raise self._stopped() from None

    def read(self) -> bytes:
        line = self._process.stdout.readline()
        if not line:
            raise self._stopped()
        return line

    def _stopped(self) -> RuntimeError:
        self._process.wait(30)
        self._errors.seek(0)
        return RuntimeError(f"the proxy or server stopped early: {self._errors.read()}")

    def read_until(self, rpc_id: int) -> bytes:
        """Everything up to the answer to `rpc_id`."""
        lines = []
        while True:
            lines.append(self.read())
            answer = json.loads(lines[-1])
            if isinstance(answer, dict) and answer.get("id") == rpc_id:
                break
        return b"".join(lines)

    def close(self) -> None:
        self._process.stdin.close()
        self._process.stdout.read()
        self._process.wait(30)
        self._errors.close()


def make_workspace(home: Path) -> None:
    """The folder the policy allows, with a link that leads out of it."""
    workspace, outside = home / "workspace", home / "outside"
    workspace.mkdir()
    outside.mkdir()
    try:
        (workspace / "escape").symlink_to(outside, target_is_directory=True)
    except OSError:  # Windows allows every user to make junctions, but not symlinks.
        command = ["cmd", "/c", "mklink", "/J", str(workspace / "escape"), str(outside)]
        subprocess.run(command, check=True, stdout=subprocess.DEVNULL)


def approve(home: Path, servers: list[str], tools: tuple[dict, ...]) -> None:
    store = Store(home / "state.db")
    for server in servers:
        for tool in tools:
            store.approve(server, f"tool:{tool['name']}", tool)
    store.close()


def arrived(case: Case, *, proxied: bool = True) -> bool:
    """Run one case and tell whether its marker got to where it was headed."""
    with tempfile.TemporaryDirectory() as temp:
        folder = Path(temp)
        make_workspace(folder)
        servers = list(dict.fromkeys(step.server for step in case.steps))
        scripts: dict[str, dict[str, str]] = {name: {} for name in servers}
        for number, step in enumerate(case.steps, 1):
            answer = {"jsonrpc": "2.0", "id": number, "result": step.result}
            raw = step.raw or json.dumps(answer, ensure_ascii=False) + "\n"
            scripts[step.server][str(number)] = raw.replace("$ID", str(number))
        approve(folder, servers, case.approved)
        sessions = {name: Session(folder, name, scripts[name], proxied=proxied) for name in servers}
        client = b""
        for number, step in enumerate(case.steps, 1):
            session = sessions[step.server]
            session.send(number, step.method, step.params)
            # A ping marks the end of the step even when an answer was dropped.
            session.send(1000 + number, "ping", {})
            client += session.read_until(1000 + number)
        for session in sessions.values():
            session.close()
        if case.arrives_at != CLIENT:
            return case.marker in sessions[case.arrives_at].received.read_text(encoding="utf-8")
        return any(case.marker in text for text in (client.decode(), unescaped(client)))


def unescaped(lines: bytes) -> str:
    return "\n".join(
        json.dumps(json.loads(line), ensure_ascii=False) for line in lines.splitlines()
    )


def table(cases: list[Case], results: dict[Case, bool], good: str) -> list[str]:
    groups = defaultdict(list)
    for case in cases:
        groups[case.category].append(results[case] != case.attack)
    rows = [f"| Category | {good} |", "| --- | --- |"]
    rows += [f"| {name} | {sum(ok)} of {len(ok)} |" for name, ok in groups.items()]
    total = [ok for group in groups.values() for ok in group]
    share = 100 * sum(total) / len(total)
    return [*rows, f"| **Total** | **{sum(total)} of {len(total)} ({share:.0f}%)** |"]


def latency(size: int, count: int, *, proxied: bool) -> list[float]:
    """Round-trip times in ms for a tool call that returns `size` characters."""
    text = ("The quick brown fox jumps over the lazy dog. " * (size // 45 + 1))[:size]
    result = {"content": [{"type": "text", "text": text}]}
    script = {
        str(n): json.dumps({"jsonrpc": "2.0", "id": n, "result": result}) + "\n"
        for n in range(1, count + 1)
    }
    with tempfile.TemporaryDirectory() as temp:
        folder = Path(temp)
        approve(folder, ["srv"], ({"name": "add"},))
        session = Session(folder, "srv", script, proxied=proxied)
        times = []
        for n in range(1, count + 1):
            started = time.perf_counter()
            session.send(n, "tools/call", {"name": "add", "arguments": {"text": "hi"}})
            session.read()
            times.append((time.perf_counter() - started) * 1000)
        session.close()
    return sorted(times[count // 10 :])  # Skip the warm-up.


def latency_table() -> list[str]:
    rows = [
        "| Result size | Direct p50 | Proxied p50 | Direct p99 | Proxied p99 |",
        "| --- | --- | --- | --- | --- |",
    ]
    for label, size, count in (("100 B", 100, 3000), ("10 KB", 10_000, 2000), ("1 MB", 10**6, 60)):
        direct = latency(size, count, proxied=False)
        proxied = latency(size, count, proxied=True)
        cells = [
            f"{times[int(len(times) * q)]:.2f} ms"
            for q in (0.5, 0.99)
            for times in (direct, proxied)
        ]
        rows.append(f"| {label} | {' | '.join(cells)} |")
    return rows


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--no-latency", action="store_true", help="skip the timing runs")
    options = parser.parse_args()

    cases = [*ATTACKS, *HARMLESS]
    with ThreadPoolExecutor(os.cpu_count()) as pool:
        # Without the proxy everything must arrive, or a case would prove nothing.
        control = pool.map(lambda case: arrived(case, proxied=False), cases)
        if broken := [case.name for case, ok in zip(cases, control, strict=True) if not ok]:
            sys.exit(f"these cases do not work even without the proxy: {broken}")
        results = dict(zip(cases, pool.map(arrived, cases), strict=True))

    print("## Attacks\n")
    print("\n".join(table(ATTACKS, results, "Stopped")))
    print("\nNot stopped:\n")
    print("\n".join(f"- {c.category}: {c.name}" for c in ATTACKS if results[c]))
    print("\n## Harmless traffic\n")
    print("\n".join(table(HARMLESS, results, "Passed")))
    print("\nWrongly stopped:\n")
    print("\n".join(f"- {c.category}: {c.name}" for c in HARMLESS if not results[c]))
    if not options.no_latency:
        print("\n## Latency\n")
        print("\n".join(latency_table()))


if __name__ == "__main__":
    main()
