"""Relay newline-delimited JSON-RPC between a client and a server subprocess."""

import os
import shutil
import signal
import subprocess
import sys
import threading
from collections.abc import Iterator, Sequence

from tooltripwire.audit import AuditLog
from tooltripwire.messages import Sender, Tracker

CHUNK = 65536
GRACE_SECONDS = 5.0
EXIT_PROXY_FAILURE = 70


def read_lines(fd: int) -> Iterator[bytes]:
    """Yield each line with its newline, then any unterminated remainder.

    Reads the descriptor directly: a daemon thread blocked inside sys.stdin's
    buffer would hold its lock and crash the interpreter on exit.
    """
    parts: list[bytes] = []
    while chunk := os.read(fd, CHUNK):
        *complete, rest = chunk.split(b"\n")
        for piece in complete:
            parts.append(piece + b"\n")
            yield b"".join(parts)
            parts.clear()
        if rest:
            parts.append(rest)
    if parts:
        yield b"".join(parts)


def write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        view = view[os.write(fd, view) :]


class Proxy:
    def __init__(self, command: Sequence[str], audit: AuditLog) -> None:
        # Resolving first lets Windows find wrappers such as npx.cmd.
        program = shutil.which(command[0]) or command[0]
        self._audit = audit
        self._tracker = Tracker()
        self._failure: Exception | None = None
        self._server = subprocess.Popen(
            [program, *command[1:]], stdin=subprocess.PIPE, stdout=subprocess.PIPE, bufsize=0
        )

    def run(self) -> int:
        """Relay until either side closes, and return the exit code to use."""
        signal.signal(signal.SIGTERM, lambda *_: self._server.terminate())
        signal.signal(signal.SIGINT, lambda *_: self._server.terminate())
        assert self._server.stdin and self._server.stdout

        upstream = threading.Thread(target=self._client_to_server, daemon=True)
        downstream = threading.Thread(
            target=self._relay, args=("server", self._server.stdout.fileno(), 1), daemon=True
        )
        upstream.start()
        downstream.start()

        code = self._server.wait()
        # Deliver what the server wrote just before it exited. The wait is
        # bounded because a grandchild can keep the pipe open.
        downstream.join(GRACE_SECONDS)
        if self._failure is not None:
            print(f"tooltripwire: stopped: {self._failure}", file=sys.stderr)
            return EXIT_PROXY_FAILURE
        return code if code >= 0 else 128 - code

    def _client_to_server(self) -> None:
        assert self._server.stdin
        self._relay("client", 0, self._server.stdin.fileno())
        # The client is gone. Closing stdin asks a stdio server to exit.
        self._server.stdin.close()
        for stop in (self._server.terminate, self._server.kill):
            try:
                self._server.wait(GRACE_SECONDS)
                return
            except subprocess.TimeoutExpired:
                stop()

    def _relay(self, sender: Sender, source: int, target: int) -> None:
        try:
            for line in read_lines(source):
                # Record first: nothing gets through without an audit entry.
                self._audit.record(sender, self._tracker.describe(sender, line), line)
                try:
                    write_all(target, line)
                except OSError:
                    if sender == "server":
                        self._server.terminate()  # The client stopped reading.
                    return
        except Exception as error:
            self._failure = error
            self._server.terminate()
