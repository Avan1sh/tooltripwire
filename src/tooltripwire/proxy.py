"""Relay newline-delimited JSON-RPC between a client and a server subprocess."""

import os
import shutil
import signal
import subprocess
import sys
import threading
from collections.abc import Iterator, Sequence

from tooltripwire.guard import Decision, Guard
from tooltripwire.messages import Sender
from tooltripwire.scan import redact, visible
from tooltripwire.store import Store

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


class Pipe:
    """A descriptor that several threads can write whole messages to."""

    def __init__(self, fd: int) -> None:
        self._fd = fd
        self._lock = threading.Lock()

    def write(self, data: bytes) -> None:
        view = memoryview(data)
        with self._lock:
            while view:
                view = view[os.write(self._fd, view) :]


class Proxy:
    """Threads rather than asyncio, because asyncio cannot read stdin on Windows."""

    def __init__(
        self,
        server: str,
        command: Sequence[str],
        guard: Guard,
        store: Store,
        *,
        bodies: bool = True,
    ) -> None:
        # Resolving first lets Windows find wrappers such as npx.cmd.
        program = shutil.which(command[0]) or command[0]
        self._name = server
        self._guard = guard
        self._store = store
        self._bodies = bodies
        self._failure: Exception | None = None
        # Tokens are often passed as arguments, so the log keeps a masked copy.
        shown = redact(" ".join(command), set()) if bodies else command[0]
        self._session = store.start_session(server, shown)
        self._process = subprocess.Popen(
            [program, *command[1:]], stdin=subprocess.PIPE, stdout=subprocess.PIPE, bufsize=0
        )
        assert self._process.stdin and self._process.stdout
        self._stdin, self._stdout = self._process.stdin, self._process.stdout
        self._pipes: dict[Sender, Pipe] = {
            "client": Pipe(1),
            "server": Pipe(self._stdin.fileno()),
        }

    def run(self) -> int:
        """Relay until either side closes, and return the exit code to use."""
        signal.signal(signal.SIGTERM, lambda *_: self._stop_server())
        signal.signal(signal.SIGINT, lambda *_: self._stop_server())
        downstream = threading.Thread(
            target=self._relay, args=("server", self._stdout.fileno()), daemon=True
        )
        downstream.start()
        threading.Thread(target=self._client_to_server, daemon=True).start()

        code = self._process.wait()
        # Deliver what the server wrote just before it exited. The wait is
        # bounded because a grandchild can keep the pipe open.
        downstream.join(GRACE_SECONDS)
        if self._failure is not None:
            self._say(f"stopped: {self._failure}")
            return EXIT_PROXY_FAILURE
        return code if code >= 0 else 128 - code

    def _stop_server(self) -> None:
        if os.name != "nt":
            self._process.terminate()
            return
        # npx and other wrappers are scripts here. Stopping only the wrapper
        # would leave the real server running.
        subprocess.run(
            ["taskkill", "/T", "/F", "/PID", str(self._process.pid)],
            stdin=subprocess.DEVNULL,
            capture_output=True,
        )

    def _client_to_server(self) -> None:
        self._relay("client", 0)
        # The client is gone. Closing stdin asks a stdio server to exit.
        self._stdin.close()
        for stop in (self._stop_server, self._process.kill):
            try:
                self._process.wait(GRACE_SECONDS)
                return
            except subprocess.TimeoutExpired:
                stop()

    def _relay(self, sender: Sender, source: int) -> None:
        receiver: Sender = "server" if sender == "client" else "client"
        try:
            for line in read_lines(source):
                decision = self._guard.inspect(sender, line)
                # Record first: nothing gets through without an audit entry.
                self._record(sender, decision, len(line))
                try:
                    if decision.reply:
                        self._pipes[sender].write(decision.reply)
                    if decision.forward:
                        self._pipes[receiver].write(decision.forward)
                except OSError:
                    if sender == "server":
                        self._stop_server()  # The client stopped reading.
                    return
        except Exception as error:
            # Fail closed: without working checks or records, nothing may pass.
            self._failure = error
            self._stop_server()

    def _record(self, sender: Sender, decision: Decision, size: int) -> None:
        body = decision.log if self._bodies else None
        self._store.record(
            self._session,
            sender,
            decision.message,
            decision.verdict,
            decision.reasons,
            size,
            body,
        )
        if decision.verdict != "allow":
            what = " ".join(filter(None, (decision.message.method, decision.message.target)))
            self._say(f"{decision.verdict} {what or 'message'}: {'; '.join(decision.reasons)}")
        if decision.verdict == "withhold":
            self._say("run `tooltripwire review` in a terminal to approve")

    def _say(self, text: str) -> None:
        # The text can quote the server, so control characters are spelled out.
        print(f"tooltripwire [{self._name}] {visible(text)}", file=sys.stderr, flush=True)
