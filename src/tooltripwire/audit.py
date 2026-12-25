"""Append-only audit log in SQLite."""

import json
import os
import sqlite3
import threading
import time
import uuid
from collections.abc import Sequence
from pathlib import Path

from tooltripwire.messages import Message, Sender

SCHEMA = """
CREATE TABLE IF NOT EXISTS sessions (
    id TEXT PRIMARY KEY,
    started_at REAL NOT NULL,
    command TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS messages (
    id INTEGER PRIMARY KEY,
    session_id TEXT NOT NULL REFERENCES sessions(id),
    at REAL NOT NULL,
    sender TEXT NOT NULL,
    kind TEXT NOT NULL,
    rpc_id TEXT,
    method TEXT,
    tool TEXT,
    latency_ms REAL,
    size INTEGER NOT NULL,
    body BLOB
);
"""


def default_path() -> Path:
    return Path.home() / ".tooltripwire" / "audit.db"


class AuditLog:
    """One proxy run's writer. Several proxies can share a database file."""

    def __init__(self, path: Path, command: Sequence[str], *, bodies: bool = True) -> None:
        self._bodies = bodies
        self._lock = threading.Lock()
        self.session_id = uuid.uuid4().hex
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        # Bodies can hold secrets, so only the owner may read the file.
        os.close(os.open(path, os.O_CREAT | os.O_RDWR, 0o600))
        self._db = sqlite3.connect(path, timeout=10, isolation_level=None, check_same_thread=False)
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.execute("PRAGMA synchronous=NORMAL")
        self._db.executescript(SCHEMA)
        # Arguments often carry tokens, so metadata-only logs keep just the program name.
        shown = list(command) if bodies else list(command[:1])
        self._db.execute(
            "INSERT INTO sessions VALUES (?, ?, ?)",
            (self.session_id, time.time(), json.dumps(shown)),
        )

    def record(self, sender: Sender, message: Message, line: bytes) -> None:
        with self._lock:
            self._db.execute(
                "INSERT INTO messages (session_id, at, sender, kind, rpc_id, method, tool,"
                " latency_ms, size, body) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    self.session_id,
                    time.time(),
                    sender,
                    message.kind,
                    message.rpc_id,
                    message.method,
                    message.tool,
                    message.latency_ms,
                    len(line),
                    line if self._bodies else None,
                ),
            )

    def close(self) -> None:
        with self._lock:
            self._db.close()


def recent(path: Path, limit: int) -> list[sqlite3.Row]:
    """The newest messages, oldest first."""
    db = sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True)
    try:
        db.row_factory = sqlite3.Row
        rows = db.execute("SELECT * FROM messages ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    finally:
        db.close()
    return rows[::-1]
