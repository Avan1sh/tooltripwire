"""Shared local state in SQLite: the audit log and pending approvals.

Each proxy is its own process, started by the client. SQLite in WAL mode lets
them share state without a background service that would need starting, finding
and restarting.
"""

import json
import os
import sqlite3
import threading
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from tooltripwire.messages import Message, Sender

SCHEMA_VERSION = 1
SCHEMA = f"""
BEGIN IMMEDIATE;
CREATE TABLE IF NOT EXISTS sessions (
    id TEXT PRIMARY KEY,
    server TEXT NOT NULL,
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
    verdict TEXT NOT NULL,
    reasons TEXT NOT NULL,
    size INTEGER NOT NULL,
    body BLOB
);
CREATE TABLE IF NOT EXISTS pending (
    server TEXT NOT NULL,
    item TEXT NOT NULL,
    definition TEXT NOT NULL,
    seen_at REAL NOT NULL,
    PRIMARY KEY (server, item)
);
PRAGMA user_version = {SCHEMA_VERSION};
COMMIT;
"""


@dataclass(frozen=True)
class Pending:
    server: str
    item: str
    definition: Any


class Store:
    def __init__(self, path: Path) -> None:
        self._lock = threading.RLock()
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        # Message bodies are private, so only the owner may read the file.
        os.close(os.open(path, os.O_CREAT | os.O_RDWR, 0o600))
        self._db = sqlite3.connect(path, timeout=10, isolation_level=None, check_same_thread=False)
        self._db.row_factory = sqlite3.Row
        version = self._db.execute("PRAGMA user_version").fetchone()[0]
        if version not in (0, SCHEMA_VERSION):
            raise sqlite3.DatabaseError(f"{path} was made by another version of tooltripwire")
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.execute("PRAGMA synchronous=NORMAL")
        if version == 0:
            self._db.executescript(SCHEMA)

    def close(self) -> None:
        with self._lock:
            self._db.close()

    def _run(self, sql: str, values: tuple[Any, ...] = ()) -> list[sqlite3.Row]:
        with self._lock:
            return self._db.execute(sql, values).fetchall()

    # Audit log

    def start_session(self, server: str, command: str) -> str:
        session = uuid.uuid4().hex
        self._run(
            "INSERT INTO sessions VALUES (?, ?, ?, ?)", (session, server, time.time(), command)
        )
        return session

    def record(
        self,
        session: str,
        sender: Sender,
        message: Message,
        verdict: str,
        reasons: list[str],
        size: int,
        body: bytes | None,
    ) -> None:
        self._run(
            "INSERT INTO messages (session_id, at, sender, kind, rpc_id, method, tool,"
            " latency_ms, verdict, reasons, size, body)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                session,
                time.time(),
                sender,
                message.kind,
                message.id_key,
                message.method,
                message.tool,
                message.latency_ms,
                verdict,
                json.dumps(reasons),
                size,
                body,
            ),
        )

    def recent(self, limit: int, *, notable: bool = False) -> list[sqlite3.Row]:
        """The newest messages, oldest first. Notable means not simply allowed."""
        where = "WHERE verdict != 'allow'" if notable else ""
        rows = self._run(
            "SELECT messages.*, sessions.server FROM messages"
            f" JOIN sessions ON sessions.id = session_id {where}"
            " ORDER BY messages.id DESC LIMIT ?",
            (limit,),
        )
        return rows[::-1]

    # Definitions waiting for approval

    def add_pending(self, server: str, item: str, definition: Any) -> None:
        self._run(
            "INSERT OR REPLACE INTO pending VALUES (?, ?, ?, ?)",
            (server, item, json.dumps(definition), time.time()),
        )

    def remove_pending(self, server: str, item: str) -> None:
        self._run("DELETE FROM pending WHERE server = ? AND item = ?", (server, item))

    def pending(self) -> list[Pending]:
        rows = self._run("SELECT * FROM pending ORDER BY server, item")
        return [Pending(r["server"], r["item"], json.loads(r["definition"])) for r in rows]
