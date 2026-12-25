"""Shared local state in SQLite: the audit log, approvals and data flows.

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
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from tooltripwire.messages import Message, Sender
from tooltripwire.pins import digest

TIMEOUT = 10  # seconds to wait for another process
DAY = 24 * 60 * 60  # the longest window a policy may set
SCHEMA_VERSION = 2  # 2 added the approved table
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
    target TEXT,
    latency_ms REAL,
    verdict TEXT NOT NULL,
    reasons TEXT NOT NULL,
    size INTEGER NOT NULL,
    body BLOB
);
CREATE TABLE IF NOT EXISTS approved (
    server TEXT NOT NULL,
    item TEXT NOT NULL,
    digest TEXT NOT NULL,
    definition TEXT NOT NULL,
    at REAL NOT NULL,
    PRIMARY KEY (server, item)
);
CREATE TABLE IF NOT EXISTS pending (
    server TEXT NOT NULL,
    item TEXT NOT NULL,
    definition TEXT NOT NULL,
    seen_at REAL NOT NULL,
    PRIMARY KEY (server, item)
);
CREATE TABLE IF NOT EXISTS labels (
    label TEXT NOT NULL,
    source TEXT NOT NULL,
    at REAL NOT NULL,
    PRIMARY KEY (label, source)
);
CREATE TABLE IF NOT EXISTS fragments (
    hash BLOB PRIMARY KEY,
    source TEXT NOT NULL,
    at REAL NOT NULL
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS fragments_at ON fragments(at);
CREATE TABLE IF NOT EXISTS salt (value BLOB NOT NULL);
INSERT INTO salt SELECT randomblob(16) WHERE NOT EXISTS (SELECT 1 FROM salt);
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
        self._db = sqlite3.connect(
            path, timeout=TIMEOUT, isolation_level=None, check_same_thread=False
        )
        self._db.row_factory = sqlite3.Row
        version = self._db.execute("PRAGMA user_version").fetchone()[0]
        if version > SCHEMA_VERSION:
            raise sqlite3.DatabaseError(f"{path} was made by a newer version of tooltripwire")
        self._use_wal()
        self._db.execute("PRAGMA synchronous=NORMAL")
        if version < SCHEMA_VERSION:
            self._db.executescript(SCHEMA)
        self.salt: bytes = self._db.execute("SELECT value FROM salt").fetchone()[0]

    def _use_wal(self) -> None:
        """Switch the file to WAL mode, which lasts once any process has done it.

        SQLite does not wait for other processes here, whatever the timeout. When
        a client starts several servers for the first time, all but one can fail.
        """
        deadline = time.monotonic() + TIMEOUT
        while True:
            try:
                self._db.execute("PRAGMA journal_mode=WAL")
                return
            except sqlite3.OperationalError as error:
                busy = error.sqlite_errorcode & 0xFF == sqlite3.SQLITE_BUSY
                if not busy or time.monotonic() > deadline:
                    raise
                time.sleep(0.01)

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
            "INSERT INTO messages (session_id, at, sender, kind, rpc_id, method, target,"
            " latency_ms, verdict, reasons, size, body)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                session,
                time.time(),
                sender,
                message.kind,
                message.id_key,
                message.method,
                message.target,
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

    # Approved definitions. They are kept whole, so a change can be shown as a diff.

    def approve(self, server: str, item: str, definition: Any) -> None:
        self._run(
            "INSERT OR REPLACE INTO approved VALUES (?, ?, ?, ?, ?)",
            (server, item, digest(definition), json.dumps(definition), time.time()),
        )

    def approved_digest(self, server: str, item: str) -> str | None:
        rows = self._run(
            "SELECT digest FROM approved WHERE server = ? AND item = ?", (server, item)
        )
        return rows[0]["digest"] if rows else None

    def approved_definition(self, server: str, item: str) -> Any | None:
        rows = self._run(
            "SELECT definition FROM approved WHERE server = ? AND item = ?", (server, item)
        )
        return json.loads(rows[0]["definition"]) if rows else None

    def has_approvals(self, server: str) -> bool:
        return bool(self._run("SELECT 1 FROM approved WHERE server = ? LIMIT 1", (server,)))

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

    # Data flows

    def add_label(self, label: str, source: str) -> None:
        self._run("INSERT OR REPLACE INTO labels VALUES (?, ?, ?)", (label, source, time.time()))

    def label_sources(self, label: str, seconds: float) -> list[str]:
        """Where data with this label came from in the last `seconds`."""
        rows = self._run(
            "SELECT source FROM labels WHERE label = ? AND at > ? ORDER BY source",
            (label, time.time() - seconds),
        )
        return [row["source"] for row in rows]

    def add_fragments(self, hashes: Iterable[bytes], source: str) -> None:
        now = time.time()
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                self._db.execute("DELETE FROM fragments WHERE at < ?", (now - DAY,))
                self._db.executemany(
                    "INSERT OR REPLACE INTO fragments VALUES (?, ?, ?)",
                    ((value, source, now) for value in hashes),
                )
                self._db.execute("COMMIT")
            except BaseException:
                self._db.execute("ROLLBACK")
                raise

    def find_fragments(self, hashes: Iterable[bytes], seconds: float) -> list[str]:
        """Where any of these fragments were read in the last `seconds`."""
        values, since = list(hashes), time.time() - seconds
        sources: set[str] = set()
        for start in range(0, len(values), 500):
            batch = values[start : start + 500]
            marks = ",".join("?" * len(batch))
            sources.update(
                row["source"]
                for row in self._run(
                    f"SELECT DISTINCT source FROM fragments WHERE hash IN ({marks}) AND at > ?",
                    (*batch, since),
                )
            )
        return sorted(sources)

    def forget_flows(self) -> None:
        self._run("DELETE FROM labels")
        self._run("DELETE FROM fragments")
