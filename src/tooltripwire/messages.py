"""Describe JSON-RPC messages without changing them."""

import json
import threading
import time
from dataclasses import dataclass
from typing import Any, Literal

Sender = Literal["client", "server"]


@dataclass(frozen=True)
class Message:
    kind: str  # request, response, error, notification, batch or invalid
    rpc_id: str | None = None  # JSON-encoded, so 1 and "1" stay different
    method: str | None = None
    tool: str | None = None
    latency_ms: float | None = None


class Tracker:
    """Classifies messages and matches each response to the request it answers.

    Both sides may send requests, and their ids are independent, so pending
    requests are kept per sender.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._pending: dict[tuple[Sender, str], tuple[str, str | None, float]] = {}

    def describe(self, sender: Sender, line: bytes) -> Message:
        try:
            data = json.loads(line)
        except (ValueError, RecursionError):
            return Message("invalid")
        if isinstance(data, list):
            return Message("batch")
        if not isinstance(data, dict):
            return Message("invalid")

        rpc_id = json.dumps(data["id"]) if data.get("id") is not None else None
        method = data.get("method")
        if isinstance(method, str):
            return self._call(sender, method, rpc_id, data.get("params"))
        if "result" in data or "error" in data:
            return self._answer(sender, "error" if "error" in data else "response", rpc_id)
        return Message("invalid", rpc_id)

    def _call(self, sender: Sender, method: str, rpc_id: str | None, params: Any) -> Message:
        params = params if isinstance(params, dict) else {}
        name = params.get("name") if method == "tools/call" else None
        tool = name if isinstance(name, str) else None
        with self._lock:
            if rpc_id is not None:
                self._pending[sender, rpc_id] = (method, tool, time.perf_counter())
            elif method == "notifications/cancelled":
                self._pending.pop((sender, json.dumps(params.get("requestId"))), None)
        return Message("request" if rpc_id is not None else "notification", rpc_id, method, tool)

    def _answer(self, sender: Sender, kind: str, rpc_id: str | None) -> Message:
        asker: Sender = "server" if sender == "client" else "client"
        with self._lock:
            asked = self._pending.pop((asker, rpc_id), None) if rpc_id is not None else None
        if asked is None:
            return Message(kind, rpc_id)
        method, tool, started = asked
        return Message(kind, rpc_id, method, tool, (time.perf_counter() - started) * 1000)
