"""Parse JSON-RPC messages strictly and match responses to requests."""

import json
import threading
import time
from dataclasses import dataclass
from typing import Any, Literal

Sender = Literal["client", "server"]
# Far beyond real messages, and far below where the recursive checks would fail.
MAX_DEPTH = 100
Kind = Literal["request", "notification", "response", "error", "invalid"]


@dataclass(frozen=True)
class Message:
    kind: Kind
    data: dict[str, Any]
    id_key: str | None = None  # JSON-encoded, so 1 and "1" stay different
    method: str | None = None
    target: str | None = None  # the tool called, or resource:<uri>
    latency_ms: float | None = None
    problem: str | None = None  # why the message is invalid


def _object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate object key")
    return result


def _constant(name: str) -> None:
    raise ValueError(f"{name} is not valid JSON")


def _is_deeper_than(limit: int, value: Any) -> bool:
    level = [value]
    for _ in range(limit):
        level = [
            child
            for parent in level
            for child in (parent.values() if isinstance(parent, dict) else parent)
            if isinstance(child, dict | list)
        ]
        if not level:
            return False
    return True


def parse(line: bytes) -> Message:
    """Classify one message, refusing anything two parsers could read differently.

    The proxy forwards the original bytes, so its reading has to be the only
    possible reading. Otherwise a server could show it one thing and the client
    another.
    """
    try:
        data = json.loads(line.decode("utf-8"), object_pairs_hook=_object, parse_constant=_constant)
    except (ValueError, RecursionError) as error:
        return Message("invalid", {}, problem=f"not valid JSON ({error})")
    if not isinstance(data, dict):
        return Message("invalid", {}, problem="not a JSON-RPC object")
    too_deep = _is_deeper_than(MAX_DEPTH, data)
    rpc_id = data.get("id")
    if rpc_id is not None and (isinstance(rpc_id, bool) or not isinstance(rpc_id, int | str)):
        return Message("invalid", data, problem="id is not a string or integer")
    id_key = json.dumps(rpc_id) if rpc_id is not None else None
    if too_deep:
        return Message("invalid", {}, id_key, problem="nested too deeply")

    if len(data.keys() & {"method", "result", "error"}) != 1:
        return Message("invalid", data, id_key, problem="not one request, result or error")
    if "method" not in data:
        return Message("error" if "error" in data else "response", data, id_key)

    method = data["method"]
    if not isinstance(method, str) or not isinstance(data.get("params", {}), dict):
        return Message("invalid", data, id_key, problem="malformed method or params")
    params = data.get("params", {})
    target = None
    if method == "tools/call":
        target = params.get("name")
        if not isinstance(target, str):
            return Message("invalid", data, id_key, method, problem="tool name is missing")
    elif method == "resources/read":
        target = f"resource:{params.get('uri')}"
    return Message("request" if id_key else "notification", data, id_key, method, target)


class Tracker:
    """Remembers requests that are waiting for an answer.

    Both sides may send requests and choose ids independently, so pending
    requests are kept per sender.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._pending: dict[tuple[Sender, str], tuple[Message, float]] = {}

    def sent(self, sender: Sender, request: Message) -> None:
        assert request.id_key is not None
        with self._lock:
            self._pending[sender, request.id_key] = (request, time.perf_counter())

    def answered(self, sender: Sender, id_key: str) -> tuple[Message, float] | None:
        """Take the request that `sender` just answered, with its latency in ms."""
        asker: Sender = "server" if sender == "client" else "client"
        with self._lock:
            found = self._pending.pop((asker, id_key), None)
        if found is None:
            return None
        request, started = found
        return request, (time.perf_counter() - started) * 1000
