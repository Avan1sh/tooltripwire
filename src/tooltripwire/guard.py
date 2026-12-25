"""Decide what happens to each message: forward it, change it or stop it."""

import json
import threading
from dataclasses import dataclass, field, replace
from typing import Any, Literal

from tooltripwire.flows import Flows
from tooltripwire.messages import Message, Sender, Tracker, parse
from tooltripwire.pins import INSTRUCTIONS, Pins, digest
from tooltripwire.policy import Policy
from tooltripwire.scan import find_injection, find_injection_json, redact, redact_json, strings
from tooltripwire.store import Store

Verdict = Literal["allow", "flag", "redact", "withhold", "block"]

# In the range the MCP specification leaves to implementations. -32000 and
# -32001 are avoided because the SDKs already use them for lost connections
# and timeouts, which clients may retry.
BLOCKED = -32010


@dataclass
class Decision:
    message: Message
    verdict: Verdict = "allow"
    reasons: list[str] = field(default_factory=list)
    forward: bytes | None = None  # what to pass on, if anything
    reply: bytes | None = None  # what to answer the sender, if anything
    log: bytes = b""  # what the audit log keeps, with secrets masked


class Guard:
    """The inspection pipeline for one server.

    A lock covers each decision because the two directions run on separate
    threads and share the pins and the list of waiting requests.
    """

    def __init__(self, server: str, policy: Policy, pins: Pins, store: Store) -> None:
        self._server = server
        self._policy = policy
        self._pins = pins
        self._store = store
        self._flows = Flows(server, policy.flows, store)
        self._tracker = Tracker()
        self._lock = threading.Lock()
        # The latest definition the server showed, by item. None marks a name it
        # used twice in one list, which can never be matched to one approval.
        self._shown: dict[str, str | None] = {}
        self._trusting = policy.first_use == "trust" and not pins.exists

    def inspect(self, sender: Sender, line: bytes) -> Decision:
        with self._lock:
            message = parse(line)
            try:
                if message.kind == "invalid":
                    return self._invalid(sender, message, line)
                if sender == "client":
                    return self._from_client(message, line)
                return self._from_server(message, line)
            except RecursionError:
                # Nested deeply enough to parse, but not to inspect.
                message = replace(message, kind="invalid", data={}, problem="nested too deeply")
                return self._invalid(sender, message, line)

    def _invalid(self, sender: Sender, message: Message, line: bytes) -> Decision:
        decision = Decision(message, "block", [message.problem or "invalid"], log=_masked(line))
        if message.id_key is None:
            return decision
        error = _error(message.id_key, decision.reasons[0])
        if sender == "client":
            decision.reply = error
        elif self._tracker.answered("server", message.id_key):
            decision.forward = error  # Otherwise the client would wait for nothing.
        return decision

    # Client to server

    def _from_client(self, message: Message, line: bytes) -> Decision:
        params = message.data.get("params", {})
        reason = None
        if message.method == "tools/call":
            assert message.target is not None
            reason = self._check_call(message.target, params.get("arguments"))
        elif "uri" in params:
            reason = self._policy.check_paths(params["uri"])

        decision = Decision(message, log=_masked(line, message.data))
        if not reason and message.target:
            decision.reasons = self._flows.check(message.target, params)
            if decision.reasons and self._policy.flows.action == "block":
                reason = "; ".join(decision.reasons)
            elif decision.reasons:
                decision.verdict = "flag"
        if reason:
            decision.verdict = "block"
            decision.reasons = [reason]
            if message.id_key:
                decision.reply = _error(message.id_key, reason)
            return decision

        if message.target:
            self._flows.called(message.target)
        if message.kind == "request":
            self._tracker.sent("client", message)
        elif message.id_key and (asked := self._tracker.answered("client", message.id_key)):
            decision.message = _matched(message, *asked)
        decision.forward = line
        return decision

    def _check_call(self, tool: str, arguments: Any) -> str | None:
        if arguments is not None and not isinstance(arguments, dict):
            return "the tool arguments are not an object"
        item = f"tool:{tool}"
        approved = self._pins.digest_of(item)
        if approved is None:
            return f"the tool {tool} has not been approved by the user"
        if self._shown.get(item, approved) != approved:
            return f"the tool {tool} changed after the user approved it"
        return self._policy.check(tool, arguments or {})

    # Server to client

    def _from_server(self, message: Message, line: bytes) -> Decision:
        if message.kind in ("request", "notification"):
            if message.kind == "request":
                self._tracker.sent("server", message)
            return self._clean(message, line, "params")

        asked = self._tracker.answered("server", message.id_key) if message.id_key else None
        if asked is None:
            if message.kind == "error" and message.id_key is None:
                return self._clean(message, line, "error")  # A parse error has no id.
            # A client might accept an id the proxy did not match, such as "1"
            # for 1, and so receive a tool list that was never checked.
            reason = "answers no request that is waiting"
            return Decision(message, "block", [reason], log=_masked(line, message.data))

        message = _matched(message, *asked)
        if message.kind == "error":
            return self._clean(message, line, "error")
        if message.method == "tools/list":
            return self._check_tools(message, line)
        if message.method in ("initialize", "server/discover"):
            return self._check_instructions(message, line)
        return self._clean(message, line, "result")

    def _check_tools(self, message: Message, line: bytes) -> Decision:
        result = message.data["result"]
        tools = result.get("tools") if isinstance(result, dict) else None
        if not isinstance(tools, list) or not all(
            isinstance(tool, dict) and isinstance(tool.get("name"), str) for tool in tools
        ):
            return self._replace_with_error(message, line, "the tool list is malformed")

        names = [tool["name"] for tool in tools]
        kept, reasons = [], []
        for tool in tools:
            item = f"tool:{tool['name']}"
            if names.count(tool["name"]) > 1:
                self._shown[item] = None
                reasons.append(f"{item} is listed more than once")
            elif reason := self._check_item(item, tool):
                reasons.append(reason)
            else:
                kept.append(tool)
        if not result.get("nextCursor"):
            self._trusting = False  # Only the first complete list is trusted.
        return self._withhold(message, line, result | {"tools": kept}, reasons)

    def _check_instructions(self, message: Message, line: bytes) -> Decision:
        result = message.data["result"]
        if not isinstance(result, dict):
            return self._replace_with_error(message, line, "the server's answer is malformed")
        text = result.get("instructions")
        reason = self._check_item(INSTRUCTIONS, text) if text else None
        cleaned = {key: value for key, value in result.items() if key != "instructions"}
        return self._withhold(message, line, cleaned, [reason] if reason else [])

    def _check_item(self, item: str, definition: Any) -> str | None:
        """The reason to withhold something the server shows the model, if any."""
        shown = digest(definition)
        self._shown[item] = shown
        approved = self._pins.digest_of(item)
        if approved == shown:
            self._store.remove_pending(self._server, item)
            return None
        if approved is not None:
            reason = f"{item} changed after it was approved"
        elif not self._trusting:
            reason = f"{item} has not been approved"
        elif findings := find_injection_json(definition):
            reason = f"{item} contains {', '.join(findings)}"
        else:
            self._pins.approve({item: definition})
            return None
        self._store.add_pending(self._server, item, definition)
        return reason

    def _withhold(
        self, message: Message, line: bytes, result: dict[str, Any], reasons: list[str]
    ) -> Decision:
        log = _masked(line, message.data)
        if not reasons:
            return Decision(message, forward=line, log=log)
        data = message.data | {"result": result}
        return Decision(message, "withhold", reasons, forward=_encode(data), log=log)

    def _clean(self, message: Message, line: bytes, part: str) -> Decision:
        """Mask secrets and look for instructions in content the client will read."""
        content = message.data.get(part)
        opaque = {}
        if isinstance(content, dict):
            # The client has to send these back exactly as they came.
            opaque = {k: content[k] for k in ("nextCursor", "requestState") if k in content}
            content = {k: v for k, v in content.items() if k not in opaque}
        found: set[str] = set()
        masked = redact_json(content, found)
        if message.target:
            self._flows.answered(message.target, masked)
        cleaned = line
        if found:
            cleaned = _encode(message.data | {part: masked | opaque if opaque else masked})
        log = _masked(cleaned) if opaque else cleaned
        decision = Decision(message, forward=line, log=log)

        if injections := find_injection("\n".join(strings(content))):
            decision.verdict = "flag"
            decision.reasons += [f"contains {name}" for name in injections]
            if self._policy.injection == "block" and message.id_key and part == "result":
                return self._replace_with_error(message, log, "; ".join(decision.reasons))
        if found and self._policy.secrets != "allow":
            reasons = [f"contains a secret ({kind})" for kind in sorted(found)]
            if self._policy.secrets == "block" and message.id_key and part == "result":
                return self._replace_with_error(message, log, "; ".join(reasons))
            decision.verdict = "redact"
            decision.reasons += reasons
            decision.forward = cleaned
        return decision

    def _replace_with_error(self, message: Message, log: bytes, reason: str) -> Decision:
        assert message.id_key is not None
        return Decision(message, "block", [reason], forward=_error(message.id_key, reason), log=log)


def _matched(answer: Message, request: Message, latency_ms: float) -> Message:
    return replace(answer, method=request.method, target=request.target, latency_ms=latency_ms)


def _encode(data: dict[str, Any]) -> bytes:
    return json.dumps(data, separators=(",", ":")).encode() + b"\n"


def _error(id_key: str, reason: str) -> bytes:
    error = {"code": BLOCKED, "message": f"Blocked by tooltripwire: {reason}"}
    return _encode({"jsonrpc": "2.0", "id": json.loads(id_key), "error": error})


def _masked(line: bytes, data: dict[str, Any] | None = None) -> bytes:
    """The line as the audit log keeps it, so the log never becomes a pile of secrets."""
    found: set[str] = set()
    if data is not None:
        masked = _encode(redact_json(data, found))
    else:
        masked = redact(line.decode("utf-8", "replace"), found).encode()
    return masked if found else line
