import json
from pathlib import Path

import pytest

from tooltripwire.guard import Guard
from tooltripwire.pins import Pins
from tooltripwire.policy import Policy, load
from tooltripwire.store import Store


class Harness:
    """A guard plus shorthand for the messages both sides send."""

    def __init__(self, home: Path, policy: Policy | None = None, server: str = "srv") -> None:
        self.store = Store(home / "state.db")
        self.pins = Pins(home / "pins", server)
        self.guard = Guard(server, policy or Policy(), self.pins, self.store)
        self._id = 0

    def client(self, method, **params):
        self._id += 1
        message = {"jsonrpc": "2.0", "id": self._id, "method": method, "params": params}
        return self.guard.inspect("client", encode(message))

    def answer(self, result, *, rpc_id=None):
        message = {"jsonrpc": "2.0", "id": rpc_id or self._id, "result": result}
        return self.guard.inspect("server", encode(message))

    def ask(self, method, result, **params):
        """A whole exchange. Returns the decision about the answer."""
        assert self.client(method, **params).forward
        return self.answer(result)

    def list(self, *tools, **extra):
        return self.ask("tools/list", {"tools": list(tools), **extra})

    def call(self, name, **arguments):
        return self.client("tools/call", name=name, arguments=arguments)

    def approve(self, *tools):
        self.pins.approve({f"tool:{t['name']}": t for t in tools})


def encode(message) -> bytes:
    return json.dumps(message).encode() + b"\n"


def tool(name="add", description="Add two numbers.", **extra):
    schema = {"type": "object"}
    return {"name": name, "description": description, "inputSchema": schema, **extra}


@pytest.fixture
def make(tmp_path):
    """Build a guard, optionally from policy text. Guards share one home folder."""

    def build(policy: str | None = None, server: str = "srv") -> Harness:
        if policy is None:
            return Harness(tmp_path, server=server)
        file = tmp_path / "policy.yaml"
        file.write_text("version: 1\n" + policy, encoding="utf-8")
        return Harness(tmp_path, load(file), server)

    return build
