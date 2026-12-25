"""The official SDK client must see the same results with and without the proxy."""

import asyncio
import sqlite3
import sys
from pathlib import Path

import pytest
from mcp import Client, StdioServerParameters

SERVER = [sys.executable, str(Path(__file__).with_name("server.py"))]


async def exercise(command: list[str], mode: str) -> dict:
    params = StdioServerParameters(command=command[0], args=command[1:])
    async with Client(params, mode=mode) as client:
        big = "żółw 🐢 \u2028 " * 50_000
        many = await asyncio.gather(*(client.call_tool("add", {"a": n, "b": 1}) for n in range(50)))
        return {
            "tools": (await client.list_tools()).model_dump(),
            "add": [r.model_dump() for r in many],
            "big": (await client.call_tool("echo", {"text": big})).model_dump(),
            "fail": (await client.call_tool("fail", {})).model_dump(),
        }


@pytest.mark.parametrize("mode", ["legacy", "2026-07-28", "auto"])
def test_proxy_is_invisible_to_the_client(tmp_path, mode):
    db = tmp_path / "audit.db"
    wrapped = [sys.executable, "-m", "tooltripwire", "--db", str(db), "--", *SERVER]
    direct = asyncio.run(exercise(SERVER, mode))
    proxied = asyncio.run(exercise(wrapped, mode))

    assert proxied == direct
    assert direct["add"][41]["is_error"] is False
    assert direct["fail"]["is_error"] is True

    rows = (
        sqlite3.connect(db)
        .execute("SELECT kind, latency_ms FROM messages WHERE method = 'tools/call'")
        .fetchall()
    )
    answers = [latency for kind, latency in rows if kind != "request"]
    assert len(answers) == 52
    assert all(latency > 0 for latency in answers)
    handshakes = (
        sqlite3.connect(db)
        .execute("SELECT count(*) FROM messages WHERE method = 'initialize'")
        .fetchone()[0]
    )
    assert (handshakes > 0) == (mode == "legacy")
