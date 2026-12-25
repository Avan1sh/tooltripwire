"""Drive the official filesystem MCP server through the proxy, then print the audit log.

Needs Node.js for npx. Run with: uv run demo/demo.py
"""

import asyncio
import os
import subprocess
import sys
import tempfile
from pathlib import Path

from mcp import Client, StdioServerParameters


async def main() -> None:
    with tempfile.TemporaryDirectory() as temp:
        folder = Path(temp).resolve()
        workspace = folder / "workspace"
        workspace.mkdir()
        (workspace / "notes.txt").write_text("hello from behind the proxy\n")
        db = folder / "audit.db"

        proxy = [sys.executable, "-m", "tooltripwire"]
        server = ["npx", "-y", "@modelcontextprotocol/server-filesystem", str(workspace)]
        params = StdioServerParameters(
            command=proxy[0],
            args=[*proxy[1:], "--db", str(db), "--", *server],
            env=dict(os.environ),  # npx may need your proxy or certificate settings
        )
        async with Client(params) as client:
            tools = (await client.list_tools()).tools
            print(f"The client sees {len(tools)} tools through the proxy.")
            result = await client.call_tool(
                "read_text_file", {"path": str(workspace / "notes.txt")}
            )
            print("read_text_file returned:", result.content[0].text.strip())

        print("\n$ tooltripwire log", flush=True)
        subprocess.run([*proxy, "log", "--db", str(db)], check=True)


if __name__ == "__main__":
    asyncio.run(main())
