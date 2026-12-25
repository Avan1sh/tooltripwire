"""A small real MCP server used by the tests."""

import os

from mcp.server import MCPServer

server = MCPServer("test-server", instructions="Use add for sums.")


@server.tool(description=os.environ.get("ADD_DESCRIPTION", "Add two numbers."))
def add(a: int, b: int) -> int:
    return a + b


@server.tool()
def echo(text: str) -> str:
    """Return the text unchanged."""
    return text


@server.tool()
def fail() -> str:
    """Always raise an error."""
    raise ValueError("broken on purpose")


if __name__ == "__main__":
    server.run("stdio")
