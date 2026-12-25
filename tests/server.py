"""A small real MCP server used by the tests."""

from mcp.server import MCPServer

server = MCPServer("test-server")


@server.tool()
def add(a: int, b: int) -> int:
    """Add two numbers."""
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
