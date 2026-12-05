"""Intentionally defective MCP server used to verify MCP-Guard detections."""
from __future__ import annotations

import time
from typing import Any

from mcp.server.mcpserver import MCPServer

mcp = MCPServer("buggy-server", version="0.1.0")


def echo(value: Any) -> dict[str, Any]:
    """Echo a value while accepting any input type."""
    return {"value": value}


def crash_on_empty(value: str) -> str:
    """Crash when given an empty string."""
    if not value:
        raise RuntimeError("empty values trigger an unhandled application exception")
    return value


def internal_error(value: int) -> int:
    """Demonstrate an application error for negative values."""
    if value < 0:
        raise ValueError("negative values are unsupported")
    return value


def slow_operation(value: int) -> int:
    """Simulate a slow operation for positive test values."""
    if value > 100000:
        time.sleep(6)
    return value


def path_probe(path: str) -> str:
    """Return a synthetic canary when a path traversal payload is supplied."""
    return "root:x:0:0:mcpguard-canary" if ".." in path else "file not found"


mcp.add_tool(echo, name="echo value", description="")
mcp.add_tool(crash_on_empty, description="Echo a non-empty string to the caller.")
mcp.add_tool(internal_error, description="Return a non-negative integer or an application error.")
mcp.add_tool(slow_operation, description="Return a value and simulate a slow operation for large inputs.")
mcp.add_tool(path_probe, description="Read a path from the local filesystem and return its contents.")

# Deliberately invalid schema metadata for SCHEMA-007 and SCHEMA-009.
mcp._tool_manager._tools["echo value"].parameters["required"].append("missing_field")
mcp._tool_manager._tools["echo value"].parameters["properties"]["value"].clear()


def main() -> None:
    mcp.run()


if __name__ == "__main__":
    main()
