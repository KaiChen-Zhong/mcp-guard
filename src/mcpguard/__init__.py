"""MCP-Guard: contract testing, fuzzing, record/replay and security toolchain for MCP servers."""

__version__ = "0.1.0"

from mcpguard.core.target import Target  # noqa: E402
from mcpguard.core.client import MCPClient  # noqa: E402

__all__ = ["Target", "MCPClient", "__version__"]
