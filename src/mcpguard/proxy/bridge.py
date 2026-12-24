"""Programmatic MCP Replay bridge for Agent Evaluation Harnesses (e.g. AgentBench-Lite).

Allows an Agent evaluation harness to mount a recorded MCP cassette as its tool layer,
eliminating external API nondeterminism (0 variance across pass@k / pass^k trials).
"""
from __future__ import annotations

import itertools
from pathlib import Path
from typing import Any, Awaitable, Callable

from mcpguard.proxy.cassette import DEFAULT_IGNORED_PATHS, ReplayServer


class MCPReplayToolBridge:
    """Exposes recorded MCP tools from a cassette as deterministic async callables."""

    def __init__(
        self,
        cassette_path: str | Path,
        *,
        strict: bool = False,
        ignored_paths: tuple[str, ...] = DEFAULT_IGNORED_PATHS,
    ):
        self.cassette_path = Path(cassette_path)
        self.strict = strict
        self.ignored_paths = tuple(ignored_paths)
        self._ids = itertools.count(1)
        self.replay = ReplayServer(self.cassette_path, strict=strict, ignored_paths=self.ignored_paths)
        self._tool_specs: list[dict[str, Any]] = self._extract_tools()

    def reset(self) -> None:
        """Reset cassette playback pointer to sequence 0 for a fresh evaluation trial."""
        self.replay = ReplayServer(self.cassette_path, strict=self.strict, ignored_paths=self.ignored_paths)

    def _extract_tools(self) -> list[dict[str, Any]]:
        for entry in self.replay.cassette.interactions():
            if entry.get("method") == "tools/list":
                res = (entry.get("response") or {}).get("result") or {}
                tools = res.get("tools")
                if isinstance(tools, list):
                    return tools
        # Fallback: infer tool names from recorded tools/call entries
        seen: dict[str, dict[str, Any]] = {}
        for entry in self.replay.cassette.interactions():
            if entry.get("method") == "tools/call":
                name = ((entry.get("request") or {}).get("params") or {}).get("name")
                if name and name not in seen:
                    seen[name] = {
                        "name": name,
                        "description": f"Replayed MCP tool '{name}'",
                        "inputSchema": {"type": "object", "properties": {}},
                    }
        return list(seen.values())

    def list_tools(self) -> list[dict[str, Any]]:
        return list(self._tool_specs)

    async def invoke(self, tool_name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        """Execute a deterministic replayed MCP ``tools/call``."""
        msg = {
            "jsonrpc": "2.0",
            "id": next(self._ids),
            "method": "tools/call",
            "params": {"name": tool_name, "arguments": arguments},
        }
        resp = self.replay.handle(msg)
        if resp is None or "error" in resp:
            err = (resp or {}).get("error") or {"code": -32000, "message": "cassette miss"}
            raise RuntimeError(f"MCP replay error ({err.get('code')}): {err.get('message')}")
        result = resp.get("result") or {}
        if result.get("structuredContent") is not None:
            return result["structuredContent"]
        texts = [b.get("text", "") for b in (result.get("content") or []) if isinstance(b, dict) and b.get("type") == "text"]
        return {"text": "\n".join(texts), "isError": bool(result.get("isError", False))}

    def build_tool_handlers(self) -> dict[str, tuple[dict[str, Any], Callable[[dict[str, Any]], Awaitable[Any]]]]:
        """Return ``{tool_name: (tool_spec, async_handler)}`` ready for any Agent harness."""
        handlers: dict[str, tuple[dict[str, Any], Callable[[dict[str, Any]], Awaitable[Any]]]] = {}
        for spec in self._tool_specs:
            name = str(spec["name"])

            async def _handler(args: dict[str, Any], _n: str = name) -> Any:
                return await self.invoke(_n, args)

            handlers[name] = (spec, _handler)
        return handlers

    def to_agentbench_tools(self) -> dict[str, Any]:
        """Convert replayed MCP tools into ``agentbench.environments.base.ToolDefinition`` objects."""
        from agentbench.environments.base import ToolDefinition  # type: ignore[import-not-found]

        out: dict[str, Any] = {}
        for name, (spec, handler) in self.build_tool_handlers().items():
            out[name] = ToolDefinition(
                name=name,
                description=str(spec.get("description", "")),
                parameters_schema=spec.get("inputSchema") or {"type": "object", "properties": {}},
                handler=handler,
            )
        return out

    def stats(self) -> dict[str, Any]:
        return self.replay.stats()
