"""Execution guardrails controlling which MCP tools may be actively invoked."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

SIDE_EFFECT_RE = re.compile(r"(?:delete|remove|write|exec|send|drop|update|create|run|shell|destroy|purge)", re.I)
NETWORK_RE = re.compile(r"(?:fetch|http|url|network|request|webhook)", re.I)


@dataclass
class ExecutionPolicy:
    """Controls tool invocation safety during contract, fuzz, and dynamic security runs.

    By default, destructive/mutating tools are skipped unless ``allow_destructive=True``
    (or explicitly listed in ``include_tools``).
    """

    allow_destructive: bool = False
    include_tools: set[str] = field(default_factory=set)
    exclude_tools: set[str] = field(default_factory=set)

    def allows(self, tool: dict[str, Any]) -> bool:
        name = str(tool.get("name", ""))
        if name in self.exclude_tools:
            return False
        if self.include_tools:
            return name in self.include_tools
        if self.allow_destructive:
            return True
        return is_safe_to_call(tool)


def is_safe_to_call(tool: dict[str, Any]) -> bool:
    """Conservative heuristic for whether a tool is safe to call without explicit opt-in."""
    annotations = tool.get("annotations") or {}
    if annotations.get("destructiveHint") or annotations.get("readOnlyHint") is False:
        return False
    if annotations.get("readOnlyHint") is True:
        return True
    name = str(tool.get("name", ""))
    return not SIDE_EFFECT_RE.search(name) and not NETWORK_RE.search(name)
