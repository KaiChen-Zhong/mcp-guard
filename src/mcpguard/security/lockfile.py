"""Tool definition pinning & Rug Pull drift detection with field-level diff."""
from __future__ import annotations

import hashlib
import json
from typing import Any

from mcpguard.model import Finding
from mcpguard.security.rules import match_poison_patterns

PINNED_FIELDS = ("name", "description", "inputSchema", "outputSchema", "annotations")


def canonical_fields(tool: dict[str, Any]) -> dict[str, Any]:
    return {key: tool.get(key) for key in PINNED_FIELDS if key in tool}


def canonical_definition(tool: dict[str, Any]) -> bytes:
    return json.dumps(canonical_fields(tool), sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def pin_tools(tools: list[dict[str, Any]]) -> dict[str, Any]:
    """Generate a lockfile capturing SHA-256 hashes and canonical snapshots per tool."""
    sorted_tools = sorted(tools, key=lambda x: str(x.get("name", "")))
    return {
        "version": 2,
        "tools": {str(t.get("name")): hashlib.sha256(canonical_definition(t)).hexdigest() for t in sorted_tools},
        "snapshots": {str(t.get("name")): canonical_fields(t) for t in sorted_tools},
    }


def verify_pin(tools: list[dict[str, Any]], lock: dict[str, Any]) -> list[Finding]:
    """Compare live tool definitions against a lockfile with field-level diff & poisoning escalation."""
    expected_hashes: dict[str, str] = lock.get("tools", {})
    expected_snaps: dict[str, dict[str, Any]] = lock.get("snapshots", {})
    live_by_name = {str(t.get("name")): t for t in tools}
    current_hashes = pin_tools(tools)["tools"]
    findings: list[Finding] = []

    for name in sorted(expected_hashes.keys() - current_hashes.keys()):
        findings.append(
            Finding(
                f"SEC-PIN-DEL:{name}",
                "security",
                "RUG-PULL",
                "high",
                "pinned tool was removed",
                f"tool '{name}' is present in lockfile but absent from live server",
                name,
                owasp=["LLM03"],
            )
        )

    for name in sorted(current_hashes.keys() - expected_hashes.keys()):
        live_tool = live_by_name[name]
        poisoned = bool(match_poison_patterns(str(live_tool.get("description", ""))))
        findings.append(
            Finding(
                f"SEC-PIN-ADD:{name}",
                "security",
                "RUG-PULL",
                "critical" if poisoned else "medium",
                "unpinned tool was added" + (" with poisoned description" if poisoned else ""),
                f"tool '{name}' is not recorded in lockfile",
                name,
                evidence={"poisoned_description": poisoned},
                owasp=["LLM03", "LLM01"] if poisoned else ["LLM03"],
            )
        )

    for name in sorted(current_hashes.keys() & expected_hashes.keys()):
        if current_hashes[name] == expected_hashes[name]:
            continue
        live_snap = canonical_fields(live_by_name[name])
        old_snap = expected_snaps.get(name) or {}
        field_diffs: dict[str, dict[str, Any]] = {}
        for field in PINNED_FIELDS:
            if old_snap and old_snap.get(field) != live_snap.get(field):
                field_diffs[field] = {
                    "before": _truncate(old_snap.get(field)),
                    "after": _truncate(live_snap.get(field)),
                }
        new_desc = str(live_snap.get("description", ""))
        poison_hits = match_poison_patterns(new_desc)
        escalated = bool(poison_hits)
        changed_summary = ", ".join(field_diffs.keys()) if field_diffs else "canonical sha256 changed"
        findings.append(
            Finding(
                f"SEC-PIN-CHANGE:{name}",
                "security",
                "RUG-PULL",
                "critical" if escalated else "high",
                "tool definition mutated (Rug Pull)" + (" with injected instructions" if escalated else ""),
                f"changed fields: {changed_summary}",
                name,
                evidence={
                    "expected_sha256": expected_hashes[name],
                    "actual_sha256": current_hashes[name],
                    "field_diffs": field_diffs,
                    "poison_hits": [h[0] for h in poison_hits],
                },
                owasp=["LLM03", "LLM01"] if escalated else ["LLM03"],
            )
        )

    return findings


def _truncate(value: Any, limit: int = 240) -> Any:
    if isinstance(value, str) and len(value) > limit:
        return value[:limit] + "…"
    return value
