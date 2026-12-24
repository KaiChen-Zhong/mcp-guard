"""Unified security scanning facade combining static, lockfile, output, and dynamic scanners."""
from __future__ import annotations

from typing import Any

from mcpguard.contract.runner import _example
from mcpguard.core.policy import ExecutionPolicy
from mcpguard.model import Finding, Report
from mcpguard.security.dynamic import run_dynamic_probes
from mcpguard.security.lockfile import canonical_definition, pin_tools, verify_pin
from mcpguard.security.output_scan import scan_text
from mcpguard.security.owasp import build_owasp_matrix
from mcpguard.security.static_scan import _find_encoded_instruction, scan_tools


def scan_server(
    client: Any,
    *,
    lock: dict[str, Any] | None = None,
    dynamic: bool = False,
    policy: ExecutionPolicy | None = None,
    probe_timeout: float = 2.0,
) -> Report:
    """Scan a live MCP server: static metadata, session rug-pull drift, output scanning, and optional dynamic probes."""
    policy = policy or ExecutionPolicy()
    initial_tools = client.list_tools()
    resources = client.list_resources() if "resources" in client.snapshot.capabilities else []
    prompts = client.list_prompts() if "prompts" in client.snapshot.capabilities else []

    report = scan_tools(initial_tools, lock=lock, resources=resources, prompts=prompts)
    report.target = client.target.to_dict()

    # In-session Rug Pull detection: re-query tools/list without expecting silent mutations
    current_tools = client.list_tools()
    changed = verify_pin(current_tools, pin_tools(initial_tools))
    has_change_notification = any(item.get("method") == "notifications/tools/list_changed" for item in client.notifications)
    if changed and not has_change_notification:
        for f in changed:
            f.id = f"SESSION-{f.id}"
            f.detail = f"silent in-session mutation without tools/list_changed notification ({f.detail})"
            report.add(f)

    # Safe minimal output probes
    output_probes = 0
    for tool in initial_tools:
        if not policy.allows(tool):
            continue
        schema = tool.get("inputSchema") if isinstance(tool.get("inputSchema"), dict) else {}
        properties = schema.get("properties") or {}
        required = schema.get("required") or []
        arguments = {key: _example(properties[key]) for key in required if key in properties}
        result = client.call_tool(str(tool.get("name", "")), arguments, timeout=probe_timeout)
        if result.crashed or result.timed_out:
            report.add(
                Finding(
                    f"SEC-CALL:{tool.get('name')}",
                    "security",
                    "SEC-CALL-001",
                    "high",
                    "safe tool probe failed",
                    result.text or "tool crashed or timed out",
                    str(tool.get("name")),
                )
            )
            continue
        for item in scan_text(result.text):
            item.id = f"{item.id}:{tool.get('name')}"
            item.tool = str(tool.get("name"))
            report.add(item)
        output_probes += 1

    tested_owasp = {"LLM01", "LLM02", "LLM03", "LLM06", "LLM07"}
    dyn_stats: dict[str, Any] = {"dynamic_enabled": dynamic, "dynamic_probes_executed": 0}
    if dynamic:
        dyn_findings, extra = run_dynamic_probes(client, initial_tools, policy=policy, probe_timeout=probe_timeout)
        for f in dyn_findings:
            report.add(f)
        dyn_stats.update(extra)
        tested_owasp.update({"LLM05", "LLM10"})

    report.stats.update(
        {
            "output_probes": output_probes,
            "tools": len(initial_tools),
            **dyn_stats,
            "owasp_categories": sorted({tag for item in report.findings for tag in item.owasp}),
            "owasp_matrix": build_owasp_matrix(report.findings, tested_categories=tested_owasp),
        }
    )
    return report.finalize()


__all__ = [
    "_find_encoded_instruction",
    "canonical_definition",
    "pin_tools",
    "scan_server",
    "scan_text",
    "scan_tools",
    "verify_pin",
]
