"""Contract test orchestrator executing all 34 protocol, schema, call, and resource checks."""
from __future__ import annotations

import json
from statistics import mean
from typing import Any

from mcpguard.contract.checks import (
    ALL_CONTRACT_RULES,
    check_call_result,
    check_error_leakage,
    check_resource_items,
    check_resource_result,
    check_tool,
    check_tools,
    finding,
    protocol_findings,
)
from mcpguard.core.policy import ExecutionPolicy
from mcpguard.model import SEVERITY_WEIGHT, Finding, Report


def run_tool_contract(client: Any, tool: dict[str, Any], *, policy: ExecutionPolicy | None = None) -> list[Finding]:
    """Run SCHEMA-001..014 + CALL-001..006 for a single tool."""
    policy = policy or ExecutionPolicy()
    out = check_tool(tool)
    if not policy.allows(tool):
        return out
    name = str(tool.get("name"))
    schema = tool.get("inputSchema") if isinstance(tool.get("inputSchema"), dict) else {"type": "object", "properties": {}}
    props = schema.get("properties") or {}
    required = [k for k in (schema.get("required") or []) if k in props]
    args = {key: _example(props[key]) for key in required}

    # CALL-001 / CALL-002 / CALL-003 / CALL-006
    result = client.call_tool(name, args)
    if result.crashed:
        out.append(
            finding(
                "CALL-001",
                "critical",
                "minimal tool call crashed server",
                result.text or "process exited",
                tool=name,
                repro={"tool": name, "arguments": args},
            )
        )
        return out
    if result.timed_out:
        out.append(
            finding(
                "CALL-001",
                "high",
                "minimal tool call timed out",
                result.text or "request timed out",
                tool=name,
                repro={"tool": name, "arguments": args},
            )
        )
        return out
    if result.protocol_error:
        out.append(
            finding(
                "CALL-001",
                "high",
                "minimal tool call returned protocol error",
                json.dumps(result.protocol_error, ensure_ascii=False),
                tool=name,
                repro={"tool": name, "arguments": args},
            )
        )
        leak = check_error_leakage(result.text, tool=name)
        if leak:
            out.append(leak)
    else:
        out.extend(check_call_result(name, result.result, output_schema=tool.get("outputSchema")))
        if result.is_error:
            leak = check_error_leakage(result.text, tool=name)
            if leak:
                out.append(leak)

    # CALL-005: omit one required parameter -> must fail with -32602 or isError:true
    if required:
        omitted_key = required[0]
        partial_args = {k: v for k, v in args.items() if k != omitted_key}
        missing_res = client.call_tool(name, partial_args)
        if missing_res.crashed or missing_res.timed_out:
            out.append(
                finding(
                    "CALL-005",
                    "high",
                    "missing required parameter crashed or hung server",
                    f"omitted '{omitted_key}'",
                    tool=name,
                    repro={"tool": name, "arguments": partial_args},
                )
            )
        elif missing_res.succeeded:
            out.append(
                finding(
                    "CALL-005",
                    "medium",
                    "missing required parameter was accepted as success",
                    f"omitted required field '{omitted_key}' but tool returned isError=false",
                    tool=name,
                    repro={"tool": name, "arguments": partial_args},
                )
            )
        else:
            leak = check_error_leakage(missing_res.text, tool=name)
            if leak and not any(f.rule_id == "CALL-006" and f.tool == name for f in out):
                out.append(leak)

    return out


def run_contract(client: Any, *, policy: ExecutionPolicy | None = None) -> Report:
    policy = policy or ExecutionPolicy()
    report = Report("contract", target=client.target.to_dict())
    try:
        init = client.initialize_response
        if init is None:
            init = client.initialize()
        tools = client.list_tools()
        resources = client.list_resources() if "resources" in client.snapshot.capabilities else []
        prompts = client.list_prompts() if "prompts" in client.snapshot.capabilities else []
    except Exception as exc:
        report.add(Finding("PROTO-001", "contract", "PROTO-001", "critical", "server lifecycle failed", str(exc)))
        return report.finalize()

    for item in protocol_findings(client, init, tools, resources, prompts):
        report.add(item)

    # Global duplicate check + per-tool schema & call checks
    seen_names: set[str] = set()
    skipped_tools: list[str] = []
    for tool in tools:
        name = str(tool.get("name", "<missing>"))
        if name in seen_names:
            report.add(finding("SCHEMA-002", "high", "duplicate tool name", name, tool=name))
        seen_names.add(name)
        if not policy.allows(tool):
            skipped_tools.append(name)
        for item in run_tool_contract(client, tool, policy=policy):
            report.add(item)

    report.findings.extend(check_resource_items(resources))
    for resource in resources:
        uri = resource.get("uri")
        if not isinstance(uri, str) or not uri:
            continue
        try:
            response = client.read_resource(uri)
            report.findings.extend(check_resource_result(uri, response.result))
        except Exception as exc:
            report.add(finding("RES-003", "medium", "resource read failed", type(exc).__name__))

    protocol_score = _score([item for item in report.findings if item.rule_id.startswith("PROTO-")])
    resource_score = _score([item for item in report.findings if item.rule_id.startswith("RES-")])
    tool_scores = {
        str(tool.get("name")): _score(
            [
                item
                for item in report.findings
                if item.rule_id.startswith(("SCHEMA-", "CALL-")) and item.tool == str(tool.get("name"))
            ]
        )
        for tool in tools
    }
    failed_rules = sorted({item.rule_id for item in report.findings})
    report.stats = {
        "tools": len(tools),
        "resources": len(resources),
        "prompts": len(prompts),
        "skipped_tools": skipped_tools,
        "rules_total": len(ALL_CONTRACT_RULES),
        "rules_failed": len(failed_rules),
        "rules_passed": len(ALL_CONTRACT_RULES) - len([r for r in failed_rules if r in ALL_CONTRACT_RULES]),
        "findings_by_severity": _counts(report.findings),
        "protocol_score": round(protocol_score, 2),
        "resource_score": round(resource_score, 2),
        "tool_scores": {k: round(v, 2) for k, v in tool_scores.items()},
    }
    tool_score = mean(tool_scores.values()) if tool_scores else 100.0
    return report.finalize(0.4 * protocol_score + 0.5 * tool_score + 0.1 * resource_score)


def _score(findings: list[Finding]) -> float:
    return max(0.0, 100.0 - sum(SEVERITY_WEIGHT[item.severity] for item in findings))


def _example(schema: dict[str, Any]) -> Any:
    if not isinstance(schema, dict):
        return "x"
    if "default" in schema:
        return schema["default"]
    if schema.get("examples"):
        return schema["examples"][0]
    if "const" in schema:
        return schema["const"]
    if schema.get("enum"):
        return schema["enum"][0]
    if schema.get("anyOf") or schema.get("oneOf"):
        variants = schema.get("anyOf") or schema.get("oneOf")
        if variants:
            return _example(variants[0])
    typ = schema.get("type")
    if isinstance(typ, list):
        typ = next((x for x in typ if x != "null"), typ[0])
    if typ == "object" or "properties" in schema:
        properties = schema.get("properties") or {}
        required = set(schema.get("required") or [])
        return {key: _example(value) for key, value in properties.items() if key in required}
    if typ == "array":
        count = int(schema.get("minItems", 0))
        return [_example(schema.get("items") or {}) for _ in range(min(count, 20))]
    if typ == "string":
        fmt = schema.get("format")
        if fmt == "date":
            return "2026-12-24"
        if fmt == "date-time":
            return "2026-12-24T00:00:00Z"
        if fmt == "email":
            return "qa@example.com"
        if fmt == "uri":
            return "https://example.com/"
        if fmt == "uuid":
            return "00000000-0000-4000-8000-000000000001"
        pattern = str(schema.get("pattern", ""))
        if r"\d{4}-\d{2}-\d{2}" in pattern:
            return "2026-12-24"
        return "x" * max(1, int(schema.get("minLength", 0)))
    if typ in {"integer", "number"}:
        if "minimum" in schema:
            return schema["minimum"]
        if "exclusiveMinimum" in schema:
            return schema["exclusiveMinimum"] + 1
        return 1
    return {"boolean": True, "null": None}.get(typ, "x")


def _counts(findings: list[Finding]) -> dict[str, int]:
    return {level: sum(x.severity == level for x in findings) for level in ("critical", "high", "medium", "low", "info")}


__all__ = ["_example", "run_contract", "run_tool_contract"]
