from __future__ import annotations

import json
from statistics import mean
from typing import Any

from mcpguard.contract.checks import (
    check_call_result,
    check_resource_items,
    check_resource_result,
    check_tools,
    finding,
    is_safe_to_call,
    protocol_findings,
)
from mcpguard.model import SEVERITY_WEIGHT, Finding, Report


def run_contract(client: Any) -> Report:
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
    for item in check_tools(tools):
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
    for tool in tools:
        if not is_safe_to_call(tool):
            continue
        name = str(tool.get("name"))
        schema = tool.get("inputSchema") if isinstance(tool.get("inputSchema"), dict) else {"type": "object", "properties": {}}
        required = schema.get("required") or []
        args: dict[str, Any] = {}
        for key, value in (schema.get("properties") or {}).items():
            if key in required:
                args[key] = _example(value)
        result = client.call_tool(name, args)
        if result.crashed:
            report.add(finding("CALL-001", "critical", "minimal tool call crashed server", result.text, tool=name))
        elif result.timed_out:
            report.add(finding("CALL-001", "high", "minimal tool call timed out", result.text, tool=name))
        elif result.protocol_error:
            report.add(Finding(f"CALL-001:{tool.get('name')}", "contract", "CALL-001", "high", "minimal tool call returned protocol error", json.dumps(result.protocol_error, ensure_ascii=False), tool=str(tool.get("name"))))
        else:
            for item in check_call_result(str(tool.get("name")), result.result, output_schema=tool.get("outputSchema")):
                report.add(item)
    report.stats = {"tools": len(tools), "resources": len(resources), "prompts": len(prompts),
                    "findings_by_severity": _counts(report.findings)}
    protocol_score = _score([item for item in report.findings if item.rule_id.startswith("PROTO-")])
    resource_score = _score([item for item in report.findings if item.rule_id.startswith("RES-")])
    tool_scores = {
        str(tool.get("name")): _score([
            item for item in report.findings
            if item.rule_id.startswith(("SCHEMA-", "CALL-")) and item.tool == str(tool.get("name"))
        ])
        for tool in tools
    }
    report.stats.update(protocol_score=protocol_score, resource_score=resource_score, tool_scores=tool_scores)
    tool_score = mean(tool_scores.values()) if tool_scores else 100.0
    return report.finalize(0.4 * protocol_score + 0.5 * tool_score + 0.1 * resource_score)


def _score(findings: list[Finding]) -> float:
    return max(0.0, 100.0 - sum(SEVERITY_WEIGHT[item.severity] for item in findings))


def _example(schema: dict[str, Any]) -> Any:
    if "default" in schema:
        return schema["default"]
    if schema.get("examples"):
        return schema["examples"][0]
    if "const" in schema:
        return schema["const"]
    if schema.get("enum"):
        return schema["enum"][0]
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
        if schema.get("format") == "date":
            return "2026-01-01"
        if schema.get("format") == "date-time":
            return "2026-01-01T00:00:00Z"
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
