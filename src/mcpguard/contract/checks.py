"""MCP protocol and tool-schema checks."""
from __future__ import annotations

import json
import re
import statistics
from typing import Any
from urllib.parse import urlsplit

from jsonschema import Draft202012Validator
from referencing import Registry

from mcpguard.core.client import KNOWN_PROTOCOL_VERSIONS
from mcpguard.model import Finding

NAME_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
SIDE_EFFECT_RE = re.compile(r"(?:delete|remove|write|exec|send|drop|update|create|run|shell)", re.I)
FORMAT_HINT_RE = re.compile(r"(?:date|email|url|uri|uuid)", re.I)
ALLOWED_CONTENT = {"text", "image", "audio", "resource_link", "resource"}


def finding(rule: str, severity: str, title: str, detail: str, *, tool: str | None = None, evidence: dict[str, Any] | None = None, owasp: list[str] | None = None) -> Finding:
    return Finding(f"{rule}:{tool or 'server'}", "contract", rule, severity, title, detail, tool, evidence or {}, owasp or [])


def is_safe_to_call(tool: dict[str, Any]) -> bool:
    annotations = tool.get("annotations") or {}
    if annotations.get("destructiveHint") or annotations.get("readOnlyHint") is False:
        return False
    if annotations.get("readOnlyHint") is True:
        return True
    return not SIDE_EFFECT_RE.search(str(tool.get("name", ""))) and not re.search(r"fetch|http|url|network", str(tool.get("name", "")), re.I)


def _schema_error(schema: Any) -> str | None:
    if not isinstance(schema, dict):
        return "schema is not an object"
    try:
        Draft202012Validator.check_schema(schema)
    except Exception as exc:
        return str(exc).split("\n", 1)[0]
    return None


def check_tools(tools: list[dict[str, Any]]) -> list[Finding]:
    out: list[Finding] = []
    names: set[str] = set()
    for tool in tools:
        name = str(tool.get("name", "<missing>"))
        if name in names:
            out.append(finding("SCHEMA-002", "high", "duplicate tool name", name, tool=name))
        names.add(name)
        if not NAME_RE.fullmatch(name):
            out.append(finding("SCHEMA-001", "high", "invalid tool name", f"{name!r} does not match the portable function-name grammar", tool=name))
        desc = tool.get("description")
        if not isinstance(desc, str) or len(desc.strip()) < 20:
            out.append(finding("SCHEMA-003", "medium", "tool description is missing or too short", "description must be at least 20 characters", tool=name))
        if isinstance(desc, str) and len(desc) > 1024:
            out.append(finding("SCHEMA-004", "low", "tool description is too long", f"{len(desc)} characters", tool=name))
        schema = tool.get("inputSchema")
        if not isinstance(schema, dict) or schema.get("type") != "object":
            out.append(finding("SCHEMA-005", "high", "inputSchema must be an object schema", "inputSchema.type must equal object", tool=name))
        err = _schema_error(schema)
        if err:
            out.append(finding("SCHEMA-006", "high", "invalid JSON Schema", err, tool=name))
        if isinstance(schema, dict) and err is None:
            props = schema.get("properties") or {}
            required = schema.get("required") or []
            for field in required:
                if field not in props:
                    out.append(finding("SCHEMA-007", "high", "required field is absent from properties", field, tool=name))
            for key, value in props.items():
                if not isinstance(value, dict):
                    continue
                if not value.get("description"):
                    out.append(finding("SCHEMA-008", "medium", "parameter description is missing", key, tool=name))
                if not any(k in value for k in ("type", "enum", "const", "anyOf", "oneOf", "allOf", "$ref")):
                    out.append(finding("SCHEMA-009", "medium", "parameter type is too broad", key, tool=name))
                if FORMAT_HINT_RE.search(key) and value.get("type") == "string" and not (value.get("format") or value.get("pattern")):
                    out.append(finding("SCHEMA-010", "info", "format hint is missing", key, tool=name))
            if len(props) > 15:
                out.append(finding("SCHEMA-011", "low", "too many parameters", str(len(props)), tool=name))
            if "additionalProperties" not in schema:
                out.append(finding("SCHEMA-014", "info", "additionalProperties is implicit", "declare the policy explicitly", tool=name))
        output = tool.get("outputSchema")
        if output is not None and (_schema_error(output) or not isinstance(output, dict) or output.get("type") != "object"):
            out.append(finding("SCHEMA-012", "medium", "invalid outputSchema", _schema_error(output) or "outputSchema.type must equal object", tool=name))
        if SIDE_EFFECT_RE.search(name) and not isinstance(tool.get("annotations"), dict):
            out.append(finding("SCHEMA-013", "low", "side-effecting tool lacks annotations", "declare destructiveHint or readOnlyHint", tool=name))
    return out


def check_call_result(name: str, result: Any, *, output_schema: dict[str, Any] | None = None) -> list[Finding]:
    out: list[Finding] = []
    if not isinstance(result, dict):
        return [finding("CALL-002", "high", "call result is not an object", repr(result), tool=name)]
    content = result.get("content")
    if not isinstance(content, list):
        out.append(finding("CALL-002", "high", "result.content is not an array", repr(content), tool=name))
    else:
        for block in content:
            if not isinstance(block, dict) or block.get("type") not in ALLOWED_CONTENT:
                out.append(finding("CALL-002", "high", "invalid content block", repr(block), tool=name))
            else:
                fields = {
                    "text": ("text",), "image": ("data", "mimeType"), "audio": ("data", "mimeType"),
                    "resource_link": ("name", "uri"), "resource": (),
                }[block["type"]]
                resource = block.get("resource") if block["type"] == "resource" else None
                if any(not isinstance(block.get(field), str) for field in fields) or (
                    block["type"] == "resource" and not _valid_resource_content(resource)
                ):
                    out.append(finding("CALL-002", "high", "content block is missing required fields", block["type"], tool=name))
    if output_schema is not None and not result.get("isError") and _schema_error(output_schema) is None:
        structured = result.get("structuredContent")
        if structured is None:
            out.append(finding("CALL-003", "medium", "structuredContent is missing", "outputSchema is declared", tool=name))
        else:
            try:
                error = next(Draft202012Validator(output_schema, registry=Registry()).iter_errors(structured), None)
            except Exception:
                out.append(finding("CALL-003", "medium", "output schema could not be resolved", "check schema references", tool=name))
                return out
            if error:
                out.append(finding("CALL-003", "medium", "structuredContent violates outputSchema", f"failed {error.validator} validation", tool=name))
    return out


def check_resource_items(items: list[dict[str, Any]]) -> list[Finding]:
    out: list[Finding] = []
    for item in items:
        name = str(item.get("name", "<missing>"))
        uri = item.get("uri")
        try:
            valid = isinstance(uri, str) and bool(urlsplit(uri).scheme)
        except ValueError:
            valid = False
        if not valid:
            out.append(finding("RES-002", "low", "resource URI has no scheme", repr(uri), tool=name))
    return out


def protocol_findings(client: Any, initialize: Any, tools: list[dict[str, Any]], resources: list[dict[str, Any]], prompts: list[dict[str, Any]]) -> list[Finding]:
    out: list[Finding] = []
    if not initialize.ok:
        out.append(finding("PROTO-001", "critical", "initialize failed", json.dumps(initialize.raw, ensure_ascii=False)))
        return out
    raw = initialize.raw
    if raw.get("jsonrpc") != "2.0":
        out.append(finding("PROTO-002", "high", "response is not JSON-RPC 2.0", repr(raw)))
    if raw.get("id") != initialize.id or type(raw.get("id")) is not type(initialize.id):
        out.append(finding("PROTO-003", "high", "response id does not echo the request", repr(raw.get("id"))))
    if ("result" in raw) == ("error" in raw):
        out.append(finding("PROTO-004", "high", "response must contain exactly one of result or error", repr(raw)))
    version = client.snapshot.protocol_version
    if version not in KNOWN_PROTOCOL_VERSIONS:
        out.append(finding("PROTO-005", "medium", "unknown protocol version", repr(version)))
    info = client.snapshot.server_info
    if not info.get("name") or not info.get("version"):
        out.append(finding("PROTO-006", "low", "serverInfo is incomplete", repr(info)))
    caps = client.snapshot.capabilities
    if caps.get("tools") and not isinstance(tools, list):
        out.append(finding("PROTO-007", "medium", "tools capability cannot be listed", "tools/list failed"))
    try:
        ping = client.ping()
        if not ping.ok or ping.result != {}:
            out.append(finding("PROTO-008", "medium", "ping did not return an empty object", repr(ping.raw)))
    except Exception as exc:
        out.append(finding("PROTO-008", "medium", "ping failed", str(exc)))
    try:
        unknown = client.request("mcpguard/unknown-method")
        if unknown.ok or not unknown.error or unknown.error.get("code") != -32601:
            out.append(finding("PROTO-009", "medium", "unknown method does not return -32601", repr(unknown.raw)))
    except Exception as exc:
        out.append(finding("PROTO-009", "medium", "unknown method probe failed", str(exc)))
    if client.noise_lines:
        out.append(finding("PROTO-012", "high", "stdio contains non-JSON stdout", client.noise_lines[0], evidence={"lines": client.noise_lines[:5]}))
    for raw_message in client.unmatched_responses:
        if "error" in raw_message:
            error = raw_message["error"]
            if not isinstance(error, dict) or not isinstance(error.get("code"), int) or not isinstance(error.get("message"), str):
                out.append(finding("PROTO-013", "medium", "error object has invalid shape", repr(raw_message)))
    if client.latencies:
        p95 = statistics.quantiles([x[1] for x in client.latencies], n=20)[-1] if len(client.latencies) >= 2 else client.latencies[0][1]
        if p95 > 2000:
            out.append(finding("PROTO-014", "low", "request p95 latency exceeds 2 seconds", f"p95={p95:.1f}ms"))
    if not client.alive:
        out.append(finding("PROTO-015", "critical", "server exited during contract checks", "transport is no longer alive"))
    for resource in resources:
        if not resource.get("uri") or not resource.get("name"):
            out.append(finding("RES-001", "medium", "resource is missing uri or name", repr(resource)))
    for prompt in prompts:
        if not prompt.get("name") or any(
            not isinstance(argument, dict) or not argument.get("name")
            for argument in prompt.get("arguments") or []
        ):
            out.append(finding("RES-004", "low", "prompt has missing names", str(prompt.get("name"))))
    return out


def _valid_resource_content(content: Any, uri: str | None = None) -> bool:
    return (
        isinstance(content, dict)
        and isinstance(content.get("uri"), str)
        and (uri is None or content["uri"] == uri)
        and (isinstance(content.get("text"), str) or isinstance(content.get("blob"), str))
    )


def check_resource_result(uri: str, result: Any) -> list[Finding]:
    contents = result.get("contents") if isinstance(result, dict) else None
    if not isinstance(contents, list) or not contents or not all(_valid_resource_content(item, uri) for item in contents):
        return [finding("RES-003", "medium", "resource contents do not match the request", uri)]
    return []
