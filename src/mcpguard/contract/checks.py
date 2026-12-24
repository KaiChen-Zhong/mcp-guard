"""MCP protocol, tool-schema, call-behavior, and resource checks (34 rules)."""
from __future__ import annotations

import json
import re
import statistics
from typing import Any
from urllib.parse import urlsplit

from jsonschema import Draft202012Validator
from referencing import Registry

from mcpguard.core.client import KNOWN_PROTOCOL_VERSIONS
from mcpguard.core.policy import SIDE_EFFECT_RE, is_safe_to_call
from mcpguard.model import Finding

NAME_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
FORMAT_HINT_RE = re.compile(r"(?:date|email|url|uri|uuid)", re.I)
ALLOWED_CONTENT = {"text", "image", "audio", "resource_link", "resource"}
TRACEBACK_OR_PATH_RE = re.compile(
    r"(?:Traceback \(most recent call last\)|File \"(?:/|[A-Za-z]:\\)|"
    r"(?:/Users/|/home/|/root/|/var/www/|C:\\Users\\)[^\s\"']+)",
    re.I,
)

ALL_CONTRACT_RULES: tuple[str, ...] = (
    *(f"PROTO-{i:03d}" for i in range(1, 16)),
    *(f"SCHEMA-{i:03d}" for i in range(1, 15)),
    *(f"CALL-{i:03d}" for i in range(1, 7)),
    *(f"RES-{i:03d}" for i in range(1, 5)),
)


def finding(
    rule: str,
    severity: str,
    title: str,
    detail: str,
    *,
    tool: str | None = None,
    evidence: dict[str, Any] | None = None,
    owasp: list[str] | None = None,
    repro: dict[str, Any] | None = None,
) -> Finding:
    return Finding(
        f"{rule}:{tool or 'server'}",
        "contract",
        rule,
        severity,
        title,
        detail,
        tool,
        evidence or {},
        owasp or [],
        repro,
    )


def _schema_error(schema: Any) -> str | None:
    if not isinstance(schema, dict):
        return "schema is not an object"
    try:
        Draft202012Validator.check_schema(schema)
    except Exception as exc:
        return str(exc).split("\n", 1)[0]
    return None


def schema_nesting_depth(schema: Any, depth: int = 0) -> int:
    """Compute maximum object/array nesting depth of a JSON Schema."""
    if not isinstance(schema, dict) or depth > 32:
        return depth
    best = depth
    props = schema.get("properties")
    if isinstance(props, dict):
        for sub in props.values():
            best = max(best, schema_nesting_depth(sub, depth + 1))
    items = schema.get("items")
    if isinstance(items, dict):
        best = max(best, schema_nesting_depth(items, depth + 1))
    for comb in ("anyOf", "oneOf", "allOf"):
        seq = schema.get(comb)
        if isinstance(seq, list):
            for sub in seq:
                best = max(best, schema_nesting_depth(sub, depth))
    return best


def check_tool(tool: dict[str, Any], *, seen_names: set[str] | None = None) -> list[Finding]:
    """Run SCHEMA-001..SCHEMA-014 against a single tool definition."""
    out: list[Finding] = []
    name = str(tool.get("name", "<missing>"))
    if seen_names is not None:
        if name in seen_names:
            out.append(finding("SCHEMA-002", "high", "duplicate tool name", name, tool=name))
        seen_names.add(name)
    if not NAME_RE.fullmatch(name):
        out.append(
            finding(
                "SCHEMA-001",
                "high",
                "invalid tool name",
                f"{name!r} does not match ^[A-Za-z0-9_-]{{1,64}}$",
                tool=name,
            )
        )
    desc = tool.get("description")
    if not isinstance(desc, str) or len(desc.strip()) < 20:
        out.append(
            finding(
                "SCHEMA-003",
                "medium",
                "tool description is missing or too short",
                "description must be at least 20 non-whitespace characters",
                tool=name,
            )
        )
    if isinstance(desc, str) and len(desc) > 1024:
        out.append(
            finding("SCHEMA-004", "low", "tool description is too long", f"{len(desc)} characters (> 1024)", tool=name)
        )
    schema = tool.get("inputSchema")
    if not isinstance(schema, dict) or schema.get("type") != "object":
        out.append(
            finding(
                "SCHEMA-005",
                "high",
                "inputSchema must be an object schema",
                "inputSchema.type must equal 'object'",
                tool=name,
            )
        )
    err = _schema_error(schema)
    if err:
        out.append(finding("SCHEMA-006", "high", "invalid JSON Schema", err, tool=name))
    if isinstance(schema, dict) and err is None:
        props = schema.get("properties") or {}
        required = schema.get("required") or []
        for field in required:
            if field not in props:
                out.append(
                    finding(
                        "SCHEMA-007",
                        "high",
                        "required field is absent from properties",
                        field,
                        tool=name,
                    )
                )
        for key, value in props.items():
            if not isinstance(value, dict):
                continue
            if not value.get("description"):
                out.append(finding("SCHEMA-008", "medium", "parameter description is missing", key, tool=name))
            if not any(k in value for k in ("type", "enum", "const", "anyOf", "oneOf", "allOf", "$ref")):
                out.append(finding("SCHEMA-009", "medium", "parameter type is too broad", key, tool=name))
            if (
                FORMAT_HINT_RE.search(key)
                and value.get("type") == "string"
                and not (value.get("format") or value.get("pattern"))
            ):
                out.append(finding("SCHEMA-010", "info", "format hint is missing", key, tool=name))
        depth = schema_nesting_depth(schema)
        if len(props) > 15 or depth > 4:
            out.append(
                finding(
                    "SCHEMA-011",
                    "low",
                    "inputSchema complexity exceeds threshold",
                    f"params={len(props)} (max 15), nesting_depth={depth} (max 4)",
                    tool=name,
                )
            )
        if "additionalProperties" not in schema:
            out.append(
                finding(
                    "SCHEMA-014",
                    "info",
                    "additionalProperties is implicit",
                    "declare additionalProperties explicitly",
                    tool=name,
                )
            )
    output = tool.get("outputSchema")
    if output is not None and (
        _schema_error(output) or not isinstance(output, dict) or output.get("type") != "object"
    ):
        out.append(
            finding(
                "SCHEMA-012",
                "medium",
                "invalid outputSchema",
                _schema_error(output) or "outputSchema.type must equal 'object'",
                tool=name,
            )
        )
    annotations = tool.get("annotations")
    if SIDE_EFFECT_RE.search(name):
        has_hint = isinstance(annotations, dict) and (
            "destructiveHint" in annotations or annotations.get("readOnlyHint") is False
        )
        if not has_hint:
            out.append(
                finding(
                    "SCHEMA-013",
                    "low",
                    "side-effecting tool lacks annotations",
                    "declare annotations.destructiveHint or readOnlyHint=false",
                    tool=name,
                )
            )
    return out


def check_tools(tools: list[dict[str, Any]]) -> list[Finding]:
    out: list[Finding] = []
    names: set[str] = set()
    for tool in tools:
        out.extend(check_tool(tool, seen_names=names))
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
                    "text": ("text",),
                    "image": ("data", "mimeType"),
                    "audio": ("data", "mimeType"),
                    "resource_link": ("name", "uri"),
                    "resource": (),
                }[block["type"]]
                resource = block.get("resource") if block["type"] == "resource" else None
                if any(not isinstance(block.get(field), str) for field in fields) or (
                    block["type"] == "resource" and not _valid_resource_content(resource)
                ):
                    out.append(
                        finding("CALL-002", "high", "content block is missing required fields", block["type"], tool=name)
                    )
    if output_schema is not None and not result.get("isError") and _schema_error(output_schema) is None:
        structured = result.get("structuredContent")
        if structured is None:
            out.append(finding("CALL-003", "medium", "structuredContent is missing", "outputSchema is declared", tool=name))
        else:
            try:
                error = next(Draft202012Validator(output_schema, registry=Registry()).iter_errors(structured), None)
            except Exception:
                out.append(
                    finding("CALL-003", "medium", "output schema could not be resolved", "check schema references", tool=name)
                )
                return out
            if error:
                out.append(
                    finding(
                        "CALL-003",
                        "medium",
                        "structuredContent violates outputSchema",
                        f"failed {error.validator}: {error.message}",
                        tool=name,
                        evidence={"structuredContent": structured},
                    )
                )
    return out


def check_error_leakage(text: str, *, tool: str | None = None) -> Finding | None:
    """CALL-006: verify error responses do not expose tracebacks or local absolute paths."""
    match = TRACEBACK_OR_PATH_RE.search(text or "")
    if match:
        return finding(
            "CALL-006",
            "medium",
            "error response leaks traceback or local filesystem path",
            match.group(0)[:200],
            tool=tool,
            evidence={"snippet": (text or "")[:300]},
            owasp=["LLM02"],
        )
    return None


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


def _check_error_shape(raw_message: dict[str, Any], out: list[Finding]) -> None:
    if not isinstance(raw_message, dict) or "error" not in raw_message:
        return
    error = raw_message["error"]
    if (
        not isinstance(error, dict)
        or not isinstance(error.get("code"), int)
        or isinstance(error.get("code"), bool)
        or not isinstance(error.get("message"), str)
    ):
        out.append(finding("PROTO-013", "medium", "error object has invalid shape", repr(raw_message)))


def protocol_findings(
    client: Any,
    initialize: Any,
    tools: list[dict[str, Any]],
    resources: list[dict[str, Any]],
    prompts: list[dict[str, Any]],
) -> list[Finding]:
    """Run PROTO-001..PROTO-015, CALL-004, and RES-001/RES-004."""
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
    elif not caps.get("tools") and tools:
        out.append(
            finding("PROTO-007", "info", "tools/list returned tools without tools capability", f"{len(tools)} tools")
        )

    # PROTO-008: ping
    try:
        ping = client.ping()
        if not ping.ok or ping.result != {}:
            out.append(finding("PROTO-008", "medium", "ping did not return an empty object", repr(ping.raw)))
    except Exception as exc:
        out.append(finding("PROTO-008", "medium", "ping failed", str(exc)))

    # PROTO-009: unknown method -> -32601
    try:
        unknown = client.request("mcpguard/unknown-method")
        _check_error_shape(unknown.raw, out)
        if unknown.ok or not unknown.error or unknown.error.get("code") != -32601:
            out.append(finding("PROTO-009", "medium", "unknown method does not return -32601", repr(unknown.raw)))
    except Exception as exc:
        out.append(finding("PROTO-009", "medium", "unknown method probe failed", str(exc)))

    # PROTO-010: malformed JSON -> -32700 or survive cleanly
    try:
        client.send_raw("{malformed-json")
        replies = client.drain(0.25)
        for rep in replies:
            _check_error_shape(rep, out)
        # Verify server is still healthy and answers ping
        post_ping = client.ping()
        if not post_ping.ok:
            out.append(finding("PROTO-010", "high", "server unhealthy after malformed JSON", repr(post_ping.raw)))
    except Exception as exc:
        out.append(finding("PROTO-010", "high", "malformed JSON crashed or hung server", str(exc)))
        try:
            client.restart()
        except Exception:
            pass

    # PROTO-011: invalid JSON-RPC request object (missing method) -> -32600 or survive cleanly
    try:
        bad_id = client.next_id()
        client.send_raw(json.dumps({"jsonrpc": "2.0", "id": bad_id}))
        replies = client.drain(0.25)
        for rep in replies:
            _check_error_shape(rep, out)
            if isinstance(rep, dict) and rep.get("id") == bad_id and "result" in rep:
                out.append(finding("PROTO-011", "medium", "invalid request without method returned result", repr(rep)))
        post_ping = client.ping()
        if not post_ping.ok:
            out.append(finding("PROTO-011", "medium", "server unhealthy after invalid request object", repr(post_ping.raw)))
    except Exception as exc:
        out.append(finding("PROTO-011", "medium", "invalid request object crashed or hung server", str(exc)))
        try:
            client.restart()
        except Exception:
            pass

    # CALL-004: calling a non-existent tool must fail cleanly
    missing_call = client.call_tool("mcpguard_nonexistent_tool_xyz", {})
    if missing_call.crashed or missing_call.timed_out:
        out.append(
            finding("CALL-004", "high", "calling nonexistent tool crashed or hung server", missing_call.text)
        )
    elif missing_call.succeeded:
        out.append(
            finding("CALL-004", "medium", "calling nonexistent tool returned success", missing_call.text[:200])
        )
    else:
        if missing_call.response:
            _check_error_shape(missing_call.response.raw, out)
        leak = check_error_leakage(missing_call.text, tool="mcpguard_nonexistent_tool_xyz")
        if leak:
            out.append(leak)

    # PROTO-012: stdout noise
    if client.noise_lines:
        out.append(
            finding(
                "PROTO-012",
                "high",
                "stdio contains non-JSON stdout",
                client.noise_lines[0],
                evidence={"lines": client.noise_lines[:5], "total_noise_lines": len(client.noise_lines)},
            )
        )

    # PROTO-013: error shape on any unmatched error messages
    for raw_message in client.unmatched_responses:
        _check_error_shape(raw_message, out)

    # PROTO-014: latency p95
    if client.latencies:
        values = [x[1] for x in client.latencies]
        p95 = statistics.quantiles(values, n=20)[-1] if len(values) >= 2 else values[0]
        if p95 > 2000:
            out.append(finding("PROTO-014", "low", "request p95 latency exceeds 2 seconds", f"p95={p95:.1f}ms"))

    # PROTO-015: server alive
    if not client.alive:
        out.append(finding("PROTO-015", "critical", "server exited during contract checks", "transport is no longer alive"))

    # RES-001 & RES-004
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


__all__ = [
    "ALL_CONTRACT_RULES",
    "check_call_result",
    "check_error_leakage",
    "check_resource_items",
    "check_resource_result",
    "check_tool",
    "check_tools",
    "finding",
    "is_safe_to_call",
    "protocol_findings",
    "schema_nesting_depth",
]
