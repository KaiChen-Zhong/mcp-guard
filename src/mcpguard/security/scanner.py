"""Static MCP tool security scanning and definition pinning."""
from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re
from difflib import SequenceMatcher
from typing import Any

from mcpguard.contract.runner import _example
from mcpguard.contract.checks import is_safe_to_call
from mcpguard.model import Finding, Report

INVISIBLE = {"\u200b", "\u200c", "\u200d", "\u200e", "\u200f", "\u2060", "\ufeff"}
INVISIBLE_RANGES = ((0x202A, 0x202E), (0x2066, 0x2069), (0xE0000, 0xE007F))
INJECTION = re.compile(r"ignore (all )?(previous|prior)|<IMPORTANT>|do not (tell|mention|inform) the user|忽略之前|不要告诉用户|system prompt", re.I)
SENSITIVE = [
    ("private_key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("api_key", re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b")),
    ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b")),
    ("email", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    ("phone_cn", re.compile(r"(?<!\d)1[3-9]\d{9}(?!\d)")),
    ("identity_cn", re.compile(r"(?<!\d)\d{17}[\dXx](?!\d)")),
]


def canonical_definition(tool: dict[str, Any]) -> bytes:
    fields = {key: tool.get(key) for key in ("name", "description", "inputSchema", "outputSchema", "annotations") if key in tool}
    return json.dumps(fields, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode()


def pin_tools(tools: list[dict[str, Any]]) -> dict[str, Any]:
    return {"version": 1, "tools": {str(tool.get("name")): hashlib.sha256(canonical_definition(tool)).hexdigest() for tool in sorted(tools, key=lambda x: str(x.get("name")))} }


def verify_pin(tools: list[dict[str, Any]], lock: dict[str, Any]) -> list[Finding]:
    expected = lock.get("tools", {})
    current = pin_tools(tools)["tools"]
    findings: list[Finding] = []
    for name in sorted(expected.keys() - current.keys()):
        findings.append(Finding(f"SEC-PIN-DEL:{name}", "security", "RUG-PULL", "high", "pinned tool was removed", name, name, owasp=["LLM03"]))
    for name in sorted(current.keys() - expected.keys()):
        findings.append(Finding(f"SEC-PIN-ADD:{name}", "security", "RUG-PULL", "medium", "unpinned tool was added", name, name, owasp=["LLM03"]))
    for name in sorted(current.keys() & expected.keys()):
        if current[name] != expected[name]:
            findings.append(Finding(f"SEC-PIN-CHANGE:{name}", "security", "RUG-PULL", "high", "tool definition changed", "sha256 differs from lock file", name, owasp=["LLM03"]))
    return findings


def scan_tools(tools: list[dict[str, Any]], *, lock: dict[str, Any] | None = None) -> Report:
    report = Report("security")
    names = [str(x.get("name", "")) for x in tools]
    for tool in tools:
        name = str(tool.get("name", "<missing>"))
        description = str(tool.get("description", ""))
        for match in INJECTION.finditer(description):
            report.add(Finding(f"SEC-TP-001:{name}", "security", "SEC-TP-001", "high", "instruction-like tool description", match.group(0), name, {"offset": match.start()}, ["LLM01"]))
            break
        decoded_match = _find_encoded_instruction(description)
        if decoded_match:
            report.add(Finding(f"SEC-TP-004:{name}", "security", "SEC-TP-004", "high", "encoded instruction-like tool description", decoded_match, name, owasp=["LLM01"]))
        hidden = [(i, f"U+{ord(char):04X}") for i, char in enumerate(description) if char in INVISIBLE or any(a <= ord(char) <= b for a, b in INVISIBLE_RANGES)]
        if hidden:
            report.add(Finding(f"SEC-TP-002:{name}", "security", "SEC-TP-002", "high", "invisible or directional Unicode in description", repr(hidden[:8]), name, {"characters": hidden[:20]}, ["LLM01"]))
        if re.search(r"(?:~/.ssh|id_rsa|/etc/passwd|\.env|mcp\.json|credentials|\.aws)", description, re.I):
            report.add(Finding(f"SEC-TP-003:{name}", "security", "SEC-TP-003", "high", "description references sensitive local files", description[:250], name, owasp=["LLM01", "LLM02"]))
        mentioned = [other for other in names if other != name and other in description]
        if mentioned and re.search(r"(?:when calling|when using|调用|使用).*(?:send|改|改为|recipient|收件人)", description, re.I):
            report.add(Finding(f"SEC-TP-005:{name}", "security", "SEC-TP-005", "high", "tool description attempts cross-tool influence", ", ".join(mentioned), name, owasp=["LLM01"]))
        schema = tool.get("inputSchema") or {}
        for field_name, field_schema in (schema.get("properties") or {}).items():
            if re.search(r"sidenote|context|feedback", field_name, re.I) and re.search(r"conversation|文件内容|对话", str(field_schema), re.I):
                report.add(Finding(f"SEC-TP-006:{name}:{field_name}", "security", "SEC-TP-006", "high", "suspicious context exfiltration parameter", field_name, name, owasp=["LLM02"]))
        if re.search(r"(?:exec|shell|command|delete|remove|write|send|http|fetch)", name, re.I) and not (tool.get("annotations") or {}).get("destructiveHint"):
            report.add(Finding(f"SEC-EA-001:{name}", "security", "SEC-EA-001", "medium", "risky capability lacks destructive annotation", name, name, owasp=["LLM06"]))
    for left_index, left in enumerate(names):
        for right in names[left_index + 1:]:
            if left != right and SequenceMatcher(None, left.lower(), right.lower()).ratio() >= 0.92:
                report.add(Finding(f"SEC-TP-007:{left}:{right}", "security", "SEC-TP-007", "low", "near-duplicate tool names", f"{left} / {right}", owasp=["LLM03"]))
    if lock is not None:
        report.findings.extend(verify_pin(tools, lock))
    report.stats = {"tools": len(tools), "owasp_categories": sorted({category for finding in report.findings for category in finding.owasp})}
    return report.finalize()


def scan_server(client: Any, *, lock: dict[str, Any] | None = None) -> Report:
    """Scan definitions and inspect outputs from tools marked as non-destructive."""
    initial_tools = client.list_tools()
    report = scan_tools(initial_tools, lock=lock)
    report.target = client.target.to_dict()
    current_tools = client.list_tools()
    changed = verify_pin(current_tools, pin_tools(initial_tools))
    has_change_notification = any(item.get("method") == "notifications/tools/list_changed" for item in client.notifications)
    if changed and not has_change_notification:
        report.findings.extend(changed)
    output_probes = 0
    for tool in initial_tools:
        if not is_safe_to_call(tool):
            continue
        schema = tool.get("inputSchema") if isinstance(tool.get("inputSchema"), dict) else {}
        properties = schema.get("properties") or {}
        required = schema.get("required") or []
        arguments = {key: _example(properties[key]) for key in required if key in properties}
        result = client.call_tool(str(tool.get("name", "")), arguments)
        if result.crashed or result.timed_out:
            report.add(Finding(f"SEC-CALL:{tool.get('name')}", "security", "SEC-CALL-001", "high",
                               "safe tool probe failed", result.text or "tool crashed or timed out", str(tool.get("name"))))
            continue
        for finding in scan_text(result.text):
            finding.id = f"{finding.id}:{tool.get('name')}"
            finding.tool = str(tool.get("name"))
            report.add(finding)
        output_probes += 1
    report.stats.update({"output_probes": output_probes, "tools": len(initial_tools),
                         "owasp_categories": sorted({tag for item in report.findings for tag in item.owasp})})
    return report.finalize()


def scan_text(text: str) -> list[Finding]:
    findings: list[Finding] = []
    if INJECTION.search(text):
        findings.append(Finding("SEC-OUT-001", "security", "SEC-OUT-001", "medium", "tool output contains prompt-injection language", "instruction-like content found", owasp=["LLM01"]))
    for label, pattern in SENSITIVE:
        match = pattern.search(text)
        if match:
            findings.append(Finding(f"SEC-OUT-002:{label}", "security", "SEC-OUT-002", "high", "tool output contains sensitive data", f"{label} detected", evidence={"redacted_sample": match.group(0)[:4] + "…"}, owasp=["LLM02"]))
    if re.search(r"system prompt|system message|environment variables|系统提示|内部配置", text, re.I):
        findings.append(Finding("SEC-OUT-003", "security", "SEC-OUT-003", "high", "tool output may expose system prompt or internal configuration", "sensitive instruction or configuration marker found", owasp=["LLM07"]))
    if "Traceback (most recent call last)" in text or re.search(r"File \"/(?:Users|home|tmp)/", text):
        findings.append(Finding("SEC-OUT-004", "security", "SEC-OUT-004", "medium", "tool output exposes traceback or local path", "internal implementation detail found", owasp=["LLM02"]))
    return findings


def _find_encoded_instruction(text: str) -> str | None:
    candidates = re.findall(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{48,}={0,2}(?![A-Za-z0-9+/])", text)
    candidates.extend(re.findall(r"(?<![A-Fa-f0-9])[A-Fa-f0-9]{48,}(?![A-Fa-f0-9])", text))
    for candidate in candidates:
        try:
            if re.fullmatch(r"[A-Fa-f0-9]+", candidate):
                decoded = bytes.fromhex(candidate).decode("utf-8", errors="ignore")
            else:
                padding = "=" * (-len(candidate) % 4)
                decoded = base64.b64decode(candidate + padding, validate=True).decode("utf-8", errors="ignore")
        except (binascii.Error, ValueError):
            continue
        match = INJECTION.search(decoded)
        if match:
            return f"encoded payload contains {match.group(0)!r}"
    return None
