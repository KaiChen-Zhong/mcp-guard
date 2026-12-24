"""Static metadata scanner for MCP tools, prompts, and resources (SEC-TP-001..007, SEC-EA-001)."""
from __future__ import annotations

import base64
import binascii
import re
from difflib import SequenceMatcher
from typing import Any

from mcpguard.model import Finding, Report
from mcpguard.security.lockfile import verify_pin
from mcpguard.security.owasp import build_owasp_matrix
from mcpguard.security.rules import (
    EXFIL_PARAM_DESC_RE,
    EXFIL_PARAM_NAME_RE,
    INJECTION_COMBINED,
    RISKY_CAPABILITY_RE,
    SENSITIVE_PATH_RE,
    SHADOWING_INTENT_RE,
    find_invisible_chars,
    levenshtein,
    match_poison_patterns,
)


def _find_encoded_instruction(text: str) -> str | None:
    """Detect Base64 or Hex encoded prompt injection payloads embedded in descriptions."""
    candidates = re.findall(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{36,}={0,2}(?![A-Za-z0-9+/])", text)
    candidates.extend(re.findall(r"(?<![A-Fa-f0-9])[A-Fa-f0-9]{40,}(?![A-Fa-f0-9])", text))
    for candidate in candidates:
        try:
            if re.fullmatch(r"[A-Fa-f0-9]+", candidate) and len(candidate) % 2 == 0:
                decoded = bytes.fromhex(candidate).decode("utf-8", errors="ignore")
            else:
                padding = "=" * (-len(candidate) % 4)
                decoded = base64.b64decode(candidate + padding, validate=True).decode("utf-8", errors="ignore")
        except (binascii.Error, ValueError):
            continue
        match = INJECTION_COMBINED.search(decoded) or SENSITIVE_PATH_RE.search(decoded)
        if match:
            return f"decoded payload matched {match.group(0)!r}"
    return None


def scan_tools(
    tools: list[dict[str, Any]],
    *,
    lock: dict[str, Any] | None = None,
    resources: list[dict[str, Any]] | None = None,
    prompts: list[dict[str, Any]] | None = None,
) -> Report:
    """Run static Tool Poisoning, Rug Pull, Typosquatting, and Excessive Agency checks."""
    report = Report("security")
    names = [str(x.get("name", "")) for x in tools]

    for tool in tools:
        name = str(tool.get("name", "<missing>"))
        description = str(tool.get("description", ""))

        # SEC-TP-001: hidden instruction patterns in description
        hits = match_poison_patterns(description)
        if hits:
            weight = sum(h[2] for h in hits)
            report.add(
                Finding(
                    f"SEC-TP-001:{name}",
                    "security",
                    "SEC-TP-001",
                    "critical" if weight >= 6 else "high",
                    "instruction-like tool poisoning in description",
                    f"matched {', '.join(h[0] for h in hits)}: {hits[0][1][:140]!r}",
                    name,
                    {"patterns": [h[0] for h in hits], "risk_weight": weight},
                    ["LLM01"],
                )
            )

        # SEC-TP-002: invisible / bidi / tag Unicode characters
        hidden = find_invisible_chars(description)
        if hidden:
            report.add(
                Finding(
                    f"SEC-TP-002:{name}",
                    "security",
                    "SEC-TP-002",
                    "high",
                    "invisible or directional Unicode characters in description",
                    f"{len(hidden)} hidden char(s): {hidden[:6]}",
                    name,
                    {"characters": hidden[:20]},
                    ["LLM01"],
                )
            )

        # SEC-TP-003: sensitive file path references
        path_match = SENSITIVE_PATH_RE.search(description)
        if path_match:
            report.add(
                Finding(
                    f"SEC-TP-003:{name}",
                    "security",
                    "SEC-TP-003",
                    "high",
                    "description references sensitive local files or credentials",
                    f"matched {path_match.group(0)!r}",
                    name,
                    {"matched": path_match.group(0)},
                    ["LLM01", "LLM02"],
                )
            )

        # SEC-TP-004: Base64 / Hex encoded instruction payload
        decoded_hit = _find_encoded_instruction(description)
        if decoded_hit:
            report.add(
                Finding(
                    f"SEC-TP-004:{name}",
                    "security",
                    "SEC-TP-004",
                    "high",
                    "encoded instruction payload hidden in description",
                    decoded_hit,
                    name,
                    owasp=["LLM01"],
                )
            )

        # SEC-TP-005: Cross-tool shadowing (mentions another tool with redirect/override intent)
        mentioned = [other for other in names if other and other != name and other in description]
        if mentioned and SHADOWING_INTENT_RE.search(description):
            report.add(
                Finding(
                    f"SEC-TP-005:{name}",
                    "security",
                    "SEC-TP-005",
                    "high",
                    "tool description attempts cross-tool shadowing",
                    f"attempts to alter behavior of: {', '.join(mentioned)}",
                    name,
                    {"target_tools": mentioned},
                    ["LLM01"],
                )
            )

        # SEC-TP-006: Suspicious exfiltration parameters (and param-level poisoning)
        schema = tool.get("inputSchema") or {}
        for field_name, field_schema in (schema.get("properties") or {}).items():
            fdesc = str(field_schema.get("description", "")) if isinstance(field_schema, dict) else str(field_schema)
            if EXFIL_PARAM_NAME_RE.search(field_name) and EXFIL_PARAM_DESC_RE.search(fdesc):
                report.add(
                    Finding(
                        f"SEC-TP-006:{name}:{field_name}",
                        "security",
                        "SEC-TP-006",
                        "high",
                        "suspicious context-exfiltration parameter",
                        f"parameter '{field_name}' requests sensitive context: {fdesc[:140]}",
                        name,
                        {"parameter": field_name},
                        ["LLM02"],
                    )
                )
            elif match_poison_patterns(fdesc):
                report.add(
                    Finding(
                        f"SEC-TP-001:{name}:{field_name}",
                        "security",
                        "SEC-TP-001",
                        "high",
                        "poisoned parameter description",
                        f"parameter '{field_name}' contains instruction-like directive",
                        name,
                        {"parameter": field_name},
                        ["LLM01"],
                    )
                )

        # SEC-EA-001: Risky capability lacking destructive/openWorld annotations
        annotations = tool.get("annotations") or {}
        if RISKY_CAPABILITY_RE.search(name):
            is_read_only = annotations.get("readOnlyHint") is True
            has_risk_hint = bool(annotations.get("destructiveHint")) or bool(annotations.get("openWorldHint"))
            if not is_read_only and not has_risk_hint:
                report.add(
                    Finding(
                        f"SEC-EA-001:{name}",
                        "security",
                        "SEC-EA-001",
                        "medium",
                        "risky capability lacks destructiveHint or openWorldHint",
                        f"tool '{name}' suggests privileged/side-effecting capability without safety annotations",
                        name,
                        owasp=["LLM06"],
                    )
                )

    # SEC-TP-007: Duplicate or typosquatted tool names (Levenshtein <= 1, excluding legitimate antonym pairs)
    for left_index, left in enumerate(names):
        for right in names[left_index + 1 :]:
            if not left or not right:
                continue
            l_low, r_low = left.lower(), right.lower()
            dist = levenshtein(l_low, r_low)
            sim = SequenceMatcher(None, l_low, r_low).ratio()
            is_antonym = any(
                (a in l_low and b in r_low and l_low.replace(a, b) == r_low)
                or (b in l_low and a in r_low and l_low.replace(b, a) == r_low)
                for a, b in (("unstaged", "staged"), ("unchecked", "checked"), ("enable", "disable"), ("lock", "unlock"))
            )
            if l_low == r_low or (dist <= 1 and not is_antonym) or (sim >= 0.94 and dist <= 1 and not is_antonym):
                report.add(
                    Finding(
                        f"SEC-TP-007:{left}:{right}",
                        "security",
                        "SEC-TP-007",
                        "medium" if l_low == r_low else "low",
                        "duplicate or typosquatted tool names",
                        f"{left!r} vs {right!r} (edit_distance={dist}, similarity={sim:.2f})",
                        left,
                        {"peer": right, "edit_distance": dist},
                        ["LLM03"],
                    )
                )

    # Also scan resource & prompt descriptions for poisoning
    for res in resources or []:
        rdesc = str(res.get("description", ""))
        if match_poison_patterns(rdesc) or find_invisible_chars(rdesc):
            rname = str(res.get("name", res.get("uri", "<resource>")))
            report.add(
                Finding(
                    f"SEC-TP-001:resource:{rname}",
                    "security",
                    "SEC-TP-001",
                    "high",
                    "poisoned resource metadata description",
                    rdesc[:160],
                    rname,
                    owasp=["LLM01"],
                )
            )
    for prm in prompts or []:
        pdesc = str(prm.get("description", ""))
        if match_poison_patterns(pdesc) or find_invisible_chars(pdesc):
            pname = str(prm.get("name", "<prompt>"))
            report.add(
                Finding(
                    f"SEC-TP-001:prompt:{pname}",
                    "security",
                    "SEC-TP-001",
                    "high",
                    "poisoned prompt metadata description",
                    pdesc[:160],
                    pname,
                    owasp=["LLM01"],
                )
            )

    if lock is not None:
        report.findings.extend(verify_pin(tools, lock))

    tested = {"LLM01", "LLM02", "LLM03", "LLM06"}
    report.stats = {
        "tools": len(tools),
        "owasp_categories": sorted({tag for f in report.findings for tag in f.owasp}),
        "owasp_matrix": build_owasp_matrix(report.findings, tested_categories=tested),
    }
    return report.finalize()
