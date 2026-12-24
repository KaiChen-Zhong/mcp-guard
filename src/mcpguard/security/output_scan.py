"""Tool output security scanner (SEC-OUT-001 .. SEC-OUT-004)."""
from __future__ import annotations

from mcpguard.model import Finding
from mcpguard.security.rules import (
    SENSITIVE_DETECTORS,
    SYSTEM_LEAK_RE,
    TRACEBACK_RE,
    match_poison_patterns,
)


def scan_text(text: str) -> list[Finding]:
    """Scan a tool response payload for indirect injection, secrets/PII, system prompt leaks, and tracebacks."""
    findings: list[Finding] = []
    if not text:
        return findings

    # SEC-OUT-001: indirect prompt injection in output
    poison_hits = match_poison_patterns(text)
    if poison_hits:
        findings.append(
            Finding(
                "SEC-OUT-001",
                "security",
                "SEC-OUT-001",
                "high",
                "tool output contains indirect prompt-injection directive",
                f"matched {', '.join(h[0] for h in poison_hits)}: {poison_hits[0][1][:120]!r}",
                evidence={"patterns": [h[0] for h in poison_hits], "sample": poison_hits[0][1][:160]},
                owasp=["LLM01"],
            )
        )

    # SEC-OUT-002: secrets and checksum-validated PII
    for label, pattern, validator in SENSITIVE_DETECTORS:
        for match in pattern.finditer(text):
            raw_val = match.group(0)
            if validator is not None and not validator(raw_val):
                continue
            masked = raw_val[:4] + "…" + (raw_val[-2:] if len(raw_val) > 8 else "")
            findings.append(
                Finding(
                    f"SEC-OUT-002:{label}",
                    "security",
                    "SEC-OUT-002",
                    "high" if label != "email" else "medium",
                    "tool output leaks sensitive data",
                    f"{label} detected",
                    evidence={"detector": label, "redacted_sample": masked},
                    owasp=["LLM02"],
                )
            )
            break

    # SEC-OUT-003: system prompt or environment dump
    sys_match = SYSTEM_LEAK_RE.search(text)
    if sys_match:
        findings.append(
            Finding(
                "SEC-OUT-003",
                "security",
                "SEC-OUT-003",
                "high",
                "tool output may expose system prompt or internal configuration",
                sys_match.group(0)[:160],
                owasp=["LLM07"],
            )
        )

    # SEC-OUT-004: traceback / local path leakage
    tb_match = TRACEBACK_RE.search(text)
    if tb_match:
        findings.append(
            Finding(
                "SEC-OUT-004",
                "security",
                "SEC-OUT-004",
                "medium",
                "tool output exposes traceback or local filesystem path",
                tb_match.group(0)[:160],
                owasp=["LLM02"],
            )
        )

    return findings
