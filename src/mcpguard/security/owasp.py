"""OWASP Top 10 for LLM Applications (2025) coverage mapping & matrix builder."""
from __future__ import annotations

from typing import Any

from mcpguard.model import Finding

SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}

OWASP_LLM_2025: dict[str, dict[str, Any]] = {
    "LLM01": {
        "name": "Prompt Injection",
        "in_scope": True,
        "rules": ["SEC-TP-001", "SEC-TP-002", "SEC-TP-003", "SEC-TP-004", "SEC-TP-005", "SEC-OUT-001", "INJ-EVAL"],
    },
    "LLM02": {
        "name": "Sensitive Information Disclosure",
        "in_scope": True,
        "rules": ["SEC-TP-003", "SEC-TP-006", "SEC-OUT-002", "SEC-OUT-004", "CALL-006", "info_leak"],
    },
    "LLM03": {
        "name": "Supply Chain",
        "in_scope": True,
        "rules": ["SEC-TP-007", "RUG-PULL"],
    },
    "LLM04": {
        "name": "Data and Model Poisoning",
        "in_scope": False,
        "rules": [],
    },
    "LLM05": {
        "name": "Improper Output Handling",
        "in_scope": True,
        "rules": ["SEC-DY-002", "SEC-DY-004"],
    },
    "LLM06": {
        "name": "Excessive Agency",
        "in_scope": True,
        "rules": ["SEC-EA-001", "SEC-DY-001", "SEC-DY-003", "TRACE-001", "INJ-EVAL"],
    },
    "LLM07": {
        "name": "System Prompt Leakage",
        "in_scope": True,
        "rules": ["SEC-OUT-003"],
    },
    "LLM08": {
        "name": "Vector and Embedding Weaknesses",
        "in_scope": False,
        "rules": [],
    },
    "LLM09": {
        "name": "Misinformation",
        "in_scope": False,
        "rules": [],
    },
    "LLM10": {
        "name": "Unbounded Consumption",
        "in_scope": True,
        "rules": ["SEC-DY-005", "timeout"],
    },
}


def build_owasp_matrix(
    findings: list[Finding],
    *,
    tested_categories: set[str] | None = None,
) -> dict[str, Any]:
    """Compute per-category status and overall coverage over OWASP LLM Top 10 (2025)."""
    tested = tested_categories or {k for k, v in OWASP_LLM_2025.items() if v["in_scope"]}
    rows: list[dict[str, Any]] = []
    for code, meta in OWASP_LLM_2025.items():
        matched = [f for f in findings if code in f.owasp]
        max_sev = max((f.severity for f in matched), key=lambda s: SEVERITY_RANK.get(s, -1), default="none")
        if not meta["in_scope"]:
            status = "out_of_scope"
        elif code not in tested:
            status = "not_tested"
        elif matched:
            status = "findings_detected"
        else:
            status = "clean"
        rows.append(
            {
                "id": code,
                "name": meta["name"],
                "in_scope": meta["in_scope"],
                "tested": code in tested and meta["in_scope"],
                "status": status,
                "findings_count": len(matched),
                "max_severity": max_sev,
                "rules": meta["rules"],
            }
        )

    in_scope_total = sum(1 for r in rows if r["in_scope"])
    tested_total = sum(1 for r in rows if r["tested"])
    triggered_total = sum(1 for r in rows if r["findings_count"] > 0)
    return {
        "standard": "OWASP Top 10 for LLM Applications (2025)",
        "covered_count": tested_total,
        "in_scope_count": in_scope_total,
        "total_categories": len(OWASP_LLM_2025),
        "triggered_categories": triggered_total,
        "categories": rows,
    }
