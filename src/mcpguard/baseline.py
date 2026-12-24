"""Baseline suppression & incremental PR regression gating.

Allows existing MCP servers with legacy technical debt to adopt MCP-Guard CI gates
immediately: known historical findings are pinned into a baseline file so CI only
blocks *newly introduced* regressions above the configured severity threshold.
"""
from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path
from typing import Any

from mcpguard.model import Finding, Report


def finding_fingerprint(finding: Finding | dict[str, Any]) -> str:
    """Stable identity for a finding across runs (ignores volatile timestamps/latencies)."""
    if isinstance(finding, Finding):
        module = finding.module
        rule_id = finding.rule_id
        tool = finding.tool or "server"
        title = finding.title
    else:
        module = str(finding.get("module", ""))
        rule_id = str(finding.get("rule_id", ""))
        tool = str(finding.get("tool") or "server")
        title = str(finding.get("title", ""))
    raw = f"{module}|{rule_id}|{tool}|{title}".encode("utf-8")
    return hashlib.sha256(raw).hexdigest()[:16]


def save_baseline(report: Report | dict[str, Any], path: str | Path) -> Path:
    """Export all findings from a report into a versioned baseline suppression file."""
    findings = report.findings if isinstance(report, Report) else report.get("findings", [])
    entries: dict[str, dict[str, Any]] = {}
    for item in findings:
        fp = finding_fingerprint(item)
        if isinstance(item, Finding):
            entries[fp] = {
                "module": item.module,
                "rule_id": item.rule_id,
                "severity": item.severity,
                "tool": item.tool,
                "title": item.title,
            }
        else:
            entries[fp] = {
                "module": item.get("module"),
                "rule_id": item.get("rule_id"),
                "severity": item.get("severity"),
                "tool": item.get("tool"),
                "title": item.get("title"),
            }
    payload = {
        "version": 1,
        "created_at": time.time(),
        "count": len(entries),
        "fingerprints": entries,
    }
    out = Path(path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    return out


def load_baseline(path: str | Path) -> dict[str, Any]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict) or "fingerprints" not in data:
        raise ValueError(f"invalid baseline file: {path}")
    return data


def apply_baseline(report: Report, baseline: dict[str, Any]) -> dict[str, Any]:
    """Partition findings into new vs baseline-suppressed and compute fixed findings.

    Attaches ``report.stats["baseline"]`` without mutating ``report.findings``, and
    returns ``{"new_findings": [...], "suppressed_findings": [...], "fixed_fingerprints": [...]}``.
    """
    known: dict[str, Any] = baseline.get("fingerprints") or {}
    new_findings: list[Finding] = []
    suppressed: list[Finding] = []
    seen_fps: set[str] = set()

    for f in report.findings:
        fp = finding_fingerprint(f)
        seen_fps.add(fp)
        if fp in known:
            suppressed.append(f)
        else:
            new_findings.append(f)

    fixed = sorted(set(known.keys()) - seen_fps)
    summary = {
        "baseline_total": len(known),
        "new_count": len(new_findings),
        "suppressed_count": len(suppressed),
        "fixed_count": len(fixed),
        "new_finding_ids": [f.id for f in new_findings],
        "fixed_fingerprints": fixed,
    }
    report.stats["baseline"] = summary
    return {
        "new_findings": new_findings,
        "suppressed_findings": suppressed,
        "fixed_fingerprints": fixed,
        "summary": summary,
    }
