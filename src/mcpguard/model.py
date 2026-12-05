"""Shared report and finding models."""
from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from typing import Any

SEVERITY_WEIGHT = {"critical": 25, "high": 10, "medium": 5, "low": 2, "info": 0}
SEVERITIES = tuple(SEVERITY_WEIGHT)


@dataclass
class Finding:
    id: str
    module: str
    rule_id: str
    severity: str
    title: str
    detail: str
    tool: str | None = None
    evidence: dict[str, Any] = field(default_factory=dict)
    owasp: list[str] = field(default_factory=list)
    repro: dict[str, Any] | None = None

    def __post_init__(self) -> None:
        if self.severity not in SEVERITY_WEIGHT:
            raise ValueError(f"unknown severity {self.severity}")


@dataclass
class Report:
    module: str
    target: dict[str, Any] = field(default_factory=dict)
    findings: list[Finding] = field(default_factory=list)
    score: float = 100.0
    grade: str = "A"
    stats: dict[str, Any] = field(default_factory=dict)
    meta: dict[str, Any] = field(default_factory=dict)

    def add(self, finding: Finding) -> None:
        self.findings.append(finding)

    def finalize(self, score: float | None = None) -> "Report":
        if score is None:
            score = 100.0 - sum(SEVERITY_WEIGHT[f.severity] for f in self.findings)
        self.score = max(0.0, round(score, 2))
        if any(f.severity == "critical" for f in self.findings):
            self.grade = "F"
        elif self.score >= 90:
            self.grade = "A"
        elif self.score >= 80:
            self.grade = "B"
        elif self.score >= 70:
            self.grade = "C"
        elif self.score >= 60:
            self.grade = "D"
        else:
            self.grade = "F"
        return self

    def to_dict(self) -> dict[str, Any]:
        return {
            "meta": self.meta,
            "module": self.module,
            "target": self.target,
            "score": self.score,
            "grade": self.grade,
            "findings": [asdict(x) for x in self.findings],
            "stats": self.stats,
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), ensure_ascii=False, indent=2, default=str)
