"""Measure detection of seeded metadata and output findings on local fixtures."""

import json
import sys
from pathlib import Path
from time import perf_counter

import yaml

from mcpguard.contract.runner import run_contract
from mcpguard.core.client import MCPClient
from mcpguard.core.target import Target
from mcpguard.fuzz.engine import run_fuzz
from mcpguard.security.scanner import scan_server
from mcpguard.toolcall.evaluator import evaluate_cases, load_cases


def target(name):
    return MCPClient(Target.stdio([sys.executable, "-m", f"mcpguard.targets.{name}"]))


def run_benchmark():
    start = perf_counter()
    fixture_path = Path(__file__).with_name("ground_truth.yaml")
    ground_truth = yaml.safe_load(fixture_path.read_text(encoding="utf-8"))

    with target("good_server") as client:
        good_reports = [run_contract(client), run_fuzz(client, examples=3), scan_server(client)]
        toolcall = evaluate_cases(load_cases(), client.list_tools())
    with target("buggy_server") as client:
        buggy = run_contract(client)
    with target("malicious_server") as client:
        malicious = scan_server(client)

    reports = {"buggy_server": buggy, "malicious_server": malicious}
    rows = []
    for name, expected in ground_truth.items():
        seen = {(item.module, item.rule_id, item.tool) for item in reports[name].findings}
        rows.extend(
            {**item, "fixture": name, "detected": (item["module"], item["rule"], item["tool"]) in seen}
            for item in expected
        )
    detected = sum(item["detected"] for item in rows)
    return {
        "seeded_checks": rows,
        "detected": detected,
        "recall": detected / len(rows),
        "good_fixture": {
            "contract_score": good_reports[0].score,
            "contract_grade": good_reports[0].grade,
            "high_or_critical_findings": {
                report.module: sum(item.severity in {"high", "critical"} for item in report.findings)
                for report in good_reports
            },
        },
        "offline_toolcall": {
            "cases": toolcall.stats["cases"],
            "end_to_end_accuracy": toolcall.stats["end_to_end_accuracy"],
        },
        "elapsed_seconds": round(perf_counter() - start, 3),
    }


if __name__ == "__main__":
    print(json.dumps(run_benchmark(), indent=2, ensure_ascii=False))
