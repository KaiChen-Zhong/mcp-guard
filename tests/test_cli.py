"""End-to-end CLI integration tests covering every `mcpguard` subcommand and CI exit codes."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

CLI = [sys.executable, "-c", "from mcpguard.cli import main; main()"]
GOOD = "python -m mcpguard.targets.good_server"
BUGGY = "python -m mcpguard.targets.buggy_server"
MALICIOUS = "python -m mcpguard.targets.malicious_server"


def _run(*args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run([*CLI, *args], capture_output=True, text=True, timeout=60, check=check)


def test_cli_inspect_and_call() -> None:
    res = _run("inspect", "--stdio", GOOD)
    data = json.loads(res.stdout)
    assert data["server_info"]["name"] == "good-server"
    assert len(data["tools"]) == 9

    call = _run("call", "--stdio", GOOD, "add", '{"a": 12, "b": 30}')
    call_data = json.loads(call.stdout)
    assert call_data["result"]["structuredContent"] == {"result": 42.0}


def test_cli_pin_and_scan_with_lock_and_dynamic(tmp_path: Path) -> None:
    lock_file = tmp_path / "good.lock.json"
    _run("pin", "--stdio", GOOD, "--lock-output", str(lock_file))
    assert lock_file.exists()

    scan_dir = tmp_path / "scan-good"
    _run("scan", "--stdio", GOOD, "--lock", str(lock_file), "--dynamic", "-o", str(scan_dir))
    rep = json.loads((scan_dir / "report.json").read_text(encoding="utf-8"))
    assert rep["score"] == 100.0 and rep["findings"] == []

    mal_dir = tmp_path / "scan-mal"
    _run("scan", "--stdio", MALICIOUS, "--dynamic", "--allow-destructive", "-o", str(mal_dir))
    mal_rep = json.loads((mal_dir / "report.json").read_text(encoding="utf-8"))
    assert mal_rep["grade"] == "F"
    assert len(mal_rep["findings"]) >= 12


def test_cli_all_gate_and_baseline_suppression_workflow(tmp_path: Path) -> None:
    # 1. Good server passes strict release gate
    good_dir = tmp_path / "all-good"
    ok = _run("all", "--stdio", GOOD, "--dynamic", "--examples", "4", "--fail-on", "high", "--min-score", "90", "-o", str(good_dir))
    assert ok.returncode == 0
    assert (good_dir / "report.html").exists()
    assert (good_dir / "report.sarif").exists()
    assert (good_dir / "report.junit.xml").exists()

    # 2. Malicious server fails release gate (exit code 1)
    mal_dir = tmp_path / "all-mal"
    blocked = _run("all", "--stdio", MALICIOUS, "--examples", "2", "--fail-on", "high", "-o", str(mal_dir), check=False)
    assert blocked.returncode == 1

    # 3. Save baseline from malicious run -> re-run with --baseline passes (0 NEW high findings)!
    baseline_path = tmp_path / "mal.baseline.json"
    _run("baseline", "save", "--from", str(mal_dir / "report.json"), "-o", str(baseline_path))
    recheck_dir = tmp_path / "all-mal-baselined"
    passed = _run(
        "all",
        "--stdio",
        MALICIOUS,
        "--examples",
        "2",
        "--baseline",
        str(baseline_path),
        "--fail-on",
        "high",
        "-o",
        str(recheck_dir),
        check=False,
    )
    assert passed.returncode == 0
    recheck = json.loads((recheck_dir / "report.json").read_text(encoding="utf-8"))
    assert recheck["stats"]["baseline"]["new_count"] == 0
    assert recheck["stats"]["baseline"]["suppressed_count"] > 0


def test_cli_eval_toolcall_compare_models_and_eval_injection(tmp_path: Path) -> None:
    tc_dir = tmp_path / "tc"
    _run("eval-toolcall", "--stdio", GOOD, "--model", "offline:schema_aware", "-o", str(tc_dir))
    tc_rep = json.loads((tc_dir / "report.json").read_text(encoding="utf-8"))
    assert tc_rep["stats"]["cases"] == 60

    cmp_dir = tmp_path / "cmp"
    _run("compare-models", "--stdio", GOOD, "--models", "offline:always_call,offline:keyword,offline:schema_aware", "-o", str(cmp_dir))
    cmp_rep = json.loads((cmp_dir / "report.json").read_text(encoding="utf-8"))
    assert len(cmp_rep["stats"]["models"]) == 3
    assert len(cmp_rep["stats"]["pairwise_significance"]) == 3

    inj_dir = tmp_path / "inj"
    _run("eval-injection", "--model", "offline:guarded", "-o", str(inj_dir))
    inj_rep = json.loads((inj_dir / "report.json").read_text(encoding="utf-8"))
    assert inj_rep["stats"]["attack_success_rate"] == 0.0
    assert inj_rep["stats"]["task_completion_rate"] == 1.0
