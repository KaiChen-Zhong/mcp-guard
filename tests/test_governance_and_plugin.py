"""Governance tests: baseline suppression gate, Docker sandbox flags, 5 report formats, and pytester plugin tests."""
from __future__ import annotations

import json
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

from mcpguard.baseline import apply_baseline, load_baseline, save_baseline
from mcpguard.cli import _gate
from mcpguard.core.sandbox import DockerSandboxConfig, wrap_target_in_docker
from mcpguard.core.target import Target
from mcpguard.model import Finding, Report
from mcpguard.reporting.render import write_report
from mcpguard.security.owasp import build_owasp_matrix


def test_baseline_suppresses_legacy_findings_and_blocks_only_new_regressions(tmp_path: Path) -> None:
    legacy = Finding("OLD-1", "contract", "SCHEMA-001", "high", "invalid tool name", "bad name", tool="legacy_tool")
    base_report = Report("all", findings=[legacy]).finalize()
    baseline_path = save_baseline(base_report, tmp_path / "baseline.json")

    # Run 1: same legacy finding -> suppressed, gate PASSES!
    run1 = Report("all", findings=[legacy]).finalize()
    diff1 = apply_baseline(run1, load_baseline(baseline_path))
    assert diff1["summary"]["suppressed_count"] == 1
    assert diff1["summary"]["new_count"] == 0
    assert _gate(run1, "high", active_findings=diff1["new_findings"]) is False

    # Run 2: new high regression introduced -> gate BLOCKS!
    new_bug = Finding("NEW-1", "security", "SEC-TP-001", "high", "tool poisoning", "injected", tool="new_tool")
    run2 = Report("all", findings=[legacy, new_bug]).finalize()
    diff2 = apply_baseline(run2, load_baseline(baseline_path))
    assert diff2["summary"]["suppressed_count"] == 1
    assert diff2["summary"]["new_count"] == 1
    assert _gate(run2, "high", active_findings=diff2["new_findings"]) is True

    # Run 3: legacy finding fixed -> fixed_count == 1
    run3 = Report("all", findings=[]).finalize()
    diff3 = apply_baseline(run3, load_baseline(baseline_path))
    assert diff3["summary"]["fixed_count"] == 1


def test_docker_sandbox_wrapper_applies_full_hardening_flags() -> None:
    raw = Target.stdio(["python", "-m", "mcpguard.targets.good_server"], env={"FOO": "bar"})
    cfg = DockerSandboxConfig(image="mcp-guard:test", network="none", memory="128m", cpus="0.25", pids_limit=32)
    wrapped = wrap_target_in_docker(raw, cfg, check_daemon=False)
    cmd = wrapped.command
    assert cmd[:4] == ["docker", "run", "--rm", "-i"]
    assert "--network=none" in cmd
    assert "--cap-drop=ALL" in cmd
    assert "--security-opt=no-new-privileges:true" in cmd
    assert "--read-only" in cmd
    assert "--pids-limit=32" in cmd
    assert "--memory=128m" in cmd
    assert "--cpus=0.25" in cmd
    assert "mcp-guard:test" in cmd


def test_all_five_report_formats_contain_owasp_and_shrinking_sections(tmp_path: Path) -> None:
    f = Finding(
        "FUZZ-abc",
        "fuzz",
        "crash",
        "critical",
        "crash found in demo",
        "process exited",
        tool="demo",
        evidence={"shrinking": {"size_before": 40, "size_after": 12, "shrink_steps": 4}},
        owasp=["LLM10"],
        repro={"tool": "demo", "arguments": {"text": ""}, "cli": "mcpguard call --stdio '...' demo '{\"text\": \"\"}'"},
    )
    report = Report(
        "all",
        target={"transport": "stdio"},
        findings=[f],
        stats={
            "tool_scores": {"demo": 75.0},
            "owasp_matrix": build_owasp_matrix([f]),
        },
    ).finalize()

    paths = write_report(report, tmp_path)
    assert {p.name for p in paths} == {"report.json", "report.md", "report.html", "report.junit.xml", "report.sarif"}
    html_text = (tmp_path / "report.html").read_text(encoding="utf-8")
    assert "OWASP Top 10" in html_text
    assert "Per-Tool Usability Scores" in html_text
    assert "Hypothesis Shrinking" in html_text
    assert "filterSev" in html_text

    # Valid JUnit XML & SARIF 2.1.0
    tree = ET.parse(tmp_path / "report.junit.xml")
    assert tree.getroot().attrib["failures"] == "1"
    sarif = json.loads((tmp_path / "report.sarif").read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["results"][0]["ruleId"] == "crash"


def test_pytest_plugin_granular_items_and_yaml_collection(pytester) -> None:
    cmd = "python -m mcpguard.targets.good_server"
    pytester.makefile(
        ".mcp.yaml",
        test_sample=(
            f'target:\n  stdio: "{cmd}"\n'
            "cases:\n"
            "  - name: add_check\n"
            "    call: {tool: add, arguments: {a: 2, b: 3}}\n"
            "    expect: {is_error: false, structured: {result: 5.0}}\n"
        ),
    )
    pytester.makepyfile(
        test_marker=(
            "import pytest\n"
            f"@pytest.mark.mcp(stdio={cmd!r})\n"
            "def test_marked_tool_call(mcp_marked_client):\n"
            "    r = mcp_marked_client.call_tool('add', {'a': 7, 'b': 8})\n"
            "    assert r.result['structuredContent'] == {'result': 15.0}\n"
        )
    )
    res = pytester.runpytest(
        "--mcp-stdio",
        cmd,
        "--mcp-contract",
        "--mcp-fuzz",
        "--mcp-fuzz-examples",
        "4",
        "--mcp-security",
        "-v",
    )
    res.assert_outcomes(passed=19)  # 1 yaml + 1 marker + 1 protocol + 9 contract tools + 6 fuzz tools + 1 static security
