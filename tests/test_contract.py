"""Contract testing suite: 34 protocol/schema/call/resource checks & execution policy."""
from __future__ import annotations

import sys

from mcpguard import MCPClient, Target
from mcpguard.contract.checks import (
    ALL_CONTRACT_RULES,
    check_error_leakage,
    check_tool,
    schema_nesting_depth,
)
from mcpguard.contract.runner import run_contract
from mcpguard.core.policy import ExecutionPolicy


def _target(mod: str) -> Target:
    return Target.stdio([sys.executable, "-m", f"mcpguard.targets.{mod}"])


def test_all_34_contract_rules_registered() -> None:
    assert len(ALL_CONTRACT_RULES) == 39  # 15 PROTO + 14 SCHEMA + 6 CALL + 4 RES


def test_schema_nesting_depth_detection() -> None:
    deep = {
        "type": "object",
        "properties": {
            "a": {
                "type": "object",
                "properties": {
                    "b": {
                        "type": "object",
                        "properties": {
                            "c": {
                                "type": "object",
                                "properties": {"d": {"type": "object", "properties": {"e": {"type": "string"}}}},
                            }
                        },
                    }
                },
            }
        },
    }
    assert schema_nesting_depth(deep) == 5
    findings = check_tool({"name": "deep_tool", "description": "A deeply nested tool schema example.", "inputSchema": deep})
    assert any(f.rule_id == "SCHEMA-011" for f in findings)


def test_error_leakage_detector() -> None:
    assert check_error_leakage('Traceback (most recent call last):\n  File "/Users/alice/app.py", line 1') is not None
    assert check_error_leakage("invalid argument: city must not be empty") is None


def test_good_server_contract_is_grade_a_with_zero_high_findings() -> None:
    with MCPClient(_target("good_server")) as client:
        report = run_contract(client)
    assert report.score == 100.0
    assert report.grade == "A"
    assert not any(f.severity in {"critical", "high", "medium", "low"} for f in report.findings)
    assert report.stats["tools"] == 9
    assert report.stats["resources"] == 2
    assert report.stats["prompts"] == 1


def test_buggy_server_contract_detects_protocol_schema_and_call_defects() -> None:
    with MCPClient(_target("buggy_server")) as client:
        report = run_contract(client)
    rules = {(f.rule_id, f.tool) for f in report.findings}
    assert ("PROTO-012", None) in rules  # stdout noise
    assert ("SCHEMA-001", "echo value") in rules
    assert ("SCHEMA-003", "echo value") in rules
    assert ("SCHEMA-007", "echo value") in rules
    assert ("SCHEMA-009", "echo value") in rules
    assert ("CALL-003", "broken_structured") in rules
    assert ("CALL-005", "accept_any_age") in rules
    assert ("CALL-006", "negative_traceback") in rules


def test_execution_policy_filters_destructive_and_include_exclude() -> None:
    read_tool = {"name": "get_weather", "annotations": {"readOnlyHint": True}}
    del_tool = {"name": "delete_note", "annotations": {"destructiveHint": True, "readOnlyHint": False}}
    default_policy = ExecutionPolicy()
    assert default_policy.allows(read_tool) is True
    assert default_policy.allows(del_tool) is False

    allow_all = ExecutionPolicy(allow_destructive=True)
    assert allow_all.allows(del_tool) is True

    scoped = ExecutionPolicy(include_tools={"delete_note"}, exclude_tools={"get_weather"})
    assert scoped.allows(del_tool) is True
    assert scoped.allows(read_tool) is False
