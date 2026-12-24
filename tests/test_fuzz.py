"""Schema-driven Hypothesis fuzzing & shrinking tests."""
from __future__ import annotations

import sys

from jsonschema import Draft202012Validator

from mcpguard import MCPClient, Target
from mcpguard.fuzz.engine import _samples, fuzz_tool, run_fuzz


def test_bounded_input_modes_are_reproducible() -> None:
    schema = {
        "type": "object",
        "required": ["code"],
        "properties": {"code": {"type": "string", "minLength": 2, "maxLength": 3}},
    }
    boundary = _samples(schema, "boundary", 8, 42)
    invalid = _samples(schema, "invalid", 8, 42)
    assert boundary == _samples(schema, "boundary", 8, 42)
    assert all(2 <= len(sample["code"]) <= 3 for sample in boundary)
    assert all(
        not isinstance(sample.get("code"), str) or not 2 <= len(sample["code"]) <= 3
        for sample in invalid
    )


def test_complex_schema_ref_allof_and_multiple_of() -> None:
    schema = {
        "type": "object",
        "$defs": {"Tag": {"type": "string", "enum": ["alpha", "beta"]}},
        "allOf": [{"properties": {"step": {"type": "integer", "minimum": 0, "maximum": 100, "multipleOf": 5}}, "required": ["step"]}],
        "properties": {"tag": {"$ref": "#/$defs/Tag"}},
        "required": ["tag"],
    }
    validator = Draft202012Validator(schema)
    valid_samples = _samples(schema, "valid", 10, 7)
    invalid_samples = _samples(schema, "invalid", 10, 7)
    assert valid_samples and all(validator.is_valid(s) and s["step"] % 5 == 0 for s in valid_samples)
    assert invalid_samples and all(not validator.is_valid(s) for s in invalid_samples)


def test_live_fuzz_with_hypothesis_shrinking_on_buggy_server() -> None:
    target = Target.stdio([sys.executable, "-m", "mcpguard.targets.buggy_server"], request_timeout=1.5)
    with MCPClient(target) as client:
        report = run_fuzz(client, examples=15, timeout=1.2, random_seed=42, enable_shrink=True)

    found = {(f.rule_id, f.tool) for f in report.findings}
    assert ("crash", "crash_on_empty") in found
    assert ("timeout", "slow_op") in found
    assert ("internal_error", "divide_bad_error") in found
    assert ("internal_error", "negative_traceback") in found
    assert ("validation_gap", "accept_any_age") in found
    assert ("output_schema_violation", "broken_structured") in found
    assert report.grade == "F"

    # Confirm shrinking metadata and compact counterexamples are recorded
    crash_finding = next(f for f in report.findings if f.rule_id == "crash" and f.tool == "crash_on_empty")
    assert crash_finding.repro is not None
    assert crash_finding.repro["arguments"] == {"text": ""}
    assert crash_finding.evidence["shrinking"]["enabled"] is True


def test_fuzz_recovers_after_crash_and_good_server_has_zero_high_findings() -> None:
    target = Target.stdio([sys.executable, "-m", "mcpguard.targets.good_server"])
    with MCPClient(target) as client:
        report = run_fuzz(client, examples=8, random_seed=0)
    assert not any(f.severity in {"critical", "high"} for f in report.findings)
    assert report.stats["total_calls"] > 50


def test_fuzz_tool_single_target_shrinking_reduces_counterexample() -> None:
    """Verify Hypothesis actively shrinks a multi-field failing input to minimal arguments."""
    class _FakeResult:
        def __init__(self, bad: bool):
            self.crashed = False
            self.timed_out = False
            self.protocol_error = {"code": -32603, "message": "boom"} if bad else None
            self.result = None if bad else {"content": [{"type": "text", "text": "ok"}], "isError": False}
            self.is_error = False
            self.text = "boom" if bad else "ok"

    class _FakeClient:
        target = Target.stdio(["echo"])

        def call_tool(self, name, args, timeout=None):
            # Fails whenever x < 0, regardless of how big `note` is!
            return _FakeResult(bad=isinstance(args.get("x"), int) and args["x"] < 0)

    tool = {
        "name": "shrink_demo",
        "inputSchema": {
            "type": "object",
            "properties": {
                "x": {"type": "integer", "minimum": -1000, "maximum": 1000},
                "note": {"type": "string", "maxLength": 80},
            },
            "required": ["x", "note"],
        },
    }
    findings, _ = fuzz_tool(_FakeClient(), tool, examples=30, modes=("valid",), random_seed=1, enable_shrink=True)
    assert len(findings) == 1
    sh = findings[0].evidence["shrinking"]
    assert findings[0].repro["arguments"]["x"] == -1
    assert findings[0].repro["arguments"]["note"] == ""
    assert sh["size_after"] <= sh["size_before"]
    assert sh["shrink_steps"] >= 1
