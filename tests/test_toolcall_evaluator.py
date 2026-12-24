"""Tool-calling accuracy evaluation and multi-model statistical significance tests."""
from __future__ import annotations

import sys

import mcpguard.toolcall.evaluator as evaluator
from mcpguard import MCPClient, Target
from mcpguard.toolcall.evaluator import _builtin_cases, _cities, compare_models, evaluate_cases
from mcpguard.toolcall.metrics import exact_mcnemar_test, paired_bootstrap_ci, wilson_interval


def _good_tools():
    with MCPClient(Target.stdio([sys.executable, "-m", "mcpguard.targets.good_server"])) as c:
        return c.list_tools()


def test_six_category_suite_has_60_cases_and_real_param_formats() -> None:
    cases = _builtin_cases()
    assert len(cases) == 60
    cats = {c["category"] for c in cases}
    assert cats == {
        "similar_tools",
        "needs_clarification",
        "no_tool_needed",
        "param_format",
        "multi_call",
        "distractor_overload",
    }
    fmt_tools = {c["expected"]["calls"][0]["name"] for c in cases if c["category"] == "param_format"}
    assert {"convert_weight", "schedule_meeting", "get_weather"} <= fmt_tools


def test_honest_baselines_show_monotonic_ordering_and_statistical_significance() -> None:
    cases = _builtin_cases()
    tools = _good_tools()
    cmp = compare_models(cases, tools, ["offline:always_call", "offline:keyword", "offline:schema_aware"])

    by_model = {row["model"]: row for row in cmp.stats["models"]}
    # always_call must trigger 100% false invocation rate on abstention cases
    assert by_model["offline:always_call"]["false_invocation_rate"] == 1.0
    assert by_model["offline:always_call"]["end_to_end_accuracy"] < by_model["offline:keyword"]["end_to_end_accuracy"]
    assert by_model["offline:keyword"]["end_to_end_accuracy"] < by_model["offline:schema_aware"]["end_to_end_accuracy"]
    assert by_model["offline:schema_aware"]["end_to_end_accuracy"] >= 0.9

    # Paired Bootstrap & Exact McNemar confirm improvements are statistically significant
    for pw in cmp.stats["pairwise_significance"]:
        assert pw["accuracy_delta_b_minus_a"] > 0
        assert pw["bootstrap_significant"] is True
        assert pw["mcnemar"]["significant_05"] is True


def test_city_extraction_preserves_request_order() -> None:
    assert _cities("对比深圳和上海") == ["深圳", "上海"]


def test_tool_selection_requires_exact_call_multiplicity(monkeypatch) -> None:
    cases = [
        {
            "id": "two-calls",
            "category": "multi_call",
            "user": "compare two cities",
            "expected": {
                "kind": "multi_call",
                "calls": [
                    {"name": "weather", "arguments": {"city": "A"}},
                    {"name": "weather", "arguments": {"city": "B"}},
                ],
            },
        }
    ]
    tools = [{"name": "weather", "inputSchema": {"type": "object", "properties": {}}}]
    monkeypatch.setattr(
        evaluator,
        "_predict",
        lambda case, available_tools, model: {
            "kind": "multi_call",
            "calls": [{"name": "weather", "arguments": {"city": "A"}}],
        },
    )
    report = evaluate_cases(cases, tools)
    assert report.stats["end_to_end_accuracy"] == 0.0


def test_statistical_helpers_edge_cases() -> None:
    assert wilson_interval(0, 0) == [0.0, 0.0]
    lo, hi = wilson_interval(50, 100)
    assert 0.40 < lo < 0.50 < hi < 0.60

    boot = paired_bootstrap_ci([False] * 20, [True] * 20)
    assert boot["delta"] == 1.0 and boot["significant"] is True

    mcn = exact_mcnemar_test([False] * 12, [True] * 12)
    assert mcn["p_value"] < 0.001 and mcn["significant_05"] is True
