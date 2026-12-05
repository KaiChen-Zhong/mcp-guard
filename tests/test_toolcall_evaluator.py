import mcpguard.toolcall.evaluator as evaluator
from mcpguard.toolcall.evaluator import (
    _builtin_cases,
    _cities,
    evaluate_cases,
)


def test_builtin_baseline_passes_its_six_category_suite() -> None:
    cases = _builtin_cases()
    report = evaluate_cases(cases, cases[0]["_tools"])

    assert report.stats["cases"] == 60
    assert all(outcome["passed"] for outcome in report.stats["outcomes"])


def test_city_extraction_preserves_request_order() -> None:
    assert _cities("对比深圳和上海") == ["深圳", "上海"]


def test_tool_selection_requires_the_expected_number_of_calls(monkeypatch) -> None:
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

    assert report.stats["end_to_end_accuracy"] == 0
