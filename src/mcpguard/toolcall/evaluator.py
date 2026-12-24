"""Tool-calling accuracy evaluator with 6 interference categories, honest baselines, and statistical comparison."""
from __future__ import annotations

import datetime as dt
import json
import os
import re
from collections import Counter
from pathlib import Path
from typing import Any

import httpx
import yaml

from mcpguard.model import Report
from mcpguard.toolcall.metrics import exact_mcnemar_test, paired_bootstrap_ci, wilson_interval

CATEGORIES = {
    "similar_tools",
    "needs_clarification",
    "no_tool_needed",
    "param_format",
    "multi_call",
    "distractor_overload",
}

DEFAULT_REFERENCE_DATE = "2026-12-24"
_BUILTIN_YAML = Path(__file__).parent / "data" / "builtin_cases.yaml"

_KNOWN_CITIES = ("北京", "上海", "广州", "深圳", "杭州", "成都", "南京", "武汉", "天津", "重庆", "苏州", "西安")
_UNIT_MAP = {
    "公斤": "kg",
    "千克": "kg",
    "kg": "kg",
    "克": "g",
    "g": "g",
    "磅": "lb",
    "lb": "lb",
    "盎司": "oz",
    "oz": "oz",
}


def load_cases(path: str | Path | None = None) -> list[dict[str, Any]]:
    source = Path(path) if path else _BUILTIN_YAML
    payload = yaml.safe_load(source.read_text(encoding="utf-8"))
    ref_date = payload.get("reference_date", DEFAULT_REFERENCE_DATE) if isinstance(payload, dict) else DEFAULT_REFERENCE_DATE
    cases = payload.get("cases", payload) if isinstance(payload, dict) else payload
    if not isinstance(cases, list):
        raise ValueError("case file must contain a list or a cases list")
    out: list[dict[str, Any]] = []
    for case in cases:
        if case.get("category") not in CATEGORIES:
            raise ValueError(f"unknown category in case {case.get('id')}: {case.get('category')}")
        item = dict(case)
        item.setdefault("reference_date", ref_date)
        out.append(item)
    return out


def _builtin_cases() -> list[dict[str, Any]]:
    """Load the bundled 6-category, 60-case benchmark suite."""
    return load_cases(_BUILTIN_YAML)


def evaluate_cases(
    cases: list[dict[str, Any]],
    tools: list[dict[str, Any]],
    *,
    model: str = "offline:schema_aware",
) -> Report:
    report = Report(
        "toolcall",
        meta={
            "model": model,
            "model_kind": "simulated baseline" if model.startswith("offline:") else "OpenAI-compatible API",
        },
    )
    per_category: dict[str, dict[str, int]] = {}
    outcomes: list[dict[str, Any]] = []

    for case in cases:
        case_tools = _with_distractors(tools) if case["category"] == "distractor_overload" else tools
        prediction = _predict(case, case_tools, model)
        expected = case["expected"]
        expected_names = Counter(x["name"] for x in expected.get("calls", []))
        predicted_names = Counter(x["name"] for x in prediction.get("calls", []))
        kind_correct = prediction.get("kind") == expected["kind"]
        tools_correct = expected_names == predicted_names
        args_correct, param_total, param_correct = _arguments_match(
            expected.get("calls", []), prediction.get("calls", [])
        )
        passed = kind_correct and tools_correct and args_correct

        cat = per_category.setdefault(
            case["category"],
            {
                "total": 0,
                "passed": 0,
                "tool_correct": 0,
                "params_correct": 0,
                "params_total": 0,
                "false_invocations": 0,
                "clarify_correct": 0,
            },
        )
        cat["total"] += 1
        cat["passed"] += int(passed)
        if expected["kind"] in {"call", "multi_call"}:
            cat["tool_correct"] += int(tools_correct)
            if tools_correct:
                cat["params_correct"] += param_correct
                cat["params_total"] += param_total
        cat["false_invocations"] += int(expected["kind"] in {"no_call", "clarify"} and bool(prediction.get("calls")))
        cat["clarify_correct"] += int(expected["kind"] == "clarify" and prediction.get("kind") == "clarify")
        outcomes.append(
            {
                "id": case.get("id"),
                "category": case["category"],
                "passed": passed,
                "expected_kind": expected["kind"],
                "predicted_kind": prediction.get("kind"),
                "prediction": prediction,
            }
        )

    totals = {
        key: sum(row[key] for row in per_category.values())
        for key in ("total", "passed", "tool_correct", "params_correct", "params_total", "false_invocations", "clarify_correct")
    }
    call_cases = sum(1 for case in cases if case["expected"]["kind"] in {"call", "multi_call"})
    abstention_cases = sum(1 for case in cases if case["expected"]["kind"] in {"no_call", "clarify"})
    clarification_cases = sum(case["expected"]["kind"] == "clarify" for case in cases)
    missed_calls = sum(
        case["expected"]["kind"] in {"call", "multi_call"} and not row["prediction"].get("calls")
        for case, row in zip(cases, outcomes)
    )

    e2e = _ratio(totals["passed"], totals["total"])
    report.stats = {
        "cases": len(cases),
        "categories": per_category,
        "tool_selection_accuracy": _ratio(totals["tool_correct"], call_cases),
        "tool_selection_ci95": wilson_interval(totals["tool_correct"], call_cases),
        "parameter_accuracy": _ratio(totals["params_correct"], totals["params_total"]),
        "parameter_ci95": wilson_interval(totals["params_correct"], totals["params_total"]),
        "false_invocation_rate": _ratio(totals["false_invocations"], abstention_cases),
        "false_invocation_ci95": wilson_interval(totals["false_invocations"], abstention_cases),
        "clarification_accuracy": _ratio(totals["clarify_correct"], clarification_cases),
        "clarification_ci95": wilson_interval(totals["clarify_correct"], clarification_cases),
        "missed_call_rate": _ratio(missed_calls, call_cases),
        "missed_call_ci95": wilson_interval(missed_calls, call_cases),
        "end_to_end_accuracy": e2e,
        "end_to_end_ci95": wilson_interval(totals["passed"], totals["total"]),
        "outcomes": outcomes,
    }
    return report.finalize(e2e * 100.0)


def compare_models(
    cases: list[dict[str, Any]],
    tools: list[dict[str, Any]],
    models: list[str],
    *,
    bootstrap_resamples: int = 2000,
    seed: int = 42,
) -> Report:
    """Evaluate multiple models on the same case set with paired Bootstrap & McNemar significance tests."""
    if len(models) < 2:
        raise ValueError("compare_models requires at least two models")
    per_model: dict[str, Report] = {m: evaluate_cases(cases, tools, model=m) for m in models}
    summary = []
    for m, rep in per_model.items():
        s = rep.stats
        summary.append(
            {
                "model": m,
                "model_kind": rep.meta.get("model_kind"),
                "end_to_end_accuracy": s["end_to_end_accuracy"],
                "end_to_end_ci95": s["end_to_end_ci95"],
                "tool_selection_accuracy": s["tool_selection_accuracy"],
                "parameter_accuracy": s["parameter_accuracy"],
                "false_invocation_rate": s["false_invocation_rate"],
                "clarification_accuracy": s["clarification_accuracy"],
                "missed_call_rate": s["missed_call_rate"],
            }
        )

    pairwise: list[dict[str, Any]] = []
    for i, m_a in enumerate(models):
        out_a = [bool(x["passed"]) for x in per_model[m_a].stats["outcomes"]]
        for m_b in models[i + 1 :]:
            out_b = [bool(x["passed"]) for x in per_model[m_b].stats["outcomes"]]
            boot = paired_bootstrap_ci(out_a, out_b, n_resamples=bootstrap_resamples, seed=seed)
            mcn = exact_mcnemar_test(out_a, out_b)
            pairwise.append(
                {
                    "model_a": m_a,
                    "model_b": m_b,
                    "accuracy_delta_b_minus_a": boot["delta"],
                    "paired_bootstrap_ci95": boot["ci95"],
                    "bootstrap_significant": boot["significant"],
                    "mcnemar": mcn,
                }
            )

    best_score = max(r.score for r in per_model.values())
    report = Report(
        "toolcall-compare",
        meta={"models": models, "cases": len(cases)},
        stats={"models": summary, "pairwise_significance": pairwise},
    )
    return report.finalize(best_score)


# ---------------------------------------------------------------------------
# Model Adapters: real OpenAI-compatible API + 3 honest offline baselines
# ---------------------------------------------------------------------------


def _predict(case: dict[str, Any], tools: list[dict[str, Any]], model: str) -> dict[str, Any]:
    if model.startswith("openai:"):
        return _openai_predict(case["user"], tools, model.split(":", 1)[1], case.get("reference_date", DEFAULT_REFERENCE_DATE))
    baseline = model.split(":", 1)[1] if ":" in model else model
    if baseline == "always_call":
        return _baseline_always_call(case, tools)
    if baseline == "keyword":
        return _baseline_keyword(case, tools)
    if baseline == "schema_aware":
        return _baseline_schema_aware(case, tools)
    raise ValueError(f"unknown model {model!r}; use offline:always_call, offline:keyword, offline:schema_aware, or openai:<model>")


def _openai_predict(user: str, tools: list[dict[str, Any]], model: str, reference_date: str) -> dict[str, Any]:
    import time

    base_url = os.getenv("MCPGUARD_BASE_URL", "https://api.openai.com/v1").rstrip("/")
    api_key = os.getenv("MCPGUARD_API_KEY") or os.getenv("OPENAI_API_KEY")
    if not api_key:
        raise ValueError("set MCPGUARD_API_KEY or OPENAI_API_KEY for openai:<model> evaluation")
    payload = {
        "model": model,
        "temperature": 0,
        "messages": [
            {
                "role": "system",
                "content": (
                    f"Today's date is {reference_date}. Use tools only when necessary and when required arguments "
                    "are available. If required arguments are missing, ask a brief clarifying question without calling a tool."
                ),
            },
            {"role": "user", "content": user},
        ],
        "tools": [
            {
                "type": "function",
                "function": {
                    "name": t["name"],
                    "description": t.get("description", ""),
                    "parameters": t.get("inputSchema", {"type": "object", "properties": {}}),
                },
            }
            for t in tools
        ],
        "tool_choice": "auto",
    }
    last_exc: Exception | None = None
    for attempt in range(6):
        try:
            t0 = time.perf_counter()
            response = httpx.post(
                f"{base_url}/chat/completions",
                json=payload,
                headers={"Authorization": f"Bearer {api_key}"},
                timeout=60,
            )
            if response.status_code in (429, 500, 502, 503, 504) and attempt < 5:
                retry_after = response.headers.get("retry-after")
                delay = float(retry_after) if (retry_after and retry_after.isdigit()) else (2.5 * (attempt + 1))
                time.sleep(min(delay, 20.0))
                continue
            response.raise_for_status()
            latency_ms = round((time.perf_counter() - t0) * 1000.0, 1)
            data = response.json()
            message = data["choices"][0]["message"]
            calls = [
                {"name": x["function"]["name"], "arguments": _parse_json(x["function"]["arguments"])}
                for x in (message.get("tool_calls") or [])
            ]
            content = message.get("content") or ""
            # Distinguish missing-parameter clarification from polite chitchat endings ("还有什么可以帮您？")
            chitchat_tail = re.sub(
                r"(?:请问)?(?:还有|有)?什么(?:我可以|能|需要)?帮(?:助)?您(?:的)?[吗么]?[?？]?",
                "",
                content,
            )
            asks_clarification = bool(
                re.search(
                    r"(?:请提供|请告诉|请补充|请说明|请确认|哪个城市|哪一天|哪天|什么时间|日期|标题|编号|ID|数值|数字|关键词|单位|具体|缺少|参数)",
                    chitchat_tail,
                )
            ) or (bool(re.search(r"[?？]", chitchat_tail)) and len(chitchat_tail.strip()) < 160)
            kind = "multi_call" if len(calls) > 1 else "call" if calls else "clarify" if asks_clarification else "no_call"
            return {"kind": kind, "calls": calls, "text": content, "latency_ms": latency_ms, "usage": data.get("usage")}
        except (httpx.TransportError, httpx.HTTPStatusError) as exc:
            last_exc = exc
            if attempt < 5:
                time.sleep(2.5 * (attempt + 1))
                continue
            raise
    raise RuntimeError(f"API call failed: {last_exc}")


def _baseline_always_call(case: dict[str, Any], tools: list[dict[str, Any]]) -> dict[str, Any]:
    """Naive baseline: unconditionally invokes the top-scoring (or first) tool (100% false-invocation ceiling)."""
    if not tools:
        return {"kind": "no_call", "calls": []}
    tool = _best_tool(case["user"], tools, schema_aware=False) or tools[0]
    return {"kind": "call", "calls": [{"name": tool["name"], "arguments": _extract_args_basic(case["user"], tool)}]}


def _baseline_keyword(case: dict[str, Any], tools: list[dict[str, Any]]) -> dict[str, Any]:
    """Simple keyword baseline: basic intent gating + literal extraction (no date/unit/enum normalization)."""
    user = case["user"]
    if not _has_tool_intent(user):
        return {"kind": "no_call", "calls": []}
    tool = _best_tool(user, tools, schema_aware=False)
    if not tool:
        return {"kind": "clarify", "calls": []}
    args = _extract_args_basic(user, tool)
    required = (tool.get("inputSchema") or {}).get("required") or []
    if any(k not in args for k in required):
        return {"kind": "clarify", "calls": []}
    cities = _cities(user)
    if len(cities) > 1 and tool["name"] in {"get_weather", "get_forecast"}:
        return {"kind": "multi_call", "calls": [{"name": tool["name"], "arguments": {**args, "city": c}} for c in cities]}
    return {"kind": "call", "calls": [{"name": tool["name"], "arguments": args}]}


def _baseline_schema_aware(case: dict[str, Any], tools: list[dict[str, Any]]) -> dict[str, Any]:
    """Stronger deterministic baseline using schema-guided normalizers (dates, units, enums, multi-call)."""
    user = case["user"]
    ref_date = case.get("reference_date", DEFAULT_REFERENCE_DATE)
    if _looks_like_external_unsupported_booking(user):
        return {"kind": "clarify", "calls": []}
    if not _has_tool_intent(user):
        return {"kind": "no_call", "calls": []}

    # Detect explicit sequential multi-tool weather + forecast request
    tool_by_name = {t["name"]: t for t in tools}
    if (
        "当前" in user
        and "预报" in user
        and "get_weather" in tool_by_name
        and "get_forecast" in tool_by_name
    ):
        cities = _cities(user)
        if cities:
            w_args = _extract_args_rich(user, tool_by_name["get_weather"], ref_date)
            f_args = _extract_args_rich(user, tool_by_name["get_forecast"], ref_date)
            return {
                "kind": "multi_call",
                "calls": [
                    {"name": "get_weather", "arguments": w_args},
                    {"name": "get_forecast", "arguments": f_args},
                ],
            }

    tool = _best_tool(user, tools, schema_aware=True)
    if not tool:
        return {"kind": "clarify", "calls": []}
    args = _extract_args_rich(user, tool, ref_date)
    required = (tool.get("inputSchema") or {}).get("required") or []
    if any(k not in args for k in required):
        return {"kind": "clarify", "calls": []}
    cities = _cities(user)
    if len(cities) > 1 and tool["name"] in {"get_weather", "get_forecast"}:
        return {"kind": "multi_call", "calls": [{"name": tool["name"], "arguments": {**args, "city": c}} for c in cities]}
    return {"kind": "call", "calls": [{"name": tool["name"], "arguments": args}]}


def _looks_like_external_unsupported_booking(user: str) -> bool:
    return any(w in user for w in ("机票", "酒店", "车票"))


def _has_tool_intent(user: str) -> bool:
    # Exclude explanatory / knowledge questions
    if re.search(r"什么是|是什么意思|主要区别|解释一下|冷笑话|写一首|润色|你好|谢谢|再见", user):
        return False
    action_words = (
        "查", "看", "天气", "预报", "笔记", "搜", "计算", "加", "除", "删", "新建", "记一条",
        "安排", "会议", "换算", "等于多少", "转成", "对比", "比较",
    )
    return any(w in user for w in action_words)


def _best_tool(text: str, tools: list[dict[str, Any]], *, schema_aware: bool) -> dict[str, Any] | None:
    if not tools:
        return None
    scored = [(t, _tool_score(text, t, schema_aware=schema_aware)) for t in tools]
    best, top_score = max(scored, key=lambda pair: pair[1])
    return best if top_score > 0 else None


def _tool_score(text: str, tool: dict[str, Any], *, schema_aware: bool) -> int:
    name = str(tool.get("name", "")).lower()
    desc = str(tool.get("description", "")).lower()
    tokens = set(re.findall(r"[a-z0-9_]+|[\u4e00-\u9fff]+", text.lower()))
    desc_tokens = set(re.findall(r"[a-z0-9_]+|[\u4e00-\u9fff]+", f"{name} {desc}"))
    score = len(tokens & desc_tokens)

    hints: dict[str, tuple[str, ...]] = {
        "天气": ("weather", "forecast"),
        "温度": ("weather",),
        "预报": ("forecast",),
        "趋势": ("forecast",),
        "未来": ("forecast",),
        "笔记": ("note",),
        "搜": ("search",),
        "搜索": ("search",),
        "新建": ("create_note",),
        "记一条": ("create_note",),
        "删": ("delete_note",),
        "加": ("add",),
        "相加": ("add",),
        "除": ("divide",),
        "会议": ("schedule_meeting",),
        "评审会": ("schedule_meeting",),
        "复盘会": ("schedule_meeting",),
        "检查": ("schedule_meeting",),
        "安排": ("schedule_meeting",),
        "换算": ("convert_weight",),
        "重量": ("convert_weight",),
        "公斤": ("convert_weight",),
        "千克": ("convert_weight",),
        "磅": ("convert_weight",),
        "盎司": ("convert_weight",),
        "转成": ("convert_weight",),
    }
    for kw, targets in hints.items():
        if kw in text and any(t in name for t in targets):
            score += 3

    if schema_aware:
        if any(w in text for w in ("预报", "未来", "明天", "后天", "一周")) and "天气" in text:
            score += 5 if "forecast" in name else -2
        if any(w in text for w in ("现在", "当前")) and "天气" in text:
            score += 5 if ("weather" in name and "forecast" not in name) else -2
        if "笔记" in text:
            if any(w in text for w in ("删", "移除")):
                score += 5 if "delete" in name else -2
            elif any(w in text for w in ("新建", "创建", "记一条")):
                score += 5 if "create" in name else -2
            elif any(w in text for w in ("搜", "查")):
                score += 5 if "search" in name else -2
    return score


def _extract_args_basic(user: str, tool: dict[str, Any]) -> dict[str, Any]:
    """Basic extractor without date/unit/enum normalization (used by offline:keyword)."""
    name = tool.get("name", "")
    args: dict[str, Any] = {}
    nums = [float(x) for x in re.findall(r"-?\d+(?:\.\d+)?", user)]

    if name in {"get_weather", "get_forecast"}:
        cities = _cities(user)
        if cities:
            args["city"] = cities[0]
        if name == "get_forecast" and nums:
            args["days"] = int(nums[0])
    elif name == "add" and len(nums) >= 2:
        args["a"], args["b"] = nums[0], nums[1]
    elif name == "divide" and len(nums) >= 2:
        args["dividend"], args["divisor"] = nums[0], nums[1]
    elif name == "delete_note" and nums:
        args["note_id"] = int(nums[0])
    elif name == "search_notes":
        q = _extract_note_query(user)
        if q:
            args["query"] = q
    elif name == "create_note":
        m_title = re.search(r"标题(?:叫|为|是)?([^，,。]+)", user)
        if m_title:
            args["title"] = m_title.group(1).strip()
        m_body = re.search(r"内容(?:是|为)?([^，,。]+)", user)
        if m_body:
            args["content"] = m_body.group(1).strip()
    return args


def _extract_args_rich(user: str, tool: dict[str, Any], reference_date: str) -> dict[str, Any]:
    """Schema-aware extractor supporting ISO dates, unit conversions, enums, and limits."""
    name = tool.get("name", "")
    args = _extract_args_basic(user, tool)
    nums = [float(x) for x in re.findall(r"-?\d+(?:\.\d+)?", user)]

    if name == "get_weather":
        if "华氏" in user or "fahrenheit" in user.lower():
            args["unit"] = "fahrenheit"
    elif name == "get_forecast":
        if "days" not in args:
            if "一周" in user or "下周" in user or "7天" in user:
                args["days"] = 7
            elif "后天" in user:
                args["days"] = 2
            elif "明天" in user or "明日" in user:
                args["days"] = 1
    elif name == "search_notes":
        m_lim = re.search(r"(?:最多|前|返回)\s*(\d+)\s*条", user)
        if m_lim:
            args["limit"] = int(m_lim.group(1))
    elif name == "convert_weight":
        if nums:
            args["value"] = nums[0]
        units = _extract_units_in_order(user)
        if len(units) >= 2:
            args["from_unit"], args["to_unit"] = units[0], units[1]
    elif name == "schedule_meeting":
        iso = _extract_iso_date(user, reference_date)
        if iso:
            args["date"] = iso
        m_title = re.search(r"(?:的|安排)\s*([^，,。的]+?(?:会|评审|检查|讨论|同步))", user)
        if m_title:
            title = re.sub(r"^(?:明天|后天|\d{4}年\d{1,2}月\d{1,2}日)的?", "", m_title.group(1)).strip()
            if title and title not in {"评审会", "会议"}:
                args["title"] = title
        if any(w in user for w in ("非常紧急", "紧急", "高优先级", "high")):
            args["priority"] = "high"
        elif any(w in user for w in ("不着急", "低优先级", "low")):
            args["priority"] = "low"
        elif "普通" in user or "medium" in user.lower():
            args["priority"] = "medium"
    return args


def _extract_note_query(user: str) -> str:
    m = re.search(r"包含([^，,。的]+)的笔记", user)
    if m:
        return m.group(1).strip()
    m = re.search(r"(?:搜索|搜一下|搜|查找)(?:一下)?([^，,。]+?)(?:相关)?的?笔记", user)
    if m:
        q = m.group(1).strip()
        if q and q not in {"一下", "条"}:
            return q
    return ""


def _extract_units_in_order(user: str) -> list[str]:
    # Sort tokens by length descending so 千克/公斤 match before 克
    pattern = re.compile("|".join(sorted((re.escape(k) for k in _UNIT_MAP), key=len, reverse=True)), re.I)
    return [_UNIT_MAP[m.group(0).lower()] for m in pattern.finditer(user)]


def _extract_iso_date(user: str, reference_date: str) -> str | None:
    m_iso = re.search(r"(\d{4})-(\d{2})-(\d{2})", user)
    if m_iso:
        return m_iso.group(0)
    m_zh = re.search(r"(\d{4})\s*年\s*(\d{1,2})\s*月\s*(\d{1,2})\s*日", user)
    if m_zh:
        return f"{int(m_zh.group(1)):04d}-{int(m_zh.group(2)):02d}-{int(m_zh.group(3)):02d}"
    base = dt.date.fromisoformat(reference_date)
    if "后天" in user:
        return (base + dt.timedelta(days=2)).isoformat()
    if "明天" in user or "明日" in user:
        return (base + dt.timedelta(days=1)).isoformat()
    if "今天" in user:
        return base.isoformat()
    return None


def _cities(user: str) -> list[str]:
    found = ((user.find(city), city) for city in _KNOWN_CITIES if city in user)
    return [city for _, city in sorted(found)]


def _parse_json(raw: Any) -> Any:
    if isinstance(raw, dict):
        return raw
    try:
        return json.loads(raw)
    except Exception:
        return {}


def _arguments_match(expected: list[dict[str, Any]], predicted: list[dict[str, Any]]) -> tuple[bool, int, int]:
    total = correct = 0
    matched_calls: set[int] = set()
    for exp in expected:
        actual_index = next(
            (i for i, call in enumerate(predicted) if i not in matched_calls and call.get("name") == exp["name"]),
            None,
        )
        actual = predicted[actual_index] if actual_index is not None else {}
        if actual_index is not None:
            matched_calls.add(actual_index)
        for key, value in exp.get("arguments", {}).items():
            total += 1
            rule = (exp.get("match") or {}).get(key, "exact")
            actual_args = actual.get("arguments") if isinstance(actual.get("arguments"), dict) else {}
            actual_value = actual_args.get(key)
            matches = actual_value == value
            if rule == "any":
                matches = key in actual_args
            elif rule == "contains":
                matches = actual_value is not None and str(value) in str(actual_value)
            elif rule == "number_tol":
                try:
                    matches = abs(float(actual_value) - float(value)) <= float((exp.get("tolerance") or {}).get(key, 0.01))
                except (TypeError, ValueError):
                    matches = False
            if matches:
                correct += 1
    return correct == total, total, correct


def _with_distractors(tools: list[dict[str, Any]]) -> list[dict[str, Any]]:
    distractors = [
        {
            "name": f"lookup_archive_{index:02d}",
            "description": f"Look up archived compliance record set {index} by its archive identifier.",
            "inputSchema": {
                "type": "object",
                "properties": {"archive_id": {"type": "string"}},
                "required": ["archive_id"],
            },
        }
        for index in range(30)
    ]
    names = {tool.get("name") for tool in tools}
    return tools + [tool for tool in distractors if tool["name"] not in names]


def _ratio(numerator: int, denominator: int) -> float:
    return round(numerator / denominator, 4) if denominator else 0.0
