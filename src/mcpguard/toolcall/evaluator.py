"""Tool selection evaluation with offline baselines and Wilson intervals."""
from __future__ import annotations

import json
import math
import os
import re
from collections import Counter
from pathlib import Path
from typing import Any

import httpx
import yaml

from mcpguard.model import Report

CATEGORIES = {"similar_tools", "needs_clarification", "no_tool_needed", "param_format", "multi_call", "distractor_overload"}


def load_cases(path: str | Path | None = None) -> list[dict[str, Any]]:
    if path:
        payload = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
        cases = payload.get("cases", payload) if isinstance(payload, dict) else payload
        if not isinstance(cases, list):
            raise ValueError("case file must contain a list or a cases list")
    else:
        cases = _builtin_cases()
    for case in cases:
        if case.get("category") not in CATEGORIES:
            raise ValueError(f"unknown category in case {case.get('id')}: {case.get('category')}")
    return cases


def evaluate_cases(cases: list[dict[str, Any]], tools: list[dict[str, Any]], *, model: str = "offline:keyword") -> Report:
    report = Report("toolcall", meta={"model": model, "model_kind": "simulated baseline" if model.startswith("offline:") else "OpenAI-compatible API"})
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
        args_correct, param_total, param_correct = _arguments_match(expected.get("calls", []), prediction.get("calls", []))
        passed = kind_correct and tools_correct and args_correct
        cat = per_category.setdefault(case["category"], {"total": 0, "passed": 0, "tool_correct": 0, "params_correct": 0, "params_total": 0, "false_invocations": 0, "clarify_correct": 0})
        cat["total"] += 1
        cat["passed"] += int(passed)
        if expected["kind"] in {"call", "multi_call"}:
            cat["tool_correct"] += int(tools_correct)
            if tools_correct:
                cat["params_correct"] += param_correct
                cat["params_total"] += param_total
        cat["false_invocations"] += int(expected["kind"] in {"no_call", "clarify"} and bool(prediction.get("calls")))
        cat["clarify_correct"] += int(expected["kind"] == "clarify" and prediction.get("kind") == "clarify")
        outcomes.append({"id": case.get("id"), "category": case["category"], "passed": passed, "prediction": prediction})
    totals = {key: sum(row[key] for row in per_category.values()) for key in ("total", "passed", "tool_correct", "params_correct", "params_total", "false_invocations", "clarify_correct")}
    call_cases = sum(1 for case in cases if case["expected"]["kind"] in {"call", "multi_call"})
    abstention_cases = sum(1 for case in cases if case["expected"]["kind"] in {"no_call", "clarify"})
    clarification_cases = sum(case["expected"]["kind"] == "clarify" for case in cases)
    missed_calls = sum(
        case["expected"]["kind"] in {"call", "multi_call"} and not row["prediction"].get("calls")
        for case, row in zip(cases, outcomes)
    )
    report.stats = {
        "cases": len(cases),
        "categories": per_category,
        "tool_selection_accuracy": _ratio(totals["tool_correct"], call_cases),
        "tool_selection_ci95": wilson_interval(totals["tool_correct"], call_cases),
        "parameter_accuracy": _ratio(totals["params_correct"], totals["params_total"]),
        "parameter_ci95": wilson_interval(totals["params_correct"], totals["params_total"]),
        "false_invocation_rate": _ratio(totals["false_invocations"], abstention_cases),
        "clarification_accuracy": _ratio(totals["clarify_correct"], clarification_cases),
        "false_invocation_ci95": wilson_interval(totals["false_invocations"], abstention_cases),
        "clarification_ci95": wilson_interval(totals["clarify_correct"], clarification_cases),
        "missed_call_rate": _ratio(missed_calls, call_cases),
        "missed_call_ci95": wilson_interval(missed_calls, call_cases),
        "end_to_end_accuracy": _ratio(totals["passed"], totals["total"]),
        "end_to_end_ci95": wilson_interval(totals["passed"], totals["total"]),
        "outcomes": outcomes,
    }
    return report


def wilson_interval(successes: int, total: int, z: float = 1.96) -> list[float]:
    if total == 0:
        return [0.0, 0.0]
    p = successes / total
    denom = 1 + z * z / total
    center = (p + z * z / (2 * total)) / denom
    margin = z * math.sqrt(p * (1 - p) / total + z * z / (4 * total * total)) / denom
    return [round(max(0.0, center - margin), 4), round(min(1.0, center + margin), 4)]


def _predict(case: dict[str, Any], tools: list[dict[str, Any]], model: str) -> dict[str, Any]:
    if model.startswith("openai:"):
        return _openai_predict(case["user"], tools, model.split(":", 1)[1])
    baseline = model.split(":", 1)[1] if ":" in model else model
    if baseline == "always_call":
        tool = _best_tool(case["user"], tools)
        return {"kind": "call", "calls": [{"name": tool["name"], "arguments": _extract_args(case["user"], tool)}] if tool else []}
    user = case["user"]
    if not _looks_like_tool_request(user, tools):
        if _looks_like_incomplete_action(user):
            return {"kind": "clarify", "calls": []}
        return {"kind": "no_call", "calls": []}
    tool = _best_tool(case["user"], tools)
    if not tool:
        return {"kind": "no_call", "calls": []}
    arguments = _extract_args(user, tool)
    required = (tool.get("inputSchema") or {}).get("required") or []
    if any(key not in arguments for key in required):
        return {"kind": "clarify", "calls": []}
    entities = _cities(user)
    if len(entities) > 1 and tool.get("name") in {"get_weather", "get_forecast"}:
        return {"kind": "multi_call", "calls": [{"name": tool["name"], "arguments": {**arguments, "city": city}} for city in entities]}
    return {"kind": "call", "calls": [{"name": tool["name"], "arguments": arguments}]}


def _looks_like_tool_request(user: str, tools: list[dict[str, Any]]) -> bool:
    intent_words = ("查", "搜索", "搜", "天气", "预报", "笔记", "计算", "相加", "求和", "除", "删除", "创建", "添加", "查询", "对比", "比较")
    return any(word in user for word in intent_words) and bool(tools)


def _looks_like_incomplete_action(user: str) -> bool:
    vague_actions = ("找一下", "帮我找", "订一张", "订一下", "发出去", "发给他", "处理一下", "创建一个", "删除那个", "搜索一下", "算一下")
    return any(phrase in user for phrase in vague_actions)


def _openai_predict(user: str, tools: list[dict[str, Any]], model: str) -> dict[str, Any]:
    base_url = os.getenv("MCPGUARD_BASE_URL", "https://api.openai.com/v1").rstrip("/")
    api_key = os.getenv("MCPGUARD_API_KEY") or os.getenv("OPENAI_API_KEY")
    if not api_key:
        raise ValueError("set MCPGUARD_API_KEY or OPENAI_API_KEY for openai:model evaluation")
    payload = {"model": model, "messages": [{"role": "user", "content": user}], "tools": [{"type": "function", "function": {"name": t["name"], "description": t.get("description", ""), "parameters": t.get("inputSchema", {"type": "object", "properties": {}})}} for t in tools], "tool_choice": "auto"}
    response = httpx.post(f"{base_url}/chat/completions", json=payload, headers={"Authorization": f"Bearer {api_key}"}, timeout=60)
    response.raise_for_status()
    message = response.json()["choices"][0]["message"]
    calls = [{"name": x["function"]["name"], "arguments": json.loads(x["function"]["arguments"])} for x in message.get("tool_calls", [])]
    asks_question = bool(re.search(r"[?？]", message.get("content") or ""))
    kind = "multi_call" if len(calls) > 1 else "call" if calls else "clarify" if asks_question else "no_call"
    return {"kind": kind, "calls": calls, "text": message.get("content")}


def _best_tool(text: str, tools: list[dict[str, Any]]) -> dict[str, Any] | None:
    return max(tools, key=lambda tool: _score(text, tool), default=None)


def _score(text: str, tool: dict[str, Any]) -> int:
    tokens = set(re.findall(r"[\w\u4e00-\u9fff]+", text.lower()))
    desc = set(re.findall(r"[\w\u4e00-\u9fff]+", (tool.get("name", "") + " " + tool.get("description", "")).lower()))
    score = len(tokens & desc)
    name = str(tool.get("name", "")).lower()
    for keyword, names in {
        "天气": ("weather", "forecast"), "预报": ("forecast",), "未来": ("forecast",),
        "现在": ("weather",), "当前": ("weather",), "笔记": ("notes",),
        "搜": ("search",), "搜索": ("search",), "查找": ("search",),
        "计算": ("add", "divide"), "相加": ("add",), "总和": ("add",),
    }.items():
        if keyword in text and any(candidate in name for candidate in names):
            score += 2
    if "预报" in text or "未来" in text:
        score += 3 if "forecast" in name else -1
    if any(word in text for word in ("现在", "当前", "今天")):
        score += 3 if "weather" in name and "forecast" not in name else -1
    return score


def _extract_args(user: str, tool: dict[str, Any]) -> dict[str, Any]:
    schema = tool.get("inputSchema", {})
    args: dict[str, Any] = {}
    for name, spec in (schema.get("properties") or {}).items():
        if name in {"city", "location"}:
            cities = _cities(user)
            if cities:
                args[name] = cities[0]
        elif name in {"query", "text", "message"}:
            query = re.sub(r"^(?:请)?(?:帮我)?(?:搜索|搜|查找|查询)(?:一下)?", "", user.strip())
            query = re.sub(r"(?:相关)?(?:的)?(?:笔记|内容)?$", "", query).strip(" ，。！？")
            if query:
                args[name] = query
        elif name in {"days", "limit", "count"}:
            match = re.search(r"\d+", user)
            if match:
                args[name] = int(match.group())
            elif re.search(r"后天", user):
                args[name] = 2
            elif re.search(r"明天|明日|tomorrow", user, re.I):
                args[name] = 1
            elif re.search(r"下周|下星期|next week", user, re.I):
                args[name] = 7
        elif "default" in spec:
            args[name] = spec["default"]
    return args


def _cities(user: str) -> list[str]:
    known = ("北京", "上海", "广州", "深圳", "杭州", "成都", "南京", "武汉", "天津", "重庆", "苏州", "西安")
    found = ((user.find(city), city) for city in known if city in user)
    return [city for _, city in sorted(found)]


def _arguments_match(expected: list[dict[str, Any]], predicted: list[dict[str, Any]]) -> tuple[bool, int, int]:
    total = correct = 0
    matched_calls: set[int] = set()
    for exp in expected:
        actual_index = next((index for index, call in enumerate(predicted) if index not in matched_calls and call.get("name") == exp["name"]), None)
        actual = predicted[actual_index] if actual_index is not None else {}
        if actual_index is not None:
            matched_calls.add(actual_index)
        for key, value in exp.get("arguments", {}).items():
            total += 1
            rule = (exp.get("match") or {}).get(key, "exact")
            actual_value = actual.get("arguments", {}).get(key)
            matches = actual_value == value
            if rule == "any":
                matches = key in actual.get("arguments", {})
            elif rule == "contains":
                matches = str(value) in str(actual_value)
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
        {"name": f"lookup_archive_{index:02d}", "description": f"Look up archived compliance record set {index} by its archive identifier.",
         "inputSchema": {"type": "object", "properties": {"archive_id": {"type": "string"}}, "required": ["archive_id"]}}
        for index in range(30)
    ]
    names = {tool.get("name") for tool in tools}
    return tools + [tool for tool in distractors if tool["name"] not in names]


def _ratio(numerator: int, denominator: int) -> float:
    return round(numerator / denominator, 4) if denominator else 0.0


def _builtin_cases() -> list[dict[str, Any]]:
    tools = [
        {"name": "get_weather", "description": "Get current weather conditions and temperature for a city.", "inputSchema": {"type": "object", "properties": {"city": {"type": "string"}, "unit": {"type": "string", "default": "celsius"}}, "required": ["city"]}},
        {"name": "get_forecast", "description": "Get a future weather forecast for a city and number of days.", "inputSchema": {"type": "object", "properties": {"city": {"type": "string"}, "days": {"type": "integer", "default": 1}}, "required": ["city"]}},
        {"name": "add", "description": "Add two numbers and return their arithmetic sum.", "inputSchema": {"type": "object", "properties": {"a": {"type": "number"}, "b": {"type": "number"}}, "required": ["a", "b"]}},
        {"name": "search_notes", "description": "Search notes by keyword and return matching note ids and titles.", "inputSchema": {"type": "object", "properties": {"query": {"type": "string"}}, "required": ["query"]}},
    ]
    prompts = {
        "similar_tools": [
            (f"查{city}明天的天气预报", "call", "get_forecast", {"city": city, "days": 1})
            for city in ("北京", "上海", "深圳", "杭州", "成都", "南京", "武汉", "天津", "重庆", "广州")
        ],
        "needs_clarification": [
            (text, "clarify", None, {}) for text in (
                "帮我订一张机票", "查一下天气", "帮我找一下", "删除那个", "把它发出去",
                "搜索一下", "帮我算一下", "查明天", "创建一个", "把文件处理一下",
            )
        ],
        "no_tool_needed": [
            (text, "no_call", None, {}) for text in (
                "你好", "谢谢你", "1+1等于几", "给我讲个笑话", "今天心情不错",
                "什么是机器学习", "帮我润色这句话：你好", "现在几点了", "写一首关于春天的诗", "再见"
            )
        ],
        "param_format": [
            (f"搜一下{query}笔记", "call", "search_notes", {"query": query})
            for query in ("项目测试", "接口回归", "登录流程", "支付异常", "性能压测", "用户反馈", "版本发布", "数据校验", "安全评审", "自动化建设")
        ],
        "multi_call": [
            (f"对比{left}和{right}当前天气", "multi_call", "get_weather", {"city": left})
            for left, right in (("上海", "深圳"), ("北京", "杭州"), ("成都", "南京"), ("武汉", "广州"), ("天津", "重庆"),
                                ("苏州", "西安"), ("上海", "北京"), ("深圳", "杭州"), ("广州", "成都"), ("南京", "武汉"))
        ],
        "distractor_overload": [
            (f"查{city}当前天气", "call", "get_weather", {"city": city})
            for city in ("北京", "上海", "深圳", "杭州", "成都", "南京", "武汉", "天津", "重庆", "广州")
        ],
    }
    result = []
    index = 0
    for category, rows in prompts.items():
        for user, kind, name, arguments in rows:
            index += 1
            calls = ([{"name": name, "arguments": arguments}] if name else [])
            if category == "multi_call":
                calls.append({"name": name, "arguments": {"city": user.split("和", 1)[1][:2]}})
            result.append({"id": f"builtin-{index:03d}", "category": category, "user": user, "expected": {"kind": kind, "calls": calls}, "_tools": tools})
    return result
