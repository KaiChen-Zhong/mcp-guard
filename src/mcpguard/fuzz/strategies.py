"""JSON Schema Draft 2020-12 -> Hypothesis SearchStrategy compiler.

Supports three fuzzing modes:
- ``valid``: strictly schema-compliant typical inputs
- ``boundary``: schema-compliant extreme/edge inputs (0, -1, empty strings, Unicode/RTL, large ints, min/max bounds)
- ``invalid``: single-mutation schema-violating inputs (missing required, wrong type, out-of-range, extra keys, deep nesting)
"""
from __future__ import annotations

import datetime as dt
import math
from typing import Any

from hypothesis import strategies as st
from jsonschema import Draft202012Validator, FormatChecker
from referencing import Registry

UNICODE_BOUNDARIES: tuple[str, ...] = (
    "",
    " ",
    "0",
    "🧪🔥测试",
    "\u202eabc",
    "a\u200bb",
    "\"'\\\n\t",
)

INT_BOUNDARIES: tuple[int, ...] = (0, 1, -1, -100, 100, -100000, 100000, 2**31 - 1, -(2**31))
FLOAT_BOUNDARIES: tuple[float, ...] = (0.0, -0.0, 1.0, -1.0, 1e-6, -1e-6, 1e6, -1e6)


def _merge_all_of(schema: dict[str, Any], root: dict[str, Any]) -> dict[str, Any]:
    merged: dict[str, Any] = {k: v for k, v in schema.items() if k != "allOf"}
    props = dict(merged.get("properties") or {})
    required = list(merged.get("required") or [])
    for sub in schema.get("allOf") or []:
        resolved = _resolve_ref(sub, root)
        if not isinstance(resolved, dict):
            continue
        if "properties" in resolved:
            props.update(resolved["properties"])
        if "required" in resolved:
            for req in resolved["required"]:
                if req not in required:
                    required.append(req)
        for k, v in resolved.items():
            if k not in ("properties", "required", "allOf"):
                merged.setdefault(k, v)
    if props:
        merged["properties"] = props
    if required:
        merged["required"] = required
    return merged


def _resolve_ref(schema: Any, root: dict[str, Any]) -> Any:
    if isinstance(schema, dict) and "$ref" in schema:
        ref = str(schema["$ref"])
        if ref.startswith("#/$defs/"):
            return root.get("$defs", {}).get(ref[8:], {})
        if ref.startswith("#/definitions/"):
            return root.get("definitions", {}).get(ref[14:], {})
    return schema


def validated_strategy(schema: dict[str, Any], mode: str) -> st.SearchStrategy[dict[str, Any]]:
    """Build a Hypothesis strategy whose generated values are verified against ``schema``."""
    Draft202012Validator.check_schema(schema)
    validator = Draft202012Validator(schema, format_checker=FormatChecker(), registry=Registry())
    values = strategy_for(schema, mode=mode)
    want_valid = mode != "invalid"
    return values.filter(lambda value: isinstance(value, dict) and validator.is_valid(value) == want_valid)


def strategy_for(
    schema: dict[str, Any],
    root: dict[str, Any] | None = None,
    mode: str = "valid",
    depth: int = 0,
) -> st.SearchStrategy[Any]:
    root = root or schema
    if depth > 6:
        return st.none()
    if mode == "invalid":
        return invalid_strategy(schema, root)

    schema = _resolve_ref(schema, root)
    if not isinstance(schema, dict):
        return st.none()
    if "allOf" in schema:
        schema = _merge_all_of(schema, root)

    if "const" in schema:
        base: st.SearchStrategy[Any] = st.just(schema["const"])
    elif schema.get("enum"):
        base = st.sampled_from(list(schema["enum"]))
    elif schema.get("anyOf") or schema.get("oneOf"):
        variants = schema.get("anyOf") or schema.get("oneOf")
        base = st.one_of(*(strategy_for(x, root, mode, depth + 1) for x in variants))
    else:
        typ = schema.get("type")
        if isinstance(typ, list):
            base = st.one_of(*(strategy_for({**schema, "type": x}, root, mode, depth + 1) for x in typ))
        elif typ == "object" or "properties" in schema:
            props = schema.get("properties") or {}
            required = set(schema.get("required") or [])
            req_map = {k: strategy_for(v, root, mode, depth + 1) for k, v in props.items() if k in required}
            opt_map = {k: strategy_for(v, root, mode, depth + 1) for k, v in props.items() if k not in required}
            base = st.fixed_dictionaries(req_map, optional=opt_map)
        elif typ == "array":
            minimum = int(schema.get("minItems", 0))
            maximum = min(int(schema.get("maxItems", 12)), max(minimum, 6), 12)
            item_strat = strategy_for(schema.get("items", {}), root, mode, depth + 1)
            base = st.lists(item_strat, min_size=minimum, max_size=maximum)
            if mode == "boundary" and minimum == 0:
                base = st.one_of(st.just([]), base)
        elif typ == "integer":
            base = _integer_strategy(schema, mode)
        elif typ == "number":
            base = _number_strategy(schema, mode)
        elif typ == "boolean":
            base = st.booleans()
        elif typ == "null":
            base = st.none()
        elif typ == "string":
            base = _string_strategy(schema, mode)
        else:
            base = st.one_of(st.none(), st.booleans(), st.integers(-100, 100), st.text(max_size=24))
    return _boundary_bias(base, schema, mode)


def _integer_strategy(schema: dict[str, Any], mode: str) -> st.SearchStrategy[int]:
    lo = -math.inf
    hi = math.inf
    if "minimum" in schema:
        lo = max(lo, math.ceil(schema["minimum"]))
    if "exclusiveMinimum" in schema:
        lo = max(lo, math.floor(schema["exclusiveMinimum"]) + 1)
    if "maximum" in schema:
        hi = min(hi, math.floor(schema["maximum"]))
    if "exclusiveMaximum" in schema:
        hi = min(hi, math.ceil(schema["exclusiveMaximum"]) - 1)

    default_lo = -100000 if mode == "boundary" else -100
    default_hi = 100000 if mode == "boundary" else 100
    min_val = int(lo) if lo != -math.inf else min(default_lo, int(hi) if hi != math.inf else default_lo)
    max_val = int(hi) if hi != math.inf else max(default_hi, min_val)
    if min_val > max_val:
        max_val = min_val

    mult = schema.get("multipleOf")
    if isinstance(mult, int) and mult > 0:
        q_lo = math.ceil(min_val / mult)
        q_hi = math.floor(max_val / mult)
        if q_lo <= q_hi:
            base = st.integers(min_value=q_lo, max_value=q_hi).map(lambda q: q * mult)
        else:
            base = st.integers(min_value=min_val, max_value=max_val)
    else:
        base = st.integers(min_value=min_val, max_value=max_val)

    if mode == "boundary":
        edge_candidates = [v for v in (*INT_BOUNDARIES, min_val, max_val, min_val + 1, max_val - 1) if min_val <= v <= max_val]
        if isinstance(mult, int) and mult > 0:
            edge_candidates = [v for v in edge_candidates if v % mult == 0]
        if edge_candidates:
            return st.one_of(st.sampled_from(list(dict.fromkeys(edge_candidates))), base)
    return base


def _number_strategy(schema: dict[str, Any], mode: str) -> st.SearchStrategy[float]:
    lo = -math.inf
    hi = math.inf
    if "minimum" in schema:
        lo = max(lo, float(schema["minimum"]))
    if "exclusiveMinimum" in schema:
        lo = max(lo, math.nextafter(float(schema["exclusiveMinimum"]), math.inf))
    if "maximum" in schema:
        hi = min(hi, float(schema["maximum"]))
    if "exclusiveMaximum" in schema:
        hi = min(hi, math.nextafter(float(schema["exclusiveMaximum"]), -math.inf))

    default_lo = -1e6 if mode == "boundary" else -100.0
    default_hi = 1e6 if mode == "boundary" else 100.0
    min_val = lo if lo != -math.inf else min(default_lo, hi if hi != math.inf else default_lo)
    max_val = hi if hi != math.inf else max(default_hi, min_val)
    base = st.floats(min_value=min_val, max_value=max_val, allow_nan=False, allow_infinity=False)
    if mode == "boundary":
        edges = [v for v in (*FLOAT_BOUNDARIES, min_val, max_val) if min_val <= v <= max_val]
        if edges:
            return st.one_of(st.sampled_from(list(dict.fromkeys(edges))), base)
    return base


def _string_strategy(schema: dict[str, Any], mode: str) -> st.SearchStrategy[str]:
    minimum = int(schema.get("minLength", 0))
    raw_max = schema.get("maxLength")
    maximum = min(int(raw_max), 256) if raw_max is not None else max(minimum, 64)
    if maximum < minimum:
        maximum = minimum

    if "pattern" in schema:
        base = st.from_regex(schema["pattern"], fullmatch=True)
    elif schema.get("format") == "date":
        base = st.dates().map(dt.date.isoformat)
    elif schema.get("format") == "date-time":
        base = st.datetimes(timezones=st.just(dt.timezone.utc)).map(dt.datetime.isoformat)
    elif schema.get("format") == "uuid":
        base = st.uuids().map(str)
    elif schema.get("format") == "email":
        base = st.emails()
    elif schema.get("format") == "uri":
        base = st.sampled_from(["https://example.invalid/", "http://localhost:8080/health"])
    else:
        base = st.text(min_size=minimum, max_size=maximum)
        if mode == "boundary":
            edges = [s for s in UNICODE_BOUNDARIES if minimum <= len(s) <= maximum]
            if minimum > 0:
                edges.append("a" * minimum)
            if raw_max is not None and int(raw_max) <= 256:
                edges.append("a" * int(raw_max))
            if edges:
                return st.one_of(st.sampled_from(list(dict.fromkeys(edges))), base)
    return base


def _boundary_bias(base: st.SearchStrategy[Any], schema: dict[str, Any], mode: str) -> st.SearchStrategy[Any]:
    if mode != "boundary":
        return base
    extras = [schema[key] for key in ("default",) if key in schema]
    return st.one_of(*(st.just(v) for v in extras), base) if extras else base


def _deep_nested(depth: int = 25) -> dict[str, Any]:
    node: dict[str, Any] = {"leaf": "x"}
    for _ in range(depth):
        node = {"nested": node}
    return node


def invalid_strategy(schema: dict[str, Any], root: dict[str, Any]) -> st.SearchStrategy[dict[str, Any]]:
    """Generate structured single-mutation inputs violating at least one schema constraint."""
    props = schema.get("properties") or {}
    required = list(schema.get("required") or [])
    strict_additional = schema.get("additionalProperties") is False

    @st.composite
    def mutated(draw: st.DrawFn) -> dict[str, Any]:
        original = draw(strategy_for(schema, root, mode="valid"))
        if not isinstance(original, dict):
            return {"_invalid": None}
        result = dict(original)

        mutation_kinds = ["wrong_type"]
        if required:
            mutation_kinds.append("drop_required")
        if props:
            mutation_kinds.append("out_of_bounds")
        if strict_additional:
            mutation_kinds.append("extra_field")

        kind = draw(st.sampled_from(mutation_kinds))

        if kind == "drop_required" and required:
            result.pop(draw(st.sampled_from(required)), None)
            return result

        if kind == "extra_field" and strict_additional:
            result["_mcpguard_unexpected_field"] = draw(st.sampled_from(["bad", 123, None]))
            return result

        if props:
            field = draw(st.sampled_from(list(props.keys())))
            spec = _resolve_ref(props[field], root)
            spec = spec if isinstance(spec, dict) else {}
            if kind == "out_of_bounds":
                oob = _out_of_bounds_candidates(spec)
                if oob:
                    result[field] = draw(st.sampled_from(oob))
                    return result
            result[field] = draw(st.sampled_from(_wrong_type_candidates(spec)))
            return result

        result["_mcpguard_unexpected_field"] = None
        return result

    return mutated()


def _out_of_bounds_candidates(spec: dict[str, Any]) -> list[Any]:
    out: list[Any] = []
    typ = spec.get("type")
    if "enum" in spec:
        out.append("__MCPGUARD_INVALID_ENUM__")
    if "const" in spec:
        out.append("__MCPGUARD_NOT_CONST__")
    if typ in ("integer", "number"):
        if "minimum" in spec:
            out.append(spec["minimum"] - 1)
        if "exclusiveMinimum" in spec:
            out.append(spec["exclusiveMinimum"])
        if "maximum" in spec:
            out.append(spec["maximum"] + 1)
        if "exclusiveMaximum" in spec:
            out.append(spec["exclusiveMaximum"])
    elif typ == "string":
        if spec.get("minLength", 0) > 0:
            out.append("")
        if "maxLength" in spec and int(spec["maxLength"]) <= 4096:
            out.append("x" * (int(spec["maxLength"]) + 1))
        if "pattern" in spec:
            out.append("!!!INVALID_PATTERN!!!")
        if "format" in spec:
            out.append("not-a-valid-" + str(spec["format"]))
    elif typ == "array":
        if spec.get("minItems", 0) > 0:
            out.append([])
        if "maxItems" in spec and int(spec["maxItems"]) <= 20:
            out.append([None] * (int(spec["maxItems"]) + 1))
    return out


def _wrong_type_candidates(spec: dict[str, Any]) -> list[Any]:
    typ = spec.get("type")
    pool: list[Any] = [
        None,
        True,
        -1,
        3.14159,
        "invalid_string",
        "",
        "../../etc/passwd",
        "; echo injected",
        "' OR '1'='1",
        [],
        {},
        _deep_nested(20),
    ]
    if typ == "string":
        return [None, 12345, True, [], {}, _deep_nested(15)]
    if typ in ("integer", "number"):
        return [None, "not_a_number", True, [], {}, ""]
    if typ == "boolean":
        return [None, "yes", 123, [], {}]
    if typ == "array":
        return [None, "not_an_array", 123, {}]
    if typ == "object":
        return [None, "not_an_object", 123, []]
    return pool


def example(schema: dict[str, Any], mode: str = "valid") -> Any:
    """Draw a single example from ``strategy_for``."""
    return strategy_for(schema, mode=mode).example()
