"""A conservative JSON Schema to Hypothesis compiler."""
from __future__ import annotations

import datetime as dt
import math
import re
from typing import Any

from hypothesis import strategies as st
from jsonschema import Draft202012Validator, FormatChecker
from referencing import Registry


def validated_strategy(schema: dict[str, Any], mode: str) -> st.SearchStrategy[Any]:
    Draft202012Validator.check_schema(schema)
    validator = Draft202012Validator(schema, format_checker=FormatChecker(), registry=Registry())
    values = strategy_for(schema, mode=mode)
    return values.filter(lambda value: isinstance(value, dict) and validator.is_valid(value) == (mode != "invalid"))


def strategy_for(schema: dict[str, Any], root: dict[str, Any] | None = None, mode: str = "valid") -> st.SearchStrategy[Any]:
    root = root or schema
    if mode == "invalid":
        return invalid_strategy(schema, root)
    if "const" in schema:
        base = st.just(schema["const"])
    elif schema.get("enum"):
        base = st.sampled_from(schema["enum"])
    elif schema.get("anyOf") or schema.get("oneOf"):
        base = st.one_of(*(strategy_for(x, root, mode) for x in (schema.get("anyOf") or schema.get("oneOf"))))
    elif "$ref" in schema and str(schema["$ref"]).startswith("#/$defs/"):
        base = strategy_for(root.get("$defs", {}).get(str(schema["$ref"])[8:], {}), root, mode)
    else:
        typ = schema.get("type")
        if isinstance(typ, list):
            base = st.one_of(*(strategy_for({**schema, "type": x}, root, mode) for x in typ))
        elif typ == "object" or "properties" in schema:
            props = schema.get("properties") or {}
            required = set(schema.get("required") or [])
            base = st.fixed_dictionaries({k: strategy_for(v, root, mode) for k, v in props.items() if k in required}, optional={k: strategy_for(v, root, mode) for k, v in props.items() if k not in required})
            if schema.get("additionalProperties") is True:
                base = base.map(dict)
        elif typ == "array":
            minimum = schema.get("minItems", 0)
            base = st.lists(strategy_for(schema.get("items", {}), root, mode),
                            min_size=minimum, max_size=min(schema.get("maxItems", 20), max(minimum, 8), 20))
        elif typ == "integer":
            lower = max(math.ceil(schema.get("minimum", -math.inf)) if "minimum" in schema else -math.inf,
                        math.floor(schema["exclusiveMinimum"]) + 1 if "exclusiveMinimum" in schema else -math.inf)
            upper = min(math.floor(schema["maximum"]) if "maximum" in schema else math.inf,
                        math.ceil(schema["exclusiveMaximum"]) - 1 if "exclusiveMaximum" in schema else math.inf)
            base = st.integers(min_value=min(-100, upper) if lower == -math.inf else lower,
                               max_value=max(100, lower) if upper == math.inf else upper)
        elif typ == "number":
            lower = max(schema.get("minimum", -math.inf), math.nextafter(schema.get("exclusiveMinimum", -math.inf), math.inf) if "exclusiveMinimum" in schema else -math.inf)
            upper = min(schema.get("maximum", math.inf), math.nextafter(schema.get("exclusiveMaximum", math.inf), -math.inf) if "exclusiveMaximum" in schema else math.inf)
            base = st.floats(min_value=min(-100.0, upper) if lower == -math.inf else lower,
                             max_value=max(100.0, lower) if upper == math.inf else upper,
                             allow_nan=False, allow_infinity=False)
        elif typ == "boolean":
            base = st.booleans()
        elif typ == "null":
            base = st.none()
        elif typ == "string":
            minimum = schema.get("minLength", 0)
            if "pattern" in schema:
                base = st.from_regex(schema["pattern"])
            elif schema.get("format") == "date":
                base = st.dates().map(dt.date.isoformat)
            elif schema.get("format") == "date-time":
                base = st.datetimes(timezones=st.just(dt.timezone.utc)).map(dt.datetime.isoformat)
            elif schema.get("format") == "uuid":
                base = st.uuids().map(str)
            elif schema.get("format") == "email":
                base = st.emails()
            elif schema.get("format") == "uri":
                base = st.just("https://example.invalid/")
            else:
                base = st.text(min_size=minimum, max_size=min(schema.get("maxLength", 200), max(minimum, 80), 200))
        else:
            base = st.one_of(st.none(), st.booleans(), st.integers(-100, 100), st.text(max_size=20))
    return _boundary_filter(base, schema, mode)


def _boundary_filter(base: st.SearchStrategy[Any], schema: dict[str, Any], mode: str) -> st.SearchStrategy[Any]:
    if mode != "boundary":
        return base
    values = [schema[key] for key in ("minimum", "maximum", "default") if key in schema]
    if schema.get("type") == "string":
        values.extend("a" * schema[key] for key in ("minLength", "maxLength") if key in schema and schema[key] <= 200)
    return st.one_of(*(st.just(value) for value in values), base) if values else base


def invalid_strategy(schema: dict[str, Any], root: dict[str, Any]) -> st.SearchStrategy[Any]:
    @st.composite
    def mutated(draw: st.DrawFn) -> dict[str, Any]:
        original = draw(strategy_for(schema, root))
        fields = list(schema.get("properties", {}))
        field = draw(st.sampled_from([*fields, "_unexpected_field"]))
        result = dict(original)
        if field in result and draw(st.booleans()):
            result.pop(field)
        else:
            result[field] = draw(st.sampled_from([None, False, -1, 0, "sample", "", [], {}]))
        return result

    return mutated()


def example(schema: dict[str, Any], mode: str = "valid") -> Any:
    """Draw one reproducible-ish example without exposing Hypothesis internals."""
    return strategy_for(schema, mode=mode).example()
