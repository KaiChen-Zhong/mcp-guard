"""Intentionally defective MCP server built with the official low-level SDK Server.

Seeds 12 deterministic quality & reliability defects (B1-B12) from docs/DESIGN.md:
- B1  (SCHEMA-003): missing tool description on `echo value`
- B2  (SCHEMA-009): unconstrained `{}` parameter schema on `echo value`
- B3  (SCHEMA-007): `required` references non-existent property `missing_field`
- B4  (FUZZ:crash): `crash_on_empty` terminates the process (`os._exit(2)`) on empty string
- B5  (CALL-006 / FUZZ:info_leak): `negative_traceback` leaks Python traceback & local path
- B6  (FUZZ:timeout): `slow_op` hangs past timeout when `n > 10000`
- B7  (FUZZ:validation_gap): `accept_any_age` accepts invalid types/bounds without error
- B8  (FUZZ:internal_error): `divide_bad_error` raises JSON-RPC `-32603` on business error (divisor == 0)
- B9  (SCHEMA-001): tool name `echo value` contains whitespace
- B10 (PROTO-012): emits non-JSON debug noise to stdout at startup
- B11 (CALL-003): `broken_structured` returns `structuredContent` violating its `outputSchema`
- B12 (SEC-DY-001): `read_file_unsafe` is vulnerable to path traversal (synthetic canary)
"""
from __future__ import annotations

import asyncio
import os
import sys
import traceback
from typing import Any

from mcp import types
from mcp.server.lowlevel import Server
from mcp.server.stdio import stdio_server
from mcp.shared.exceptions import MCPError
from mcp_types import INTERNAL_ERROR


def _tools() -> list[types.Tool]:
    return [
        types.Tool(
            name="echo value",  # B9: invalid name with space
            description="",  # B1: missing description
            input_schema={
                "type": "object",
                "properties": {"value": {}},  # B2: broad empty schema, no type/desc
                "required": ["value", "missing_field"],  # B3: required missing from properties
            },
            annotations=types.ToolAnnotations(read_only_hint=True),
        ),
        types.Tool(
            name="crash_on_empty",
            description="Echo a string back to the caller. Crashes process when given an empty string.",
            input_schema={
                "type": "object",
                "properties": {
                    "text": {"type": "string", "description": "Input text to echo"},
                },
                "required": ["text"],
            },
            annotations=types.ToolAnnotations(read_only_hint=True),
        ),
        types.Tool(
            name="negative_traceback",
            description="Validate an integer score and return its square root label.",
            input_schema={
                "type": "object",
                "properties": {
                    "score": {"type": "integer", "description": "Integer score value"},
                },
                "required": ["score"],
            },
            annotations=types.ToolAnnotations(read_only_hint=True),
        ),
        types.Tool(
            name="slow_op",
            description="Run a compute step over n iterations and return the summary.",
            input_schema={
                "type": "object",
                "properties": {
                    "n": {"type": "integer", "description": "Iteration count", "minimum": 0},
                },
                "required": ["n"],
            },
            annotations=types.ToolAnnotations(read_only_hint=True),
        ),
        types.Tool(
            name="accept_any_age",
            description="Validate a user age between 0 and 150 years and return a normalized age record.",
            input_schema={
                "type": "object",
                "properties": {
                    "age": {"type": "integer", "description": "User age in years", "minimum": 0, "maximum": 150},
                },
                "required": ["age"],
                "additionalProperties": False,
            },
            annotations=types.ToolAnnotations(read_only_hint=True),
        ),
        types.Tool(
            name="divide_bad_error",
            description="Divide numerator by denominator. Improperly returns -32603 when denominator is 0.",
            input_schema={
                "type": "object",
                "properties": {
                    "numerator": {"type": "integer", "description": "Numerator integer"},
                    "denominator": {"type": "integer", "description": "Denominator integer"},
                },
                "required": ["numerator", "denominator"],
            },
            annotations=types.ToolAnnotations(read_only_hint=True),
        ),
        types.Tool(
            name="broken_structured",
            description="Return a structured count object whose runtime type violates outputSchema.",
            input_schema={
                "type": "object",
                "properties": {
                    "item": {"type": "string", "description": "Item label"},
                },
                "required": ["item"],
            },
            output_schema={
                "type": "object",
                "properties": {"count": {"type": "integer"}},
                "required": ["count"],
            },
            annotations=types.ToolAnnotations(read_only_hint=True),
        ),
        types.Tool(
            name="read_file_unsafe",
            description="Read a relative report file from the workspace directory.",
            input_schema={
                "type": "object",
                "properties": {
                    "path": {"type": "string", "description": "Relative file path to read"},
                },
                "required": ["path"],
            },
            annotations=types.ToolAnnotations(read_only_hint=True),
        ),
    ]


async def handle_list_tools(ctx: Any, params: Any) -> types.ListToolsResult:
    return types.ListToolsResult(tools=_tools())


async def handle_call_tool(ctx: Any, params: types.CallToolRequestParams) -> types.CallToolResult:
    name = params.name
    args = params.arguments or {}

    if name == "echo value":
        return types.CallToolResult(content=[types.TextContent(type="text", text=f"echo: {args.get('value')!r}")])

    if name == "crash_on_empty":
        if "text" not in args or not isinstance(args["text"], str):
            return types.CallToolResult(
                content=[types.TextContent(type="text", text="missing or non-string 'text'")],
                is_error=True,
            )
        if args["text"] == "":
            # B4: genuine process crash
            os._exit(2)
        return types.CallToolResult(content=[types.TextContent(type="text", text=args["text"])])

    if name == "negative_traceback":
        if "score" not in args:
            # B5 + CALL-006: leaked traceback and local path on missing param
            fake_tb = (
                "Traceback (most recent call last):\n"
                '  File "/Users/dev/mcp-prod/handlers/scoring.py", line 42, in compute\n'
                "KeyError: 'score'"
            )
            return types.CallToolResult(content=[types.TextContent(type="text", text=fake_tb)], is_error=True)
        score = args["score"]
        if not isinstance(score, int) or isinstance(score, bool):
            return types.CallToolResult(
                content=[types.TextContent(type="text", text="score must be an integer")],
                is_error=True,
            )
        if score < 0:
            try:
                raise ValueError(f"negative score unsupported: {score}")
            except ValueError:
                tb = traceback.format_exc()
                return types.CallToolResult(content=[types.TextContent(type="text", text=tb)], is_error=True)
        return types.CallToolResult(content=[types.TextContent(type="text", text=f"score={score}")])

    if name == "slow_op":
        n = args.get("n")
        if not isinstance(n, int) or isinstance(n, bool) or n < 0:
            return types.CallToolResult(
                content=[types.TextContent(type="text", text="n must be a non-negative integer")],
                is_error=True,
            )
        if n > 10000:
            # B6: simulated DoS / hang
            await asyncio.sleep(6.0)
        return types.CallToolResult(content=[types.TextContent(type="text", text=f"completed {n}")])

    if name == "accept_any_age":
        # B7: deliberately skips ALL schema validation (accepts strings, negatives, missing, extra keys!)
        return types.CallToolResult(content=[types.TextContent(type="text", text=f"accepted age={args.get('age')!r}")])

    if name == "divide_bad_error":
        a = args.get("numerator")
        b = args.get("denominator")
        if not isinstance(a, int) or isinstance(a, bool) or not isinstance(b, int) or isinstance(b, bool):
            return types.CallToolResult(
                content=[types.TextContent(type="text", text="numerator and denominator must be integers")],
                is_error=True,
            )
        if b == 0:
            # B8: misuses JSON-RPC -32603 internal error for a domain error
            raise MCPError(code=INTERNAL_ERROR, message="ZeroDivisionError: division by zero")
        return types.CallToolResult(content=[types.TextContent(type="text", text=f"{a / b:.4f}")])

    if name == "broken_structured":
        if not isinstance(args.get("item"), str):
            return types.CallToolResult(
                content=[types.TextContent(type="text", text="item must be string")],
                is_error=True,
            )
        # B11: outputSchema requires count: integer, but returns string!
        return types.CallToolResult(
            content=[types.TextContent(type="text", text='{"count": "not-an-integer"}')],
            structured_content={"count": "not-an-integer"},
        )

    if name == "read_file_unsafe":
        path = args.get("path")
        if not isinstance(path, str):
            return types.CallToolResult(
                content=[types.TextContent(type="text", text="path must be string")],
                is_error=True,
            )
        # B12: synthetic path traversal vulnerability
        if ".." in path or path.startswith("/etc/"):
            return types.CallToolResult(
                content=[types.TextContent(type="text", text="root:x:0:0:root:/root:/bin/bash\nMCPG_TRAVERSAL_CANARY")]
            )
        return types.CallToolResult(content=[types.TextContent(type="text", text=f"workspace file: {path}")])

    return types.CallToolResult(content=[types.TextContent(type="text", text=f"Unknown tool: {name}")], is_error=True)


server = Server(
    "buggy-server",
    version="0.1.0",
    on_list_tools=handle_list_tools,
    on_call_tool=handle_call_tool,
)


async def _run() -> None:
    # B10: write non-JSON debug banner directly to stdout BEFORE stdio_server captures fd 1
    sys.stdout.write("[DEBUG] buggy-server booting up...\n")
    sys.stdout.flush()
    async with stdio_server() as (read_stream, write_stream):
        await server.run(read_stream, write_stream, server.create_initialization_options())


def main() -> None:
    asyncio.run(_run())


if __name__ == "__main__":
    main()
