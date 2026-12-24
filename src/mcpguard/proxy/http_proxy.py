"""Streamable HTTP MCP replay server backed by a JSONL cassette."""
from __future__ import annotations

import secrets
from typing import Any

import uvicorn
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route

from mcpguard.proxy.cassette import DEFAULT_IGNORED_PATHS, ReplayServer


def create_replay_app(
    cassette_path: str,
    *,
    strict: bool = True,
    ignored_paths: tuple[str, ...] = DEFAULT_IGNORED_PATHS,
    endpoint_path: str = "/mcp",
) -> Starlette:
    """Build a Starlette ASGI app speaking Streamable HTTP MCP from a recorded cassette."""
    sessions: dict[str, ReplayServer] = {}

    def _get_session(request: Request, is_init: bool) -> tuple[str, ReplayServer]:
        sid = request.headers.get("mcp-session-id")
        if is_init or not sid or sid not in sessions:
            sid = sid or secrets.token_hex(12)
            sessions[sid] = ReplayServer(cassette_path, strict=strict, ignored_paths=ignored_paths)
        return sid, sessions[sid]

    async def handle_mcp(request: Request) -> Response:
        if request.method == "DELETE":
            sid = request.headers.get("mcp-session-id")
            if sid:
                sessions.pop(sid, None)
            return Response(status_code=204)

        try:
            payload: Any = await request.json()
        except Exception:
            return JSONResponse(
                {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}},
                status_code=400,
            )

        is_batch = isinstance(payload, list)
        messages = payload if is_batch else [payload]
        is_init = any(isinstance(m, dict) and m.get("method") == "initialize" for m in messages)
        sid, replay = _get_session(request, is_init)

        replies: list[dict[str, Any]] = []
        for msg in messages:
            if not isinstance(msg, dict):
                continue
            if "id" not in msg:
                continue
            rep = replay.handle(msg)
            if rep is not None:
                replies.append(rep)

        headers = {"Mcp-Session-Id": sid}
        if not replies:
            return Response(status_code=202, headers=headers)
        body = replies if is_batch else replies[0]
        return JSONResponse(body, status_code=200, headers=headers)

    async def handle_stats(request: Request) -> JSONResponse:
        return JSONResponse({"sessions": {sid: srv.stats() for sid, srv in sessions.items()}})

    return Starlette(
        routes=[
            Route(endpoint_path, handle_mcp, methods=["POST", "DELETE"]),
            Route("/_stats", handle_stats, methods=["GET"]),
        ]
    )


def serve_replay_http(
    cassette_path: str,
    *,
    host: str = "127.0.0.1",
    port: int = 8766,
    strict: bool = True,
    ignored_paths: tuple[str, ...] = DEFAULT_IGNORED_PATHS,
) -> int:
    app = create_replay_app(cassette_path, strict=strict, ignored_paths=ignored_paths)
    uvicorn.run(app, host=host, port=port, log_level="warning")
    return 0
