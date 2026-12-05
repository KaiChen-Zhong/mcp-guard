"""Synchronous raw JSON-RPC MCP client used by every MCP-Guard module."""
from __future__ import annotations

import itertools
import json
import queue
import threading
import time
from dataclasses import dataclass, field
from typing import Any

from mcpguard.core.errors import ProtocolViolation, RequestTimeout, ServerCrashed
from mcpguard.core.target import Target
from mcpguard.core.transport import Transport, make_transport

CLIENT_PROTOCOL_VERSION = "2025-06-18"
KNOWN_PROTOCOL_VERSIONS = ("2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25", "2026-07-28")


@dataclass
class Response:
    """A JSON-RPC response as observed on the wire (not validated)."""

    id: Any
    raw: dict[str, Any]
    latency_ms: float
    method: str

    @property
    def result(self) -> Any:
        return self.raw.get("result")

    @property
    def error(self) -> dict[str, Any] | None:
        e = self.raw.get("error")
        return e if isinstance(e, dict) else (None if e is None else {"code": None, "message": str(e)})

    @property
    def ok(self) -> bool:
        return "result" in self.raw and "error" not in self.raw


@dataclass
class CallResult:
    tool: str
    arguments: Any
    response: Response | None
    latency_ms: float
    crashed: bool = False
    timed_out: bool = False
    crash: ServerCrashed | None = None

    @property
    def protocol_error(self) -> dict[str, Any] | None:
        return self.response.error if self.response else None

    @property
    def result(self) -> dict[str, Any] | None:
        if self.response and isinstance(self.response.result, dict):
            return self.response.result
        return None

    @property
    def is_error(self) -> bool:
        r = self.result
        return bool(r and r.get("isError"))

    @property
    def text(self) -> str:
        """Concatenated text of content blocks (or error message)."""
        if self.protocol_error:
            e = self.protocol_error
            return f"{e.get('message', '')} {json.dumps(e.get('data'), ensure_ascii=False) if e.get('data') is not None else ''}".strip()
        r = self.result or {}
        parts: list[str] = []
        for block in r.get("content") or []:
            if isinstance(block, dict):
                if block.get("type") == "text":
                    parts.append(str(block.get("text", "")))
                elif block.get("type") == "resource" and isinstance(block.get("resource"), dict):
                    parts.append(str(block["resource"].get("text", "")))
        if r.get("structuredContent") is not None:
            parts.append(json.dumps(r["structuredContent"], ensure_ascii=False))
        return "\n".join(parts)

    @property
    def succeeded(self) -> bool:
        return self.result is not None and not self.is_error and not self.protocol_error


@dataclass
class ServerSnapshot:
    init_result: dict[str, Any] = field(default_factory=dict)
    protocol_version: str | None = None
    capabilities: dict[str, Any] = field(default_factory=dict)
    server_info: dict[str, Any] = field(default_factory=dict)


class MCPClient:
    """Raw, observable MCP client.

    Usage::

        with MCPClient(Target.stdio("python -m server")) as c:
            tools = c.list_tools()
            r = c.call_tool("add", {"a": 1, "b": 2})
    """

    def __init__(self, target: Target, client_name: str = "mcp-guard", protocol_version: str = CLIENT_PROTOCOL_VERSION):
        self.target = target
        self.client_name = client_name
        self.requested_protocol_version = protocol_version
        self.transport: Transport | None = None
        self._ids = itertools.count(1)
        self._pending: dict[Any, Any] = {}
        self.notifications: list[dict[str, Any]] = []
        self.noise_lines: list[str] = []
        self.invalid_messages: list[str] = []
        self.unmatched_responses: list[dict[str, Any]] = []
        self.server_requests: list[dict[str, Any]] = []
        self.snapshot = ServerSnapshot()
        self.initialize_response: Response | None = None
        self.latencies: list[tuple[str, float]] = []
        self.restarts = 0
        self._lock = threading.RLock()
        self.initialized = False

    # lifecycle -------------------------------------------------------
    def __enter__(self) -> "MCPClient":
        self.start()
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()

    def start(self, initialize: bool = True) -> "MCPClient":
        self.transport = make_transport(self.target)
        self.transport.start()
        if initialize:
            self.initialize()
        return self

    def restart(self) -> None:
        self.close()
        self.restarts += 1
        self.initialized = False
        self._pending.clear()
        self.start()

    def close(self) -> None:
        if self.transport:
            try:
                self.transport.close()
            finally:
                self.transport = None

    @property
    def alive(self) -> bool:
        return bool(self.transport and self.transport.alive())

    def ensure_alive(self) -> None:
        if not self.alive:
            self.restart()

    # protocol --------------------------------------------------------
    def initialize(self) -> Response:
        resp = self.request(
            "initialize",
            {
                "protocolVersion": self.requested_protocol_version,
                "capabilities": {},
                "clientInfo": {"name": self.client_name, "version": "0.1.0"},
            },
            timeout=self.target.init_timeout,
        )
        self.initialize_response = resp
        if resp.ok and isinstance(resp.result, dict):
            res = resp.result
            self.snapshot = ServerSnapshot(
                init_result=res,
                protocol_version=res.get("protocolVersion"),
                capabilities=res.get("capabilities") or {},
                server_info=res.get("serverInfo") or {},
            )
            if self.transport and isinstance(res.get("protocolVersion"), str):
                self.transport.set_protocol_version(res["protocolVersion"])
            self.notify("notifications/initialized")
            self.initialized = True
        return resp

    def next_id(self) -> int:
        return next(self._ids)

    def notify(self, method: str, params: dict[str, Any] | None = None) -> None:
        msg: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            msg["params"] = params
        self.send_raw(json.dumps(msg))

    def send_raw(self, text: str) -> None:
        if not self.transport:
            raise RuntimeError("client not started")
        self.transport.send_text(text)

    def request(self, method: str, params: dict[str, Any] | None = None, timeout: float | None = None,
                id_override: Any = None) -> Response:
        rid = self.next_id() if id_override is None else id_override
        msg: dict[str, Any] = {"jsonrpc": "2.0", "id": rid, "method": method}
        if params is not None:
            msg["params"] = params
        return self.request_raw(json.dumps(msg, ensure_ascii=False), rid, method, timeout)

    def request_raw(self, text: str, rid: Any, method: str = "?", timeout: float | None = None) -> Response:
        """Send arbitrary text and wait for a response whose id == rid."""
        timeout = self.target.request_timeout if timeout is None else timeout
        with self._lock:
            t0 = time.perf_counter()
            self.send_raw(text)
            raw = self._wait_for(rid, timeout, method)
            latency = (time.perf_counter() - t0) * 1000
            self.latencies.append((method, latency))
            return Response(id=rid, raw=raw, latency_ms=latency, method=method)

    def drain(self, wait: float = 0.2) -> list[Any]:
        """Collect anything that arrives within ``wait`` seconds (used for id-less probes)."""
        got: list[Any] = []
        end = time.monotonic() + wait
        while time.monotonic() < end:
            try:
                item = self.transport.recv(max(0.01, end - time.monotonic()))  # type: ignore[union-attr]
            except queue.Empty:
                break
            self._dispatch_side(item)
            if item.kind == "msg":
                got.append(item.message)
        return got

    def _dispatch_side(self, item: Any) -> None:
        if item.kind == "noise":
            self.noise_lines.append(item.raw)
        elif item.kind == "invalid":
            self.invalid_messages.append(item.raw)

    def _wait_for(self, rid: Any, timeout: float, method: str) -> dict[str, Any]:
        assert self.transport
        deadline = time.monotonic() + timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise RequestTimeout(method, timeout)
            try:
                item = self.transport.recv(remaining)
            except queue.Empty:
                raise RequestTimeout(method, timeout) from None
            if item.kind != "msg":
                self._dispatch_side(item)
                continue
            msgs = item.message if isinstance(item.message, list) else [item.message]
            for m in msgs:
                if not isinstance(m, dict):
                    self.invalid_messages.append(json.dumps(m))
                    continue
                if "method" in m and "id" in m and "result" not in m and "error" not in m:
                    self._answer_server_request(m)
                    continue
                if "method" in m and "id" not in m:
                    self.notifications.append(m)
                    continue
                if m.get("id") == rid and type(m.get("id")) is type(rid):
                    return m
                if str(m.get("id")) == str(rid) or (m.get("id") is None and "error" in m):
                    # id echoed with a different type (e.g. "1" vs 1) or null-id error
                    return m
                self.unmatched_responses.append(m)

    def _answer_server_request(self, m: dict[str, Any]) -> None:
        self.server_requests.append(m)
        if m.get("method") == "ping":
            reply: dict[str, Any] = {"jsonrpc": "2.0", "id": m["id"], "result": {}}
        elif m.get("method") == "roots/list":
            reply = {"jsonrpc": "2.0", "id": m["id"], "result": {"roots": []}}
        else:
            reply = {"jsonrpc": "2.0", "id": m["id"], "error": {"code": -32601, "message": "Method not found"}}
        try:
            self.send_raw(json.dumps(reply))
        except Exception:
            pass

    # convenience -----------------------------------------------------
    def _paginate(self, method: str, key: str, max_pages: int = 50) -> list[dict[str, Any]]:
        items: list[dict[str, Any]] = []
        cursor = None
        seen_cursors: set[str] = set()
        for _ in range(max_pages):
            params = {"cursor": cursor} if cursor else None
            r = self.request(method, params)
            if not r.ok or not isinstance(r.result, dict):
                err = r.error or {}
                raise ProtocolViolation(f"{method} failed: {err.get('code')} {err.get('message')}", json.dumps(r.raw))
            page = r.result.get(key)
            if not isinstance(page, list):
                raise ProtocolViolation(f"{method} result.{key} is not a list", json.dumps(r.raw))
            items.extend(x for x in page if isinstance(x, dict))
            cursor = r.result.get("nextCursor")
            if not cursor or cursor in seen_cursors:
                break
            seen_cursors.add(cursor)
        return items

    def list_tools(self) -> list[dict[str, Any]]:
        return self._paginate("tools/list", "tools")

    def list_resources(self) -> list[dict[str, Any]]:
        return self._paginate("resources/list", "resources")

    def list_prompts(self) -> list[dict[str, Any]]:
        return self._paginate("prompts/list", "prompts")

    def read_resource(self, uri: str) -> Response:
        return self.request("resources/read", {"uri": uri})

    def ping(self) -> Response:
        return self.request("ping")

    def call_tool(self, name: str, arguments: Any = None, timeout: float | None = None,
                  auto_restart: bool = True) -> CallResult:
        """Call a tool and never raise for server misbehaviour: crashes/timeouts are reported in the result."""
        if auto_restart:
            self.ensure_alive()
        params: dict[str, Any] = {"name": name}
        if arguments is not None:
            params["arguments"] = arguments
        t0 = time.perf_counter()
        try:
            resp = self.request("tools/call", params, timeout=timeout)
            return CallResult(name, arguments, resp, resp.latency_ms)
        except ServerCrashed as e:
            return CallResult(name, arguments, None, (time.perf_counter() - t0) * 1000, crashed=True, crash=e)
        except RequestTimeout:
            res = CallResult(name, arguments, None, (time.perf_counter() - t0) * 1000, timed_out=True)
            if auto_restart:  # server state is unknown after a hang
                try:
                    self.restart()
                except Exception:
                    pass
            return res
