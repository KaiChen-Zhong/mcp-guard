"""Raw transports for MCP.

The transports deliberately do *not* use the official SDK client: a testing tool
must observe the exact bytes on the wire (stdout noise, missing ``jsonrpc``
fields, wrong ids...) which a validating SDK client would hide or reject.
"""
from __future__ import annotations

import collections
import json
import os
import queue
import subprocess
import threading
import time
from dataclasses import dataclass, field
from typing import Any

import httpx

from mcpguard.core.errors import ServerCrashed, TransportError
from mcpguard.core.target import Target


@dataclass
class WireEvent:
    direction: str  # c2s | s2c | noise | invalid
    raw: str
    ts: float = field(default_factory=time.time)
    parsed: Any = None


@dataclass
class Inbound:
    kind: str  # msg | noise | invalid
    raw: str
    message: Any = None


class Transport:
    target: Target

    def __init__(self, target: Target):
        self.target = target
        self.inbox: "queue.Queue[Inbound]" = queue.Queue()
        self.wire: list[WireEvent] = []
        self._wire_lock = threading.Lock()
        self.max_wire_events = 20000

    def _log(self, ev: WireEvent) -> None:
        with self._wire_lock:
            if len(self.wire) < self.max_wire_events:
                self.wire.append(ev)

    # interface -------------------------------------------------------
    def start(self) -> None:  # pragma: no cover - interface
        raise NotImplementedError

    def send_text(self, text: str) -> None:  # pragma: no cover - interface
        raise NotImplementedError

    def alive(self) -> bool:  # pragma: no cover - interface
        raise NotImplementedError

    def close(self) -> None:  # pragma: no cover - interface
        raise NotImplementedError

    def stderr_tail(self, n: int = 60) -> str:
        return ""

    def crash_info(self) -> ServerCrashed:
        return ServerCrashed(None, self.stderr_tail())

    def set_protocol_version(self, version: str) -> None:
        pass

    def recv(self, timeout: float) -> Inbound:
        """Block for the next inbound item; raise ServerCrashed if the peer died."""
        deadline = time.monotonic() + timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise queue.Empty
            try:
                return self.inbox.get(timeout=min(remaining, 0.05))
            except queue.Empty:
                if not self.alive() and self.inbox.empty():
                    raise self.crash_info()


class StdioTransport(Transport):
    def __init__(self, target: Target):
        super().__init__(target)
        self.proc: subprocess.Popen[bytes] | None = None
        self._stderr: collections.deque[str] = collections.deque(maxlen=400)
        self._write_lock = threading.Lock()

    def start(self) -> None:
        env = {**os.environ, **self.target.env}
        env.setdefault("PYTHONUNBUFFERED", "1")
        try:
            self.proc = subprocess.Popen(
                self.target.command,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                cwd=self.target.cwd,
                env=env,
                bufsize=0,
            )
        except OSError as e:
            raise TransportError(f"failed to spawn {self.target.command}: {e}") from e
        threading.Thread(target=self._read_stdout, daemon=True).start()
        threading.Thread(target=self._read_stderr, daemon=True).start()

    def _read_stdout(self) -> None:
        assert self.proc and self.proc.stdout
        for raw_line in iter(self.proc.stdout.readline, b""):
            line = raw_line.decode("utf-8", errors="replace").rstrip("\r\n")
            if not line.strip():
                continue
            try:
                msg = json.loads(line)
            except json.JSONDecodeError:
                self._log(WireEvent("noise", line))
                self.inbox.put(Inbound("noise", line))
                continue
            if isinstance(msg, (dict, list)):
                self._log(WireEvent("s2c", line, parsed=msg))
                self.inbox.put(Inbound("msg", line, msg))
            else:
                self._log(WireEvent("invalid", line, parsed=msg))
                self.inbox.put(Inbound("invalid", line, msg))

    def _read_stderr(self) -> None:
        assert self.proc and self.proc.stderr
        for raw_line in iter(self.proc.stderr.readline, b""):
            self._stderr.append(raw_line.decode("utf-8", errors="replace").rstrip("\r\n"))

    def send_text(self, text: str) -> None:
        if not self.proc or self.proc.stdin is None:
            raise TransportError("transport not started")
        if self.proc.poll() is not None:
            raise self.crash_info()
        data = (text.rstrip("\n") + "\n").encode("utf-8")
        try:
            with self._write_lock:
                self.proc.stdin.write(data)
                self.proc.stdin.flush()
        except (BrokenPipeError, OSError) as e:
            raise self.crash_info() from e
        try:
            parsed = json.loads(text)
        except Exception:
            parsed = None
        self._log(WireEvent("c2s", text, parsed=parsed))

    def alive(self) -> bool:
        return self.proc is not None and self.proc.poll() is None

    def stderr_tail(self, n: int = 60) -> str:
        return "\n".join(list(self._stderr)[-n:])

    def crash_info(self) -> ServerCrashed:
        rc = self.proc.poll() if self.proc else None
        time.sleep(0.05)  # let stderr reader drain
        return ServerCrashed(rc, self.stderr_tail())

    def close(self) -> None:
        p = self.proc
        if not p:
            return
        try:
            if p.stdin:
                p.stdin.close()
        except OSError:
            pass
        try:
            p.wait(timeout=2)
        except subprocess.TimeoutExpired:
            p.terminate()
            try:
                p.wait(timeout=2)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait(timeout=2)
        for s in (p.stdout, p.stderr):
            try:
                if s:
                    s.close()
            except OSError:
                pass


class HttpTransport(Transport):
    """Streamable HTTP client transport (POST per message, JSON or SSE replies)."""

    def __init__(self, target: Target):
        super().__init__(target)
        self.session_id: str | None = None
        self.protocol_version: str | None = None
        self._client: httpx.Client | None = None
        self._dead = False
        self._last_error = ""
        self.last_status: int | None = None

    def start(self) -> None:
        self._client = httpx.Client(timeout=httpx.Timeout(self.target.request_timeout + 30, connect=5.0))

    def set_protocol_version(self, version: str) -> None:
        self.protocol_version = version

    def _headers(self) -> dict[str, str]:
        h = {
            "Accept": "application/json, text/event-stream",
            "Content-Type": "application/json",
            **self.target.headers,
        }
        if self.session_id:
            h["Mcp-Session-Id"] = self.session_id
        if self.protocol_version:
            h["MCP-Protocol-Version"] = self.protocol_version
        return h

    def send_text(self, text: str) -> None:
        assert self._client is not None, "transport not started"
        assert self.target.url
        try:
            parsed = json.loads(text)
        except Exception:
            parsed = None
        self._log(WireEvent("c2s", text, parsed=parsed))
        if self._dead:
            raise self.crash_info()
        # POST in a worker thread so the client-side request timeout applies to HTTP too
        t = threading.Thread(target=self._post_safe, args=(text, parsed), daemon=True)
        t.start()
        if isinstance(parsed, dict) and "method" in parsed and "id" not in parsed:
            t.join(self.target.request_timeout)

    def _post_safe(self, text: str, parsed: Any) -> None:
        try:
            self._post(text, parsed)
        except ServerCrashed:
            pass
        except Exception as e:  # pragma: no cover - defensive
            self._push_invalid(f"client-side error: {e!r}")

    def _post(self, text: str, parsed: Any) -> None:
        assert self._client is not None and self.target.url
        try:
            with self._client.stream("POST", self.target.url, content=text.encode(), headers=self._headers()) as r:
                self.last_status = r.status_code
                sid = r.headers.get("mcp-session-id")
                if sid:
                    self.session_id = sid
                ctype = r.headers.get("content-type", "")
                if r.status_code == 202:
                    return
                if "text/event-stream" in ctype:
                    self._consume_sse(r, parsed)
                    return
                body = r.read().decode("utf-8", errors="replace")
        except httpx.TransportError as e:
            self._dead = True
            self._last_error = repr(e)
            raise ServerCrashed(None, "", f"HTTP transport error: {e!r}") from e
        if not body.strip():
            if r.status_code >= 400:
                self._push_invalid(f"HTTP {r.status_code} with empty body")
            return
        self._push_text(body, status=r.status_code)

    def _consume_sse(self, r: httpx.Response, request: Any) -> None:
        want_id = request.get("id") if isinstance(request, dict) else None
        data_lines: list[str] = []
        for line in r.iter_lines():
            if line == "":
                if data_lines:
                    payload = "\n".join(data_lines)
                    data_lines = []
                    msg = self._push_text(payload)
                    if want_id is not None and isinstance(msg, dict) and msg.get("id") == want_id and (
                        "result" in msg or "error" in msg
                    ):
                        return
                continue
            if line.startswith("data:"):
                data_lines.append(line[5:].lstrip())
        if data_lines:
            self._push_text("\n".join(data_lines))

    def _push_text(self, text: str, status: int | None = None) -> Any:
        try:
            msg = json.loads(text)
        except json.JSONDecodeError:
            self._log(WireEvent("noise", text))
            self.inbox.put(Inbound("noise", text))
            return None
        msgs = msg if isinstance(msg, list) else [msg]
        for m in msgs:
            if isinstance(m, dict):
                self._log(WireEvent("s2c", json.dumps(m), parsed=m))
                self.inbox.put(Inbound("msg", json.dumps(m), m))
            else:
                self._push_invalid(json.dumps(m))
        return msg

    def _push_invalid(self, raw: str) -> None:
        self._log(WireEvent("invalid", raw))
        self.inbox.put(Inbound("invalid", raw))

    def alive(self) -> bool:
        return not self._dead

    def crash_info(self) -> ServerCrashed:
        return ServerCrashed(None, "", self._last_error)

    def close(self) -> None:
        if self._client is None:
            return
        if self.session_id and self.target.url and not self._dead:
            try:
                self._client.delete(self.target.url, headers=self._headers(), timeout=2)
            except Exception:
                pass
        self._client.close()
        self._client = None


def make_transport(target: Target) -> Transport:
    if target.transport == "stdio":
        return StdioTransport(target)
    if target.transport == "http":
        return HttpTransport(target)
    raise ValueError(f"unknown transport {target.transport}")
