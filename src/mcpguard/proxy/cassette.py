"""JSONL request/response cassette storage, secret redaction, and deterministic replay."""
from __future__ import annotations

import copy
import hashlib
import json
import re
import time
from collections import defaultdict, deque
from pathlib import Path
from typing import Any

SECRET_KEY = re.compile(r"(?:api[_-]?key|token|password|secret|authorization|cookie|private[_-]?key)", re.I)
SECRET_VALUE = re.compile(
    r"\b(?:sk-[A-Za-z0-9_.-]{16,}(?<![.-])|(?:AKIA|ASIA)[0-9A-Z]{16}|"
    r"github_pat_[A-Za-z0-9_]{20,}|"
    r"gh[pousr]_[A-Za-z0-9]{20,}|eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)\b"
)

DEFAULT_IGNORED_PATHS: tuple[str, ...] = ("params._meta", "params.cursor")


def redact(value: Any, parent_key: str = "") -> Any:
    if SECRET_KEY.search(parent_key):
        return "<REDACTED>"
    if isinstance(value, dict):
        return {key: redact(item, key) for key, item in value.items()}
    if isinstance(value, list):
        return [redact(item, parent_key) for item in value]
    if isinstance(value, str):
        return SECRET_VALUE.sub("<REDACTED>", value)
    return value


def _delete_dotted_path(obj: Any, dotted: str) -> None:
    """Remove a nested key such as ``params.arguments.timestamp`` or ``arguments.nonce``."""
    parts = [p for p in dotted.split(".") if p]
    if not parts or not isinstance(obj, dict):
        return
    # Allow shorthand `arguments.foo` to match `params.arguments.foo`
    if parts[0] != "params" and parts[0] not in obj and isinstance(obj.get("params"), dict):
        parts = ["params", *parts]
    cur: Any = obj
    for key in parts[:-1]:
        if isinstance(cur, dict) and key in cur:
            cur = cur[key]
        else:
            return
    if isinstance(cur, dict):
        cur.pop(parts[-1], None)


def fingerprint(
    message: dict[str, Any],
    ignored_paths: tuple[str, ...] = DEFAULT_IGNORED_PATHS,
) -> str:
    """Stable SHA-256 request fingerprint ignoring JSON-RPC envelope ids and configured volatile paths."""
    normalized = {key: copy.deepcopy(value) for key, value in message.items() if key not in {"id", "jsonrpc"}}
    for path in ignored_paths:
        _delete_dotted_path(normalized, path)
    canonical = json.dumps(normalized, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class Cassette:
    def __init__(self, path: str | Path):
        self.path = Path(path)

    def initialize(self, target: dict[str, Any] | None = None, server_info: dict[str, Any] | None = None) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        header = {
            "type": "header",
            "version": 1,
            "created_at": time.time(),
            "target": target or {},
            "server_info": server_info or {},
        }
        with self.path.open("w", encoding="utf-8") as stream:
            stream.write(json.dumps(header, ensure_ascii=False) + "\n")

    def record(
        self,
        request: dict[str, Any],
        response: dict[str, Any],
        latency_ms: float = 0.0,
        *,
        ignored_paths: tuple[str, ...] = DEFAULT_IGNORED_PATHS,
    ) -> dict[str, Any]:
        entry = {
            "type": "interaction",
            "seq": self._next_seq(),
            "method": request.get("method"),
            "fingerprint": fingerprint(request, ignored_paths=ignored_paths),
            "request": redact(request),
            "response": redact(response),
            "latency_ms": round(latency_ms, 3),
        }
        with self.path.open("a", encoding="utf-8") as stream:
            stream.write(json.dumps(entry, ensure_ascii=False, sort_keys=True) + "\n")
        return entry

    def record_notification(self, direction: str, message: dict[str, Any]) -> None:
        if not self.path.exists():
            self.initialize()
        entry = {"type": "notification", "direction": direction, "message": redact(message), "ts": time.time()}
        with self.path.open("a", encoding="utf-8") as stream:
            stream.write(json.dumps(entry, ensure_ascii=False, sort_keys=True) + "\n")

    def _next_seq(self) -> int:
        if not self.path.exists():
            self.initialize()
            return 0
        with self.path.open(encoding="utf-8") as stream:
            count = sum(
                1
                for line in stream
                if line.strip() and json.loads(line).get("type") == "interaction"
            )
        return count

    def interactions(self) -> list[dict[str, Any]]:
        if not self.path.exists():
            raise FileNotFoundError(self.path)
        return [
            record
            for line in self.path.read_text(encoding="utf-8").splitlines()
            if line.strip() and (record := json.loads(line)).get("type") == "interaction"
        ]

    def notifications(self) -> list[dict[str, Any]]:
        if not self.path.exists():
            return []
        return [
            record
            for line in self.path.read_text(encoding="utf-8").splitlines()
            if line.strip() and (record := json.loads(line)).get("type") == "notification"
        ]


class ReplayServer:
    """Deterministic in-memory MCP replay engine backed by a JSONL cassette.

    Modes:
    - ``strict=True``: cassette miss or exhausted sequence returns JSON-RPC error ``-32000``.
    - ``strict=False``: exhausted sequences repeat the last recorded response.
    - ``fallback_client`` (``record_new`` mode): on cassette miss, forwards live to upstream
      ``MCPClient`` and appends the new interaction to the cassette for future offline replays.
    """

    def __init__(
        self,
        cassette: str | Path | Cassette,
        *,
        strict: bool = True,
        ignored_paths: tuple[str, ...] = DEFAULT_IGNORED_PATHS,
        fallback_client: Any = None,
    ):
        self.cassette = cassette if isinstance(cassette, Cassette) else Cassette(cassette)
        self.strict = strict
        self.ignored_paths = tuple(ignored_paths)
        self.fallback_client = fallback_client
        self.records: dict[str, deque[dict[str, Any]]] = defaultdict(deque)
        for record in self.cassette.interactions():
            # Re-hash using active ignored_paths so --match-ignore works even on previously recorded cassettes
            req = record.get("request")
            fp = fingerprint(req, ignored_paths=self.ignored_paths) if isinstance(req, dict) else record["fingerprint"]
            self.records[fp].append(record)
        self.hits = 0
        self.recorded_new = 0
        self.misses: list[dict[str, Any]] = []
        self.last_records: dict[str, dict[str, Any]] = {}

    def handle(self, message: dict[str, Any]) -> dict[str, Any] | None:
        if "id" not in message:
            # Notification (e.g. notifications/initialized) — no response expected
            return None
        key = fingerprint(message, ignored_paths=self.ignored_paths)
        entries = self.records.get(key)
        if entries:
            record = entries.popleft()
            self.last_records[key] = record
        elif not self.strict and key in self.last_records:
            record = self.last_records[key]
        elif self.fallback_client is not None:
            return self._record_from_upstream(message, key)
        else:
            self.misses.append({"method": str(message.get("method")), "fingerprint": key[:12]})
            if self.strict:
                return {
                    "jsonrpc": "2.0",
                    "id": message.get("id"),
                    "error": {"code": -32000, "message": f"cassette miss for {message.get('method')}"},
                }
            return None
        self.hits += 1
        response = copy.deepcopy(record["response"])
        response["id"] = message.get("id")
        return response

    def _record_from_upstream(self, message: dict[str, Any], key: str) -> dict[str, Any]:
        method = str(message.get("method", ""))
        params = message.get("params")
        resp = self.fallback_client.request(method, params)
        entry = self.cassette.record(message, resp.raw, resp.latency_ms, ignored_paths=self.ignored_paths)
        self.last_records[key] = entry
        self.recorded_new += 1
        out = copy.deepcopy(resp.raw)
        out["id"] = message.get("id")
        return out

    def stats(self) -> dict[str, Any]:
        total = self.hits + len(self.misses) + self.recorded_new
        return {
            "hits": self.hits,
            "misses": len(self.misses),
            "recorded_new": self.recorded_new,
            "hit_rate": round(self.hits / total, 4) if total else 0.0,
            "ignored_paths": list(self.ignored_paths),
            "miss_details": self.misses,
        }

    def write_stats(self, path: str | Path) -> Path:
        out = Path(path)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(self.stats(), ensure_ascii=False, indent=2), encoding="utf-8")
        return out
