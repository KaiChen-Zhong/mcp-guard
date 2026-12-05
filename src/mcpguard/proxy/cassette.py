"""JSONL request/response cassette storage and deterministic replay."""
from __future__ import annotations

import hashlib
import json
import re
import time
from collections import defaultdict, deque
from pathlib import Path
from typing import Any

SECRET_KEY = re.compile(r"(?:api[_-]?key|token|password|secret|authorization)", re.I)
SECRET_VALUE = re.compile(r"\b(?:sk-[A-Za-z0-9_-]{16,}|AKIA[0-9A-Z]{16}|eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)\b")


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


def fingerprint(message: dict[str, Any], ignored_paths: tuple[str, ...] = ("params._meta", "params.cursor")) -> str:
    normalized = {key: value for key, value in message.items() if key not in {"id", "jsonrpc"}}
    params = normalized.get("params")
    if isinstance(params, dict):
        params = dict(params)
        for path in ignored_paths:
            prefix = "params."
            if path.startswith(prefix):
                params.pop(path[len(prefix):], None)
        normalized["params"] = params
    canonical = json.dumps(normalized, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(canonical.encode()).hexdigest()


class Cassette:
    def __init__(self, path: str | Path):
        self.path = Path(path)

    def record(self, request: dict[str, Any], response: dict[str, Any], latency_ms: float = 0.0) -> None:
        record = {"type": "interaction", "seq": self._next_seq(), "method": request.get("method"), "fingerprint": fingerprint(request), "request": redact(request), "response": redact(response), "latency_ms": round(latency_ms, 3)}
        with self.path.open("a", encoding="utf-8") as stream:
            stream.write(json.dumps(record, ensure_ascii=False, sort_keys=True) + "\n")

    def initialize(self, target: dict[str, Any] | None = None) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.open("w", encoding="utf-8") as stream:
            stream.write(json.dumps({"type": "header", "version": 1, "created_at": time.time(), "target": target or {}}, ensure_ascii=False) + "\n")

    def _next_seq(self) -> int:
        if not self.path.exists():
            self.initialize()
            return 0
        count = sum(1 for line in self.path.open(encoding="utf-8") if line.strip()) - 1
        return max(0, count)

    def interactions(self) -> list[dict[str, Any]]:
        if not self.path.exists():
            raise FileNotFoundError(self.path)
        return [record for line in self.path.read_text(encoding="utf-8").splitlines() if (record := json.loads(line)).get("type") == "interaction"]


class ReplayServer:
    def __init__(self, cassette: str | Path | Cassette, *, strict: bool = True):
        self.cassette = cassette if isinstance(cassette, Cassette) else Cassette(cassette)
        self.strict = strict
        self.records: dict[str, deque[dict[str, Any]]] = defaultdict(deque)
        for record in self.cassette.interactions():
            self.records[record["fingerprint"]].append(record)
        self.hits = 0
        self.misses: list[str] = []
        self.last_records: dict[str, dict[str, Any]] = {}

    def handle(self, message: dict[str, Any]) -> dict[str, Any] | None:
        key = fingerprint(message)
        entries = self.records.get(key)
        if entries:
            record = entries.popleft()
            self.last_records[key] = record
        elif not self.strict and key in self.last_records:
            record = self.last_records[key]
        else:
            self.misses.append(str(message.get("method")))
            if self.strict:
                return {"jsonrpc": "2.0", "id": message.get("id"), "error": {"code": -32000, "message": "cassette miss"}}
            return None
        self.hits += 1
        response = json.loads(json.dumps(record["response"]))
        response["id"] = message.get("id")
        return response

    def stats(self) -> dict[str, Any]:
        total = self.hits + len(self.misses)
        return {"hits": self.hits, "misses": len(self.misses), "hit_rate": self.hits / total if total else 0.0, "miss_methods": self.misses}
