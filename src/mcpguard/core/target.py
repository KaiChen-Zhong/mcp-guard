"""Target description: how to reach the MCP server under test."""
from __future__ import annotations

import shlex
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml


@dataclass
class Target:
    transport: str = "stdio"  # stdio | http
    command: list[str] = field(default_factory=list)
    env: dict[str, str] = field(default_factory=dict)
    cwd: str | None = None
    url: str | None = None
    headers: dict[str, str] = field(default_factory=dict)
    init_timeout: float = 15.0
    request_timeout: float = 5.0

    @classmethod
    def stdio(cls, command: str | list[str], **kw: Any) -> "Target":
        if isinstance(command, str):
            command = shlex.split(command)
        return cls(transport="stdio", command=list(command), **kw)

    @classmethod
    def http(cls, url: str, **kw: Any) -> "Target":
        return cls(transport="http", url=url, **kw)

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "Target":
        d = dict(d)
        if "stdio" in d:  # shorthand: {stdio: "python -m x"}
            return cls.stdio(d.pop("stdio"), **_known(d))
        if "http" in d:
            return cls.http(d.pop("http"), **_known(d))
        transport = d.get("transport", "stdio")
        cmd = d.get("command", [])
        if isinstance(cmd, str):
            cmd = shlex.split(cmd)
        timeouts = d.get("timeouts", {}) or {}
        return cls(
            transport=transport,
            command=list(cmd),
            env=dict(d.get("env") or {}),
            cwd=d.get("cwd"),
            url=d.get("url"),
            headers=dict(d.get("headers") or {}),
            init_timeout=float(timeouts.get("initialize", d.get("init_timeout", 15.0))),
            request_timeout=float(timeouts.get("request", d.get("request_timeout", 5.0))),
        )

    @classmethod
    def from_config(cls, path: str | Path) -> "Target":
        data = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
        t = data.get("target", data)
        if "timeouts" in data and "timeouts" not in t:
            t = {**t, "timeouts": data["timeouts"]}
        return cls.from_dict(t)

    def describe(self) -> str:
        if self.transport == "stdio":
            return "stdio: " + " ".join(shlex.quote(c) for c in self.command)
        return f"http: {self.url}"

    def to_dict(self) -> dict[str, Any]:
        return {
            "transport": self.transport,
            "command": self.command,
            "url": self.url,
            "cwd": self.cwd,
        }


def _known(d: dict[str, Any]) -> dict[str, Any]:
    allowed = {"env", "cwd", "headers", "init_timeout", "request_timeout"}
    return {k: v for k, v in d.items() if k in allowed}
