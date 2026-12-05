from __future__ import annotations

import hashlib
import json
import re
import time
from typing import Any

from hypothesis import HealthCheck, Phase, given, seed, settings
from hypothesis.errors import Unsatisfiable

from mcpguard.fuzz.strategies import validated_strategy
from mcpguard.contract.checks import is_safe_to_call
from mcpguard.model import Finding, Report


def run_fuzz(client: Any, *, examples: int = 10, modes: tuple[str, ...] = ("valid", "boundary", "invalid"),
             timeout: float | None = None, random_seed: int = 0) -> Report:
    report = Report("fuzz", target=client.target.to_dict())
    try:
        tools = client.list_tools()
    except Exception as exc:
        report.add(Finding("FUZZ-000", "fuzz", "FUZZ-000", "critical", "cannot list tools", str(exc)))
        return report.finalize()
    seen: set[str] = set()
    stats: dict[str, int] = {mode: 0 for mode in modes}
    skipped_tools = 0
    for tool in tools:
        if not is_safe_to_call(tool):
            skipped_tools += 1
            continue
        name = str(tool.get("name"))
        schema = tool.get("inputSchema") if isinstance(tool.get("inputSchema"), dict) else {"type": "object", "properties": {}}
        for mode in modes:
            try:
                samples = _samples(schema, mode, examples, random_seed)
            except Unsatisfiable:
                report.add(Finding(f"FUZZ-SCHEMA:{name}:{mode}", "fuzz", "FUZZ-SCHEMA", "info",
                                   "no sample generated for mode", mode, name))
                continue
            except Exception as exc:
                report.add(Finding(f"FUZZ-SCHEMA:{name}:{mode}", "fuzz", "FUZZ-SCHEMA", "medium",
                                   "schema strategy failed", type(exc).__name__, name))
                continue
            for args in samples:
                stats[mode] += 1
                started = time.perf_counter()
                result = client.call_tool(name, args, timeout=timeout)
                elapsed = (time.perf_counter() - started) * 1000
                kind: str | None = None
                severity = "medium"
                detail = ""
                if result.crashed:
                    kind, severity, detail = "crash", "critical", result.text
                elif result.timed_out:
                    kind, severity, detail = "timeout", "high", f"call exceeded {timeout or client.target.request_timeout}s"
                elif result.protocol_error:
                    code = result.protocol_error.get("code")
                    if code == -32603:
                        kind, severity, detail = "internal_error", "high", result.text
                    elif mode != "invalid" and code == -32602:
                        kind, severity, detail = "false_reject", "medium", result.text
                elif result.result is not None:
                    if mode == "invalid" and not result.is_error:
                        kind, severity, detail = "validation_gap", "medium", "invalid input was accepted"
                    elif any(x in result.text.lower() for x in ("traceback", "file \"/", "api_key=")):
                        kind, severity, detail = "info_leak", "medium", result.text[:500]
                if kind:
                    signature = hashlib.sha1(f"{name}|{kind}|{_normalize(detail)}".encode()).hexdigest()[:12]
                    if signature in seen:
                        continue
                    seen.add(signature)
                    report.add(Finding(f"FUZZ-{signature}", "fuzz", kind, severity, f"{kind} found in {name}", detail[:1000], name, {"mode": mode, "elapsed_ms": round(elapsed, 2)}, repro={"tool": name, "arguments": args}))
    report.stats = {"examples": stats, "unique_findings": len(report.findings), "skipped_non_destructive_tools": skipped_tools}
    return report.finalize()


def _normalize(value: str) -> str:
    return re.sub(r"(?:/[^ ]+|\d+|0x[0-9a-f]+)", "<value>", value, flags=re.I)


def _samples(schema: dict[str, Any], mode: str, count: int, random_seed: int) -> list[dict[str, Any]]:
    samples: list[dict[str, Any]] = []

    @seed(random_seed)
    @settings(max_examples=count, deadline=None, database=None, phases=(Phase.generate,),
              suppress_health_check=[HealthCheck.filter_too_much])
    @given(validated_strategy(schema, mode))
    def collect(arguments: dict[str, Any]) -> None:
        samples.append(arguments)

    collect()
    return samples
