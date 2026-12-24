"""Schema-driven Hypothesis fuzzing engine with live shrinking and crash recovery."""
from __future__ import annotations

import hashlib
import json
import re
import time
from typing import Any

from hypothesis import HealthCheck, Phase, given, seed, settings
from hypothesis.errors import FlakyFailure, Unsatisfiable
from jsonschema import Draft202012Validator
from referencing import Registry

from mcpguard.contract.checks import check_call_result, check_error_leakage
from mcpguard.core.policy import ExecutionPolicy
from mcpguard.fuzz.strategies import validated_strategy
from mcpguard.model import Finding, Report

# Sentinel exception used to invoke Hypothesis's native shrinking phase for a single newly discovered bug
class _BugDiscovered(Exception):
    def __init__(self, signature: str):
        self.signature = signature
        super().__init__(signature)


def _eval_oracle(
    tool: dict[str, Any],
    mode: str,
    result: Any,
    timeout: float,
) -> tuple[str, str, str] | None:
    """Evaluate 8-category fuzz oracle; return (kind, severity, detail) or None."""
    name = str(tool.get("name", ""))
    if result.crashed:
        return ("crash", "critical", result.text or "server process crashed")
    if result.timed_out:
        return ("timeout", "high", f"call exceeded {timeout:.1f}s timeout")
    if result.protocol_error:
        code = result.protocol_error.get("code")
        if code == -32603:
            return ("internal_error", "high", result.text or "JSON-RPC -32603 internal error")
        if mode != "invalid" and code == -32602:
            return ("false_reject", "medium", f"valid/boundary input rejected with -32602: {result.text}")
        if not isinstance(code, int) or not isinstance(result.protocol_error.get("message"), str):
            return ("protocol_violation", "high", f"malformed JSON-RPC error object: {result.protocol_error!r}")
        return None
    if result.result is None:
        return ("protocol_violation", "high", "response contained neither result nor error")

    # Check protocol shape & outputSchema
    call_issues = check_call_result(name, result.result, output_schema=tool.get("outputSchema"))
    for issue in call_issues:
        if issue.rule_id == "CALL-002":
            return ("protocol_violation", "high", f"{issue.title}: {issue.detail}")
        if issue.rule_id == "CALL-003":
            return ("output_schema_violation", "medium", f"{issue.title}: {issue.detail}")

    # Invalid input accepted as success -> validation_gap
    if mode == "invalid" and not result.is_error:
        return ("validation_gap", "medium", "schema-invalid input was accepted with isError=false")

    # Traceback / local path leakage
    leak = check_error_leakage(result.text, tool=name)
    if leak:
        if result.is_error and "traceback" in result.text.lower():
            return ("internal_error", "high", _redact_report_text(result.text[:400]))
        return ("info_leak", "medium", f"exposed internal path or traceback ({_redact_report_text(leak.detail[:120])})")

    return None


def fuzz_tool(
    client: Any,
    tool: dict[str, Any],
    *,
    examples: int = 20,
    modes: tuple[str, ...] = ("valid", "boundary", "invalid"),
    timeout: float | None = None,
    random_seed: int = 0,
    max_bugs_per_mode: int = 4,
    enable_shrink: bool = True,
) -> tuple[list[Finding], dict[str, int]]:
    """Fuzz a single tool across ``modes`` using live Hypothesis execution & native shrinking."""
    name = str(tool.get("name", ""))
    schema = tool.get("inputSchema") if isinstance(tool.get("inputSchema"), dict) else {"type": "object", "properties": {}}
    call_timeout = timeout if timeout is not None else min(float(client.target.request_timeout), 2.5)

    findings: list[Finding] = []
    mode_counts: dict[str, int] = {mode: 0 for mode in modes}
    known_signatures: set[str] = set()

    # Pre-validate schema before compiling Hypothesis strategies
    try:
        Draft202012Validator.check_schema(schema)
    except Exception as exc:
        findings.append(
            Finding(
                f"FUZZ-SCHEMA:{name}",
                "fuzz",
                "FUZZ-SCHEMA",
                "medium",
                "invalid inputSchema skipped by fuzzer",
                str(exc).split("\n", 1)[0],
                name,
            )
        )
        return findings, mode_counts

    for mode in modes:
        try:
            strategy = validated_strategy(schema, mode)
        except Exception as exc:
            findings.append(
                Finding(
                    f"FUZZ-SCHEMA:{name}:{mode}",
                    "fuzz",
                    "FUZZ-SCHEMA",
                    "medium",
                    "schema strategy compilation failed",
                    type(exc).__name__,
                    name,
                )
            )
            continue

        remaining = examples
        for attempt in range(max_bugs_per_mode):
            if remaining <= 0:
                break
            state: dict[str, Any] = {
                "active_sig": None,
                "kind": None,
                "severity": None,
                "detail": None,
                "initial_args": None,
                "best_args": None,
                "shrink_steps": 0,
                "elapsed_ms": 0.0,
                "calls_this_run": 0,
                "max_shrink_calls": 18,
            }

            phases = (Phase.generate, Phase.shrink) if enable_shrink else (Phase.generate,)

            @seed(random_seed + attempt * 997)
            @settings(
                max_examples=remaining,
                deadline=None,
                database=None,
                phases=phases,
                report_multiple_bugs=False,
                suppress_health_check=[
                    HealthCheck.filter_too_much,
                    HealthCheck.too_slow,
                    HealthCheck.data_too_large,
                ],
            )
            @given(strategy)
            def run_case(arguments: dict[str, Any]) -> None:
                # Cap expensive shrink calls for slow timeouts/crashes while still allowing Hypothesis final replay
                if state["active_sig"] is not None:
                    cap = 2 if state["kind"] == "timeout" else (6 if state["kind"] == "crash" else state["max_shrink_calls"])
                    if state["shrink_steps"] >= cap and arguments != state["best_args"]:
                        return

                state["calls_this_run"] += 1
                mode_counts[mode] += 1
                started = time.perf_counter()
                result = client.call_tool(name, arguments, timeout=call_timeout)
                elapsed = (time.perf_counter() - started) * 1000.0
                if result.crashed:
                    try:
                        client.restart()
                    except Exception:
                        pass

                verdict = _eval_oracle(tool, mode, result, call_timeout)
                if verdict is None:
                    return
                kind, severity, detail = verdict
                sig = hashlib.sha1(f"{name}|{kind}|{_normalize(detail)}".encode()).hexdigest()[:12]

                # Already reported in an earlier Hypothesis run -> ignore so we discover new bugs
                if sig in known_signatures:
                    return

                matched = False
                if state["active_sig"] is None:
                    state["active_sig"] = sig
                    state["kind"] = kind
                    state["severity"] = severity
                    state["detail"] = detail
                    state["initial_args"] = arguments
                    state["best_args"] = arguments
                    state["elapsed_ms"] = elapsed
                    matched = True
                elif sig == state["active_sig"]:
                    state["shrink_steps"] += 1
                    if _serialized_size(arguments) <= _serialized_size(state["best_args"]):
                        state["best_args"] = arguments
                        state["detail"] = detail
                        state["elapsed_ms"] = elapsed
                    matched = True

                # Single raise site so Hypothesis recognizes consistent origin during shrinking
                if matched:
                    raise _BugDiscovered(sig)

            try:
                run_case()
                # Completed without finding any new bug -> done with this mode
                break
            except Unsatisfiable:
                findings.append(
                    Finding(
                        f"FUZZ-SCHEMA:{name}:{mode}",
                        "fuzz",
                        "FUZZ-SCHEMA",
                        "info",
                        "no sample generated for mode",
                        f"schema could not satisfy mode='{mode}' (e.g. completely unconstrained schema)",
                        name,
                    )
                )
                break
            except (_BugDiscovered, FlakyFailure):
                if state["active_sig"] is None:
                    break
                sig = state["active_sig"]
                known_signatures.add(sig)
                best_args = state["best_args"]
                initial_args = state["initial_args"]
                repro_json = json.dumps(best_args, ensure_ascii=False)
                findings.append(
                    Finding(
                        id=f"FUZZ-{sig}",
                        module="fuzz",
                        rule_id=state["kind"],
                        severity=state["severity"],
                        title=f"{state['kind']} found in {name}",
                        detail=str(state["detail"])[:1000],
                        tool=name,
                        evidence={
                            "mode": mode,
                            "elapsed_ms": round(state["elapsed_ms"], 2),
                            "shrinking": {
                                "enabled": enable_shrink,
                                "shrink_steps": state["shrink_steps"],
                                "initial_arguments": initial_args,
                                "shrunk_arguments": best_args,
                                "size_before": _serialized_size(initial_args),
                                "size_after": _serialized_size(best_args),
                            },
                        },
                        owasp=["LLM10"] if state["kind"] == "timeout" else (["LLM02"] if state["kind"] == "info_leak" else []),
                        repro={
                            "tool": name,
                            "arguments": best_args,
                            "cli": f"mcpguard call --stdio \"...\" {name} '{repro_json}'",
                        },
                    )
                )
                remaining = max(0, remaining - max(1, state["calls_this_run"] - state["shrink_steps"]))

    return findings, mode_counts


def run_fuzz(
    client: Any,
    *,
    examples: int = 15,
    modes: tuple[str, ...] = ("valid", "boundary", "invalid"),
    timeout: float | None = None,
    random_seed: int = 0,
    policy: ExecutionPolicy | None = None,
    enable_shrink: bool = True,
) -> Report:
    policy = policy or ExecutionPolicy()
    report = Report("fuzz", target=client.target.to_dict())
    try:
        tools = client.list_tools()
    except Exception as exc:
        report.add(Finding("FUZZ-000", "fuzz", "FUZZ-000", "critical", "cannot list tools", str(exc)))
        return report.finalize()

    stats: dict[str, int] = {mode: 0 for mode in modes}
    skipped_tools: list[str] = []
    fuzzed_tools = 0
    for tool in tools:
        name = str(tool.get("name", ""))
        if not policy.allows(tool):
            skipped_tools.append(name)
            continue
        fuzzed_tools += 1
        tool_findings, counts = fuzz_tool(
            client,
            tool,
            examples=examples,
            modes=modes,
            timeout=timeout,
            random_seed=random_seed,
            enable_shrink=enable_shrink,
        )
        for item in tool_findings:
            report.add(item)
        for m, c in counts.items():
            stats[m] = stats.get(m, 0) + c

    shrunk_count = sum(
        1
        for f in report.findings
        if isinstance(f.evidence.get("shrinking"), dict)
        and f.evidence["shrinking"].get("size_after", 0) < f.evidence["shrinking"].get("size_before", 0)
    )
    report.stats = {
        "examples": stats,
        "total_calls": sum(stats.values()),
        "fuzzed_tools": fuzzed_tools,
        "unique_findings": len(report.findings),
        "shrunk_counterexamples": shrunk_count,
        "skipped_tools": skipped_tools,
        "shrinking_enabled": enable_shrink,
    }
    return report.finalize()


def _serialized_size(obj: Any) -> int:
    try:
        return len(json.dumps(obj, ensure_ascii=False))
    except Exception:
        return len(repr(obj))


def _normalize(value: str) -> str:
    return re.sub(r"(?:/[^\s\"']+|\d+|0x[0-9a-f]+)", "<value>", value, flags=re.I)


def _redact_report_text(text: str) -> str:
    """Redact user home directory prefixes before persisting leak snippets into reports."""
    return re.sub(r"(/(?:Users|home)/)[^/\s\"']+", r"\1<user>", text)


def _samples(schema: dict[str, Any], mode: str, count: int, random_seed: int) -> list[dict[str, Any]]:
    """Deterministic sample extractor (useful for unit tests and strategy inspection)."""
    samples: list[dict[str, Any]] = []

    @seed(random_seed)
    @settings(
        max_examples=count,
        deadline=None,
        database=None,
        phases=(Phase.generate,),
        suppress_health_check=[HealthCheck.filter_too_much, HealthCheck.too_slow],
    )
    @given(validated_strategy(schema, mode))
    def collect(arguments: dict[str, Any]) -> None:
        samples.append(arguments)

    collect()
    return samples


__all__ = ["_samples", "fuzz_tool", "run_fuzz"]
