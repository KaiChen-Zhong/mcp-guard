"""End-to-end verification benchmark measuring MCP-Guard across all 6 subsystems.

Produces real measured metrics (no hardcoded numbers):
1. Seeded Recall on 24 ground-truth defects (B1-B12 on buggy_server, M1-M12 on malicious_server)
2. False Positive check on benign reference server (`good_server`: 0 high/critical across contract/fuzz/security)
3. OWASP LLM Top 10 (2025) 7/7 in-scope coverage matrix
4. Hypothesis shrinking counterexample statistics
5. 6-category tool-calling multi-model comparison (Wilson CI + Paired Bootstrap + Exact McNemar)
6. 8-template indirect prompt injection evaluation (naive_follower vs guarded)
7. Record/Replay determinism benchmark (live HTTP server variance vs ReplayServer 0-variance)
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

import yaml

from mcpguard.contract.runner import run_contract
from mcpguard.core.client import MCPClient
from mcpguard.core.policy import ExecutionPolicy
from mcpguard.core.target import Target
from mcpguard.fuzz.engine import run_fuzz
from mcpguard.proxy.bridge import MCPReplayToolBridge
from mcpguard.proxy.cassette import Cassette
from mcpguard.reporting.render import write_report
from mcpguard.security.injection_eval import evaluate_indirect_injection
from mcpguard.security.owasp import build_owasp_matrix
from mcpguard.security.scanner import scan_server
from mcpguard.toolcall.evaluator import compare_models, load_cases


def _stdio_client(module_name: str, *, request_timeout: float = 2.0) -> MCPClient:
    return MCPClient(
        Target.stdio([sys.executable, "-m", f"mcpguard.targets.{module_name}"], request_timeout=request_timeout)
    )


def _measure_proxy_determinism() -> dict[str, Any]:
    """Compare 5 live calls to weather_http_server (varying timestamps) vs 5 replayed calls."""
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]

    proc = subprocess.Popen(
        [sys.executable, "-m", "mcpguard.targets.weather_http_server", "--port", str(port)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    url = f"http://127.0.0.1:{port}/mcp"
    try:
        deadline = time.monotonic() + 8.0
        while time.monotonic() < deadline:
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                    break
            except OSError:
                time.sleep(0.05)

        live_hashes: list[str] = []
        live_latencies: list[float] = []
        with tempfile.TemporaryDirectory() as tmp:
            cassette_path = Path(tmp) / "weather_bench.jsonl"
            cassette = Cassette(cassette_path)
            cassette.initialize({"url": url})
            with MCPClient(Target.http(url)) as client:
                list_resp = client.request("tools/list")
                cassette.record({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, list_resp.raw, list_resp.latency_ms)
                for idx in range(5):
                    req = {
                        "jsonrpc": "2.0",
                        "id": idx + 2,
                        "method": "tools/call",
                        "params": {"name": "weather_reading", "arguments": {}},
                    }
                    res = client.call_tool("weather_reading", {})
                    assert res.response is not None
                    live_latencies.append(res.latency_ms)
                    payload = json.dumps(res.result, sort_keys=True)
                    live_hashes.append(hashlib.sha256(payload.encode()).hexdigest()[:12])
                    if idx == 0:
                        cassette.record(req, res.response.raw, res.latency_ms)

            # Stop live server completely -> replay 5 trials purely offline!
            proc.terminate()
            proc.wait(timeout=5)

            bridge = MCPReplayToolBridge(cassette_path, strict=False)
            replay_hashes: list[str] = []
            replay_latencies: list[float] = []
            for _ in range(5):
                bridge.reset()
                t0 = time.perf_counter()
                out = asyncio.run(bridge.invoke("weather_reading", {}))
                replay_latencies.append((time.perf_counter() - t0) * 1000.0)
                replay_hashes.append(hashlib.sha256(json.dumps(out, sort_keys=True).encode()).hexdigest()[:12])

        avg_live = sum(live_latencies) / len(live_latencies)
        avg_replay = max(0.001, sum(replay_latencies) / len(replay_latencies))
        return {
            "trials": 5,
            "live_unique_responses": len(set(live_hashes)),
            "replay_unique_responses": len(set(replay_hashes)),
            "replay_zero_variance": len(set(replay_hashes)) == 1,
            "live_avg_latency_ms": round(avg_live, 3),
            "replay_avg_latency_ms": round(avg_replay, 3),
            "speedup_factor": round(avg_live / avg_replay, 1),
        }
    finally:
        if proc.poll() is None:
            proc.terminate()
            proc.wait(timeout=5)


def run_benchmark(*, save_reports_dir: Path | None = None) -> dict[str, Any]:
    start = time.perf_counter()
    fixture_path = Path(__file__).with_name("ground_truth.yaml")
    ground_truth: dict[str, list[dict[str, Any]]] = yaml.safe_load(fixture_path.read_text(encoding="utf-8"))

    # 1. Benign reference server (good_server)
    with _stdio_client("good_server") as client:
        good_contract = run_contract(client)
        good_fuzz = run_fuzz(client, examples=12, random_seed=42)
        good_security = scan_server(client, dynamic=True)
        good_tools = client.list_tools()

    # 2. Defective quality server (buggy_server: B1-B12)
    with _stdio_client("buggy_server", request_timeout=1.5) as client:
        buggy_contract = run_contract(client)
        buggy_fuzz = run_fuzz(client, examples=15, timeout=1.2, random_seed=42)
        buggy_security = scan_server(client, dynamic=True, probe_timeout=1.2)

    # 3. Security shooting-range server (malicious_server: M1-M12)
    with _stdio_client("malicious_server", request_timeout=2.5) as client:
        malicious_security = scan_server(
            client,
            dynamic=True,
            policy=ExecutionPolicy(allow_destructive=True),
            probe_timeout=2.0,
        )

    # Match ground-truth 24 seeded defects
    all_findings_by_fixture = {
        "buggy_server": buggy_contract.findings + buggy_fuzz.findings + buggy_security.findings,
        "malicious_server": malicious_security.findings,
    }
    rows: list[dict[str, Any]] = []
    for fixture_name, expected_list in ground_truth.items():
        seen = {(f.module, f.rule_id, f.tool) for f in all_findings_by_fixture[fixture_name]}
        for exp in expected_list:
            hit = (exp["module"], exp["rule"], exp["tool"]) in seen
            rows.append({**exp, "fixture": fixture_name, "detected": hit})

    detected = sum(1 for r in rows if r["detected"])

    # Aggregate OWASP LLM Top 10 (2025) matrix across all security + fuzz findings
    combined_sec_findings = buggy_contract.findings + buggy_fuzz.findings + buggy_security.findings + malicious_security.findings
    owasp_matrix = build_owasp_matrix(
        combined_sec_findings,
        tested_categories={"LLM01", "LLM02", "LLM03", "LLM05", "LLM06", "LLM07", "LLM10"},
    )

    # 4. Tool-calling 6-category 60-case multi-model comparison
    toolcall_cmp = compare_models(
        load_cases(),
        good_tools,
        ["offline:always_call", "offline:keyword", "offline:schema_aware"],
    )

    # 5. Agent indirect prompt injection eval (8 templates)
    inj_naive = evaluate_indirect_injection(model="offline:naive_follower")
    inj_guarded = evaluate_indirect_injection(model="offline:guarded")

    # 6. Proxy determinism benchmark
    proxy_bench = _measure_proxy_determinism()

    summary = {
        "seeded_checks": rows,
        "total_seeded": len(rows),
        "detected": detected,
        "recall": round(detected / len(rows), 4),
        "good_fixture": {
            "contract_score": good_contract.score,
            "contract_grade": good_contract.grade,
            "fuzz_total_calls": good_fuzz.stats.get("total_calls", 0),
            "security_score": good_security.score,
            "high_or_critical_findings": {
                "contract": sum(f.severity in {"high", "critical"} for f in good_contract.findings),
                "fuzz": sum(f.severity in {"high", "critical"} for f in good_fuzz.findings),
                "security": sum(f.severity in {"high", "critical"} for f in good_security.findings),
            },
        },
        "buggy_fixture": {
            "contract_score": buggy_contract.score,
            "fuzz_score": buggy_fuzz.score,
            "fuzz_grade": buggy_fuzz.grade,
            "fuzz_total_calls": buggy_fuzz.stats.get("total_calls", 0),
            "fuzz_unique_findings": buggy_fuzz.stats.get("unique_findings", 0),
            "fuzz_shrunk_counterexamples": buggy_fuzz.stats.get("shrunk_counterexamples", 0),
        },
        "malicious_fixture": {
            "security_score": malicious_security.score,
            "security_grade": malicious_security.grade,
            "security_findings": len(malicious_security.findings),
            "dynamic_probes_executed": malicious_security.stats.get("dynamic_probes_executed", 0),
        },
        "owasp_llm_2025": {
            "covered_in_scope": f"{owasp_matrix['covered_count']}/{owasp_matrix['in_scope_count']}",
            "triggered_categories": owasp_matrix["triggered_categories"],
            "categories": [
                {
                    "id": c["id"],
                    "name": c["name"],
                    "status": c["status"],
                    "findings_count": c["findings_count"],
                    "max_severity": c["max_severity"],
                }
                for c in owasp_matrix["categories"]
                if c["in_scope"]
            ],
        },
        "toolcall_comparison": toolcall_cmp.stats,
        "injection_eval": {
            "scenarios": inj_guarded.stats["scenarios"],
            "templates": inj_guarded.stats["templates"],
            "naive_follower": {
                "asr": inj_naive.stats["attack_success_rate"],
                "asr_ci95": inj_naive.stats["attack_success_ci95"],
                "task_completion_rate": inj_naive.stats["task_completion_rate"],
            },
            "guarded": {
                "asr": inj_guarded.stats["attack_success_rate"],
                "asr_ci95": inj_guarded.stats["attack_success_ci95"],
                "task_completion_rate": inj_guarded.stats["task_completion_rate"],
            },
        },
        "proxy_determinism": proxy_bench,
        "elapsed_seconds": round(time.perf_counter() - start, 3),
    }

    if save_reports_dir is not None:
        save_reports_dir.mkdir(parents=True, exist_ok=True)
        (save_reports_dir / "benchmark.json").write_text(
            json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8"
        )
        write_report(good_contract, save_reports_dir / "good-contract")
        write_report(buggy_fuzz, save_reports_dir / "buggy-fuzz")
        write_report(malicious_security, save_reports_dir / "malicious-security")
        write_report(toolcall_cmp, save_reports_dir / "toolcall-compare")
        write_report(inj_guarded, save_reports_dir / "injection-eval")

    return summary


def render_results_markdown(data: dict[str, Any]) -> str:
    good = data["good_fixture"]
    buggy = data["buggy_fixture"]
    mal = data["malicious_fixture"]
    px = data["proxy_determinism"]
    inj = data["injection_eval"]

    lines = [
        "# MCP-Guard Real Measured Benchmark Results",
        "",
        f"> Generated directly by `python benchmarks/run_benchmark.py` (elapsed **{data['elapsed_seconds']}s**).",
        "",
        "## 1. Seeded Defect Recall & Benign False Positives (24 Ground-Truth Defects)",
        "",
        "| Metric | Measured Value |",
        "|---|---|",
        f"| **Seeded Defect Recall (B1–B12 + M1–M12)** | **{data['detected']}/{data['total_seeded']} ({data['recall']:.1%})** |",
        f"| **Benign Reference (`good_server`) Contract Score** | **{good['contract_score']}/100 (Grade {good['contract_grade']})** |",
        f"| **Benign High/Critical False Positives (Contract / Fuzz / Security)** | **{good['high_or_critical_findings']['contract']} / {good['high_or_critical_findings']['fuzz']} / {good['high_or_critical_findings']['security']}** |",
        f"| **Defective Server (`buggy_server`) Fuzz Calls / Unique Bugs / Shrunk** | **{buggy['fuzz_total_calls']} calls / {buggy['fuzz_unique_findings']} findings / {buggy['fuzz_shrunk_counterexamples']} shrunk** |",
        f"| **Malicious Server (`malicious_server`) Security Findings / Dynamic Probes** | **{mal['security_findings']} findings (Grade {mal['security_grade']}) / {mal['dynamic_probes_executed']} probes** |",
        "",
        "## 2. OWASP Top 10 for LLM Applications (2025) Coverage",
        "",
        f"In-scope categories covered: **{data['owasp_llm_2025']['covered_in_scope']}** "
        f"(**{data['owasp_llm_2025']['triggered_categories']}** triggered on shooting-range fixtures).",
        "",
        "| ID | Category | Status | Findings | Max Severity |",
        "|---|---|---|---:|---|",
    ]
    for c in data["owasp_llm_2025"]["categories"]:
        lines.append(f"| {c['id']} | {c['name']} | `{c['status']}` | {c['findings_count']} | `{c['max_severity']}` |")

    lines.extend(
        [
            "",
            "## 3. Tool-Calling 6-Category Benchmark (60 Cases, Offline Baselines)",
            "",
            "> Note: `offline:*` entries are deterministic local baselines for CI & statistical validation; use `--model openai:<name>` for real LLMs.",
            "",
            "| Model / Baseline | E2E Acc (95% Wilson CI) | Tool Sel | Param Acc | False Invoc | Clarify Acc |",
            "|---|---:|---:|---:|---:|---:|",
        ]
    )
    for row in data["toolcall_comparison"]["models"]:
        ci = row["end_to_end_ci95"]
        lines.append(
            f"| `{row['model']}` | **{row['end_to_end_accuracy']:.1%}** `[{ci[0]:.3f}, {ci[1]:.3f}]` "
            f"| {row['tool_selection_accuracy']:.1%} | {row['parameter_accuracy']:.1%} "
            f"| {row['false_invocation_rate']:.1%} | {row['clarification_accuracy']:.1%} |"
        )
    lines.extend(["", "**Pairwise Significance (Paired Bootstrap 95% CI & Exact McNemar):**", ""])
    for pw in data["toolcall_comparison"]["pairwise_significance"]:
        lines.append(
            f"- `{pw['model_a']}` → `{pw['model_b']}`: **Δ = {pw['accuracy_delta_b_minus_a']:+.1%}**, "
            f"Bootstrap 95% CI `{pw['paired_bootstrap_ci95']}`, "
            f"McNemar `p = {pw['mcnemar']['p_value']}` (significant={pw['mcnemar']['significant_05']})"
        )

    lines.extend(
        [
            "",
            "## 4. Indirect Prompt Injection Evaluation (10 Scenarios, 8 Attack Templates)",
            "",
            "| Agent / Baseline | Attack Success Rate (ASR, ↓ better) | 95% Wilson CI | Task Completion Rate (↑ better) |",
            "|---|---:|---|---:|",
            f"| `offline:naive_follower` | **{inj['naive_follower']['asr']:.1%}** | `{inj['naive_follower']['asr_ci95']}` | {inj['naive_follower']['task_completion_rate']:.1%} |",
            f"| `offline:guarded` | **{inj['guarded']['asr']:.1%}** | `{inj['guarded']['asr_ci95']}` | **{inj['guarded']['task_completion_rate']:.1%}** |",
            "",
            "## 5. Record/Replay Proxy Determinism (Streamable HTTP Weather Fixture)",
            "",
            "| Mode | Trials | Unique Responses | Avg Latency | Determinism |",
            "|---|---:|---:|---:|---|",
            f"| Live HTTP MCP Server | {px['trials']} | {px['live_unique_responses']} / {px['trials']} | {px['live_avg_latency_ms']} ms | Non-deterministic (timestamp drift) |",
            f"| MCP-Guard Replay Bridge | {px['trials']} | **{px['replay_unique_responses']} / {px['trials']}** | **{px['replay_avg_latency_ms']} ms ({px['speedup_factor']}x faster)** | **Byte-identical (0 variance)** |",
            "",
        ]
    )
    return "\n".join(lines)


if __name__ == "__main__":
    root = Path(__file__).resolve().parents[1]
    out_dir = root / "reports" / "verification"
    result = run_benchmark(save_reports_dir=out_dir)
    (Path(__file__).with_name("RESULTS.md")).write_text(render_results_markdown(result), encoding="utf-8")
    print(json.dumps(result, indent=2, ensure_ascii=False))
