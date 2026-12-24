"""Batch auditor for evaluating real open-source MCP servers from a YAML manifest.

Usage:
    python benchmarks/audit_oss_servers.py --manifest benchmarks/oss_servers.yaml -o reports/oss-audit
"""
from __future__ import annotations

import argparse
import json
import shlex
import sys
import time
from pathlib import Path
from typing import Any

import yaml

from mcpguard.contract.runner import run_contract
from mcpguard.core.client import MCPClient
from mcpguard.core.policy import ExecutionPolicy
from mcpguard.core.target import Target
from mcpguard.fuzz.engine import run_fuzz
from mcpguard.reporting.render import write_report
from mcpguard.security.scanner import scan_server


def _resolve(entry: dict[str, Any]) -> Target:
    req_t = float(entry.get("timeout", 4.0))
    init_t = float(entry.get("init_timeout", 45.0))
    if "stdio" in entry:
        argv = shlex.split(entry["stdio"])
        if argv and argv[0] == "python":
            argv[0] = sys.executable
        return Target.stdio(argv, request_timeout=req_t, init_timeout=init_t)
    if "http" in entry:
        return Target.http(entry["http"], request_timeout=req_t, init_timeout=init_t)
    return Target.from_dict(entry)


def audit_manifest(manifest_path: Path, output_dir: Path, *, dynamic: bool = False) -> dict[str, Any]:
    data = yaml.safe_load(manifest_path.read_text(encoding="utf-8")) or {}
    servers = data.get("servers") or []
    output_dir.mkdir(parents=True, exist_ok=True)
    results: list[dict[str, Any]] = []

    for entry in servers:
        name = str(entry["name"])
        t0 = time.perf_counter()
        target = _resolve(entry)
        policy = ExecutionPolicy(allow_destructive=bool(entry.get("allow_destructive", False)))
        row: dict[str, Any] = {"name": name, "category": entry.get("category", "community"), "status": "ok"}
        try:
            with MCPClient(target) as client:
                c_rep = run_contract(client, policy=policy)
                f_rep = run_fuzz(client, examples=int(entry.get("fuzz_examples", 10)), policy=policy, random_seed=0)
                s_rep = scan_server(client, dynamic=dynamic, policy=policy)
            all_findings = c_rep.findings + f_rep.findings + s_rep.findings
            sev_counts = {lvl: sum(1 for f in all_findings if f.severity == lvl) for lvl in ("critical", "high", "medium", "low", "info")}
            row.update(
                {
                    "tools": c_rep.stats.get("tools", 0),
                    "contract_score": c_rep.score,
                    "contract_grade": c_rep.grade,
                    "fuzz_findings": len(f_rep.findings),
                    "security_findings": len(s_rep.findings),
                    "findings_by_severity": sev_counts,
                    "elapsed_seconds": round(time.perf_counter() - t0, 2),
                }
            )
            srv_dir = output_dir / name
            write_report(c_rep, srv_dir / "contract", formats=("json", "md", "html"))
            write_report(f_rep, srv_dir / "fuzz", formats=("json", "md"))
            write_report(s_rep, srv_dir / "security", formats=("json", "md", "sarif"))
        except Exception as exc:
            row["status"] = "error"
            row["error"] = str(exc)
            row["elapsed_seconds"] = round(time.perf_counter() - t0, 2)
        results.append(row)

    summary = {"manifest": str(manifest_path), "audited": len(results), "servers": results}
    (output_dir / "summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")

    md = [
        "# Open-Source MCP Server Ecosystem Audit",
        "",
        "| Server | Category | Status | Tools | Contract | Fuzz Bugs | Security | Crit/High | Time |",
        "|---|---|---|---:|---|---:|---:|---|---:|",
    ]
    for r in results:
        if r["status"] != "ok":
            md.append(f"| `{r['name']}` | {r['category']} | ERROR | — | {r.get('error', '')[:40]} | — | — | — | {r['elapsed_seconds']}s |")
        else:
            sc = r["findings_by_severity"]
            md.append(
                f"| `{r['name']}` | {r['category']} | OK | {r['tools']} | {r['contract_score']}/100 ({r['contract_grade']}) "
                f"| {r['fuzz_findings']} | {r['security_findings']} | {sc['critical']}/{sc['high']} | {r['elapsed_seconds']}s |"
            )
    (output_dir / "SUMMARY.md").write_text("\n".join(md) + "\n", encoding="utf-8")
    return summary


def main() -> None:
    parser = argparse.ArgumentParser(description="Batch-audit MCP servers from a YAML manifest")
    parser.add_argument("--manifest", default="benchmarks/oss_servers.yaml")
    parser.add_argument("-o", "--output", default="reports/oss-audit")
    parser.add_argument("--dynamic", action="store_true")
    args = parser.parse_args()
    out = audit_manifest(Path(args.manifest), Path(args.output), dynamic=args.dynamic)
    print(json.dumps(out, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
