"""MCP-Guard command line interface."""
from __future__ import annotations

import argparse
import json
import shlex
import sys
from pathlib import Path
from typing import Any

from mcpguard.contract.runner import run_contract
from mcpguard.core.client import MCPClient
from mcpguard.core.target import Target
from mcpguard.fuzz.engine import run_fuzz
from mcpguard.model import SEVERITY_WEIGHT, Report
from mcpguard.proxy.stdio import record_http, record_stdio, replay_stdio
from mcpguard.reporting.render import write_report
from mcpguard.security.scanner import pin_tools, scan_server
from mcpguard.security.trace_audit import audit_traces
from mcpguard.toolcall.evaluator import evaluate_cases, load_cases


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="mcpguard", description="MCP Server contract, fuzz and security testing")
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("inspect", "contract", "fuzz", "scan", "pin", "call", "all"):
        command = sub.add_parser(name)
        _target_args(command)
        command.add_argument("-o", "--output", default="mcpguard-report")
        if name == "fuzz":
            command.add_argument("--examples", type=int, default=5)
            command.add_argument("--modes", default="valid,boundary,invalid")
            command.add_argument("--seed", type=int, default=0)
        if name in {"scan", "all"}:
            command.add_argument("--lock")
        if name == "pin":
            command.add_argument("--lock-output", default="mcp-lock.json")
        if name == "call":
            command.add_argument("tool")
            command.add_argument("arguments", nargs="?", default="{}")
        if name == "all":
            command.add_argument("--examples", type=int, default=3)
            command.add_argument("--fail-on", choices=("critical", "high", "medium", "low", "never"), default="high")
            command.add_argument("--min-score", type=_score_value)
    eval_parser = sub.add_parser("eval-toolcall")
    _target_args(eval_parser)
    eval_parser.add_argument("--cases")
    eval_parser.add_argument("--model", default="offline:keyword")
    eval_parser.add_argument("-o", "--output", default="mcpguard-eval")
    audit = sub.add_parser("audit-trace", help="check recorded tool names against case allowlists")
    audit.add_argument("traces", help="JSON file containing a list of trace cases")
    audit.add_argument("-o", "--output", default="mcpguard-trace-audit")
    proxy = sub.add_parser("proxy")
    proxy_sub = proxy.add_subparsers(dest="proxy_command", required=True)
    record = proxy_sub.add_parser("record")
    record.add_argument("--cassette", required=True)
    record.add_argument("--upstream-http")
    record.add_argument("upstream_argv", nargs=argparse.REMAINDER)
    replay = proxy_sub.add_parser("replay")
    replay.add_argument("--cassette", required=True)
    replay.add_argument("--non-strict", action="store_true")
    return parser


def _target_args(parser: argparse.ArgumentParser) -> None:
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--stdio", help="MCP stdio command")
    group.add_argument("--http", help="MCP Streamable HTTP endpoint")
    group.add_argument("--config", help="YAML target configuration")


def _score_value(value: str) -> float:
    try:
        score = float(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("score must be a number from 0 to 100") from exc
    if not 0 <= score <= 100:
        raise argparse.ArgumentTypeError("score must be between 0 and 100")
    return score


def _target(args: argparse.Namespace) -> Target:
    if args.config:
        return Target.from_config(args.config)
    if args.stdio:
        command = shlex.split(args.stdio)
        if command and command[0] == "python":
            command[0] = sys.executable
        return Target.stdio(command)
    return Target.http(args.http)


def _load_lock(path: str | None) -> dict[str, Any] | None:
    return json.loads(Path(path).read_text(encoding="utf-8")) if path else None


def _gate(report: Report, fail_on: str) -> bool:
    if fail_on == "never":
        return False
    levels = ("critical", "high", "medium", "low")
    threshold = levels.index(fail_on)
    return any(item.severity in levels[:threshold + 1] for item in report.findings)


def main() -> None:
    args = _parser().parse_args()
    if args.command == "audit-trace":
        try:
            cases = json.loads(Path(args.traces).read_text(encoding="utf-8"))
            report = audit_traces(cases)
        except (OSError, ValueError) as exc:
            raise SystemExit(str(exc)) from exc
        write_report(report, args.output)
        print(f"{len(report.findings)} unauthorized tool findings; reports in {args.output}")
        return
    if args.command == "proxy":
        if args.proxy_command == "replay":
            raise SystemExit(replay_stdio(args.cassette, strict=not args.non_strict))
        upstream_command = list(args.upstream_argv)
        if upstream_command and upstream_command[0] == "--":
            upstream_command = upstream_command[1:]
        if args.upstream_http:
            if upstream_command:
                raise SystemExit("choose either --upstream-http or a server command after --")
            raise SystemExit(record_http(args.upstream_http, args.cassette))
        if not upstream_command:
            raise SystemExit("proxy record requires a server command after --")
        raise SystemExit(record_stdio(upstream_command, args.cassette))
    target = _target(args)
    if args.command == "pin":
        with MCPClient(target) as client:
            Path(args.lock_output).write_text(json.dumps(pin_tools(client.list_tools()), ensure_ascii=False, indent=2), encoding="utf-8")
        print(f"wrote {args.lock_output}")
        return
    if args.command == "eval-toolcall":
        with MCPClient(target) as client:
            report = evaluate_cases(load_cases(args.cases), client.list_tools(), model=args.model)
        write_report(report, args.output)
        print(f"end-to-end accuracy {report.stats['end_to_end_accuracy']:.1%}; reports in {args.output}")
        return
    if args.command == "call":
        try:
            arguments = json.loads(args.arguments)
        except json.JSONDecodeError as exc:
            raise SystemExit(f"invalid arguments JSON: {exc}") from exc
        with MCPClient(target) as client:
            result = client.call_tool(args.tool, arguments)
        print(json.dumps(result.response.raw if result.response else {"crashed": result.crashed, "timed_out": result.timed_out}, ensure_ascii=False, indent=2))
        return
    report: Report
    with MCPClient(target) as client:
        if args.command == "inspect":
            tools = client.list_tools()
            print(json.dumps({"server_info": client.snapshot.server_info, "capabilities": client.snapshot.capabilities, "tools": tools}, ensure_ascii=False, indent=2))
            return
        if args.command == "contract":
            report = run_contract(client)
        elif args.command == "fuzz":
            report = run_fuzz(client, examples=args.examples, modes=tuple(args.modes.split(",")),
                              random_seed=args.seed)
        elif args.command == "scan":
            report = scan_server(client, lock=_load_lock(args.lock))
        else:
            report = run_contract(client)
            fuzz_report = run_fuzz(client, examples=args.examples)
            security_report = scan_server(client, lock=_load_lock(args.lock))
            additional_findings = fuzz_report.findings + security_report.findings
            contract_score = report.score
            report.module = "all"
            report.findings.extend(additional_findings)
            report.stats.update({"contract_score": contract_score, "fuzz_findings": len(fuzz_report.findings),
                                 "security_findings": len(security_report.findings)})
            report.finalize(contract_score - sum(SEVERITY_WEIGHT[item.severity] for item in additional_findings))
    write_report(report, args.output)
    print(f"{report.module} score {report.score:.1f}/100 ({report.grade}), {len(report.findings)} findings; reports in {args.output}")
    if getattr(args, "command", "") == "all":
        score_failed = args.min_score is not None and report.score < args.min_score
        if _gate(report, args.fail_on) or score_failed:
            raise SystemExit(1)
