"""Render a report into CI and human-readable formats."""
from __future__ import annotations

import html
import json
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

from mcpguard.model import Report


def write_report(report: Report, output: str | Path, formats: tuple[str, ...] = ("json", "md", "html", "junit", "sarif")) -> list[Path]:
    directory = Path(output)
    directory.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    data = report.to_dict()
    for format_name in formats:
        path = directory / f"report.{format_name if format_name != 'md' else 'md'}"
        if format_name == "json":
            path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
        elif format_name == "md":
            path.write_text(_markdown(data), encoding="utf-8")
        elif format_name == "html":
            path.write_text(_html(data), encoding="utf-8")
        elif format_name == "junit":
            _junit(report, path)
        elif format_name == "sarif":
            path.write_text(json.dumps(_sarif(data), ensure_ascii=False, indent=2), encoding="utf-8")
        else:
            raise ValueError(f"unsupported report format {format_name}")
        written.append(path)
    return written


def _markdown(data: dict[str, Any]) -> str:
    lines = [f"# MCP-Guard {data['module']} report", "", f"Score **{data['score']}/100** · Grade **{data['grade']}**", "", f"Findings **{len(data['findings'])}**", "", "| Severity | Rule | Tool | Finding |", "|---|---|---|---|"]
    for finding in data["findings"]:
        detail = finding["detail"].replace("|", "\\|")
        lines.append(f"| {finding['severity']} | {finding['rule_id']} | {finding.get('tool') or 'server'} | {finding['title']} — {detail} |")
    if not data["findings"]:
        lines.append("| — | — | — | No findings |")
    lines.extend(["", "```json", json.dumps(data.get("stats", {}), ensure_ascii=False, indent=2), "```", ""])
    return "\n".join(lines)


def _html(data: dict[str, Any]) -> str:
    rows = "".join(f"<tr><td>{html.escape(x['severity'])}</td><td>{html.escape(x['rule_id'])}</td><td>{html.escape(x.get('tool') or 'server')}</td><td>{html.escape(x['title'])}</td><td>{html.escape(x['detail'])}</td></tr>" for x in data["findings"])
    return "<!doctype html><meta charset='utf-8'><title>MCP-Guard report</title><style>body{font:15px system-ui;max-width:1100px;margin:40px auto;padding:0 20px;color:#18202a}table{border-collapse:collapse;width:100%}td,th{border-bottom:1px solid #ddd;padding:9px;text-align:left}th{background:#f4f6f8}.score{font-size:22px}</style>" + f"<h1>MCP-Guard {html.escape(data['module'])} report</h1><p class='score'>{data['score']}/100 · Grade {data['grade']}</p><h2>Findings ({len(data['findings'])})</h2><table><thead><tr><th>Severity</th><th>Rule</th><th>Tool</th><th>Finding</th><th>Detail</th></tr></thead><tbody>{rows or '<tr><td colspan=5>No findings</td></tr>'}</tbody></table><h2>Statistics</h2><pre>{html.escape(json.dumps(data.get('stats', {}), ensure_ascii=False, indent=2))}</pre>"


def _junit(report: Report, path: Path) -> None:
    suite = ET.Element("testsuite", name=f"mcpguard.{report.module}", tests=str(max(1, len(report.findings))), failures=str(sum(x.severity in {"critical", "high"} for x in report.findings)))
    for item in report.findings:
        case = ET.SubElement(suite, "testcase", classname=item.module, name=item.id)
        if item.severity in {"critical", "high"}:
            ET.SubElement(case, "failure", message=item.title, type=item.severity).text = item.detail
    if not report.findings:
        ET.SubElement(suite, "testcase", classname="mcpguard", name="no-findings")
    ET.ElementTree(suite).write(path, encoding="utf-8", xml_declaration=True)


def _sarif(data: dict[str, Any]) -> dict[str, Any]:
    rules = {}
    results = []
    level = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
    for item in data["findings"]:
        rule = item["rule_id"]
        rules.setdefault(rule, {"id": rule, "shortDescription": {"text": item["title"]}})
        results.append({"ruleId": rule, "level": level[item["severity"]], "message": {"text": item["detail"]}, "properties": {"severity": item["severity"], "tool": item.get("tool"), "owasp": item.get("owasp", [])}})
    return {"version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "runs": [{"tool": {"driver": {"name": "MCP-Guard", "rules": list(rules.values())}}, "results": results}]}
