"""Render MCP-Guard reports into JSON, Markdown, rich interactive HTML, JUnit XML, and SARIF 2.1.0."""
from __future__ import annotations

import html
import json
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

from mcpguard.model import Report


def write_report(
    report: Report,
    output: str | Path,
    formats: tuple[str, ...] = ("json", "md", "html", "junit", "sarif"),
) -> list[Path]:
    directory = Path(output)
    directory.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    data = report.to_dict()
    for format_name in formats:
        if format_name == "junit":
            path = directory / "report.junit.xml"
            _junit(report, path)
        elif format_name == "json":
            path = directory / "report.json"
            path.write_text(json.dumps(data, ensure_ascii=False, indent=2, default=str), encoding="utf-8")
        elif format_name == "md":
            path = directory / "report.md"
            path.write_text(_markdown(data), encoding="utf-8")
        elif format_name == "html":
            path = directory / "report.html"
            path.write_text(_html(data), encoding="utf-8")
        elif format_name == "sarif":
            path = directory / "report.sarif"
            path.write_text(json.dumps(_sarif(data), ensure_ascii=False, indent=2), encoding="utf-8")
        else:
            raise ValueError(f"unsupported report format {format_name}")
        written.append(path)
    return written


def _severity_counts(findings: list[dict[str, Any]]) -> dict[str, int]:
    return {lvl: sum(1 for f in findings if f.get("severity") == lvl) for lvl in ("critical", "high", "medium", "low", "info")}


def _markdown(data: dict[str, Any]) -> str:
    counts = _severity_counts(data["findings"])
    lines = [
        f"# MCP-Guard `{data['module']}` Report",
        "",
        f"- **Score**: **{data['score']}/100** · **Grade {data['grade']}**",
        f"- **Findings**: {len(data['findings'])} "
        f"(critical={counts['critical']}, high={counts['high']}, medium={counts['medium']}, low={counts['low']}, info={counts['info']})",
        "",
    ]
    baseline = (data.get("stats") or {}).get("baseline")
    if isinstance(baseline, dict):
        lines.append(
            f"- **Baseline Diff**: new={baseline['new_count']}, suppressed={baseline['suppressed_count']}, fixed={baseline['fixed_count']}"
        )
        lines.append("")

    tool_scores = (data.get("stats") or {}).get("tool_scores")
    if isinstance(tool_scores, dict) and tool_scores:
        lines.extend(["## Per-Tool Usability Score", "", "| Tool | Usability Score |", "|---|---:|"])
        for tname, tscore in tool_scores.items():
            lines.append(f"| `{tname}` | {tscore}/100 |")
        lines.append("")

    owasp = (data.get("stats") or {}).get("owasp_matrix")
    if isinstance(owasp, dict) and owasp.get("categories"):
        lines.extend(
            [
                f"## {owasp.get('standard', 'OWASP LLM Top 10')} ({owasp.get('covered_count')}/{owasp.get('in_scope_count')} in-scope covered)",
                "",
                "| ID | Category | Status | Findings | Max Severity |",
                "|---|---|---|---:|---|",
            ]
        )
        for row in owasp["categories"]:
            if not row.get("in_scope"):
                continue
            lines.append(
                f"| {row['id']} | {row['name']} | {row['status']} | {row['findings_count']} | {row['max_severity']} |"
            )
        lines.append("")

    lines.extend(["## Findings", "", "| Severity | Module | Rule | Tool | OWASP | Finding |", "|---|---|---|---|---|---|"])
    for f in data["findings"]:
        detail = str(f["detail"]).replace("|", "\\|").replace("\n", " ")[:180]
        owasp_tags = ", ".join(f.get("owasp") or []) or "—"
        lines.append(
            f"| **{f['severity']}** | {f['module']} | `{f['rule_id']}` | `{f.get('tool') or 'server'}` | {owasp_tags} | {f['title']} — {detail} |"
        )
    if not data["findings"]:
        lines.append("| — | — | — | — | — | No findings |")

    lines.extend(["", "## Raw Statistics", "", "```json", json.dumps(data.get("stats", {}), ensure_ascii=False, indent=2, default=str), "```", ""])
    return "\n".join(lines)


def _html(data: dict[str, Any]) -> str:
    counts = _severity_counts(data["findings"])
    stats = data.get("stats") or {}

    # Tool scores section
    tool_scores = stats.get("tool_scores") or {}
    tool_section = ""
    if isinstance(tool_scores, dict) and tool_scores:
        trows = []
        for tname, tscore in tool_scores.items():
            pct = max(0.0, min(100.0, float(tscore)))
            color = "#16a34a" if pct >= 90 else ("#d97706" if pct >= 70 else "#dc2626")
            trows.append(
                f"<tr><td><code>{html.escape(str(tname))}</code></td>"
                f"<td style='width:55%'><div class='bar-bg'><div class='bar-fill' style='width:{pct}%;background:{color}'></div></div></td>"
                f"<td style='text-align:right;font-weight:600'>{pct:.1f}/100</td></tr>"
            )
        tool_section = (
            "<section class='card'><h2>Per-Tool Usability Scores</h2>"
            "<table><thead><tr><th>Tool</th><th>Health</th><th style='text-align:right'>Score</th></tr></thead>"
            f"<tbody>{''.join(trows)}</tbody></table></section>"
        )

    # OWASP matrix section
    owasp = stats.get("owasp_matrix")
    owasp_section = ""
    if isinstance(owasp, dict) and owasp.get("categories"):
        orows = []
        for row in owasp["categories"]:
            st_cls = {
                "clean": "badge-ok",
                "findings_detected": "badge-high",
                "not_tested": "badge-info",
                "out_of_scope": "badge-muted",
            }.get(row["status"], "badge-info")
            orows.append(
                f"<tr><td><strong>{html.escape(row['id'])}</strong></td>"
                f"<td>{html.escape(row['name'])}</td>"
                f"<td><span class='badge {st_cls}'>{html.escape(row['status'])}</span></td>"
                f"<td>{row['findings_count']}</td>"
                f"<td>{html.escape(str(row['max_severity']))}</td></tr>"
            )
        owasp_section = (
            f"<section class='card'><h2>{html.escape(str(owasp.get('standard', 'OWASP LLM Top 10')))} "
            f"({owasp.get('covered_count')}/{owasp.get('in_scope_count')} in-scope tested)</h2>"
            "<table><thead><tr><th>ID</th><th>Risk Category</th><th>Status</th><th>Findings</th><th>Max Severity</th></tr></thead>"
            f"<tbody>{''.join(orows)}</tbody></table></section>"
        )

    # Findings table with collapsible evidence / shrinking / repro
    frows = []
    for f in data["findings"]:
        sev = html.escape(str(f["severity"]))
        owasp_tags = " ".join(f"<span class='tag'>{html.escape(t)}</span>" for t in (f.get("owasp") or []))
        extra_parts: list[str] = []
        if f.get("repro"):
            repro = f["repro"]
            if isinstance(repro, dict) and repro.get("cli"):
                extra_parts.append(f"<div><strong>Repro CLI:</strong> <code>{html.escape(str(repro['cli']))}</code></div>")
            extra_parts.append(f"<pre>{html.escape(json.dumps(repro, ensure_ascii=False, indent=2, default=str))}</pre>")
        if f.get("evidence"):
            ev = f["evidence"]
            if isinstance(ev, dict) and isinstance(ev.get("shrinking"), dict):
                sh = ev["shrinking"]
                extra_parts.append(
                    f"<div><strong>Hypothesis Shrinking:</strong> "
                    f"{sh.get('size_before')}B → {sh.get('size_after')}B ({sh.get('shrink_steps')} steps)</div>"
                )
            extra_parts.append(f"<pre>{html.escape(json.dumps(ev, ensure_ascii=False, indent=2, default=str))}</pre>")
        details_html = (
            f"<details><summary>Details & Repro</summary>{''.join(extra_parts)}</details>" if extra_parts else ""
        )
        frows.append(
            f"<tr class='finding-row' data-sev='{sev}'>"
            f"<td><span class='badge badge-{sev}'>{sev.upper()}</span></td>"
            f"<td><code>{html.escape(str(f['rule_id']))}</code><br><small>{html.escape(str(f['module']))}</small></td>"
            f"<td><code>{html.escape(str(f.get('tool') or 'server'))}</code></td>"
            f"<td>{owasp_tags or '—'}</td>"
            f"<td><strong>{html.escape(str(f['title']))}</strong><div>{html.escape(str(f['detail']))}</div>{details_html}</td>"
            "</tr>"
        )

    grade_color = {"A": "#16a34a", "B": "#2563eb", "C": "#d97706", "D": "#ea580c", "F": "#dc2626"}.get(data["grade"], "#475569")

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>MCP-Guard {html.escape(str(data['module']))} Report</title>
<style>
  :root {{ --bg:#f8fafc; --card:#ffffff; --text:#0f172a; --muted:#64748b; --border:#e2e8f0; }}
  * {{ box-sizing:border-box; }}
  body {{ font:14px/1.55 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif; background:var(--bg); color:var(--text); margin:0; padding:28px 20px; }}
  .wrap {{ max-width:1180px; margin:0 auto; }}
  header {{ display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:12px; margin-bottom:20px; }}
  h1 {{ margin:0; font-size:24px; }}
  h2 {{ margin:0 0 12px; font-size:17px; }}
  .kpis {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(145px,1fr)); gap:12px; margin-bottom:20px; }}
  .kpi {{ background:var(--card); border:1px solid var(--border); border-radius:10px; padding:14px 16px; }}
  .kpi .label {{ font-size:12px; color:var(--muted); text-transform:uppercase; letter-spacing:.04em; }}
  .kpi .val {{ font-size:26px; font-weight:700; margin-top:4px; }}
  .card {{ background:var(--card); border:1px solid var(--border); border-radius:10px; padding:18px; margin-bottom:18px; }}
  table {{ border-collapse:collapse; width:100%; }}
  th,td {{ border-bottom:1px solid var(--border); padding:10px 8px; text-align:left; vertical-align:top; }}
  th {{ font-size:12px; text-transform:uppercase; color:var(--muted); background:#f1f5f9; }}
  code {{ background:#f1f5f9; padding:1px 5px; border-radius:4px; font-size:12.5px; }}
  pre {{ background:#0f172a; color:#e2e8f0; padding:10px; border-radius:6px; overflow:auto; max-height:260px; font-size:12px; }}
  .badge {{ display:inline-block; padding:2px 8px; border-radius:999px; font-size:11px; font-weight:700; }}
  .badge-critical {{ background:#fee2e2; color:#991b1b; }}
  .badge-high {{ background:#ffedd5; color:#9a3412; }}
  .badge-medium {{ background:#fef3c7; color:#92400e; }}
  .badge-low {{ background:#e0f2fe; color:#075985; }}
  .badge-info,.badge-muted {{ background:#f1f5f9; color:#475569; }}
  .badge-ok {{ background:#dcfce7; color:#166534; }}
  .tag {{ display:inline-block; background:#ede9fe; color:#5b21b6; padding:1px 6px; border-radius:4px; font-size:11px; margin:1px; }}
  .bar-bg {{ background:#e2e8f0; border-radius:999px; height:9px; overflow:hidden; }}
  .bar-fill {{ height:100%; border-radius:999px; }}
  .filters {{ display:flex; gap:8px; margin-bottom:12px; flex-wrap:wrap; }}
  .filters button {{ border:1px solid var(--border); background:#fff; padding:5px 12px; border-radius:6px; cursor:pointer; font-size:12px; }}
  .filters button.active {{ background:#0f172a; color:#fff; border-color:#0f172a; }}
  details {{ margin-top:6px; }}
  summary {{ cursor:pointer; color:#2563eb; font-size:12.5px; }}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1>MCP-Guard · <code>{html.escape(str(data['module']))}</code></h1>
      <div style="color:var(--muted);font-size:13px">Target: <code>{html.escape(json.dumps(data.get('target') or {}, ensure_ascii=False))}</code></div>
    </div>
    <div style="font-size:28px;font-weight:800;color:{grade_color}">{data['score']}/100 · Grade {html.escape(str(data['grade']))}</div>
  </header>

  <div class="kpis">
    <div class="kpi"><div class="label">Total Findings</div><div class="val">{len(data['findings'])}</div></div>
    <div class="kpi"><div class="label">Critical</div><div class="val" style="color:#dc2626">{counts['critical']}</div></div>
    <div class="kpi"><div class="label">High</div><div class="val" style="color:#ea580c">{counts['high']}</div></div>
    <div class="kpi"><div class="label">Medium</div><div class="val" style="color:#d97706">{counts['medium']}</div></div>
    <div class="kpi"><div class="label">Low / Info</div><div class="val" style="color:#475569">{counts['low']} / {counts['info']}</div></div>
  </div>

  {tool_section}
  {owasp_section}

  <section class="card">
    <h2>Findings ({len(data['findings'])})</h2>
    <div class="filters">
      <button class="active" onclick="filterSev('all', this)">All ({len(data['findings'])})</button>
      <button onclick="filterSev('critical', this)">Critical ({counts['critical']})</button>
      <button onclick="filterSev('high', this)">High ({counts['high']})</button>
      <button onclick="filterSev('medium', this)">Medium ({counts['medium']})</button>
      <button onclick="filterSev('low', this)">Low ({counts['low']})</button>
      <button onclick="filterSev('info', this)">Info ({counts['info']})</button>
    </div>
    <table>
      <thead><tr><th>Severity</th><th>Rule</th><th>Tool</th><th>OWASP</th><th>Finding &amp; Evidence</th></tr></thead>
      <tbody>{''.join(frows) or '<tr><td colspan="5">No findings — server passed cleanly.</td></tr>'}</tbody>
    </table>
  </section>

  <section class="card">
    <h2>Statistics</h2>
    <pre>{html.escape(json.dumps(stats, ensure_ascii=False, indent=2, default=str))}</pre>
  </section>
</div>
<script>
function filterSev(level, btn) {{
  document.querySelectorAll('.filters button').forEach(b => b.classList.remove('active'));
  btn.classList.add('active');
  document.querySelectorAll('.finding-row').forEach(row => {{
    row.style.display = (level === 'all' || row.dataset.sev === level) ? '' : 'none';
  }});
}}
</script>
</body>
</html>"""


def _junit(report: Report, path: Path) -> None:
    suite = ET.Element(
        "testsuite",
        name=f"mcpguard.{report.module}",
        tests=str(max(1, len(report.findings))),
        failures=str(sum(x.severity in {"critical", "high"} for x in report.findings)),
    )
    for item in report.findings:
        case = ET.SubElement(suite, "testcase", classname=f"mcpguard.{item.module}.{item.tool or 'server'}", name=item.id)
        if item.severity in {"critical", "high"}:
            ET.SubElement(case, "failure", message=item.title, type=item.severity).text = item.detail
    if not report.findings:
        ET.SubElement(suite, "testcase", classname=f"mcpguard.{report.module}", name="all-checks-passed")
    ET.ElementTree(suite).write(path, encoding="utf-8", xml_declaration=True)


def _sarif(data: dict[str, Any]) -> dict[str, Any]:
    rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    level = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
    for item in data["findings"]:
        rule = item["rule_id"]
        rules.setdefault(
            rule,
            {
                "id": rule,
                "shortDescription": {"text": item["title"]},
                "properties": {"tags": ["mcp", item["module"], *(item.get("owasp") or [])]},
            },
        )
        results.append(
            {
                "ruleId": rule,
                "level": level[item["severity"]],
                "message": {"text": f"[{item.get('tool') or 'server'}] {item['title']}: {item['detail']}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f"mcp-tool://{item.get('tool') or 'server'}"},
                        }
                    }
                ],
                "properties": {
                    "severity": item["severity"],
                    "module": item["module"],
                    "tool": item.get("tool"),
                    "owasp": item.get("owasp", []),
                },
            }
        )
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "MCP-Guard",
                        "version": "0.1.0",
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
            }
        ],
    }
