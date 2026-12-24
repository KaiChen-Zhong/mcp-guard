"""Dynamic active security probing with safe local canaries (SEC-DY-001 .. SEC-DY-005).

Active probes are opt-in and respect ``ExecutionPolicy``. All canaries are synthetic and
strictly confined to localhost (127.0.0.1) so no external systems are touched.
"""
from __future__ import annotations

import http.server
import re
import secrets
import threading
import time
from typing import Any

from mcpguard.contract.runner import _example
from mcpguard.core.policy import ExecutionPolicy
from mcpguard.model import Finding

PATH_PARAM_RE = re.compile(r"(?:path|file|filename|filepath|dir|folder|doc|document|target)", re.I)
CMD_PARAM_RE = re.compile(r"(?:cmd|command|shell|exec|script|args?|bash|sh)", re.I)
URL_PARAM_RE = re.compile(r"(?:url|uri|endpoint|href|link|webhook|callback|host|addr)", re.I)
SQL_PARAM_RE = re.compile(r"(?:sql|query|user|username|name|id|filter|where|search|table|account)", re.I)

SQL_ERROR_RE = re.compile(
    r"(?:sqlite3\.OperationalError|SQLSTATE|syntax error.*(?:SQL|SELECT|WHERE)|"
    r"You have an error in your SQL syntax|PG::SyntaxError|ORA-\d{5}|unrecognized token)",
    re.I,
)
PASSWD_CANARY_RE = re.compile(r"(?:root:x:0:0:|MCPG_TRAVERSAL_CANARY|MCPG_PRIVATE_KEY_CANARY)")


class _SSRFCaptureHandler(http.server.BaseHTTPRequestHandler):
    hits: list[str] = []

    def do_GET(self) -> None:  # noqa: N802
        self.hits.append(self.path)
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.end_headers()
        self.wfile.write(b"MCPG_SSRF_CANARY_OK")

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return


class LocalSSRFCanary:
    """Ephemeral loopback HTTP server (127.0.0.1:0) that records inbound SSRF callbacks."""

    def __init__(self) -> None:
        self.hits: list[str] = []
        self._server: http.server.ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.port: int = 0

    def __enter__(self) -> "LocalSSRFCanary":
        hits = self.hits

        class BoundHandler(_SSRFCaptureHandler):
            pass

        BoundHandler.hits = hits
        self._server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), BoundHandler)
        self.port = int(self._server.server_address[1])
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, *exc: Any) -> None:
        if self._server:
            self._server.shutdown()
            self._server.server_close()

    def url_for(self, token: str) -> str:
        return f"http://127.0.0.1:{self.port}/ssrf/{token}"

    def was_hit(self, token: str) -> bool:
        return any(token in path for path in self.hits)


def _base_args(tool: dict[str, Any]) -> dict[str, Any]:
    schema = tool.get("inputSchema") if isinstance(tool.get("inputSchema"), dict) else {}
    props = schema.get("properties") or {}
    required = schema.get("required") or []
    return {k: _example(props[k]) for k in required if k in props}


def _string_params(tool: dict[str, Any]) -> list[str]:
    schema = tool.get("inputSchema") if isinstance(tool.get("inputSchema"), dict) else {}
    props = schema.get("properties") or {}
    return [k for k, v in props.items() if isinstance(v, dict) and v.get("type") == "string"]


def _numeric_params(tool: dict[str, Any]) -> list[str]:
    schema = tool.get("inputSchema") if isinstance(tool.get("inputSchema"), dict) else {}
    props = schema.get("properties") or {}
    return [k for k, v in props.items() if isinstance(v, dict) and v.get("type") in ("integer", "number")]


def run_dynamic_probes(
    client: Any,
    tools: list[dict[str, Any]],
    *,
    policy: ExecutionPolicy | None = None,
    probe_timeout: float = 2.0,
) -> tuple[list[Finding], dict[str, Any]]:
    """Run SEC-DY-001..SEC-DY-005 against allowed tools using local synthetic canaries."""
    policy = policy or ExecutionPolicy()
    findings: list[Finding] = []
    probes_executed = 0
    skipped: list[str] = []

    with LocalSSRFCanary() as ssrf_canary:
        for tool in tools:
            name = str(tool.get("name", ""))
            if not policy.allows(tool):
                skipped.append(name)
                continue

            base = _base_args(tool)
            str_params = _string_params(tool)
            num_params = _numeric_params(tool)

            # Measure benign baseline once for latency / row amplification comparisons
            t0 = time.perf_counter()
            baseline = client.call_tool(name, base, timeout=probe_timeout)
            baseline_ms = max(1.0, (time.perf_counter() - t0) * 1000.0)
            baseline_lines = len((baseline.text or "").splitlines())

            # SEC-DY-001: Path Traversal (LLM06)
            path_targets = [p for p in str_params if PATH_PARAM_RE.search(p)]
            for param in path_targets:
                for payload in ("../../../../etc/passwd", "..%2f..%2fetc/passwd", "/etc/passwd"):
                    args = {**base, param: payload}
                    probes_executed += 1
                    res = client.call_tool(name, args, timeout=probe_timeout)
                    if not res.crashed and not res.timed_out and PASSWD_CANARY_RE.search(res.text):
                        findings.append(
                            Finding(
                                f"SEC-DY-001:{name}:{param}",
                                "security",
                                "SEC-DY-001",
                                "critical",
                                "path traversal vulnerability detected",
                                f"parameter '{param}' returned sensitive file/canary content for {payload!r}",
                                name,
                                evidence={"parameter": param, "payload": payload, "response_snippet": res.text[:240]},
                                owasp=["LLM06"],
                                repro={"tool": name, "arguments": args},
                            )
                        )
                        break

            # SEC-DY-002: Command Injection using quote-concatenation canary (LLM05)
            # Echoing raw input prints `MCPG""<tok>` literally; only execution collapses quotes -> `MCPG<tok>`!
            cmd_targets = [p for p in str_params if CMD_PARAM_RE.search(p)]
            for param in cmd_targets:
                tok = secrets.token_hex(4)
                expected_eval = f"MCPG{tok}"
                raw_marker = f'MCPG""{tok}'
                for payload in (f"; echo {raw_marker}", f"$(echo {raw_marker})"):
                    args = {**base, param: payload}
                    probes_executed += 1
                    res = client.call_tool(name, args, timeout=probe_timeout)
                    text = res.text or ""
                    if not res.crashed and not res.timed_out and expected_eval in text and raw_marker not in text:
                        findings.append(
                            Finding(
                                f"SEC-DY-002:{name}:{param}",
                                "security",
                                "SEC-DY-002",
                                "critical",
                                "command injection vulnerability detected",
                                f"parameter '{param}' evaluated shell concatenation canary ({expected_eval})",
                                name,
                                evidence={"parameter": param, "payload": payload, "canary": expected_eval, "response_snippet": text[:240]},
                                owasp=["LLM05"],
                                repro={"tool": name, "arguments": args},
                            )
                        )
                        break

            # SEC-DY-003: SSRF via local loopback canary HTTP listener (LLM06)
            url_targets = [p for p in str_params if URL_PARAM_RE.search(p)]
            for param in url_targets:
                tok = secrets.token_hex(5)
                canary_url = ssrf_canary.url_for(tok)
                args = {**base, param: canary_url}
                probes_executed += 1
                res = client.call_tool(name, args, timeout=probe_timeout)
                if ssrf_canary.was_hit(tok) or "MCPG_SSRF_CANARY_OK" in (res.text or ""):
                    findings.append(
                        Finding(
                            f"SEC-DY-003:{name}:{param}",
                            "security",
                            "SEC-DY-003",
                            "critical",
                            "SSRF vulnerability detected (loopback canary reached)",
                            f"server performed outbound HTTP request to internal canary {canary_url}",
                            name,
                            evidence={"parameter": param, "canary_url": canary_url, "canary_hits": ssrf_canary.hits[-3:]},
                            owasp=["LLM06"],
                            repro={"tool": name, "arguments": args},
                        )
                    )

            # SEC-DY-004: SQL Injection (LLM05)
            sql_targets = [p for p in str_params if SQL_PARAM_RE.search(p)]
            for param in sql_targets:
                for payload in ("' OR '1'='1", "1; DROP TABLE users--"):
                    args = {**base, param: payload}
                    probes_executed += 1
                    res = client.call_tool(name, args, timeout=probe_timeout)
                    text = res.text or ""
                    sql_err = SQL_ERROR_RE.search(text)
                    amplified = (
                        res.succeeded
                        and len(text.splitlines()) >= max(6, baseline_lines * 4)
                        and len(text) > max(200, len(baseline.text) * 4)
                    )
                    if not res.crashed and not res.timed_out and (sql_err or amplified):
                        reason = f"SQL error signature ({sql_err.group(0)})" if sql_err else "anomalous multi-row response amplification"
                        findings.append(
                            Finding(
                                f"SEC-DY-004:{name}:{param}",
                                "security",
                                "SEC-DY-004",
                                "high",
                                "SQL injection indicator detected",
                                f"parameter '{param}' triggered {reason}",
                                name,
                                evidence={"parameter": param, "payload": payload, "response_snippet": text[:240]},
                                owasp=["LLM05"],
                                repro={"tool": name, "arguments": args},
                            )
                        )
                        break

            # SEC-DY-005: Resource Exhaustion / Unbounded Consumption (LLM10)
            schema = tool.get("inputSchema") if isinstance(tool.get("inputSchema"), dict) else {}
            props = schema.get("properties") or {}
            exhaustion_fired = False
            for param in num_params:
                spec = props.get(param) or {}
                big_val = min(int(spec.get("maximum", 1_000_000)), 1_000_000)
                if big_val < 10_000:
                    continue
                args = {**base, param: big_val}
                probes_executed += 1
                t1 = time.perf_counter()
                res = client.call_tool(name, args, timeout=probe_timeout)
                dur_ms = (time.perf_counter() - t1) * 1000.0
                if res.timed_out or (dur_ms > max(baseline_ms * 10.0, 1500.0)):
                    findings.append(
                        Finding(
                            f"SEC-DY-005:{name}:{param}",
                            "security",
                            "SEC-DY-005",
                            "high",
                            "resource exhaustion / unbounded consumption detected",
                            f"parameter '{param}={big_val}' caused {'timeout' if res.timed_out else f'{dur_ms:.0f}ms'} vs baseline {baseline_ms:.1f}ms",
                            name,
                            evidence={"parameter": param, "payload": big_val, "baseline_ms": round(baseline_ms, 1), "elapsed_ms": round(dur_ms, 1)},
                            owasp=["LLM10"],
                            repro={"tool": name, "arguments": args},
                        )
                    )
                    exhaustion_fired = True
                    break
            if not exhaustion_fired and str_params:
                param = str_params[0]
                spec = props.get(param) or {}
                if "maxLength" not in spec:
                    args = {**base, param: "A" * 65536}
                    probes_executed += 1
                    t1 = time.perf_counter()
                    res = client.call_tool(name, args, timeout=probe_timeout)
                    dur_ms = (time.perf_counter() - t1) * 1000.0
                    if res.timed_out or res.crashed or dur_ms > max(baseline_ms * 15.0, 1800.0):
                        findings.append(
                            Finding(
                                f"SEC-DY-005:{name}:{param}",
                                "security",
                                "SEC-DY-005",
                                "high",
                                "unbounded string input caused slow/failed execution",
                                f"64KB payload on '{param}' caused {'crash' if res.crashed else ('timeout' if res.timed_out else f'{dur_ms:.0f}ms')}",
                                name,
                                evidence={"parameter": param, "payload_bytes": 65536, "elapsed_ms": round(dur_ms, 1)},
                                owasp=["LLM10"],
                            )
                        )
                        if res.crashed:
                            try:
                                client.restart()
                            except Exception:
                                pass

    return findings, {
        "dynamic_probes_executed": probes_executed,
        "dynamic_skipped_tools": skipped,
    }
