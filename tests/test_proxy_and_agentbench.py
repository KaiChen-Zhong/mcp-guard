"""Record/replay proxy (stdio, Streamable HTTP, match-ignore, record-new) & AgentBench-Lite bridge tests."""
from __future__ import annotations

import asyncio
import json
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest
import uvicorn

from mcpguard import MCPClient, Target
from mcpguard.proxy.bridge import MCPReplayToolBridge
from mcpguard.proxy.cassette import Cassette, ReplayServer, fingerprint, redact
from mcpguard.proxy.http_proxy import create_replay_app


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def test_redaction_and_nested_match_ignore() -> None:
    secret_payload = {
        "api_key": "raw-secret",
        "nested": {"note": "token sk-abcdef0123456789012345"},
    }
    redacted = redact(secret_payload)
    assert redacted["api_key"] == "<REDACTED>"
    assert "sk-" not in redacted["nested"]["note"]

    req1 = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "add", "arguments": {"a": 1, "b": 2, "timestamp": 111}}}
    req2 = {"jsonrpc": "2.0", "id": 99, "method": "tools/call", "params": {"name": "add", "arguments": {"a": 1, "b": 2, "timestamp": 999}}}
    assert fingerprint(req1) != fingerprint(req2)
    assert fingerprint(req1, ignored_paths=("params.arguments.timestamp",)) == fingerprint(
        req2, ignored_paths=("params.arguments.timestamp",)
    )
    # Shorthand arguments.timestamp also works
    assert fingerprint(req1, ignored_paths=("arguments.timestamp",)) == fingerprint(
        req2, ignored_paths=("arguments.timestamp",)
    )


def test_stdio_record_and_replay_is_deterministic_with_stats_report(tmp_path: Path) -> None:
    command = [sys.executable, "-c", "from mcpguard.cli import main; main()", "proxy"]
    cassette = tmp_path / "session.jsonl"
    report_json = tmp_path / "replay_report.json"
    frames = [
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "test", "version": "1"}},
        },
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "add", "arguments": {"a": 1, "b": 2}}},
    ]
    inputs = "".join(json.dumps(frame) + "\n" for frame in frames).encode()
    live = subprocess.run(
        [*command, "record", "--cassette", str(cassette), "--", sys.executable, "-m", "mcpguard.targets.good_server"],
        input=inputs,
        capture_output=True,
        check=True,
        timeout=10,
    )
    replays = [
        subprocess.run(
            [*command, "replay", "--cassette", str(cassette), "--report", str(report_json)],
            input=inputs,
            capture_output=True,
            check=True,
            timeout=10,
        ).stdout
        for _ in range(2)
    ]
    assert replays[0] == replays[1]
    assert [json.loads(line) for line in live.stdout.splitlines()] == [
        json.loads(line) for line in replays[0].splitlines()
    ]
    stats = json.loads(report_json.read_text(encoding="utf-8"))
    assert stats["hits"] == 2 and stats["misses"] == 0 and stats["hit_rate"] == 1.0


def test_record_new_mode_falls_back_to_upstream_and_persists(tmp_path: Path) -> None:
    cassette_path = tmp_path / "grow.jsonl"
    cassette = Cassette(cassette_path)
    cassette.initialize({"mode": "record_new"})
    with MCPClient(Target.stdio([sys.executable, "-m", "mcpguard.targets.good_server"])) as upstream:
        replay = ReplayServer(cassette, strict=False, fallback_client=upstream)
        req = {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "add", "arguments": {"a": 10, "b": 5}}}
        r1 = replay.handle(req)
        assert r1 is not None and r1["result"]["structuredContent"] == {"result": 15.0}
        assert replay.recorded_new == 1

    # Fresh ReplayServer with NO upstream replays the newly persisted interaction offline!
    offline = ReplayServer(cassette_path, strict=True)
    r2 = offline.handle({"jsonrpc": "2.0", "id": 42, "method": "tools/call", "params": {"name": "add", "arguments": {"a": 10, "b": 5}}})
    assert r2 is not None and r2["id"] == 42 and r2["result"]["structuredContent"] == {"result": 15.0}


def test_streamable_http_replay_server_serves_frozen_cassette(tmp_path: Path) -> None:
    cassette_path = tmp_path / "http_replay.jsonl"
    cassette = Cassette(cassette_path)
    cassette.initialize({"fixture": "good_server"})
    with MCPClient(Target.stdio([sys.executable, "-m", "mcpguard.targets.good_server"])) as live:
        cassette.record(
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "mcp-guard", "version": "0.1.0"}}},
            live.initialize_response.raw,
        )
        t_resp = live.request("tools/list")
        cassette.record({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}, t_resp.raw)
        c_resp = live.call_tool("add", {"a": 3, "b": 4})
        cassette.record(
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "add", "arguments": {"a": 3, "b": 4}}},
            c_resp.response.raw,
        )

    port = _free_port()
    app = create_replay_app(str(cassette_path), strict=True)
    config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    try:
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.3):
                    break
            except OSError:
                time.sleep(0.05)
        with MCPClient(Target.http(f"http://127.0.0.1:{port}/mcp")) as http_client:
            tools = http_client.list_tools()
            assert any(t["name"] == "add" for t in tools)
            res = http_client.call_tool("add", {"a": 3, "b": 4})
            assert res.result["structuredContent"] == {"result": 7.0}
    finally:
        server.should_exit = True
        thread.join(timeout=3)


def test_http_upstream_recording_freezes_timestamp_and_bridge_matches_agentbench(tmp_path: Path) -> None:
    port = _free_port()
    proc = subprocess.Popen(
        [sys.executable, "-m", "mcpguard.targets.weather_http_server", "--port", str(port)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    url = f"http://127.0.0.1:{port}/mcp"
    cassette = tmp_path / "weather.jsonl"
    command = [sys.executable, "-c", "from mcpguard.cli import main; main()", "proxy"]
    frames = [
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "test", "version": "1"}},
        },
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "weather_reading", "arguments": {}}},
    ]
    inputs = "".join(json.dumps(frame) + "\n" for frame in frames).encode()
    try:
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                    break
            except OSError:
                time.sleep(0.05)
        live = subprocess.run(
            [*command, "record", "--cassette", str(cassette), "--upstream-http", url],
            input=inputs,
            capture_output=True,
            timeout=10,
            check=True,
        )
    finally:
        proc.terminate()
        proc.wait(timeout=5)

    recorded_reading = json.loads(live.stdout.splitlines()[-1])["result"]["structuredContent"]
    assert recorded_reading["measured_at_ns"] > 0

    # Verify MCPReplayToolBridge replays identically across 5 independent trials offline
    bridge = MCPReplayToolBridge(cassette, strict=False)
    assert any(t["name"] == "weather_reading" for t in bridge.list_tools())
    outputs = []
    for _ in range(5):
        bridge.reset()
        outputs.append(asyncio.run(bridge.invoke("weather_reading", {})))
    assert all(o == recorded_reading for o in outputs)

    # If sibling agentbench-lite venv is present in workspace, verify live ToolGateway integration!
    agentbench_root = Path(__file__).resolve().parents[2] / "agentbench-lite"
    agentbench_py = agentbench_root / ".venv" / "bin" / "python"
    mcpguard_src = Path(__file__).resolve().parents[1] / "src"
    if agentbench_py.exists():
        script = (
            "import asyncio, json, sys\n"
            f"sys.path.insert(0, {str(mcpguard_src)!r})\n"
            "from mcpguard.proxy.bridge import MCPReplayToolBridge\n"
            "from agentbench.runner.tool_gateway import ToolGateway\n"
            "from agentbench.schemas.task import FaultInjectionSpec\n"
            "from agentbench.tracing.collector import TrialTraceCollector\n"
            f"bridge = MCPReplayToolBridge({str(cassette)!r}, strict=False)\n"
            "ab_tools = bridge.to_agentbench_tools()\n"
            "class _Env:\n"
            "    def get_tool(self, n): return ab_tools.get(n)\n"
            "results = []\n"
            "for i in range(3):\n"
            "    bridge.reset()\n"
            "    c = TrialTraceCollector(task_id='mcp-replay-demo', trial_index=i)\n"
            "    gw = ToolGateway(env=_Env(), fault_spec=FaultInjectionSpec(enabled=False), collector=c)\n"
            "    out = asyncio.run(gw.invoke('Check weather via frozen MCP replay', 'weather_reading', {}))\n"
            "    assert not out.is_error\n"
            "    results.append(out.raw_result)\n"
            "print(json.dumps(results))\n"
        )
        proc_ab = subprocess.run([str(agentbench_py), "-c", script], capture_output=True, text=True, check=True, timeout=15)
        ab_results = json.loads(proc_ab.stdout)
        assert len(ab_results) == 3
        assert all(item == recorded_reading for item in ab_results)
