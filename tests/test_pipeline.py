import json
import socket
import subprocess
import sys
import time

import pytest

from mcpguard.cli import _gate
from mcpguard.fuzz.engine import _samples
from mcpguard.model import Finding, Report
from mcpguard.reporting.render import write_report


def test_bounded_input_modes_are_reproducible():
    schema = {
        "type": "object",
        "required": ["code"],
        "properties": {"code": {"type": "string", "minLength": 2, "maxLength": 3}},
    }
    boundary = _samples(schema, "boundary", 8, 42)
    invalid = _samples(schema, "invalid", 8, 42)
    assert boundary == _samples(schema, "boundary", 8, 42)
    assert all(2 <= len(sample["code"]) <= 3 for sample in boundary)
    assert all(
        not isinstance(sample.get("code"), str) or not 2 <= len(sample["code"]) <= 3
        for sample in invalid
    )


def test_information_does_not_break_the_gate():
    report = Report("test", findings=[Finding("1", "test", "INFO", "info", "info", "")])
    assert not _gate(report, "high")


def test_report_formats_are_written(tmp_path):
    paths = write_report(Report("test"), tmp_path)
    assert {path.name for path in paths} == {
        "report.json", "report.md", "report.html", "report.junit", "report.sarif",
    }
    assert json.loads((tmp_path / "report.json").read_text())["grade"] == "A"


def test_stdio_record_and_replay_is_deterministic(tmp_path):
    command = [sys.executable, "-c", "from mcpguard.cli import main; main()", "proxy"]
    cassette = tmp_path / "session.jsonl"
    frames = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
            "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "test", "version": "1"},
        }},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "add", "arguments": {"a": 1, "b": 2}}},
    ]
    inputs = "".join(json.dumps(frame) + "\n" for frame in frames).encode()
    live = subprocess.run(
        [*command, "record", "--cassette", str(cassette), "--", sys.executable, "-m", "mcpguard.targets.good_server"],
        input=inputs, capture_output=True, check=True, timeout=10,
    )
    replays = [
        subprocess.run([*command, "replay", "--cassette", str(cassette)], input=inputs,
                       capture_output=True, check=True, timeout=10).stdout
        for _ in range(2)
    ]
    assert replays[0] == replays[1]
    assert [json.loads(line) for line in live.stdout.splitlines()] == [
        json.loads(line) for line in replays[0].splitlines()
    ]
    assert json.loads(replays[0].splitlines()[-1])["result"]["structuredContent"] == {"result": 3.0}


@pytest.mark.integration
def test_http_upstream_recording_freezes_the_reading(tmp_path):
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
    server = subprocess.Popen(
        [sys.executable, "-m", "mcpguard.targets.weather_http_server", "--port", str(port)],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    url = f"http://127.0.0.1:{port}/mcp"
    cassette = tmp_path / "weather.jsonl"
    command = [sys.executable, "-c", "from mcpguard.cli import main; main()", "proxy"]
    frames = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
            "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "test", "version": "1"},
        }},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {
            "name": "weather_reading", "arguments": {},
        }},
    ]
    inputs = "".join(json.dumps(frame) + "\n" for frame in frames).encode()
    try:
        deadline = time.monotonic() + 5
        while True:
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=1):
                    break
            except OSError:
                if server.poll() is not None or time.monotonic() >= deadline:
                    raise
                time.sleep(0.05)
        live = subprocess.run(
            [*command, "record", "--cassette", str(cassette), "--upstream-http", url],
            input=inputs, capture_output=True, timeout=10,
        )
        assert live.returncode == 0, live.stderr.decode()
    finally:
        server.terminate()
        server.wait(timeout=5)
    replay = subprocess.run([*command, "replay", "--cassette", str(cassette)],
                            input=inputs, capture_output=True, check=True, timeout=10)
    saved = json.loads(live.stdout.splitlines()[-1])["result"]["structuredContent"]
    assert saved["measured_at_ns"] > 0
    assert saved == json.loads(replay.stdout.splitlines()[-1])["result"]["structuredContent"]
