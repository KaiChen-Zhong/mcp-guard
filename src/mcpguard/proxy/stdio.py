"""Line-oriented stdio recording proxy and deterministic replay process."""
from __future__ import annotations

import json
import queue
import subprocess
import sys
import threading
import time
from typing import Any

from mcpguard.core.client import MCPClient
from mcpguard.core.errors import TransportError
from mcpguard.core.target import Target
from mcpguard.proxy.cassette import DEFAULT_IGNORED_PATHS, Cassette, ReplayServer


def _reader(pipe: Any, inbox: queue.Queue[str]) -> None:
    for line in iter(pipe.readline, b""):
        inbox.put(line.decode("utf-8", errors="replace"))


def record_stdio(
    command: list[str],
    cassette_path: str,
    *,
    ignored_paths: tuple[str, ...] = DEFAULT_IGNORED_PATHS,
) -> int:
    cassette = Cassette(cassette_path)
    cassette.initialize({"command": command})
    process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=None, bufsize=0)
    assert process.stdin and process.stdout
    inbox: queue.Queue[str] = queue.Queue()
    threading.Thread(target=_reader, args=(process.stdout, inbox), daemon=True).start()
    try:
        for line in sys.stdin:
            started = time.perf_counter()
            try:
                request = json.loads(line)
            except json.JSONDecodeError:
                process.stdin.write(line.encode())
                process.stdin.flush()
                continue
            process.stdin.write((json.dumps(request, ensure_ascii=False) + "\n").encode())
            process.stdin.flush()
            request_id = request.get("id") if isinstance(request, dict) else None
            if request_id is None:
                if isinstance(request, dict):
                    cassette.record_notification("c2s", request)
                continue
            while True:
                response_line = inbox.get(timeout=30)
                response = json.loads(response_line)
                response_items = response if isinstance(response, list) else [response]
                matched = False
                for item in response_items:
                    if isinstance(item, dict) and item.get("id") == request_id:
                        sys.stdout.write(json.dumps(item, ensure_ascii=False) + "\n")
                        sys.stdout.flush()
                        cassette.record(
                            request, item, (time.perf_counter() - started) * 1000, ignored_paths=ignored_paths
                        )
                        matched = True
                        break
                    if isinstance(item, dict) and "method" in item and "id" not in item:
                        cassette.record_notification("s2c", item)
                if matched:
                    break
                sys.stdout.write(response_line)
                sys.stdout.flush()
        process.stdin.close()
        return process.wait(timeout=3)
    except (BrokenPipeError, queue.Empty, subprocess.TimeoutExpired):
        return process.poll() or 1
    finally:
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=2)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()


def record_http(
    url: str,
    cassette_path: str,
    *,
    ignored_paths: tuple[str, ...] = DEFAULT_IGNORED_PATHS,
) -> int:
    """Expose a stdio endpoint backed by a Streamable HTTP upstream."""
    target = Target.http(url)
    cassette = Cassette(cassette_path)
    cassette.initialize(target.to_dict())
    client = MCPClient(target)
    client.start(initialize=False)
    try:
        for line in sys.stdin:
            request = json.loads(line)
            if not isinstance(request, dict):
                continue
            if "id" not in request:
                cassette.record_notification("c2s", request)
                client.send_raw(line)
                continue
            method = request.get("method", "")
            timeout = target.init_timeout if method == "initialize" else target.request_timeout
            response = client.request_raw(line, request["id"], method, timeout)
            if method == "initialize" and isinstance(response.result, dict):
                version = response.result.get("protocolVersion")
                if isinstance(version, str) and client.transport:
                    client.transport.set_protocol_version(version)
            cassette.record(request, response.raw, response.latency_ms, ignored_paths=ignored_paths)
            sys.stdout.write(json.dumps(response.raw, ensure_ascii=False) + "\n")
            sys.stdout.flush()
    except (TransportError, ValueError) as exc:
        print(f"HTTP recording failed: {exc}", file=sys.stderr)
        return 1
    finally:
        client.close()
    return 0


def replay_stdio(
    cassette_path: str,
    *,
    strict: bool = True,
    ignored_paths: tuple[str, ...] = DEFAULT_IGNORED_PATHS,
    fallback_target: Target | None = None,
    report_path: str | None = None,
) -> int:
    fallback_client: MCPClient | None = None
    if fallback_target is not None:
        fallback_client = MCPClient(fallback_target)
        fallback_client.start(initialize=True)
    replay = ReplayServer(
        cassette_path,
        strict=strict,
        ignored_paths=ignored_paths,
        fallback_client=fallback_client,
    )
    try:
        for line in sys.stdin:
            try:
                message = json.loads(line)
            except json.JSONDecodeError:
                continue
            messages = message if isinstance(message, list) else [message]
            for item in messages:
                if isinstance(item, dict) and "id" in item:
                    response = replay.handle(item)
                    if response is not None:
                        sys.stdout.write(json.dumps(response, ensure_ascii=False) + "\n")
                        sys.stdout.flush()
    finally:
        if report_path:
            replay.write_stats(report_path)
        if fallback_client is not None:
            fallback_client.close()
    return 0
