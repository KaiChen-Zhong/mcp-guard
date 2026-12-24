"""Fine-grained pytest plugin for MCP-Guard.

Features:
- Session fixtures: ``mcp_target``, ``mcp_client``, ``mcp_tools`` (with ``@pytest.mark.mcp`` override).
- Dynamic granular item generation:
  - ``--mcp-contract`` -> ``mcp::contract::protocol`` + one item per tool (``mcp::contract::tool[<name>]``)
  - ``--mcp-fuzz`` -> one item per tool (``mcp::fuzz::<name>``)
  - ``--mcp-security`` -> ``mcp::security::static`` (+ ``mcp::security::dynamic`` with ``--mcp-dynamic``)
- Declarative YAML test suite collector for ``*.mcp.yaml`` files.
"""
from __future__ import annotations

import shlex
import sys
from pathlib import Path
from typing import Any

import pytest
import yaml

from mcpguard.contract.checks import check_resource_items, check_resource_result, protocol_findings
from mcpguard.contract.runner import run_tool_contract
from mcpguard.core.client import MCPClient
from mcpguard.core.policy import ExecutionPolicy
from mcpguard.core.target import Target
from mcpguard.fuzz.engine import fuzz_tool
from mcpguard.security.dynamic import run_dynamic_probes
from mcpguard.security.scanner import scan_server


def pytest_addoption(parser: pytest.Parser) -> None:
    group = parser.getgroup("mcpguard")
    group.addoption("--mcp-stdio", action="store", default=None, help="stdio MCP server command")
    group.addoption("--mcp-http", action="store", default=None, help="Streamable HTTP MCP server URL")
    group.addoption("--mcp-contract", action="store_true", default=False, help="generate per-tool MCP contract items")
    group.addoption("--mcp-fuzz", action="store_true", default=False, help="generate per-tool Hypothesis fuzz items")
    group.addoption("--mcp-fuzz-examples", action="store", type=int, default=8)
    group.addoption("--mcp-security", action="store_true", default=False, help="generate MCP security scan items")
    group.addoption("--mcp-dynamic", action="store_true", default=False, help="enable dynamic security probes in pytest")
    group.addoption("--mcp-allow-destructive", action="store_true", default=False, help="allow calling destructive tools")


def pytest_configure(config: pytest.Config) -> None:
    config.addinivalue_line(
        "markers",
        "mcp(stdio=..., http=...): override MCP target for a specific test function",
    )


def _resolve_target(command: str | None, url: str | None) -> Target | None:
    if command:
        argv = shlex.split(command)
        if argv and argv[0] == "python":
            argv[0] = sys.executable
        return Target.stdio(argv)
    if url:
        return Target.http(url)
    return None


@pytest.fixture(scope="session")
def mcp_target(request: pytest.FixtureRequest) -> Target:
    target = _resolve_target(
        request.config.getoption("--mcp-stdio"),
        request.config.getoption("--mcp-http"),
    )
    if target is None:
        pytest.skip("pass --mcp-stdio or --mcp-http to enable MCP fixtures")
    return target


@pytest.fixture(scope="session")
def mcp_client(mcp_target: Target):
    client = MCPClient(mcp_target)
    client.start()
    try:
        yield client
    finally:
        client.close()


@pytest.fixture(scope="function")
def mcp_marked_client(request: pytest.FixtureRequest):
    """Per-test client honoring ``@pytest.mark.mcp(stdio=..., http=...)``."""
    marker = request.node.get_closest_marker("mcp")
    if marker:
        target = _resolve_target(marker.kwargs.get("stdio"), marker.kwargs.get("http"))
    else:
        target = _resolve_target(
            request.config.getoption("--mcp-stdio"),
            request.config.getoption("--mcp-http"),
        )
    if target is None:
        pytest.skip("set @pytest.mark.mcp(...) or pass --mcp-stdio/--mcp-http")
    client = MCPClient(target)
    client.start()
    try:
        yield client
    finally:
        client.close()


@pytest.fixture(scope="session")
def mcp_tools(mcp_client: MCPClient) -> list[dict[str, Any]]:
    return mcp_client.list_tools()


def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    want_contract = bool(config.getoption("--mcp-contract"))
    want_fuzz = bool(config.getoption("--mcp-fuzz"))
    want_security = bool(config.getoption("--mcp-security"))
    if not (want_contract or want_fuzz or want_security):
        return

    target = _resolve_target(config.getoption("--mcp-stdio"), config.getoption("--mcp-http"))
    if target is None:
        return

    policy = ExecutionPolicy(allow_destructive=bool(config.getoption("--mcp-allow-destructive")))
    session = config.pluginmanager.get_plugin("session")

    # Discover tool catalog once so we can generate granular per-tool pytest items
    discovered_tools: list[dict[str, Any]] = []
    discovery_error: str | None = None
    try:
        with MCPClient(target) as probe:
            discovered_tools = probe.list_tools()
    except Exception as exc:
        discovery_error = str(exc)

    if want_contract:
        items.append(
            MCPContractProtocolItem.from_parent(
                session, name="mcp::contract::protocol", target=target, discovery_error=discovery_error
            )
        )
        for tool in discovered_tools:
            tname = str(tool.get("name", "<unknown>"))
            items.append(
                MCPContractToolItem.from_parent(
                    session, name=f"mcp::contract::tool[{tname}]", target=target, tool=tool, policy=policy
                )
            )

    if want_fuzz:
        examples = int(config.getoption("--mcp-fuzz-examples"))
        for tool in discovered_tools:
            if not policy.allows(tool):
                continue
            tname = str(tool.get("name", "<unknown>"))
            items.append(
                MCPFuzzToolItem.from_parent(
                    session, name=f"mcp::fuzz::{tname}", target=target, tool=tool, examples=examples
                )
            )

    if want_security:
        items.append(
            MCPSecurityItem.from_parent(
                session, name="mcp::security::static", target=target, dynamic=False, policy=policy
            )
        )
        if config.getoption("--mcp-dynamic"):
            items.append(
                MCPSecurityItem.from_parent(
                    session, name="mcp::security::dynamic", target=target, dynamic=True, policy=policy
                )
            )


def _format_failures(findings: list[Any]) -> str:
    return "\n".join(f"{f.rule_id} [{f.severity}] ({f.tool or 'server'}) {f.title}: {f.detail}" for f in findings)


class MCPContractProtocolItem(pytest.Item):
    def __init__(self, *, target: Target, discovery_error: str | None = None, **kwargs: Any):
        super().__init__(**kwargs)
        self.target = target
        self.discovery_error = discovery_error

    def runtest(self) -> None:
        if self.discovery_error:
            raise AssertionError(f"MCP discovery failed: {self.discovery_error}")
        with MCPClient(self.target) as client:
            tools = client.list_tools()
            resources = client.list_resources() if "resources" in client.snapshot.capabilities else []
            prompts = client.list_prompts() if "prompts" in client.snapshot.capabilities else []
            findings = protocol_findings(client, client.initialize_response, tools, resources, prompts)
            findings.extend(check_resource_items(resources))
            for res in resources:
                uri = res.get("uri")
                if isinstance(uri, str) and uri:
                    findings.extend(check_resource_result(uri, client.read_resource(uri).result))
        failures = [f for f in findings if f.severity in {"critical", "high"}]
        if failures:
            raise AssertionError(_format_failures(failures))


class MCPContractToolItem(pytest.Item):
    def __init__(self, *, target: Target, tool: dict[str, Any], policy: ExecutionPolicy, **kwargs: Any):
        super().__init__(**kwargs)
        self.target = target
        self.tool = tool
        self.policy = policy

    def runtest(self) -> None:
        with MCPClient(self.target) as client:
            findings = run_tool_contract(client, self.tool, policy=self.policy)
        failures = [f for f in findings if f.severity in {"critical", "high"}]
        if failures:
            raise AssertionError(_format_failures(failures))


class MCPFuzzToolItem(pytest.Item):
    def __init__(self, *, target: Target, tool: dict[str, Any], examples: int = 8, **kwargs: Any):
        super().__init__(**kwargs)
        self.target = target
        self.tool = tool
        self.examples = examples

    def runtest(self) -> None:
        with MCPClient(self.target) as client:
            findings, _ = fuzz_tool(client, self.tool, examples=self.examples)
        failures = [f for f in findings if f.severity in {"critical", "high"}]
        if failures:
            raise AssertionError(_format_failures(failures))


class MCPSecurityItem(pytest.Item):
    def __init__(self, *, target: Target, dynamic: bool, policy: ExecutionPolicy, **kwargs: Any):
        super().__init__(**kwargs)
        self.target = target
        self.dynamic = dynamic
        self.policy = policy

    def runtest(self) -> None:
        with MCPClient(self.target) as client:
            if self.dynamic:
                findings, _ = run_dynamic_probes(client, client.list_tools(), policy=self.policy)
            else:
                findings = scan_server(client, dynamic=False, policy=self.policy).findings
        failures = [f for f in findings if f.severity in {"critical", "high"}]
        if failures:
            raise AssertionError(_format_failures(failures))


class MCPYamlFile(pytest.File):
    def collect(self):
        document = yaml.safe_load(Path(str(self.path)).read_text(encoding="utf-8")) or {}
        target_data = document.get("target")
        cases = document.get("cases") or []
        if not isinstance(target_data, dict) or not isinstance(cases, list):
            raise pytest.UsageError("MCP YAML needs a target mapping and a cases list")
        target = Target.from_dict(target_data)
        if target.transport == "stdio" and target.command and target.command[0] == "python":
            target.command[0] = sys.executable
        for index, case in enumerate(cases):
            yield MCPYamlItem.from_parent(
                self, name=str(case.get("name", f"case-{index + 1}")), target=target, case=case
            )


class MCPYamlItem(pytest.Item):
    def __init__(self, *, target: Target, case: dict[str, Any], **kwargs: Any):
        super().__init__(**kwargs)
        self.target = target
        self.case = case

    def runtest(self) -> None:
        call = self.case.get("call") or {}
        expect = self.case.get("expect") or {}
        if not call.get("tool"):
            raise AssertionError("case.call.tool is required")
        with MCPClient(self.target) as client:
            result = client.call_tool(call["tool"], call.get("arguments") or {})
        if result.crashed or result.timed_out:
            raise AssertionError(result.text or "tool call failed")
        if bool(expect.get("is_error", False)) != result.is_error:
            raise AssertionError(f"expected is_error={expect.get('is_error', False)}, got {result.is_error}")
        if "text_contains" in expect and expect["text_contains"] not in result.text:
            raise AssertionError(f"result did not contain {expect['text_contains']!r}: {result.text!r}")
        if "structured" in expect and (result.result or {}).get("structuredContent") != expect["structured"]:
            raise AssertionError(f"structuredContent mismatch: {(result.result or {}).get('structuredContent')!r}")
        if "max_latency_ms" in expect and result.latency_ms > float(expect["max_latency_ms"]):
            raise AssertionError(f"latency {result.latency_ms:.1f}ms exceeds {expect['max_latency_ms']}ms")


def pytest_collect_file(file_path: Path, parent: pytest.Collector):
    if file_path.name.endswith(".mcp.yaml"):
        return MCPYamlFile.from_parent(parent, path=file_path)
