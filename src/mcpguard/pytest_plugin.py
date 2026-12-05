"""pytest options and session fixtures for MCP-Guard."""
from __future__ import annotations

import shlex
from pathlib import Path
from typing import Any

import pytest
import yaml

from mcpguard.core.client import MCPClient
from mcpguard.core.target import Target
from mcpguard.contract.runner import run_contract
from mcpguard.fuzz.engine import run_fuzz


def pytest_addoption(parser: pytest.Parser) -> None:
    group = parser.getgroup("mcpguard")
    group.addoption("--mcp-stdio", action="store", default=None, help="stdio MCP server command")
    group.addoption("--mcp-http", action="store", default=None, help="Streamable HTTP MCP server URL")
    group.addoption("--mcp-contract", action="store_true", default=False, help="run MCP contract checks")
    group.addoption("--mcp-fuzz", action="store_true", default=False, help="run schema-driven fuzz checks")
    group.addoption("--mcp-fuzz-examples", action="store", type=int, default=5)


@pytest.fixture(scope="session")
def mcp_target(request: pytest.FixtureRequest) -> Target:
    command = request.config.getoption("--mcp-stdio")
    url = request.config.getoption("--mcp-http")
    if command:
        return Target.stdio(shlex.split(command))
    if url:
        return Target.http(url)
    pytest.skip("pass --mcp-stdio or --mcp-http to enable MCP fixtures")


@pytest.fixture(scope="session")
def mcp_client(mcp_target: Target):
    client = MCPClient(mcp_target)
    client.start()
    try:
        yield client
    finally:
        client.close()


@pytest.fixture(scope="session")
def mcp_tools(mcp_client: MCPClient) -> list[dict[str, Any]]:
    return mcp_client.list_tools()


def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    if not (config.getoption("--mcp-contract") or config.getoption("--mcp-fuzz")):
        return
    command = config.getoption("--mcp-stdio")
    url = config.getoption("--mcp-http")
    if not command and not url:
        return
    target = Target.stdio(shlex.split(command)) if command else Target.http(url)
    session = config.pluginmanager.get_plugin("session")
    if config.getoption("--mcp-contract"):
        items.append(MCPGeneratedItem.from_parent(session, name="mcp-contract", target=target, mode="contract"))
    if config.getoption("--mcp-fuzz"):
        items.append(MCPGeneratedItem.from_parent(session, name="mcp-fuzz", target=target, mode="fuzz",
                                                  examples=config.getoption("--mcp-fuzz-examples")))


class MCPGeneratedItem(pytest.Item):
    def __init__(self, *, target: Target, mode: str, examples: int = 5, **kwargs: Any):
        super().__init__(**kwargs)
        self.target = target
        self.mode = mode
        self.examples = examples

    def runtest(self) -> None:
        with MCPClient(self.target) as client:
            report = run_contract(client) if self.mode == "contract" else run_fuzz(client, examples=self.examples)
        failures = [finding for finding in report.findings if finding.severity in {"critical", "high"}]
        if failures:
            details = "\n".join(f"{item.rule_id} [{item.severity}] {item.title}: {item.detail}" for item in failures)
            raise AssertionError(details)


class MCPYamlFile(pytest.File):
    def collect(self):
        document = yaml.safe_load(Path(str(self.path)).read_text(encoding="utf-8")) or {}
        target_data = document.get("target")
        cases = document.get("cases") or []
        if not isinstance(target_data, dict) or not isinstance(cases, list):
            raise pytest.UsageError("MCP YAML needs a target mapping and a cases list")
        target = Target.from_dict(target_data)
        for index, case in enumerate(cases):
            yield MCPYamlItem.from_parent(self, name=str(case.get("name", f"case-{index + 1}")), target=target, case=case)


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
        if "structured" in expect and result.result.get("structuredContent") != expect["structured"]:
            raise AssertionError(f"structuredContent mismatch: {result.result.get('structuredContent')!r}")
        if "max_latency_ms" in expect and result.latency_ms > float(expect["max_latency_ms"]):
            raise AssertionError(f"latency {result.latency_ms:.1f}ms exceeds {expect['max_latency_ms']}ms")


def pytest_collect_file(file_path: Path, parent: pytest.Collector):
    if file_path.name.endswith(".mcp.yaml"):
        return MCPYamlFile.from_parent(parent, path=file_path)
