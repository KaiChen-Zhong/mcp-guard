# MCP-Guard

MCP-Guard is a Python toolkit for inspecting and testing MCP servers over stdio and Streamable HTTP. It includes a raw JSON-RPC client, schema contract checks, schema-derived fuzz inputs, a stdio cassette proxy, tool-call evaluation, static tool-definition scanning, and JSON, Markdown, HTML, JUnit, and SARIF reports.

## Install

```bash
python -m pip install -e '.[dev]'
```

The `mcpguard` command and pytest plugin are registered by the package. Python 3.11 or later is required.

## Quick start

```bash
mcpguard inspect --stdio "python -m mcpguard.targets.good_server"
mcpguard contract --stdio "python -m mcpguard.targets.good_server" --output reports/contract
mcpguard fuzz --stdio "python -m mcpguard.targets.good_server" --examples 5
mcpguard scan --stdio "python -m mcpguard.targets.malicious_server"
mcpguard eval-toolcall --stdio "python -m mcpguard.targets.good_server" --model offline:keyword
```

Commands that operate on a target also accept `--http URL` or `--config FILE`. The offline tool-call model is a deterministic heuristic baseline. Its scores describe this baseline on the included cases and do not represent an LLM's performance.

To record and replay a stdio session:

```bash
mcpguard proxy record --cassette run.jsonl -- python -m mcpguard.targets.good_server
mcpguard proxy replay --cassette run.jsonl
```

The proxy records JSON-RPC request/response values and redacts common credential patterns. Its client-facing endpoint uses stdio. For a Streamable HTTP upstream, start the local weather fixture in a separate terminal.

```bash
python -m mcpguard.targets.weather_http_server
mcpguard proxy record --cassette weather.jsonl --upstream-http http://127.0.0.1:8765/mcp
```

Configure the record or replay command as the client's stdio MCP server. Each replay process starts from the beginning of the cassette. Strict replay returns a JSON-RPC error for a request with no matching record or a sequence with all matching records consumed.

## pytest

```bash
pytest --mcp-stdio "python -m mcpguard.targets.good_server" --mcp-contract --mcp-fuzz
pytest examples/test_good.mcp.yaml
```

Declarative MCP cases use the `*.mcp.yaml` suffix. Each file contains a `target` mapping and a `cases` list with `call` and `expect` values. See [docs/DESIGN.md](docs/DESIGN.md) for the schema and supported assertions.

## Benchmark and CI

```bash
python benchmarks/run_benchmark.py
mcpguard all --config examples/mcpguard.yaml --fail-on high --min-score 90 -o reports
mcpguard audit-trace examples/trace_cases.json -o reports/trace-audit
```

The benchmark reports recall against the local fixture manifest, findings by severity on the benign fixture, and metrics for the offline heuristic. Given a JSON file of pre-recorded tool names, the trace audit checks per-case tool allowlists and required calls, with Wilson intervals for both metrics.

To enable GitHub Actions, copy the [workflow example](examples/github-actions/mcp-guard.yml) to `.github/workflows/mcp-guard.yml` and push it with a credential that can update workflows. The job installs the package, runs pytest, checks the CLI release gate and uploads reports.

See the [requirements and design](docs/DESIGN.md) and [verification record](docs/IMPLEMENTATION_STATUS.md).
