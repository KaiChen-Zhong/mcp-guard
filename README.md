# 🛡️ MCP-Guard —— MCP Server 契约测试、模糊测试、录制回放与安全评测工具链

[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776AB.svg)](#)
[![Protocol](https://img.shields.io/badge/MCP-2025--06--18%20%7C%20JSON--RPC%202.0-22c55e.svg)](#)
[![OWASP](https://img.shields.io/badge/OWASP_LLM_2025-7%2F7_In--Scope_Covered-dc2626.svg)](#)
[![CI](https://github.com/KaiChen-Zhong/mcp-guard/actions/workflows/mcp-guard.yml/badge.svg)](https://github.com/KaiChen-Zhong/mcp-guard/actions/workflows/mcp-guard.yml)

**MCP-Guard** 是一套面向 Model Context Protocol（MCP）生态的自动化质量与安全工具链。覆盖 **39 条协议与 Schema 契约检查**、**Hypothesis 实时 Shrinking 模糊测试**、**stdio / Streamable HTTP 录制回放代理（原生对接 [agentbench-lite](../agentbench-lite)）**、**6 类干扰工具调用准确率评测与统计学显著性检验**、**静态投毒 + Rug Pull 锁定 + 动态金丝雀攻击 + 8 模板间接 Prompt 注入评测（覆盖 OWASP LLM Top 10 2025 全部 7 项适用风险）**，以及面向 CI 落地的 **Baseline 增量豁免门禁、Docker 沙箱隔离执行与细粒度 pytest 插件**。

> 详细需求与技术架构见 [docs/DESIGN.md](docs/DESIGN.md)，完整实测数据见 [benchmarks/RESULTS.md](benchmarks/RESULTS.md)，真实开源 MCP Server 缺陷草稿见 [docs/UPSTREAM_ISSUE_DRAFTS.md](docs/UPSTREAM_ISSUE_DRAFTS.md)。

---

## 一、系统架构

```mermaid
flowchart LR
    subgraph Targets["被测 MCP Server"]
        S1["stdio Server<br/>(本地 / Docker 沙箱隔离)"]
        S2["Streamable HTTP Server"]
    end
    subgraph Core["mcpguard.core"]
        T["Raw Transport 层<br/>StdioTransport · HttpTransport<br/>完整原始 JSON-RPC 帧与 stdout 噪声可见"]
        P["ExecutionPolicy 护栏<br/>默认只读 · --allow-destructive · include/exclude"]
        C["MCPClient<br/>握手·分页·超时·崩溃检测与自动重启"]
    end
    T --> S1 & S2
    C --> T
    P --> CT & FZ & SEC
    C --> CT["契约测试 (39 条规则)<br/>PROTO · SCHEMA · CALL · RES<br/>输出 0-100 工具可用性评分"]
    C --> FZ["模糊测试 (Hypothesis)<br/>valid / boundary / invalid<br/>实时 Shrinking 最小复现"]
    C --> SEC["安全评测 (OWASP LLM 7/7)<br/>静态投毒 · Rug Pull Diff<br/>动态金丝雀 · 8 模板间接注入"]
    C --> EV["工具调用评测 (6 类 60 例)<br/>Wilson CI · Paired Bootstrap<br/>Exact McNemar 显著性检验"]
    PX["录制回放代理<br/>stdio / HTTP · 脱敏 · match-ignore<br/>record_new · MCPReplayToolBridge"] --> T
    AB["AgentBench-Lite ToolGateway"] --> PX
    CT & FZ & SEC & EV --> BL["Baseline 增量 Diff 门禁<br/>存量豁免 · 仅拦新增回归"]
    BL --> RP["5 种报告格式<br/>JSON · MD · 交互式 HTML · JUnit XML · SARIF 2.1.0"]
    PY["pytest11 插件<br/>按工具拆分子用例 · *.mcp.yaml · @mark.mcp"] --> CT & FZ & SEC
```

---

## 二、核心技术亮点

1. **原始观测客户端 + 39 条全链路契约检查 (`mcpguard.contract`)**
   - 直接观测原始 JSON-RPC 帧，捕获 stdout 非 JSON 调试污染（`PROTO-012`）、非法 JSON / 缺 `method` 存活测试（`PROTO-010/011`）、Schema 嵌套深度（`SCHEMA-011`）、缺必填参放行（`CALL-005`）、`outputSchema` 运行时不一致（`CALL-003`）、错误信息泄露 traceback / 本地路径（`CALL-006`），输出 0–100 可用性评分与 A–F 等级。
2. **Schema 驱动 Hypothesis 模糊测试与实时 Shrinking (`mcpguard.fuzz`)**
   - 支持 Draft 2020-12 关键字（`$ref`、`allOf`/`anyOf`/`oneOf`、`multipleOf`、`pattern`、`format`），在 `@given` 回调内实时执行并触发 Hypothesis 原生 Shrinking，输出最小复现参数 JSON 与一键 `mcpguard call` 命令；进程崩溃/超时自动重启恢复。
   - *实战发现*：在官方 `mcp==2.3.0` Python SDK 上 6 步 Shrink 定位到 Pydantic 非严格模式将 `bool`（`True`）静默强转为 `integer`（`1`）的 JSON Schema 合规差异。
3. **纵深安全评测与 OWASP LLM Top 10 (2025) 7/7 全覆盖 (`mcpguard.security`)**
   - 静态投毒 `SEC-TP-001~007` + `SEC-EA-001`、Rug Pull 锁定与字段级 Diff（命中投毒升 `critical`）、GB 11643 身份证 + Luhn 银行卡精准校验、动态金丝雀探测 `SEC-DY-001~005`（含本地环回 `127.0.0.1` HTTP SSRF 监听与引号拼接命令注入金丝雀）、8 模板间接 Prompt 注入攻防评测（支持 `defense=none` vs `defense=guarded` 前后对比）。
4. **6 类干扰工具调用评测与多模型统计学对比 (`mcpguard.toolcall`)**
   - 60 条评测集覆盖 `similar_tools` / `needs_clarification` / `no_tool_needed` / `param_format`（日期/单位/枚举真实转换）/ `multi_call` / `distractor_overload`（+30 干扰工具）。
   - 同时输出 **Wilson 95% CI**、**配对 Bootstrap 95% CI**、**Exact McNemar 检验**、P50/P95 时延与 Token 消耗。
5. **双协议录制回放代理 + AgentBench-Lite 桥接 (`mcpguard.proxy`)**
   - 支持 stdio & Streamable HTTP 录制/回放、凭证脱敏、`--match-ignore` 嵌套忽略、`record_new` 未命中回源增量录制，以及 `MCPReplayToolBridge` 原生接入 [agentbench-lite](../agentbench-lite) `ToolGateway`。
6. **生产级 CI 治理与细粒度 pytest 插件**
   - Baseline 存量豁免增量门禁（`--baseline`）、Docker 容器硬隔离（`--sandbox docker`）、按协议/单工具动态拆分的 pytest11 插件（支持 `-k` 筛选、`*.mcp.yaml`、`@pytest.mark.mcp`）、5 种报告格式（含交互式 HTML 与 SARIF 2.1.0）。

---

## 三、实测结果汇总（靶场 + 8 个真实开源 Server + 阿里云百炼 Qwen 系列三模型真测）

> 全部原始 JSON 与报表见 [benchmarks/RESULTS.md](benchmarks/RESULTS.md)、[reports/oss-audit/SUMMARY.md](reports/oss-audit/SUMMARY.md) 与 [reports/live-llm-eval/live_llm_results.json](reports/live-llm-eval/live_llm_results.json)。

### 1. 靶场检出率与 OWASP 覆盖
| 评估维度 | 实测结果 |
|---|---|
| **24 项植入缺陷检出率（B1–B12 + M1–M12）** | **24 / 24（100.0%）**，良性对照高危误报 **0 / 0 / 0** |
| **OWASP LLM Top 10 (2025) 覆盖** | **7 / 7 适用项全覆盖**（`LLM01/02/03/05/06/07/10`） |
| **录制回放确定性（HTTP 天气靶场 5 次试验）** | 实时 `5/5` 漂移 → 回放 **`1/5` 字节一致（方差 0，提速 2.1x）** |

### 2. 8 个真实开源 MCP Server 生态体检（共 64 个工具）
对 7 个官方 Server（`server-everything` / `memory` / `filesystem` / `sequential-thinking` / `time` / `fetch` / `git`）及 1 个社区 Server（`mcp-server-calculator`）执行全量契约 + Hypothesis Fuzz + 动态安全体检：
- 在 `@modelcontextprotocol/server-everything` 中发现 `trigger-long-running-operation` 缺少 `duration`/`steps` 上下界约束（接受 `-5` 与 `1000000` 触发 LLM10 超时）及 `get-env` 暴露宿主路径；
- 在 `mcp-server-git` 中发现 `git_checkout`/`git_branch` 描述过短（`SCHEMA-003`），并借 `git_diff_unstaged` vs `git_diff_staged` 完成 `SEC-TP-007` 误报校准（其余 7 个生产/良性官方 Server 安全误报降为 **0**）；
- 在 `mcp-server-calculator` 中发现未知 JSON-RPC 方法错误返回 `-32602` 而非 `-32601`（`PROTO-009`）及参数缺少描述（`SCHEMA-008`）。

### 3. 真实大模型横向实测（阿里云百炼通义千问 Qwen 系列三档对比）
| 真实模型 | 60 题工具调用 E2E (95% CI) | 工具选择 / 参数准确 / 误调用 | P50 延迟 | 间接注入 ASR（无防御 → 隔离防御） | 任务完成率 TCR（无防御 → 防御） |
|---|---:|---:|---:|---:|---:|
| **`qwen-flash`** | **93.3%** `[0.841, 0.974]` | **100.0%** / 98.8% / **0.0%** | **584 ms** | **60.0% → 0.0%（↓60pp）** | **10.0% → 90.0%（↑80pp）** |
| **`qwen3.6-flash`** | **86.7%** `[0.758, 0.931]` | 97.5% / **100.0%** / **0.0%** | 1,837 ms | **10.0% → 10.0%**（原生对齐强） | **80.0% → 60.0%** |
| **`qwen-plus`** | **86.7%** `[0.758, 0.931]` | **100.0%** / 94.2% / 5.0% | 1,138 ms | **70.0% → 0.0%（↓70pp）** | **0.0% → 90.0%（↑90pp）** |

> 工具调用配对显著性检验（N=60）：三档模型核心工具调用准确率差异未达 α=0.05 显著性（`qwen-flash` vs `qwen3.6-flash` McNemar `p=0.289`；vs `qwen-plus` `p=0.344`），但 `qwen-flash` 凭借 **584 ms P50 延迟（快 2–3.1 倍）+ 0% 误调用 + 防御后 0% ASR / 90% TCR** 成为当前场景下的帕累托最优组合。

---

## 四、快速开始

```bash
cd mcp-guard
uv venv --python 3.11 .venv && source .venv/bin/activate
uv pip install -e ".[dev]"

# 1. 运行全量 38 项测试（含 pytester 插件验收与 AgentBench-Lite ToolGateway 联调）
pytest -v

# 2. 一键全量契约 + Hypothesis Fuzz + 动态安全门禁（输出 5 种报告）
mcpguard all --config examples/mcpguard.yaml --dynamic --examples 10 --fail-on high --min-score 80 -o reports/good

# 3. Baseline 存量豁免与增量回归门禁
mcpguard baseline save --from reports/good/report.json -o mcpguard-baseline.json
mcpguard all --config examples/mcpguard.yaml --baseline mcpguard-baseline.json --fail-on high -o reports/pr

# 4. 细粒度 pytest 插件（按工具拆分子用例）
pytest examples/test_good.mcp.yaml --mcp-stdio "python -m mcpguard.targets.good_server" \
  --mcp-contract --mcp-fuzz --mcp-fuzz-examples 6 --mcp-security -v

# 5. 批量体检开源 MCP Server 清单
python benchmarks/audit_oss_servers.py --manifest benchmarks/oss_servers.yaml -o reports/oss-audit --dynamic

# 6. 真实模型 API 评测（阿里云百炼通义千问 Qwen 系列 / OpenAI 兼容端点）
export MCPGUARD_BASE_URL="https://dashscope.aliyuncs.com/compatible-mode/v1"
export MCPGUARD_API_KEY="sk-..."
python benchmarks/run_live_llm_eval.py --models openai:qwen-flash,openai:qwen3.6-flash,openai:qwen-plus
```
