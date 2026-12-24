# MCP-Guard 验收记录

| 模块 | 实现范围 | 实测验收 |
|---|---|---|
| **核心协议与契约测试** | 原始 JSON-RPC 客户端（stdio / Streamable HTTP）、39 条规则（`PROTO-001~015`、`SCHEMA-001~014`、`CALL-001~006`、`RES-001~004`）、`ExecutionPolicy` 护栏、0-100 评分 | 良性靶场 `good_server` **100.0/100（A 级）**；8 个真实开源 MCP Server（64 个工具）全部跑通 |
| **Hypothesis 模糊测试** | Draft 2020-12 编译器、`valid`/`boundary`/`invalid` 三模式、**原生 Shrinking 最小复现**、崩溃/超时自动重启 | `buggy_server` 349 次调用检出崩溃/超时/`-32603`/泄露/校验缺失并自动 Shrink；官方 SDK `mcp==2.3.0` 实测检出 `bool→int` 强转差异 |
| **纵深安全与间接注入** | 静态投毒 `SEC-TP-001~007` + `SEC-EA-001`、Rug Pull 字段级 Diff、GB 11643 + Luhn 校验、动态金丝雀 `SEC-DY-001~005`（含本地环回 HTTP SSRF）、8 模板间接注入评测、OWASP 7/7 矩阵 | 24 项植入缺陷 **24/24（100% Recall）**；良性及 7 个生产开源 Server 安全误报为 **0**；阿里云百炼实测数据隔离防御将 `deepseek-v4.1-flash` ASR 从 **80%→20%**、`qwen-flash` ASR 从 **50%→0%** |
| **工具调用准确性评测** | 6 类 60 条基准集、3 个分级离线基线 + OpenAI 兼容 API、Wilson 95% CI + Paired Bootstrap + Exact McNemar 检验 | 阿里云百炼双模型真测完成：`deepseek-v4.1-flash` **85.0%** vs `qwen-flash-2025-07-28` **95.0%**（McNemar `p=0.1094`） |
| **录制回放与项目 1 联调** | stdio & Streamable HTTP 录制/回放、凭证脱敏（含新版 `sk-ws-` 与 `github_pat_`）、`--match-ignore`、`record_new`、`MCPReplayToolBridge` 对接 `agentbench-lite` | HTTP 天气靶场 5 次离线回放**字节一致（方差 0，提速 2.1x）**，`agentbench-lite` `ToolGateway` 联调通过 |
| **生产治理、插件与 CI** | Baseline 增量 Diff 门禁、`--sandbox docker` 硬隔离、细粒度 pytest11 插件（单工具拆分 + `*.mcp.yaml` + `@mark.mcp`）、5 种报告、`.github/workflows/mcp-guard.yml` | **38 项 pytest 测试全绿**；GitHub Actions 远程流水线已推送验证 |

完整数据见 [benchmarks/RESULTS.md](../benchmarks/RESULTS.md)、[reports/oss-audit/SUMMARY.md](../reports/oss-audit/SUMMARY.md) 与 [reports/live-llm-eval/live_llm_results.json](../reports/live-llm-eval/live_llm_results.json)。
