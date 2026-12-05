# MCP-Guard 验收记录

| 模块 | 支持范围 | 本地验收 |
|---|---|---|
| MCP 客户端与契约 | stdio、Streamable HTTP、握手、分页、超时、协议与工具 Schema 检查、资源读取校验 | 良性靶场 99.86/100，A 级 |
| Schema 模糊测试 | Hypothesis 固定 seed，生成普通合法、边界、非法参数，发出前校验 Schema | 良性靶场以每个模式 3 个样例为预算，未发现高危及以上问题 |
| 录制回放 | stdio 对外接口，支持 stdio 或 Streamable HTTP 上游，JSONL 脱敏录制，按指纹顺序消费记录 | 同一 stdio 录制回放两次字节一致。HTTP 天气靶场停服后可回放录制时的时间戳 |
| 工具调用评测 | 6 类 60 条用例，离线规则基线，OpenAI 兼容适配器，Wilson 95% 区间 | 离线规则基线通过 60/60，用例与基线均随包提供 |
| 安全检查 | 工具元数据、定义锁定与会话漂移、输出中的敏感内容与指令特征、已有 Agent 轨迹白名单审计 | 契约与安全靶场的 8 个清单预置项全部检出。良性靶场的契约、模糊及安全模块均为 0 个高危及以上发现 |
| pytest 和报告 | 自动生成契约和模糊两类测试项，收集声明式 YAML。导出 JSON、Markdown、HTML、JUnit XML 和 SARIF | 15 项测试通过，五种格式均已落盘 |

## 与设计规格的差异

- 39 条契约检查尚未全部覆盖。契约分按协议、工具、资源分别计算并加权汇总。pytest 以模块聚合，JUnit 以发现生成测试项。
- Schema 生成器覆盖常见关键字，当前样例只使用 Hypothesis 生成阶段。完整 JSON Schema 支持、失败样例 shrinking、跨模型配对 bootstrap 仍待实现。
- 回放支持按 JSON-RPC 请求匹配，服务端通知、未命中回源、可配置匹配路径以及 HTTP 对外监听仍待实现。
- 安全模块以防御性检测和已有轨迹审计为范围。主动漏洞利用探测和自动攻击型 Agent 评测未纳入实现。
- 基准结果只适用于清单中定义的 8 个预置问题。真实模型 API 和 Docker 构建尚未验收。全新 Python 3.11 环境安装后通过 15 项测试及 CLI 门禁。GitHub Actions 配置已作为模板提供，启用需要具备工作流写入权限的 GitHub 凭据。

复测命令见 [README](../README.md)。本地结果见 [综合报告](../reports/verification/report.html) 和 [基准数据](../reports/verification/benchmark.json)。基准的预置项和统计口径见 [ground_truth.yaml](../benchmarks/ground_truth.yaml) 与 [run_benchmark.py](../benchmarks/run_benchmark.py)。
