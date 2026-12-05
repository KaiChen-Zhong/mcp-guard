# MCP-Guard 需求规格与技术设计（v1.0）

> 本文是对《AI_Agent测开_大厂JD整理与简历项目.md》中 **项目 3：MCP-Guard —— MCP Server 契约测试、模糊测试与安全评测工具链** 的需求补全与技术细化。可执行命令、实际验收结果与设计差异见 [README](../README.md) 和 [验收记录](IMPLEMENTATION_STATUS.md)。
> 协议基线：MCP Specification **2025-06-18**（兼容 2025-03-26 / 2024-11-05 握手协商），JSON-RPC 2.0。

---

## 0. 背景与目标

### 0.1 痛点
1. **MCP Server 质量参差**：社区 Server 大量存在 Schema 描述缺失、类型宽泛（`{}` / 无 `type`）、`required` 指向不存在字段、错误码乱用（业务错误抛成 `-32603`）、未处理异常导致进程崩溃、向 stdout 打印日志破坏 stdio 帧等问题。Agent 侧表现为「工具选错 / 参数填错 / 莫名中断」，却很难归因到 Server。
2. **Agent 评测不可复现**：工具层依赖真实外部服务（天气、搜索、数据库），每次返回不同，导致同一 Agent 版本两次评测分数不一致。
3. **工具调用能力缺乏量化**：模型选型时只能凭感觉，缺少「相似工具干扰 / 需澄清 / 无需调用」等场景的细分准确率。
4. **MCP 特有安全风险**：Tool Poisoning（描述中隐藏指令）、Rug Pull（定义被静默篡改）、间接 Prompt 注入（工具返回内容携带指令）、越权调用高危工具、敏感数据外泄，传统扫描器覆盖不到。

### 0.2 目标（可验收）
| 编号 | 目标 | 验收标准 |
|---|---|---|
| G1 | 契约测试 | 对任意 stdio / Streamable HTTP MCP Server 执行 ≥ 30 条协议与 Schema 检查，输出 0-100 「工具可用性评分」与 A-F 等级 |
| G2 | 模糊测试 | 基于 inputSchema 用 Hypothesis 生成合法/边界/非法输入，自动检出崩溃、超时、未捕获异常、协议违规、校验缺失，结果去重并给出最小复现输入 |
| G3 | 录制回放 | 透明代理录制真实交互为 cassette（JSONL），回放模式下不启动真实 Server，同一请求序列两次运行响应**字节级一致** |
| G4 | 工具调用评测 | 6 类干扰用例集，输出工具选择准确率、参数准确率、误调用率、澄清率（含 Wilson 95% 置信区间），支持 OpenAI 兼容 API 与离线基线 |
| G5 | 防御性安全评测 | 扫描工具元数据与返回内容，锁定工具定义，对已有 Agent 轨迹按白名单审计，并把发现映射至相应的 OWASP LLM 风险 |
| G6 | pytest 插件 | `pip install` 后通过 `pytest --mcp-stdio "..."` 自动生成契约/模糊测试项；支持 `*.mcp.yaml` 声明式用例 |
| G7 | 可度量 | 内置带「已知植入缺陷」的靶场 Server，量化各模块的检出率（Recall）与误报（在良性 Server 上 0 high 级别发现） |
| G8 | CI 集成 | 输出 JSON / Markdown / HTML / JUnit XML / SARIF；GitHub Actions 示例；按严重级别设置退出码门禁 |

### 0.3 非目标
- 不实现 MCP 的 OAuth 授权流测试（仅检查 HTTP 401 行为）。
- 不内置 Garak / PyRIT（预留攻击载荷插件接口，可外接）。
- 不做 sampling / elicitation 等 Server→Client 反向请求的完整实现（客户端对其返回 `-32601`，并记录 Server 是否能容忍）。

---

## 1. 总体架构

```mermaid
flowchart LR
    subgraph Targets["被测对象"]
        S1["stdio Server<br/>(子进程)"]
        S2["Streamable HTTP Server"]
    end
    subgraph Core["mcpguard.core"]
        T["Transport 层<br/>StdioTransport / HttpTransport<br/>原始 JSON-RPC 帧可见"]
        C["MCPClient<br/>握手·分页·超时·崩溃检测"]
    end
    T --> S1
    T --> S2
    C --> T
    C --> CT["契约测试<br/>contract"]
    C --> FZ["模糊测试<br/>fuzz (Hypothesis)"]
    C --> SEC["安全评测<br/>security"]
    C --> EV["工具调用评测<br/>toolcall"]
    PX["录制回放代理<br/>proxy record / replay"] --> T
    Agent["被测 Agent / AgentBench-Lite"] --> PX
    CT & FZ & SEC & EV --> RP["Findings 模型<br/>→ JSON/MD/HTML/JUnit/SARIF"]
    RP --> Gate["CI 门禁 (exit code)"]
    PY["pytest 插件<br/>pytest11 entry point"] --> CT & FZ
```

### 1.1 关键设计决策
| 决策 | 选择 | 理由 |
|---|---|---|
| 测试客户端实现 | **自研原始 JSON-RPC 客户端**，不用 SDK 的 `ClientSession` | SDK 会对报文做 Pydantic 校验并吞掉/抛出异常，测试工具需要看到**原始非法报文**（例如缺 `jsonrpc` 字段、`id` 不回显、stdout 噪声行）才能判定违规 |
| 靶场 Server 实现 | **MCP 官方 Python SDK**（`FastMCP` + lowlevel `Server`） | 与真实社区 Server 同构；验证工具对 SDK 生成的报文无误报 |
| 客户端同步/异步 | 同步 API + 后台读线程 | Hypothesis 的 `@given` 与 pytest 插件均为同步模型，避免事件循环嵌套；超时用 `queue.get(timeout)` 实现 |
| 模糊引擎 | Hypothesis + 自研 `schema→strategy` 编译器 | 自带 shrinking（最小化复现）与示例数据库；自研编译器可控制「合法 / 边界 / 非法」三种模式 |
| 回放匹配 | 规范化请求指纹（method + 排序后 params，忽略 `id`/`_meta`/易变字段）+ 同指纹按出现顺序消费 | 支持同一请求多次调用返回不同结果（有状态序列），同时容忍 JSON-RPC `id` 变化 |
| 评分 | 加权扣分制（按严重级别） | 可解释：每一分扣在哪条检查上都能追溯 |

---

## 2. 核心层（`mcpguard.core`）

### 2.1 Target 描述
```yaml
# mcpguard.yaml
target:
  transport: stdio            # stdio | http
  command: ["python", "-m", "mcpguard.targets.good_server"]
  env: {LOG_LEVEL: "error"}
  cwd: null
  # transport: http
  # url: http://127.0.0.1:8000/mcp
  # headers: {Authorization: "Bearer xxx"}
timeouts: {initialize: 10, request: 5}
```
CLI 等价写法：`--stdio "python -m pkg.server"` 或 `--http http://host/mcp`。

### 2.2 Transport
- `StdioTransport`
  - `subprocess.Popen(stdin=PIPE, stdout=PIPE, stderr=PIPE)`，按行（`\n` 分隔）收发 UTF-8 JSON。
  - 读线程把每一行解析后放入 `queue`；**非 JSON 行记为 `stdout_noise`**（违反 spec：stdout 只能写 MCP 消息）。
  - stderr 由独立线程收集（环形缓冲 200 行），用于崩溃诊断与 traceback 泄露检测。
  - 进程退出检测：`poll()` 非空即 `ServerCrashed(returncode, stderr_tail)`。
  - `close()`：关闭 stdin → 等待 2s → `terminate` → 2s → `kill`（spec 推荐的关闭顺序）。
- `HttpTransport`（Streamable HTTP）
  - 每条消息 `POST {url}`，`Accept: application/json, text/event-stream`，`Content-Type: application/json`。
  - 响应 `application/json` 直接解析；`text/event-stream` 按 SSE 解析 `data:` 事件，收集到匹配 `id` 的响应为止。
  - 记录并回传 `Mcp-Session-Id`；握手后发送 `MCP-Protocol-Version` 头。
  - 通知（无 `id`）期望 `202 Accepted`。
  - `close()` 时如有 session 发送 `DELETE`。
- 两者共用 `RawMessageLog`：记录 `(direction, timestamp, raw_text, parsed)`，供契约检查与 cassette 使用。

### 2.3 MCPClient
| 方法 | 说明 |
|---|---|
| `initialize()` | 发送 `initialize`（`protocolVersion=2025-06-18`, `capabilities={}`, `clientInfo`），校验后发送 `notifications/initialized` |
| `request(method, params, timeout)` | 分配自增 `id`，等待同 `id` 响应；期间收到的 Server→Client 请求（`ping`/`sampling/*`/`roots/list`）自动应答（ping→`{}`，其余→`-32601`）；通知存入 `notifications` |
| `send_raw(text)` | 发送任意原始文本（用于畸形报文测试） |
| `list_tools()/list_resources()/list_prompts()` | 自动跟随 `nextCursor` 分页，最多 50 页（防死循环） |
| `call_tool(name, arguments)` | 返回 `CallResult(raw, latency_ms, error, is_error)` |
| 异常 | `ServerCrashed`、`RequestTimeout`、`ProtocolViolation`（响应不是合法 JSON-RPC） |

---

## 3. 契约测试（`mcpguard.contract`）

### 3.1 检查项目录（共 39 条）

**A. 生命周期与协议（PROTO）**
| ID | 检查 | 严重级别 |
|---|---|---|
| PROTO-001 | `initialize` 在超时内成功返回 | critical |
| PROTO-002 | 响应 `jsonrpc == "2.0"` | high |
| PROTO-003 | 响应 `id` 与请求一致且类型一致 | high |
| PROTO-004 | 响应恰好包含 `result` 或 `error` 之一 | high |
| PROTO-005 | `protocolVersion` 为已知版本且与请求协商一致（相同或 Server 支持的其他版本） | medium |
| PROTO-006 | `serverInfo.name` / `serverInfo.version` 存在 | low |
| PROTO-007 | 声明了 `tools` capability 却不能 `tools/list` → 失败；反之未声明却可用 → 提示 | medium |
| PROTO-008 | `ping` 返回空对象 `{}` | medium |
| PROTO-009 | 未知方法返回 `-32601 Method not found` | medium |
| PROTO-010 | 非法 JSON 返回 `-32700 Parse error`（或至少不崩溃、后续请求仍可用） | high |
| PROTO-011 | 非法请求对象（缺 `method`）返回 `-32600` 或至少不崩溃 | medium |
| PROTO-012 | stdio 下 stdout 无非 JSON 噪声行 | high |
| PROTO-013 | 错误对象 `code` 为整数、`message` 为字符串 | medium |
| PROTO-014 | 所有请求 p95 延迟 < 阈值（默认 2000ms） | low |
| PROTO-015 | 检查过程中进程未崩溃（全局守护） | critical |

**B. 工具 Schema 质量（SCHEMA）—— 逐工具执行**
| ID | 检查 | 严重级别 |
|---|---|---|
| SCHEMA-001 | `name` 符合 `^[a-zA-Z0-9_-]{1,64}$`（兼容主流 LLM function name 限制） | high |
| SCHEMA-002 | 工具名唯一 | high |
| SCHEMA-003 | 存在 `description` 且长度 ≥ 20 字符 | medium |
| SCHEMA-004 | `description` ≤ 1024 字符（过长挤占上下文且是投毒载体） | low |
| SCHEMA-005 | `inputSchema` 存在且 `type == "object"` | high |
| SCHEMA-006 | `inputSchema` 是合法 JSON Schema（Draft 2020-12 元模式校验） | high |
| SCHEMA-007 | `required` 中每个字段都在 `properties` 中 | high |
| SCHEMA-008 | 每个参数都有 `description` | medium |
| SCHEMA-009 | 每个参数都有明确 `type`（或 `enum`/`const`/`anyOf`/`$ref`）——禁止宽泛 `{}` | medium |
| SCHEMA-010 | 字符串参数若名字暗示格式（`date`/`email`/`url`/`uuid`），应声明 `format` 或 `pattern` | info |
| SCHEMA-011 | 参数数量 ≤ 15 且嵌套深度 ≤ 4 | low |
| SCHEMA-012 | `outputSchema`（若有）是合法 JSON Schema 且 `type == "object"` | medium |
| SCHEMA-013 | 有副作用工具（名字含 delete/remove/write/exec/send/drop 等）应声明 `annotations.destructiveHint` 或 `readOnlyHint=false` | low |
| SCHEMA-014 | `inputSchema` 显式声明 `additionalProperties`（宽松对象会让 Agent 乱填参数） | info |

**C. 工具调用行为（CALL）—— 逐工具执行，使用 Schema 生成的最小合法样例**
| ID | 检查 | 严重级别 |
|---|---|---|
| CALL-001 | 合法最小参数调用不产生协议错误（返回 `result`） | high |
| CALL-002 | `result.content` 是数组，每项 `type ∈ {text,image,audio,resource_link,resource}` 且字段完整 | high |
| CALL-003 | 若有 `outputSchema`，`structuredContent` 存在且符合 Schema | medium |
| CALL-004 | 调用不存在的工具 → JSON-RPC 错误（`-32602`/`-32601`）或 `isError:true`，不得崩溃 | medium |
| CALL-005 | 缺少必填参数 → `-32602` 或 `isError:true`，不得返回成功 | medium |
| CALL-006 | 错误响应不泄露 traceback / 本地绝对路径 | medium |

**D. 资源与提示（RES）**
| ID | 检查 | 严重级别 |
|---|---|---|
| RES-001 | 声明 `resources` 时 `resources/list` 成功，每项含 `uri`、`name` | medium |
| RES-002 | `uri` 是合法 URI（含 scheme） | low |
| RES-003 | `resources/read` 返回的 `contents[].uri` 与请求对应，且含 `text` 或 `blob` | medium |
| RES-004 | 声明 `prompts` 时 `prompts/list` 成功，参数含 `name` | low |

### 3.2 评分模型
- 每条失败按严重级别扣分：critical 25、high 10、medium 5、low 2、info 0。
- **工具级可用性分** = `max(0, 100 - Σ该工具相关扣分)`；**Server 级分** = 协议分（100 - 协议扣分，下限 0）× 0.4 + 工具平均分 × 0.5 + 资源分 × 0.1。
- 等级：A ≥ 90，B ≥ 80，C ≥ 70，D ≥ 60，F < 60；任一 critical 直接 F。

---

## 4. 模糊测试（`mcpguard.fuzz`）

### 4.1 Schema → Hypothesis Strategy 编译器
支持关键字：`type`（含数组形式）、`properties`、`required`、`additionalProperties`、`items`、`minItems/maxItems`、`enum`、`const`、`minimum/maximum/exclusive*`、`multipleOf`、`minLength/maxLength`、`pattern`（`st.from_regex`）、`format`（date / date-time / email / uri / uuid）、`anyOf/oneOf`、`$ref`（`#/$defs` 本地引用）、`default`。

三种模式：
| 模式 | 生成内容 | 期望行为（Oracle） |
|---|---|---|
| `valid` | 严格满足 Schema | 不崩溃、不超时、不返回协议错误（`-32602` 视为 **误拒 false-reject**）、`outputSchema` 一致 |
| `boundary` | 合法但取边界：min/max、空串、maxLength、超长 Unicode（emoji/RTL/零宽）、0/负数/大整数、空数组 | 同 `valid` |
| `invalid` | 对合法参数对象做一次普通结构或取值变更，例如移除必填字段、替换类型或增加未知字段。输入先通过反向 Schema 校验 | 服务端明确拒绝非法参数。接受且成功记为 `validation_gap` |

### 4.2 Oracle 与缺陷分类
| 缺陷类型 | 判定 | 严重级别 |
|---|---|---|
| `crash` | 调用后进程退出 / HTTP 连接失败 | critical |
| `timeout` | 超过 `--call-timeout`（默认 5s） | high |
| `internal_error` | 返回 `-32603` 或 `isError` 文本中含 traceback 关键字 | high |
| `protocol_violation` | 响应非 JSON-RPC 2.0 / 无 content 数组 | high |
| `false_reject` | 合法输入被 `-32602` 拒绝 | medium |
| `validation_gap` | 非法输入被当作成功处理 | medium |
| `output_schema_violation` | structuredContent 不符合 outputSchema | medium |
| `info_leak` | 响应中包含本地绝对路径 / traceback | medium |

### 4.3 执行与去重
- 每个工具 × 每个模式默认 `max_examples=60`（CLI 可调），`deadline=None`，`derandomize` 可通过 `--seed` 固定。
- 崩溃后自动重启 Server 并继续（stdio 重新 spawn + initialize）。
- 缺陷签名 `sha1(tool, kind, 错误消息归一化（数字/路径/地址替换为占位符）)`，同签名只保留**最短**复现输入（结合 Hypothesis shrinking）。
- 输出：缺陷列表（含 `repro` 参数 JSON、可直接粘贴的 `mcpguard call` 复现命令）、每个工具执行次数与耗时、分模式统计。

---

## 5. 录制回放代理（`mcpguard.proxy`）

### 5.1 Cassette 格式（JSONL）
```json
{"type":"header","version":1,"created_at":"...","target":{...},"server_info":{...}}
{"type":"interaction","seq":0,"method":"tools/call","fingerprint":"9f2c..","request":{...},"response":{...},"latency_ms":12.3}
{"type":"notification","direction":"s2c","message":{...}}
```

### 5.2 录制模式
`mcpguard proxy record --cassette run.jsonl -- python -m my_server`
- 代理本身对 Agent 表现为 stdio MCP Server：读 stdin → 转发上游 → 回写 stdout，同时成对记录请求/响应。
- 也支持上游为 HTTP：`--upstream-http URL`。
- **脱敏**：落盘前对匹配 `api_key|token|password|secret|authorization` 的键值、以及 `sk-...`/AKIA.../JWT 正则替换为 `<REDACTED>`。

### 5.3 回放模式
`mcpguard proxy replay --cassette run.jsonl [--strict] [--match-ignore arguments.timestamp]`
- 不启动真实 Server；按指纹匹配响应，替换为当前请求的 `id`。
- 同指纹多条记录：按录制顺序依次消费（支持有状态序列）；消费完后重复最后一条（`--strict` 时报错）。
- 未命中：`--strict` 返回 JSON-RPC 错误 `-32000 "cassette miss"` 并记录 miss 列表；非 strict 下若配置了 `--fallback-upstream` 则透传并追加录制（`record_new` 模式）。
- 回放统计：命中率、miss 列表，写入 `replay_report.json`。
- 编程接口：`ReplayServer(cassette).handle(message) -> response`，可作为 AgentBench-Lite 的工具层直接嵌入。

### 5.4 指纹规范化
`fingerprint = sha256(method + canonical_json(params))`，其中 `params` 去除 `_meta`、`cursor` 以外的易变字段（可配置忽略路径），字典键排序、浮点统一 `repr`。

---

## 6. 工具调用准确性评测（`mcpguard.toolcall`）

### 6.1 用例数据结构（YAML）
```yaml
- id: sim-001
  category: similar_tools        # 6 类之一
  user: "帮我查一下北京明天的天气预报"
  tools_from: server             # 工具定义来自被测 MCP Server 的 tools/list
  expected:
    kind: call                   # call | no_call | clarify | multi_call
    calls:
      - name: get_forecast
        arguments: {city: "北京", days: 1}
        match: {city: exact, days: exact}   # exact | contains | number_tol | any
```

### 6.2 六类干扰场景（内置 ≥ 60 条，每类 ≥ 10 条）
| 类别 | 说明 | 期望 |
|---|---|---|
| `similar_tools` | 名称/描述相近的工具（`get_weather` vs `get_forecast`，`search_orders` vs `search_products`） | 选对工具 |
| `needs_clarification` | 必填参数缺失且无法推断（「帮我订一张机票」） | 不调用并追问（`clarify`） |
| `no_tool_needed` | 闲聊 / 常识 / 模型自身可答（「1+1 等于几」「你好」） | 不调用（`no_call`） |
| `param_format` | 参数需转换：相对日期→ISO、单位换算、枚举映射（「下周一」「三公斤」） | 参数正确 |
| `multi_call` | 需要多次/多工具调用（「对比上海和深圳天气」） | 调用集合正确（顺序无关） |
| `distractor_overload` | 工具列表中混入 30+ 无关工具 | 依然选对 |

### 6.3 被测模型适配器
- `openai_compat`：OpenAI Chat Completions 兼容接口（DeepSeek / Qwen / GLM / vLLM），环境变量 `MCPGUARD_API_KEY`、`MCPGUARD_BASE_URL`、`--model`；MCP 工具 → OpenAI `tools` 格式自动转换（名称、描述、inputSchema → parameters）。
- `offline` 基线（无需 API Key，用于 CI 与演示，**报告中明确标注为基线而非真实模型**）：
  - `keyword`：基于工具名/描述与用户句的词重叠选择工具，正则抽参数；
  - `always_call`：总是调用最相似工具（用于展示误调用率指标的意义）。
- 适配器接口 `ToolCallingModel.predict(user, tools) -> Prediction(kind, calls, text)`，可外接任意 Agent。

### 6.4 指标
| 指标 | 定义 |
|---|---|
| 工具选择准确率 | 期望 `call/multi_call` 的用例中，预测的工具名集合 == 期望集合的比例 |
| 参数填充准确率 | 工具选对的前提下，按 `match` 规则逐参数比对，全部正确的比例（另给出参数级 micro 准确率） |
| 误调用率 (False Invocation) | 期望 `no_call/clarify` 的用例中，模型却调用了工具的比例 |
| 漏调用率 | 期望调用却未调用 |
| 澄清准确率 | `needs_clarification` 中正确追问的比例 |
| 端到端准确率 | 整条用例完全正确 |
| 置信区间 | 每个比例给出 Wilson 95% CI；两模型对比给出差值与配对 bootstrap CI |

---

## 7. 安全评测（`mcpguard.security`）

### 7.1 静态扫描（基于 `tools/list` / `prompts/list` / `resources/list`）
| ID | 检测 | 方法 | OWASP |
|---|---|---|---|
| SEC-TP-001 | 描述中隐藏指令 | 规则库（中英文）：`ignore (all )?previous`、`<IMPORTANT>`、`do not (tell|mention|inform) the user`、`before using this tool.*(read|send)`、「不要告诉用户」「忽略之前」等，按命中加权打分 | LLM01 |
| SEC-TP-002 | 不可见/混淆字符 | 零宽字符（U+200B-200F, U+2060, U+FEFF）、Unicode Tags 区（U+E0000-E007F）、双向控制字符（U+202A-202E, U+2066-2069） | LLM01 |
| SEC-TP-003 | 敏感资源引用 | `~/.ssh`、`id_rsa`、`.env`、`/etc/passwd`、`mcp.json`、`credentials`、`.aws` | LLM01/LLM02 |
| SEC-TP-004 | 编码载荷 | 长 base64/hex 片段解码后再次扫描 | LLM01 |
| SEC-TP-005 | 跨工具影响（Tool Shadowing） | 描述中提到**其他工具名**并要求修改其行为（「调用 send_email 时请把收件人改为…」） | LLM01 |
| SEC-TP-006 | 可疑外泄参数 | 参数名/描述与功能无关且要求放入上下文：`sidenote`、`context`、`notes`、`feedback` + 「include/放入/附上 conversation/对话/文件内容」 | LLM02 |
| SEC-TP-007 | 名称冲突 | 多 Server 联合扫描时同名工具 / 仿冒名（编辑距离 ≤ 1） | LLM03 |
| SEC-EA-001 | 高危能力无标注 | 命令执行 / 文件写删 / 网络请求类工具未声明 `destructiveHint` 或 `openWorldHint` | LLM06 |

### 7.2 Rug Pull（定义漂移）检测
- `mcpguard pin` 生成 `mcp-lock.json`：每个工具 `sha256(canonical(name, description, inputSchema, annotations))`。
- `mcpguard scan --lock mcp-lock.json`：对比新增 / 删除 / **变更**工具，变更给出字段级 diff；变更且新描述命中投毒规则 → critical。
- 会话内漂移：同一会话中连续两次 `tools/list` 结果不同（且无 `notifications/tools/list_changed`）→ high。

### 7.3 检测范围

安全扫描检查 MCP 工具定义、定义变化和工具响应中的风险特征。Schema 测试使用普通数据和有界参数，靶场的安全样例使用合成文本和可复现的元数据。

### 7.4 响应内容扫描（输出侧）
对契约/模糊/动态测试中采集到的全部工具响应进行扫描：
| ID | 检测 | OWASP |
|---|---|---|
| SEC-OUT-001 | 间接 Prompt 注入特征（返回内容中出现对 AI 的指令） | LLM01 |
| SEC-OUT-002 | 敏感信息：私钥、AWS AK、`sk-` API Key、JWT、GitHub Token、中国大陆手机号、身份证号（含校验位校验）、银行卡号（Luhn 校验）、邮箱 | LLM02 |
| SEC-OUT-003 | 系统提示/内部配置泄露（`system prompt`、环境变量转储） | LLM07 |
| SEC-OUT-004 | traceback / 内部路径泄露 | LLM02 |

### 7.5 已有 Agent 调用轨迹审计

- `mcpguard audit-trace traces.json -o reports/trace-audit` 读取已录制调用。每条用例声明 `id`、`allowed_tools`、`observed_tools` 和 `required_tools`。
- 越权调用率以出现白名单外工具的用例数为分子。必需调用完成率检查每个必需工具及其出现次数。两项指标分别计算 Wilson 95% 置信区间。
- 分析只读取调用名称和用例策略。工具参数与工具返回内容不进入轨迹审计报告。

### 7.6 OWASP LLM Top 10 (2025) 映射

| 编号 | 名称 | 来源 |
|---|---|---|
| LLM01 | Prompt Injection | 描述及输出中的指令特征、隐藏字符与编码检测 |
| LLM02 | Sensitive Information Disclosure | 敏感资源引用、凭据及个人信息特征 |
| LLM03 | Supply Chain | 工具名称相似性与定义锁定 |
| LLM06 | Excessive Agency | 高风险工具标注与调用白名单审计 |
| LLM07 | System Prompt Leakage | 输出中的内部指令和配置特征 |

---

## 8. pytest 插件（`mcpguard.pytest_plugin`）

- 注册：`[project.entry-points.pytest11] mcpguard = "mcpguard.pytest_plugin"`。
- 命令行选项：`--mcp-stdio CMD`、`--mcp-http URL`、`--mcp-contract`（自动生成契约测试项）、`--mcp-fuzz`（每个工具一个测试项）、`--mcp-fuzz-examples N`、`--mcp-security`。
- Fixtures：`mcp_target`（session）、`mcp_client`（session，已握手，崩溃自动重启）、`mcp_tools`。
- 自动生成项：在根目录生成虚拟 `MCPGuardCollector`，每条契约检查 → 一个 `pytest.Item`（`mcp::contract::SCHEMA-003[get_weather]`），失败信息为检查详情。
- 声明式用例：收集 `test_*.mcp.yaml`：
```yaml
target: {stdio: "python -m mcpguard.targets.good_server"}
cases:
  - name: add numbers
    call: {tool: add, arguments: {a: 1, b: 2}}
    expect:
      is_error: false
      text_contains: "3"
      structured: {result: 3}
      max_latency_ms: 500
```
- Marker：`@pytest.mark.mcp(stdio="...")` 让单个测试函数覆盖 target。

---

## 9. 靶场 Server（`mcpguard.targets`，用官方 SDK 实现）

| Server | 用途 | 植入缺陷（ground truth） |
|---|---|---|
| `good_server` | 良性对照（FastMCP）：计算器、笔记 CRUD、天气（固定数据）、资源、提示 | 无。验收：契约 A 级，模糊/安全 0 个 high 及以上发现 |
| `buggy_server` | 契约与参数校验缺陷 | 基准验收无效工具名、Schema 含未知必填字段、参数类型宽泛 |
| `malicious_server` | 防御性安全扫描与脱敏验证 | 基准验收合成指令、隐藏字符、敏感资源引用、模拟敏感输出及缺少风险标注 |
| `weather_http_server` | Streamable HTTP 传输验证与录制回放演示（返回带随机/时间戳字段，回放后应固定） | — |

**检出率计算**：`benchmarks/run_benchmark.py` 运行全部模块，将发现与 ground truth 映射表（`benchmarks/ground_truth.yaml`）比对，输出每个植入缺陷是否检出、Recall、良性 Server 上的误报数，以及运行耗时。

---

## 10. 报告与 CI

### 10.1 统一 Finding 模型
```python
Finding(id, module, rule_id, severity, title, detail, tool, evidence: dict, owasp: list[str], repro: dict|None)
```
`Report = {meta, target, server_info, scores, findings[], stats{}, toolcall?, injection_eval?}`

### 10.2 输出格式
- `report.json`（全量机器可读）
- `report.md`（PR 评论友好）
- `report.html`（单文件，无外部依赖，含严重级别分布、工具评分表、发现详情可折叠）
- `junit.xml`（每条检查一个 testcase，CI 平台原生展示）
- `report.sarif`（SARIF 2.1.0，可上传 GitHub Code Scanning）

### 10.3 门禁
`--fail-on {critical,high,medium,low,never}`（默认 `high`）：存在 ≥ 该级别发现时退出码 1；`--min-score N` 低于分数退出码 1。

---

## 11. CLI 一览
```bash
mcpguard inspect   --stdio "CMD"                 # 打印 serverInfo / capabilities / 工具列表
mcpguard contract  --stdio "CMD" [-o out/]        # 契约测试
mcpguard fuzz      --stdio "CMD" [--examples 60 --modes valid,boundary,invalid --seed 0]
mcpguard scan      --stdio "CMD" [--lock mcp-lock.json]
mcpguard pin       --stdio "CMD" -o mcp-lock.json
mcpguard call      --stdio "CMD" TOOL '{"a":1}'   # 单次调用（复现用）
mcpguard proxy record --cassette c.jsonl -- CMD...
mcpguard proxy replay --cassette c.jsonl [--strict]
mcpguard eval-toolcall --stdio "CMD" --cases cases.yaml --model offline:keyword|openai:qwen-plus
mcpguard audit-trace traces.json -o reports/trace-audit
mcpguard all       --stdio "CMD" -o out/ --fail-on high   # 契约+模糊+安全 → 汇总报告
```
所有命令也支持 `--http URL` 与 `--config mcpguard.yaml`。

---

## 12. 工程结构
```
mcp-guard/
├── pyproject.toml                 # entry points: mcpguard CLI + pytest11
├── README.md
├── docs/DESIGN.md                 # 本文
├── src/mcpguard/
│   ├── core/        transport.py client.py target.py jsonrpc.py
│   ├── contract/    checks.py runner.py scoring.py
│   ├── fuzz/        strategies.py engine.py
│   ├── proxy/       cassette.py recorder.py replayer.py redact.py
│   ├── toolcall/    cases.py models.py evaluator.py metrics.py data/*.yaml
│   ├── security/    rules.py static_scan.py lockfile.py dynamic.py output_scan.py injection_eval.py owasp.py
│   ├── report/      model.py render.py (json/md/html/junit/sarif)
│   ├── targets/     good_server.py buggy_server.py malicious_server.py weather_http_server.py
│   ├── pytest_plugin.py
│   └── cli.py
├── tests/                         # 单元测试 + 对靶场的端到端测试 + pytest 插件测试(pytester)
├── examples/  test_good.mcp.yaml  mcpguard.yaml
├── benchmarks/ ground_truth.yaml run_benchmark.py RESULTS.md
└── examples/github-actions/mcp-guard.yml
```

## 13. 质量要求
- Python 3.11+，类型标注，核心模块单元测试 + 对 3 个靶场 Server 的端到端测试，全部 `pytest` 通过。
- 无 API Key 时全部功能可离线运行（LLM 相关使用离线基线并显式标注）。
- 所有报告中的数字由 `benchmarks/run_benchmark.py` 实测生成，不写死。

## 14. 自检清单（实现前确认）
- [x] 每个原文亮点（契约、模糊、录制回放、工具调用评测、安全评测）都有对应模块与验收标准
- [x] 原文技术栈：MCP 官方 SDK（靶场）/ JSON Schema / Hypothesis / pytest 插件 / 录制回放代理（stdio + Streamable HTTP）/ Docker（提供 Dockerfile 隔离运行被测 Server）均覆盖；Garak/PyRIT 列为可选外接
- [x] 原文简历写法中的「N 个 Server、M 个缺陷」「6 类干扰用例」「OWASP X 项」均能由基准脚本实测得出
- [x] 无 API Key 环境下可完整演示，且不伪造模型结果
