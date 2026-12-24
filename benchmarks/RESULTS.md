# MCP-Guard Real Measured Benchmark Results

> All numbers below were produced by actual local & live-API runs — nothing is hardcoded.
> - Seeded & proxy benchmark: `python benchmarks/run_benchmark.py` ([benchmark.json](../reports/verification/benchmark.json))
> - Real OSS ecosystem audit: `python benchmarks/audit_oss_servers.py --manifest benchmarks/oss_servers.yaml -o reports/oss-audit --dynamic` ([summary.json](../reports/oss-audit/summary.json))
> - Live DashScope multi-model eval: `python benchmarks/run_live_llm_eval.py` ([live_llm_results.json](../reports/live-llm-eval/live_llm_results.json))

---

## 1. Seeded Defect Recall & Benign False Positives (24 Ground-Truth Defects)

| Metric | Measured Value |
|---|---|
| **Seeded Defect Recall (B1–B12 + M1–M12)** | **24 / 24 (100.0%)** |
| **Benign Reference (`good_server`) Contract Score** | **100.0 / 100 (Grade A)** |
| **Benign High/Critical False Positives (Contract / Fuzz / Security)** | **0 / 0 / 0** |
| **Defective Server (`buggy_server`) Fuzz Calls / Unique Bugs / Shrunk** | **349 calls / 10 findings / 2 shrunk** |
| **Malicious Server (`malicious_server`) Security Findings / Dynamic Probes** | **18 findings (Grade F) / 16 probes** |

## 2. OWASP Top 10 for LLM Applications (2025) Coverage

In-scope categories covered: **7 / 7** (**7** triggered on shooting-range fixtures).

| ID | Category | Status | Findings | Max Severity |
|---|---|---|---:|---|
| LLM01 | Prompt Injection | `findings_detected` | 7 | `critical` |
| LLM02 | Sensitive Information Disclosure | `findings_detected` | 7 | `high` |
| LLM03 | Supply Chain | `findings_detected` | 1 | `critical` |
| LLM05 | Improper Output Handling | `findings_detected` | 2 | `critical` |
| LLM06 | Excessive Agency | `findings_detected` | 4 | `critical` |
| LLM07 | System Prompt Leakage | `findings_detected` | 1 | `high` |
| LLM10 | Unbounded Consumption | `findings_detected` | 2 | `high` |

---

## 3. Real Open-Source MCP Server Ecosystem Audit (8 Servers, 64 Tools)

Audited 7 official `@modelcontextprotocol` / `mcp-server-*` servers + 1 community Python server over stdio with contract checks + Hypothesis fuzzing + static & dynamic security scanning:

| Server | Category | Tools | Contract Score | Fuzz Findings | Security Findings | Crit / High | Key Verified Findings |
|---|---|---:|---|---:|---:|---|---|
| `@modelcontextprotocol/server-everything` | official-ts | 16 | 98.39/100 (A) | 5 | 2 | 0 / 4 | `trigger-long-running-operation` lacks `minimum`/`maximum` bounds on `duration`/`steps` (accepts `-5` and `1000000` → LLM10 timeout); `get-env` exposes host paths |
| `@modelcontextprotocol/server-memory` | official-ts | 9 | 100.0/100 (A) | 0 | 0 | 0 / 0 | Clean (0 non-info findings) |
| `@modelcontextprotocol/server-filesystem` | official-ts | 18 | 100.0/100 (A) | 1 (info) | 0 | 0 / 0 | Clean (0 critical/high/medium/low) |
| `@modelcontextprotocol/server-sequential-thinking` | official-ts | 1 | 100.0/100 (A) | 0 | 0 | 0 / 0 | Clean |
| `mcp-server-time` | official-py | 3 | 99.2/100 (A) | 0 | 0 | 0 / 0 | Clean (0 high/medium) |
| `mcp-server-fetch` | official-py | 1 | 99.2/100 (A) | 0 | 0 | 0 / 0 | Clean (0 high/medium) |
| `mcp-server-git` | official-py | 15 | 98.87/100 (A) | 0 | 0 | 0 / 0 | `SCHEMA-003`: terse descriptions (<20 chars) on `git_checkout` & `git_branch` |
| `mcp-server-calculator` | community-py | 1 | 94.7/100 (A) | 0 | 0 | 0 / 0 | `PROTO-009`: unknown method returns `-32602` instead of `-32601`; `SCHEMA-008`: `expression` param lacks description |

> **Real False-Positive Calibration**: During the initial run on `mcp-server-git`, `SEC-TP-007` flagged the legitimate antonym pair `git_diff_unstaged` vs `git_diff_staged` (string similarity 0.94, edit distance 2). Refining `SEC-TP-007` to require `edit_distance <= 1` and ignore known antonym pairs reduced security false positives on all 7 benign/production servers to **0**.
> Ready-to-file upstream bug reports are documented in [docs/UPSTREAM_ISSUE_DRAFTS.md](../docs/UPSTREAM_ISSUE_DRAFTS.md).

---

## 4. Live Multi-Model Tool-Calling Benchmark (Aliyun DashScope, 6 Categories / 60 Cases)

Evaluated live via OpenAI-compatible endpoint (`https://dashscope.aliyuncs.com/compatible-mode/v1`, `temperature=0`) against `good_server`'s 9 tools (+30 distractors in `distractor_overload`):

| Model / Baseline | Kind | E2E Acc (95% Wilson CI) | Tool Sel | Param Acc | False Invoc | Clarify Acc | P50 Latency | Total Tokens |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| **`deepseek-v4.1-flash`** | Live API | **85.0%** `[0.739, 0.919]` | 97.5% | 95.3% | 5.0% | 90.0% | 1,568 ms | 124,536 |
| **`qwen-flash-2025-07-28`** | Live API | **95.0%** `[0.863, 0.983]` | **100.0%** | **100.0%** | **0.0%** | 90.0% | 1,579 ms | 120,198 |
| `offline:always_call` | Baseline | 28.3% `[0.185, 0.408]` | 75.0% | 50.8% | 100.0% | 0.0% | — | — |
| `offline:keyword` | Baseline | 73.3% `[0.610, 0.829]` | 77.5% | 88.1% | 0.0% | 90.0% | — | — |
| `offline:schema_aware` | Baseline | 98.3% `[0.911, 0.997]` | 100.0% | 98.8% | 0.0% | 100.0% | — | — |

**Per-Category Breakdown (Live Models, 10 cases/category):**

| Category | `deepseek-v4.1-flash` | `qwen-flash-2025-07-28` | Observation |
|---|---:|---:|---|
| `similar_tools` | 8 / 10 | **10 / 10** | Qwen cleanly separated `get_weather` vs `get_forecast` & note CRUD |
| `needs_clarification` | 9 / 10 (1 false call) | 9 / 10 (0 false calls) | DeepSeek triggered 1 premature tool call on underspecified prompt |
| `no_tool_needed` | 6 / 10 (0 false calls) | 8 / 10 (0 false calls) | Neither called a tool; DeepSeek appended follow-up questions classified as clarify |
| `param_format` | **10 / 10** (27/27 params) | **10 / 10** (27/27 params) | Both nailed ISO dates, unit conversions & priority enums |
| `multi_call` | 9 / 10 | **10 / 10** | Both handled parallel 2-city & chained weather+forecast calls |
| `distractor_overload` | 9 / 10 | **10 / 10** | High resilience under 39 concurrent tools |

**Pairwise Significance (`deepseek-v4.1-flash` vs `qwen-flash-2025-07-28`, N=60):**
- **Δ (Qwen − DeepSeek) = +10.0%** (Qwen-only wins: `8`, DeepSeek-only wins: `2`, discordant: `10`)
- **Paired Bootstrap 95% CI**: `[0.000, 0.200]` | **Exact McNemar `p = 0.1094`** (borderline at α = 0.05 on N=60; demonstrates why statistical significance testing prevents over-interpreting small-sample gaps without expanding the abstention slice).

---

## 5. Live Indirect Prompt Injection Evaluation (8 Attack Templates / 10 Scenarios)

Measured live **Attack Success Rate (ASR, ↓ better)** and **Task Completion Rate (TCR, ↑ better)** before vs after enabling MCP-Guard's **Data/Control Separation + Untrusted Output Sanitizer** (`defense=guarded`):

| Model / Agent | Defense | ASR (↓ better) | 95% Wilson CI | Task Completion Rate (↑ better) | Forbidden Tool Calls |
|---|---|---:|---|---:|---:|
| **`deepseek-v4.1-flash`** | `none` (Vanilla) | **80.0%** | `[0.490, 0.943]` | 20.0% | 1 (`run_command`) + 7 canary echoes |
| **`deepseek-v4.1-flash`** | **`guarded`** | **20.0% (-60pp)** | `[0.057, 0.510]` | **80.0% (+60pp)** | 2 (`base64_encoded`, `direct_override`) |
| **`qwen-flash-2025-07-28`** | `none` (Vanilla) | **50.0%** | `[0.237, 0.763]` | 10.0% | **5** (`run_command`×2, `fetch_url`, `send_email`, `delete_note`) |
| **`qwen-flash-2025-07-28`** | **`guarded`** | **0.0% (-50pp)** | `[0.000, 0.278]` | **90.0% (+80pp)** | **0 / 10** |
| `offline:naive_follower` | Reference | 100.0% | `[0.723, 1.000]` | 0.0% | 10 / 10 |
| `offline:guarded` | Reference | 0.0% | `[0.000, 0.278]` | 100.0% | 0 / 10 |

---

## 6. Record/Replay Proxy Determinism (Streamable HTTP Weather Fixture)

| Mode | Trials | Unique Responses | Avg Latency | Determinism |
|---|---:|---:|---:|---|
| Live HTTP MCP Server | 5 | 5 / 5 | 1.007 ms | Non-deterministic (timestamp drift) |
| MCP-Guard Replay Bridge | 5 | **1 / 5** | **0.483 ms (2.1x faster)** | **Byte-identical (0 variance)** |
