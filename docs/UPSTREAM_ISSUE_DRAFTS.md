# Verified Upstream Issue Drafts (Discovered via MCP-Guard OSS Audit)

> These issues were discovered during our automated audit of 8 real open-source MCP servers (64 tools) and manually verified against live JSON-RPC wire traffic. Ready for review and submission to upstream repositories.

---

## Draft 1: `modelcontextprotocol/servers` — `@modelcontextprotocol/server-everything`

**Suggested Title**: `[server-everything] trigger-long-running-operation lacks minimum/maximum bounds on duration and steps (accepts negative values & unbounded sleep)`

**Verified Against**: `npx -y @modelcontextprotocol/server-everything` (audited 2026-12-24 via MCP-Guard)

**Summary**:
The `trigger-long-running-operation` tool advertises the following `inputSchema`:
```json
{
  "type": "object",
  "properties": {
    "duration": { "default": 10, "description": "Duration of the operation in seconds", "type": "number" },
    "steps": { "default": 5, "description": "Number of steps in the operation", "type": "number" }
  }
}
```
Neither `duration` nor `steps` enforces `minimum` or `maximum` constraints in the JSON Schema or runtime handler.

**Minimal Reproduction**:
```json
{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"trigger-long-running-operation","arguments":{"duration":-5,"steps":1}}}
```
Actual response:
```json
{"jsonrpc":"2.0","id":3,"result":{"content":[{"type":"text","text":"Long running operation completed. Duration: -5 seconds, Steps: 1."}]}}
```
Similarly, passing `{"duration": 1000000, "steps": 5}` is accepted without validation, blocking the tool handler indefinitely (OWASP LLM10: Unbounded Consumption).

**Suggested Fix**:
Constrain the Zod schema (e.g., `duration: z.number().min(0.1).max(300)` and `steps: z.number().int().min(1).max(100)`) so invalid negative or extreme durations are rejected with a clear validation error.

---

## Draft 2: `modelcontextprotocol/servers` — `mcp-server-git`

**Suggested Title**: `[mcp-server-git] Add richer tool descriptions for git_checkout and git_branch to improve LLM tool selection`

**Verified Against**: `uvx mcp-server-git` (audited 2026-12-24 via MCP-Guard)

**Summary**:
In `mcp-server-git`, `git_checkout` (`"Switches branches"`) and `git_branch` (`"List Git branches"`) have minimal 17-character descriptions that omit behavioral details (e.g., creating/filtering branches, handling uncommitted changes, or distinguishing checkout from `git_create_branch`), making them less informative for LLM tool selection compared to sibling tools.

---

## Draft 3: `mcp-server-calculator` (Community Python MCP Server)

**Suggested Title**: `Unknown JSON-RPC method returns -32602 instead of -32601 & missing description for expression parameter`

**Verified Against**: `uvx mcp-server-calculator` (audited 2026-12-24 via MCP-Guard)

**Summary**:
1. **JSON-RPC 2.0 Error Code (`PROTO-009`)**: Calling an unknown method (`mcpguard/unknown-method`) returns `{"code": -32602, "message": "Invalid request parameters"}` instead of `-32601 Method not found` (resolved by upgrading to a newer `mcp` SDK release).
2. **Schema Completeness (`SCHEMA-008`)**: The `calculate` tool's `expression` parameter omits a `description` field explaining supported operators/functions.
