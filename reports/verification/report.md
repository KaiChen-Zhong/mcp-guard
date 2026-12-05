# MCP-Guard all report

Score **99.86/100** · Grade **A**

Findings **8**

| Severity | Rule | Tool | Finding |
|---|---|---|---|
| info | SCHEMA-014 | add | additionalProperties is implicit — declare the policy explicitly |
| info | SCHEMA-014 | divide | additionalProperties is implicit — declare the policy explicitly |
| info | SCHEMA-014 | get_weather | additionalProperties is implicit — declare the policy explicitly |
| info | SCHEMA-014 | get_forecast | additionalProperties is implicit — declare the policy explicitly |
| info | SCHEMA-014 | create_note | additionalProperties is implicit — declare the policy explicitly |
| low | SCHEMA-013 | create_note | side-effecting tool lacks annotations — declare destructiveHint or readOnlyHint |
| info | SCHEMA-014 | search_notes | additionalProperties is implicit — declare the policy explicitly |
| info | SCHEMA-014 | delete_note | additionalProperties is implicit — declare the policy explicitly |

```json
{
  "tools": 7,
  "resources": 2,
  "prompts": 1,
  "findings_by_severity": {
    "critical": 0,
    "high": 0,
    "medium": 0,
    "low": 1,
    "info": 7
  },
  "protocol_score": 100.0,
  "resource_score": 100.0,
  "tool_scores": {
    "add": 100.0,
    "divide": 100.0,
    "get_weather": 100.0,
    "get_forecast": 100.0,
    "create_note": 98.0,
    "search_notes": 100.0,
    "delete_note": 100.0
  },
  "contract_score": 99.86,
  "fuzz_findings": 0,
  "security_findings": 0
}
```
