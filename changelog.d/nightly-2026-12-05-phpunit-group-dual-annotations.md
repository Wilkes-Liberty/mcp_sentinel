---
section: Tests
---
Every test class now carries both `@group` (PHPUnit 9.6 on Drupal 10.6) and `#[Group]` (PHPUnit 11). `--group mcp_sentinel` therefore collects the same suite on both runners, including `McpAuditChainAbsentTest`. GraphQL tests also join `mcp_sentinel_graphql`, and approval tests that previously listed only `mcp_sentinel` also join `mcp_sentinel_approval`. Product behavior is unchanged.
