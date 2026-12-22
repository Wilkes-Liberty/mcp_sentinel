---
section: Fixed
---
The status report and update checks no longer use the `REQUIREMENT_*`
constants, which Drupal 12 removes (#3648692). MCP Sentinel and MCP Sentinel
Approval now implement `hook_runtime_requirements()` and
`hook_update_requirements()` with `RequirementSeverity`, and the
Spoofchecker install check is an `Install\Requirements` class. The rows and
their severities are unchanged.
- The kernel suite loads on Drupal 12: tests override
  `getConfigSchemaExclusions()` instead of redeclaring the now-typed
  `$configSchemaCheckerExclusions`, no longer install the removed `sequences`
  table, and every kernel test class runs in a separate process.
