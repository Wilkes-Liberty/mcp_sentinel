# Security policy

MCP Sentinel is a governance module — it constrains what AI agents may do on a
Drupal site and records what they did — so please report vulnerabilities
responsibly rather than in a public issue.

## Reporting a vulnerability

- **Use the "Report a security vulnerability" link** on the
  [project page](https://www.drupal.org/project/mcp_sentinel). It files a
  confidential issue that the maintainers and the Drupal Security Team can see.
- If you cannot use the link, email the maintainers privately (see
  `MAINTAINERS.txt`) with steps to reproduce.
- Do **not** open a public GitHub or drupal.org issue for an exploitable
  vulnerability.

This project is not yet covered by the Drupal
[security advisory policy](https://www.drupal.org/security-advisory-policy), so
the Security Team does not publish advisories for it. The maintainers assess the
report, fix the problem and describe it in the release notes.

Please include the affected version, a clear description, and a proof of concept
if you have one.

## Security model and operator responsibilities

MCP Sentinel is only as strong as its deployment. Operators must:

- **Keep signing and encryption secrets out of exported configuration.** Prefer
  Key entities backed by the environment or a file outside the web root. Rotating
  a leaked secret is not optional.
- **Treat governed roles as a boundary, not a convenience.** A role that holds
  `bypass file gate`, `bypass node access`, `administer users`, or similar
  escape hatches makes the policy profile's guarantees untrue. Run
  `drush mcp-sentinel:role-audit` after config import.
- **Keep the agent channel distinct from human admin sessions.** An admin's
  cookie-session UI is not governed; that is intentional. Do not put agent
  credentials on accounts that also operate the site as humans.
- **Treat `/drupal-mcp/health` as liveness only.** Governed connectors must use
  the authenticated `/drupal-mcp/readiness` contract and refuse service unless
  it reports `contract_ready`. A ready contract confirms source-side wiring and
  availability; it does not prove policy effectiveness, verified evidence, or
  an overall-green security posture.
- **Complete the designated Consumer binding before exposing governed MCP.**
  Production readiness requires required-OAuth Tool registration, exact
  non-empty scopes, an enabled designated Consumer, its active owner account,
  and an applicable enabled policy profile. The explicit unauthenticated
  development escape is never production-ready.
- **Understand that audit integrity depends on the signing key and on
  `audit_chain` remaining enabled.** A missing or unresolvable key is reported
  loudly; do not silence that path.

## Trust boundaries

Agent-supplied bytes stay untrusted until the method named below allows
them. A subclass cannot skip a `final` gate. An account that does not
resolve to a policy profile is not on the agent channel: the result is
neutral, and Sentinel does not grant access Drupal would deny.

### Agent HTTP routes

- `GET /drupal-mcp/health` is public (`_access: TRUE`).
  `McpContextController::health()` returns only `status` and `module`,
  with `Cache-Control: no-store`.
- `GET /drupal-mcp/context` requires `access mcp sentinel context` and
  OAuth or sealed-token auth. `McpContextController::context()` calls
  `McpGovernanceReadiness::evaluate()` (context surface, scope
  `mcp_read`), then principal dispatch, `McpAccessChecker::isClientIpAllowed()`,
  `McpAccessChecker::checkBundleFloor('view')`, the rate limiter, and the
  classification ceiling before any schema is built.
- `GET /drupal-mcp/readiness` uses the same permission and auth.
  `McpContextController::readiness()` refuses anonymous (uid 0) even when
  that permission is granted to the anonymous role.
  `McpReadinessAccessDeniedSubscriber` turns an anonymous denial into the
  same JSON so core cannot redirect it to the login form. The body is
  contract status only.
- JSON:API paths (the path contains `/jsonapi/`) and GraphQL paths (the
  path contains `/graphql`) are classified by
  `McpGovernedSurface::fromPath()`. `McpJsonApiPageLimitSubscriber::onRequest()`
  then runs `McpGovernanceReadiness::evaluate()`, principal dispatch when
  a governed token is present or readiness applies,
  `McpAccessChecker::isClientIpAllowed()`, and the request budget. On
  JSON:API it also caps `page[limit]`, applies the classification
  ceiling, and refuses a resource type the profile excludes
  (`allowed_entity_types`, `denied_entity_types`) with one 403 and one
  `denied_access` row before the query runs. The refusal also runs ahead
  of the dynamic page cache, and is never cached. `GovernedApiRequestPolicy`
  keeps every governed JSON:API and GraphQL request out of that cache, so a
  cache hit cannot skip the IP allowlist or the budgets. An included or related
  entity of an excluded type is still decided one entity at a time by the
  hooks below.
- Entity bytes on those channels are decided by the procedural hooks,
  which delegate to `McpAccessChecker`:
  `mcp_sentinel_entity_access()` → `checkEntityAccess()` (after the
  tenant boundary and the scheduled-publish gate),
  `mcp_sentinel_entity_create_access()` → `checkCreateAccess()`,
  `mcp_sentinel_entity_field_access()` → the profile redaction list and
  `McpClassificationResolver` for `view`,
  `mcp_sentinel_jsonapi_entity_filter_access()` →
  `getJsonApiFilterAccess()`, and
  `mcp_sentinel_jsonapi_entity_field_filter_access()` → the same field
  redaction, then `getJsonApiFieldFilterAccess()`.
- The tenant boundary also applies to the query.
  `mcp_sentinel_query_entity_query_alter()` leaves entities owned by another
  tenant out of every access-checked entity query, so row counts, page links,
  filters and sorts cover only what the tenant can read. Requests that carry
  a tenant do not use the dynamic page cache. Cron, and work that runs after
  the response, do not carry the principal of the request.
- A JSON:API `filter` or `sort` path is checked field by field, on every
  entity type it passes through. A path is refused with a 403 when it uses a
  redacted field, or reaches a type the profile does not let the caller
  read: denied, missing from the allowlist, above the JSON:API ceiling,
  behind `allow_read: false`, or refused by the policy bundle.
- `mcp_sentinel_entity_type_alter()` attaches `McpDenyPublish`,
  `McpWriteConflict`, and `McpScheduledPublish` to content entities, and
  `McpDenyExternalRedirect` to `redirect` when that module is installed.
- Draft routes added by `McpDraftRoutes::alterRoutes()`
  (`/mcp-draft`, `/mcp-translations`) keep the cloned JSON:API route
  access. `McpDraftResource` then requires `update` or `view` on the
  selected revision before it reads or writes.
- GraphQL operation type is not visible on the HTTP seam.
  `GraphqlGovernanceSubscriber::onOperation()` requires scope `mcp_write`
  for mutations and `mcp_read` for queries and subscriptions. Unknown
  types fail closed. When a governed token is present, or readiness
  applies, `requirePrincipal()` calls
  `McpPrincipalDispatcher::assertDispatchAllowed()` for that scope.
  Ready profiles then pass `allowsGraphqlQueries()`, plus `allowsRead()`
  for a query or subscription, or `allowsWrite()` and
  `allowsGraphqlMutations()` for a mutation, and
  `McpAccessChecker::checkBundleFloor()`. When `allowsGraphqlQueries()` is
  false, `onGraphqlRequest()` refuses the route with one 403 before the
  document is parsed, and `RefusedGraphqlRequestPolicy` keeps the dynamic
  page cache from answering. These checks live in `mcp_sentinel_graphql`;
  a GraphQL endpoint without that submodule does not apply the flags. Source IP for this path is
  the page-limit subscriber above, not this subscriber. Field values
  still pass through `hook_entity_field_access()`.

### Tool plugins

Every governed Tool extends `McpGovernedToolBase`. The Tool access seam
is `final checkAccess()` (catalog: `final discoveryAccess()`). Both call
`commonAccess()` before any `checkGovernedAccess()` override:

1. Permission `access mcp sentinel context`.
2. `McpGovernanceReadiness::evaluate()` for the Tool surface and that
   plugin's exact scope.
3. `McpAccessChecker::isClientIpAllowed()`.

A subclass may only narrow the result.

Further checks, after that prefix:

- `McpSqlQueryTool::checkGovernedAccess()` requires
  `allowsRawSql()`. `doExecute()` calls `McpGovernedSql::run()`
  (`McpRawSqlGuard`).
- `McpConfigGetTool`, `McpConfigListTool`, and `McpConfigSetTool` call
  `McpAccessChecker::checkConfigAccess()` for read or write.
- Status tools extend `McpStatusToolBase::checkGovernedAccess()`, which
  also requires the tool's `extraPermissions()`:
  `McpAuditMetricsTool`, `McpEffectiveLimitsTool`,
  `McpGovernanceStatusTool`, `McpRoleAuditTool`,
  `McpUrgentConditionsTool`. `McpMyApprovalsTool` (approval submodule)
  uses the same base.
- `McpNodeOperationsTool`, `McpMediaUploadTool`,
  `McpBulkOperationsTool`, `McpWorkflowTransitionTool`, and
  `McpContentLockTool` re-check entity access inside `doExecute()`
  after the final gate. `McpSiteContextTool`, `McpSecurityPolicyTool`,
  and `McpGraphqlSchemaTool` use the final gate and their own execute
  checks.
- `mcp_sentinel_server` does not make a second access decision. It
  registers these plugins with MCP Server.
  `McpAuthorizationAuditSubscriber` only records denials.

### Operator routes

These are administrator sessions, not the agent bearer. The permission
is the boundary. State-changing links require `_csrf_token: TRUE`.

- `view mcp sentinel audit log` is `restrict access: true`. It gates the
  dashboard, the audit listing, banner dismiss, and
  `GET /admin/reports/mcp-sentinel/export`.
  `McpAuditLogger::computeChangeDiff()` stores old and new values for
  changed fields that are not redacted. DLP masking is optional. The
  pages and the export do not re-check entity or field access. CSV cells
  are passed through `McpAuditController::neutralizeCsvCell()` so a
  value that starts with `=`, `+`, `-`, or `@` is text, not a formula.
- `administer mcp sentinel` (`restrict access: true`) gates settings,
  sealed-token administration, chain verify, and webhook delivery.
  Verify, webhook replay, webhook prune, and token revoke are
  CSRF-protected.
- The sealed-token secret is shown only by
  `McpSealedTokenController::reveal()`, which is POST plus
  `_csrf_token`. `revealPrompt()` is GET and does not print it.
- `approve mcp sentinel operations` (`restrict access: true`) gates
  `McpApprovalDecisionForm` on the approve and deny routes.
- `administer agent kill switch` (`restrict access: true`) is enforced
  by `McpKillSwitch::assertOperatorAccess()`.

Config diffs withhold secret key names, and withhold every value on
secret-bearing objects (`key.key.*` and the other names in
`McpConfigSecretRedactor`), in `McpAuditLogger::computeConfigDiff()`.

## What the module guarantees

- Policy profiles constrain governed operations through MCP, JSON:API, and
  GraphQL when the request is on the agent channel.
- Governed Tool, context, JSON:API, and GraphQL paths refuse service when the
  required source-governance contract is absent or invalid; they do not fall
  back to plain Drupal execution.
- Fail-closed behaviour when the audit chain is unavailable for a governed
  write (the write is refused rather than performed unaudited).
- Role assertions that report escape-hatch permissions held outside the channel.
- A tamper-evident audit chain when `audit_chain` is configured with a resolvable
  signing key.
