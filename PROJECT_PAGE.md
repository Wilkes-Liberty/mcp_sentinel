# MCP Sentinel

**Enterprise governance for Drupal sites exposed to AI agents over the Model
Context Protocol (MCP).**

AI agents and MCP clients can now read and write Drupal content through
[MCP Server](https://www.drupal.org/project/mcp_server), JSON:API, and GraphQL.
MCP Sentinel is the control plane that sits in front of that access: it decides
*what* an agent may touch, *redacts* what it must not see, *records* everything
it does, and *protects* content humans are actively editing — without you having
to reimplement transport or authentication.

It builds **on top of** the Acquia-sponsored, Lullabot-maintained
`mcp_server` module and the shared **Tool API** (`drupal/tool`). MCP Sentinel
does not reinvent the MCP protocol, OAuth, or the tool plugin system — it adds
the governance layer those projects intentionally leave to site builders.

**How governance triggers.** MCP Sentinel governs traffic on the validated
**OAuth agent channel** — a designated consumer, or an agent scope on the
request's access token (server-validated, never a spoofable header). Your public
frontend and your own cookie-session admin work are unaffected. The acting
agent's **role selects the policy profile**, and every governed action is
attributed to the authenticated account.

## How it differs from similar projects

[MCP Server](https://www.drupal.org/project/mcp_server) (`mcp_server`) exposes
Drupal tools to MCP clients; it is the transport/tooling layer. MCP Sentinel
does not replace it — it governs what those tools (and JSON:API/GraphQL
requests from the same agents) are allowed to do, and records evidence of what
they did. MCP Server is a recommended companion.

[Drupal AI](https://www.drupal.org/project/ai) (`ai`) integrates LLM providers
*inside* Drupal (automators, assistants, guardrails for site-initiated AI). MCP
Sentinel addresses the opposite direction: *external* agents acting on the
site. The two are complementary.

Core permissions and JSON:API access checks are respected and never bypassed.
MCP Sentinel layers policy, redaction, budgets, and audit evidence on top of
them rather than replacing entity or field access.

## What it does

- **Per-role policy profiles** — every gate, redaction rule, rate limit, quota
  cap, and IP allowlist lives on a reusable policy-profile config entity; the
  acting agent's Drupal role selects which profile applies, so different agents
  can have different policies.
- **Security presets & operation gates** — master on/off switch plus
  independent read / write / delete / GraphQL-query / GraphQL-mutation toggles.
  When disabled, MCP requests are refused regardless of credentials.
- **Open-redirect / phishing guard** — deny a governed agent from creating or
  updating a `redirect` entity whose destination points off-domain (secure by
  default), with an optional per-profile host allowlist. Closes an open-redirect /
  phishing vector while preserving the agent's legitimate internal redirect and
  menu authoring. Attached only when the `redirect` module is installed, so other
  sites are unaffected.
- **Entity-type allow / deny lists** — restrict agents to an allowlist of
  entity types, or block sensitive ones (users are denied by default). Enforced
  through Drupal's own access system, so JSON:API and GraphQL reads honour it
  automatically.
- **Field-level redaction** — name fields (e.g. `mail`, `pass`) that are hidden
  from MCP requests: stripped from JSON:API/REST output and returned as
  `[REDACTED]` in GraphQL. A dedicated cache context keeps agent and public
  responses cached separately, so redacted data never leaks across the boundary.
- **Governance dashboard** — a read-only operations console at
  `/admin/reports/mcp-sentinel` with an urgent-conditions banner, a posture
  rollup, status tiles, a chain-integrity card, top-agents and denied-by-policy
  panels, charts, quick actions, and an active-controls strip — all built from
  data the module already stores. The hero never reports all-clear until
  audit-chain evidence is verified (and not stale).
- **Audit logging** — every MCP entity operation and GraphQL query/mutation is
  written to a dedicated, query-optimised log with user, IP, timestamp, and
  payload metadata. Entries past the retention period are reported, not
  deleted, because removing one would break the chain. The admin listing is
  filterable (operation, entity type, UID, date range) and exports to CSV or
  JSON.
- **Tamper-evident audit hash chain** — every audit row is chained via
  [Audit Chain](https://www.drupal.org/project/audit_chain) with a
  `prev_hash`/`row_hash` (HMAC-SHA256 when keyed via a Key entity, SHA-256
  otherwise); `drush audit-chain:verify` detects any insertion, deletion, or
  modification of historical rows.
- **Redaction-aware change diffs** — governed updates record exactly which
  fields changed (`{field: {old, new}}`); redacted fields are stored as
  `[REDACTED]` so sensitive values never enter the audit trail.
- **At-rest audit encryption** — optionally encrypt the audit `metadata` column
  via a drupal/encrypt Encryption Profile; reads decrypt transparently.
- **SIEM streaming** — optionally emit each audit write to the
  `audit_chain` logger channel as a structured JSON record
  (`audit_chain_event`) for forwarding to a SIEM via Syslog or
  Monolog.
- **DLP value-pattern redaction (opt-in)** — scan governed field values for PII
  patterns (email, US phone, SSN, credit card, plus custom patterns) and fully
  redact or partially mask matches. A pattern may declare a classification
  label: a hit can only lower the egress ceiling, never raise or invent one.
- **Per-profile rate limiting & quotas** — throttle governed agent traffic with
  Drupal's core flood service (max requests per rolling window), keyed on the
  server-resolved user ID so a single compromised token cannot saturate the
  server. Budgets are finite by default: `0` resolves to a configurable site
  default rather than unlimited (an explicit non-production override restores
  unlimited and is flagged on the status report).
- **Exfiltration guards** — cap how much data a governed agent can pull in one
  call and per window: a per-profile result-item cap (Tool output, JSON:API
  `page[limit]`, and GraphQL multi-value field lists), a response-size cap
  measured on Tool, JSON:API, and GraphQL responses, and a windowed
  collection-page budget so pagination cannot amplify a bounded page into an
  unbounded export. Denials use stable reason codes and leave bounded,
  non-sensitive audit evidence. Blocks mass-read and accidental data
  exfiltration.
- **Classification labels and egress ceilings** — label data by configuration
  (an ordered site vocabulary, assigned by entity type, bundle or field) and
  give each policy profile a ceiling per governed surface: Tool, context,
  JSON:API, GraphQL and the governed drush SQL command. Data above a surface's
  ceiling is refused or redacted before it leaves, with the stable code
  `classification_egress_denied` and bounded evidence that names labels, never
  values. A northbound declaration can only narrow a ceiling, never widen it.
  Ships inert: label nothing and set no ceilings and no read decision changes.
- **Evidence-required actions** — mark action classes on a profile whose
  governed mutations execute only when their evidence can commit to the keyed
  audit chain: the precommit is appended in the same transaction as the
  mutation (both durable together or neither), execution receipts complete the
  correlation, an uncertain receipt is refused to the caller and reconciled on
  cron instead of being reported as an unproven success, and no fallback to
  unkeyed integrity or best-effort logging satisfies the class.
- **Secure-install verifier** — `drush mcp-sentinel:verify` produces an
  evidence document that this install carries the secure, tenant-neutral
  floor. Posture checks always run. `--live` adds the hostile-input probes
  (allowed draft, denied publication, mass read, configuration change,
  live-content edit) without creating, updating or deleting content. A
  skipped check fails the run; `n/a` does not. Residuals (prompt injection,
  operator trust) are recorded as managed.
- **Per-profile IP allowlisting** — restrict governed connections to specific
  IPv4/IPv6 addresses and CIDR blocks. Trusted-proxy-aware (reads the real client
  IP via Symfony, never a spoofable header) and enforced across entity access,
  the governed Tool plugins, and the context endpoint. Empty list = no
  restriction.
- **Anomaly detection & alerting** — cron-evaluated rules over the audit log
  (operation pattern, time window, count threshold, off-hours schedule, or
  complete/near-complete bulk read) that fire alerts via log, email, or
  webhook channels, with per-rule debounce to prevent alert storms. Includes
  governed `denied_access` auditing as a detection signal. Ships with no
  rules enabled.
- **Portable policy bundles** — a versioned, HMAC-sealed artifact that can
  be verified, activated (with last-known-good rollback), simulated, revoked,
  or used to arm emergency deny. Every audit row cites the attested digest
  when a bundle is active. Local deny cannot be widened by an upstream allow.
- **Content locks** — prevent agents from overwriting content a human is
  editing, with TTL-based expiry. When contrib Content Lock is installed, a
  human's entity-form lock is honoured as the same governed write conflict.
- **Reliable webhooks** — queue-backed, HTTPS-only, HMAC-SHA256-signed delivery
  to multiple endpoints with per-event filtering, retry with exponential backoff,
  a two-layer SSRF guard, and a delivery log with one-click replay.
- **Rich context endpoint** — `/drupal-mcp/context` exposes a full site schema
  (content types with fields, vocabularies, media types) so agents can discover
  your model before acting; `/drupal-mcp/health` provides a status probe;
  authenticated `GET /drupal-mcp/readiness` reports whether the fail-closed
  governed source contract is ready (`contract_ready` plus a stable non-secret
  reason) without claiming policy effectiveness or overall posture.
- **Governed Tool plugins** — ready-to-use Tool API tools (site context,
  security policy, content locks, node create/update, media creation, workflow
  transitions, bulk publish/unpublish/delete, governed SQL query, GraphQL
  schema discovery), each routed through the same policy, access, and
  content-lock checks. JSON:API draft continuation covers node and media.

## Submodules

- **MCP Sentinel Server** (`mcp_sentinel_server`) — registers the Tool plugins
  with `mcp_server` and wires per-tool OAuth scopes. Provides
  `drush mcp-sentinel:setup` to auto-register every tool.
- **MCP Sentinel GraphQL** (`mcp_sentinel_graphql`) — extends governance to the
  GraphQL Compose endpoint: gates mutations and reads, audits operations, and
  applies field redaction for MCP requests.
- **MCP Sentinel Approval** (`mcp_sentinel_approval`) — optional human-approval
  gate: queues governed destructive operations (bulk delete) as approval
  requests bound to one HMAC-sealed action manifest. The requester cannot
  approve their own request; the form shows the sealed action against the
  live target before a decision is possible. Includes time-boxed break-glass
  elevation into a shipped non-admin `mcp_admin` role (single-use sealed
  grant, uid 1 and standing `is_admin` refused, and no promotion of policy
  or the no-agent-publish floor while elevated).

## Requirements

- Drupal 11.4+ or 12, PHP 8.3+. Composer cannot install the module on Drupal
  12 until Tool API supports it. Optional MCP transport modules inherit their
  transport dependencies' PHP requirements.
- **PHP `ext-intl` / `Spoofchecker`.** MCP Sentinel refuses reserved
  look-alike argument keys with intl Spoofchecker (UTS #39). Without
  `ext-intl` / `Spoofchecker`, governed tool calls fail closed
  (`lookalike_check_unavailable`). Install the PHP intl extension.
- [Tool API](https://www.drupal.org/project/tool) (`drupal/tool`)
- [Key](https://www.drupal.org/project/key) (`drupal/key`) — stores the webhook
  signing secret (and optional audit encryption key) outside exported config
- [Simple OAuth](https://www.drupal.org/project/simple_oauth) (`drupal/simple_oauth`)
  and [Consumers](https://www.drupal.org/project/consumers) (`drupal/consumers`) —
  the validated OAuth agent channel governance triggers on
- [Encrypt](https://www.drupal.org/project/encrypt) (`drupal/encrypt`) —
  Encryption Profiles for optional at-rest encryption of audit metadata
- [Audit Chain](https://www.drupal.org/project/audit_chain) (`drupal/audit_chain`) —
  required since 2.0.0 for the tamper-evident trail
- **Strongly recommended:** [MCP Server](https://www.drupal.org/project/mcp_server)
  (exposes the tools to MCP clients)
- **Optional:** [GraphQL Compose](https://www.drupal.org/project/graphql_compose)
  for the GraphQL governance submodule

The security, content-lock, redaction, and webhook features all work even
without `mcp_server` installed.

## Quick start

```bash
composer require drupal/mcp_sentinel \
  'drupal/tool:^1.0@RC' \
  'drupal/mcp_server:^2.0@beta' \
  'drupal/mcp_server_tool_bridge:^1.0@beta' \
  'drupal/mcp_server_oauth:^1.0@alpha'
drush en mcp_sentinel mcp_sentinel_server mcp_server_tool_bridge mcp_server_oauth -y
```

Then create the OAuth scopes, the agent role and a policy profile bound to it.
Run `drush mcp-sentinel:agent-provision`, set the Consumer's secret, and run
`drush mcp-sentinel:setup`. Governed tools also need a token that names the
issuer, subject, client and tenant. The README lists each step.

Install the PHP intl extension (`ext-intl` / `Spoofchecker`) as well.
Composer does not install it. Without it, governed tool calls fail closed
(`lookalike_check_unavailable`).

Configure at **Configuration → Web services → MCP Sentinel**
(`/admin/config/services/mcp-sentinel`). Review activity at the governance
dashboard, **Reports → MCP Sentinel** (`/admin/reports/mcp-sentinel`), with the
filterable audit log on its **Audit log** tab.

## Drush

- `drush mcp-sentinel:status` — show the active policy plus audit/lock counts
- `drush mcp-sentinel:setup` — register all tools with `mcp_server`
- `drush mcp-sentinel:audit-purge` — check for audit entries past retention; none are deleted
- `drush mcp-sentinel:lock-clear` — release expired content locks
- `drush mcp-sentinel:audit-verify` — verify the tamper-evident audit hash chain
- `drush mcp-sentinel:denied-access-summary` — group `denied_access` rows by host, client, Origin, IP, and reason
- `drush mcp-sentinel:webhook-replay <id>` — re-queue a webhook delivery
- `drush mcp-sentinel:webhook-prune` — prune webhook delivery rows past retention

## Companion connector

[drupal-mcp-connector](https://github.com/Wilkes-Liberty/drupal-mcp-connector) is an
external Node.js MCP connector (multi-site, JSON:API + GraphQL, Drush bridge)
that pairs with MCP Sentinel; the module records its `X-MCP-Client` label in the
audit log. MCP Sentinel implements the shared **Integration Contract v1.0**
(compatibility: mcp_sentinel ≥ 1.0 ↔ drupal-mcp-connector ≥ 0.6).

## Security

Not covered by Drupal's security advisory policy. Report vulnerabilities
privately as described in `SECURITY.md` on the project repository; do not open
a public issue for an exploitable flaw. General bugs go through the project
issue queue.

## Maintainers

Maintained by [Jeremy Michael Cerda](https://www.drupal.org/u/jmcerda),
sponsored by [Wilkes & Liberty, LLC](https://www.wilkesliberty.com).
