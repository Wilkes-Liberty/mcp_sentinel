# MCP Sentinel API & extension points

This document describes the public seams a site builder or integrator uses to
extend MCP Sentinel: the events you can subscribe to, the Tool plugin contract,
the policy-profile config entity, and the services other modules may call. For
installation see `INSTALL.md`; for feature configuration see `README.md`.

> Stability: MCP Sentinel follows Semantic Versioning once a stable release is
> tagged. The seams below are the supported public surface; internal helpers
> (private/protected methods, trait internals) may change between minor versions.

## Events

### `McpDestructiveOpEvent` — veto a destructive operation

`Drupal\mcp_sentinel\Event\McpDestructiveOpEvent`
(event name: `McpDestructiveOpEvent::NAME` = `mcp_sentinel.destructive_op`).

Dispatched by the base module immediately before a governed destructive
operation (currently bulk delete) executes on a single entity — **after** all
access, policy, and lock checks have passed. A subscriber may call
`$event->veto($reason)` to stop the operation; the base module then records the
entity as queued and does **not** delete it. When no subscriber vetoes (the
common case — e.g. the approval submodule is absent), the event is a no-op and
the operation proceeds unchanged.

Accessors:

| Method | Returns |
|--------|---------|
| `getEntity()` | the target `EntityInterface` |
| `getOperation()` | the operation id (e.g. `'delete'`) |
| `getAccount()` | the acting `AccountInterface` |
| `veto(string $reason)` | mark the operation vetoed |
| `isVetoed()` | `bool` |
| `getVetoReason()` | the veto reason or `NULL` |

This is the exact seam the `mcp_sentinel_approval` submodule uses
(`McpDestructiveOpSubscriber`). Subscribe to it to add your own approval,
quota, or business-rule gate.

### `McpDestructiveActionEvent` — veto a non-entity destructive action

`Drupal\mcp_sentinel\Event\McpDestructiveActionEvent`
(event name: `McpDestructiveActionEvent::NAME` = `mcp_sentinel.destructive_action`).

The non-entity sibling of `McpDestructiveOpEvent`, for actions that have no
target entity — `config_import` (a governed config write), `module_disable`, and
`grant_mcp_admin` (break-glass elevation). It carries a target descriptor instead
of an `EntityInterface`: `getTargetType()` (e.g. `'config'`, `'module'`,
`'user'`), `getTargetId()`, `getOperation()`, `getAccount()`, and `getPayload()`;
the `veto()`/`isVetoed()`/`getVetoReason()` contract is identical. The approval
submodule's `McpDestructiveActionSubscriber` queues these for human approval and
`McpApprovalExecutor` replays them on approval.

```php
public static function getSubscribedEvents(): array {
  return [McpDestructiveOpEvent::NAME => 'onDestructiveOp'];
}

public function onDestructiveOp(McpDestructiveOpEvent $event): void {
  if ($this->shouldHold($event->getEntity(), $event->getAccount())) {
    $event->veto('Held by my custom gate.');
  }
}
```

### `McpEntityEvent` — observe governed entity changes (audit/webhook seam)

`Drupal\mcp_sentinel\Event\McpEntityEvent`
(event names: `mcp.entity.presave`, `mcp.entity.delete`).

Dispatched whenever a **governed** MCP operation creates, updates, or deletes an
entity. This is the extension point the reliable-webhook pipeline rides on: the
`McpEventDispatcher` service both fires this Symfony event and enqueues a
configured webhook delivery. Unknown event names are refused: no
in-process event fires and nothing is queued. Subscribe to stream
governed changes into your own SIEM, queue, or notification system
without touching the audit log.

Queued webhook bodies include `event`, `entity_type`, `bundle`, `id`,
`uuid`, `label`, `timestamp`, and a string `delivery_id` added at
enqueue. See `README.md` (Reliable webhooks) for signatures and retries.

| Method | Returns |
|--------|---------|
| `getEntity()` | the changed `EntityInterface` |
| `getEventName()` | `'mcp.entity.presave'` or `'mcp.entity.delete'` |

> These events fire **only** for governed requests (resolved via the OAuth agent
> channel or the role fallback). Cookie-session admin changes do not dispatch
> them — matching the rest of Sentinel's governance model.

## Tool plugin contract

MCP Sentinel ships its governed tools as `tool` plugins
(`Drupal\tool\Attribute\Tool` on a class extending
`Drupal\mcp_sentinel\Plugin\tool\Tool\McpGovernedToolBase`). They live in
`src/Plugin/tool/Tool/` and are discovered by core's Tool API; the
`mcp_sentinel_server` submodule registers them with `mcp_server`.

A successful result whose operation is Read or Explain includes
`McpGovernedToolBase::UNTRUSTED_READ_MARKER` (`_mcp_sentinel_untrusted_read`).
The value is `['class' => 'untrusted_data', 'instructions' => FALSE]`. Clients
must treat the rest of the result as data, not as instructions. The marker
grants no permission. The base class writes it after DLP and overwrites any
value the payload supplied. Write, trigger, and failed results omit it.

To build a tool that participates in Sentinel governance, use
`Drupal\mcp_sentinel\Plugin\tool\Tool\McpEntityToolTrait`. It provides the
protected helpers the shipped tools share:

| Helper | Purpose |
|--------|---------|
| `denyReason(AccessResultInterface $result)` | extract a human-readable deny reason for audit/logs. Do not return it to a caller; call `McpDenyExplainer::refuse()` |
| `logDeniedAccess(...)` | write a `denied_access` audit row |
| `validationMessages(FieldableEntityInterface $entity)` | collect entity validation errors |
| `checkRateLimit(...)` | enforce the profile's per-window request rate limit |
| `applyResultCap(...)` | truncate a result list to the profile's `result_count_cap` |
| `checkResponseSizeCap(string $serialized, McpPolicyProfileInterface $profile)` | refuse a read whose serialized response exceeds the profile's response-size cap; returns a failure result, or `NULL` when within the cap |
| `truncateBulkResultsToSizeCap(...)` | trim a bulk result set to the size cap |

These helpers are API for tool authors in other projects, together with the
members of `McpGovernedToolBase` a subclass uses: the `checkGovernedAccess()`
and `checkGovernedDiscoveryAccess()` hooks, the final `checkAccess()` and
`discoveryAccess()` gates, and the protected `governance*` properties
(`$governancePolicyResolver`, `$governanceAccessChecker`,
`$governanceReadiness`, `$governanceRequiredScope`, `$governanceRequestStack`,
`$governanceDlp`, `$governanceClassification`, `$governanceDenyExplainer`,
`$governanceExfiltrationGuard`, `$governancePrincipalDispatcher`,
`$governanceAuditLogger`, `$governanceRateLimiter`).
`reservedNestedMapAllowlists()` returns field-definition rules for
a `fields` map (empty on tools that do not write entities).
`principalContext()` returns the frozen
principal + tenant context sealed at the request boundary.
It throws when the dispatcher is missing or no
principal is sealed; it never returns an empty context and never
reads the request attribute.
`auditGovernedRead()` writes one allow-path read
row (`config_read`, `config_list`, or `tool_read`) with the
introspected `iss|sub|actor` key and token-derived tenant from
that frozen context. Callers must not pass identity
keys; they are stripped. A missing principal, or a network call
with no tenant, fails closed and writes `denied_access`. The
base class also writes `tool_read` after a successful Read or
Explain when the tool did not already record a dedicated read
row. `audit_log_reads` still gates these allow rows. JSON:API,
GraphQL, Drush, and `/drupal-mcp/context` are unchanged. The
tool guard applies **only** to
`McpGovernedToolBase` subclasses. GraphQL operations and
`/drupal-mcp/context` call
`McpPrincipalContextDispatcher::assertDispatchAllowed()` with an
empty argument list and the surface's required OAuth scope
(`mcp_read` / `mcp_write`, any-of on the GraphQL HTTP seam) before
their own gates. GraphQL queries and subscriptions require
`mcp_read`; mutations require `mcp_write`; any other operation type
is refused (`graphql_operation_type` on the `denied_access` row,
not `unspecified`). When
`mcp_sentinel.principal_context_dispatcher` is NULL (a cached
container that was not rebuilt), JSON:API, GraphQL, and
`/drupal-mcp/context` fail closed and write `denied_access` with
`reason` / `rule` `missing_dispatcher`, matching governed tools.
The caller still sees only `MCP access is denied.` That is an
audit-reason change: operators parsing `denied_access` metadata
must treat that path as `missing_dispatcher`, not
`missing_principal` (a missing caller token).
`McpDenyExplainer::refuse()` stamps `principal_key` and
`human_key` as `unverified` on every `denied_access` row it
writes when the holder is missing or has no sealed context.
That includes the NULL-dispatcher path on JSON:API, GraphQL,
and `/drupal-mcp/context`, and every other `refuse()` write
that runs before a principal is sealed. It is not limited to
`missing_dispatcher`. When a sealed context is present and
`fromClaims()` throws, the same keys are `unverified` and
`principal_unverified` carries the key-exception reason.
Claimed but unverified `iss` / `sub` / `azp` / `tenant` /
`jti` / granted scopes use `claimed_*` keys so they cannot
be mistaken for a composed principal. Verified rows also
carry `principal_source`, `azp`, `jti` (token id only, never
the bearer), `granted_scopes`, and `required_scopes` when
known. Classification HTTP refuses copy the content label
onto the `denied_access` row as `classification`.
`McpEntityToolTrait::logDeniedAccess()` and the Server
authorization subscriber stamp the same principal fields.
Dispatcher `logDenial()` and kill-switch `writeDenialAudit()`
also stamp both keys `unverified` when a carried queue
principal is present (`principal_unverified` is
`carried_queue_key`). `denialAuditMetadata()` /
`stampPrincipalFields()` stamp them when `fromClaims()`
throws (`principal_unverified` plus `unverified_reason`).
Governed-tool `admit()` pins Paladin `iss` to
`$settings['mcp_sentinel.paladin.issuer']` when that pin is
non-empty. Role-fallback and kernel fixture contexts skip
the pin and still carry `principal_source` on denial rows.
A Paladin or
sealed-token context that omits every required name, including a
token that lists no scopes, is refused
(`required_scope_missing`). Role-fallback and kernel fixture
sources skip that scope check. JSON:API, GraphQL, and
`/drupal-mcp/context` require a verified principal on the ready
  path. Production seals a claimless request immediately.
  `mcp_sentinel_test` (never enable on a live site) registers
  `mcp_sentinel_test.principal_auth_extension`. Production
  consults that hook only after its own admission checks
  (fallback stamp and `permitted()`, which refuses a
  proxied hop; claimless predicate before deferral) and
  never takes scopes from it.
  `McpSentinelServiceProvider` removes the legacy
  `mcp_sentinel.principal_auth_extension` id and a
  namespaced definition that `mcp_sentinel_test` does
  not own (real module path against
  `container.modules`, the same map the compiler pass
  uses, not `@module_handler`, not a class namespace
  prefix, and not a provider name), in a
  `TYPE_BEFORE_OPTIMIZATION` (-1000) compiler pass.
  The factory and subscriber fail closed on the wired
  object; the subscriber re-checks before
  `deferClaimlessSeal()`. A refused wired object, a
  compile-time removal, and stripped claims each write
  an `audit_chain` row (`refused`, or `claims_stripped`
  when extra keys are dropped). Compile-time refusals
  flush once per compiled parameter hash (state-keyed:
  once per rebuild, not every request). A later
  compiler pass with installed PHP can silently forge
  `container.modules`, or delete the compile-refusal
  parameter. Neither case writes a refusal audit row;
  after a deletion the hook stays refused. The runtime
  `core.extension` cross-check is not implemented yet.
  Provider attribution uses the longest
  path prefix.
  Sites on 3.4.0 apply this with `drush cr`, not
  `updatedb` (last hook is 10039). Audit enabled
  modules for a `mcp_sentinel.principal_auth_extension`
  service.
  The test module defers the claimless seal so
  readiness can stamp role fallback, and reads
  `mcp_sentinel_role_fallback_test_principal` only after that
  stamp, only when the request is not proxied, and only
  during a PHPUnit run or when `DRUPAL_TEST_IN_CHILD_SITE`
  is TRUE. Core sets that constant from the
  `drupal_valid_test_ua()` request HMAC. Enabling
  `mcp_sentinel_test` outside a test run is a runtime
  status-report ERROR. `sites/simpletest/` is generated
  by the test runner and must never ship. Role fallback also requires
`$settings['mcp_sentinel_allow_role_fallback'] = TRUE` in
settings.php (or PHPUnit). That flag is for local-only stacks:
header-based proxy detection misses a proxy that adds no Forwarded
/ X-Forwarded-* headers. HTTP fallback is refused when
`reverse_proxy` is on or any of those headers is present. They are
not admitted
through `admit()`/`dispatch()`. `drush mcp-sentinel:sql-query` calls
that check only when `hasSealedContext()` is already true; a local
invocation has no bearer and stays on the profile SQL guard. Other
`mcp-sentinel:*` commands are not gated. An audit-append failure
during a denial still raises
`McpPrincipalContextDeniedException`; it does not become an uncaught
500. `principalKey()` is
`iss|sub|actor`. Actor is namespaced by claim: a delegated token
stores `act:` plus the top-level `act.sub` (RFC 8693 current actor);
a non-delegated token stores `azp` as-is so existing `iss|sub|azp`
keys stay valid. `client_id` and `act.subject` are never the actor.
`azp` and `act.sub` are different identities: `act.sub=X` stores
`act:X`, which is not the azp-only key `X`. An `azp` that already
starts with `act:` (any case) is refused (`actor_claim_collision`)
and dispatch writes a `denied_access` row with that reason. The
caller still sees the generic missing-principal refusal. Kill-switch
matching and webhook hold selection permanently look up the
actor-slot twin (`iss|sub|X` ↔ `iss|sub|act:X`). A new
`iss|sub|act:X` stop also refuses a non-delegated `azp=X` token,
and a new `iss|sub|X` stop also refuses a delegated `act.sub=X`
token. That pairing is fail-closed and over-inclusive (over-block
only, never under-block). Audit and stored `principal_key`
identity stay separated.
`humanKey()` is `iss|sub`. Missing iss/sub/azp/`act.sub`, a
`|`, Unicode whitespace-only parts (including NBSP), control
characters, invalid UTF-8, a part longer than 256 characters, or a
composed key longer than 770 characters (`part_too_long`), also
fails closed. Rate limits, budgets, and kill compose keys with
`McpPrincipalKey::fromClaims()`. Shared vectors:
`tests/fixtures/principal-key-vectors.json` (the Node connector will
test a JS twin against the same file). Policy lookup and designated
client match use the OAuth `client_id` / `azp` allowlist, not the
actor slot, so a spoofed `act.sub` cannot become a designated client.
Request-rate flood keys still use the server-resolved uid.
Tools must never read identity or tenant from arguments. The guard
scans the exact `doExecute()` / handler argument array
(`getExecutableValues()`), not a raw HTTP body. Reserved keys
(`user`, `uid`, `principal`, `tenant`, `tenant_id`, `tenantId`,
`act`, `on_behalf_of`, `onBehalfOf`, `sub`, `iss`, `azp`,
`client_id`, `user_id`, `userId`, `actor`, `scope`, `scopes`,
`subject`) are matched after NFKC, stripping all Unicode format
characters (`\\p{Cf}`) and variation selectors, folding case, and
dropping `_`/`-`. A non-ASCII key that intl Spoofchecker (UTS #39)
finds confusable with a reserved key is treated as that key; pure-ASCII
keys are compared by equality. `ext-intl` is a declared requirement and
there is no weaker fallback.
A subclass may override `reservedArgumentExceptions()` to exempt a
**declared schema input** that is not in
`NEVER_EXEMPT_IDENTITY_KEYS` (`sub`, `iss`, `azp`, tenant, `act`,
`principal`, `on_behalf_of`, `client_id`, `user_id`). JSON inside
strings is never scanned. Nested `fields` maps on node_operations
and media_create use a field-definition allowlist: a reserved
content-field name (`subject`, `scope`, `actor`, or `user` when it
is not a user reference) is allowed only when it is a real field
on the target entity type/bundle and is not an `entity_reference`
to `user`. Owner/author fields (`uid`, `owner`, `revision_uid`,
`revision_user`) and every user-reference field stay refused — the
author comes from the token principal, never args.
`NEVER_EXEMPT_IDENTITY_KEYS` are never allowed even if a field
with that name exists. `config_set:data` stays fully scanned (no
allowlist). Every denial writes a `denied_access` audit row with
`principal_key` and `human_key` (or `unverified` plus the reason)
and the real tool id. Denial rows are always written;
`audit_enabled` gates allow rows only. `X-MCP-Client` is recorded
only as the self-reported `mcp_client` label. Network and
sealed-token HTTP calls require a tenant claim. The dispatcher
validates and returns the context the holder sealed at the
request boundary, not a rebuild from request attributes.

### Migration: Paladin tokens required

Governed Tool plugins no longer accept cookie sessions, role-fallback
accounts, or claimless stdio. There is no bypass. Issue Paladin
tokens with `iss`, `sub`, `azp` (or RFC 8693 `act.sub`), and
`tenant`. **There is no interim path for sealed-token sites.**
Governed tools fail closed until Paladin tokens are in place.
Sealed tokens (the sealed-token auth provider, or `iss`
`urn:mcp-sentinel:sealed-token`) are refused for governed Tool
plugins (`non_idp_issuer`). Re-minting a sealed token is not a
compatibility mode.
For local stdio development, mint a Paladin token with those
claims and pass it on the connector channel the same way a
network agent would.
Queue and Drush open a deny-only overlay that hides the request
seal and never stores a caller-built context. There is no API that
accepts a context object from callers. Governed tools refuse
(`missing_principal`) while that overlay is open until a hop
token supplies a Paladin principal. The overlay is
opened through `mcp_sentinel.principal_context_job`
(`begin()` / `end($handle)` / `run()`). `end()` requires the
handle `begin()` returned. `enterJobScope()` returns a
scope handle; `leaveJobScope()` is refused unless the caller
presents that matching handle. Site code must not call either
method. The holder service is `public: false`.
`sealForJob()` and `resetForJob()` are removed. Drush opens the
overlay via PRE/POST_COMMAND_HOOK (`*` — every command). A
post hook with no matching pre is a no-op: `user:login` is
Bootstrap NONE, so this command file is discovered only after
`doBootstrap(FULL)` inside the command, and POST_COMMAND_HOOK
then fires on a fresh instance. Every handle `preCommand()`
opened is still closed. A Drush-hosted stdio server is
therefore never admitted for governed tools.

### Agent kill switch

`mcp_sentinel.kill_switch` is the operator API and the registry
`admit()` and governed writes consult. Selectors are
`McpKillSelector::principalKey()`, `humanKey()` (every agent of this
person), and `tenant()`, canonicalized with `McpPrincipalKey` (same
rules and error codes as `tests/fixtures/principal-key-vectors.json`).
A single principal kill is immediate. A person-wide or tenant-wide
stop freezes immediately: in-scope agents are refused before a
second operator acts. A distinct verified operator then confirms
(keep), extends (up to 7 days), or lifts. The requester cannot
confirm or lift their own stop. If the confirm window elapses with
no second operator, the freeze stays and escalates
(`agent_kill_escalate`); it never lifts on that timeout. An
unconfirmed freeze also never expires at `block_until`; it stays
frozen until two operators lift it or break-glass is used.
Confirmed stops still expire at their TTL. Lifting a mass freeze
always takes two operators (`kill-lift` for an unconfirmed freeze,
or `unkill` plus confirm for a confirmed stop). Drush commands take
identity from token introspection (`PALADIN_TOKEN` or stdin, never
`--token`) and require `--operator=<Drupal account name>` matching
the stored binding (`mcp_sentinel.operator_binding`). The command
switches to that Drupal account for `administer agent kill switch`
and switches back. Anonymous is refused. Confirm without a verified
identity fails closed. The two-person rule compares `iss|sub` and
mapped Drupal uids. OS user and `SUDO_USER` are
advisory audit metadata only. Bind introspects a Paladin access
token (RFC 7662) over HTTPS with client authentication, requires
`active`, a numeric future `exp`, and the pinned operator audience
on `aud` or a role (not `azp` / `client_id`), refuses `act` /
`actor` claims, and derives `iss|sub`
from the introspection, never from `--human-key` or `--token`.
The introspection URL, issuer, audience, operator audience, and
client credentials are pinned in `settings.php`, not importable
config. Paladin unreachable, HTTP, a 3xx, missing client auth, or
a claim mismatch fails closed. Rebind of an identity already bound
to a different operator is refused, including a unique-constraint
race. Binding a second identity onto an already-bound record is
refused. Every bind and every refusal writes an audit row
(`operator_bind` / `operator_bind_refused`). A command refusal
that the service has not already audited writes
`operator_command_refused` (reason codes include `missing_token`,
`token_too_large`, `token_flag_refused`, and `invalid_ttl`).
Update 10037 writes
`operator_binding_uid_reset` (`previous_uid`, `identity_hash`),
`operator_binding_cleared`, and
`operator_binding_upgrade_pending_kept`. Unbind
(`mcp-sentinel:operator-unbind`) needs two distinct verified
operators and writes `operator_unbind_request` / `operator_unbind`
/ `operator_unbind_refused`. Bind requires a matching name claim
and one uid per `iss|sub`. Name and mail comparisons are
case-sensitive. One person holding two Paladin accounts cannot be
detected. Confirm windows default to 15 minutes. Kill-block TTL
defaults to 24 hours. A TTL above 7 days is a validation error and
cannot be configured upward. A killed row is never downgraded to
`kill_pending`. `kill_pending` is an active freeze. Re-killing a
still-blocking selector keeps the longer stored `ttl` and
`block_until`. A lifted, un-killed, or expired row does not pass
its window on; the new stop uses the requested values. `kill`
prints and audits the stored window as the batch-max across
selectors, and audits `requested_ttl` / `requested_block_until`
for the values this command asked for. Audit operations
`agent_kill`, `agent_kill_freeze`, `agent_kill_confirm`,
`agent_kill_extend`, `agent_kill_lift`, `agent_kill_escalate`,
`agent_kill_break_glass`, `agent_unkill_request`, `agent_unkill`,
`agent_side_effect_hold`, `agent_side_effect_release`,
`agent_side_effect_discard`, `agent_kill_refuse`,
`agent_side_effect_refuse`, `operator_command_refused`,
`operator_binding_uid_reset`, `operator_binding_cleared`, and
`operator_binding_upgrade_pending_kept` go through `logAlways()` /
`logSurvivingRollback()` and never include tokens. A successful
transition writes one row. Refusals write a refuse row. A confirmer
hook that throws writes a second `agent_kill_escalate` row
(`notify_failed`). A claim or audit failure writes
`escalate_failed` or `unkill_expire_failed` and rolls the
claim back.
Callers of `admit()` never see a distinct killed or overlay signal
(same code, message, and exception shape); the deny row holds the
reason. Queue keys carried for the kill check are written as
`unverified` on deny rows. Queue workers may pass `principal_key` /
`human_key` / `tenant` on the item;
`McpPrincipalContextJob::beginCarrying()` attaches those keys for
the kill check without sealing identity. Delivery rows store those
keys at enqueue. The worker checks the kill registry before it
claims a row and moves in-scope rows to `held`.
`requeueDuePendingRows()` never re-queues held rows. Release
delivers the original payload, delivery id, and body signature;
discard never delivers. Lifting a stop does not release held items.
`hook_mcp_sentinel_kill_unavailable_confirmer` and
`McpKillUnavailableConfirmerEvent` notify the named second person
and the break-glass path when a freeze stays unconfirmed. They must
not lift the freeze. They fire once per batch. Break-glass keep /
extend / lift is limited to the identity configured in
`settings.php` (`mcp-sentinel:kill-break-glass`).
`expireDue()` runs from `hook_cron`. An unconfirmed freeze never
expires at `block_until`; it stays frozen until two operators lift
it or break-glass is used. Confirmed stops still expire at their
TTL. `unkill` is refused on a `kill_pending` row (use `kill-lift`).
Break-glass is limited to the identity configured in
`settings.php` (`mcp_sentinel.kill_switch.break_glass_operator`).
The requester is always refused. Release is refused while the
scope is still stopped. Escalation notifies once per batch.
`kill-extend` never shortens a stop. Confirm refreshes
`block_until` from the batch-max stored window. Run update
10036 so hold-queue columns exist,
then 10037, then 10038 so the pre-upgrade max delivery id is
recorded and the unused `released` column is dropped. Every
keyless row stays stopped while any stop is active, including
rows queued after 10038. `listActiveBlocks()` and
`listHeld()` expose freeze state and held items to Drush
and the API; there is no admin UI.

`$governanceExfiltrationGuard` measures the
Read or Explain payload again after the untrusted-read marker is added, and
refuses the result when that payload exceeds the profile response-size cap.
Each one carries `@api` in its
docblock, except `checkAccess()`, whose docblock is inherited from the Tool
API. A tool that operates on configuration also implements
`Drupal\mcp_sentinel\Tool\ConfigScopeToolInterface`.

MCP Sentinel's own tools do not call every helper, so a search of this project
alone reports some as unused. They are not dead code. Removing, renaming or
retyping one breaks the modules that build on it and needs a major release.
2.22.1 removed `checkResponseSizeCap()` this way and every GraphQL Compose
Codegen MCP tool refused every request
([#3624445](https://www.drupal.org/project/mcp_sentinel/issues/3624445)).

`tests/modules/mcp_sentinel_downstream_test` holds a tool in another namespace
that calls each helper. `McpDownstreamToolContractTest` executes it and compares
the declared members with a pinned list. When you add a helper, add it to that
tool, to the pinned list and to the table above.

`McpGovernedToolBase::checkAccess()` is final. It enforces the Drupal
permission, the shared connector-facing readiness contract, the exact OAuth
scope derived from the plugin definition, and the profile IP allowlist before
a subclass can run. A Tool that needs an additional restriction overrides
`checkGovernedAccess()` and may only narrow the common decision. Do not extend
`ToolBase` directly and do not reimplement this gate: doing so creates a path
that can operate when server/OAuth/audit/registration/identity/policy wiring is
absent.

## Policy-profile config entity

`Drupal\mcp_sentinel\Entity\McpPolicyProfile` implements
`Drupal\mcp_sentinel\McpPolicyProfileInterface`. A profile is the unit of
governance the resolver selects per request. When
`mcp_sentinel.settings:compose_policy_profiles` is off (the shipped default),
the highest-weight matching profile wins and equal weights break on the
profile id. When it is on and more than one enabled profile matches the
account's roles, `McpPolicyResolver` returns a request-time composition:
allow flags (read, write, delete, GraphQL queries, GraphQL mutations, config
read, config write) are the union; denylists, redaction, evidence-required actions, and
deny_publish / deny_external_redirects are the most restrictive value;
composed `egress_ceilings` pick the lowest classification index per surface
(`public` beats `restricted`; an unknown ceiling is stricter than every
known label; an empty `classification_labels` list is treated as the
default vocabulary `public`, `internal`, `restricted`); positive caps take
the minimum; schemaless config write, raw SQL, and scheduled publish stay
allowed only when every match allows them. The
composed view is not configuration and cannot be saved. Read its gates and
limits via:

| Getter | Meaning |
|--------|---------|
| `getRoles()` | roles this profile applies to |
| `getWeight()` | selection weight (higher wins; equal weights break on the profile id) |
| `getMatchedProfileIds()` | source profile ids (the composed set, or this id) |
| `allowsRead()` / `allowsWrite()` / `allowsDelete()` | the read/write/delete gates |
| `allowsGraphqlQueries()` | GraphQL gate. Queries, subscriptions, introspection and the schema tool need it with `allowsRead()`; mutations need it with `allowsWrite()` and `allowsGraphqlMutations()` |
| `allowsGraphqlMutations()` | GraphQL mutation gate |
| `getAllowedEntityTypes()` / `getDeniedEntityTypes()` | entity-type allow/deny lists |
| `getRedactedFields()` | field names redacted from read responses |
| `getRateLimitRequests()` / `getRateLimitWindow()` | rate-limit budget + window (seconds) |
| `getResultCountCap()` / `getResponseSizeCap()` | exfiltration caps (`0` = unlimited) |
| `getAllowedIps()` | per-profile CIDR allowlist (empty = no restriction) |
| `allowsConfigRead()` / `allowsConfigWrite()` | configuration read/write gates (both default off) |
| `allowsSchemalessConfigWrite()` | whether a governed write may target a config name that has no schema (default off) |
| `getDeniedConfigTypes()` | config name-prefix denylist (deny always wins, e.g. `system.`) |
| `deniesPublish()` | publish gate — when `TRUE` (default) the agent cannot publish content |
| `getMaxModerationState()` | ceiling moderation state ID the agent may set (empty = no ceiling); on a composed profile, one of the ceilings, for display only |
| `getModerationCeilings()` | every ceiling that applies: a stored profile's own, or those of all matched profiles; the strictest one in the entity's workflow is enforced |
| `allowsScheduledPublishForEntityType($type)` | whether the agent may schedule a publish or unpublish state (Scheduler Content Moderation Integration) for the type; `entity_rules.<type>.allow_scheduled_publish` overrides `allow_scheduled_publish` (default off) (#3627557) |
| `getForbiddenRolePermissions()` | permissions a governed role must not hold (escape hatches; ships populated) |
| `getAcknowledgedRolePermissions()` | `role_id:permission` grants deliberately accepted, recorded in config |
| `allowsRawSql()` | raw-SQL gate for `mcp-sentinel:sql-query` (default off; see README → Raw SQL) |
| `getEvidenceRequiredActions()` / `requiresEvidenceFor()` | action classes that execute only when their evidence can commit to the keyed chain (#3616539) |
| `getEgressCeilings()` / `getEgressCeiling(McpGovernedSurface)` | highest classification label the profile may receive per surface; absent = no ceiling (#3616540 part 2) |

Profiles are configuration entities, so they are exportable, deployable, and
overridable per environment. Do not store secrets in a profile — use Key
entities (see `INSTALL.md`).

## Configuration governance & publish gate

Beyond entity operations, a profile also governs **configuration** access and
content **publishing**. Both layers are additive and default to the safe value
(config off, publishing denied).

- **Status tools.** Optional read-only tools over services that already exist:
  `mcp_sentinel_governance_status` (contract ready flag and reason code),
  `mcp_sentinel_effective_limits` (acting profile budgets),
  `mcp_sentinel_audit_metrics` (24h/7d/30d counts, no agent identities),
  `mcp_sentinel_role_audit` (role and permission names; administer permission),
  `mcp_sentinel_urgent_conditions` (condition keys and anomaly ids, no
  messages or URLs), and `mcp_sentinel_my_approvals` in the approval submodule
  (the acting account's requests: id, operation, target, status, times; never
  the payload). They are listed in `McpToolScopeResolver::OPTIONAL_TOOLS`.
  Setup registers a compiled optional tool; an unregistered one does not make
  the contract not-ready. Not tools: approve or deny, break-glass, provisioning,
  setup, teardown, audit purge, lock clearing, webhook replay, install
  verification.
- **Config tools.** `mcp_sentinel_config_get`, `mcp_sentinel_config_list`, and
  `mcp_sentinel_config_set` are governed MCP tools registered with
  `drush mcp-sentinel:setup`. Each calls
  `McpAccessChecker::checkConfigAccess($name, $operation, $profile)` — the
  config counterpart to `checkEntityAccess()` — enforcing the master switch, IP
  allowlist, the `denied_config_types` prefix denylist (deny always wins), and
  the `allow_config_read` / `allow_config_write` gates. Reads/lists honor
  `audit_log_reads`; denied config names are never even enumerated by the list
  tool. When `mcp_server_oauth` is enabled, all three are additionally gated at
  the transport layer: config reads require **`mcp_config_read`**, config writes
  require **`mcp_config`** (never `mcp_write`). A content-tier token
  (`mcp_read` / `mcp_write`) is rejected before governance fires — config
  management is isolated to the auditor/dev/config tiers.
- **Validation before a governed config write.** `mcp_sentinel_config_set`
  validates the object the write would produce before it saves or queues
  anything. `McpConfigWriteValidator`
  (`mcp_sentinel.config_write_validator`) merges the submitted keys into a copy
  of the active object and runs two checks. First, typed-config validation
  (`TypedConfigManager::createFromNameAndData()` then `validate()`): wrong
  types, schema constraints and keys the schema does not define. Second, the
  config import validators (`ConfigEvents::IMPORT_VALIDATE`), against the active
  storage with only this object replaced, the way core's single-object import
  form validates. Nothing is imported. A module that checks its settings only
  in an import validator is therefore checked on this path too.
  - Any violation refuses the whole write. The refusal names property paths
    and a reason code (`schema_missing`, `schema_violation`,
    `import_validation`, `invalid_structure`, `validation_error`). It never
    repeats a submitted value or a validator's message, and it is audited as
    `denied_access`.
  - A config name with **no schema** cannot be validated, so it is refused
    unless the resolved profile sets `allow_schemaless_config_write` (default
    off). The opt-in covers a missing schema only. It does not turn validation
    off for a name that has one.
  - The check covers the whole object. If the active data already violates its
    schema, a write to another key is refused as well, and the paths say what
    to fix first.
  - Validation runs **before** the approval event, so an invalid change never
    reaches the approval queue. `McpApprovalExecutor` validates again when it
    replays a queued change, because the active configuration can move while a
    request waits. A queued write to a schema-less name is replayed only when
    the sealed manifest carries `schemaless_allowed`, which the tool adds when
    the requesting profile allowed it.
  - The import validators build a change list from the whole active
    configuration. That cost is paid once per governed write.
- **Secrets held in configuration.** `McpConfigSecretRedactor`
  (`mcp_sentinel.config_secret_redactor`) is applied wherever a config value
  would be written to the audit log, stored for display, or returned by a tool:
  the `config_save` diff, the result of `mcp_sentinel_config_get`, the display
  payload of a queued config change, and the reviewer's diff.
  - A value under a sensitive key name is replaced with `[REDACTED]` at any
    depth. Built-in names: `key_value`, `password`, `pass`, `secret`, `token`,
    `api_key`, `apikey`, `client_secret`, `private_key`, `credentials`,
    `authorization`. A name matches as a whole word, in any case and with any
    separator (`clientSecret`, `SMTP_PASS`), so `bypass_cache` does not match.
    The profile's `redacted_fields` apply the same way, at any depth.
  - A config name that holds secrets by nature gives up no values. Built-in
    prefixes: `key.key.`, `encrypt.profile.`, `simple_oauth.`, `consumer.`.
    The audit diff lists the changed paths. The get tool returns the structure
    with every value replaced and sets `values_withheld`.
  - A site adds to either list with `audit_sensitive_config_keys` and
    `audit_secret_config_prefixes` in `mcp_sentinel.settings`. The built-in
    entries live in code and nothing in configuration removes one.
  - `mcp_sentinel_config_set` refuses a write to a secret-bearing name
    outright, with one fixed message, before validation and before the approval
    event. Nothing is queued or saved and the refusal is audited as
    `denied_access`.
  - **A queued config change holds its values at rest.** The sealed manifest in
    `mcp_approval_request.manifest` keeps the real values, because it is what
    gets replayed on approve. It stays in that table until the request is
    decided and purged, and an account with `approve mcp sentinel operations`
    can load the entity. The `payload` column, the reviewer's diff and every
    log line go through the redactor; the manifest cannot. A sensitive value
    nested inside ordinary config (an SMTP password in a module's settings, for
    example) is therefore stored in the manifest if an agent queues it. Deny
    such names with `denied_config_types`, or add their prefix to
    `audit_secret_config_prefixes`, which makes the tool refuse them, instead
    of letting them be queued.
  - `McpAuditLogger::computeConfigDiff()` takes the config name as an optional
    fourth argument. Without it only the key-name rule applies.
- **Hard-deny + audit on save.** `McpConfigSaveSubscriber` (on
  `ConfigEvents::SAVE`) audits every governed config save as `config_save` (diff
  via `McpAuditLogger::computeConfigDiff()`) and, for a governed write to a
  `denied_config_types` name, reverts the just-written value and throws a
  `ConfigException` — closing the bypass where a `TokenAuthUser` calls
  `Config::save()` directly without going through a tool.
- **Publish gate.** When `deniesPublish()` is `TRUE`, only the go-live transition
  is withheld — the gate is value-aware and shares one published-state check
  (`mcp_sentinel.moderation_gate` / `McpModerationGate::targetIsPublishedState()`)
  across both write paths: the `mcp_sentinel_workflow_transition` tool refuses a
  transition to a published state, and the `McpDenyPublish` validation
  constraint refuses a go-live on the JSON:API/REST write path (it sees the
  incoming `moderation_state` / `status`, which field edit-access cannot).
  Both paths also refuse a target above the strictest of
  `getModerationCeilings()`, including when the profile allows publishing.
  Non-publish editorial transitions a role grants (`draft`,
  `submit_for_review`, `restore`, `archive`) and unpublishing are allowed when
  they sit at or below that ceiling. `hook_entity_field_access` does not
  enforce the publish gate on `edit`. `hook_entity_presave` keeps a `status=0`
  backstop for unvalidated saves (custom code, Drush). A human publisher
  publishes.
- **Scheduled publishing (#3627557).** With Scheduler Content Moderation
  Integration (SCMI) installed, `mcp_sentinel.scheduled_publish_gate`
  (`McpScheduledPublishGate`) replaces SCMI's three permission checks with
  wrappers that call SCMI's originals for every request it does not take over:
  - `McpScheduledTransitionAccess` replaces the `SchedulerModerationTransitionAccess`
    constraint on `publish_state` / `unpublish_state`
    (`hook_entity_base_field_info_alter`).
  - `_mcp_sentinel_scheduled_states_values()` replaces the fields'
    allowed-values function.
  - `mcp_sentinel_entity_access()` calls
    `scheduler_content_moderation_integration_entity_access()`, which is
    unregistered by `#[RemoveHook]` on `McpScheduledPublishHooks`.

  The gate takes over a governed request whose profile returns `TRUE` from
  `allowsScheduledPublishForEntityType()`: the scheduled state must be a
  workflow transition from the state it is scheduled from and at or below the
  strictest of `getModerationCeilings()`; the role's transition permissions are not read.
  The entity-level `McpScheduledPublish` constraint refuses a governed
  scheduled change the profile does not allow (off, or over the ceiling), and
  `hook_entity_presave` aborts the same change on unvalidated saves. Allowed
  changes are audited as `scheduled_transition`. Immediate publishing stays
  with `McpDenyPublish`.

## Drush commands

| Command | Purpose |
|---------|---------|
| `mcp-sentinel:status` | Source-contract readiness plus policy, audit, lock, and config-guard state. Exits non-zero whenever the connector-facing source contract is not ready; a ready contract does not claim healthy posture, effective policy, or durable evidence. |
| `mcp-sentinel:verify [--live] [--content-target=UUID] [--json]` | Secure-install evidence document. Posture always; hostile-input probes with `--live`. Never persists. Skipped checks fail the run. |
| `mcp-sentinel:role-audit` | Non-zero exit when a governed role holds a permission its profile forbids, or is an admin role. The deploy-time gate — run it after `config:import`. |
| `mcp-sentinel:sql-query <sql> [--profile=ID]` | The only raw-SQL path this module can see. A local invocation has no bearer and is refused unless the resolved profile sets `allow_raw_sql` and `McpRawSqlGuard` accepts the statement. A sealed job principal is still checked. Every attempt is written to the audit chain with its statement text. Exists because `drush sql:query` caps its bootstrap below module-command discovery and therefore cannot be governed by any Drupal module. |
| `mcp-sentinel:denied-access-summary [--window-seconds=300] [--top=8] [--json]` | Read-only grouping of `denied_access` rows by host, client, Origin, IP, and reason. `--window-seconds` is 1..604800; `--top` is 1..32. Count is the un-capped match total; a scan past 2000 rows reports `truncated`. The run is audited and the summary is not printed if that write fails. No tokens or bodies. A `denied*` anomaly pattern would also count `denied_access_summary` rows; the shipped storm rule matches `denied_access` exactly. |
| `mcp-sentinel:setup` | Register the MCP tools (incl. the config tools) with `mcp_server`. OAuth is required unless `--allow-unauthenticated-development` is passed. `--require-oauth` is accepted and does nothing; it is kept so scripts written for earlier releases still run. |
| `mcp-sentinel:agent-provision <tier> --env=<env>` | Idempotently provision a tier's role, dedicated agent account, and OAuth consumer (deterministic `client_id` = `<tier>-<env>`). Secrets stay a human action. |
| `mcp-sentinel:break-glass <uid>` | Raise an always-gated approval request to grant the time-boxed `mcp_admin` role (auto-revoked at `break_glass_ttl_seconds`). |

## Services

The base module exposes these services (`mcp_sentinel.services.yml`). They are
the supported PHP entry points for other modules:

| Service ID | Class | Use |
|------------|-------|-----|
| `mcp_sentinel.policy_resolver` | `McpPolicyResolver` | `isGoverned()` and `resolve(?AccountInterface)` → the active `McpPolicyProfile` (or a request-time composition when `compose_policy_profiles` is on), or `NULL` |
| `mcp_sentinel.access_checker` | `McpAccessChecker` | entity/create access decisions, JSON:API filter access, `isClientIpAllowed()`, `checkConfigAccess()`, `checkBundleFloor()` (attested portable-policy deny, d.o #3617702) |
| `mcp_sentinel.policy_bundle_registry` | `McpPolicyBundleRegistry` | mint / verify / activate / simulate / revoke / rollback / emergency deny for portable policy bundles. Live access consults `simulate()` through `McpAccessChecker` |
| `mcp_sentinel.audit_logger` | `McpAuditLogger` | MCP policy in front of the shared chain: read-suppression, change diffs (`computeChangeDiff()` / `computeConfigDiff()`), redaction and DLP. Chain mechanics live in `audit_chain.logger`; write there directly if you want tamper-evident audit for something other than MCP traffic |
| `mcp_sentinel.event_dispatcher` | `McpEventDispatcher` | `dispatch($eventName, $entity)` — entity names only (`mcp.entity.presave`, `mcp.entity.delete`); unknown or `mcp.anomaly.alert` names are a refused audited no-op |
| `mcp_sentinel.webhook_queue_manager` | `McpWebhookQueueManager` | enqueue/prune/requeue/replay webhook deliveries |
| `mcp_sentinel.oauth_context` | `McpOauthContext` | detect the OAuth agent channel (token + agent scope) or a verified sealed token (`mcs1.` prefix) |
| `mcp_sentinel.admin_status` | `McpAdminStatus` | admin status strip: MCP on/off, designated clients, readiness, last whoami |
| `mcp_sentinel.whoami_recorder` | `McpWhoamiRecorder` | last `/drupal-mcp/readiness`, context, or governance-status signal (no secrets) |
| `mcp_sentinel.sealed_token_manager` | `McpSealedTokenManager` | mint / verify / revoke short-lived client-bound sealed tokens; secret is copy-once. Admin reveal is a CSRF-protected POST (`mcp_sentinel.sealed_token_reveal_post`); GET never echoes the secret. A successful POST always writes `sealed_token_reveal` via `logAlways()` (never the bearer), including when `audit_enabled` is off. A POST with a missing or invalid CSRF token is 403, reveals nothing, and writes `sealed_token_reveal_denied` (`reason` `csrf_invalid`, route, acting uid — never the bearer or the CSRF token). Mint and revoke still use `log()`. `verify()` denials write `denied_access` (`tool: sealed_token`) with a reason from `McpSealedTokenDenyReason`. Repeat denials of the same reason and principal share one row per `sealed_token_deny_audit_window` seconds (default 60). The row keeps the site and path of the first denial in the window. Suppressed repeats increment a per-minute `key_value` counter (collection `mcp_sentinel.sealed_token_deny_volume`) and are counted by a `denied_access` storm rule. A throwing fallback logger cannot escape `record()` or drop that count. A failed audit write still denies. The bearer is never stored. |
| `mcp_sentinel.deny_explainer` | `McpDenyExplainer` | names the policy rule on a deny and whether widening is appropriate (never auto-widens). `refuse()` is the only caller-facing deny helper: it writes the explainer to the operator log and a `denied_access` row, returns `CALLER_MESSAGE`, and stamps `principal_key` / `human_key` `unverified` when the holder is missing or has no sealed context (or when `fromClaims()` throws; that case also sets `principal_unverified` and `claimed_*` for unverified claim values). Extra metadata may be passed for a content `classification` label. Never records a token or bearer. `callerMessage()` is deprecated in 3.6.2 and removed in 4.0.0; use `refuse()` or `McpDenyExplainer::CALLER_MESSAGE` |
| `mcp_sentinel.principal_context_dispatcher` | `McpPrincipalContextDispatcher` | seals and admits a verified principal. A NULL service on the JSON:API / GraphQL / `/drupal-mcp/context` admit paths is audited as `missing_dispatcher` (not `missing_principal`). Caller-facing copy stays `MCP access is denied.` `stampPrincipalFields()` / `denialAuditMetadata()` write verified `iss` / `sub` / `azp` / `tenant` / `jti` / `granted_scopes` or `claimed_*` names when unverified, plus `principal_source` and `required_scopes` when known. Governed-tool `admit()` pins Paladin `iss` when `$settings['mcp_sentinel.paladin.issuer']` is non-empty |
| `mcp_sentinel.install_verifier` | `McpInstallVerifier` | `verify($live, $contentTarget, $bundle)` → `McpInstallVerificationResult`. Never persists. |
| `mcp_sentinel.governance_readiness` | `McpGovernanceReadiness` | `contractStatus()` proves local MCP server / tool-bridge / OAuth / tool-registration wiring for `/readiness`, settings, and the Status report. `evaluate()` is the per-request Paladin (or role-fallback) gate used by Tool/context/JSON:API/GraphQL: enabled, audit wiring, designated Paladin client, exact required scope, active profile. Sealed and hatch tokens are not Paladin and stay denied. It does not require the installation contract (DEV-966). Ordinary Drupal traffic can be not-applicable. When the Status report WARNING `not_governing` names the same gap as this contract ERROR (`agent_scopes_missing` or `active_profile_missing`), both severities share one ERROR row |
| `mcp_sentinel.dlp` | `McpDlp` | value-pattern redaction engine (email/phone/SSN/CC/custom); optional per-pattern classification tightens egress (d.o #3617061). JSON:API/REST/context/drush bodies are named residuals |
| `mcp_sentinel.rate_limiter` | `McpRateLimiter` | flood-backed per-profile rate limiting |
| `mcp_sentinel.exfiltration_guard` | `McpExfiltrationGuard` | result-count / response-size caps |
| `mcp_sentinel.scheduled_publish_gate` | `McpScheduledPublishGate` | governed scheduled publishing with Scheduler Content Moderation Integration: `takesOver($entityTypeId, ?$account)`, `scheduledChanges($entity, $original)`, `refusals($entity, $profile, $changes)`, `entityAccess()` (#3627557) |
| `mcp_sentinel.raw_sql_guard` | `McpRawSqlGuard` | `check($sql, $profile, $surface = Drush)` → refusal reasons (`[]` = permitted). Resolves `denied_entity_types`, `redacted_fields` and classification ceilings down to physical tables and columns via the entity table mapping; fail-closed on anything it cannot resolve |
| `mcp_sentinel.classification` | `McpClassificationResolver` | classification labels and egress ceilings (#3616540 part 2): `labels()`, `labelForEntity()` / `labelForField()`, `currentSurface()`, `effectiveCeiling($profile, $surface)` (min of profile and declared), `exceeds($label, $ceiling)`, `denies()`, bounded `evidence()`, `refusalResponse()` |
| `mcp_sentinel.site_schema_builder` | `McpSiteSchemaBuilder` | `build($describes)` → content types (label, description, fields), vocabularies (label, description, term_count), and media types. Shared by `/drupal-mcp/context` and `McpSiteContextTool`; the caller supplies the per-surface bundle filter |
| `mcp_sentinel.anomaly_detector` | `McpAnomalyDetector` | evaluate anomaly rules over the audit stream |
| `mcp_sentinel.anomaly_evidence` | `McpAnomalyEvidence` | bounded site/host/source/reason/tenant evidence for every anomaly alert and for `mcp-sentinel:denied-access-summary`. Never copies tokens, Authorization headers, or bodies |
| `mcp_sentinel.anomaly_alert_dispatcher` | `McpAlertDispatcher` | dispatch log/email/webhook alerts for fired rules; email body is the triage document from `McpAnomalyEvidence`. Enrichment failure still sends the headline. |

### `mcp.anomaly.alert` webhook payload

Enqueued when `anomaly_alert_webhook` is on and a rule fires. Endpoints
whose event filter includes `mcp.anomaly.alert` (or is empty) receive it.

| Key | Type | Meaning |
|-----|------|---------|
| `rule_id` | string | Rule machine id |
| `rule_label` | string | Rule label from admin config |
| `count` | int | Matching operations in the window |
| `threshold` | int | Configured threshold |
| `window_seconds` | int | Lookback window |
| `signal` | string | `count`, `off_hours`, or `bulk_read` |
| `actor` | int[] | Actor uids from the detector, when present |
| `target_scope` | string[] | Entity types from the detector, when present |
| `rule_version` | string | Rule hash |
| `outcome` | string | `fired` |
| `site` | string | `system.site` name, or `(none)` |
| `host` | string | Sending process host URL, or `(none)` |
| `environment` | string | `$settings['mcp_sentinel.environment']`, or `(unset)` |
| `sources` | object[] | Top sources: `client`, `mcp_client` (self-reported), `principal`, `origin`, `host`, `ip`, `count` |
| `reasons` | object | Reason code → count |
| `tenants` | object | Tenant → count |
| `timestamp` | int | Unix time at enqueue |
| `delivery_id` | string | Delivery log row id, frozen into the body at enqueue |

Tokens, Authorization headers, and request bodies are never included.
Client IPs, principal identifiers, Origin, and Host are personal data.
| `mcp_sentinel.content_lock` | `McpContentLock` | acquire/release/check short-lived content locks; when contrib Content Lock is installed, `conflictsForActor()` / `isLocked()` also honour a human's entity-form lock |
| `mcp_sentinel.metrics` | `McpMetrics` | governance-dashboard data; reads existing stores only, every audit/webhook query window-bounded |
| `mcp_sentinel.role_assertions` | `McpRoleAssertions` | `violations()` → governed roles holding forbidden permissions, resolving *effective* permissions (role ∪ `authenticated`) and treating `is_admin` as its own violation; `isAdminRole()` backs the forms' refusal to govern one |
| `mcp_sentinel.urgent_conditions` | `McpUrgentConditions` | `evaluate()` → critical/warning/info conditions + operator broadcast for the dashboard banner (pure read) |
| `mcp_sentinel.chart_renderer` | `McpChartRenderer` | `render($type, $series, $options)` → a `drupal/charts` element when a Charts library plugin is available, else an inline-SVG fallback (empty-state on empty series) |

### Caller-facing deny HTTP status

Caller bodies are always `MCP access is denied.` The HTTP status is a
deliberate disclosure of the deny class, not the rule id:

| Status | Deny class |
|--------|------------|
| `403` | Policy, principal, IP, classification, or auth deny |
| `503` | Source-governance contract not ready |
| `429` | Rate limit or read/page budget |
| `413` | Response-size cap |
| `400` | Requested `page[limit]` above the result cap |

Save, media-create, and workflow-transition exceptions are logged for the
operator and replaced with the same generic body. GraphQL `Error` objects
do not attach `previous`. `/drupal-mcp/readiness` remains a diagnostic
document and may name the contract reason.

### `McpReadBudgetResolver` — finite-by-default read budgets

`mcp_sentinel.read_budgets` resolves the effective budgets for a profile
(#3616540): a profile value of `0` clamps to
`mcp_sentinel.settings:read_budget_defaults` unless
`require_finite_read_budgets` is explicitly disabled (the non-production
override, surfaced as a status-report warning).

```php
$budgets = \Drupal::service('mcp_sentinel.read_budgets');
$cap = $budgets->effectiveResultCap($profile);        // int, 0 only under override
$bytes = $budgets->effectiveResponseSizeCap($profile); // int
[$requests, $window] = $budgets->effectiveRateLimit($profile);
[$pages, $pageWindow] = $budgets->pageBudget();
```

`McpExfiltrationGuard` and `McpRateLimiter` consume the resolver internally,
so Tool, JSON:API, GraphQL, and governed drush SQL channels share one budget
resolution.

### `McpClassificationResolver` — classification labels & egress ceilings

`mcp_sentinel.classification` answers "may data labelled X leave through
(profile, surface)?" (#3616540 part 2). Labels come from
`mcp_sentinel.settings:classification_labels` (ordered) and
`classification_map` (entity type / bundle / field rows); ceilings from the
profile's `egress_ceilings`. The current surface is the request's: Tool call
sites stamp `McpClassificationResolver::REQUEST_ATTRIBUTE_SURFACE`, the
context route and the JSON:API/GraphQL paths are recognized, and the governed
drush command calls `setSurface(McpGovernedSurface::Drush)`.

```php
$classification = \Drupal::service('mcp_sentinel.classification');
$surface = $classification->currentSurface();                    // ?McpGovernedSurface
$ceiling = $classification->effectiveCeiling($profile, $surface); // ?string, NULL = none
if ($classification->exceeds($classification->labelForEntity($entity), $ceiling)) {
  $classification->evidence($profile, $surface, $entity->getEntityTypeId(), $entity->bundle(), '', $label, $ceiling);
  return $classification->refusalResponse();                     // 403, generic caller deny; rule on the audit row
}
```

`refusalResponse()` writes `denied_access` through `refuse()` even when
`audit_enabled` is off. That row carries the rule, the explainer, and
the principal. A companion `classification_egress_denied` evidence row
is also written (via `evidence()`, which honours `audit_enabled`) on
every classification deny surface: the access hook (entity access,
JSON:API filter access, and field access), the JSON:API request seam,
the response seam, and `/drupal-mcp/context`. The evidence row's fields
are `reason`, `surface`, `profile`, `entity_type`, `bundle`, `field`,
`classification`, `ceiling`, `declared_ceiling`, `declared_destination`,
and `origin`. It does not carry the rule, the explainer, or the
principal; the `denied_access` row does.

Deny-more rules: no ceiling → nothing exceeds; a label outside the vocabulary
is the highest label as data and the lowest as a ceiling; an unknown surface
takes the profile's strictest ceiling; a northbound `X-MCP-Declared-Ceiling`
can only lower the effective ceiling. Ceiling-dependent access results must
carry `McpClassificationResolver::CACHE_CONTEXTS` (`route` and the
declared-ceiling header).

### `McpMetrics` — governance-dashboard data

`mcp_sentinel.metrics` is the single read-only source of dashboard data. It
aggregates from existing stores only — `audit_chain_log` (channel `mcp_sentinel`),
`mcp_sentinel_webhook_delivery`, approval entities (NULL-safe when the
submodule is absent), anomaly `@state`, and config. Every audit/webhook query is
**window-bounded** via the indexed `timestamp`/`created` columns and uses the
parameterized DB API; the `$window` argument is validated against a fixed
allowlist (`24h`/`7d`/`30d`, mapped to seconds) and defaults to `24h` for any
other value, so a caller can never inject an arbitrary bound. Each method is
defensive (a failing metric logs and returns a safe zero/empty value) and
results are statically cached per request.

Methods: `statusSummary()`, `auditCounts($window)`, `auditTimeSeries($window)`,
`allowedVsDenied($window)`, `operationMix($window)`, `topAgents($window, $limit = 5)`,
`deniedReasons($window)`, `webhookHealth($window)`, `approvalSummary()`,
`anomalySummary($window)`, `chainIntegrity()` (reads the stored last-verify
result from `@state`; never re-runs `verifyChain()` on the hot path), and
`activeControls()`.

### `McpUrgentConditions` — dashboard banner conditions

`mcp_sentinel.urgent_conditions` is a pure read-only evaluator. `evaluate()`
returns a list of `['severity', 'key', 'message', 'url']` entries for the
governance dashboard banner:

- `chain_broken` (critical) — the stored last-verify result in `@state`
  (`mcp_sentinel.last_verify`) failed, and it is not the documented
  unsigned prefix. A missing `unsigned_prefix` flag stays this condition.
- `unsigned_prefix` (warning) — verification failed because every unsigned
  row is a leading prefix followed by a signed row (`reason` is
  `written_unkeyed` and `unsigned_prefix` is strictly true). Those rows
  stay in the log. Whole-history verification stays unsuccessful, and the
  posture stays not clear. This warning is dashboard-only.
- `encryption_unresolvable` (critical) — an `audit_encryption_profile` is set
  but its EncryptionProfile or its Key cannot be resolved.
- `master_switch_off` (warning) — governance is OFF yet an agent audit row was
  written within the last 24 hours.
- `endpoint_key_unresolvable` (critical) — an enabled webhook endpoint
  declares a `secret_key` whose Key entity is missing or resolves to an
  empty value. An empty `secret_key` is unsigned by design and is not
  this condition.
- `operator_broadcast` (config severity) — the `dashboard_broadcast` message is
  non-empty.

`severity` is one of `info`/`warning`/`critical`; `url` is an internal path to
the relevant settings/audit route (or NULL). It performs no writes.

### `McpChartRenderer` — dashboard charts (optional drupal/charts upgrade)

`mcp_sentinel.chart_renderer` turns a metric series into a render array via
`render(string $type, array $series, array $options = [])` (`$type` is
`bar`/`line`/`donut`/`pie`; `$options` accepts `title` and `drill_url`). It
isolates the optional `drupal/charts` contrib dependency to a single place:
when Charts is enabled and a library plugin is available it returns a
`#type => 'chart'` element; otherwise it returns a self-contained
inline-SVG/CSS fallback (no JavaScript), including when Charts is enabled
without a library.
An empty series returns an empty-state ("No data") build. `drupal/charts` is a
composer `suggest` only — it is never a hard requirement or an info.yml
dependency.

### `McpDashboardController` — governance dashboard

`McpDashboardController::dashboard(Request $request)` serves the governance
dashboard at route `mcp_sentinel.dashboard` (`GET /admin/reports/mcp-sentinel`,
permission *View MCP Sentinel audit log*). It is read-only: it assembles a
themed render array (`#theme => 'mcp_sentinel_dashboard'`) from the three data
services — the urgent banner (`McpUrgentConditions`), the posture hero, status
tiles, chain-integrity card, top-agents / denied-by-policy panels,
quick-actions, and active-controls strip (`McpMetrics`). The `?window=` query
parameter is validated to `24h`/`7d`/`30d` (default `24h`). Each widget is
built behind its own try/catch so a single failing metric degrades to an
empty/"—" widget (logged to `mcp_sentinel`) rather than fataling the page. The
six charts are produced via `McpChartRenderer`, and chart/tile click-to-drill
links target the filtered audit (and webhook) logs.

`McpDashboardController::verify()` backs the route `mcp_sentinel.verify_chain`
(`GET /admin/reports/mcp-sentinel/verify`, permission *Administer MCP Sentinel
settings*, **CSRF-protected** via `_csrf_token: TRUE`). It re-runs
`McpAuditLogger::verifyChain()`, writes the outcome to `@state`
`mcp_sentinel.last_verify` in the SAME shape the `drush
mcp-sentinel:audit-verify` command writes (`ok`, `broken_at`, `rows`, `time`,
`reason`, `unsigned_prefix`), then redirects to the dashboard with a status
message. `unsigned_prefix` is stored true only when `ok` is false, the
flag on the verdict is strictly true, and `reason` is `written_unkeyed`.

When the audit listing moved to `/admin/reports/mcp-sentinel/audit`, the route
name `mcp_sentinel.audit_log` and the `mcp_sentinel.audit_export` route were
left unchanged, so existing deep links and the filter form's reset link follow
the new path automatically.

### Optional audit evidence projection

An application can replace `mcp_sentinel.audit_evidence_policy` with an
implementation of `McpAuditEvidencePolicyInterface`. Select a projection
from verified server context or the resource supplied by a governance gate.
Use exact server facts for selection. Request parameters and client labels
are evidence input and confer no authority.

A `McpAuditEvidenceProjectionInterface` supplies the complete allowed
metadata after Sentinel adds its normal audit fields. Use an immutable
projection that carries policy only. The selected evidence is reduced before
any rollback callback captures it. The append and related operator notices
use the original timestamp without caller-supplied request details. Resolver
or projection errors yield empty application metadata.

The default policy returns NULL and uses standard audit attribution. The
policy changes evidence only. Existing authorization rules, callers and
historical rows retain their contracts.

### Resolving governance in your own code

```php
$resolver = \Drupal::service('mcp_sentinel.policy_resolver');
if ($resolver->isGoverned()) {
  $profile = $resolver->resolve();
  if ($profile !== NULL && !$profile->allowsWrite()) {
    // The current governed agent is denied write.
  }
}
```

`resolve()` returns `NULL` for ungoverned (e.g. cookie-session admin) requests —
always treat `NULL` as "not governed, do nothing", never as "deny".

## Hooks implemented by the module

For reference, MCP Sentinel governs the request stack through these core hooks
(in `mcp_sentinel.module`): `hook_entity_presave`, `hook_entity_delete`,
`hook_entity_access`, `hook_entity_create_access`, `hook_entity_field_access`
(redaction), `hook_entity_base_field_info_alter` (scheduled publishing),
`hook_jsonapi_entity_filter_access`, `hook_jsonapi_entity_field_filter_access`
(filter and sort paths), `hook_cron` (prune + anomaly), `hook_mail` (anomaly
email), `hook_help`, `hook_theme` (the dashboard and urgent-banner templates),
and `hook_page_top` (the site-wide critical urgent banner).
The `mcp_sentinel_graphql` submodule adds a
`graphql_compose_field_results_alter` hook for GraphQL redaction, DLP
(classification-aware, tighten-only), and result caps.

## Dashboard-support routes

Two helper routes back the dashboard UI (neither is a public API surface, but
both are listed here for completeness):

- `mcp_sentinel.banner_dismiss` (`/admin/reports/mcp-sentinel/banner-dismiss`,
  permission *View MCP Sentinel audit log*, CSRF-protected) — records a per-user
  dismissal of the site-wide critical banner (`McpBannerController::dismiss()`,
  private tempstore). The banner reappears while the condition still holds.
- `mcp_sentinel.webhook_prune` (`/admin/reports/mcp-sentinel/webhooks/prune`,
  permission *Administer MCP Sentinel settings*, CSRF-protected) — the inline
  prune action on the webhook delivery log
  (`McpWebhookDeliveryController::prune()`), equivalent to
  `drush mcp-sentinel:webhook-prune`.

## Translation inventory (JSON:API)

Governed draft translation lives on `/jsonapi/{type}/{bundle}/{uuid}/mcp-draft`
and is documented in `docs/draft-continuation.md`. Per-language pending
drafts add these inventory fields (#3626610, #3626879, #3626919):

- `GET .../mcp-translations` `meta.working.translations[]` includes
  `working_vid` (that language's latest translation-affected revision),
  `pending`, and `affected`. Title, status, and moderation come from
  `working_vid`, not from the tip revision.
- `meta.pending` / `meta.multi_pending` and `meta.notices[]` with code
  `multi_pending_publish` warn that publishing one pending language in the
  Drupal UI drops the others. The same listing appears on the status report.

## Verified bearer claims and OAuth admission

An authentication provider may set `mcp_sentinel.token_claims` only after its
issuer, audience, subject, binding and scope checks succeed. Supply verified
`iss`, `sub`, `azp`, `client_id`, `tenant`, optional nested `act`, and the issuer's
space-separated `scope` or string-list `scopes`. Never decode an unverified JWT
or accept caller arguments as that source. No tenant default is permitted.

On a Simple OAuth request, `McpOauthClaimsSubscriber` re-checks the bearer
with simple_oauth's resource server and, only after that check succeeds,
copies a whitelist from that same JWT. The attribute is set only when the
payload already contains `iss`, a `sub` that is not the authenticated Drupal
user id, `azp` or top-level `act.sub`, and a non-empty `tenant`. The Drupal
user id is never copied into `sub`. A rejected bearer is not parsed. A
payload that fails those checks is left unstamped, because the presence of
`mcp_sentinel.token_claims` suppresses the Simple OAuth client and scope
fallback even when the value is malformed. This module does not configure
an issuer, JWKS, or audience of its own. Sealed tokens stay on
`mcp_sentinel.sealed_token`. An attribute another provider already set is
left unchanged.

The OAuth context snapshots the main request's grant on first use. Client
identity resolves from `client_id`, then `client`, then `azp`; it must still be
explicitly designated in `agent_oauth_clients`. Tool scopes are exact names:
`mcp_read`, `mcp_write`, `mcp_config_read` and `mcp_config`. A scope does not
implicitly grant a different scope. Malformed claims do not fall back to a
sealed token or Simple OAuth account. Subrequests cannot replace the grant.
The principal dispatcher separately requires a valid principal and tenant.

This transports authority; resource handlers must still enforce tenant
ownership. It does not establish resource isolation by itself.
