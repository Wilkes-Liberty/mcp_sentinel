# Changelog

All notable changes to MCP Sentinel are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres
to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [3.12.1] - 2026-12-31

### Added
- Queued webhook bodies now include a string delivery_id. The HMAC signatures cover that field, retries of one delivery send the same bytes, and a body queued before the field existed still sends.

### Changed
- The admin status strip and urgent banner now have their own asset libraries
  (`mcp_sentinel/status_strip`, `mcp_sentinel/banner`). Strip rules live in
  `css/status-strip.css` and banner rules in `css/banner.css`; they were
  removed from `admin.css` and `dashboard.css`. Settings and sealed tokens
  use the same two-column readiness cell and next-step spacing as the
  dashboard. A site-wide critical banner no longer loads dashboard layout
  CSS or the charts stylesheet. Rebuild caches (`drush cr`); no `updatedb`.

### Security
- Governed JSON:API and GraphQL requests no longer use the dynamic page cache.
  Before, a cached response was returned before the request gates ran, so a
  repeated read did not count against the request or page budget and was not
  checked against the profile's IP allowlist. Repeated governed reads now consume
  budget and are built each time. Ungoverned requests are still cached. Rebuild
  caches (`drush cr`); no `updatedb`.

### Tests
- The settings-form kernel tests share one kernel test base for the form fixture and defaultValues(); each class keeps only its assertions.
- PHPUnit 9.6 docblock twins (`@group`, `@coversDefaultClass`, `@covers`, `@dataProvider`, `@runTestsInSeparateProcesses`) are gone wherever the matching PHPUnit 11 attributes already existed. Drupal 11.4 discovers tests from `#[Group]`. Product behavior is unchanged.

## [3.12.0] - 2026-12-30

### Added
- Policy profiles gain `allow_graphql_queries` (#3650476). While it is off, a
  governed agent is refused every GraphQL operation: queries, subscriptions,
  introspection, the schema tool, and mutations, because a mutation returns a
  selection set. The GraphQL route answers with one 403 before the document is
  parsed. New profiles start with it off, and a profile without the key is
  refused. Run `drush updatedb`: update 10041 turns it on for existing profiles
  that have `allow_read` or `allow_graphql_mutations`, so current sites keep
  working. **If you import configuration after `updatedb`, export the profiles
  and commit the new key first.** A sync directory without the key turns GraphQL
  off for governed agents, with no error. See `docs/UPGRADE.md`. Code that
  implements `McpPolicyProfileInterface` must add `allowsGraphqlQueries()`.

### Fixed
- A governed JSON:API request for an entity type the policy profile excludes is
  now refused with a 403 before the query runs, and writes one `denied_access`
  row (#3650477). Before, a collection request returned 200 with an empty list
  and wrote one row for each stored entity, so a single call could trip the
  `denied_access_storm` rule. The check reads `allowed_entity_types` and
  `denied_entity_types` and covers the collection, individual, related,
  relationship and file upload routes. A client that treated the empty list as a
  normal answer now gets an error. Ungoverned requests are unchanged. Rebuild
  caches (`drush cr`); no `updatedb`.
- A governed JSON:API write that is refused while the entity is saved or deleted
  no longer answers 500 (#3650506). A delete of content locked by someone else
  returns 409 with the lock message. A lock or version conflict found during a
  save returns 422, the status validation already uses. A write refused because
  its evidence cannot be recorded returns 403 with "MCP access is denied.". The
  audit rows are unchanged, and nothing is saved or deleted. Rebuild caches
  (`drush cr`); no `updatedb`.

### Security
- JSON:API `filter` and `sort` paths now follow the read policy of the governed
  profile. A path is refused with a 403 when it uses a redacted field, or
  reaches an entity type that is denied, missing from the allowlist, above the
  JSON:API classification ceiling, or closed by `allow_read` or the policy
  bundle.

  Clients that filter or sort through a relationship to an excluded type, such
  as `filter[uid.name]` or `sort=field_tags.name`, now get an error. This
  includes `filter[field_tags.id]`, which matches the UUID of the target. Match
  the reference itself with `field_tags.meta.drupal_internal__target_id`
  instead. When any bundle or field of the requested type is above the ceiling,
  every filter on that type is refused, as documented. A sort by the bundle's
  own fields still works. Ungoverned requests are unchanged. Rebuild caches
  (`drush cr`); no `updatedb`.

  A new, enabled or changed policy profile now applies to cached responses at
  once. Access results carry the list cache tag of the policy profile entity type
  and the tag of the module settings, also when no profile applied at the time.
  The GraphQL field hook adds the same tags. Ungoverned requests are unchanged.
  Rebuild caches (`drush cr`); no `updatedb`.

  Access-checked entity queries apply the tenant boundary. Page sizes, the next
  link, counts, filters and sorts in JSON:API cover only content the tenant of
  the token can read. A referenced entity of another tenant reads as if it had no
  values. The dynamic page cache no longer stores or answers requests that carry
  a tenant. Cron and other work that runs after a response no longer carry the
  principal and tenant of the request that started them. Content without an
  owner, and requests without a tenant, are unchanged. Rebuild caches (`drush
  cr`); no `updatedb`.

## [3.11.0] - 2026-12-29

### Added
- Policy profiles can be combined when a governed token holds several matching
  roles (`compose_policy_profiles`, off by default). Allow flags are the union;
  explicit denials, denylists, and the lowest positive caps still win
  (#3649318).

### Changed
- Dropped the stale CI ignore for `PKSA-p9gd-j6gr-6f9t` (`mcp/sdk`).
  `drupal/mcp_server` 2.0.0-beta10 requires `mcp/sdk` ^0.10, which is
  outside the affected range. README and INSTALL now say
  `composer require drupal/graphql_compose` installs graphql-php 14.x,
  and that Composer 2.10+ refuses that require unless the site adds its
  own audited `policy.advisories.ignore-id` (DEV-1225).
- Removed duplicate checks from GitHub Actions. Drupal.org runs the shared Drupal checks.
- Content entity types use PHP attributes instead of annotations. Access and product behavior are unchanged.
- Omit `version` on the four asset libraries so Drupal.org packaging
  injects the release version. A hardcoded `3.x` shared one cache key
  across every 3.x tag. Drop the unused PHP 8.2 / Drupal 10.6 autoload
  fixture and reword leftover floor comments to name core.

### Fixed
- Webhook enqueue now cuts `endpoint_id` at 64 characters of valid UTF-8
  (`boundText()`), matching the refusal-audit path. A byte `substr` at the
  remaining sites could split a multibyte machine id and store invalid UTF-8
  in the delivery row and the oversized-key refuse audit (DEV-1214).
- Commit database work explicitly and isolate functional tests on Drupal 11.5.
- Duplicating a policy profile no longer throws a TypeError (#3650044). Installing without Media no longer logs an error for the `view media` permission (#3650045). The audit retention setting and `mcp-sentinel:audit-purge` now say that Audit Chain keeps expired entries (#3650043). The quick start on the settings form now lists the required packages and the setup steps in working order (#3650042).
- CI installs `drupal/core` in place of `drupal/core-recommended`, which pins
  `masterminds/html5` to a version Composer blocks over security advisories.
  Advisory blocking stays on. The module is unchanged.
- Governed Paladin tool, JSON:API, and GraphQL calls that policy permits are admitted even when the MCP server installation contract is incomplete or the development role fallback is on (DEV-966, unblocks hosted MCP DEV-1388). Denied calls still deny: an unknown tool name, insufficient exact scope, an untabled privileged family, a non-designated consumer, a sealed or hatch token (including when mcp_server_oauth is missing), role fallback that cannot fill a Paladin token's missing scope, and a failed governed-read audit write. `/readiness` still reports the installation contract.

### Security
- The hidden `mcp_sentinel_test` module no longer admits a test principal merely because it is enabled. Claims and claimless-seal deferral require a PHPUnit run or `DRUPAL_TEST_IN_CHILD_SITE` (DEV-1042). Enabling the module outside a test run is a status-report ERROR. Uninstall with `drush pmu mcp_sentinel_test`. Rebuild caches (`drush cr`); no `updatedb`.
- Suppressed sealed-token denials now count toward a `denied_access` storm rule (DEV-1044). Repeats still share one audit_chain row per window; the suppressed volume is an atomic per-minute `key_value` counter (`n = n + 1`) so 20 denials in 300 s fire the shipped Denied access storm alert without invalidating site state. A throwing fallback logger cannot escape the auditor or drop the count. A failed audit write still denies. Rebuild caches (`drush cr`); no `updatedb`.
- Multi-role tokens on sites with compose_policy_profiles enabled previously
  received the looser egress ceiling and now receive the stricter one (tokens
  may lose access to data above their strictest role's ceiling). An unknown
  ceiling is stricter than every known label. An empty classification
  vocabulary is treated as the default labels (DEV-2433, #459).
- With `compose_policy_profiles` on, the workflow transition tool, the scheduled
  publish gate and the composite-redirect draft state now apply every matching
  profile's moderation ceiling. The strictest one in the entity's workflow wins.
  Before, they used only the ceiling of the highest-weight profile that set one.
  `McpPolicyProfileInterface` gains `getModerationCeilings()`. Rebuild caches
  (`drush cr`); no `updatedb`.

### Docs
- Document `mcp-sentinel:agent-reconcile` (alias `msar`) and
  `mcp_sentinel.settings:agent_provision_tiers` in the main README and INSTALL
  so operators following the install path can heal wiped principals after a
  database refresh.

### Documentation
- Installation steps now list every package with its stability flag, provision the agent before registering tools, and drop the obsolete `mcp/sdk` patch. The audit retention text now says that expired entries are kept, not deleted.

### Tests
- The IP-allowlist write-tool gate cases share one trait instead of four copies. Sealed-token denial-audit tests use `McpSettableClock::setNow()`; the one-field clock class is gone.

## [3.10.3] - 2026-12-22

### Changed
- Content entity types use PHP attributes instead of annotations. Access and product behavior are unchanged.

## [3.10.2] - 2026-12-22

### Removed
- Code that only ran on Drupal 10.6: `mcp_sentinel_module_implements_alter()`
  (SCMI's entity access hook is removed by `#[RemoveHook]` on every supported
  core), and the `method_exists()` fallbacks for `getOriginal()`,
  `setOriginal()` and `loadRevisionUnchanged()`.
- Integer fetch modes. Queries use `FetchAs::Associative`; passing
  `\PDO::FETCH_ASSOC` is deprecated since Drupal 11.2 and removed in 12.
- `changelog.d` from release packages.

### Fixed
- The status report and update checks no longer use the `REQUIREMENT_*`
  constants, which Drupal 12 removes (#3648692). MCP Sentinel and MCP Sentinel
  Approval now implement `hook_runtime_requirements()` and
  `hook_update_requirements()` with `RequirementSeverity`, and the
  Spoofchecker install check is an `Install\Requirements` class. The rows and
  their severities are unchanged.
- The kernel suite loads on Drupal 12: tests override
  `getConfigSchemaExclusions()` instead of redeclaring the now-typed
  `$configSchemaCheckerExclusions`, no longer install the removed `sequences`
  table, and every kernel test class runs in a separate process.

## [3.10.1] - 2026-12-22

### Changed
- Requires PHP 8.3 or later, matching the Drupal 11.4 requirement.

## [3.10.0] - 2026-12-21

### Changed
- Requires Drupal 11.4 or later. Drupal 10.6 and 11.3 reached end of life upstream on 2026-12-11; earlier releases of this module remain available for sites still on them.
- The packaged tarball now omits nested `modules/*/tests/` trees, not
  only the root `/tests` directory, so Drupal.org `git archive` matches
  the rule that a `tests/` path segment is not shipped. Product behavior
  is unchanged.

### Docs
- Drop leftover comments that still name Drupal 11.3 as this module's D11 floor. The declared floor is 11.4; behavior is unchanged.
- Drop leftover comments that still say sealed-action-manifest slice 2 ships dark. Approval already binds execution to the seal. tryMint() still returns NULL when the signing key is missing so a mint failure cannot take down the approval queue.

## [3.9.2] - 2026-12-18

### Fixed
- `drush user:login` no longer exits 1 from MCP Sentinel's post-command
  hook. `user:login` is Bootstrap NONE, so the module command file is
  discovered only after FULL bootstrap inside the command, and the post
  hook can run with no matching pre. That path is now a no-op. Every
  overlay handle `preCommand()` still opened is still closed.

### Docs
- Drop stale Drupal 11.0 and 11.1 claims from core-floor comments. The supported floor is unchanged.

## [3.9.1] - 2026-12-17

### Docs
- Inline comments now mark the security decisions that had none: sealed
  token verification, the Tool access prefix, readiness neutrality, the
  queue-overlay refusal, CSV formula prefixing, and the approval form
  token. Coding standards now also scan CSS, JavaScript, and Twig.
  JS `null` stays lowercase; the PHP uppercase-null sniff does not apply
  to `.js` files.

## [3.9.0] - 2026-12-17

### Changed
- Direct upgrades require schema 10028, the schema of 2.34.1 and 3.0.0.
  Updates 10001 through 10028 are removed. A site below that schema must
  update to 2.34.1 or 3.0.0 first. A site already at 10028 updates normally.

## [3.8.4] - 2026-12-17

### Security
- `view mcp sentinel audit log` is a restricted permission. The log and
  its export include old and new values of changed entity fields and do
  not re-check entity or field access. CSV export prefixes a cell with
  a single quote when the first character after a BOM or leading
  whitespace is `=`, `+`, `-`, or `@`, so a spreadsheet opens it as text.

## [3.8.3] - 2026-12-17

### Changed
- Shipped `*.info.yml` files now declare `php: 8.2`, matching
  `composer.json`, so Drupal's installer and status report refuse
  PHP 8.1. The packaged tarball no longer includes
  `phpstan.operator.neon` or `phpstan.operator-baseline.neon`.
  Test modules still omit `php:`. Product behavior on PHP 8.2+ is
  unchanged.

### Docs
- Operator-facing headings and live comments no longer embed internal
  ticket, slice, or CI run ids. Kill-switch, audit, and governed-SQL
  behavior is unchanged.

  CI ignores sixteen more `webonyx/graphql-php` denial-of-service
  advisories, CI only. Each is fixed on 15.43.1–15.53.2 and has no 14.x
  fix. `drupal/graphql` 4.x, pulled in by `graphql_compose` ^2.4, still
  pins graphql-php ^14.8. Site installs still report them. README and
  INSTALL now name those later advisories, not only the original three.

  The declared Drupal 11 floor is 11.4. Drupal 11.3 ended on 16 December
  2026, and SA-CORE-2026-020 has no 11.3 release. 10.6 stays, because
  10.6.24 includes that fix.

### Tests
- CI installs `composer/installers` 2.4 in the audit scaffold, which fixes
  PKSA-34nn-8jjm-w4x3. The Drupal 10.6 CI jobs ignore two `masterminds/html5`
  advisories, CI only, because `drupal/core-recommended` 10.6 pins html5
  ~2.10.0 and no fixed release fits that pin. Site installs still report
  both advisories.
- Kernel coverage now reaches the update hooks PHPUnit still skipped:
  `mcp_sentinel_update_10011`, `10013`–`10017`, `10020`, and `10023`, plus
  approval `10001`–`10004`. The ordered chain runs through 10023. Product
  behavior is unchanged.
- Kernel and unit tests now share one principal-context holder helper and
  one owning-test-module handler stub. Copied `holder()` aliases and
  `loadNsSpoofClass()` loaders are gone. Product behavior is unchanged.

## [3.8.2] - 2026-12-10

### Changed
- Draft component saves and nested paragraph replacement now share one
  locked-field list. Nested replacement still adds identity and moderation
  keys on top. Deny paths and payloads are unchanged.

### Tests
- Webhook SSRF data providers now carry both `@dataProvider` (PHPUnit 9.6 on
  Drupal 10.6) and `#[DataProvider]` (PHPUnit 11). Six process-isolation classes
  that already had `#[RunTestsInSeparateProcesses]` now also carry
  `@runTestsInSeparateProcesses`, so PHPUnit 9.6 isolates them.
  `McpAuthorizationAuditTest` follows mcp/sdk 0.10 event namespaces
  (`Mcp\Server\Event`, `Mcp\Server\Server`) and no longer throws
  `McpAuthorizationDeniedException`, which mcp_server 2.0.0-beta8 removed.
  Product behavior is unchanged.

## [3.8.1] - 2026-12-07

### Removed
- The unused `mcp_sentinel.principal_key` container service and its
  instance accessors are gone. Compose keys with
  `McpPrincipalKey::fromClaims()` or `McpPrincipalContext::principalKey()`
  / `humanKey()`. Fail-closed key rules are unchanged.

### Tests
- Every test class now carries both `@group` (PHPUnit 9.6 on Drupal 10.6) and `#[Group]` (PHPUnit 11). `--group mcp_sentinel` therefore collects the same suite on both runners, including `McpAuditChainAbsentTest`. GraphQL tests also join `mcp_sentinel_graphql`, and approval tests that previously listed only `mcp_sentinel` also join `mcp_sentinel_approval`. Product behavior is unchanged.

## [3.8.0] - 2026-11-30

### Changed
- Sealed action-manifest claims now go through
  `McpCanonicalJson`, the same recursive map-key sort used
  for policy-bundle digests and audit-identity hashes.
  Empty lists stay `[]`. Over-depth claims (deeper than
  `McpCanonicalJson::MAX_DEPTH`, 512) throw
  `InvalidArgumentException` instead of reaching
  `json_encode`'s depth error. Non-scalar claims still
  throw `InvalidArgumentException` with the historical
  manifest message. Identity-path node and byte budgets
  are unchanged and do not apply to manifests or policy
  bundles. Seal bytes for previously valid manifests are
  unchanged. No `updatedb`. No VERSION bump.
- `denied_access` rows now carry `principal_source`, authorized
  party, token id (`jti` only, never the bearer), granted scopes,
  and required scopes when known. Claimed but unverified values
  use `claimed_*` keys so they cannot be mistaken for a composed
  principal. `McpEntityToolTrait::logDeniedAccess()`, the Server
  authorization subscriber, and `McpDenyExplainer::refuse()` stamp
  the same principal fields. Classification HTTP refuses also
  write the content label as `classification` on the HMAC row.
  Governed-tool `admit()` pins Paladin `iss` to
  `$settings['mcp_sentinel.paladin.issuer']` when that pin is
  non-empty; role-fallback and kernel fixture contexts skip the
  pin. No `updatedb`. No VERSION bump.
- Governed `/mcp` reads now write an audit row that carries the
  Paladin-verified `iss|sub|actor` key and the token-derived
  tenant from the frozen principal context, never from tool
  arguments or request input. A missing principal or network
  tenant refuses the read and is audited. `audit_log_reads` still
  gates allow rows. JSON:API, GraphQL, Drush, and Context reads
  are unchanged. No `updatedb`. No VERSION bump.

### Docs
- PROJECT_PAGE.md now names the hard `ext-intl` / `Spoofchecker`
  (UTS #39) requirement next to the composer install line. Without it,
  governed tool calls fail closed (`lookalike_check_unavailable`).

## [3.7.0] - 2026-11-18

### Added
- Allow sites to minimize audit evidence for a verified request or resolved
  resource, including denial evidence retained after transaction rollback.

## [3.6.2] - 2026-11-04

### Deprecated
- `McpDenyExplainer::callerMessage()` is deprecated in 3.6.2 and
  will be removed in 4.0.0. It still returns `CALLER_MESSAGE`.
  Use `McpDenyExplainer::refuse()` or
  `McpDenyExplainer::CALLER_MESSAGE` instead.

## [3.6.1] - 2026-10-30

### Fixed
- A principal-context `denied_access` write that still fails after
  the 3.6.0 identity bound (chain down, disk full) is logged at
  `critical` with the stable event id `denied_access_write_failed`.
  The line names a bounded or hashed tool id and principal key.
  Only the exception class is logged, never the raw message (it
  can contain SQL fragments). The caller stays denied; an
  unaudited denial is never an allow. `boundChainIdentity()`
  hashes a non-scalar `id` / `entity_type` / `bundle` instead of
  casting it to `Array` or throwing. Canonical JSON for that hash
  goes through `McpCanonicalJson` — the same recursive map-key
  sort and list-order rule as `McpPolicyBundle::normalize()` —
  after expanding `JsonSerializable` and public object
  properties on the identity path only. Policy claims stay
  arrays and scalars. An empty identity object encodes as
  `{}`; an empty list encodes as `[]`. Recursion is capped
  at `McpCanonicalJson::MAX_DEPTH` (512, json_encode's
  default) on both paths. `MAX_NODES` and `MAX_BYTES` apply
  only on the identity path so a bundle that verified on 1.x
  still verifies. A visited-object set, a visit budget
  (containers and scalars), and a payload budget sit next to
  that depth cap on the identity walk so a cycle, a
  shared-reference fan-out, a wide scalar list, or repeated
  large strings throw inside the normalizer and become a type
  marker instead of a fatal that skips the `denied_access`
  row. On the policy path, an over-depth (`MAX_DEPTH`) or
  non-scalar claim throws `InvalidArgumentException` or
  `JsonException` from `McpPolicyBundle::digestOf()`;
  `McpPolicyBundleRegistry::verify()` catches it and
  returns NULL so `simulate()` records `bundle_unverified`
  and `checkBundleFloor` writes an audited deny.
  A throwing `jsonSerialize()` or a FALSE encode also falls
  back to that marker. Named constants cover the
  audit_chain_log 128/128/255 column widths; the digest is
  stored only as `sha256:<hex>` (no duplicate `id_sha256`). A
  dispatcher admit of a 771-character delegated key still writes
  exactly one `denied_access` row when `entity_id` is enforced
  at 255 bytes (MySQL, PostgreSQL, and a chain decorator that
  matches strict mode on SQLite). Follow-up to DEV-1180 / #396.
  No `updatedb`.

### Tests
- `McpSiemStreamingTest` resolves the SIEM channel the way the installed Audit Chain does: `logger.channel.audit_chain` on 1.12.x, `audit_chain.stream` on 1.13.0, and on 1.13.1 and later `audit_chain.stream` only when `stream_exclude_dblog` is set. The 3.6.0 drupal.org pipeline installed Audit Chain 1.13.2 and failed three cases that still expected the 1.13.0 channel. A new case covers the `stream_exclude_dblog` opt-in.

## [3.6.0] - 2026-10-29

### Changed
- Webhook event names are a hard allowlist (`mcp.entity.presave`, `mcp.entity.delete`, `mcp.anomaly.alert`). Unknown names are refused on settings save: the endpoint machine id is cut at 64 characters, each echoed name is cut at 128 characters, and only the first 3 names are listed (`, and N more` after that). Cuts are character-safe UTF-8 (`mb_substr` after `mb_scrub`), not raw bytes. `McpEventDispatcher::dispatch()` and `enqueueForEvent()` now drop unknown names: third-party callers of the `mcp_sentinel.event_dispatcher` service get a refused no-op that is audited. `dispatch()` accepts entity events only. The worker, requeue, and replay paths refuse a stored unknown `event_name` the same way, and the `webhook_event_refused` audit row names the delivery (and endpoint, cut at 64 characters, when known) for those stored-row refusals. Replay of a refused row tells the operator the event name was refused. The delivery-log Replay action is offered for failed or sent rows only. Drush and a direct replay of a held or discarded row name that status and do not refuse or write a refusal audit. A stored `mcp.entity.save` filter is still shown as stored and still needs the live name before anything else can be saved. Plain revert is clean; no update hook. Rows already marked failed with the refusal reason stay failed.
- The Status report now shows one row when `contract_not_ready` (ERROR) and
  `not_governing` (WARNING) name the same gap (`agent_scopes_missing` or
  `active_profile_missing`). Both severities stay on that ERROR row so it
  cannot sit as warning-only. Distinct gaps remain two rows. What is
  reported is unchanged.

### Fixed
- A composed principal key over 770 characters is still refused
  (`part_too_long`), but the `denied_access` row is no longer dropped
  on MySQL or PostgreSQL. `denialAuditMetadata()` records the 256-
  character subject on `id`; audit_chain 1.13.0 copies that onto
  `entity_id` varchar(255) without truncating it. MySQL 8 strict mode
  and PostgreSQL reject the insert; `deny()` then logs the write
  failure and still throws, so the caller is denied with no audit
  row (d.o pipeline 1023398, jobs 13226584 and 13226437). The logger
  now replaces an oversize `id`, `entity_type`, or `bundle` with a
  deterministic `sha256:` digest, keeps the original in metadata, and
  writes the row. SQLite still accepts the raw 256-byte value, which
  is why GitHub Actions on aa64970 was green. No `updatedb`.

### Security
- Separate the principal-key actor slot so a token's `act.sub` cannot occupy an `azp` identity. Delegated keys store `act:` plus the current actor; non-delegated `iss|sub|azp` keys are unchanged. An `azp` that already uses that prefix (any case) fails closed with an audited `actor_claim_collision` denial. Kill-switch matching and webhook hold selection permanently treat `iss|sub|X` and `iss|sub|act:X` as the same stop (fail-closed and over-inclusive: over-block only, never under-block). A new `iss|sub|act:X` stop also refuses a non-delegated `azp=X` token, and a new `iss|sub|X` stop also refuses a delegated `act.sub=X` token. Audit and stored `principal_key` identity stay separated. A composed principal key longer than 770 characters is refused (`part_too_long`); a 256-character `act.sub` stays accepted when `iss` and `sub` still fit that column. No `updatedb`. Rebuild caches (`drush cr`). Operators do not need to re-issue active delegated stops across this deploy. Rolling this change back restores exact-match lookup: re-issue any `act:`-prefixed stops as `iss|sub|<act.sub>` if the previous code is restored.
- API.md now names the runtime `core.extension` cross-check as the DEV-1043 follow-up for the silent `container.modules` forge; that check is not implemented yet.
- Sealed-token reveal is no longer a state-changing GET. After mint,
  `GET /admin/config/services/mcp-sentinel/tokens/reveal` is a prompt
  and never echoes the secret. Showing the bearer is a POST on that
  path and requires Drupal's CSRF token (`_csrf_token`). A missing or
  bad token is 403 and reveals nothing; that refusal always writes
  `sealed_token_reveal_denied` (`reason` `csrf_invalid`, route, acting
  uid — never the bearer or the CSRF token). A valid POST reveals once
  and always writes `sealed_token_reveal` (never the bearer), including
  when `audit_enabled` is off. Mint and revoke still use `log()` and
  honour `audit_enabled`. Operators must use the **Show sealed token**
  button instead of relying on a GET of the reveal URL.
- DEV-1223: Enabling `mcp_sentinel_graphql` installs `webonyx/graphql-php`
  14.x (via `drupal/graphql` 4.x), which still has three open DoS
  advisories and no 14.x fix. The core module does not use GraphQL. Sites
  that enable the submodule should enforce query depth/complexity limits
  and request size limits at the edge.

### Docs
- INSTALL and README Requirements now name the hard `ext-intl` /
  `Spoofchecker` (UTS #39) requirement. Without it, governed tool
  calls fail closed (`lookalike_check_unavailable`). The webhook
  class doc now shows the timestamped `X-MCP-Signature-256` verify
  and the README clock-skew check, instead of the body-only HMAC.

## [3.5.1] - 2026-10-28

### Changed
- The webhook event-filter field, schema, and README now name
  the three live events (`mcp.entity.presave`,
  `mcp.entity.delete`, `mcp.anomaly.alert`). A stored or
  typed `mcp.entity.save` filter is shown as stored and
  refused on save until the operator types
  `mcp.entity.presave`. A settings-form save that persists
  an event-filter add, remove, or change writes a
  `webhook_event_filter` audit row (`change`: `added`,
  `removed`, or `changed`). A missing endpoint is not
  logged as an empty filter. `drush cset`, config import,
  and recipe apply of the same key do not. The retired
  name is never rewritten on an unrelated save.
  Sites that still have `mcp.entity.save` stored must replace
  it before any other settings can be saved; delivery stays
  empty until they do. There is no update hook and no
  enqueue-time alias.
- Operator-facing deny copy no longer carries internal ticket
  suffixes. The tenant-claim explainer, dispatcher exception
  messages, sealed-token mint-form description, and
  `NON_IDP_ISSUER` constant comment keep the sentence and drop
  `DEV-839` / `DEV-843`.
- Use independent changelog fragments for pull requests and the shared validator for lossless release preparation.

### Fixed
- The Drupal.org-layout GitHub job lost its job
  environment on ubuntu-26.04: that image's sudo ignores
  `-E`, so `sudo -u www-data -H -E` ran PHPUnit without
  `PHP_INI_SCAN_DIR` and the zend.assertions guard
  failed closed. The job now passes the variables that
  process needs through `env` instead of relying on
  `-E`. The guard, the count floors, and the git
  ownership checks are unchanged.
- A NULL `mcp_sentinel.principal_context_dispatcher` on the
  HTTP and GraphQL admit paths is now audited as
  `missing_dispatcher`, matching governed tools. That path is
  a cached container that was not rebuilt. It still fails
  closed. Operators are told to wire the dispatcher and
  rebuild the container, not to issue a Paladin token
  (`missing_principal` is unchanged when the dispatcher is
  present and no sealed principal exists).
- `McpDenyExplainer::refuse()` stamps `principal_key` and
  `human_key` as `unverified` on every `denied_access` row it
  writes when the holder is missing or has no sealed context.
  `missing_dispatcher` is one of those rows, not the only
  one. A sealed context whose `principalKey()` / `humanKey()`
  throw gets the same stamp plus `principal_unverified` from
  the key exception. Dispatcher `logDenial()` and kill-switch
  `writeDenialAudit()` still overwrite both keys to
  `unverified` when a carried queue principal is present
  (`principal_unverified` is `carried_queue_key`).
  `denialAuditMetadata()` still stamps them when
  `fromClaims()` throws (`principal_unverified` plus
  `unverified_reason`).
- `graphql_operation_type` now has a dedicated deny explainer
  (unsupported GraphQL operation kind) instead of falling
  through to `unspecified`.
- `McpCoreCompatibilityTest` only reads this module's info.yml
  files, `composer.json`, and PHP sources. On drupal.org GitLab
  CI the checkout is also the Composer project root, so `web/`
  is built inside it; walking three levels up from the test
  file included core and contrib (pipelines 1012720, 1012775
  on the 3.5.0 tag, and 1012776). The GitHub "PHPUnit —
  Drupal.org layout" job now keeps that layout — expanded
  `composer.json` at the project root, module `composer.json`
  on the custom mount — and runs the Unit suite that would
  have caught it. `McpSiemStreamingTest` spies on
  `audit_chain.stream` for audit_chain 1.13.0 (1.12.x still
  uses `logger.channel.audit_chain`).
- The Drupal.org-layout Kernel floor was counting Unit
  JUnit files (`junit-do-unit-*.xml` matched
  `junit-do-*.xml`). Unit logs use a distinct prefix
  and counting steps clear stale JUnit first.
  tests-gate allowlists only
  `tests/src/Unit/McpCoreCompatibilityTest.php` and
  also scans `modules/*/tests`.
  `McpCoreCompatibilityTest` skips `web/` only when git
  does not track it and the custom mount resolves to this
  checkout. The d.o-layout job runs Unit as www-data
  after chown so that git guard still answers. The
  `[3.5.0]` compare link is restored.
- Drupal.org-layout floors are 395 Unit / 1197 Kernel
  against 404 / 1206 (nine under). The main-matrix
  floor is 1601 against 1610. A self-test pins the
  existing `ls-files` non-zero refusal; an empty
  `--show-toplevel` now refuses as well.

## [3.5.0] - 2026-10-23

### Added
- Drupal 12 is a declared core target (`^10.6 || ^11.3 || ^12`) on the
  main module, the approval / GraphQL / server submodules, test
  modules, and `composer.json`. The 10.6 and 11.3 floors are unchanged
  ([#3628108](https://www.drupal.org/node/3628108)).

### Changed
- Install and tests grant role permissions through
  `McpRolePermissions::grant()` instead of
  `user_role_grant_permissions()`, which Drupal 11.5 deprecated
  (removed in 13). The helper uses override-free role storage and
  `grantPermission()` so the same path works on 10.6, 11.3, and 12.
- The module help page now states that agent kill-switch
  stops are Drush-only and points at `docs/kill-switch.md`.
  API.md and operator comments match that surface: there
  is no Drupal-side kill-block UI. Schema descriptions
  and the 10036 already-present message no longer carry
  ticket-id prefixes. Update 10036 still says
  "already present" and "Drain or review the webhook
  queue before updb".
- GitHub Actions refreshes locked contrib to latest-stable
  after the recommended-project scaffold so it cannot stay
  on an older `audit_chain` than drupal.org.
- `phpstan.neon.dist` keeps a single
  `function.unusedParameter` ignore for Drupal hook
  implementations (`mcp_sentinel.module`,
  `modules/*/*.module`, and the rogue-auth stubs). The
  duplicate path list is gone.

### Fixed
- `McpPrincipalAuthGuardBypassTest::testDecoratedModuleHandlerRewireIsDenied`
  no longer fatals on drupal.org GitLab CI when the
  module's real path sits outside the docroot.
  The shared `FakeTestModuleExtensionTrait` derives the
  fake `mcp_sentinel_test.info.yml` from
  `getModule('mcp_sentinel')->getPath()` and throws a
  `LogicException` if that file is missing under the
  app root. GitHub Actions runs the Kernel suite in a
  gitlab_templates-shaped layout with
  `zend.assertions=1`. The first layout leg ran with
  assertions off and stayed green on the broken fixture.
  tests-gate greps `tests/` for
  `modules/(contrib|custom)/mcp_sentinel`. The GitHub job
  expands composer.json the way gitlab_templates does, and
  the deny test asserts the live handler path before
  refusing.
- Latest-stable contrib refresh fails the job when
  `composer show --locked` fails or lists no contrib,
  instead of skipping the refresh and exiting 0.
- `McpHistoricalExceptionTest` installs `system` date-format
  config so `audit_chain` 1.12.2 `ScheduledVerifier::runNow()`
  can format the last-run time through `date.formatter`.
  Kernel tests that omit those entities fataled on
  `DateFormatter::format()` (`getPattern()` on null) after
  that release started interpolating the run time.
  `audit_chain` 1.13.0 formats verifier presentation with
  `DATE_ATOM`, so that path no longer depends on date-format
  config. The test-setup install is therefore unnecessary,
  but it is still correct and is kept so the test stays
  independent of the `audit_chain` version.

### Security
- Sealed-token authentication denials now write a `denied_access`
  audit_chain row (`tool: sealed_token`) with a stable reason:
  `malformed`, `bad_signature`, `expired`, `unknown_token`,
  `revoked`, `hash_mismatch`, `client_not_designated`,
  `audience_mismatch`, `consumer_missing`, `consumer_unpublished`,
  `owner_mismatch`, `account_missing`, `account_blocked`. Metadata
  is non-secret only (jti or a 12-hex token-hash prefix, uid,
  client_id, site, path). The bearer and signature are never
  stored. Repeat denials of the same reason and principal
  collapse to one row per 60-second window
  (`mcp_sentinel.settings:sealed_token_deny_audit_window`,
  1..3600; invalid values use 60), whatever the request
  host or path. The row keeps the site and path
  of the first denial in the window. A throwing audit write still
  denies; the failure is logged on `mcp_sentinel` with the
  exception class only. Apply with `drush cr` (last hook remains
  10039).
- 3.4.0 left `mcp_sentinel.principal_auth_extension` as
  an unguarded admission hook. Audit enabled modules for
  a `mcp_sentinel.principal_auth_extension` service. That
  release said a site that does not enable
  `mcp_sentinel_test` cannot obtain a principal from
  `mcp_sentinel_role_fallback_test_principal` or skip the
  claimless seal; that held only while no other module
  registered the hook. Production now owns those checks:
  `fallbackClaims()` runs only after the fallback stamp
  and `permitted()` (which refuses a proxied hop), and
  keeps `iss`/`sub`/`azp`/`tenant` only. The subscriber
  evaluates the claimless predicate before
  `deferClaimlessSeal()`. The hook id is
  `mcp_sentinel_test.principal_auth_extension`. The
  compiler pass at `TYPE_BEFORE_OPTIMIZATION` (-1000)
  removes the legacy id and a namespaced definition
  that `mcp_sentinel_test` does not own. Ownership is
  that module's real path (info.yml basename) against
  `container.modules` (the same map the compiler pass
  uses), not `@module_handler`, not a class-namespace
  prefix, and not a provider name. The factory and
  subscriber fail closed on the wired object; the
  subscriber re-checks before `deferClaimlessSeal()`.
  A refused wired object, a compile-time removal, and
  stripped claims each write an `audit_chain` row
  (`refused`, or `claims_stripped` when extra keys are
  dropped). Compile-time refusals flush once per
  compiled parameter hash (state-keyed: once per
  rebuild, not every request). Provider attribution
  uses the longest path prefix.
  Sites on 3.4.0 apply this with `drush cr`, not
  `updatedb`: there is no new update hook (last is
  10039). The interface is `@internal`. The
  kill-block reader seam is veto-only: a decorator
  may make a block unreadable, never expired. A NULL
  `block_until` read still blocks on re-issue.

### Removed
- Unused `McpSealedTokenManager::MAX_TTL` is gone. Mint TTL
  is clamped to `TTL_CHOICES` (`clampTtl()`); 86400 remains
  the 24-hour choice, not a separate ceiling.
- Unused alias `McpOperatorBinding::UID_UNIQUE_INDEX` is
  gone (same value as `McpOperatorBindingUidSchema::INDEX`,
  zero callers).
- Unused `McpPrincipalContextGuard::WEAKEN_SKIP_SCOPE` and
  the dispatcher short-circuit that skipped
  `assertScopesAllowed()` are gone. Nothing set the flag,
  so the skip was permanently false. Scope checks stay
  fail-closed. `WEAKEN_SKIP_KILL` remains.

### Known issues
- A later compiler pass with installed PHP can
  silently forge `container.modules`. Runtime
  ownership then treats the forged map as truth, so
  no refusal row is written.
- A later compiler pass with installed PHP can delete
  the compile-refusal parameter. The refused hook stays
  removed, but `flushCompileRejections()` finds no
  parameter and writes no refusal row.
- Sealed-token denial floods collapse to one
  `denied_access` row per reason, principal, and
  window, so a count-based `denied_access` rule, such
  as the README's Denied access storm example (20 in
  300 s), sees one row per window.

### Upgrade
- No database update. The last hook remains 10039.
  Sites on 3.4.0 apply with `drush cr`, not `updatedb`.
  Audit enabled modules for a
  `mcp_sentinel.principal_auth_extension` service.
  `McpSealedTokenManager` gained a
  `McpSealedTokenDenialAuditor` argument. Until the
  container is rebuilt, resolving the manager fails
  with a TypeError.

## [3.4.0] - 2026-10-19

### Added
- Anomaly alert emails (every fired rule, one shared renderer)
  name the site, host URL, environment, window, threshold, top
  sources (client_id/azp, self-reported mcp_client, Origin,
  Host, IP, Paladin principal), reason codes, and tenants so
  a single email can be triaged. An enrichment failure still
  sends the headline plus `Triage details unavailable
  (<exception class>)` on every channel.
- `drush mcp-sentinel:denied-access-summary` groups
  `denied_access` rows by host, client, Origin, IP, and reason
  over a lookback window of 1..604800 seconds (`--top` 1..32).
  The text form reports `Count: N` from a count query and,
  when the scan cap is hit, `Count: N (scanned M, truncated)`.
  Read-only; the run is written to the audit chain and the
  summary is not printed if that write fails. A `denied*`
  anomaly pattern would also count these
  `denied_access_summary` rows; the shipped storm rule matches
  `denied_access` exactly.

### Changed
- Functional-test principal admission and claimless-seal
  deferral live in `tests/modules/mcp_sentinel_test`. Production
  `McpPrincipalContextFactory` and
  `McpPrincipalContextSubscriber` take an optional
  `McpPrincipalAuthExtensionInterface` (NULL unless that
  module is enabled). `McpKillSwitch` reads `block_until`
  through `McpKillBlockUntilReaderInterface`; the test module
  decorates the reader. `inTestChildSite()`,
  `inTestChildServer()`, and
  `McpRoleFallbackEnvironment::sapi()` are gone.
- `denied_access` metadata stores normalised
  `http_origin` / `http_host` as `scheme://host[:port]`,
  dropping userinfo, path, and query. Allow-path rows are
  unchanged.
- The `mcp.anomaly.alert` webhook payload adds `site`,
  `host`, `environment`, `sources`, `reasons`, and `tenants`.
- The `anomaly_alert` audit row adds the same keys.
- The anomaly log-channel context adds `site`, `host`, and
  `environment`.
- `hook_schema` no longer declares unused
  `mcp_sentinel_webhook_delivery.released`. Update 10036 still
  adds that column so 10038 can drop it. Fresh installs never
  create it. 10038 and 10039 upgrade behavior is unchanged;
  both now read the state key from the file-level constant
  `MCP_SENTINEL_WEBHOOK_PRE_UPGRADE_MAX_ID`.
- README retry copy now matches the shipped hold:
  `webhook-held`, `webhook-release`, `webhook-discard`.

### Security
- Production no longer branches on
  `DRUPAL_TEST_IN_CHILD_SITE`, `PHP_SAPI`, or PHPUnit to
  admit a principal or skip a claimless seal. Those paths
  exist only while `mcp_sentinel_test` is enabled. A site
  that does not enable that module cannot obtain a principal
  from `mcp_sentinel_role_fallback_test_principal` and cannot
  skip the claimless seal. Reverse-proxy and X-Forwarded-*
  still refuse role fallback. Role fallback still requires
  `$settings['mcp_sentinel_allow_role_fallback']` (or PHPUnit
  for kernel tests).
- Alert email and webhook now carry client IPs, principal
  identifiers, Origin, and Host. That is personal data: route
  them to an operator-only mailbox. Redacted before send:
  auth schemes (`Bearer`, `Basic`, `Digest`, `Token`,
  `ApiKey`, `Negotiate`), JWT-shaped values, URL tokens
  (`access_token`, `id_token`, `refresh_token`, `token`,
  `code`, `key`, `sig`, `signature`, `password`), URL
  userinfo, and control characters. DLP patterns apply only
  when DLP is enabled.

### Removed
- Public constant `McpWebhookQueueManager::STATE_PRE_UPGRADE_MAX_ID`.
  The upgrade-only state key is `MCP_SENTINEL_WEBHOOK_PRE_UPGRADE_MAX_ID`
  in `mcp_sentinel.install`. Runtime never read it; no remaining
  callers in this repository or elsewhere in the Wilkes-Liberty org.

### Fixed
- Functional JSON:API tests on drupal.org GitLab CI no longer
  receive `403 MCP access is denied` on every governed request.
  The claimless-seal deferral and
  `mcp_sentinel_role_fallback_test_principal` map now live in
  `mcp_sentinel_test`, which Functional tests enable. Production
  seals immediately and ignores the map (DEV-1014).
- `McpKillSwitchFreezeHoldTest` no longer fatals on MySQL
  strict mode (error 1366) when seeding an unreadable
  `block_until`. SQLite still stores `not-a-number`. MySQL
  injects the same fail-closed read at the decorated reader
  for that batch only.
- Sealed-token authentication no longer constructs
  `mcp_sentinel.sealed_token_manager` (and therefore the audit
  logger and DLP) when Drupal's authentication collector is first
  resolved. The first argument of `McpSealedTokenAuthProvider`
  changed from `McpSealedTokenManager` to a `\Closure` (service
  closure for `mcp_sentinel.sealed_token_manager`) and a third
  `\Closure` logger argument was added. The provider uses the
  same `!service_closure` pattern
  `mcp_sentinel.webhook_queue_manager` uses for
  `mcp_sentinel.kill_switch`. `applies()` stays header-only.
  Downstream sites that closed a
  `ServiceCircularReferenceException` on
  `authentication_subscriber` can drop their Composer patch once
  a release containing this lands (DEV-1014).

### Upgrade
- No database update. The last hook remains 10039. Rows
  written before this upgrade show `(none)` for the new
  identity and grouping fields. Rebuild caches (`drush cr`,
  or `drush updb`) after updating.
  `McpKillSwitch` now takes a
  `McpKillBlockUntilReaderInterface` argument (container
  service `mcp_sentinel.kill_block_until_reader`).
  The first argument of `McpSealedTokenAuthProvider` changed from
  `McpSealedTokenManager` to a `\Closure` (service closure for
  `mcp_sentinel.sealed_token_manager`) and a third `\Closure`
  logger argument was added. Until the container is rebuilt, the
  cached container passes the old argument and every web request
  fails with a TypeError in McpSealedTokenAuthProvider.

## [3.3.2] - 2026-10-18

DEV-985 P1 follow-up after 3.3.1 (`b613e44`).

### Security
- Re-killing a selector after lift, un-kill confirm, or TTL
  expiry uses the requested TTL and `block_until`. A dead
  row no longer lengthens the new stop. The kill audit and
  CLI print the stored window (`ttl` / `block_until`) as
  the batch-max across selectors, and the requested window
  (`requested_ttl` / `requested_block_until`).

### Fixed
- `writeKillRow` inherits `ttl` and `block_until` only from
  rows that are still blocking. Lifted, un-killed, and
  expired rows do not donate their window. A time-expired
  killed row that cron has not swept does not keep
  `confirmed_by` / `confirmed_at` on the new stop.

### Upgrade
- Run `drush updb` (10036 → 10039). Sites already on 3.3.1
  have 10039. The 10038 body is unchanged.

## [3.3.1] - 2026-10-18

DEV-985 P0 follow-up after #318 (`dc53c71`) and 3.3.0.

### Security
- Drush refusals after Paladin resolution write
  `operator_command_refused` with that principal. A first
  `kill` has an empty `batch_id` (no batch yet). Commands
  that already have a batch, including `kill-extend`, write
  `batch_id`. An `invalid_ttl` refusal follows the same
  rule.

### Fixed
- Escalation claim and `AUDIT_ESCALATE` share one transaction.
  A claim or audit failure rolls the claim back and writes
  `escalate_failed` or `unkill_expire_failed`; `notify_failed`
  is only for notify errors. Un-kill expiry reverts one batch
  in one transaction.
- Update 10039 deletes the unused pre-upgrade max-id state
  key. Runtime still holds every keyless row while any stop
  is active (the 10038 body is unchanged).

## [3.3.0] - 2026-10-18

Superseded by 3.3.1: kill-switch refusals after Paladin
resolution lacked the operator principal and escalation
failures could be mislabelled; upgrade and run `drush updb`
(adds 10039).

Paladin-only kill-switch operator identity (DEV-986: #316, #319,
#324; #320 superseded by #324) and freeze-first mass stops with
held side effects (DEV-985: #318, #325).

### Breaking
- Kill-switch Drush commands (`kill`, `kill-confirm`, `unkill`,
  `kill-status`, `kill-extend`, `kill-lift`, `kill-break-glass`,
  `webhook-held`, `webhook-release`, `webhook-discard`,
  `operator-bind`, `operator-unbind`) require a Paladin access
  token on `PALADIN_TOKEN` or stdin and
  `--operator=<Drupal account name>` (DEV-986). `drush --user` /
  `--uid` is not an operator identity. Bind the token to that
  Drupal account with `mcp-sentinel:operator-bind` before the
  other commands. The token name claim (default
  `preferred_username`) must match `--operator`. A mail-type
  name claim is refused unless
  `mcp_sentinel.paladin.operator_mail_claim` is also pinned.
  A uid may have only one `iss|sub`. Run update 10037 after
  10036. Every kill command refuses every operator until they
  re-bind. Break-glass is refused until that identity is bound
  again. The upgrade keeps Drush-requested freezes and reverts
  Drush-requested unkills; it does not lift a freeze. Settings
  `mcp_sentinel.allow_drush_os_assertion` and
  `mcp_sentinel.web_server_user` are removed and ignored.
  Update 10037 adds a generated `uid_nonzero` column plus a
  unique index on MySQL/MariaDB (a partial unique index
  `WHERE uid > 0` on SQLite and PostgreSQL), writes
  `operator_binding_uid_reset` / `operator_binding_cleared` /
  `operator_binding_upgrade_pending_kept`, and stores
  `previous_uid` for restore. A restore re-trusts a binding
  that never passed the claim check. See INSTALL.md for the
  pinned Paladin keys, including
  `mcp_sentinel.paladin.operator_audience`. Operator audience
  is `aud` or a role, not `azp` or `client_id`. A site whose
  operator audience was only on `azp` or `client_id` is
  refused after upgrade. A token with an `act` or `actor`
  claim is refused.
- `--ttl` on `kill`, `kill-extend` and
  `kill-break-glass --extend` must be a positive
  integer number of seconds. A non-integer value
  (for example `7d`) or an empty `--ttl=` is
  refused with `invalid_ttl` and writes
  `operator_command_refused`. A bare `--ttl` and
  zero or negative integers were already refused.
- **Behaviour change (DEV-985).** `McpKillBlockStatus::isBlocking()`
  is now `TRUE` for `kill_pending` regardless of `block_until`.
  `McpKillSwitchResult::$blockUntil` is non-zero while a mass
  freeze is pending. Confirming a freeze refreshes `block_until`
  the same way as extend (`min(now+7d, max(existing, now+ttl))`)
  from the batch-max stored window, not the last locked row.
- **Behaviour change.** Every keyless webhook row (system or
  anonymous) is held while any stop is active, including
  rows queued after update 10038. Held rows stay held until
  the stop is lifted and an operator releases or discards
  them.
- Undesignated Paladin clients now need a verified principal on
  JSON:API, GraphQL, and `/drupal-mcp/context`. Tokens that list
  scopes need `mcp_read`, or `mcp_write` for writes and mutations,
  or those surfaces return 403. A Paladin token that lists no
  scopes is also `required_scope_missing`. GraphQL subscriptions
  require `mcp_read`; unknown operation types are refused.
  `governed_role_fallback` also requires
  `$settings['mcp_sentinel_allow_role_fallback'] = TRUE` in
  settings.php (or PHPUnit). That flag is for local-only stacks:
  header-based proxy detection misses a proxy that adds no
  Forwarded / X-Forwarded-* headers. HTTP fallback is refused when
  `reverse_proxy` is on or any of those headers is present. The PHP
  built-in server is not a permit; functional tests write the
  settings.php flag. The ready path on all three surfaces requires a
  principal, matching GraphQL operations and context.

### Security
- Kill-switch Drush commands fail closed without a verified Paladin
  operator token (DEV-986). Introspection still requires `active`,
  a numeric future `exp`, and the pinned issuer and audience. It
  now also requires the settings.php-pinned operator audience on
  `aud` or a role (not `azp` or `client_id`) and refuses any
  token with an `act` or `actor` claim, so agent tokens cannot
  run the kill switch. Paladin unreachable is
  a refusal. `--operator` must match the Drupal account bound to
  that `iss|sub`, and bind requires a matching name claim. When a
  mail claim is pinned, `email_verified` must be true. A uid may
  have only one `iss|sub`. The command switches to that account
  for `administer agent kill switch` and switches back; anonymous
  stays refused. The two-person rule compares `iss|sub` and
  mapped Drupal uids. The OS user and `SUDO_USER` are advisory
  audit metadata only. `--token` stays refused. Tokens never
  appear in audit, log, or command output. Deny tests fail when
  `weakenForTest()` skips the act-claim, operator-audience,
  operator-match, bind-claim, uid-match, permission, switch-back,
  command-refusal-audit, or token-size checks, or when the
  identity factory skips the empty-token check.
- Deny responses no longer append a `[rule:<id> ...]` explainer suffix
  or name the rule to the caller (DEV-966). Every caller-facing deny
  goes through `McpDenyExplainer::refuse()`. `tools/call` (tool plugin
  result and MCP body), GraphQL errors, JSON:API exceptions, and
  `/drupal-mcp/context` return `MCP access is denied.` Governed
  `AccessResult::forbidden()` reasons are the same generic string, so
  JSON:API `errors[].detail` and `meta.omitted` no longer repeat IP,
  entity-type, tenant, classification, bundle-floor, or write-gate
  text. Size-cap and config-set secret/validation tool failures stay
  generic too, including an approval-gated config-set refusal. IP,
  read/page budget, result cap, response-size cap,
  classification refusal, no-profile, publish-gate, and
  save/transition exception text stay off the caller body. HTTP
  403/503/429/413/400 remain as a deliberate disclosure of the deny
  class. GraphQL Errors do not attach `previous`. Rate-limit rows use
  `logAlways()`. The HMAC `denied_access` / budget row and the
  operator log still carry the annotated suffix (`metadata.explain`,
  `metadata.rule`), including governed JSON:API access-hook 403s
  from entity, tenant, and scheduled-publish gates, with the
  principal when it is known. JSON:API classification 403s write
  `denied_access` through `refuse()` even when `audit_enabled` is
  off; `classification_egress_denied` evidence may still accompany
  that row. JSON:API request and response seams and
  `/drupal-mcp/context` write the same `denied_access` row through
  `refusalResponse()`. The access hook, the JSON:API request seam,
  the response seam, and `/drupal-mcp/context` also write a
  `classification_egress_denied` evidence row (`reason`, `surface`,
  `profile`, `entity_type`, `bundle`, `field`, `classification`,
  `ceiling`, `declared_ceiling`, `declared_destination`, `origin`).
  That evidence row does not carry the rule, explainer, or principal;
  the `denied_access` row does. Tools that call `$entity->access()`
  after a pre-check skip their own HMAC row when `refuse()` already
  recorded the deny for that entity and operation. A single update
  refused by both the tenant and scheduled-publish gates writes
  one row. The `refuse()` dedupe key includes the rule, entity
  type, id, and operation, and never collapses writes when there
  is no current request. The
  row records the operation. Paths that already audit pass
  `refuse(..., audit: false)` so a deny is written once.
  `/drupal-mcp/readiness` stays a diagnostic
  document and still names the contract reason.
- GraphQL `requirePrincipal()`, JSON:API, and
  `/drupal-mcp/context` pass the surface's required OAuth scope into
  `assertDispatchAllowed()`. A Paladin or sealed-token context that
  omits that scope, including an empty grant list, is refused
  with `required_scope_missing` and a `denied_access` row that carries
  the verified principal. Missing, unverified, killed, and
  `urn:mcp-sentinel:sealed-token` callers stay refused. A Paladin or
  sealed-token request is gated even when readiness is not applicable
  (undesignated client / contract not ready), so a sealed issuer
  cannot ride ordinary JSON:API or GraphQL traffic. Role fallback
  is settings.php-gated and refused on proxied HTTP. Deny tests
  fail when
  `McpPrincipalContextGuard::disableForTest()` is injected, and
  kill-only / scope-only red runs use `weakenForTest()`.

### Added
- Operator binding for the kill-switch two-person rule. Paladin
  `iss|sub` maps to a Drupal uid on
  `mcp_sentinel_operator_binding` (DEV-986).
  `mcp-sentinel:operator-bind --operator=ACCOUNT` introspects a
  Paladin token over HTTPS with client authentication, requires
  `active`, a numeric future `exp`, and the pinned operator
  audience on `aud` or a role (not `azp` or `client_id`), and
  derives `iss|sub` from that response,
  never from `--human-key` or `--token` (token from
  `PALADIN_TOKEN` or stdin). The introspection URL, issuer,
  audience, operator audience, and client credentials are pinned
  in `settings.php`, not importable config. Tokens with an `act`
  or `actor` claim are refused. Paladin unreachable, HTTP, a 3xx,
  or missing client auth fails closed. Rebind of an identity
  already bound to a different operator is refused, including a
  unique-constraint race. Binding a second identity onto an
  already-bound record is refused. Every bind and every refusal is
  audited. Unbind (`mcp-sentinel:operator-unbind`) needs two
  distinct verified operators and is audited. One person with two
  Paladin accounts cannot be detected. Run database updates:
  10031 creates the table; 10032 adds unbind columns and deletes
  dead `paladin_introspection_*` config keys; 10033 deletes those
  keys on sites that already ran 10032; 10034 adds the uid
  column.
- Kill-switch freeze-first mass stop and held side effects
  (DEV-985). A person-wide or tenant-wide stop freezes immediately;
  in-scope agents are refused before a second operator confirms,
  extends (7-day cap), or lifts. An unconfirmed freeze stays frozen
  when the confirm window ends and escalates through the
  unavailable-confirmer hook; it never lifts on that timeout.
  Lifting a mass freeze always takes two operators. Break-glass
  keep / extend / lift (`mcp-sentinel:kill-break-glass`) is the
  documented path when the named second person cannot be reached
  and is limited to a Paladin `iss|sub` pin in settings.php
  (alongside DEV-855). On any stop, queued webhook deliveries in scope are
  held: principal keys are stored at enqueue, the worker checks the
  kill registry before claim, and `requeueDuePendingRows()` never
  re-queues held rows. Operators release or discard held items
  (`mcp-sentinel:webhook-held`, `:webhook-release`,
  `:webhook-discard`). Confirm, extend, lift, break-glass, and
  those hold commands take `PALADIN_TOKEN` and `--operator`
  (DEV-986 path). A released item delivers as originally
  queued; a discarded item is never sent; lifting a stop does not
  release holds. Release is refused while the scope is still
  stopped. An unconfirmed freeze never expires at `block_until`;
  it stays frozen until two operators lift it or break-glass is
  used. Confirmed stops still expire at their TTL. Break-glass is
  limited to the Paladin `iss|sub` configured in `settings.php`.
  Escalation claims, audits, then notifies once per batch,
  including when `block_until` has already elapsed. A hook
  throw writes watchdog plus `agent_kill_escalate` with
  reason `notify_failed` and does not lift the freeze. Un-kill
  expiry reverts to killed and writes `agent_kill_expire`
  before notify; each batch is isolated. Confirm refreshes
  `block_until` the same way as extend
  (`min(now+7d, max(existing, now+ttl))`) from the batch-max
  stored `block_until` and `ttl`, so a mixed-window freeze
  does not shrink to the last locked row and an overdue
  freeze stays in force. Run updates 10036, 10037, then 10038. Every
  keyless row stays stopped while any stop is active,
  including rows queued after 10038. Refusals write
  `agent_kill_refuse` or `agent_side_effect_refuse` exactly
  once with actor and batch when known. Rollback for 10038 is
  documented only in INSTALL.md.

### Fixed
- Confirming a mixed-window freeze uses the batch-max
  `block_until` and `ttl`, the same way as extend. The last
  locked row no longer shortens the remaining stop. Re-issuing
  a stop onto a still-blocking selector keeps the longer
  stored TTL. Inheritance from lifted, un-killed, or expired
  rows was incorrect (fixed under [3.3.2]).
- A claimless request on a Drupal test child served by the PHP
  built-in server is no longer sealed before readiness stamps role
  fallback. That early seal left JSON:API, GraphQL, and context with
  `missing_iss` for functional tests. Production cli-server seals
  immediately. `settings['mcp_sentinel_role_fallback_test_principal']`
  is applied only on that fallback path, only under PHPUnit or a
  Drupal test child on cli-server, and never when the request looks
  proxied.

### Changed
- Add `docs/kill-switch.md`, an operator guide to the agent kill
  switch, and link it from the README. It covers setup, permissions,
  operator identity, configuration, the two-operator rule, issuing,
  confirming, checking, and lifting stops, audit records, and known
  limits. DEV-985 freeze-first and hold replace the planned section.
- **Behaviour change.** Anything that parsed `[rule:` or a rule id
  from a tool failure, GraphQL error, JSON:API exception, or context
  JSON must stop. The suffix is operator-only. Downstream tools that
  forwarded `denyReason()` or `McpDenyExplainer::annotate()` to the
  caller should call `McpDenyExplainer::refuse()` (or return
  `CALLER_MESSAGE`) instead. Do not parse
  `read_budget_exceeded` / `page_budget_exceeded` /
  `response_size_cap_exceeded` / `classification_egress_denied` from
  caller bodies; use the HTTP status class.
- Kill-switch operator docs (`docs/kill-switch.md` and the README)
  describe the Paladin token plus `--operator` flow (DEV-986).
  Queued webhook deliveries are not cancelled by a kill in this
  release; holding them is DEV-985. The docs no longer recommend
  `drush queue:delete` or a delete/fail action on the webhook
  admin page.
- Draft mode and langcode header names live on `McpDraftHeaders`,
  so the audit logger no longer imports the JSON:API draft
  controller. `limitExceedsCap()` lives on `McpReadBudgetResolver`;
  the JSON:API page-limit subscriber and install verifier call the
  resolver. `McpSecurityPolicyTool` uses the base
  `governancePolicyResolver` instead of a duplicate `$resolver`.
- Mass-stop docs and the operator runbook: mass stops freeze
  immediately, the unconfirmed-freeze default is fail-safe, queued
  side effects are held, and `drush queue:delete` is no longer the
  remedy for leftover webhook deliveries.

## [3.2.0] - 2026-10-15

### Added
- Agent kill switch. A durable kill-block registry keyed by
  `iss|sub|actor`, `iss|sub` (every agent of this person), or tenant
  is checked on every `admit()` before `doExecute`. A killed principal
  is refused with the same generic deny as an invalid principal or a
  job overlay; the `denied_access` row records `principal_killed`.
  Default block TTL is 24 h. A requested or configured TTL above 7 d
  is a validation error (not clamped); the maximum cannot be configured
  upward. Re-killing a key that is already killed keeps it killed and
  may only extend `block_until` up to 7 d from now. A mass-kill request
  that touches a killed key leaves it killed. Mass kills (more than one
  principal, or any `human_key` / tenant selector) and every un-kill
  stay pending until a distinct verified operator identity confirms
  within a configurable window (default 15 min): Paladin `iss|sub` from
  the sealed principal, or a Drush assertion HMAC of the OS effective
  uid (not `--uid` / `currentUser`, and not the login name or `USER`).
  Same identity confirming twice is refused. Confirm without a verified
  identity fails closed. A new kill on a key with an in-flight un-kill
  cancels that un-kill and leaves the key killed. A mass kill whose
  every target is already blocking does not open a confirm batch.
  In-flight governed writes re-check the registry before commit and
  roll back (config SAVE reverts first). Queue and Drush job scopes
  refuse a carried killed principal. Expiry writes run from
  `hook_cron`; admit treats an elapsed `block_until` as not blocking
  without writing. Operator commands: `mcp-sentinel:kill`,
  `:kill-confirm`, `:unkill`, `:kill-status`, behind the restricted
  permission `administer agent kill switch`. Run database updates
  before serving traffic: until update 10030 creates the registry, a
  missing table fails closed and governed calls are refused. Paladin
  token revocation, `/mcp` kill-block writes, connector chain reach,
  live Paladin latency proof, and cancellation of already-queued
  webhook deliveries are out of scope. Known limitation: deliveries
  already in `mcp_sentinel_webhook_delivery` still run after a kill;
  an operator purges that queue (or the webhook delivery log) when
  those sends must not go out.

## [3.1.0] - 2026-10-15

### Added
- A governed agent that creates a content entity records that entity's
  tenant. A later governed read, update, or delete by a different
  tenant is refused, and the refusal is not cached. Content with no
  ownership row keeps the access it already had. The user entity is
  not recorded. A tenant longer than 128 characters fails closed.

## [3.0.1] - 2026-10-15

### Security
- Carry the #291 review-fix end state that never landed on the
  3.0.0 tag. Queue and Drush open a deny-only job overlay
  (`enterJobScope()` / `leaveJobScope()` with a matching handle).
  Governed tools refuse (`missing_principal`) under that overlay;
  no identity is inherited from a web-cron request principal.
  Each Drush or queue item enters and leaves its own scope, so a
  second item does not throw `RESEAL_REFUSED`. If an item leaves
  a scope open, the worker's `finally` unwinds to its own handle
  and logs; it does not throw. `context()` and
  `assertDispatchAllowed()` use the sealed or audit context and
  never rebuild from live request attributes. Sealed tokens are
  refused for governed Tool plugins by provenance or by
  `iss` `urn:mcp-sentinel:sealed-token` (`non_idp_issuer`). A
  missing `ext-intl` / `Spoofchecker` is a `hook_requirements`
  ERROR and governed calls fail closed
  (`lookalike_check_unavailable`) with an audit row, not an
  uncaught 500. `deny()` still catches an audit-write failure
  (#295) and now logs it; the denial is never silent.

### Breaking
- `McpPrincipalContextHolder::sealForJob()` and `resetForJob()`
  are removed. The holder service is `public: false`. `seal()`
  is a no-op while a job overlay is open, so it is not a
  forgery path. Callers that used `resetForJob()` per CLI/queue
  message must use `mcp_sentinel.principal_context_job`
  (`begin()` / `end($handle)` or `run()`). `end()` requires the
  handle `begin()` returned. Site code must not call
  `enterJobScope()` / `leaveJobScope()`.
- Governed Tool plugins refuse sealed tokens even when minted again
  with a tenant. Paladin is the sole issuer.
- Unused `setSealedManifest()` is removed from the approval
  request and admin-grant entities. Callers set the `manifest`
  field.

### Changed
- First-party governed tools no longer re-inject `policyResolver`,
  `accessChecker`, `auditLogger`, or `classification`. They use the
  `$governance*` properties `McpGovernedToolBase::create()` already
  assigns. `mcp_sentinel_help()` and `INSTALL.md` state the 3.0
  fail-closed trust model.

## [3.0.0] - 2026-10-15

### Breaking
- Governed Tool plugins (`McpGovernedToolBase` only) refuse a
  call that has no Paladin-issued principal. Sealed tokens that carry
  only `client_id`, `scopes`, and `jti` are denied
  (`missing_principal` / `missing_tenant_claim`). Session,
  role-fallback, and claimless stdio/CLI calls to those tools are
  denied the same way. There is no bypass. Callers must present a
  Paladin token with `iss`, `sub`, `azp` (or `act.sub`), and `tenant`.
  Sealed tokens minted before this release carry no tenant: 3.0.0
  minted them again with one (the mint form now requires it). 3.0.1
  refuses sealed tokens minted again for governed Tool plugins; see
  [3.0.1].
  A Simple OAuth bearer is stamped only when the resource server has
  accepted it and the payload is already a full principal; see
  Changed. Until that stamp is present, a governed call is
  refused. 3.0.0 still admitted a sealed token minted again; 3.0.1
  does not. Denial `denied_access` rows
  are always written;
  `audit_enabled` gates allow rows only. `ext-intl` is now a declared
  Composer requirement: the module already needed it for `Normalizer`,
  and look-alike detection has no fallback.

### Added
- Governed tool dispatch builds an immutable principal + tenant
  context from the validated token at the request boundary and passes it
  to handlers as a separate parameter (`handler(args, ctx)`). Tools must
  not read identity or tenant from arguments. The reserved-key and
  principal checks run on the exact array passed to `doExecute()` /
  `handler()` (Tool API `getExecutableValues()`), not a raw HTTP body.
  A missing dispatcher or missing principal fails closed. Reserved
  identity keys (`user`, `uid`, `principal`, `tenant`, `tenant_id`,
  `tenantId`, `act`, `on_behalf_of`, `onBehalfOf`, `sub`, `iss`,
  `azp`, `client_id`, `user_id`, `userId`, `actor`, `scope`,
  `scopes`, `subject`) are matched after NFKC, stripping whitespace
  and zero-width characters, folding case, and dropping `_`/`-`,
  including nested maps. The frozen context is sealed once in
  `McpPrincipalContextHolder`; the request attribute is not the
  source of truth. The shared principal key is `iss|sub|actor`
  (actor = top-level `act.sub` or else `azp`; never `client_id` or
  `act.subject`) and the human key is `iss|sub`, via
  `principalKey()` / `humanKey()` and
  `mcp_sentinel.principal_key` (`fromClaims()`). Each part is capped
  at 256 characters; whitespace-only parts, control characters, and
  `|` are rejected. Shared vectors live in
  `tests/fixtures/principal-key-vectors.json` (the Node connector
  will test a JS twin against the same file). Network and
  sealed-token HTTP calls require a tenant claim. Every
  denial writes a `denied_access` audit row that carries the
  verified `principal_key` and `human_key` (or `unverified` plus the
  reason) and the real tool id. `X-MCP-Client` stays a labeled
  self-reported `mcp_client` field. The guard applies only to
  `McpGovernedToolBase` subclasses. The holder seals per request and
  the dispatcher validates and hands out that sealed context, so a
  claims attribute replaced after the request boundary changes
  nothing; subrequests cannot reseal a different principal.
  `resetForJob()` exists for a custom CLI/queue runner, is refused
  while an HTTP request is current, and has no shipped caller because
  no-request calls have no claim source yet. Reserved-key matching
  strips all `\\p{Cf}` and variation selectors and runs non-ASCII
  keys through one process-wide Spoofchecker (UTS #39). Key parts
  treat all Unicode whitespace (including NBSP) as whitespace and
  reject invalid UTF-8. The guard has no environment kill switch;
  tests inject `McpPrincipalContextGuard::disableForTest()` under
  PHPUnit only. Grant tables are not an identity source; their
  retirement is a later slice. Denial `denied_access` rows are always
  written; `audit_enabled` gates allow rows only. Nested `fields`
  maps on node_operations and media_create allow a reserved
  content-field name (`subject`, `scope`, `actor`, …) only when
  EntityFieldManager lists that field on the target bundle and it is
  not a user reference. Owner/author fields (`uid`, `owner`,
  `revision_uid`, `revision_user`) and every user-reference field
  stay refused; `NEVER_EXEMPT_IDENTITY_KEYS` are never allowed.
  `config_set:data` stays fully scanned.
- Sealed tokens carry a principal. `McpSealedTokenManager::verify()`
  returns `iss` (`urn:mcp-sentinel:sealed-token`), `sub` (the
  designated Consumer owner's UUID), `azp` (the client_id), and
  `tenant` when the token was minted with one; the auth provider
  stamps all of them on the request. `mint()` takes an optional
  tenant and the mint form requires one.

### Changed
- [#3630908](https://www.drupal.org/project/mcp_sentinel/issues/3630908):
  Use server-verified request claims for OAuth client designation and exact
  tool scopes. Freeze that grant per main request, refuse malformed-claim
  fallback to legacy credentials, and retain the client allowlist requirement.
  A Simple OAuth bearer is copied onto `mcp_sentinel.token_claims` only
  after that module's resource server accepts the same bearer and the
  verified payload already contains `iss`, a `sub` that is not the
  Drupal user id, `azp` or top-level `act.sub`, a client id (`azp`,
  `client_id`, or simple_oauth's `aud`), and `tenant`. The Drupal
  user id is never written as `sub`. A rejected bearer is not read.
  A payload that is not a full principal, or that names no OAuth
  client, is left unstamped, so Simple OAuth scope and client
  fallback still applies and a governed call still fails closed.
  Sealed tokens are unchanged. A JSON:API or GraphQL HTTP call
  refuses a missing principal only when the request already carries
  a validated bearer. A role-fallback session on those paths is
  unchanged. GraphQL operations and `/drupal-mcp/context` refuse a
  call that has no verified principal or tenant. If writing the
  denial row fails, the caller still gets that denial rather than
  an uncaught error. `drush mcp-sentinel:sql-query` has no bearer:
  a local invocation stays on the profile SQL guard, and a sealed
  job principal is still checked. Other `mcp-sentinel:*` commands
  stay operator commands. `drush sql:query`, `sql:cli`, `sql:dump`,
  and `php:eval` still cannot be governed.
- Governed tool plugins resolve deny-explainer, exfiltration-guard,
  audit-logger, and rate-limiter services once in
  `McpGovernedToolBase::create()` (`$governanceDenyExplainer`,
  `$governanceExfiltrationGuard`, `$governanceAuditLogger`, and the new
  `$governanceRateLimiter`). `McpEntityToolTrait` helpers use those
  properties. `McpStatusToolBase` no longer duplicates the
  exfiltration-guard field. Denial messages, audit rows, and
  rate-limit outcomes are unchanged.

## [2.34.1] - 2026-10-12

### Fixed
- [#3630399](https://www.drupal.org/project/mcp_sentinel/issues/3630399):
  A nested replacement no longer fails with 409 when the kept child's
  pinned revision stores `revision_translation_affected` as NULL for a
  translation. Entity Reference Revisions rewrites the kept child's parent
  pointer in place, and core recomputes that flag on the save, so an
  unaffected translation read as affected and the guard treated it as a
  real change. The flag is now restored with the parent pointer and the
  translation changed time. Because an entity save recomputes a NULL flag,
  the restore writes the stored value back directly, inside the draft
  transaction, so a rollback still undoes it. The guard still fails the
  save for a flag change that arrives without a pointer rewrite. A
  functional test forces a rollback and checks that every stored row of
  the kept child, in both languages, reads as published afterwards.

## [2.34.0] - 2026-10-09

### Changed
- [#3629706](https://www.drupal.org/project/mcp_sentinel/issues/3629706):
  Governed tools declare `access mcp sentinel context` on their Tool API
  definition. MCP Server Tool Bridge checks that permission when it builds
  `tools/list`, so an account that cannot run a Sentinel tool is no longer
  shown it. A tool that declares its own permission keeps it and must also
  hold the context permission before the catalog lists the tool. The Tool API
  floor is 1.0.0-beta11, which adds the input-free permission check.
  Readiness, scope and IP gates are unchanged at execution. There is no
  database update. Sites must be on Tool API 1.0.0-beta11 or newer.

## [2.33.0] - 2026-10-08

### Added
- [#3629250](https://www.drupal.org/project/mcp_sentinel/issues/3629250):
  Two settings control when chain evidence goes stale.
  `evidence_stale_after` is how many seconds a verify stays current
  (default 86400, minimum 300). `evidence_stale_rows` is how many governed
  rows may land after a verify before it is stale (default 0, meaning any new
  row). The defaults keep the previous behaviour. A site with steady agent
  traffic can raise the row count so the dashboard stops reading
  `chain_stale` minutes after every verify. Both settings are on the settings
  form under Audit. The age limit also bounds which Audit Chain scheduled run
  Sentinel adopts. Critical chain conditions are unchanged. Update 10028 adds
  the defaults to existing sites.

## [2.32.0] - 2026-10-07

### Added
- Successful Read and Explain tool results include
  `_mcp_sentinel_untrusted_read` with `class: untrusted_data` and
  `instructions: false`. The marker says the result is data. It grants no
  permission, and a payload cannot remove or replace it. The marker counts
  toward the profile response-size cap; a read that exceeds the cap after the
  marker is refused and the payload is not returned. Write, trigger, and
  failed results omit it. This is not jailbreak detection.

### Fixed
- Context and the site-context tool report `allowed_formats` on `text`,
  `text_long`, and `text_with_summary` fields. The value is the list of
  enabled format IDs. An empty list means the field does not restrict
  formats. Non-text fields omit the key. Disabled checkbox values (`0`)
  are not reported as formats. A content-tier token can read this list
  from `GET /drupal-mcp/context` without `administer node fields`.
- [#3628712](https://www.drupal.org/project/mcp_sentinel/issues/3628712):
  Creating a translation on a moderated node that has no published revision
  is refused before anything is written. The dry run reports the same
  refusal. The revision table, the live revision, and the alias stay as
  they were. A node that already has a published revision is unchanged.

## [2.31.1] - 2026-10-06

### Fixed
- [#3628729](https://www.drupal.org/project/mcp_sentinel/issues/3628729):
  A nested paragraph replacement on a translatable paragraph no longer
  rolls back when saving the new parent advances the kept child's
  `content_translation_changed` field. That timestamp is restored with
  the parent pointer, on every translation. A timestamp change on its
  own, a new revision, or any other field change still rolls the draft
  back.

## [2.31.0] - 2026-10-05

### Added
- [#3628672](https://www.drupal.org/project/mcp_sentinel/issues/3628672):
  Every webhook delivery attempt sends `X-MCP-Timestamp` (unix seconds at
  send time), `X-MCP-Delivery` (the delivery log row id) and, when the
  endpoint has a signing secret, `X-MCP-Signature-256`: `sha256=` and the
  hex HMAC-SHA256 of `{timestamp}.{raw body}`. A receiver can check
  freshness on the signed send time and dedupe on the delivery id, so a late
  first attempt or a retry is no longer rejected for carrying the event
  time. The stored payload, its body `timestamp` and `X-MCP-Signature` are
  unchanged. The README documents the headers and the recommended receiver
  check.

## [2.30.1] - 2026-10-05

### Fixed
- [#3628667](https://www.drupal.org/project/mcp_sentinel/issues/3628667):
  After a manual verify reports the disclosed historical exception, a newer
  Audit Chain scheduled run that classifies the same exception refreshes the
  evidence. Governed writes after the manual verify no longer leave the chain
  reported as `chain_stale` while Audit Chain keeps confirming it. A newer run
  that finds a new break, a missing successor or a failing successor still
  reports `chain_broken`. A stored critical verify is never downgraded.

## [2.30.0] - 2026-10-04

### Added
- [#3628266](https://www.drupal.org/project/mcp_sentinel/issues/3628266):
  Governed draft routes cover content-moderated reusable library items and
  custom blocks. `PATCH .../mcp-draft` opens the first unpublished forward
  revision with `If-Match: "<live>"` and continues one with
  `If-Match: "<live>:<working>"`. The published default revision and its
  paragraph pins stay unchanged. `GET .../mcp-translations` lists the same
  draft operations as for nodes when the bundle is translatable.
- [#3628267](https://www.drupal.org/project/mcp_sentinel/issues/3628267):
  A node draft can replace one nested paragraph in the same save.
  `meta.mcp_nested_replacement` names the published parent and the new
  child list (`keep`, `replace`, or `insert`). A child left off that list
  stays on the published parent and is not deleted. The published revision
  and its paragraph pins stay unchanged. `GET .../mcp-translations` lists
  `nested_replacement` on nodes.

## [2.29.1] - 2026-10-04

### Fixed
- [#3628233](https://www.drupal.org/project/mcp_sentinel/issues/3628233):
  A denial logged with `logSurvivingRollback()` keeps the caller who was
  refused. The uid, client IP, user agent, `X-MCP-Client` value, request
  time and policy digest are captured when the write is deferred, and the
  row is written as that caller after the transaction ends. A streamed
  response that ends the transaction later, under another account or with
  no request on the stack, no longer changes who the row names. A refusal
  with no attested policy records a NULL digest.
- `mcp_sentinel_server` logs `denied_access` (HTTP status and reason only)
  for MCP Server authorization refusals. It listens for MCP Server's
  authorization-denied event, which no MCP Server release includes yet;
  until one does, the listener never runs.

## [2.29.0] - 2026-10-03

### Changed
- Docs and CI comments now match the PHP 8.2 floor already declared in
  `composer.json`: the base module and approval services run on 8.2;
  `mcp_server` / `mcp_sentinel_server` tests stay on 8.3. The GitHub
  `composer audit` job installs the module into a Drupal scaffold and
  can fail the gate.
### Added
- [#3627742](https://www.drupal.org/project/mcp_sentinel/issues/3627742):
  A governed node draft can carry field changes for the paragraphs the node
  references, in the same save as the node fields. Send them as
  `meta.mcp_components` on `PATCH .../mcp-draft`: a list of
  `{ type, id, attributes }`. Sentinel changes the referenced paragraph
  objects and saves the node once, so each changed paragraph becomes a new
  revision that only the draft points at. A paragraph that changed while the
  request was prepared is a 409. This is what the node edit form
  does. The live revision keeps its pins, and the save rolls back if a live
  pin moves.
- `PATCH .../mcp-draft` with `If-Match: "live"` opens the first working copy
  from live when none exists. It covers the default language of a
  content-moderated entity and needs an unpublished `moderation_state`. A working copy that already exists is a
  409.
- The translation inventory lists `open_draft` and `draft_components` under
  `operations`, so clients can detect both.

### Notes
- Component changes are refused for paragraphs the draft does not reference
  directly (nested or unrelated), for reference fields and paragraph
  bookkeeping such as `status`, for translation drafts, for paragraphs held by
  a translatable reference field, and when the same request changes the
  paragraph reference field itself.

## [2.28.2] - 2026-10-03

### Notes
- Path B is not claimed. The 1.x tip is a prerequisite pin for Path B
  auth, not a public HTTPS cut. It already carries the sealed-token mint
  UI, admin status strip, and deny-path explain from
  [#250](https://github.com/Wilkes-Liberty/mcp_sentinel/pull/250)
  (2.27.0), plus later reveal-store and GitLab CI pins. Tag and
  drupal.org publish stay with the operator.

### Fixed
- [#3627731](https://www.drupal.org/project/mcp_sentinel/issues/3627731): A
  disclosed Audit Chain historical exception is a documented warning
  (`historical_exception`), not the critical `chain_broken` condition. It
  applies only when Audit Chain classifies the failure as that exception: the
  break is the disclosed row and the recovery successor verifies. A missing
  successor, `segment_ok` FALSE, or a different break stays critical.
  Whole-history verification stays unsuccessful, so posture is never clear
  and the verify command still exits non-zero. A verify older than a day, or
  one that predates new audit rows, reads as stale. A newer Audit Chain
  scheduled run that finds tampering outside the exception overrides a
  stored exception and is critical. Before the first
  Sentinel verify, a fresh Audit Chain scheduled run with that
  classification replaces `chain_unverified`. Audit Chain versions without
  recovery segments are unchanged.

## [2.28.1] - 2026-10-02

### Changed
- Drupal.org GitLab CI: cspell is a required job. The previous-major
  composer lane stays off (`OPT_IN_TEST_PREVIOUS_MAJOR=0`) because the
  Drupal 10 image is PHP 8.1 and this module's runtime chain needs
  php>=8.2/8.3 plus ext-sodium. If a schedule or UI form opts the lane
  in, the job is pinned to PHP 8.3 and allowed to fail so it cannot
  send Pipeline Failed mail. The Drupal 10.6 floor stays on GitHub
  Actions.
- The sealed-token kernel test pins the reveal-store expiry to the
  120 second collection lifetime. Runtime behavior is unchanged.

## [2.28.0] - 2026-10-01

### Added
- [#3627557](https://www.drupal.org/project/mcp_sentinel/issues/3627557): A
  policy profile can let agents schedule publishing without being allowed to
  publish now. With Scheduler Content Moderation Integration installed, the
  new *Allow scheduled publishing* setting (`allow_scheduled_publish`, off by
  default, per-type override `entity_rules.<type>.allow_scheduled_publish`)
  decides governed scheduled publish and unpublish states instead of the
  role's transition permissions. When on, the state must be a workflow
  transition from the current state and at or below the maximum moderation
  state, and its date must be in the future, since Scheduler acts on a past
  date in the same save; each one is audited as `scheduled_transition`.
  *Deny publishing* still refuses an immediate publish, and under it a
  governed save no longer lets Scheduler publish an overdue schedule in the
  same save; cron publishes it. Human traffic keeps SCMI's behaviour.
  New `McpPolicyProfileInterface::allowsScheduledPublishForEntityType()`.
  Update 10027 adds the setting, off, to existing profiles.

### Changed
- With Scheduler Content Moderation Integration installed, a governed write
  that sets or changes a scheduled state is now refused unless the profile
  turns on *Allow scheduled publishing*, even when the agent's role holds the
  transition. Sites that relied on agents scheduling through role permissions
  must turn the setting on.

### Fixed
- Sealed-token reveal stores the copy-once secret in a private tempstore
  that expires after 120 seconds. `PrivateTempStoreFactory::get()` accepts
  only the collection name, so the lifetime is set on that factory.
- The reveal page sends `Cache-Control: private, no-store` after core's
  finish-response subscriber, which otherwise replaces that header on
  cacheable HTML.
- Cron skips sealed-token pruning when the table is not installed yet, so
  a cron run between deploy and the database update does not fail.

## [2.27.0] - 2026-10-01

### Added
- Admin MCP status strip on the governance dashboard and settings form.
  Shows whether the master switch is on, which agent clients are
  designated, source-governance readiness with the failing gate in plain
  language, the last whoami or readiness signal, and a link to add an
  agent client.
- Sealed-token mint form at Configuration → MCP Sentinel → Sealed tokens.
  Tokens are short-lived, bound to a designated client, shown once, and
  revocable. The secret is not stored and is not shown again after the
  reveal page.
- Tool and readiness denials name the policy or rule and say whether
  widening access would change the result. Widening is never automatic.
  The README shows a specific denial beside one that only says denied.
  Denial text does not include secrets.

### Fixed
- The sealed-token mint form uses serializable form services. Denial text
  includes the stay-denied verdict. Update 10026 is covered. Sealed tokens
  are limited to MCP, JSON:API, and GraphQL routes. The reveal response is
  `private, no-store`. Verification re-checks the consumer. Status-strip
  links require access to the target route.
- [#3627189](https://www.drupal.org/project/mcp_sentinel/issues/3627189): Creating a Spanish draft on a node that already has a pending
  English working copy no longer returns a false HTTP 409 claiming the
  translation already exists. The save lock re-reads the stored working
  revision instead of the in-memory object that `addTranslation()` already
  mutated. A language that is actually present on live or working is still
  409. Stale If-Match and live/working preservation are unchanged.

## [2.26.0] - 2026-10-01

### Added

- #3626879: When more than one language is pending, draft writes, preflight,
  and the translation inventory return `meta.multi_pending` and a
  `multi_pending_publish` notice that publishing one language in the UI
  drops the others. The status report lists those nodes. This is core
  revision behavior; Sentinel surfaces it rather than hiding it.
- Dashboard charts no longer fill the page when a row holds one chart.
  Chart grids use fixed-width tracks, the audit log chart strip is a grid,
  Charts API elements set a 200px height, and canvas and SVG charts are
  capped at 200px tall. The grid and caps are in a new
  `mcp_sentinel/charts` library, which the dashboard library depends on
  and the audit log attaches.

### Fixed
- #3627208: The site-wide urgent banner is inset by the admin navigation
  sidebar, so its message is not hidden under the sidebar. Dismiss is a
  labeled button on each condition.
- #3626610: `GET .../mcp-translations` reports each language from its latest
  translation-affected revision (`working_vid`), not only from the tip
  working revision. After revise-over-working, a language whose draft sits
  on an earlier revision is no longer shown as `moderation_state: published`.
  Adding a translation onto a working draft enforces that same not-affected
  split, so Drupal 10 does not leave the carried draft affected and then
  refuse to continue it.
- #3626919: The default language can be drafted when the working copy holds
  only a translation draft. Revise accepts `X-MCP-Draft-Langcode` for the
  default language with `If-Match: "live:working"`, using the same stale-id
  and live-text guards as translation revise-over-working. Continue restores
  draft moderation only when that carried translation is not affected and
  its moderation state is published. Other default-revision states stay
  refused.
- #3626610: Translation inventory checks view access on the requested
  translation. A caller who can view the default language does not receive
  another language's title or moderation metadata.
- #3626879: The status report selects at most 200 forward revisions in SQL,
  newest revision first, instead of loading every node and media row.

## [2.25.5] - 2026-09-30

### Changed
- Support PHP 8.2 for the base module and approval services by retaining
  constant values without PHP 8.3-only type declarations. Optional transport
  dependencies retain their own PHP requirements.

## [2.25.4] - 2026-09-30

### Removed

- Unused dark-shipped typed decision types: `McpDecision`,
  `McpDecisionOutcome`, and unused `McpDecisionReason` cases
  (`always_gated`, `approval_required`, `not_gated`,
  `superuser_refused`, `manifest_unsealed`,
  `postcondition_discrepancy`). Live reason codes used as strings
  by `McpManifestBinder` and `McpApprovalExecutor` stay. The
  approval gate remains boolean `requiresApproval()`; `decide()`
  is not added.

## [2.25.3] - 2026-09-29

### Changed
- DEV-735: Docs-only pull requests skip the PHPUnit, Functional, phpcs,
  and PHPStan matrix; cspell still runs. Same path-filter pattern as
  webcms and ui.

## [2.25.2] - 2026-09-29

### Fixed
- The site-context tool now includes content-type and vocabulary
  `description` so its payload matches `/drupal-mcp/context`. Both
  surfaces share `McpSiteSchemaBuilder` and still apply their own
  egress ceilings.

## [2.25.1] - 2026-09-29

### Changed
- #3626616: A leading unsigned prefix followed by signed rows is a dashboard
  warning. Those rows stay in the log and are not re-signed or deleted.
  Whole-history verification stays unsuccessful, and the posture stays
  not clear. An edited signed row, a missing signing key, an unsigned
  row after the signed successor, a foreign seal, and a stored result
  without the prefix flag remain a critical chain failure.

### Fixed
- Apply the MCP Server beta floor to the server dependency and identify Tool
  Bridge by its extracted project. The Bridge has an independent 1.x version
  line; comparing it to a 2.x server floor incorrectly blocks update requirements
  (#3624538).

## [2.25.0] - 2026-09-28

### Fixed
- A published translation can now be drafted when the node already has a
  working copy, for example an English draft. Before, revise refused with
  "A working copy already exists. Continue that draft", and continuing the
  translation refused because it is still published on the working copy, so
  the language could not be drafted at all. Revise now accepts
  `If-Match: "live:working"`, builds the new forward revision on the named
  working copy, and drafts only the requested language. The other
  languages' drafts carry forward, and each stays the latest revision that
  affects its own language, so editors and publishing still find it. The
  live revision is unchanged.
- `GET .../mcp-translations` lists `revise_over_working_copy` in
  `operations`, so clients can tell hosts that accept a named working copy on
  revise from older ones.
- Revise over a working copy is refused when that working copy's text for
  the language differs from the published translation, so older copy is not
  carried forward. The comparison covers the language's translatable stored
  fields and ignores revision metadata, timestamps, publishing status, and
  moderation state.
- Error messages no longer send callers in a loop: an unnamed working copy
  on revise asks for both revision IDs, and continuing a translation that is
  still published on the working copy points to revise.

## [2.24.4] - 2026-09-28

### Fixed
- The dashboard urgent banner now treats an empty webhook signing-key
  value the same way the status report and worker already do: a declared
  `secret_key` whose Key entity is missing or resolves empty is
  `endpoint_key_unresolvable`. An empty `secret_key` remains unsigned by
  design. Both surfaces share `webhookEndpointSigningIssues()`.

## [2.24.3] - 2026-09-24

### Fixed
- Settings Save no longer drops `complete_ratio` or `entity_type` from a
  YAML-tuned `bulk_read` anomaly rule. The editor exposes `signal` but not
  those keys; they are now copied from the stored rule of the same id, the
  same way the profile form keeps non-delete `entity_rules` keys.

## [2.24.2] - 2026-09-23

### Fixed
- #3625509: Governed draft writes (continue, create, and revise) store the
  submitted `revision_log`. Before, the log was dropped and the new revision
  kept the message of the revision it was cloned from. A write without a log
  now clears it. A log that is not a string is a 400. Changing the log needs
  edit access to the field, as core JSON:API requires.
- #3625509: Continuing a draft with `X-MCP-Draft-Langcode` set to the default
  language is no longer treated as a translation write, so shared
  (untranslatable) fields and paragraph structure stay editable on the default
  language of a multilingual node. The 409 for a multilingual draft sent
  without the header now names the default language to send.

## [2.24.1] - 2026-09-23

### Fixed
- #3625484: Set draft translation source metadata when media or nodes use native
  author and created fields. Image translations with shared files can now save
  independently translated alt text without an undefined-language error.

## [2.24.0] - 2026-09-23

### Added
- #3625483: `POST .../mcp-draft/translations` accepts `X-MCP-Draft-Mode: revise`
  to open an unpublished forward draft over a translation that is already
  published on the live default revision. The live revision, its other
  languages, and the alias stay unchanged. If-Match uses the same live and
  working pointers as create. A working copy is 409. Omitting the header keeps
  create, including the existing 409 when the language already exists.
  Translation inventory advertises `revise_published_translation`. The
  entity_save audit row records `translation: revise`.

## [2.23.2] - 2026-09-21

### Fixed
- #3624679: Declare the default settings language so strict configuration validation accepts the translatable dashboard broadcast message.

## [2.23.1] - 2026-09-19

### Changed
- #3624538: Composer requires `drupal/tool` `^1.0.0-beta8` instead of `*`.
  GraphQL Compose Codegen MCP already needs that floor; a looser constraint
  could install an older Tool API that does not satisfy it.
- #3624538: `mcp_sentinel_server` depends on `mcp_server_tool_bridge`
  2.0.0-beta3 or later. A stale bridge from before the plugin-directory move
  answers HTTP 200 with zero tools. The test dependency on
  `drupal/mcp_server` uses the same floor.

## [2.23.0] - 2026-09-19

### Security

- A governed config save no longer writes secrets into the audit log. The
  `config_save` diff masked only top-level keys named on the profile and
  JSON-encoded everything else, so saving a Key entity with the config provider
  wrote its `key_value` into the append-only chain, and so did any module config
  holding a password, token or API key in a nested map. Values under a sensitive
  key name are now masked at any depth, and secret-bearing objects (`key.key.*`,
  `encrypt.profile.*`, `simple_oauth.*`, `consumer.*`) record changed paths
  only. `mcp_sentinel_config_get` applies the same rules to what it returns, and
  the display payload of a queued config change no longer holds the values.
  The reviewer's diff shows structure only for a secret-bearing name, and a
  failure to record an approval request no longer logs the storage exception
  text, which repeated the payload.
  ([#3624462](https://www.drupal.org/project/mcp_sentinel/issues/3624462))
- `mcp_sentinel_config_set` refuses a write to a secret-bearing config name
  outright, with one fixed message. It is never validated, queued or saved.
  A queued config change holds its real values in the sealed manifest until the
  request is decided and purged, so such names must not reach the queue. See
  `docs/UPGRADE.md`.
  Rows already written are not rewritten: the chain is append-only. Rotate any
  secret a governed agent saved through config before this release.
  ([#3624462](https://www.drupal.org/project/mcp_sentinel/issues/3624462))
- New settings `audit_sensitive_config_keys` and
  `audit_secret_config_prefixes` add names and prefixes to the built-in lists.
  They cannot remove a built-in entry. Update `10025` seeds both, empty.
  ([#3624462](https://www.drupal.org/project/mcp_sentinel/issues/3624462))

### Fixed

- `McpEntityToolTrait::checkResponseSizeCap()` is back, with the signature and
  behaviour it had in 2.22.0. 2.22.1 removed it as unused. GraphQL Compose
  Codegen's MCP submodule calls it, so with 2.22.1 installed its three tools
  (inspect, diff, preview) answered every request with "Schema operation
  refused". Access checks still passed and the tools were still listed.
  ([#3624445](https://www.drupal.org/project/mcp_sentinel/issues/3624445))
- `drush mcp-sentinel:setup --require-oauth` is accepted again. The flag still
  does nothing: OAuth stays required unless
  `--allow-unauthenticated-development` is passed. 2.22.1 removed the
  declaration and Drush then rejected the option, which stopped provisioning
  scripts that pass it.
  ([#3624445](https://www.drupal.org/project/mcp_sentinel/issues/3624445))
- `mcp_sentinel_config_set` validates the object a write would produce before
  it saves it or queues it for approval. It runs typed-config validation on the
  merged data, then the config import validators for that one object, as core's
  single-object import does. Before this, the tool saved values the owning
  module would refuse on import and reported success. A refused write names the
  property paths and a reason code, never a submitted value, and is audited as
  `denied_access`. The approval executor validates a queued change again when it
  is approved. See `docs/UPGRADE.md`.
  ([#3624441](https://www.drupal.org/project/mcp_sentinel/issues/3624441))
- A failed config save or approval-gate error no longer returns the exception
  message to the caller. The message could repeat submitted values. The
  exception class and location are logged instead.
  ([#3624441](https://www.drupal.org/project/mcp_sentinel/issues/3624441))

### Added

- Read-only status tools: `mcp_sentinel_governance_status`,
  `mcp_sentinel_effective_limits`, `mcp_sentinel_audit_metrics`,
  `mcp_sentinel_role_audit`, `mcp_sentinel_urgent_conditions`, and
  `mcp_sentinel_my_approvals` (approval submodule). They report codes, counts
  and limits. They do not return secrets, personal data, payloads or URLs.
  They are optional: setup registers them when the plugin is compiled, and a
  site that has not registered them stays ready. Role audit requires
  `administer mcp sentinel`. Approvals lists only the acting account's
  requests.
  ([#3624475](https://www.drupal.org/project/mcp_sentinel/issues/3624475))
- Policy-profile setting `allow_schemaless_config_write` (default `false`). A
  config name that has no schema cannot be validated, so a governed write to it
  is refused unless the profile turns this on. Update `10024` adds the key to
  existing profiles at `false`.
  ([#3624441](https://www.drupal.org/project/mcp_sentinel/issues/3624441))

### Changed

- The protected members of `McpGovernedToolBase` and `McpEntityToolTrait` are
  documented as API for tool authors in other projects and tagged `@api`. A
  new test module, `mcp_sentinel_downstream_test`, ships a tool in another
  namespace that calls each helper. `McpDownstreamToolContractTest` executes it
  and compares the declared members with a pinned list, so removing or
  renaming one fails this project's tests.
  ([#3624445](https://www.drupal.org/project/mcp_sentinel/issues/3624445))

## [2.22.1] - 2026-09-18

### Changed

- Operator docs and the settings-form `agent_scopes` fallback now match shipped
  2.22: four OAuth scopes (`mcp_read` / `mcp_write` / `mcp_config` /
  `mcp_config_read`), approval defaults `delete` / `config_import` /
  `module_disable`, draft continuation on node and media, audit queries against
  `audit_chain_log` (channel `mcp_sentinel`), publish gate as `McpDenyPublish`
  plus the presave backstop, and leftover webhook keys cleared by update
  `10022`.

### Removed

- Unused `mcp-sentinel:setup --require-oauth` flag (OAuth stays required
  unless `--allow-unauthenticated-development`), the unused
  `ToolScopeResolver` wrapper, the unused `McpApprovalGate::decide()` and
  `McpEntityToolTrait::checkResponseSizeCap()` helpers, and unreferenced
  `.mcp-sentinel-rows*` admin CSS. Setup and teardown now share
  `McpToolScopeResolver::REQUIRED_TOOLS` / `OPTIONAL_TOOLS`.

### Fixed

- Kernel coverage now asks MCP Server's tool plugin manager whether
  `mcp-sentinel:setup` registrations are in the catalog (`tool_api__<id>`).
  Tool API discovery alone stayed green when a mismatched Tool Bridge left
  `tools/list` empty.
  ([#3624392](https://www.drupal.org/project/mcp_sentinel/issues/3624392))

## [2.22.0] - 2026-09-16

### Fixed

- Install and seed the Audit Chain 1.7.2 mutex in shared kernel fixtures,
  including audit-store recovery tests (#201).

- Keep request and page flood-event names within Drupal's 64-byte limit for
  long policy, principal and tool identifiers. Existing valid names stay
  unchanged; database-backed legacy counters retain their timestamps and
  expiration during update 10023.
  ([#3623827](https://www.drupal.org/project/mcp_sentinel/issues/3623827))

### Added

- Account-aware Tool Bridge discovery uses the same source permission, scope,
  readiness, and IP gates as execution. Module-owned tools can add input-free
  policy restrictions; SQL discovery requires the account's raw-SQL capability.
  ([#3623815](https://www.drupal.org/project/mcp_sentinel/issues/3623815))

- A module-owned `mcp_sentinel_sql_query` Tool API action shares governed SELECT
  execution with `mcp-sentinel:sql-query`. The action resolves the authenticated
  account's policy and repeats source access checks on direct execution.
  ([#3623815](https://www.drupal.org/project/mcp_sentinel/issues/3623815))

### Changed

- Governed SELECT requires finite request, row and response-byte budgets, bounds
  statements to 4096 bytes, and applies DLP to returned rows on both adapters.
  Failures and audit outages return no records. Existing CLI profile selection
  remains available; Tool API callers cannot select a policy.


## [2.21.1] - 2026-09-16

### Removed
- **Leftover single-URL webhook keys.** Update `10022` clears
  `webhook_enabled`, `webhook_url`, `webhook_secret`, `webhook_secret_key`,
  and `allow_internal_webhook_urls` from `mcp_sentinel.settings` after
  `webhook_endpoints` is populated or the legacy URL is empty. Those keys
  are gone from the config schema. Delivery still reads only
  `webhook_endpoints`. Update hooks `10001` and `10008` stay as the
  upgrade path for sites that have not reached them yet.

## [2.21.0] - 2026-09-15

### Changed
- **Operator identity for SIEM and webhooks.** Docs and
  `drush mcp-sentinel:status` now name the live `audit_chain` logger
  (`audit_chain_event`) and enabled `webhook_endpoints`. The unused
  `logger.channel.mcp_sentinel_audit` service is removed. The settings form
  no longer edits leftover `webhook_enabled` / `webhook_url` /
  `webhook_secret_key` / `allow_internal_webhook_urls`; those keys stay in
  schema and update hooks `10001`/`10008` for existing sites, and are
  omitted from new install YAML.

## [2.20.0] - 2026-09-11

### Added
- **Governed draft translation for media entities (#3622412).** The
  draft-translation surface now serves media bundles: `POST
  .../mcp-draft/translations`, `PATCH`/`GET .../mcp-draft`, and `GET
  .../mcp-translations` on `/jsonapi/media/{bundle}/{uuid}`. The translation
  lives on an unpublished forward revision, same as nodes; translatable
  `name`, caption, and image `alt`/`title` are copied onto it. The live
  default revision and its file reference stay unchanged, a different file
  target is refused, and a bundle not enabled for content translation is
  refused with 400 before any write. The node-only guard, storage lookup, and
  row lock in the draft controller now derive from the entity type, so the
  node contract is unchanged.

## [2.19.0] - 2026-09-11

### Added
- **Governed audit rows stamp translation identity (#189).**
  `entity_save` and `evidence_precommit` metadata include `langcode` for
  content entities. Adding a language also sets `translation: create` and,
  when the field exists and is non-empty, `source`.
  `content_translation_outdated` is recorded in `changes` when it flips
  instead of being skipped as bookkeeping. Omit-new-keys matches previous
  rows; sites without `content_translation` keep the prior shape.

- **Translation inventory includes core outdated/source (#187).**
  `GET .../mcp-translations` passes through `content_translation_outdated`
  and `content_translation_source` when those fields exist on the
  translation. They are omitted when absent — the payload does not invent
  `outdated: false`.

### Changed
- **Untranslatable `moderation_state` cannot be changed on a langcode
  write (#187).** Translation drafts no longer exempt `moderation_state`
  from the untranslatable-field guard. When the field is not translatable
  on the bundle, the write is refused so a Spanish draft cannot move the
  shared workflow state. Omit `X-MCP-Draft-Langcode` to change a shared
  state. Per-language moderation still works when the field is
  translatable.

## [2.18.0] - 2026-09-11

### Security
- **Governed writes honour contrib Content Lock (#3622400).** A human
  opening the entity edit form writes contrib `content_lock`, not
  `mcp_sentinel_content_locks`. The shared write-precondition contract
  now consults that module when it is installed: an active contrib lock
  held by a different uid is the same `content_lock_conflict` as a
  Sentinel lock held by another actor (JSON:API 422 / unvalidated abort).
  The acting principal's own contrib lock does not block it. Ungoverned
  traffic stays ungated. The "break content lock" permission is not
  honoured on the governed path. Content Lock remains optional — no new
  hard dependency.

### Fixed
- **Content Lock 8.x-2.x no longer 500s every governed write (#3622402).**
  The #3622400 consult called `fetchLock($entity)` (the 3.x API). 2.x
  requires `($entity_id, $langcode, ...)`. Drupal 10.6 can still install
  2.x; `method_exists` is true on both, so the first PATCH threw
  ArgumentCountError even when nothing was locked. The consult now
  dispatches on the number of required parameters and treats a TypeError
  as "no editorial lock" rather than taking down the write plane.

## [2.17.0] - 2026-09-10

### Fixed

- Require a paragraph draft state token to reject stale in-place updates. Refuse shared-status translations and unexpected new paragraph revisions instead of repinning hosts without concurrency preconditions.

### Added
- Governed unpublished **paragraph field-value** translation and **image alt**
  on the draft-translation surface (#181).
  `POST /jsonapi/paragraph/{bundle}/{uuid}/mcp-draft/translations` adds an
  unpublished translation on the paragraph revision the host already pins.
  `PATCH` / `GET …/mcp-draft` take `If-Match: "<paragraph revision ID>"` and
  `X-MCP-Draft-Langcode`. English live ERR UUID+vid pins and default-language
  paragraph text stay unchanged. Nested children translate without retargeting
  the parent ERR field. Shared-status paragraphs are refused without changing
  host references. Paragraph PATCH requires the previous draft state token.
  Canonical paragraph
  PATCH of a published-host child is still redirected or refused. A
  translatable image field may change alt/title when the file target is
  unchanged; replacing the file is still refused. Node-only translation
  create/update is unchanged.

## [2.16.0] - 2026-09-10

### Added
- Governed draft **translation** create, read, and continuation (#176).
  `POST .../mcp-draft/translations` adds a target language as an unpublished
  forward revision. `PATCH` / `GET .../mcp-draft` take `X-MCP-Draft-Langcode`
  to continue or read that translation. `GET .../mcp-translations` reports
  live and working languages. Live English revision id, title, body, status,
  and alias stay unchanged. Repeated create, stale `If-Match`, publish
  attempts, and shared-structure changes are conflicts or refusals, not
  overwrites. Single-language draft continuation is unchanged. Paragraph
  field-value translation remains out of scope.

### Changed
- Library definitions use a module version string (`2.x`) instead of Drupal
  core's `VERSION` token.

## [2.15.3] - 2026-09-10

### Fixed
- Governance dashboard charts no longer disappear when `charts` is
  enabled without a library plugin. `McpChartRenderer` keeps the
  inline-SVG fallback unless a Charts library (for example
  `charts_chartjs`) is actually available, so the six dashboard
  widgets render instead of "No charting library found".

### Changed
- Governance dashboard CSS consumes Gin color tokens when present
  (`--gin-color-primary` and related) so a branded admin theme can
  restyle the six charts without a module override. Claro keeps the
  previous generic fallbacks.

## [2.15.2] - 2026-09-09

### Changed
- GitHub CI caches Composer downloads and runs `BrowserTestBase` on Drupal 11
  only. Unit and Kernel still cover Drupal 10.6, 11.3 and 11. The drupal.org
  GitLab pipeline still runs the full suite.

## [2.15.1] - 2026-09-08

### Fixed
- Governed draft continuation no longer wraps validation in the exclusive
  write transaction (d.o #3621022). A no-save preflight and the subsequent
  write succeed on unpatched PostgreSQL when node grants and node-reference
  fields cause nested SELECTs (core #2920527). Preconditions are re-checked
  under the row lock before save. Publishing, alias, and live-revision
  guarantees are unchanged.

## [2.15.0] - 2026-09-05

### Added
- Governed node draft continuation with live/working revision preconditions
  and a non-saving validation mode (d.o #3621022). Updates create a new
  unpublished forward revision. Existing history and the live revision remain
  intact. Publishing, alias changes, non-revisionable field changes, and
  translated drafts are refused on this endpoint.

## [2.14.0] - 2026-08-27

### Added
- **Site-issued access tokens carry client_id and azp (d.o #3619398).**
  simple_oauth access tokens had no client identity claim, so an
  external resource server that keys grants on `azp ?? client_id`
  could never entitle them. `hook_simple_oauth_private_claims_alter`
  now fills `client_id` and `azp` from the consumer identifier. aud
  remains the consumer id: that is a registered claim simple_oauth
  sets with `permittedFor()` and skips from this hook, so RFC 8707
  resource audience support stays upstream. No matching simple_oauth
  issue was in that queue. This does not by itself unlock
  site-as-issuer entitlement at an audience-validating resource
  server.

### Fixed
- **Invalid bearer on /drupal-mcp/* is JSON, not the HTML 401 page
  (d.o #3619396).** Anonymous readiness was already 403 JSON. A
  malformed or unknown bearer was refused earlier by the
  authentication provider and rendered core's HTML Unauthorized
  page. The same refusal body (`MCP access is denied.`, reason
  `unauthenticated`) now covers HTTP 401 on `/drupal-mcp/*` except
  the public health probe, and `WWW-Authenticate` is preserved.
  Kernel tests prove both deny shapes. No security change: the deny
  was already fail-closed.

## [2.13.2] - 2026-08-26

### Security
- **DEV-435: readiness anonymous deny is 403 JSON, not a login
  bounce.** `GET /drupal-mcp/readiness` with `_user_is_logged_in`
  never reached the controller: Drupal converted that deny into
  `302 Location: /user/login`. Connector verify followed the
  redirect; login HTML is 200; `principal_auth` still failed. The
  route keeps `_permission: 'access mcp sentinel context'` (and
  oauth2 / GET-only) and no longer requires a logged-in
  principal. The controller still fail-closes uid 0 with the
  existing 403 JSON (`MCP access is denied.`, reason
  `unauthenticated`). An anonymous AccessDenied on this route is
  rewritten to the same JSON so a 403-to-login converter cannot
  bounce fetch. `/drupal-mcp/health` stays the public uptime
  probe. This is not a service-readiness or hosted claim.

## [2.13.1] - 2026-08-26

### Security
- **DEV-435: readiness refuses anonymous callers.** `GET
  /drupal-mcp/readiness` fail-closes in the controller when the caller
  is not authenticated, and the route also requires a logged-in
  principal. Granting `access mcp sentinel context` to anonymous cannot
  open the governed path. The denial uses the existing authorization
  refusal shape (403). `/drupal-mcp/health` remains the public uptime
  probe. This is not a service-readiness or hosted claim.

## [2.13.0] - 2026-08-25

### Added
- **Adversarial manifest sweep and postcondition receipt (#111 /
  d.o. #3616538, slice 6).** Proving tests cover action-manifest
  expiry (`manifest_expired`), a changed live revision
  (`target_stale`), overlapping approve attempts and a still-pending
  second consume (`idempotency_replay`). The existing evidence
  receipt now records postconditions (target id/uuid/revision,
  outcome). A sealed-vs-observed discrepancy is written onto that
  same receipt and refused (`postcondition_discrepancy`). Approval
  execution emits that correlated receipt. Who is gated is unchanged.
  Uncertain-execution reconciliation stays on #3616539.
- **Anomaly alert evidence and live bulk-read channels (d.o.
  #3616612).** A fired rule now writes a bounded `anomaly_alert`
  audit row (signal, actor uids, target entity types, rule version,
  window, threshold, outcome, count) and the same fields travel on
  the webhook payload. No credentials or payload. Governed JSON:API
  GET/HEAD documents and GraphQL field resolutions emit one
  `entity_read` per distinct entity when *Log reads* is on, so
  `bulk_read` can see those channels. Near-complete ratio, debounce
  and disabled bulk-read rules are covered. Hosted tenant
  correlation remains out of scope. No shipped Tool enumerates an
  entity collection.
- **DLP path-behaviour tests (d.o. #3617061).** Tool success context is
  proven in both directions: a classified hit that exceeds the Tool
  ceiling is refused, a hit at the ceiling is masked, and a public
  hit cannot let a restricted sibling through. The named residuals
  stay residuals: a JSON:API body is not DLP-scanned, and REST is
  not a governed surface. GraphQL coverage was already on
  `GraphqlFieldResultsAlterTest`.

## [2.12.0] - 2026-08-18

### Security
- **Live portable-policy deny (#150 / d.o. #3617702).** The attested
  bundle floor is now consulted on the live access path. Simulate
  already refused when the bundle named the operation, and a local
  deny could not be widened; `McpAccessChecker` (entity, create,
  config, JSON:API filter), the context schema document, GraphQL
  query/mutation gates, and governed raw SQL now call that same
  evaluation. Emergency deny and revoke of the active digest refuse
  live access. The client-facing reason is the stable code
  `policy_bundle_denied` (the digest stays on the audit row). Access
  results that consulted the floor carry `mcp_sentinel.policy_bundle`,
  invalidated on activate, revoke, rollback and emergency deny. An
  attested digest whose document will not verify (expired, revoked,
  tampered, or missing key) fails closed rather than allowing. Cached
  allows do not outlive the attested document's remaining TTL.

## [2.11.0] - 2026-08-17

### Fixed
- **Dashboard never reports all-clear before evidence is verified
  (#115 / d.o. #3616611).** The posture hero previously treated
  zero urgent-condition attention as "All clear" even when the
  audit hash chain had never been verified. Overall clear now
  requires a successful, non-stale verification. The dashboard
  distinguishes unknown, pending, stale, degraded, failed,
  unavailable and verified evidence states. A not-yet-verified,
  stale, failed or unavailable chain is a non-clear warning (or
  critical, when broken) with an actionable explanation that
  links to the audit log.

### Added
- **Portable policy bundles (#113 / d.o. #3616536).** A versioned
  bundle carries an immutable SHA-256 digest and an HMAC-SHA256 seal
  over that digest using the same audit-chain signing key as action
  manifests. Verify rejects invalid, revoked and expired documents.
  Activation attests the exact digest and keeps last-known-good for
  rollback. Simulate evaluates a candidate without executing; a local
  deny cannot be widened by an upstream allow. Revoke of the active
  digest arms emergency deny. Disconnected operation (no signing key)
  cannot mint or activate new authority. Provider-neutral: Drupal
  state is the only store. Every audit row cites the attested digest
  as `policy_bundle_digest` when a bundle is active (omitted when
  none is).
- **Off-hours and complete bulk-read anomaly signals (#116 / d.o.
  #3616612).** Administrators can define an operating-hours schedule
  (timezone, weekdays, start/end). A rule whose signal is `off_hours`
  fires on matching governed activity outside that window; a disabled
  schedule never fires. A `bulk_read` signal fires when distinct
  entity reads in the window meet the absolute threshold or a
  complete/near-complete ratio of the live collection. Existing
  count-based denied-access storm rules are unchanged. Hosted
  tenant/principal correlation remains out of scope.
- **Typed decision contract (#111 / d.o. #3616538, slice 1).**
  `McpDecision` is an immutable outcome plus a stable reason code,
  following `McpGovernanceReadinessReason`. Outcomes are `deny`,
  `allow`, `require_approval`, and `allow_with_obligations`.
  Obligations are valid only on `allow_with_obligations`. The
  approval gate stays boolean (`requiresApproval()`); existing
  call sites keep today's allow/hold behaviour. No production path
  requires a sealed manifest. `McpApprovalGate::decide()` was not
  wired.
- **Sealed action manifest (#111 / d.o. #3616538, slice 2).** When a
  gated operation is queued, the source may mint an HMAC-sealed
  `McpActionManifest` binding actor, OAuth delegation, normalized
  arguments, target type/id/uuid/revision, the active policy digest,
  preconditions, expiry and a single-use idempotency key. The seal
  uses the same audit-chain signing key the evidence guard fails
  closed on. A missing key stores nothing and does not change who is
  gated or what executes — the approval payload is still an unsealed
  string. Execution does not yet require a valid manifest.
- **Approval binds to one sealed manifest (#111 / d.o. #3616538,
  slice 3).** Approving a gated operation now requires a valid
  HMAC-sealed manifest: the seal is re-checked, expiry is enforced,
  the live target uuid/revision must still match, and the idempotency
  key is consumed once. The requester cannot approve their own
  request. Execution follows the sealed arguments, not a tampered
  payload. Config-plane actions are not a new gated class — only the
  operations already in the gate are bound.
- **Break-glass hardening (#111 / d.o. #3616538, slice 4).** A grant
  is HMAC-sealed and single-use. Uid 1 and any account that already
  holds an `is_admin` role cannot receive the role. A missing signing
  key refuses the grant. Changing break-glass settings is audited as
  `break_glass_configured`; use while elevated stays
  `config_save_break_glass`. An elevated operator cannot save or
  delete a policy profile and cannot turn `deny_publish` off.
- **Reviewer context (#111 / d.o. #3616538, slice 5).** The approve
  form shows the sealed action against the live target (operation,
  identity, field-level diff, obligations) before a decision is
  possible. A missing or invalid manifest hides the Approve action.
  Secret-looking config keys are redacted in the diff.
- **DLP as a classification-aware, tighten-only detector (#136 / d.o.
  #3617061).** A `dlp_patterns` row may declare an optional
  `classification` label. A hit of that pattern is data of that label:
  it may lower the effective egress ceiling for the rest of the
  response and is fully redacted when it exceeds the ceiling in force.
  It can never raise a ceiling, and it cannot invent one when none is
  set. Patterns without the key stay mask-only (the shipped defaults
  do not declare a label). GraphQL field results and Tool success
  context are scanned. JSON:API and REST field values, the context
  schema document, and governed drush SQL are named residuals
  (`dlp_jsonapi_unscanned`, `dlp_rest_unscanned`,
  `dlp_context_unscanned`, `dlp_drush_unscanned`) — there is no stable
  per-value rewrite hook on the first two, and the last two do not
  serialize entity field values. Classification type/field ceilings
  still refuse over-ceiling subjects on those surfaces.

## [2.10.0] - 2026-08-16

### Added
- **Secure-install verifier (#112 / d.o. #3616537).** `drush
  mcp-sentinel:verify` produces an evidence document for the claim that
  this install carries the secure, tenant-neutral floor. Posture checks
  always run (source contract, companions, keyed evidence, finite
  budgets, a role-bound policy, trust-role separation, no development
  fallback, tenant neutrality, classification). `--live` adds the
  hostile-input probes from the issue — allowed draft, denied
  publication, mass read, configuration change, live-content edit —
  without creating, updating or deleting content. Write gates are
  decided through the same `validate()`, access checker and
  unmoderated-redirect classifier the runtime uses. `skipped` fails the
  run; `n/a` does not. `--json` records module and Drupal versions, a
  secrets-redacted config digest, per-check outcomes and the managed
  residuals (prompt injection, operator trust). Persist-path proof of
  the same gates stays in the kernel suite against `config/install`.
  See `docs/verification.md`.

## [2.9.0] - 2026-08-15

### Added
- **Classification labels and per-surface egress ceilings (#109 / d.o.
  #3616540, part 2).** The source-side half of P4.8: which data classes may
  leave through which destination. A destination is the pair (server-resolved
  policy profile, governed surface); the governed drush SQL command becomes a
  first-class `McpGovernedSurface` case (`drush`) beside `tool`, `context`,
  `jsonapi` and `graphql`. Classification is configuration, not content
  inspection: `mcp_sentinel.settings` gains an ordered site-defined vocabulary
  (`classification_labels`, shipped `public < internal < restricted`), a
  global `classification_map` (rows labelling an entity type, optionally one
  bundle, optionally one field; unlabelled data carries the lowest label; the
  shipped map labels the identity/credential types the default profile
  already denies `restricted`), and `context_schema_label` (the schema
  document is metadata, `internal` by default). Policy profiles gain
  `egress_ceilings` — the highest label the profile may receive per surface;
  an absent surface key is no ceiling, so **an empty map or empty ceilings
  change nothing** (proven by an explicit regression test) and the mechanism
  ships dark until an operator labels data and sets ceilings. Enforcement
  reuses the part-1 seams and only ever denies more: entity `view`/`view
  label` access (evaluated after every hard P0.4 deny, which keeps winning),
  JSON:API filter access (refused type-wide when any row of the type exceeds
  the ceiling — a relationship-path filter is a value oracle), field view
  access and the GraphQL results alter (an over-ceiling field takes the same
  `[REDACTED]` placeholder as a redacted one), the JSON:API request seam
  (an over-ceiling routed resource type is refused for every method before
  the controller runs — a write echoes the entity) and the response seam
  (an over-ceiling type in `data`/`included` that survived to serialization
  is refused; an undecodable body under a ceiling is refused too), the raw-SQL
  guard (a table of an over-ceiling entity type is refused; over-ceiling
  fields are refused as columns like redacted ones), and the context endpoint
  and site-context tool (refused below the schema label; over-ceiling bundles
  are not described). Every HTTP refusal carries the stable structured code
  `classification_egress_denied` (403, JSON:API error document); every denial
  writes one bounded `classification_egress_denied` audit row per subject per
  request naming surface, profile, entity type/bundle/field, the two labels,
  the caller's declarations and the site/environment origin — never a value.
  A northbound request may declare `X-MCP-Declared-Ceiling` (narrow-only: the
  effective ceiling is the lower of the profile's and the declared; declaring
  higher changes nothing; malformed or unknown declarations narrow to the
  lowest label) and `X-MCP-Declared-Destination` (recorded in evidence only)
  — the wire contract drupal-mcp-connector #179 binds northbound; attested
  destinations remain the hosted residual. Ceiling-dependent access results
  vary by `route` and by the declared-ceiling header. Outside every governed
  surface the profile's strictest ceiling applies; a label outside the
  vocabulary counts as the highest when it describes data and as the lowest
  when it names a ceiling. A status-report WARNING
  (`mcp_sentinel_classification_ceilings`) names role-bound profiles that set
  no ceilings while data is labelled above the floor. Both forms grew:
  a Classification section (vocabulary, schema label, a row editor for the
  map) on the settings form and an Egress ceilings tab (one select per
  surface) on the policy-profile form. Update 10021 seeds the settings keys
  and backfills `egress_ceilings: {}` on every existing profile so exported
  configuration round-trips without drift and no read decision changes on
  upgrade.

### Changed
- **The dashboard's denial rollup counts every refusal the module writes.**
  `read_budget_denied`, `classification_egress_denied`, `config_write_denied`,
  `raw_sql_denied` and `evidence_veto` join `denied_access` and
  `rate_limit_exceeded` in `McpMetrics`; the top-agents query builds its
  placeholder list from that constant instead of a fixed pair that silently
  under-counted (#109 / d.o. #3616540).

## [2.8.0] - 2026-08-15

### Added
- **Evidence-required action veto (#110 / d.o. #3616539).** Policy profiles
  gain `evidence_required_actions` (empty by default — opt-in per profile):
  a governed mutation in a listed action class (`entity_write`,
  `entity_delete`) executes only when its evidence can commit to the *keyed*
  audit chain. Before the mutation, the new `mcp_sentinel.evidence_guard`
  refuses the action outright — with a rollback-surviving `evidence_veto` row
  and a stable reason code — when the chain is absent
  (`evidence_chain_missing`), auditing is disabled
  (`evidence_audit_disabled`), or the configured signing key does not resolve
  (`evidence_unkeyed`); no fallback to unkeyed integrity or best-effort
  logging satisfies the class. When the action may proceed, an
  `evidence_precommit` row — correlation id, principal, the validated OAuth
  consumer client id, the caller's `X-Request-Id`, policy digest, decision,
  and target — is appended inside the same transaction as the mutation, so
  both become durable together or neither does: an evidence store outage or
  append timeout aborts the save, a save that fails after its precommit
  takes the precommit down with it (no orphaned evidence), and the signing
  key is re-checked after the append so signing that degrades mid-request
  aborts the transaction too. The
  post-save `entity_save` / `entity_delete` row is the execution receipt,
  completing the precommit's correlation id. A receipt that fails once the
  mutation is already durable is recorded — exactly once per correlation id —
  in a reconciliation ledger and refused to the caller as explicit
  `evidence_uncertain`, never reported as a proven success; cron retries the
  ledger, reconciled receipts are appended marked as such, and pending
  entries raise a status-report error until they drain — visible even with
  governance disabled. Update 10020 backfills the key (empty) on existing
  profiles so exported configuration round-trips without drift.

## [2.7.0] - 2026-08-14

### Security
- **Read budgets are finite by default (#109 / d.o. #3616540, part 1).**
  Rate, result-count, and response-size mechanisms existed but shipped
  unlimited (`0`) defaults, and two governed read channels were unmeasured —
  no mass-read/exfiltration floor. A profile budget of `0` now resolves to
  the finite defaults in `mcp_sentinel.settings:read_budget_defaults`
  (500 results, 8 MiB, 600 requests/60 s, 120 collection pages/60 s); an
  explicit finite profile value always wins. On the governed JSON:API seam,
  every request consumes a per-principal request budget and collection reads
  consume a windowed page budget (429 with stable reason codes
  `read_budget_exceeded` / `page_budget_exceeded`), an absent `page[limit]`
  is pinned when the cap is below JSON:API's default page size, and a new
  response subscriber refuses over-budget governed JSON:API/GraphQL bodies
  with a 413 (`response_size_cap_exceeded`). The governed raw-SQL drush
  channel uses the same effective caps. Denials write bounded, non-sensitive
  `read_budget_denied` evidence rows. Setting
  `require_finite_read_budgets: false` is the explicit non-production
  override: it restores `0 = unlimited` and raises a permanent status-report
  warning, so a secure-install verification cannot pass with the override
  active. Governed GraphQL requests consume the same per-principal request
  budget, and both HTTP seams admit a GraphQL request under either governed
  scope (`mcp_read` or `mcp_write`) — the verb cannot select the scope on a
  shared POST endpoint, and requiring one fixed scope would refuse
  write-only tokens before the mutation gate or skip measuring their
  responses. The `/drupal-mcp/context` schema document consumes the same
  shared profile-wide request bucket. Flood accounting pins the uid as the flood identifier: the
  default identifier is the client IP, which would have let IP rotation
  multiply a principal's quota. Part 2 of d.o. #3616540 (classification-aware
  egress destinations) is tracked on the same issue.

### Changed
- `McpRateLimiter` and `McpExfiltrationGuard` now take the new
  `mcp_sentinel.read_budgets` resolver as a constructor dependency, and the
  guard exposes `effectiveResultCap()` / `effectiveResponseSizeCap()` for
  display surfaces.

## [2.6.0] - 2026-08-14

### Fixed
- **Provisioned consumers can actually mint tokens (#126 / d.o. #3616862).**
  `mcp-sentinel:agent-provision` never set `grant_types` or simple_oauth's
  default user, so its consumers satisfied the readiness contract yet failed
  every token request (`unsupported_grant_type`, then an "invalid default
  user" 500). The provisioner now enables the client_credentials grant and
  binds the tier account as the consumer's default user.

### Added
- **Declared agent principals with `mcp-sentinel:agent-reconcile`.**
  Consumers are content entities: database refreshes and copies silently
  destroy per-environment principals. Environments now declare their tiers in
  `mcp_sentinel.settings:agent_provision_tiers` ("<tier>:<env>" entries,
  typically injected per environment via a settings.php override), and the
  new command re-provisions every declared principal idempotently — wired
  into deploy and refresh tooling, a wiped principal heals on the next run.
  A declared entry that cannot be reconciled fails the run loudly; secrets
  remain outside (deploy tooling reconciles those separately).

## [2.5.0] - 2026-08-14

### Added
- **Governed composite-child creation (#122 / d.o. #3616669).** Paragraphs
  cannot be created over JSON:API at all upstream — their access handler
  allows creation only in HTML form context and stays neutral for API
  formats, collapsing to 403, so the connector's create-then-reference flow
  could never build paragraph pages. When a request is governed and its
  policy profile permits writes for the type, the create-access hook now
  grants creation of composite-child entity types (those declaring a
  revision parent). Denied types and the write gate still forbid first;
  ungoverned traffic and non-composite entity types are unchanged, and the
  referencing host save runs the full governance stack.

### Security
- **One write-precondition boundary for every governed write channel
  (#108 / d.o. #3616541).** Content locks and version preconditions were
  checked only inside the governed Tool plugins; JSON:API, GraphQL, and
  direct governed saves could bypass an active lock or silently overwrite a
  concurrent change. Every governed mutation of an existing entity —
  relationship-only writes, translations, and deletes included — now runs
  one shared contract: an active lock held by a **different** server-resolved
  principal denies the write and the delete (`content_lock_conflict`), and a
  save whose loaded copy is no longer the stored default revision is refused
  instead of overwriting the concurrent change (`stale_version_conflict`).
  Validated seams get a 422 via the new `McpWriteConflict` constraint; the
  unvalidated seam aborts with a rollback-surviving evidence row. Lock
  ownership is bound to the authenticated actor — the acting principal's own
  lock never blocks it, and the Tool plugins now use the same owner-aware
  check (bulk delete included, which previously skipped locks entirely).
  Ungoverned human traffic is never gated.

### Changed
- **The `entity_save` audit row is written after the save commits, not at
  presave.** A row is no longer recorded for a save that aborts (evidence of
  writes that never happened), the row's id is the real entity id for
  creates, and governed updates carry an execution receipt: the checked lock
  state, the loaded revision the precondition was verified against, and the
  final target revision.

### Fixed
- **Refusal evidence now survives the storage rollback.** The in-place-denial
  row from the unmoderated forward-revision gate (and every new
  write-precondition refusal) is written via a post-transaction callback:
  the abort rolls back the enclosing entity transaction, which previously
  discarded the evidence row along with the save.
- **Human publication authority preserved for already-published unmoderated
  content (#107 / d.o. #3616542).** A governed agent edit of an
  already-published entity with no moderation workflow no longer mutates the
  live revision (previously the edit landed in the live default revision and
  the presave backstop then forced the entity unpublished — content changed
  and taken down in one save). Revisionable types store the edit as an
  unpublished forward (non-default) revision: the live revision is unchanged
  and stays published, and an `unmoderated_forward_revision` evidence row
  names both revisions. Types that cannot carry a forward revision are
  refused with a stable message — a 422 on validated seams (JSON:API, REST,
  forms), an aborted save plus an `unmoderated_in_place_denied` evidence row
  on the unvalidated seam. Pure takedown (unpublish) and ungoverned traffic
  are unchanged.

## [2.4.0] - 2026-08-13

### Security
- **Fail-closed governed source contract (#106 / d.o. #3616543).** Governed
  Tool, context, JSON:API, and GraphQL product paths now share one typed
  readiness decision and deny when required server/bridge/OAuth/audit/Tool
  registration or designated Consumer→active owner→role-bound policy wiring is
  missing. Ordinary human Drupal traffic remains outside this boundary.

### Added
- **Bounded authenticated readiness endpoint.** `GET /drupal-mcp/readiness`
  reports `contract_ready` plus a stable non-secret reason. The response
  explicitly does not claim policy effectiveness, verified evidence, or
  overall posture.
- **Rollback-safe Tool and agent provisioning.** Production setup requires
  OAuth by default and preflights every Tool; agent provisioning owns the
  Consumer/account/profile designation but never creates or rotates secrets.
- **CI: No AI attribution gate.** Pull requests fail when commits, the
  PR title, or the PR body credit AI with authorship (shared Wilkes & Liberty
  drop-in). Covers server-side paths that local hooks cannot see.

### Fixed
- **PHPStan: `McpAuditLogger::verifyChain()` return shape.** Document the full
  `audit_chain` `verify()` array (including seal/verified_from keys).
- **CI: the attribution gate no longer fails on clean commits.** The stripper
  compared each commit message against a copy that had gained a trailing newline,
  so every commit looked modified and the run ended with `strip count > 0 but tip
  unchanged`.


### Changed
- **CI: the attribution check is now the shared workflow.**
  `.github/workflows/attribution.yml` becomes a thin caller pinned to
  `Wilkes-Liberty/shared-ci@v1`, and the vendored `.github/scripts/` copies are
  removed. One implementation for every repository makes copy drift structurally
  impossible instead of merely detectable. The trust property is unchanged:
  the scripts that judge a pull request are fetched from the shared repository
  at the exact commit the pin resolved to, so a pull request still cannot
  supply the code that decides whether it passes.


## [2.3.0] - 2026-07-31

### Security
- **Break-glass conduct audit (#94 / d.o #3614177).** Config saves made while a
  live `mcp_admin` grant is active are audited as `config_save_break_glass`
  (object name, changed key names only, grant id, acting uid), including the
  self-concealing case of setting `audit_enabled: false`. Ordinary admins
  without a grant are unchanged. If the audit write fails, the save is refused.
- **Live-grant posture revalidation (#89 / d.o #3614165).** On cron, if
  `mcp_admin` is missing, `is_admin`, or holds allowlist extras, all active
  grants are force-revoked with audit reason `role_posture_unsafe`. Narrower
  shells alone do not force-revoke.

### Added
- **People → Roles warning for `mcp_admin` (#91 / d.o #3614166).** Editing the
  break-glass role shows that it is time-boxed elevation, lists the allowlist,
  and links to the Status report.

### Changed
- **Documented empty/narrow break-glass edge and dual-edit rule (#92, #93 /
  d.o #3614167, #3614168).** Approval README and CONTRIBUTING state that a
  subset (including empty) still grants with Status WARNING only, and that
  `ALLOWED_PERMISSIONS` must stay identical to the optional role YAML (kernel
  test remains the blocking check).

## [2.2.0] - 2026-07-31

### Upgrading

**`drush mcp-sentinel:break-glass` will now refuse on sites whose `mcp_admin` role is
`is_admin` or holds permissions outside the shipped allowlist.** Previously it granted
regardless. Read this before you need it, because the moment you find out otherwise is an
emergency.

That refusal is the point — a time-boxed "emergency" role that silently means *every*
permission was never a bounded control — but it does mean break-glass stops working until
the role is corrected. Check the status report after upgrading: it now reports an ERROR for
an `is_admin` or over-permissioned `mcp_admin`, and a WARNING when the role is missing
shipped permissions.

The module ships a correct role in the approval submodule's `config/optional`. Note that
`config/optional` **will not overwrite an existing role**, so a site that already has
`mcp_admin` must reconcile it by hand — the shipped YAML is the reference, and it must stay
identical to `McpBreakGlassManager::ALLOWED_PERMISSIONS`.

### Security
- **Break-glass grant-time permission allowlist (#87).**
  `McpBreakGlassManager::ALLOWED_PERMISSIONS` is the elevation ceiling. Grant
  refuses when `mcp_admin` holds any permission outside that set (including
  `approve mcp sentinel operations`). A proper subset still grants. The optional
  role YAML must stay identical to the constant.
- **Status report drift for `mcp_admin` (#88).** ERROR when the role holds
  allowlist extras (same refuse as grant); WARNING when it is missing shipped
  permissions (incomplete operator shell). Missing role and `is_admin` remain
  ERROR.

### Added
- **Enumerated `mcp_admin` break-glass role (approval submodule) (#78).** The
  role is no longer left to the site as an `is_admin` superuser. Optional config
  ships a non-admin role with five permissions: access administration pages,
  view the administration theme, access site reports, view mcp sentinel audit
  log, and administer mcp sentinel. **Excluded by design:** approve mcp sentinel
  operations (separation of duties — a standing second person holds approve),
  and every escape-hatch permission the default policy forbids. Agent capability
  changes stay on the policy profile, not this role.

### Fixed
- **Break-glass grants fail closed when `mcp_admin` is `is_admin` or missing
  (#78).** Grant refuses with an explicit message; the status report reports
  ERROR. A time-boxed "emergency" role that silently means every permission is
  not a control.
- **`McpAuditLogger::verifyChain()` PHPStan return shape.** The `@return` now
  matches `AuditChainLoggerInterface::verify()` (includes `reason` and the
  `unkeyed_*` keys). Callers already treat the shape as growing; the sealed
  old shape failed static analysis against current audit_chain.

## [2.1.0] - 2026-07-30

### Added
- **Environment-scoped role-permission acknowledgements.** A grant that is
  legitimate on one environment and a violation on another can now be recorded
  as `role_id:permission@environment` (for example
  `mcp_config_editor:administer site configuration@dev`). Unscoped
  `role_id:permission` entries keep working on every environment. The
  environment name is read from `$settings['mcp_sentinel.environment']` in
  settings.php — never from config — so a grant allowed on one environment
  cannot travel with a config export. With no environment declared, a scoped
  acknowledgement does not apply and the violation is reported (fail closed).
  `VIOLATION_IS_ADMIN` stays outside this: an is_admin role cannot be
  acknowledged into compliance.
- **`SECURITY.md`** with a private disclosure route. Notes that Drupal Security
  Team advisory coverage is not yet in place, so reports go to the maintainers
  for now.
- **`/.github` is `export-ignore` in `.gitattributes`**, so Actions workflows no
  longer ship inside the drupal.org release tarball.

### Changed
- **Rewrote `CONTRIBUTING.md` for a public project.** It previously contained
  only an internal Jira-key branch/commit policy and a pointer to a private
  repo. Contributors now get coding standards, tests, changelog, and security-
  reporting guidance modeled on the other published modules. Internal tracker
  keys stay out of public history.

### Fixed
- **The 2.0.0 upgrade no longer takes the site down when `audit_chain` is not already
  enabled.** `mcp_sentinel.audit_logger` held a required reference to
  `audit_chain.logger`, so the natural sequence —

  ```bash
  composer require drupal/mcp_sentinel:^2.0
  drush updatedb
  ```

  — put the new code on the site before anything could install the dependency. The
  container then could not compile:

  ```
  The service "mcp_sentinel.audit_logger" has a dependency on
  a non-existent service "audit_chain.logger".
  ```

  The front end returned 500 and drush could not be used to recover, because drush needs
  the same container. Rolling back made it worse: at 1.13 `audit_chain` is only a
  transitive requirement, so `composer require ^1.13` removed it. Anyone running a
  routine `composer update` followed by `drush updatedb` in a deploy took production
  down, with an error naming a service rather than a module to enable.

  Four changes, because documenting the ordering is not a fix:

  - the service reference is optional (`@?audit_chain.logger`), so the container builds;
  - `McpAuditLogger` fails **closed** — a governed write with no chain throws naming the
    module, rather than succeeding unaudited. A governance module that quietly stops
    recording is the failure it exists to prevent;
  - `hook_requirements()` reports the missing module at ERROR on the status report;
  - `drush updatedb` self-heals: whichever update hook is reached first installs
    `audit_chain`. Update 10016 does it before migrating (it runs earlier and used to
    throw, which would have stopped the self-heal ever reaching the sites that needed
    it); update 10017 covers sites with no legacy audit table for 10016 to migrate.

  `docs/UPGRADE.md` documents the ordering as well, for anyone landing 2.0.0 or 2.0.1
  specifically. A new kernel test installs the module without `audit_chain` and asserts
  the container compiles and every path fails honestly — the state is reproduced rather
  than described.
- **Update 10016 no longer leaves the moved audit settings behind as silent
  no-ops.** It copied `audit_hash_key`, `audit_encryption_profile` and
  `siem_enabled` into `audit_chain.settings` but left the originals in
  `mcp_sentinel.settings`. Nothing read them; the settings form already wrote
  straight to `audit_chain.settings`. Editing the leftovers — or a config
  export that still contained them — looked like a successful key rotation and
  was not. 10016 now clears them after the copy; a new update 10018 clears
  them for sites that already ran 10016; they are gone from the install YAML
  and the config schema. The form still presents SIEM streaming (and the hash
  key / encryption profile) under Audit Logging — that is the right place for
  the operator — and records them only in `audit_chain.settings`.
  `getEditableConfigNames()` now declares `audit_chain.settings` so the form
  matches what `submitForm()` actually writes.
- **PHPStan is green again on `1.x`.** The workflow installs `phpstan/phpstan:^2` and
  `mglaman/phpstan-drupal:^2` unpinned, so a new release started reporting eight errors on
  code nobody had touched — a green badge that decayed on its own rather than a regression
  anyone introduced. Narrowed access-result types in tests, removed always-true
  `assertIsArray()` calls, and dropped a dead `?? []`.

## [2.0.1] - 2026-07-30

### Changed
- **`composer.json` now declares `"php": ">=8.3"`.** It previously specified no PHP
  constraint at all, so the effective floor came only from whatever core happened to
  require, leaving the supported surface implied rather than stated. Composer will now
  refuse an install below 8.3 with a clear message instead of failing further down the
  dependency graph.

### Fixed
- **The governed raw-SQL command could not work on a site with a table prefix.**
  `McpRawSqlGuard` builds its allowlist from `TableMappingInterface::getTableNames()`, which
  returns *logical* table names carrying no prefix. `McpSentinelSqlCommands::sqlQuery()` then
  executed the operator's statement literally, and Drupal applies the site's table prefix to
  `{table}` syntax and to nothing else.

  So on a prefixed install there was no input that worked: an unprefixed statement passed
  governance and then failed to execute, and a hand-prefixed one was refused as an unknown
  table. The command now rewrites the entity tables the guard resolved into `{table}` form
  before executing, so the same operator input works on prefixed and unprefixed sites and
  still matches the allowlist. Single-quoted literals are copied through untouched, using
  the same pattern the guard uses to blank them, so `WHERE title = 'from node_field_data'`
  is left alone. A table the rewrite cannot brace — identifier quoting, which the guard
  strips before its own check — is a refusal rather than a passthrough.

  This surfaced as two drupalcode-only test failures. Drupal's kernel tests apply a table
  prefix on MySQL but isolate SQLite with an attached database, where an unprefixed name
  still resolves — so the suite passed on every SQLite venue and failed only where the
  defect was real.

- **`readonly` injected services were a fatal on every supported PHP below 8.4.**
  `McpWebhookWorker` and `McpApprovalDecisionForm` declared their injected services
  `readonly`. Both inherit `DependencySerializationTrait` from a parent — `PluginBase` and
  `FormBase` — and on PHP < 8.4 that trait's `__wakeup()` cannot reinitialize a readonly
  property declared in a child class, because it is out of the declaring scope. A queue
  worker is serialized into the queue and woken on the other side; Drupal caches form
  objects and unserializes them on rebuild. So the database connection, HTTP client and
  approval executor came back unusable at the point of use rather than at the point of the
  mistake. `menu_autopilot` 1.0.1 fixed the identical defect on a form.

  This had been latent: the property widening that made these `protected` (fixing the
  companion "does not support private properties" rule) is what let the readonly rule
  become visible, and it only reports on PHP below 8.4 — which is the whole supported range
  below the current ceiling.

- **The `mcp_sentinel_server` unit suite errored on the entire Drupal 10.6 lane.**
  `ToolScopeResolverTest` carried `#[DataProvider]` and `#[Group]` attributes with no
  matching annotations. Drupal 10.6 pins PHPUnit to `^9.6`, which predates PHP 8 attributes
  and ignores them rather than erroring — so it collected the test with no data sets and
  called a three-argument method with none:
  `ArgumentCountError: Too few arguments ... 0 passed and exactly 3 expected`. Four kernel
  tests in the submodules were likewise missing `@runTestsInSeparateProcesses` next to the
  attribute. All six now carry both spellings.

  `^10.6` is a declared support claim, and this suite has never passed there. Nothing could
  see it: GitHub did not run the submodule suites at all, and the drupalcode previous-major
  lane has never built.

- **Expired break-glass grants were never revoked on SQLite sites, and nothing said so.**
  `McpBreakGlassManager::reapExpired()` selected the grants to revoke with
  `->condition('revoked', FALSE)`. An entity query passes its condition value to the
  database layer unchanged, and only the pgsql driver casts booleans there (working
  around [PHP #48383](https://bugs.php.net/bug.php?id=48383)). SQLite does not: a PHP
  `FALSE` binds as a string, becomes `''`, and `revoked = ''` matches no row whose stored
  value is `0`. MySQL hid the same defect by coercing `''` to `0`.

  So on SQLite the cron reaper found nothing, revoked nothing, raised no error, and the
  time-boxed `mcp_admin` role stayed granted indefinitely — an expiry mechanism reporting
  success while doing nothing. The second occurrence failed the other way:
  `hasOtherActiveGrant()` used the same condition, so it answered "no other grant" every
  time, and a user who renewed a grant before the first lapsed had the role pulled out
  from under the renewal. Both now bind the stored integer.

  Neither had ever run anywhere. `McpBreakGlassTest` errored on a container problem
  before reaching its assertions, and the GitHub test lane does not run the submodule
  suites at all — so the one venue that could have caught this was reporting a different
  failure instead. The overlapping-grant case had no test; it has one now.

- **The drupalcode pipeline was red on `1.x` and on the released 2.0.0 tag.** Four of the
  six failing jobs are addressed here. `phpcs` reported one
  `Squiz.Arrays.ArrayDeclaration.CloseBraceNewLine` in `McpRoleAssertions`. `cspell`
  reported twenty issues from vocabulary the raw-SQL work introduced; the real terms are
  now in the project dictionary, and one coinage in the update-hook message — a made-up
  word rather than vocabulary — now reads "not re-chained". `phpstan` reported six
  `DependencySerializationTrait does not support private properties`: `McpWebhookWorker`
  and `McpApprovalDecisionForm` inherit the trait and could not have their injected
  services restored after a serialize round-trip, so they are now `protected readonly`.
  `phpunit` errored twice because `McpBreakGlassTest` called
  `installSchema('audit_chain', …)` without listing `audit_chain` in `$modules`;
  `KernelTestBase` does not resolve `info.yml` dependencies, so the container failed to
  compile before `setUp()` ran. That was test-only — the module declares the dependency
  and real installs resolve it.

  The redness was ours, not an upstream CI-template change: the first red pipeline is the
  commit that edited `.gitlab-ci.yml`, and `phpcs` and `phpunit` were still green in it.

- **The Drupal 10.6 test lane could not build, so `^10.6` was advertised and never
  exercised** (d.o [#3613940](https://www.drupal.org/project/mcp_sentinel/issues/3613940)).
  CI ran against current core only; opting the previous-major and previous-minor jobs in
  showed 11.3 passing 520/520 and 10.6 failing at `composer` with exit 2 —
  `drupal/mcp_server` sits in `require-dev` and needs PHP ^8.3, while the shared templates
  pin that lane to Drupal 10's *minimum* PHP (8.1). Because the build stage failed,
  `phpunit (previous major)` never started and reported nothing at all, so the lane
  contributed no signal while appearing to exist.

  The `^10.6` claim itself was never false — 10.6 supports PHP 8.3 and the module runs
  there. What was broken was the ability to *verify* it. That lane now runs on PHP 8.3, a
  supported and representative 10.6 configuration.

  **Correction to an earlier draft of this entry**, which said the runtime requirements
  carried no 8.3 constraint and that a 10.6 site on PHP 8.1 would install and run fine. That
  was wrong in two independent ways, and a PHP floor is a support claim, so it is corrected
  here rather than quietly edited:

  - `drupal/simple_oauth ^6.1` is a **runtime** requirement, not a test-only one. It pulls
    `league/oauth2-server` and `lcobucci/jwt`, both declaring
    `php: ~8.2.0 || ~8.3.0 || ~8.4.0 || ~8.5.0`. PHP 8.1 cannot resolve at all.
  - The module's own code uses typed class constants (`public const string NAME = …`), which
    are PHP 8.3 syntax. On 8.1 or 8.2 that is a parse error — the module does not merely
    fail to install, it cannot load.

  So `>=8.3` is not a narrowing for CI's convenience; it is what the code requires. The open
  question was only ever 8.2 versus 8.3, and reaching 8.2 would mean dropping those type
  declarations while Drupal 11.3 — this module's D11 floor — requires 8.3 regardless. That
  trade is tracked rather than settled here.

  One limit stays recorded in `.gitlab-ci.yml` rather than papered over: `drupal/mcp_server`
  sits in `require-dev` and needs PHP ^8.3, so the `mcp_sentinel_server` tests could not run
  below 8.3 even if the rest of the module could.

## [2.0.0] - 2026-07-29

**Breaking.** This release takes a new required dependency and moves three
settings and one table out of this module. Sites upgrade cleanly — update 10016
migrates the audit entries and copies the settings across — but anything
automating those config keys, or querying `mcp_sentinel_audit_log` directly,
has to change.

| Was | Is now |
|-----|--------|
| `mcp_sentinel.settings:audit_hash_key` | `audit_chain.settings:hash_key` |
| `mcp_sentinel.settings:audit_encryption_profile` | `audit_chain.settings:encryption_profile` |
| `mcp_sentinel.settings:siem_enabled` | `audit_chain.settings:stream_enabled` |
| `mcp_sentinel_audit_log` table | `audit_chain_log`, channel `mcp_sentinel` |
| SIEM message `mcp_sentinel_audit_event` | `audit_chain_event` |

Requires [`drupal/audit_chain`](https://www.drupal.org/project/audit_chain)
`^1.0.1`. `McpAuditLogger`'s public methods are unchanged; its constructor is
not, so anything instantiating it directly rather than using the service must
be updated.

### Added
- **A policy profile now asserts that its governed roles hold no escape-hatch
  permission** (#65). A profile constrained what the agent could do through the
  MCP channel and said nothing about what its Drupal role could do outside it —
  and the module could not see the difference. Found live: an agent role held
  `bypass file gate` alongside 18 profile permissions, which meant gated
  private files were fetchable straight off `/system/files/…` with no MCP
  request, so no policy, no redaction and no audit row. The profile still
  reported its deny lists and redactions on the dashboard the whole time.
  Profiles now carry `forbidden_role_permissions` (shipped populated, so the
  protection is inherited rather than authored) and
  `acknowledged_role_permissions`, so a deliberate grant is *recorded in
  exported configuration* instead of being tolerated by deleting the rule that
  caught it. Violations raise a critical dashboard condition, an ERROR on the
  status report, a non-zero exit from the new `drush mcp-sentinel:role-audit`
  (the deploy gate — run it after `config:import`), and an audit-chain entry
  the moment a role save introduces one.

  Two things decide whether the check is worth anything, and both are covered:
  it resolves **effective** permissions, so a bypass granted to `authenticated`
  — held by every governed role while appearing in none of their permission
  arrays — is caught and attributed correctly; and an `is_admin` role is
  reported as its own violation rather than scanned, because its permission
  array is empty by design while it implicitly holds everything. The settings
  form and profile form now **refuse** to govern an admin role at all. One
  already configured is still governed at runtime and reported loudly —
  dropping it would leave the agent's traffic ungoverned, which is worse.
### Fixed
- **Raw SQL is no longer a hole straight through the policy profile** (#64).
  An agent reaching `drush sql:query` over the connector's SSH bridge read the
  database underneath the entity API: no `denied_entity_types`, no
  `redacted_fields`, no DLP, and nothing in the audit log — so a `profile`
  entity denied by every shipped profile was still readable through
  `profile__field_nda_date`, and a private-file path was still listable out of
  `file_managed`. Adding entity types to the deny list never could have fixed
  it, and neither could a hook: `sql:query` caps its bootstrap below the level
  at which Drupal discovers module command files, so no module code runs on
  that path at all. Raw SQL now runs only through
  `drush mcp-sentinel:sql-query`, a module-provided command where the profile
  applies — refused outright unless the profile opts in with the new
  `allow_raw_sql` (**off by default and after upgrade**), refused when the
  statement touches a denied entity type, a non-entity table, or a redacted
  field's column, and written to the tamper-evident chain with its statement
  text whether it was permitted or refused. Enabling it is now an exported,
  reviewable decision instead of an inherited default. The governed path is
  deliberately much narrower than `sql:query` — single `SELECT`s over entity
  tables, no expressions, no `SELECT *` on a table carrying a redacted column —
  and the trust model in `README.md` now states plainly that shell access
  (`sql:cli`, `sql:dump`, `php:eval`) is outside Drupal governance entirely,
  which it had previously been silent about.
### Changed
- **The tamper-evident audit chain moved into its own project**
  (`drupal/audit_chain`, #66). It was a general-purpose facility living inside
  an AI-governance module: hash-chained, optionally encrypted, independently
  verifiable — and wanted by personnel-record reads, permission grants,
  configuration changes and break-glass logins, none of which should have to
  install MCP governance to get it. The name was actively misleading to an
  enterprise buyer evaluating audit posture.

  `McpAuditLogger` keeps its entire public surface and is now the MCP policy in
  front of the shared chain: which operations are suppressed, what a change diff
  contains, how redaction and DLP apply. Callers and submodules need no change.

  `mcp_sentinel_update_10016()` migrates existing entries. It copies the signing
  key and encryption profile into `audit_chain.settings` **first** — a keyed
  chain read under a different key is indistinguishable from a tampered one —
  then copies the rows verbatim, `prev_hash` and `row_hash` exactly as written,
  under an empty channel. They are deliberately **not** re-chained: hashes
  recomputed by a migration prove only that the migration ran, and would
  silently repair a chain broken beforehand. The old table is left in place to
  drop by hand after `drush audit-chain:verify` confirms the chain still holds.

  Retention and every read path cover that legacy channel alongside the current
  one, so the audit log, the dashboard counts and the anomaly rules do not
  appear to lose their history the moment the update runs.

## [1.13.0] - 2026-07-26

### Fixed
- **A declared signing key that cannot be resolved now refuses the delivery
  instead of silently sending unsigned** (d.o #3613291, #56). An endpoint
  with no `secret_key` still sends unsigned by design; one whose configured
  Key entity is missing or resolves to an empty value is misconfigured, and
  1.12.x sent every such delivery without `X-MCP-Signature` — silently
  voiding an explicitly configured security control. The worker now fails
  the row terminally as `failed_key` naming the key, and the status report
  pre-flights every enabled endpoint's key so the misconfiguration is
  visible before a single delivery is attempted.

## [1.12.1] - 2026-07-26

### Fixed
- **The in-place publish-gate violation now actually refuses the JSON:API
  vector** (d.o #3613146). 1.12.0 attached the violation to
  `moderation_state`, but JSON:API filters violations to the fields present
  in the PATCH payload — and this bypass is by definition a payload without
  `moderation_state`, so the violation was silently dropped and the request
  returned 200 (caught by the GitLab functional pipeline; the kernel suite
  validates without filtering and stayed green). The violation is now
  reported at the entity level, which survives the filter on every path.

## [1.12.0] - 2026-07-26

### Fixed
- **A save that keeps a published moderation state can no longer replace the
  live revision of published content** (d.o #3613146, #51). Under a
  deny-publish profile, a PATCH omitting `moderation_state` read as "no
  transition" and mutated the default revision in place — observed in
  production as bulk in-place edits of published nodes with no forward
  revision and nothing for a human to approve. Any save targeting a published
  state is now publish-class; the 422 names the remedy (submit the edit with
  `moderation_state: draft` to create a forward revision for human review).
  In-place edits of *unmoderated* published entities remain allowed — there
  is no forward-revision workflow to redirect them into; sites wanting that
  strictness deny writes for the type.
- **Webhook deliveries are never sent through a redirect** (d.o #3613242,
  #52). The worker now disables redirect following — a 301/302 re-issues the
  signed POST as a bodyless GET at a host the SSRF pin never validated — and
  a 3xx answer fails terminally as `failed_redirect` with the `Location`
  recorded, so the delivery log names the misconfigured URL instead of a bare
  405 after five useless retries.
- **Rows stranded `in_progress` by a dead worker are reclaimed on cron**
  (d.o #3613242). A claim older than an hour is reset to `pending` with the
  attempt counter bumped, so an interrupted delivery retries instead of
  hanging forever outside every scan.

### Added
- **Permanent delivery failures now warn on the status report**
  (d.o #3613242). Accumulated `failed`/`failed_ssrf`/`failed_redirect` rows
  produce a hook_requirements() warning with the count, the newest failure
  time, and a link to the delivery log — 1968 dead deliveries once sat
  invisible for a month.

## [1.11.0] - 2026-07-23

### Added
- **The settings page now links to the governance dashboard and audit log.** Settings live
  under Configuration and the dashboard under Reports, so an operator configuring the module
  had no path to the dashboard — it was easy to miss. A small links row at the top of the
  settings form now points to both, shown only to users who can view them. The dashboard's
  quick-actions strip already links back to Settings. Discoverability only; no behaviour or
  schema change, and the conventional Reports/Configuration placement is unchanged.

### Fixed
- **Direct paragraph edits no longer bypass the publish gate (GitHub #46).** Under a
  deny-publish profile, a direct JSON:API write to a paragraph whose current revision was
  pinned by a published host's default revision changed the live page in place — an
  effective publish with no moderation transition, since composite children are exempt from
  the ordinary publish gate. Such a write is now treated as publish-class. When it can be
  drafted safely (a single, moderated, published host), the edit is saved as a new paragraph
  revision and a host **draft** revision is created that re-pins to it: the published
  revision is left untouched, so the live page never changes, and the edit lands as a
  reviewable draft. When it cannot be drafted safely (multiple hosts, a nested chain, an
  unmoderated host, or no non-published state within the profile's `max_moderation_state`),
  the write is refused with a 422 rather than mutated in place. The host-cascade case — a
  governed node save re-saving its own paragraphs — is unaffected, and the per-type
  `entity_rules.paragraph.allow_publish` override opts a site out. Every redirect and refusal
  is audited. Behavioural fix only: no config schema change, and no config export is
  required. Needs Content Moderation, Paragraphs, and Entity Reference Revisions; a no-op on
  sites without them.

## [1.10.0] - 2026-07-22

### Added
- **Per-entity-type publish overrides: `entity_rules.<type>.allow_publish`.** The publish
  gate's scope is now tunable in site config, both directions: a present `allow_publish`
  overrides the global `deny_publish` for that entity type only (relax one type, or gate
  one sensitive type while publishing stays open globally). Absent means the global flag
  decides, so defaults are unchanged and fail closed. This follows the
  `entity_rules.<type>.allow_delete` precedent and keeps posture decisions in config —
  visible in config export and audit — instead of module code.

  Motivating case: redirect module dev-1.x made Redirect publishable (`enabled` is the
  published key), so the gate began governing redirects by fall-through and every
  agent-created redirect arrived disabled. Sites that consider a redirect's `enabled`
  flag routing metadata (its agent-risk axis is the target, which
  `deny_external_redirects` constrains) can now set
  `entity_rules.redirect.allow_publish: true`. Sites that consider an enabled redirect
  editorial go-live change nothing.

### Fixed
- **The presave backstop's forced unpublish is audited and logged, never silent.** When
  the deny-publish backstop flips a governed, unvalidated save to unpublished, it now
  writes a `publish_gate_backstop` audit row and a watchdog warning naming the entity and
  the per-type exemption. Previously the flip was invisible — the create reported
  success, the entity was disabled, and nothing logged; on one production site that
  accumulated five dead redirects in two weeks before anyone noticed.

## [1.9.0] - 2026-07-16

This release makes the module's core-compatibility claim true. `^10.3 || ^11` was fiction in
both directions: the module could not run below Drupal 11.2 at all, while the metadata
advertised branches that were EOL. Anyone on Drupal 11.0 or 11.1 — inside the released `^11`
claim — had a module that fataled on the first write it was installed to govern. The real
working range is now `^10.6 || ^11.3`, and every floor in it is exercised by CI.

### Added
- **Drupal 10.6 and 11.3 are tested, not just claimed ([#35]).** `info.yml` declared
  `^10.3 || ^11` while the suite could only ever run on 11 — half the support claim had never
  been verified. CI now runs the **floor of each declared range and the ceiling**: Drupal 10.6
  / PHP 8.3 / PHPUnit 9.6, Drupal 11.3 / PHP 8.3, and Drupal 11 (11.4) / PHP 8.4. All three
  collect the same 364 tests, so the claim is enforced rather than asserted.

  The suite is written with PHP 8 attributes, which only PHPUnit 10+ reads, while every
  `drupal/core-dev` in the 10.x range hard-requires PHPUnit `^9.6` — and 9.6 does not error on
  an attribute it cannot parse, it **ignores** it. The suite therefore carries the equivalent
  annotations (`@group`, `@dataProvider`, `@runTestsInSeparateProcesses`) alongside its
  attributes: 9.6 reads the annotations, 10/11 read the attributes.

  The new leg also **asserts the test count** rather than the exit status. Getting here took
  three green-but-empty runs: a matrix leg that scheduled zero jobs, a runner handed two
  directories when PHPUnit 9.6 accepts only one (it ran 62 of 364 tests and reported `OK`), and
  a version probe that printed PHPUnit's version as Drupal's. All three passed. An exit code
  only says the tests that ran passed; it cannot say which ran — so the step now counts the
  testcases in the JUnit output and fails below a floor.

  Each leg also **asserts the core version it resolved**. `^11.3` means ">=11.3 <12", so a leg
  named 11.3 built from its own name installed 11.4 and quietly retested the ceiling — green,
  while the range it existed to protect was covered by nothing. Floors now pin their minor
  (`~10.6.0`, `~11.3.0`) and the ceiling floats (`^11`), and a leg whose resolved core does not
  match its name fails.

- **CI runs the test suite ([#32]).** The module had 364 tests and nothing executed them: CI was
  CodeQL, `composer audit`, a CHANGELOG gate and Dependabot auto-merge, so a PR could go green,
  merge and ship while the suite was broken. For a module whose job is enforcing a security
  boundary, "the tests pass if someone remembers" is the wrong guarantee. A new `Tests` workflow
  runs PHPUnit (Unit + Kernel) on every PR and on push to `1.x`. It also adds a blocking `phpcs`
  job (`Drupal`, `DrupalPractice`).

  The workflow installs the **working copy** via a Composer path repo and asserts the symlink
  resolved, so a silent fallback to the released package cannot let the suite pass against code
  nobody changed. Functional tests need a webserver and are not run yet; that is a deliberate
  first step.

### Changed
- **Core requirement `^10.3 || ^11` → `^10.6 || ^11.3`.** Both halves named dead branches.
  Drupal 10.3 has been EOL since 2025-06-16, and `^11` claimed 11.0 (EOL 2025-06-16), 11.1
  (EOL 2025-12-10) and 11.2 (EOL 2026-06-17). Per upstream's lifecycle the only live branches
  are **10.6** and **11.3** (both EOL 2026-12-16) and **11.4** (EOL 2027-07-07), so those are
  what the module claims.

  Support stays as wide as upstream supports — orgs upgrade slowly and a narrow floor
  discourages adoption — but no wider: an EOL branch is not a kindness to advertise. Applies to
  `composer.json`, to the main module plus the `server`, `graphql` and `approval` submodules,
  and to the `README` / `INSTALL` requirements — which kept advertising "Drupal 10.3+ or 11",
  the very claim this release corrects, and which are the text the drupal.org project page
  mirrors.

  **Upgrading:** sites on Drupal 11.0–11.2 will not receive this release. Those branches are
  EOL upstream, and the module never actually worked on 11.0 or 11.1 — see the fatal below.
  Move to 11.3+ or to 10.6.

### Fixed
- **The module fataled on every governed entity update on Drupal 10.6, 11.0 and 11.1 ([#35]).**
  `mcp_sentinel.module` called `EntityInterface::getOriginal()`, which core only added in
  **11.2**. Below that the method does not exist, so a governed update raised
  `Call to undefined method ...::getOriginal()` — on the first write the module was there to
  govern. 11.0 and 11.1 are inside the released `^11` claim, so this affected published
  releases and not only the new floor. Access to the pre-save original now goes through
  `McpAuditLogger::originalOf()`, which uses the modern API where it exists and the property it
  replaced where it does not.
- **Entity types were invisible below Drupal 11.1 ([#35]).** The three entity types were
  declared with PHP attributes, but attribute-based entity type discovery arrived in **11.1**;
  below it `EntityTypeManager` uses `AnnotatedClassDiscovery` and reads annotations only. An
  attribute is not ignored gracefully there — the entity type simply never exists, and every
  service touching it fails (176 errors on the 10.6 leg). The types are declared with
  annotations, which both discovery mechanisms read. Annotations are deprecated in Drupal 11
  and removed in 12; each class documents that this converts back when the floor reaches 11.1.
- **`McpDenyExternalRedirectValidatorTest` never actually ran ([#32]).** All 7 tests errored on
  `No schema for views.view.redirect`: the `redirect` module ships `views.view.redirect` in
  `config/install`, so `installConfig(['redirect'])` required the `views` module — and, once
  added, `image`, `options` and more via `user`'s config — to satisfy an admin listing these
  tests never render. The class now installs only the config it needs and adds the `path_alias`
  entity schema that resolving an `internal:`/`entity:` target consults. The open-redirect gate
  has therefore been untested since it shipped in 1.7.0; it passes.
- **`composer audit` never ran on push ([#32]).** Its trigger targeted branch `1.0.x`, which does
  not exist on this repo — the branch is `1.x`. (`1.0.x` survives on the drupalcode mirror, where
  it is still HEAD, which is likely where the value came from.) Only the `pull_request` trigger
  had ever fired.
- Two long-line PHPCS warnings, so the new standards gate passes on a clean tree.

[#32]: https://github.com/Wilkes-Liberty/mcp_sentinel/issues/32
[#35]: https://github.com/Wilkes-Liberty/mcp_sentinel/issues/35

## [1.8.0] - 2026-07-15

### Fixed
- **`deny_publish` no longer silently unpublishes side-effect entities ([#30]).** The
  presave publish-gate fired on every `EntityPublishedInterface` saved during a governed
  request — not only the entity the agent targeted. Ten entity types implement that
  interface on a standard install, and most are not editorial content. Pathauto mints a
  `path_alias` as a side effect of saving a node, and Paragraphs saves referenced items:
  both were stored unpublished. An unpublished alias does not resolve, so the page lost
  its canonical URL; unpublished paragraphs are invisible to anonymous users, so a
  published page rendered its content to nobody. The agent never touched those entities,
  never asked to publish anything, and the write returned `200 OK`.

  On one production site this had silently hidden **85 paragraphs across 17 published
  pages** and orphaned **56 path aliases**. It looked correct to an authenticated editor;
  only anonymous visitors saw the gap.

  The gate now asks `McpModerationGate::governsPublishedStatus()`, which excludes
  **composite children** (anything declaring `entity_revision_parent_type_field`, such as
  paragraphs — never published in their own right, and saved as a side effect of the
  host) and **routing metadata** (`path_alias` — its status means "is this alias active",
  and the aliased path's own access still applies). The rule is structural rather than a
  list of known module names, and it fails closed: an unfamiliar publishable entity type
  stays governed.

- **A denied publish on an unmoderated entity is now reported, not silently reverted
  ([#30]).** The `McpDenyPublish` constraint previously covered only moderated entities;
  unmoderated ones were left to the presave backstop, which forced `status` to 0 and let
  the write return success. A caller could not distinguish a refusal from a publish, and
  neither could anything built on top. The constraint now applies the same go-live rule
  to both paths — deny only when the entity is being published and was not already
  published — and reports a violation at `status`, surfacing as a 422 through JSON:API
  and REST exactly as the moderated path does. `mcp_sentinel_entity_presave()` keeps the
  `status=0` backstop for saves that never validate (custom code, Drush): the constraint
  reports, the presave enforces.

### Changed
- **`mcp_sentinel_media_create` now creates media unpublished under a deny-publish
  profile.** Media is published by default, which the publish gate correctly reads as a
  go-live the agent never requested. The tool now states the invariant it always relied
  on — an agent uploads, a human publishes — instead of depending on the presave backstop
  to rewrite the status afterwards.

### Upgrading
- A write that previously returned `200 OK` with the entity quietly unpublished now
  returns **422**. That is the point of the fix, but clients that send `status: true` (or
  rely on an entity type's published-by-default) and treat the silent unpublish as
  success will start seeing errors. Set the published state explicitly on create.
- Entities already unpublished by the old behaviour do not self-heal. Sites adopting this
  release should audit for publishable entities that a governed agent touched —
  paragraphs referenced by published nodes, and paths whose aliases are all unpublished —
  and republish them. Note that `entity_reference_revisions` pins a revision: repairing a
  paragraph needs `setNewRevision(FALSE)` or the host keeps rendering the old one.

[#30]: https://github.com/Wilkes-Liberty/mcp_sentinel/issues/30

## [1.7.0] - 2026-07-14

### Added
- **Open-redirect / phishing guard (`deny_external_redirects`).** A new policy-profile
  control blocks a governed agent from creating or updating a `redirect` entity whose
  destination points off-domain — closing an open-redirect vector where an agent could
  turn the site's own domain into a phishing springboard (e.g. `/login →
  https://evil.example/login`). Enforced by a new `McpDenyExternalRedirect` validation
  constraint attached to the `redirect` entity type; validation is the only seam that
  sees the incoming target value (same rationale as `McpDenyPublish`), which field
  edit-access on a JSON:API/REST write does not. The constraint reads
  `redirect_redirect->uri`, treats `internal:`, `entity:`, `base:`, and relative targets
  as always-allowed, and denies only a fully external URL whose host is outside the
  allowlist. **Secure by default:** `deny_external_redirects` defaults to `TRUE`, and
  existing profiles missing the key resolve to `TRUE`. An optional
  `allowed_redirect_hosts` list permits specific external hosts; when empty, the site's
  own host(s) — derived from the request host and `trusted_host_patterns` — are the
  implicit allowlist. The constraint is attached only when the `redirect` module is
  installed, so sites without it are unaffected. Configurable per profile at
  Configuration governance → *Deny off-domain redirects*; `mcp_sentinel_update_10013()`
  backfills the safe defaults onto existing profiles. New `McpDenyExternalRedirectValidatorTest`
  kernel coverage.

## [1.6.1] - 2026-07-05

### Fixed
- **Moderated publish gate no longer blocks `published → draft`.** The deny-publish
  gate for moderated content moved from `hook_entity_field_access()` ('edit') to a new
  `McpDenyPublish` validation constraint. JSON:API and REST check field edit-access
  against the entity's *stored* field value, so the old field-access gate saw a node's
  current `moderation_state` rather than the incoming target and wrongly forbade every
  `moderation_state` write on an already-published node — including a legitimate
  transition back to `draft` (agents could not stage published pages as drafts for
  review; each PATCH returned a 403). The constraint runs on the parsed entity with the
  new value, so it denies only a genuine go-live (a transition *into* a published state,
  or creating already-published content) and returns a clean 422, while allowing
  `published → draft`, `draft → draft`, `published → archived`, and in-place edits of
  already-published content. The human-publish invariant is unchanged: a deny-publish
  agent can never transition content into a published state over JSON:API/REST. The
  unmoderated `status`-flag path continues to be enforced by the presave fallback in
  `mcp_sentinel_entity_presave()`.

### Added
- `McpPublishGateJsonApiTest` functional regression test exercising the publish gate over
  real JSON:API `PATCH`/`POST` requests (published→draft allowed; draft→published and
  create-published denied with 422; non-publish field edits on published content allowed),
  plus a `McpDenyPublishValidatorTest` kernel test for the new constraint.

## [1.6.0] - 2026-07-05

### Added
- **Break-glass grants list** — `/admin/reports/mcp-sentinel/grants` (+ dashboard tab + Reports
  menu link). Read-only view of all active time-boxed `mcp_admin` grants; previously visible
  only in the database.
- **Approval settings form** — `/admin/config/services/mcp-sentinel/approval` lets site admins
  edit `gated_operations` and the break-glass TTL without touching YAML; `configure:` wired in
  `mcp_sentinel_approval.info.yml`.
- `hook_help` implementations for `mcp_sentinel_approval` and `mcp_sentinel_graphql`; small
  `mcp_sentinel_server.module` with `hook_help` matching the module's existing procedural
  pattern.
- `README.md` for the `mcp_sentinel_approval`, `mcp_sentinel_graphql`, and `mcp_sentinel_server`
  submodules.
- `#description` field-level help on the four core policy-profile gates (allow read / write /
  delete / GraphQL mutations) and several settings fields (audit logging, read logging,
  retention, anomaly detection, webhook retention).
- `mcp-sentinel:agent-provision` and `mcp-sentinel:break-glass` added to the README Drush
  command table.
- `McpApprovalAdminUiTest` functional test: settings form saves `gated_operations` + TTL,
  permission-gated (403 without `administer mcp sentinel`), grants list shows an active grant.
- New `content-auditor` provisioning tier (`drush mcp-sentinel:agent-provision content-auditor`):
  the read-only sibling of `content` — the content-editor role with only the `mcp_read` scope,
  so write tools are unreachable at the scope layer. Pair with the connector's `auditor` preset
  for content reports and audits.

### Fixed
- **The config-write approval veto is now actually delivered.** `McpConfigSetTool` dispatched
  its `McpDestructiveActionEvent` with no event name, so it was delivered under the event's
  class name while the `mcp_sentinel_approval` subscriber listens on
  `McpDestructiveActionEvent::NAME` — the listener never fired and a gated config write
  proceeded even when it should have been queued for human approval. It now dispatches under
  the event NAME, so gated config writes are held for approval. The `mcp-sentinel:break-glass`
  Drush command had the identical nameless-dispatch bug (it fail-closed to an error instead of
  queuing a grant request) and is fixed the same way. Added a kernel regression test,
  `McpDestructiveActionEventTest`, covering the config-veto seam (the bulk-delete seam was
  already covered by `McpDestructiveOpEventTest`).

## [1.5.1] - 2026-07-04

### Fixed
- Test-suite fixes so the CI pipeline passes; **no functional or API change from 1.5.0**
  (shipped module code is identical). Updated `McpPolicyResolverOauthTest` to expect the
  1.5.0 `agent_scopes` default that now includes `mcp_config_read`, and removed a redundant
  always-false guard in the tool-scope derivation test that static analysis flagged.

## [1.5.0] - 2026-07-04

### Changed
- **Tool OAuth scopes are now derived from the plugin, not a hand-maintained table.**
  `mcp_sentinel_server` derives each registered tool's required scope from the plugin's
  own declarations — its `ToolOperation` (read vs modifying, via
  `ToolOperation::isModifying()`) and a new `ConfigScopeToolInterface` marker (config vs
  content domain) — replacing the parallel per-tool scope map that could drift from the
  plugin. Config **reads** (`config_get`, `config_list`) now require a dedicated read-only
  `mcp_config_read` scope; config **write** (`config_set`) keeps `mcp_config`. This lets a
  read-only auditor identity read configuration with no config-write capability. Sites must
  ship the `mcp_config_read` scope, a read-only role, and a matching policy profile (see
  INSTALL/README).

### Added
- **`ConfigScopeToolInterface`** — marker implemented by the config tools to declare the
  config scope domain; `ToolScopeResolver` maps `(domain × operation)` to the OAuth scope.
- The shipped `mcp_sentinel.settings` default `agent_scopes` now includes `mcp_config_read`
  so a read-only auditor token (carrying only that scope) is recognised on the governed agent
  channel. Sites that override `agent_scopes` must add `mcp_config_read` to keep the config
  tools reachable.
- **`auditor` provisioning tier** — `drush mcp-sentinel:agent-provision auditor` provisions a
  read-only config auditor (`mcp_config_auditor` role, `mcp_config_read` scope only); the
  `developer` and `admin` tiers also gain `mcp_config_read` so they retain config read.

## [1.4.0] - 2026-06-29

### Added
- **Per-entity-type destructive overrides on policy profiles (`entity_rules`).**
  A profile's global `allow_delete` / `allow_write` flags remain the default for
  every entity type, but an `entity_rules` map can now override them for one type
  at a time, e.g.

  ```yaml
  entity_rules:
    taxonomy_term:
      allow_delete: true
  ```

  The effective permission resolves as
  `entity_rules[type].allow_delete ?? allow_delete` (and the parallel
  `?? allow_write`). This lets an operator open delete for a single low-risk type
  (e.g. `taxonomy_term`, for taxonomy maintenance) while the global no-delete
  guarantee holds for node, media, paragraph, menu, redirect, file, and every
  other type. New entity methods `getEntityRules()`,
  `allowsDeleteForEntityType()`, and `allowsWriteForEntityType()` implement the
  override-then-fallback resolution, and `McpAccessChecker` consults them on the
  write and delete paths (the core-access hook and the bulk tool alike).
- The per-type delete overrides are editable in the profile UI at **Allowed
  operations → Per-entity-type delete overrides**, and the effective rule map is
  reported by `mcp_sentinel_security_policy` (surfaced to the connector as
  `entityRules` in `drupal_security_info`).

### Notes
- This is the *Sentinel* gate only — the Drupal role permission (e.g.
  `delete terms in <vocabulary>`) remains an independent second gate; a delete
  requires **both**.
- No Integration Contract change (contract v1.0-compatible); OAuth scopes,
  identity header, and server-authoritative authz are unchanged.
- No update hook: the new `entity_rules` field defaults to empty, so existing
  profiles are unchanged and behave exactly as before until a rule is added.
- Governance unchanged: server-authoritative authz, attribution, tamper-evident
  audit, DLP/redaction, the config-scope isolation, and the DEV-113 publish gate
  are untouched.

## [1.3.0] - 2026-06-29

### Changed
- **The publish gate is now value-aware on the JSON:API/REST write path.**
  Previously, a deny-publish profile forbade **every** edit to `moderation_state`
  (and `status`) via `hook_entity_field_access`, which also blocked the
  non-publish editorial transitions a content role grants — the agent could not
  set `draft`, `submit_for_review`, `restore`, or `archive` through the connector
  (it received `403 — Publishing is denied by MCP Sentinel`). The gate now inspects
  the **target value** and forbids only a transition to a *published* state
  (`moderation_state`) or a publish via the `status` flag (`status = TRUE`);
  non-publish transitions and unpublishing are allowed. The human-publish
  guarantee is unchanged — any published-state target is still denied with the
  same clear message, and a generic access probe (no pending value) defers to the
  value-bearing write-time check. (DEV-113)

### Added
- **`mcp_sentinel.moderation_gate`** service (`McpModerationGate`) — the single
  source of truth for "does this transition publish?" Both the field-access gate
  and `McpWorkflowTransitionTool` use it, so the JSON:API write path and the
  server-tool path agree on exactly which transitions are go-live. It is
  conservative: only a known, published target state counts as a publish.

### Notes
- No Integration Contract change — OAuth scopes (`mcp_read` / `mcp_write` /
  `mcp_config`), identity header, and server-authoritative authz are unchanged;
  this is contract v1.0-compatible.
- Governance unchanged: server-authoritative authz, attribution, tamper-evident
  audit, DLP/redaction, and the content-tier config-scope isolation are untouched.

## [1.2.0] - 2026-06-27

### Security
- Isolated the configuration tools behind a dedicated **`mcp_config`** OAuth scope.
  `mcp_sentinel_config_get`, `mcp_sentinel_config_list`, and `mcp_sentinel_config_set`
  now require `mcp_config` instead of `mcp_read` / `mcp_write`, so a content-tier token
  (holding only `mcp_read` / `mcp_write`) can no longer read or write Drupal configuration
  through MCP — config management is now isolated to the dev/config tier (the `developer`
  and `admin` tiers in `mcp-sentinel:agent-provision`, which already grant `mcp_config`).
  The transport-layer scope gate is in addition to the existing `allow_config_read` /
  `allow_config_write` / `denied_config_types` policy gates.

### Changed
- `mcp_config` is now part of the default `agent_scopes` so a token carrying only that
  scope is still recognized on the governed agent channel.

> **Upgrade action.** After updating, re-run `drush mcp-sentinel:setup`
> to re-tag the config tools with `mcp_config`. Ensure your config/dev consumer holds the
> `mcp_config` scope (the `oauth2_scope` entity must exist) and that content-tier consumers
> do **not**. Any consumer that previously called the config tools with only `mcp_write`
> will now be denied until granted `mcp_config`.

## [1.1.0] - 2026-06-26

### Security
- Hardened the default `denied_entity_types` to block secret-, governance-, and
  credential-bearing entity types — `oauth2_token`, `key`, `consumer`,
  `encryption_profile`, `mcp_tool_config`, `mcp_policy_profile` — in addition to `user`.
  Because a profile with an empty `allowed_entity_types` means "allow all (minus the
  denylist)", these were previously reachable by any profile with write access. New
  installs get the hardened default; `mcp_sentinel_update_10012()` additively merges the
  list into existing profiles (idempotent; operator-added denies are preserved).

### Fixed
- **CI (phpunit)**: `GraphqlFieldResultsAlterTest` saved `mcp_sentinel.settings` without
  installing the `mcp_sentinel_audit_log` schema, so the `ConfigEvents::SAVE` audit subscriber
  errored on a missing table (2 errors on the drupal.org pipeline, red since 1.0.0-beta5).
  `setUp()` now installs the audit-log schema, matching the sibling kernel tests. Test-only —
  no runtime change.

## [1.0.0] - 2026-06-26

First **stable** release. Promotes the `1.0.0-alpha1` … `1.0.0-beta6` pre-release
series to a stable 1.0.x line under semantic versioning. There are **no code changes
since `1.0.0-beta6`** — this tag marks API stability for the governance surface
(policy-profile fields, MCP tools, events, and Drush commands). Supported core:
`^10.3 || ^11`. Headline scope of the 1.0.0 line, consolidated from the pre-release
entries below:

### Added
- **Two-persona, environment-keyed configuration governance**: per-tier
  `McpPolicyProfile` capabilities (`allow_config_read`, `allow_config_write`,
  `denied_config_types`), governed config MCP tools (`mcp_sentinel_config_get` /
  `_list` / `_set`), and a `ConfigEvents::SAVE` hard-deny + audit subscriber.
- **Publish gate**: agent-authored content lands unpublished (`deny_publish`,
  `max_moderation_state`), with a `status = 0` fallback for unmoderated types.
- **Approval workflow + break-glass**: `mcp_sentinel_approval` gates `delete`,
  `config_import`, and `module_disable`; time-boxed, approval-gated `mcp_admin`
  elevation (never standing).
- **Tamper-evident audit**: HMAC-SHA256 audit hash chain, at-rest audit-metadata
  encryption (`real_aes` encryption profile), DLP redaction, anomaly detection, SIEM
  streaming, and reliable governance webhooks.
- **Admin UX**: dashboard + settings menu links and an in-form setup guide.

See the `1.0.0-beta*` / `1.0.0-alpha*` sections below for full per-release detail.

## [1.0.0-beta6] - 2026-06-26

### Fixed
- **PHP 8.4 compatibility**: the audit-log CSV export (`McpAuditController::buildCsvResponse()`)
  called `fputcsv()` without the `$escape` argument, which PHP 8.4 deprecates — under the
  test deprecation handler this errored, and on PHP 8.4 sites the export would emit a
  deprecation notice. The separator/enclosure/escape are now passed explicitly (no change to
  output). Fixes the red `McpAuditFilterExportTest` CSV jobs in CI.
- **Test**: `McpDashboardTest::testDashboardRendersForPermittedUser` granted the test user
  `access site reports` so the core Reports index (`/admin/reports`) renders; previously the
  page 403'd and the dashboard menu-link assertion failed. Added an explicit 200 assertion so
  the cause is obvious if it regresses.

## [1.0.0-beta5] - 2026-06-26

### Added
- **Configuration governance (two-persona, environment-keyed least privilege).**
  A new layer that governs configuration operations and content publishing under
  the resolved policy profile, additive and default-off:
  - **Profile fields** (`McpPolicyProfile`): `allow_config_read`,
    `allow_config_write`, `denied_config_types` (name-prefix denylist),
    `deny_publish`, and `max_moderation_state`. All default to the safe value
    (config off, publishing denied); existing profiles are backfilled by
    `mcp_sentinel_update_10011()`. A new "Configuration governance" tab on the
    policy-profile form edits them.
  - **Config access seam**: `McpAccessChecker::checkConfigAccess()` mirrors the
    entity-access pattern (master switch, IP allowlist, denylist, read/write
    gates). Three new governed MCP tools — `mcp_sentinel_config_get`,
    `mcp_sentinel_config_list`, `mcp_sentinel_config_set` — registered via
    `drush mcp-sentinel:setup`. Config reads/lists honor `audit_log_reads`.
  - **Hard-deny config subscriber**: a `ConfigEvents::SAVE` subscriber audits
    every governed config save (`config_save`, with a redaction/DLP-aware diff
    via `McpAuditLogger::computeConfigDiff()`) and hard-denies — reverting the
    persisted value and throwing — a governed write to a `denied_config_types`
    name, closing the direct-`Config::save()` bypass.
- **Publish gate.** Agent-authored content lands unpublished unless a profile
  opts in. Enforced at the `mcp_sentinel_workflow_transition` tool (value-aware:
  blocks transitions to a published state and beyond `max_moderation_state`),
  with `hook_entity_field_access` (`edit` on `moderation_state`/`status`) and an
  `entity_presave` `setUnpublished()` fallback as defense in depth.
- **Approval coverage for config/admin ops.** `gated_operations` now defaults to
  `delete`, `config_import`, `module_disable`. A non-entity
  `McpDestructiveActionEvent` + subscriber queue these for human approval, and
  `McpApprovalExecutor` replays `config_import` and `module_disable` on approval.
- **`mcp-sentinel:agent-provision <tier> --env`** drush command — idempotently
  provisions a tier's role, dedicated agent account, and OAuth consumer (one
  source of truth so connector/Keychain/consumer cannot drift). Secrets remain a
  human action.
- **Time-boxed `mcp_admin` break-glass.** The admin role is never standing:
  `mcp-sentinel:break-glass <uid>` raises an always-gated approval request; on
  approval the role is granted with a TTL (`break_glass_ttl_seconds`) and
  recorded as an `mcp_admin_grant` entity, then auto-revoked by
  `mcp_sentinel_approval_cron()`.
- **`config_governance` status guard.** `McpUrgentConditions` emits a critical
  condition (surfaced on the dashboard and as a non-zero `mcp-sentinel:status`
  exit) when config write is reachable but governance is not live — never fail
  open.

## [1.0.0-beta4] - 2026-06-22

### Fixed
- Drupal.org GitLab CI was red on `1.0.x` (phpcs, phpstan, phpunit). All fixes
  are in code introduced by the fail-loud requirement plus one type-hint:
  - **phpunit** — `McpRequirementsTest` invoked `mcp_sentinel_requirements()`
    directly, which uses the `REQUIREMENT_*` severity constants from
    `core/includes/install.inc`; that file is loaded by core before runtime
    requirements run but not in a kernel test, causing "Undefined constant
    REQUIREMENT_WARNING". The test now loads `install.inc` in `setUp()`. It also
    installs the `path_alias` entity schema, because the warning the hook builds
    renders a settings link via `Url::fromRoute()`, which resolves path aliases
    (a latent failure the undefined-constant error had been masking).
  - **phpstan** — `McpSentinelServerCommands::setup()` type-hinted the
    `mcp_tool_config` entity with the optional `mcp_server_tool_bridge` module's
    concrete class, which static analysis cannot resolve (6 errors). Retyped to
    `\Drupal\Core\Config\Entity\ConfigEntityInterface`.
  - **phpcs** — fixed three 81-char lines in `mcp_sentinel.install` and a
    non-capitalized doc-comment short description in `McpRequirementsTest`.

### Added
- Admin menu links for the governance **dashboard** (`/admin/reports/mcp-sentinel`,
  under Reports) and the **settings** form (`/admin/config/services/mcp-sentinel`,
  under Configuration → Web services). Both were previously reachable only by direct
  URL or local-task tabs, so the dashboard never appeared in the Reports listing and
  the settings form never appeared in the Web services group. Access is unchanged —
  each link inherits its route's existing permission requirement
  (`mcp_sentinel.links.menu.yml`).
- A collapsed, unobtrusive **"Setup & configuration guide"** on the settings form
  (`McpSettingsForm`): a short site-builder quickstart (install → register tools →
  make requests governable → define a policy profile → configure a signing Key),
  linking to policy profiles, the Keys UI, and the shipped `README.md` / `INSTALL.md`
  / `API.md`. It is a curated quickstart, not a copy — the README and `hook_help()`
  remain the source of truth.
- CI: Slack release notification (`.github/workflows/release-notify.yml`) — posts to the
  maintainers' release channel on release tags; no-ops without the `SLACK_WEBHOOK_RELEASES` secret.
- Fail-loud runtime requirement (`mcp_sentinel_requirements('runtime')`): the
  status report now raises a WARNING ("MCP Sentinel: not governing any request")
  when the module is enabled but governance can never engage — i.e. both
  `agent_scopes` and `agent_oauth_clients` are empty and the local-dev role
  fallback is not usable (so `McpOauthContext::isAgentChannel()` can never fire),
  or no `mcp_policy_profile` exists (so `McpPolicyResolver::resolve()` always
  returns NULL). The check mirrors the real governance decision and links to the
  settings form. This closes the silent no-op footgun where the module fails open
  without telling the operator.
- CI: Dependabot patch/minor PRs now auto-merge once checks pass (majors still
  reviewed), via the org reusable workflow
  (`.github/workflows/dependabot-automerge.yml` calls the shared
  `dependabot-automerge.yml` in `Wilkes-Liberty/.github`).
- Adopted the shared **Integration Contract v1.0** (published by the companion
  connector at `docs/integration-contract.md`). The connector's `X-MCP-Client`
  label is now recorded in the audit log — log-only, as the `mcp_client`
  metadata field, never an enforcement signal. `docs/CONNECTOR.md` documents the
  contract surface (log-only client identity, `mcp_read`/`mcp_write` scopes, the
  `/drupal-mcp/context` endpoint, and server-authoritative authorization keyed on
  role + scopes). Compatibility: mcp_sentinel ≥ 1.0 ↔ drupal-mcp-connector ≥ 0.6.
- Adopted the organization governance baseline for GitHub. Added a CHANGELOG
  check (`.github/workflows/changelog.yml`, with a `no-changelog` bypass label)
  and CHANGELOG autoupdate (`.github/workflows/changelog-autoupdate.yml`), both
  calling the shared reusable workflows in `Wilkes-Liberty/.github`. Added
  Dependabot (`.github/dependabot.yml`) for the `composer` and `github-actions`
  ecosystems on a weekly schedule. Added a non-blocking PHP dependency audit
  (`.github/workflows/composer-audit.yml`) that runs `composer audit` on pull
  requests and on pushes to `1.0.x`; CodeQL is intentionally omitted as it does
  not support PHP.

### Changed
- CI: the CHANGELOG check now exempts Dependabot PRs automatically (author
  `dependabot[bot]`), so dependency bumps no longer need a changelog entry or the
  `no-changelog` label.
- **OAuth scope machine ids standardized to underscores: `mcp:read` →
  `mcp_read`, `mcp:write` → `mcp_write`.** This is a **contract change**.
  Governance matches the scope *name* carried on a validated token against
  `mcp_sentinel.settings:agent_scopes`; the install default, the settings-form
  default, the `mcp-sentinel:setup` tool→scope tags, and all docs now use the
  underscore form so token, tagging, and governance agree end-to-end. **Action
  required for existing installs that created colon-form scopes:** rename your
  `Oauth2Scope` entities (and any consumer `scopes`) and update
  `agent_scopes` to the underscore form. See `docs/UPGRADE.md`.
- Renamed all references to the companion connector to its final public name
  **`drupal-mcp-connector`** (formerly published under its working name; repo
  `Wilkes-Liberty/drupal-mcp-connector`, npm `drupal-mcp-connector`). The
  `X-MCP-Client` label default is now `drupal-mcp-connector/<version>`.
- CI: made the GitHub-mirror workflows self-contained instead of calling reusable
  workflows in the private `Wilkes-Liberty/.github` repo. A public repository
  cannot use reusable workflows from a private one, so every PR run was failing at
  startup ("workflow file issue"). `changelog.yml` and `dependabot-automerge.yml`
  now inline their logic (no external repo dependency, so forks work too);
  `changelog-autoupdate.yml` is removed (it required an org GitHub App). Also
  dropped the `composer` Dependabot ecosystem — the Drupal contrib deps live on
  packages.drupal.org, not Packagist, so Dependabot could not resolve them.
- Docs clarity: INSTALL.md now states the underscore scope form is the default
  (most sites need no change) and links the colon-form migration section directly;
  added an "agent discovery" pointer to the `/drupal-mcp/context` endpoint after
  OAuth setup. docs/CONNECTOR.md clarifies that `mcp_server_oauth` is optional
  (per-tool transport-layer scope enforcement) and is not required for governance.

## [1.0.0-beta3] - 2026-06-02

### Fixed
- Drupal.org CI code-quality jobs: added project words for CSpell, fixed the
  Stylelint CSS property order, removed a redundant ESLint `'use strict'`, and
  wrapped a PHPCS line-length warning. No functional change.

### Changed
- Module, composer, and project-page descriptions updated to the current
  governance feature set.

## [1.0.0-beta2] - 2026-06-02

### Added
- Reusable in-form multi-row list editor trait.
- Live policy-preview summary on the profile form; refreshes via AJAX when gate or cap fields change.
- McpMetrics dashboard-data service (`mcp_sentinel.metrics`): read-only, window-bounded aggregation over the existing audit, webhook, approval, anomaly, and config stores.
- McpUrgentConditions service (`mcp_sentinel.urgent_conditions`): evaluates critical/warning conditions (broken hash chain, unresolvable encryption profile, governance off with recent traffic, unresolvable webhook signing key) plus the operator broadcast.
- McpChartRenderer service (`mcp_sentinel.chart_renderer`): renders metric series as charts with a self-contained inline-SVG fallback and an optional `drupal/charts` upgrade (added to composer `suggest`).
- Governance dashboard at `/admin/reports/mcp-sentinel` (`McpDashboardController`): urgent-conditions banner, posture hero, status tiles, chain-integrity card, top-agents and denied-by-policy panels, quick actions, and an active-controls strip — each widget guarded so a failing metric degrades gracefully. Local-task tabs (Dashboard · Audit log · Webhook deliveries · Approvals) navigate the report surface.
- Six dashboard charts (audit volume with anomaly markers, allowed-vs-denied, operation mix, top agents, denied reasons, webhook health) via `McpChartRenderer`, with a server-rendered time-window toggle (`?window=24h|7d|30d`, default 24h) and click-to-drill links into the filtered audit / webhook logs.
- CSRF-protected **Verify chain now** dashboard action (`mcp_sentinel.verify_chain`): re-runs `verifyChain()` and writes `@state` `mcp_sentinel.last_verify` in the same shape as the Drush command, then redirects to the dashboard with a status message.
- Site-wide **critical** urgent banner via `hook_page_top()`: shown on admin pages (only to users with *View MCP Sentinel audit log*) so a broken hash chain or unresolvable signing key is seen even off the dashboard, with per-user dismissal (private tempstore) via a CSRF-protected endpoint. Warning/info conditions remain dashboard-only.

### Changed
- Audit log listing moved from `/admin/reports/mcp-sentinel` to `/admin/reports/mcp-sentinel/audit` (the base path is now the governance dashboard); the route name `mcp_sentinel.audit_log` and the export route are unchanged.
- Settings form reorganized into vertical tabs; added a dashboard operator-broadcast message.
- DLP patterns edited via an add/remove row table (config storage unchanged).
- Anomaly rules edited via an add/remove row table (config storage unchanged).
- Webhook endpoints edited via a dynamic add/remove editor (config storage unchanged).
- Policy-profile form grouped into vertical tabs (Identity · Allowed operations · Entity scope · Redaction · Rate limits &amp; quotas · Network/IP).
- Audit log listing: colored status/operation badges, per-row expandable metadata (`<details>`), prominent CSV/JSON export buttons, and a mini volume/allowed-vs-denied chart strip at the top (reusing `McpChartRenderer` + `McpMetrics`).
- Webhook delivery log: colored status badges (sent/failed/pending/failed_ssrf), per-row expandable payload/response (`<details>`), a status + endpoint filter form (`McpWebhookFilterForm`), and a CSRF-protected prune action.
- Approval queue: age and reason columns, a status filter, and a conditional "Approvals" dashboard tab (shown when `mcp_sentinel_approval` is enabled).

## [1.0.0-beta1] - 2026-06-02

> Hardening, test-coverage, and documentation work over `1.0.0-alpha2`
> (Phase 5). Additive only — no breaking changes. Notably closed a JSON:API
> entity-create governance bypass and three holistic-security-review findings.

### Security
- **Webhook SSRF guard now covers IPv6-only (AAAA) hosts (F17).**
  `McpWebhookWorker::validateAndResolveHost()` resolved only IPv4 A records, so a
  hostname with ONLY an AAAA record (e.g. resolving to `::1` or `fd00::/8`)
  slipped through unpinned and let cURL connect to a private IPv6 at send time.
  The worker now also resolves AAAA records, runs every resolved IP (v4 and v6)
  through the internal-range guard, blocks fail-closed if ANY resolved address is
  internal, and pins a public IPv6 via `CURLOPT_RESOLVE` using the bracketed
  `host:port:[ipv6]` format. HTTPS enforcement is unchanged.
- **IP allowlist now enforced at the write tools' `checkAccess()` (F15).** The
  three read tools gated the IP allowlist in `checkAccess()`, but the four write
  tools (`McpNodeOperationsTool`, `McpBulkOperationsTool`, `McpMediaUploadTool`,
  `McpWorkflowTransitionTool`) only checked the permission, so an IP-blocked
  governed agent could probe tool availability and the early-return error paths
  skipped the per-entity IP gate. Each write tool's `checkAccess()` now resolves
  the profile and, when governed and `isClientIpAllowed()` fails, returns
  `AccessResult::forbidden()` with `max-age 0`. Ungoverned accounts are unaffected.
- **JSON:API filter-access denials now carry cache contexts (cache-bleed fix,
  F16).** `McpAccessChecker::getJsonApiFilterAccess()` returned forbidden results
  without the `user.roles` + `oauth2_scopes` cache contexts every other governed
  result attaches, so the filter-access cache could serve a governed deny to a
  non-governed account (or vice-versa). Forbidden results now add those contexts
  plus the settings/profile cache tags, and are `max-age 0` when the profile has a
  non-empty `allowed_ips` list.
- **JSON:API entity creation is now governed (closed a write-plane bypass).**
  `hook_entity_access` does not fire for entity CREATE, so JSON:API `POST` (new
  entity) — routed through `_entity_create_access` → `hook_entity_create_access` —
  previously bypassed the write gate, the allowed/denied entity-type policy, and
  the IP allowlist. The module now implements `mcp_sentinel_entity_create_access`,
  delegating to a shared `McpAccessChecker::checkCreateAccess()` that enforces the
  master switch, IP allowlist, entity-type allow/deny policy, and write gate with
  the same cacheability rules. Create-access governance now matches existing-entity
  (PATCH/DELETE) semantics.
- **JSON:API IP allowlist now covers collections, not just individual resources.**
  The IP gate fired via `hook_entity_access` (individual `/{uuid}` reads) but the
  collection endpoint is governed by `hook_jsonapi_entity_filter_access`, which
  only checked entity-type allow/deny — so a governed agent from a disallowed IP
  could still enumerate collections. The IP allowlist is now enforced for ALL
  governed JSON:API traffic (collection, individual, and writes) at the
  `McpJsonApiPageLimitSubscriber` (`KernelEvents::REQUEST`) seam, which denies
  (403) when `isClientIpAllowed()` fails. Empty `allowed_ips` imposes no
  restriction; the individual-entity path remains gated by `hook_entity_access`
  (defence in depth).

### Added (tests)
- **GraphQL governance** (`mcp_sentinel_graphql`): redaction, DLP masking, and
  result-cap coverage for the field-results-alter hook, plus mutation/query
  gating and blocked-operation auditing.
- **Content tools**: behavioral kernel coverage for the node-operations,
  media-upload, and workflow-transition tools, and the content-lock, security-
  policy, and site-context tools.
- **OAuth agent-channel end-to-end** (`McpOauthChannelTest`): the role-fallback
  governed path enforces write gates over real HTTP, non-governed users are
  unaffected, successful governed writes are audited, and the OAuth-primary model
  ignores the `mcp_api` role when the fallback is disabled.
- **JSON:API write governance** (`McpJsonApiWriteGovernanceTest`,
  `McpContentToolGovernanceTest`): governed `POST`/`PATCH` blocked when
  `allow_write=FALSE` (403) and allowed when on, read-gate enforcement,
  denied-type and disallowed-IP blocks, the `page[limit]` cap via the live
  subscriber (400), and a non-governed admin bypassing Sentinel gates.
- **Phase 4 controls, functional** (`McpPhase4ControlsFunctionalTest`):
  rate-limit blocks after threshold; exfiltration page-cap returns 400 over real
  HTTP; IP allowlist denies an out-of-CIDR client (and permits when unrestricted);
  the anomaly detector fires on seeded audit rows and the dispatcher runs cleanly.
- **Governed-request harness trait** (`McpGovernedRequestTrait`): HTTP Basic auth
  and query-string support for the functional suite.
- **Server submodule registration** (`McpServerRegistrationTest`): every base
  Tool plugin is discoverable by `plugin.manager.tool`, instantiates without
  error, is covered by the `McpSentinelServerCommands::TOOLS` constant, and uses
  an `mcp:*` scope.
- **Drush commands** (`McpDrushCommandsTest`): all six base commands exercised
  directly — `audit-verify` (clean → success, tampered → failure), `webhook-prune`,
  `lock-clear`, `audit-purge`, `webhook-replay`, and `status`.
- **Update-hook chain 10001–10010** (`McpUpdateHookChainTest`): each hook
  individually (idempotency, schema and config end-state) plus a full-chain
  integration test that confirms the audit hash chain stays intact across the
  whole update path.
- **Uninstall cleanliness** (`McpUninstallTest`): the `mcp_sentinel_*` tables,
  module config (settings + all profiles), and `mcp_api` role are all removed,
  leaving no orphaned footprint.
- **Field-access redaction** (`McpFieldAccessRedactionTest`): governed agent on a
  redacted field is forbidden, non-governed users are neutral, non-view
  operations are not redacted, and results always carry the `user.roles` +
  `oauth2_scopes` cache contexts.
- **Create-access + cache invariants** (`McpAccessCheckerTest`,
  `McpIpAllowlistTest`): `checkCreateAccess()` write-gate, denied-type, allowlist,
  and master-switch cases, and `max-age 0` on all forbidden branches when
  `allowed_ips` is non-empty.

### Documentation
- Added `mcp_sentinel_help()` (`hook_help`) — a routed overview page at
  `/admin/help/mcp_sentinel` covering the trust model, capabilities, submodules,
  and links to the settings and audit routes.
- Added `INSTALL.md` (install steps, dependencies, submodule enablement, the
  OAuth/connector pointers, and the reverse-proxy requirement for IP allowlisting)
  and `API.md` (the `McpDestructiveOpEvent` veto seam, the `McpEntityEvent`
  audit/webhook seam, the Tool plugin contract, the policy-profile entity, and
  the public services).
- README: added a consolidated admin-routes and Drush-command reference, pointers
  to `INSTALL.md`/`API.md`, and a note explaining why `composer.json` keeps
  `minimum-stability: dev` (the dev-only `drupal/mcp_server` has no stable tag).
- Clarified the external tool-count claims: the README "66 tools" now
  unambiguously refers to the external `drupal-mcp-connector` Node connector (66
  connector tools across 9 modules), not Sentinel's own plugins; the
  `composer.json` suggest for `drupal/mcp_tools` cites that project's own count
  (222 tools across 34 submodules).

## [1.0.0-alpha2] - 2026-06-02

### Added
- **Per-profile IP allowlisting:**
  - A new `allowed_ips` field on every `mcp_policy_profile` config entity accepts
    a sequence of IPv4/IPv6 addresses and CIDR blocks. An empty list means no
    restriction (any IP permitted); this is the safe default and the value set by
    `update_10010` on all existing profiles.
  - `McpAccessChecker::checkEntityAccess()` now enforces the allowlist as an
    early-return check before operation gates. The client IP is obtained via
    Symfony's trusted-proxy-aware `Request::getClientIp()` — never from raw
    `X-Forwarded-For`/`X-Real-IP` headers — so an attacker who forges an allowed
    IP in a header cannot bypass the allowlist unless the connecting proxy is
    already in Drupal's `reverse_proxy_addresses` list.
  - IPv4/IPv6 single-address and CIDR matching is done by
    `Symfony\Component\HttpFoundation\IpUtils::checkIp()`, which is bundled with
    Drupal and handles both address families and prefix notation correctly.
  - The policy profile add/edit form gains an *IP allowlist* fieldset with a
    validated textarea (one IP or CIDR per line). Each line is validated on save
    with `filter_var()` plus CIDR prefix-length range checks; malformed entries
    are rejected. The field description documents the reverse-proxy requirement.
  - **Trusted-proxy requirement (IMPORTANT):** IP allowlisting requires Drupal's
    reverse-proxy settings to be correctly configured in `settings.php`
    (`$settings['reverse_proxy'] = TRUE` and `$settings['reverse_proxy_addresses']`).
    Without those settings, `getClientIp()` returns the proxy's IP rather than the
    real client's. The README documents this prominently. An empty `allowed_ips`
    list (the default) disables IP enforcement and is always safe to leave in place
    if trusted proxies are not configured.
  - Scope: enforcement covers the entity-access layer (`McpAccessChecker`,
    `hook_entity_access`) as well as `McpContentLockTool`, `McpSecurityPolicyTool`,
    `McpSiteContextTool`, and the `/drupal-mcp/context` endpoint. All governed
    paths enforce the same IP gate via a shared
    `McpAccessChecker::isClientIpAllowed()` helper — a single canonical
    implementation.
  - **Cache safety:** when a profile has a non-empty `allowed_ips` list, EVERY
    `AccessResult` returned by `checkEntityAccess()` is marked `max-age 0`
    (uncacheable). Client IP is not a Drupal cache context; a cached "allowed"
    result could be re-served to a later request from the same account but a
    different, disallowed IP. The `/drupal-mcp/context` response carries
    `Cache-Control: no-store` for the same reason.
  - The IP gate is applied strictly to governed requests (accounts for which a
    policy profile resolves). Ungoverned cookie-session traffic is never affected.
  - `update_10010` backfills `allowed_ips: []` on all existing profiles during a
    `drush updb` run.
- **Anomaly detection & alerting:** cron-evaluated rules over the MCP audit log
  stream. The new `McpAnomalyDetector` service (`mcp_sentinel.anomaly_detector`)
  evaluates all enabled anomaly rules on each cron run. Each rule specifies an
  `operation_pattern`, a `window_seconds` lookback, and a `count threshold`. When
  the count of matching rows within the window meets or exceeds the threshold,
  the rule fires. Patterns use an exact `=` match by default, so a pattern like
  `entity` does not silently match both `entity_save` and `entity_delete`; append
  `*` to opt in to prefix matching (`entity*` matches everything starting with
  `entity`). Alerts are dispatched through up to three channels via the new
  `McpAlertDispatcher` service (`mcp_sentinel.anomaly_alert_dispatcher`): the
  `mcp_sentinel` logger channel (warning-level; on by default), email (configured
  via `anomaly_alert_email`; disabled when empty), and webhook (enqueues an
  `mcp.anomaly.alert` event through the `McpWebhookQueueManager`, inheriting
  retry/SSRF/HMAC — enabled via `anomaly_alert_webhook`). Alert storms are
  prevented by mandatory debounce: a rule fires at most once per
  `debounce_seconds` (default 3600), stored in `@state` under
  `mcp_sentinel.anomaly_last_alert.{rule_id}`. Zero enabled rules ship by
  default — operators opt in per-site to avoid false positives during content
  imports. `update_10009` seeds the anomaly settings on existing installs. The
  settings form gains an *Anomaly detection* fieldset for enabling detection,
  configuring alert channels, and managing rules via a pipe-delimited textarea.
  - **Governed denied_access auditing:** to give the detector a reliable signal,
    all governed Tool plugins (`McpBulkOperationsTool`, `McpNodeOperationsTool`,
    `McpWorkflowTransitionTool`, `McpMediaUploadTool`) now write a `denied_access`
    audit row whenever a governed agent is denied by policy (`McpAccessChecker`)
    or core entity access. In `McpBulkOperationsTool`, one row is written per
    denied entity ID, so an agent hammering N forbidden deletes produces N rows —
    the correct input for a `denied_access_storm` count-threshold rule. The
    `audit_log_reads` toggle is intentionally ignored; `denied_access` is a
    security event logged whenever `audit_enabled` is true. Each row carries
    `tool`, `entity_type`, `id`, `operation`, and `reason` in its metadata. Scope
    is the explicit Tool execution path; JSON:API/GraphQL denial-logging is a
    future enhancement.
- **Reliable webhooks — queued delivery with retry/backoff, multiple endpoints,
  per-event filtering, delivery log + replay, and an SSRF guard:** webhook
  delivery moved off the old fire-and-forget `httpClient->requestAsync()` path
  (which silently lost notifications if PHP exited before the promise settled)
  onto the Drupal queue system. `McpEventDispatcher::dispatch()` keeps its public
  signature, but now enqueues via the new `McpWebhookQueueManager`
  (`mcp_sentinel.webhook_queue_manager`): for each enabled endpoint whose event
  filter matches, it writes a `pending` row to the new
  `mcp_sentinel_webhook_delivery` table and pushes an item onto the
  `mcp_sentinel_webhook_delivery` queue.
  - **Multiple endpoints + per-event filtering:** the new `webhook_endpoints`
    setting is a sequence of `{id, label, url, secret_key, events[], enabled}`
    maps. An endpoint receives only events whose name is in its `events` list
    (empty = all events). HTTPS is required.
  - **Retry + exponential backoff:** the `McpWebhookWorker` QueueWorker
    (`id: mcp_sentinel_webhook_delivery`, cron time 30 s) POSTs the signed body
    and, on a non-2xx response or network error, schedules a retry — 5 attempts
    with backoff intervals of 30 s, 5 min, 30 min, 2 h, 8 h. The delivery row's
    `next_attempt` gates early sends (not-yet-due rows are requeued unchanged);
    after the 5th attempt the row is marked `failed`. A row already `sent` (or
    terminally `failed`/`failed_ssrf`) short-circuits with no HTTP call, so a
    duplicate queue item or concurrent worker can never double-send.
  - **SSRF guard (two layers):** Layer 1 at enqueue time rejects non-HTTPS URLs
    and obvious internal literals (`localhost`, `127.*`, `0.0.0.0`, `::1`).
    Layer 2 runs in the worker at send time (DNS can rebind after enqueue):
    literal IPs are validated directly and hostnames are resolved via
    `gethostbynamel()`, blocking any address in a private/loopback/link-local/
    reserved range (RFC1918 `10/8`, `172.16/12`, `192.168/16`, link-local
    `169.254/16`, loopback `127/8` + `::1`, unique-local `fc00::/7`, etc.);
    blocked rows are marked `failed_ssrf`. A global `allow_internal_webhook_urls`
    flag (default `FALSE`) disables Layer 2 only for legitimate internal-network
    deployments; HTTPS enforcement always applies.
  - **HMAC signing:** the body is signed with HMAC-SHA256 using the endpoint's
    Key-resolved secret and sent in the `X-MCP-Signature: sha256=…` header.
  - **Delivery log UI + replay:** a report at
    `/admin/reports/mcp-sentinel/webhooks` (permission `administer mcp sentinel`)
    lists recent deliveries with status, attempts, last response code and next
    attempt. A CSRF-protected **Replay** action (and `drush
    mcp-sentinel:webhook-replay <id>`) resets a `failed`/`sent` row to `pending`,
    attempts `0`, and re-queues it.
  - **Retention/prune:** the `webhook_delivery_retention_days` setting (default
    30) bounds table growth; `drush mcp-sentinel:webhook-prune` and `hook_cron`
    delete rows older than the window.
  - **Migration:** `update_10007` creates the delivery-log table; `update_10008`
    seeds the retention/opt-out defaults and migrates a legacy single
    `webhook_url`/`webhook_secret_key`/`webhook_enabled` into one
    `webhook_endpoints` entry (legacy keys retained for review). The settings
    form gains a *Reliable webhooks* section managing endpoints, retention and
    the internal-URL opt-out, and keeps the legacy single-endpoint fields visible
    with a deprecation notice.
- **Per-profile exfiltration guards (result-count, response-size, JSON:API page
  ceiling):** each `mcp_policy_profile` now carries `result_count_cap` (default
  `0` = unlimited) and `response_size_cap` (default `0` = unlimited) fields. A
  cap of `0` short-circuits the guard; no overhead on unlimited profiles. The
  new `McpExfiltrationGuard` service (`mcp_sentinel.exfiltration_guard`) enforces
  both caps at three seams:
  - **Tool output** — `McpBulkOperationsTool` truncates the `succeeded` result
    list to `result_count_cap` before returning `ExecutableResult::success()`.
    When truncation occurs, `_result_truncated: true` and `_result_cap: <n>` are
    added to the result data so the agent is never silently misled. The
    `response_size_cap` is also enforced at this seam: because all write
    operations have already executed, the payload is **truncated** (not
    rejected) to fit under the cap — returning failure after a completed write
    batch would misreport success as failure and could trigger agent retries that
    toggle publish/unpublish state. When size truncation occurs, `_size_truncated:
    true` and `_size_cap: <n>` are added; the success message notes the
    truncation. Pure-read tools may still use `checkResponseSizeCap()` which
    returns `ExecutableResult::failure()` before any data is materialised.
  - **JSON:API page ceiling** — a `KernelEvents::REQUEST` subscriber
    (`McpJsonApiPageLimitSubscriber`, priority -20) intercepts `page[limit]`
    parameters for governed agents, throwing HTTP 400 before the query runs.
    Path matching uses `str_contains('/jsonapi/')` rather than
    `str_starts_with('/jsonapi/')` so that URL-language-negotiated paths such as
    `/en/jsonapi/node/article` are correctly governed. Non-positive `page[limit]`
    values (0, negative, non-numeric) are passed through without a cap comparison
    and left for JSON:API's own parameter validation. Note:
    `hook_jsonapi_resource_params_alter` does NOT exist in Drupal 11.3 core;
    this subscriber is the correct implementation path.
  - **GraphQL multi-value field lists** — `hook_graphql_compose_field_results_alter`
    in `mcp_sentinel_graphql.module` truncates field result lists to
    `result_count_cap` as a third pass after field-name redaction and DLP
    masking. Non-governed requests are unaffected.
  The profile add/edit form gains an *Exfiltration guards* fieldset exposing both
  cap fields. Recommended starting values: 500 result items / 2 097 152 bytes
  (2 MB). `update_10006` backfills both fields on existing
  profiles to `0` (unlimited). Ungoverned requests are never capped.
- **Per-profile rate limiting & quotas via core flood:** each `mcp_policy_profile`
  now carries `rate_limit_requests` (default `0` = unlimited) and
  `rate_limit_window` (default `60` seconds) fields. When `rate_limit_requests`
  is non-zero, the `McpRateLimiter` service (`mcp_sentinel.rate_limiter`)
  enforces the limit using Drupal's core `@flood` service. The flood key is
  `mcp_sentinel.profile.{profile_id}.{uid}` — keyed on the server-resolved
  authenticated UID only, preventing key-cycling bypass attacks. A `0` request
  limit short-circuits before touching flood. Enforcement fires at the top of
  all four governed Tool plugins: `mcp_sentinel_node_operations`,
  `mcp_sentinel_bulk_operations`, `mcp_sentinel_media_create`, and
  `mcp_sentinel_workflow_transition`. Over-limit calls log an audit row with
  operation `rate_limit_exceeded` and return a failure result equivalent to
  HTTP 429. The profile add/edit form gains a *Rate limits* fieldset with the
  two new fields. `update_10006` backfills the fields on existing profiles:
  `rate_limit_window` defaults to `60` (so that setting
  `rate_limit_requests > 0` on an upgraded profile takes effect immediately);
  `rate_limit_requests`, `result_count_cap`, and `response_size_cap` default
  to `0` (unlimited). Recommended prod starting point: 300 requests / 60 s
  window.
- **Tamper-evident audit log with HMAC hash chain + `audit-verify`:** every
  audit row stores a `prev_hash` (the preceding row's hash) and `row_hash`
  (HMAC-SHA256 of `prev_hash | canonical-JSON` when `audit_hash_key` is set to a
  Key entity ID, plain SHA-256 as a zero-config fallback). Any insertion,
  deletion, or modification of a historical row breaks the chain; run
  `drush mcp-sentinel:audit-verify` to detect it (exits non-zero if broken). The
  canonical includes the forensic columns `entity_label`, `ip_address`, and
  `user_agent` in fixed key order, and the read-latest-then-insert critical
  section is serialized via Drupal's lock service to prevent races under
  concurrent writes. `update_10003` adds the two columns; `update_10004` adds the
  `audit_hash_key` setting.
- **Redaction-aware change diffs in the audit log:** governed entity updates now
  include a `changes` map (`{field: {old, new}}`) in the audit metadata,
  capturing exactly what changed. Fields listed in the resolved policy profile's
  `redacted_fields` are stored as `[REDACTED]` (both old and new values), so
  sensitive field values never appear in the audit trail. Unchanged fields and
  internal revision-bookkeeping fields are omitted. Values are capped at 255
  characters and at most 50 fields are recorded per event.
- **Filterable audit log UI with CSV/JSON export:** the
  `/admin/reports/mcp-sentinel` listing now exposes a GET-based filter form
  (operation, entity type, UID, date range). A new
  `/admin/reports/mcp-sentinel/export` route (permission
  `view mcp sentinel audit log`) streams the filtered log as a CSV download by
  default or a JSON array when `?format=json` is requested. All metadata reads
  in the controller flow through `McpAuditLogger::decodeMetadata()`, the accessor
  seam that transparently decrypts at-rest-encrypted rows.
- **SIEM streaming via a dedicated logger channel:** when the *Enable SIEM
  streaming* setting (`siem_enabled`) is turned on, every successful audit write
  also emits an `info`-level record to the dedicated `mcp_sentinel_audit`
  logger channel. The message is the stable string `mcp_sentinel_audit_event`
  (suitable for log-aggregator grouping); all variable data is in a structured
  context array: `operation`, `uid`, `entity_type`, `bundle`, `entity_id`,
  `timestamp`, `row_hash`. Route the channel to syslog (via the core Syslog
  module or Monolog) to stream structured audit events to a SIEM without
  database polling. See the README for configuration details.
- **DLP value-pattern redaction + partial masking (opt-in):** a new
  `McpDlp` service scans governed field values against configurable PII
  patterns (email, US phone, SSN, 16-digit credit card, plus unlimited
  site-defined custom patterns) and either fully redacts matches
  (`[REDACTED]`) or applies partial masking (last-4 chars kept, rest
  replaced with `*`). Scanning is **off by default** (`dlp_enabled: false`);
  enable and configure under *Configuration → Web services → MCP Sentinel →
  Data Loss Prevention*, including a *Custom DLP patterns* textarea
  (`label|regex|mask` per line, validated on save). `update_10005` adds the new
  settings to existing installs.
  - **V1 wired output paths:** (a) GraphQL Compose field output (via
    `mcp_sentinel_graphql_graphql_compose_field_results_alter` in the
    `mcp_sentinel_graphql` submodule) and (b) the audit change-diff capture
    (`McpAuditLogger::computeChangeDiff`). JSON:API/REST per-value scanning
    is deferred to a future release (no stable per-value normalizer alter
    hook exists in Drupal core).
  - **Regex convention:** patterns store the PCRE body WITHOUT delimiters
    (e.g. `[a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,}`). The service wraps
    each pattern in `#...#i` delimiters at runtime. Invalid patterns are
    silently skipped with a warning logged to the `mcp_sentinel` channel.
- **Approval-workflow submodule (`mcp_sentinel_approval`, optional):** an
  opt-in human-approval gate for governed destructive operations. When enabled,
  the base bulk-operations tool dispatches a veto-capable `McpDestructiveOpEvent`
  before each delete; the submodule's subscriber queues a pending
  `mcp_approval_request` content entity and vetoes execution, so the target is
  left intact and reported to the agent as *queued for approval*. Operators with
  the new **Approve MCP Sentinel operations** permission review the queue at
  `/admin/reports/mcp-sentinel/approvals` and approve or deny requests; approving
  replays the stored operation (re-checking the approver's delete access) and
  writes an `approval_decision` audit row. Gated operations are configurable
  (`gated_operations`, default `[delete]`). The base module has no dependency on
  the submodule — when it is absent the event is never vetoed and destructive
  operations proceed unchanged.

### Security
- **Optional at-rest encryption of audit metadata:** when
  `audit_encryption_profile` is set to an Encryption Profile entity ID (from
  drupal/encrypt), the `metadata` column of every new audit row is encrypted at
  rest. Reads transparently decrypt via the `decodeMetadata()` accessor with
  graceful fallback to plain JSON for pre-encryption rows, so no data migration
  is required when enabling encryption on an existing install. The hash chain
  continues to hash plaintext canonical content (encryption only affects
  storage), so `drush mcp-sentinel:audit-verify` remains reliable. An encryption
  failure at runtime logs a warning and falls back to storing plaintext for that
  row (audit entries are never dropped). drupal/encrypt is now a required
  dependency.

### Fixed
- **Non-string entity labels no longer fatal the audit logger:** for config
  entities (and some content entities) `$entity->label()` returns a
  `TranslatableMarkup` object rather than a string. The audit logger passed it
  straight to `substr()`, which throws a `TypeError` under PHP 8.x — turning a
  legitimate governed save/delete into a fatal inside
  `hook_entity_presave()`/`hook_entity_delete()`. The label is now cast to a
  string before truncation.
- **Approval executor hardening (`mcp_sentinel_approval`):** replay and
  identity-safety guards on `McpApprovalExecutor`. `approve()`/`deny()` throw if
  the request is not pending (no double execute / duplicate audit row);
  `approve()` validates the stored target entity type via `hasDefinition()`
  before loading storage; a missing approver delete-access on a still-present
  target leaves the request **pending** (no longer mislabelled approved) while
  genuinely unexecutable cases (target gone, unknown type, UUID mismatch) are
  recorded approved with `executed=false` plus a truthful `reason`; and the
  queued target is bound by **UUID** as well as id so a reused id cannot delete
  the wrong entity.
- **Bulk tool fail-closed dispatch:** in `McpBulkOperationsTool`, a throwable
  from the destructive-op event dispatch is now treated as a veto (the id is
  reported as *queued*), so a dispatcher-level error can never let a gated
  delete proceed or be miscounted as failed.
- **DLP fail-open on PCRE runtime error:** `McpDlp::replaceMatches()` detects a
  NULL return from `preg_replace`/`preg_replace_callback` (e.g. on a
  backtrack-limit hit) and returns the **original value unchanged** instead of
  silently coercing NULL to `''`, logging a warning. Previously a PCRE error
  would blank the field value.
- **DLP partial mode fully masks short matches:** in partial masking mode a
  match whose length is ≤ 4 characters (equal to `PARTIAL_KEEP`) is now
  **fully replaced with `*`** instead of returned verbatim; longer matches keep
  last-4 semantics.
- **DLP `us_phone` regex matches no-separator format:** `(555)123-4567` (closing
  area-code paren with no following separator) is now matched (the separator
  after `)` is optional).

### Notes
- Pre-1.0 and in active development. Track planned work and report issues in the
  [drupal.org issue queue](https://www.drupal.org/project/issues/mcp_sentinel).

## [1.0.0-alpha1] - 2026-06-01

### Added
- Security presets and operation gates: master on/off switch plus independent
  read / write / delete / GraphQL-mutation toggles.
- `mcp_policy_profile` config entity for per-agent governance policy (operation
  gates, entity allow/deny lists, field redaction, role bindings, weight).
  Resolved by role with a `default` profile fallback; `update_10002` migrates
  existing flat settings. Full admin UI at
  `/admin/config/services/mcp-sentinel/profiles`.
- `McpPolicyResolver` service: `isGoverned(account)` and `resolve(account)` —
  OAuth-channel-primary governance detection and role-based profile resolution
  with deterministic highest-weight tie-break.
- `McpOauthContext` service (`mcp_sentinel.oauth_context`) — reads the
  server-validated OAuth agent channel (consumer `client_id` + token scopes)
  for the current request. Single seam between MCP Sentinel and simple_oauth.
- `agent_oauth_clients`, `agent_scopes`, `governed_role_fallback` settings in
  `mcp_sentinel.settings` (schema + install defaults). Controls the OAuth
  channel detection; role fallback defaults to `false`.
- Field-level redaction unified across JSON:API/REST (stripped) and GraphQL
  (`[REDACTED]`) via `hook_entity_field_access` and the `user.roles` +
  `oauth2_scopes` cache contexts.
- Audit logging of every MCP entity operation and GraphQL query/mutation, with
  configurable retention and automatic pruning.
- Content locks with TTL-based expiry to prevent agents from overwriting content
  a human is editing.
- HMAC-SHA256-signed, HTTPS-only webhooks fired on MCP-driven entity changes.
- `/drupal-mcp/context` (rich site-schema endpoint) and `/drupal-mcp/health`
  (status probe) controllers; the `mcp_api` role created on install.
- Governed Tool API plugins: site context, security policy, content lock, node
  create/update, media create, workflow transition, and bulk operations.
- `mcp_sentinel_server` submodule — registers the Tool plugins with `mcp_server`
  and wires per-tool OAuth scopes (`drush mcp-sentinel:setup` / `:teardown`).
- `mcp_sentinel_graphql` submodule — mutation/read gating, field redaction, and
  audit for the GraphQL Compose endpoint, plus a GraphQL SDL discovery tool.
- Base Drush commands: `mcp-sentinel:status`, `:audit-purge`, `:lock-clear`.
- `docs/CONNECTOR.md` — the connector ↔ Drupal contract: grant type, token
  endpoint, per-environment Consumer + scopes + TTL runbook, agent policy
  profile values, and end-to-end verification procedure.
- `phpcs.xml.dist`, `phpstan.neon.dist` (level 6), and unit/kernel/functional
  test coverage.

### Security
- MCP governance triggers on the **validated OAuth agent channel**
  (consumer/scope on the request's access token), not on role alone. An admin's
  direct cookie-session Drupal UI is never governed; only token-bearing agent
  traffic is governed and audited.
- Per-tool `mcp:read`/`mcp:write` scope enforcement via `mcp_server_oauth`
  third-party settings on each `mcp_tool_config`. Run
  `drush mcp-sentinel:setup` to apply.
- Governed redaction and entity-access decisions vary by both `user.roles` and
  `oauth2_scopes` cache contexts, preventing agent-channel responses from being
  served to cookie-session requests for the same user.
- Governance also triggers on the agent's **authenticated roles** as a
  configurable local-dev fallback (`governed_role_fallback`, default `false`),
  not the spoofable `X-MCP-Client` header. An agent cannot bypass policy by
  omitting the header; a non-agent user cannot be governed by adding it.
- The HMAC webhook signing secret is resolved from a **Key** entity
  (`webhook_secret_key`) instead of being stored as plaintext in exported
  configuration. `update_10001` migrates any existing plaintext secret into a
  Key. drupal/key is a required dependency.
- The `/drupal-mcp/context` endpoint does not disclose the Drupal version.

### Fixed
- `allow_read` is enforced on JSON:API/REST reads (the `view` operation was
  previously ungated outside GraphQL).
- `McpContentLock::isLocked()` no longer writes (deletes expired rows) on every
  read; expired locks are excluded by a query condition and reaped by cron.
- Uninstalling the module now removes the `mcp_api` role it creates on install.

[Unreleased]: https://git.drupalcode.org/project/mcp_sentinel/-/compare/3.5.0...1.x
[3.5.0]: https://git.drupalcode.org/project/mcp_sentinel/-/compare/3.4.1...3.5.0
[3.4.1]: https://git.drupalcode.org/project/mcp_sentinel/-/compare/3.4.0...3.4.1
[3.4.0]: https://git.drupalcode.org/project/mcp_sentinel/-/compare/3.3.2...3.4.0
[3.3.2]: https://git.drupalcode.org/project/mcp_sentinel/-/compare/3.3.1...3.3.2
[3.3.1]: https://git.drupalcode.org/project/mcp_sentinel/-/compare/3.3.0...3.3.1
[3.3.0]: https://git.drupalcode.org/project/mcp_sentinel/-/compare/3.2.0...3.3.0
[3.2.0]: https://git.drupalcode.org/project/mcp_sentinel/-/compare/3.1.0...3.2.0
[3.1.0]: https://git.drupalcode.org/project/mcp_sentinel/-/compare/3.0.1...3.1.0
[3.0.1]: https://git.drupalcode.org/project/mcp_sentinel/-/compare/3.0.0...3.0.1
[3.0.0]: https://git.drupalcode.org/project/mcp_sentinel/-/compare/2.34.1...3.0.0
[2.34.1]: https://git.drupalcode.org/project/mcp_sentinel/-/compare/2.34.0...2.34.1
[2.34.0]: https://git.drupalcode.org/project/mcp_sentinel/-/compare/2.33.0...2.34.0
[2.33.0]: https://git.drupalcode.org/project/mcp_sentinel/-/compare/2.32.0...2.33.0
[2.32.0]: https://git.drupalcode.org/project/mcp_sentinel/-/compare/2.31.1...2.32.0
[2.31.1]: https://git.drupalcode.org/project/mcp_sentinel/-/compare/2.31.0...2.31.1
[2.31.0]: https://git.drupalcode.org/project/mcp_sentinel/-/compare/2.30.1...2.31.0
[2.30.1]: https://git.drupalcode.org/project/mcp_sentinel/-/compare/2.30.0...2.30.1
[2.30.0]: https://git.drupalcode.org/project/mcp_sentinel/-/compare/2.29.1...2.30.0
[2.29.1]: https://git.drupalcode.org/project/mcp_sentinel/-/compare/2.29.0...2.29.1
[2.29.0]: https://git.drupalcode.org/project/mcp_sentinel/-/compare/2.28.2...2.29.0
[2.28.2]: https://git.drupalcode.org/project/mcp_sentinel/-/compare/2.28.1...2.28.2
[2.28.1]: https://git.drupalcode.org/project/mcp_sentinel/-/compare/2.28.0...2.28.1
[2.28.0]: https://git.drupalcode.org/project/mcp_sentinel/-/compare/2.27.0...2.28.0
[2.27.0]: https://git.drupalcode.org/project/mcp_sentinel/-/compare/2.26.0...2.27.0
[2.26.0]: https://git.drupalcode.org/project/mcp_sentinel/-/compare/2.25.5...2.26.0
[2.25.5]: https://git.drupalcode.org/project/mcp_sentinel/-/compare/2.25.4...2.25.5
[2.25.4]: https://git.drupalcode.org/project/mcp_sentinel/-/compare/2.25.3...2.25.4
[2.25.3]: https://git.drupalcode.org/project/mcp_sentinel/-/compare/2.25.2...2.25.3
[2.25.2]: https://git.drupalcode.org/project/mcp_sentinel/-/compare/2.25.1...2.25.2
[2.25.1]: https://git.drupalcode.org/project/mcp_sentinel/-/compare/2.25.0...2.25.1
[2.25.0]: https://git.drupalcode.org/project/mcp_sentinel/-/compare/2.24.4...2.25.0
[2.24.4]: https://git.drupalcode.org/project/mcp_sentinel/-/compare/2.24.3...2.24.4
[2.24.3]: https://git.drupalcode.org/project/mcp_sentinel/-/compare/2.24.2...2.24.3
[2.24.2]: https://git.drupalcode.org/project/mcp_sentinel/-/compare/2.24.1...2.24.2
[2.24.1]: https://git.drupalcode.org/project/mcp_sentinel/-/compare/2.24.0...2.24.1
[2.24.0]: https://git.drupalcode.org/project/mcp_sentinel/-/compare/2.23.2...2.24.0
[2.23.2]: https://git.drupalcode.org/project/mcp_sentinel/-/compare/2.23.1...2.23.2
[2.23.1]: https://git.drupalcode.org/project/mcp_sentinel/-/compare/2.23.0...2.23.1
[2.23.0]: https://git.drupalcode.org/project/mcp_sentinel/-/compare/2.22.1...2.23.0
[2.22.1]: https://git.drupalcode.org/project/mcp_sentinel/-/compare/2.22.0...2.22.1
[2.22.0]: https://git.drupalcode.org/project/mcp_sentinel/-/compare/2.21.1...2.22.0
[2.21.1]: https://git.drupalcode.org/project/mcp_sentinel/-/compare/2.21.0...2.21.1
[2.21.0]: https://git.drupalcode.org/project/mcp_sentinel/-/compare/2.20.0...2.21.0
[2.20.0]: https://git.drupalcode.org/project/mcp_sentinel/-/compare/2.19.0...2.20.0
[2.19.0]: https://git.drupalcode.org/project/mcp_sentinel/-/compare/2.18.0...2.19.0
[2.18.0]: https://git.drupalcode.org/project/mcp_sentinel/-/compare/2.17.0...2.18.0
[2.17.0]: https://git.drupalcode.org/project/mcp_sentinel/-/compare/2.16.0...2.17.0
[2.16.0]: https://git.drupalcode.org/project/mcp_sentinel/-/compare/2.15.3...2.16.0
[2.15.3]: https://git.drupalcode.org/project/mcp_sentinel/-/compare/2.15.2...2.15.3
[2.15.2]: https://git.drupalcode.org/project/mcp_sentinel/-/compare/2.15.1...2.15.2
[2.15.1]: https://git.drupalcode.org/project/mcp_sentinel/-/compare/2.15.0...2.15.1
[2.15.0]: https://git.drupalcode.org/project/mcp_sentinel/-/compare/2.14.0...2.15.0
[2.14.0]: https://git.drupalcode.org/project/mcp_sentinel/-/compare/2.13.2...2.14.0
[2.13.2]: https://git.drupalcode.org/project/mcp_sentinel/-/compare/2.13.1...2.13.2
[2.13.1]: https://git.drupalcode.org/project/mcp_sentinel/-/compare/2.13.0...2.13.1
[2.13.0]: https://git.drupalcode.org/project/mcp_sentinel/-/compare/2.12.0...2.13.0
[2.12.0]: https://git.drupalcode.org/project/mcp_sentinel/-/compare/2.11.0...2.12.0
[2.11.0]: https://git.drupalcode.org/project/mcp_sentinel/-/compare/2.10.0...2.11.0
[2.10.0]: https://git.drupalcode.org/project/mcp_sentinel/-/compare/2.9.0...2.10.0
[2.7.0]: https://git.drupalcode.org/project/mcp_sentinel/-/compare/2.6.0...2.7.0
[2.6.0]: https://git.drupalcode.org/project/mcp_sentinel/-/compare/2.5.0...2.6.0
[2.5.0]: https://git.drupalcode.org/project/mcp_sentinel/-/compare/2.4.0...2.5.0
[1.0.0-beta4]: https://git.drupalcode.org/project/mcp_sentinel/-/compare/1.0.0-beta3...1.0.0-beta4
[1.0.0-beta3]: https://git.drupalcode.org/project/mcp_sentinel/-/compare/1.0.0-beta2...1.0.0-beta3
[1.0.0-beta2]: https://git.drupalcode.org/project/mcp_sentinel/-/compare/1.0.0-beta1...1.0.0-beta2
[1.0.0-beta1]: https://git.drupalcode.org/project/mcp_sentinel/-/compare/1.0.0-alpha2...1.0.0-beta1
[1.0.0-alpha2]: https://git.drupalcode.org/project/mcp_sentinel/-/compare/1.0.0-alpha1...1.0.0-alpha2
[1.0.0-alpha1]: https://git.drupalcode.org/project/mcp_sentinel/-/tags/1.0.0-alpha1
