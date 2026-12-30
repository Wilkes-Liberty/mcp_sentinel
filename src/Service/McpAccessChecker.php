<?php

declare(strict_types=1);

namespace Drupal\mcp_sentinel\Service;

use Drupal\Core\Access\AccessResult;
use Drupal\Core\Cache\Cache;
use Drupal\Core\Config\ConfigFactoryInterface;
use Drupal\Core\Entity\EntityTypeManagerInterface;
use Drupal\Core\Entity\EntityInterface;
use Drupal\Core\Field\FieldDefinitionInterface;
use Symfony\Component\HttpFoundation\RequestStack;
use Symfony\Component\HttpFoundation\IpUtils;
use Drupal\mcp_sentinel\Enum\McpGovernedSurface;
use Drupal\jsonapi\Query\Sort;
use Drupal\jsonapi\ResourceType\ResourceType;
use Drupal\jsonapi\ResourceType\ResourceTypeRelationship;
use Drupal\mcp_sentinel\McpPolicyProfileInterface;

/**
 * Enforces MCP Sentinel access control on entity operations.
 *
 * Applies the global master switch (mcp_sentinel.settings:enabled) and then the
 * resolved policy profile's gates and entity allow/deny lists. Works alongside
 * Drupal's core access system — both must allow an operation for it to proceed.
 *
 * IP allowlist enforcement uses Symfony's trusted-proxy-aware getClientIp() to
 * read the real client IP. See getAllowedIps() on McpPolicyProfileInterface for
 * the reverse-proxy configuration requirement.
 */
final class McpAccessChecker {

  /**
   * Stable operator code on a live bundle / emergency deny.
   *
   * JSON:API copies AccessResult reasons into errors[].detail and
   * meta.omitted, so the caller-facing reason is CALLER_MESSAGE. This
   * code is for refuse() / operator logs, not the AccessResult.
   */
  public const BUNDLE_DENIAL_CODE = 'policy_bundle_denied';

  /**
   * Constructs an McpAccessChecker.
   *
   * @param \Drupal\Core\Config\ConfigFactoryInterface $configFactory
   *   The config factory service.
   * @param \Symfony\Component\HttpFoundation\RequestStack $requestStack
   *   The request stack, used to read the trusted client IP.
   * @param \Drupal\Core\Entity\EntityTypeManagerInterface|null $entityTypeManager
   *   The entity type manager, used to recognize composite-child entity types
   *   for the governed creation grant (d.o #3616669). Nullable with a NULL
   *   default for the deploy window only: until the container rebuilds, the
   *   cached service definition still passes two arguments, and a required
   *   third would fatal every request in that window. Degradation is
   *   fail-closed — without the service the grant simply never applies.
   * @param \Drupal\mcp_sentinel\Service\McpClassificationResolver|null $classification
   *   The classification resolver enforcing per-surface egress ceilings
   *   (d.o #3616540 part 2). Nullable for the same deploy window; without it
   *   no ceiling is evaluated, which is exactly the pre-upgrade behavior.
   * @param \Drupal\mcp_sentinel\Service\McpPolicyBundleRegistry|null $policyBundles
   *   Attested portable-policy floor (d.o #3617702). Nullable for the same
   *   deploy window; without it the live path does not consult a bundle,
   *   which is exactly the 2.11.0 behaviour.
   * @param \Drupal\mcp_sentinel\Service\McpDenyExplainer|null $denyExplainer
   *   Operator explainer. Nullable for the same deploy window; without it
   *   the AccessResult still carries CALLER_MESSAGE and the rule is not
   *   logged.
   */
  public function __construct(
    private readonly ConfigFactoryInterface $configFactory,
    private readonly RequestStack $requestStack,
    private readonly ?EntityTypeManagerInterface $entityTypeManager = NULL,
    private readonly ?McpClassificationResolver $classification = NULL,
    private readonly ?McpPolicyBundleRegistry $policyBundles = NULL,
    private readonly ?McpDenyExplainer $denyExplainer = NULL,
  ) {}

  /**
   * Checks whether an MCP operation on an entity is permitted under a profile.
   *
   * IP allowlist enforcement: if the profile has a non-empty allowed_ips list,
   * the request's client IP (obtained via Symfony's trusted-proxy-aware
   * getClientIp()) must match one of the configured IPs or CIDRs. An empty
   * allowed_ips list = no IP restriction. IPv4 and IPv6 single addresses and
   * CIDR blocks are all supported via Symfony IpUtils.
   *
   * NOTE — reverse-proxy requirement: getClientIp() only honors
   * X-Forwarded-For when the connecting proxy is in Drupal's trusted-proxy
   * list (reverse_proxy + reverse_proxy_addresses in settings.php). If those
   * settings are absent, getClientIp() returns the proxy's IP. Operators
   * MUST configure trusted proxies; see README for details.
   *
   * Cache safety: when the profile has a non-empty allowed_ips list, EVERY
   * AccessResult returned by this method is marked uncacheable (max-age 0).
   * Client IP is not a Drupal cache context, so a cached "allowed" result
   * would be re-served to a later request from the same account/roles but a
   * different, disallowed IP — bypassing the gate. Callers must not add their
   * own cache max-age when a profile carries IP restrictions.
   *
   * @param \Drupal\Core\Entity\EntityInterface $entity
   *   The entity being accessed.
   * @param string $operation
   *   The operation (e.g. 'view', 'update', 'create', 'delete').
   * @param \Drupal\mcp_sentinel\McpPolicyProfileInterface $profile
   *   The resolved policy profile for the requesting account.
   * @param bool $auditDeny
   *   FALSE when the caller will write its own HMAC row for this deny.
   *
   * @return \Drupal\Core\Access\AccessResult
   *   Forbidden if the operation is disallowed; neutral otherwise.
   */
  public function checkEntityAccess(
    EntityInterface $entity,
    string $operation,
    McpPolicyProfileInterface $profile,
    bool $auditDeny = TRUE,
  ): AccessResult {
    $entityType = $entity->getEntityTypeId();
    $entityId = $entity->isNew() ? '(new)' : (string) $entity->id();
    $tags = $this->profileCacheTags($profile);

    // When the profile carries an IP restriction, every result returned by
    // this method must be uncacheable: client IP is not a Drupal cache context,
    // so a cached "allowed" result could be re-served to a later request from
    // the same account but a different, disallowed IP.
    $ipRestricted = $profile->getAllowedIps() !== [];

    if (!$this->configFactory->get('mcp_sentinel.settings')->get('enabled')) {
      $result = $this->refuseAccess(
        'MCP access is disabled.',
        $auditDeny,
        $entityType,
        $entityId,
        $operation,
        $entity,
      )->addCacheTags($tags);
      return $ipRestricted ? $result->setCacheMaxAge(0) : $result;
    }

    // IP allowlist: deny before any operation gate if the client IP is not
    // in the profile's allowlist. Empty list = all IPs permitted.
    if ($ipRestricted && !$this->isClientIpAllowed($profile)) {
      return $this->refuseAccess(
        'Source IP not permitted by MCP Sentinel policy.',
        $auditDeny,
        $entityType,
        $entityId,
        $operation,
        $entity,
      )->addCacheTags($tags)->setCacheMaxAge(0);
    }

    $typeResult = $this->checkEntityTypePolicy(
      $entityType,
      $profile,
      $tags,
      $auditDeny,
      $entityId,
      $operation,
      $entity,
    );
    if ($typeResult !== NULL) {
      return $ipRestricted ? $typeResult->setCacheMaxAge(0) : $typeResult;
    }

    if ($operation === 'view' && !$profile->allowsRead()) {
      $result = $this->refuseAccess(
        'Read operations are disabled in MCP Sentinel.',
        $auditDeny,
        $entityType,
        $entityId,
        $operation,
        $entity,
      )->addCacheTags($tags);
      return $ipRestricted ? $result->setCacheMaxAge(0) : $result;
    }
    if (in_array($operation, ['update', 'create'], TRUE) && !$profile->allowsWriteForEntityType($entityType)) {
      $result = $this->refuseAccess(
        'Write operations are disabled in MCP Sentinel.',
        $auditDeny,
        $entityType,
        $entityId,
        $operation,
        $entity,
      )->addCacheTags($tags);
      return $ipRestricted ? $result->setCacheMaxAge(0) : $result;
    }
    if ($operation === 'delete' && !$profile->allowsDeleteForEntityType($entityType)) {
      $result = $this->refuseAccess(
        'Delete operations are disabled in MCP Sentinel.',
        $auditDeny,
        $entityType,
        $entityId,
        $operation,
        $entity,
      )->addCacheTags($tags);
      return $ipRestricted ? $result->setCacheMaxAge(0) : $result;
    }

    // Classification egress ceiling (d.o #3616540 part 2), then the attested
    // bundle floor (d.o #3617702). Both only ever deny more. Reads include
    // 'view label' — a label-only representation is still egress.
    $result = AccessResult::neutral()->addCacheTags($tags);
    if (in_array($operation, ['view', 'view label'], TRUE) && $this->classification !== NULL) {
      $result = $this->checkClassification($entity, $profile, $result, $operation);
    }
    $result = $this->checkBundleFloor($operation, $result, $auditDeny, $entity);
    return $ipRestricted ? $result->setCacheMaxAge(0) : $result;
  }

  /**
   * Applies the profile's egress ceiling for the current surface to a read.
   *
   * @param \Drupal\Core\Entity\EntityInterface $entity
   *   The entity being read.
   * @param \Drupal\mcp_sentinel\McpPolicyProfileInterface $profile
   *   The resolved policy profile.
   * @param \Drupal\Core\Access\AccessResult $neutral
   *   The neutral result to return (with cacheability) when nothing exceeds.
   * @param string $operation
   *   The read operation being judged (`view` or `view label`).
   *
   * @return \Drupal\Core\Access\AccessResult
   *   The neutral result, or a forbidden result carrying the stable code
   *   classification_egress_denied. Either way, when the site labels anything
   *   above the floor the result varies by route and by the declared ceiling.
   */
  private function checkClassification(
    EntityInterface $entity,
    McpPolicyProfileInterface $profile,
    AccessResult $neutral,
    string $operation,
  ): AccessResult {
    assert($this->classification !== NULL);
    if (!$this->classification->assignsAboveLowest()) {
      // Nothing is labelled above the floor: no ceiling can refuse anything,
      // and the decision does not depend on surface or declaration.
      return $neutral;
    }
    $surface = $this->classification->currentSurface();
    $ceiling = $this->classification->effectiveCeiling($profile, $surface);
    $label = $this->classification->labelForEntity($entity);
    if ($ceiling === NULL || !$this->classification->exceeds($label, $ceiling)) {
      return $neutral->addCacheContexts(McpClassificationResolver::CACHE_CONTEXTS);
    }
    $this->classification->evidence(
      $profile,
      $surface,
      $entity->getEntityTypeId(),
      $entity->bundle(),
      '',
      $label,
      $ceiling,
    );
    // Classification 403s always write denied_access through refuse().
    // evidence() may still add classification_egress_denied; that row
    // honours audit_enabled, the deny row does not.
    $entityId = $entity->isNew() ? '(new)' : (string) $entity->id();
    return $this->refuseAccess(
      McpClassificationResolver::DENIAL_CODE,
      TRUE,
      $entity->getEntityTypeId(),
      $entityId,
      $operation,
    )
      ->addCacheTags($neutral->getCacheTags())
      ->addCacheContexts(McpClassificationResolver::CACHE_CONTEXTS);
  }

  /**
   * Checks whether creating an entity of a given type is permitted.
   *
   * This is the create-access counterpart to checkEntityAccess(). It exists
   * because hook_entity_access() does NOT fire for entity CREATE — Drupal's
   * entity create-access path (EntityAccessControlHandler::createAccess() →
   * hook_entity_create_access) is a separate seam. JSON:API POST (new entity)
   * routes through that seam, so without this method a governed agent could
   * POST a new entity and bypass the write gate, the allowed/denied
   * entity-type policy, and the IP allowlist.
   *
   * It enforces exactly the CREATE-relevant governance, matching the semantics
   * of checkEntityAccess() for the same gates (no new divergence):
   *  - the master switch (mcp_sentinel.settings:enabled),
   *  - the IP allowlist (isClientIpAllowed()),
   *  - the allowed/denied entity-type policy (shared with checkEntityAccess()
   *    via checkEntityTypePolicy()),
   *  - the write gate (allowsWrite()), since create is a write.
   *
   * The same cacheability rules apply: when the profile carries a non-empty
   * allowed_ips list every result is marked uncacheable (max-age 0), because
   * client IP is not a Drupal cache context. Callers (the hook) add the
   * 'user.roles' and 'oauth2_scopes' cache contexts.
   *
   * @param string $entityTypeId
   *   The entity type ID being created (from $context['entity_type_id']).
   * @param \Drupal\mcp_sentinel\McpPolicyProfileInterface $profile
   *   The resolved policy profile for the requesting account.
   * @param bool $auditDeny
   *   FALSE when the caller will write its own HMAC row for this deny.
   *
   * @return \Drupal\Core\Access\AccessResult
   *   Forbidden if the create is disallowed; allowed when every gate passes
   *   and the entity type is a composite child (d.o #3616669); neutral
   *   otherwise.
   */
  public function checkCreateAccess(
    string $entityTypeId,
    McpPolicyProfileInterface $profile,
    bool $auditDeny = TRUE,
  ): AccessResult {
    $tags = $this->profileCacheTags($profile);
    $ipRestricted = $profile->getAllowedIps() !== [];

    if (!$this->configFactory->get('mcp_sentinel.settings')->get('enabled')) {
      $result = $this->refuseAccess('MCP access is disabled.', $auditDeny)->addCacheTags($tags);
      return $ipRestricted ? $result->setCacheMaxAge(0) : $result;
    }

    // IP allowlist: deny before any operation gate if the client IP is not
    // in the profile's allowlist. Empty list = all IPs permitted.
    if ($ipRestricted && !$this->isClientIpAllowed($profile)) {
      return $this->refuseAccess(
        'Source IP not permitted by MCP Sentinel policy.',
        $auditDeny,
      )->addCacheTags($tags)->setCacheMaxAge(0);
    }

    // Shared allowed/denied entity-type policy (same logic as the existing
    // entity-access path).
    $typeResult = $this->checkEntityTypePolicy(
      $entityTypeId,
      $profile,
      $tags,
      $auditDeny,
      '(new)',
      'create',
    );
    if ($typeResult !== NULL) {
      return $ipRestricted ? $typeResult->setCacheMaxAge(0) : $typeResult;
    }

    // Create is a write, so the write gate must permit it (per-type override
    // falls back to the global allow_write flag).
    if (!$profile->allowsWriteForEntityType($entityTypeId)) {
      $result = $this->refuseAccess(
        'Write operations are disabled in MCP Sentinel.',
        $auditDeny,
      )->addCacheTags($tags);
      return $ipRestricted ? $result->setCacheMaxAge(0) : $result;
    }

    // Composite-child grant (d.o #3616669). A composite child (a paragraph)
    // cannot be created over an API at all upstream: its access handler allows
    // creation only in HTML form context and stays neutral for API formats,
    // which collapses to 403 — so the connector's create-then-reference flow
    // is impossible even under a write-allowed profile. The governed channel
    // supplies the policy context standalone creation lacks, so once every
    // gate above has passed, Sentinel grants creation for entity types that
    // declare a revision parent (composites only — non-composite types keep
    // their neutral fall-through so core role permissions still decide them).
    // A standalone composite is inert until a host references it, and that
    // host save runs the full governance stack.
    $definition = $this->entityTypeManager?->getDefinition($entityTypeId, FALSE);
    if ($definition !== NULL && $definition->get('entity_revision_parent_type_field') !== NULL) {
      $result = $this->checkBundleFloor('create', AccessResult::allowed()->addCacheTags($tags), $auditDeny);
      return $ipRestricted ? $result->setCacheMaxAge(0) : $result;
    }

    $result = AccessResult::neutral()->addCacheTags($tags);
    $result = $this->checkBundleFloor('create', $result, $auditDeny);
    return $ipRestricted ? $result->setCacheMaxAge(0) : $result;
  }

  /**
   * Checks whether an MCP configuration operation is permitted under a profile.
   *
   * The config-governance counterpart to checkEntityAccess(). Enforces the same
   * master switch and IP-allowlist gates, then the config-specific policy: the
   * denied_config_types prefix denylist (deny always wins), the config-read
   * gate for read/view operations, and the allow_config_write gate for
   * write/update operations.
   *
   * Cache safety mirrors checkEntityAccess(): when the profile carries a
   * non-empty allowed_ips list every result is uncacheable (max-age 0).
   *
   * @param string $configName
   *   The full configuration object name (e.g. 'system.site').
   * @param string $operation
   *   The operation: 'read'/'view' or 'write'/'update'.
   * @param \Drupal\mcp_sentinel\McpPolicyProfileInterface $profile
   *   The resolved policy profile for the requesting account.
   * @param bool $auditDeny
   *   FALSE when the caller will write its own HMAC row for this deny.
   *
   * @return \Drupal\Core\Access\AccessResult
   *   Forbidden if the operation is disallowed; neutral otherwise.
   */
  public function checkConfigAccess(
    string $configName,
    string $operation,
    McpPolicyProfileInterface $profile,
    bool $auditDeny = TRUE,
  ): AccessResult {
    $tags = $this->profileCacheTags($profile);
    $ipRestricted = $profile->getAllowedIps() !== [];

    if (!$this->configFactory->get('mcp_sentinel.settings')->get('enabled')) {
      $result = $this->refuseAccess('MCP access is disabled.', $auditDeny)->addCacheTags($tags);
      return $ipRestricted ? $result->setCacheMaxAge(0) : $result;
    }

    if ($ipRestricted && !$this->isClientIpAllowed($profile)) {
      return $this->refuseAccess(
        'Source IP not permitted by MCP Sentinel policy.',
        $auditDeny,
      )->addCacheTags($tags)->setCacheMaxAge(0);
    }

    // The prefix denylist runs before the allow_config_* flags. A
    // matching prefix forbids the name even when config read or write
    // is enabled.
    $typeResult = $this->checkConfigTypePolicy($configName, $profile, $tags, $auditDeny);
    if ($typeResult !== NULL) {
      return $ipRestricted ? $typeResult->setCacheMaxAge(0) : $typeResult;
    }

    if (in_array($operation, ['read', 'view'], TRUE) && !$profile->allowsConfigRead()) {
      $result = $this->refuseAccess(
        'Configuration read is disabled in MCP Sentinel.',
        $auditDeny,
      )->addCacheTags($tags);
      return $ipRestricted ? $result->setCacheMaxAge(0) : $result;
    }
    if (in_array($operation, ['write', 'update'], TRUE) && !$profile->allowsConfigWrite()) {
      $result = $this->refuseAccess(
        'Configuration write is disabled in MCP Sentinel.',
        $auditDeny,
      )->addCacheTags($tags);
      return $ipRestricted ? $result->setCacheMaxAge(0) : $result;
    }

    $result = $this->checkBundleFloor($operation, AccessResult::neutral()->addCacheTags($tags), $auditDeny);
    return $ipRestricted ? $result->setCacheMaxAge(0) : $result;
  }

  /**
   * Returns a forbidden result if the config name is on the profile denylist.
   *
   * The denylist entries are matched as prefixes against the full config name
   * (e.g. 'system.' denies 'system.site'). Deny always wins, independent of the
   * allow_config_* flags. Returns NULL when the config name is permitted.
   *
   * @param string $configName
   *   The full configuration object name.
   * @param \Drupal\mcp_sentinel\McpPolicyProfileInterface $profile
   *   The resolved policy profile.
   * @param string[] $tags
   *   Cache tags to attach to any forbidden result.
   * @param bool $auditDeny
   *   FALSE when the caller will write its own HMAC row for this deny.
   *
   * @return \Drupal\Core\Access\AccessResult|null
   *   A forbidden result when the config name is denied, NULL when permitted.
   */
  public function checkConfigTypePolicy(
    string $configName,
    McpPolicyProfileInterface $profile,
    array $tags,
    bool $auditDeny = TRUE,
  ): ?AccessResult {
    foreach ($profile->getDeniedConfigTypes() as $prefix) {
      if ($prefix !== '' && str_starts_with($configName, $prefix)) {
        return $this->refuseAccess(
          "Configuration '{$configName}' is denied by MCP Sentinel.",
          $auditDeny,
        )->addCacheTags($tags);
      }
    }
    return NULL;
  }

  /**
   * Returns a forbidden result if the entity type violates the profile policy.
   *
   * Shared by checkEntityAccess() and checkCreateAccess() so the allowed/denied
   * entity-type policy has exactly ONE implementation. Returns NULL when the
   * entity type satisfies the policy (so the caller may continue), or a
   * forbidden AccessResult (with the supplied cache tags, but WITHOUT any
   * max-age handling — the caller applies the IP-restriction max-age 0) when
   * the type is denied or not in a non-empty allowlist.
   *
   * @param string $entityTypeId
   *   The entity type ID to check.
   * @param \Drupal\mcp_sentinel\McpPolicyProfileInterface $profile
   *   The resolved policy profile.
   * @param string[] $tags
   *   Cache tags to attach to any forbidden result.
   * @param bool $auditDeny
   *   FALSE when the caller will write its own HMAC row for this deny.
   * @param string|null $entityId
   *   Entity id of the refused subject, or '(new)'.
   * @param string|null $operation
   *   Entity operation that was refused, when known.
   * @param \Drupal\Core\Entity\EntityInterface|null $resource
   *   The resolved resource, when available.
   *
   * @return \Drupal\Core\Access\AccessResult|null
   *   A forbidden result when the type is disallowed, NULL when permitted.
   */
  private function checkEntityTypePolicy(
    string $entityTypeId,
    McpPolicyProfileInterface $profile,
    array $tags,
    bool $auditDeny = TRUE,
    ?string $entityId = NULL,
    ?string $operation = NULL,
    ?EntityInterface $resource = NULL,
  ): ?AccessResult {
    $reason = $this->entityTypeDenialReason($entityTypeId, $profile);
    if ($reason === NULL) {
      return NULL;
    }
    return $this->refuseAccess(
      $reason,
      $auditDeny,
      $entityTypeId,
      $entityId,
      $operation,
      $resource,
    )->addCacheTags($tags);
  }

  /**
   * The operator-facing reason a profile excludes an entity type, if it does.
   *
   * Deciding is separate from refusing so the JSON:API request gate can ask
   * before any query runs. This method writes no audit row and no log entry.
   *
   * @param string $entityTypeId
   *   The entity type ID to check.
   * @param \Drupal\mcp_sentinel\McpPolicyProfileInterface $profile
   *   The resolved policy profile.
   *
   * @return string|null
   *   The reason, or NULL when the profile permits the type. The reason names
   *   the rule, so it must never reach the caller.
   */
  public function entityTypeDenialReason(
    string $entityTypeId,
    McpPolicyProfileInterface $profile,
  ): ?string {
    if (in_array($entityTypeId, $profile->getDeniedEntityTypes(), TRUE)) {
      return "Entity type '{$entityTypeId}' is denied by MCP Sentinel.";
    }
    $allowed = $profile->getAllowedEntityTypes();
    if ($allowed && !in_array($entityTypeId, $allowed, TRUE)) {
      return "Entity type '{$entityTypeId}' is not in the MCP Sentinel allowlist.";
    }
    return NULL;
  }

  /**
   * Returns TRUE if the current client IP is permitted by the IP allowlist.
   *
   * An empty allowlist (allowed_ips = []) means no restriction — all IPs are
   * permitted. When the list is non-empty, the client IP obtained via Symfony's
   * trusted-proxy-aware Request::getClientIp() must match at least one entry.
   *
   * This is the single canonical IP-check implementation. All code paths that
   * need IP-gate enforcement (checkEntityAccess(), governed tool plugins, the
   * context controller) must call this method rather than re-implementing the
   * check inline.
   *
   * @param \Drupal\mcp_sentinel\McpPolicyProfileInterface $profile
   *   The resolved policy profile for the requesting account.
   *
   * @return bool
   *   TRUE when the client IP is permitted (or no IP restriction is set),
   *   FALSE when the client IP is absent or not in the allowlist.
   */
  public function isClientIpAllowed(McpPolicyProfileInterface $profile): bool {
    $allowedIps = $profile->getAllowedIps();
    if ($allowedIps === []) {
      // An empty list means no restriction. It does not mean deny all.
      return TRUE;
    }
    $request = $this->requestStack->getCurrentRequest();
    // getClientIp() honors only trusted proxies. A client-supplied
    // forwarding header is ignored unless the site trusts that proxy.
    $clientIp = $request !== NULL ? (string) $request->getClientIp() : '';
    return $clientIp !== '' && IpUtils::checkIp($clientIp, $allowedIps);
  }

  /**
   * Returns JSON:API filter access rules for an entity type under a profile.
   *
   * A refusal covers every JSONAPI_FILTER_AMONG_* subset. JSON:API decides
   * each subset on its own, so refusing "all" leaves "published", "enabled"
   * and "own" to the permissions of the account.
   *
   * @param string $entityTypeId
   *   The entity type ID to check.
   * @param \Drupal\mcp_sentinel\McpPolicyProfileInterface $profile
   *   The resolved policy profile for the requesting account.
   *
   * @return array<string, \Drupal\Core\Access\AccessResult>
   *   AccessResult values keyed by JSONAPI_FILTER_AMONG_* constant.
   */
  public function getJsonApiFilterAccess(
    string $entityTypeId,
    McpPolicyProfileInterface $profile,
  ): array {
    $result = $this->checkJsonApiQueryAccess(
      $entityTypeId,
      $profile,
      fn(): string => $this->classification?->highestLabelForEntityType($entityTypeId) ?? '',
    );
    if (!$result->isForbidden()) {
      return [JSONAPI_FILTER_AMONG_ALL => $result];
    }
    return array_fill_keys([
      JSONAPI_FILTER_AMONG_ALL,
      JSONAPI_FILTER_AMONG_PUBLISHED,
      JSONAPI_FILTER_AMONG_ENABLED,
      JSONAPI_FILTER_AMONG_OWN,
    ], $result);
  }

  /**
   * Decides whether a JSON:API query may filter or sort by a field.
   *
   * JSON:API asks this for every field a filter or sort path passes through,
   * on every entity type the path reaches. It is the only access check that
   * covers a sort through a relationship.
   *
   * The field is judged by the most sensitive row of its entity type. Only a
   * sort by the requested bundle's own field is judged by that field's label,
   * because the query then reads no other bundle.
   *
   * @param \Drupal\Core\Field\FieldDefinitionInterface $field
   *   The field the path passes through.
   * @param \Drupal\mcp_sentinel\McpPolicyProfileInterface $profile
   *   The resolved policy profile for the requesting account.
   *
   * @return \Drupal\Core\Access\AccessResult
   *   Forbidden when the path is refused; neutral otherwise.
   */
  public function getJsonApiFieldFilterAccess(
    FieldDefinitionInterface $field,
    McpPolicyProfileInterface $profile,
  ): AccessResult {
    $entityTypeId = $field->getTargetEntityTypeId();
    $result = $this->checkJsonApiQueryAccess(
      $entityTypeId,
      $profile,
      function () use ($entityTypeId, $field): string {
        $bundle = $this->bundleSortedByOwnFields($entityTypeId);
        return ($bundle === NULL
          ? $this->classification?->highestLabelForEntityType($entityTypeId)
          : $this->classification?->labelForField($entityTypeId, $bundle, $field->getName())) ?? '';
      },
    );
    return $result->addCacheContexts(['url.query_args:filter', 'url.query_args:sort']);
  }

  /**
   * Applies the read policy to a type that a JSON:API query reads values of.
   *
   * @param string $entityTypeId
   *   The entity type ID.
   * @param \Drupal\mcp_sentinel\McpPolicyProfileInterface $profile
   *   The resolved policy profile.
   * @param \Closure(): string $label
   *   Returns the classification label to judge. Only called when the site
   *   assigns labels.
   *
   * @return \Drupal\Core\Access\AccessResult
   *   Forbidden when the profile does not let the caller read the type.
   */
  private function checkJsonApiQueryAccess(
    string $entityTypeId,
    McpPolicyProfileInterface $profile,
    \Closure $label,
  ): AccessResult {
    // Every governed filter-access result must carry the same cacheability
    // metadata as the other governed access hooks (mcp_sentinel_entity_access,
    // _create_access, _field_access). Without the 'user.roles' and
    // 'oauth2_scopes' cache contexts, JSON:API's filter-access cache can serve
    // a governed deny-result to a non-governed account (or vice-versa) sharing
    // the cache bin — a cache-bleed governance bypass. When the profile carries
    // an IP restriction the result is additionally uncacheable (client IP is
    // not a Drupal cache context), consistent with checkEntityAccess().
    $tags = $this->profileCacheTags($profile);
    $ipRestricted = $profile->getAllowedIps() !== [];
    $decorate = function (AccessResult $result) use ($tags, $ipRestricted): AccessResult {
      $result->addCacheContexts(['user.roles', 'oauth2_scopes'])->addCacheTags($tags);
      return $ipRestricted ? $result->setCacheMaxAge(0) : $result;
    };

    $reason = $this->entityTypeDenialReason($entityTypeId, $profile);
    // Without the read gate a matching entity is left out of the document but
    // still counts towards the "next" page link.
    if ($reason === NULL && !$profile->allowsRead()) {
      $reason = 'Read operations are disabled in MCP Sentinel.';
    }
    if ($reason !== NULL) {
      return $decorate($this->refuseAccess($reason, TRUE, $entityTypeId, NULL, 'view'));
    }

    // Classification (d.o #3616540 part 2): a filter or sort through a
    // relationship is a value oracle on any bundle or field of the type, so
    // the caller passes the label of the most sensitive row it can read.
    $result = $decorate(AccessResult::neutral());
    if ($this->classification !== NULL && $this->classification->assignsAboveLowest()) {
      // Under the ceiling the decision still DEPENDS on the surface and the
      // declared ceiling; a neutral result carrying those contexts keeps a
      // permitted collection from being re-served to a narrowed caller.
      $result->addCacheContexts(McpClassificationResolver::CACHE_CONTEXTS);
      $ceiling = $this->classification->effectiveCeiling($profile, McpGovernedSurface::JsonApi);
      if ($ceiling !== NULL) {
        $highest = $label();
        if ($this->classification->exceeds($highest, $ceiling)) {
          $this->classification->evidence($profile, McpGovernedSurface::JsonApi, $entityTypeId, '', '', $highest, $ceiling);
          return $decorate($this->refuseAccess(McpClassificationResolver::DENIAL_CODE))
            ->addCacheContexts(McpClassificationResolver::CACHE_CONTEXTS);
        }
      }
    }
    return $this->checkBundleFloor('view', $result);
  }

  /**
   * The requested bundle, when the query sorts it by its own fields only.
   *
   * @param string $entityTypeId
   *   The entity type of the field being judged.
   *
   * @return string|null
   *   The bundle, or NULL when the query may read another bundle of the type:
   *   the request is for another type, it has a filter, or a sort path follows
   *   a relationship.
   */
  private function bundleSortedByOwnFields(string $entityTypeId): ?string {
    $request = $this->requestStack->getCurrentRequest();
    $resourceType = $request?->attributes->get('resource_type');
    if (!$resourceType instanceof ResourceType
      || $resourceType->getEntityTypeId() !== $entityTypeId
      || $request->query->has('filter')
      || !$request->query->has('sort')) {
      return NULL;
    }
    $sort = Sort::createFromQueryParameter($request->query->all()['sort']);
    foreach ($sort->fields() as $item) {
      $parts = explode('.', (string) $item[Sort::PATH_KEY]);
      $field = array_shift($parts);
      if (isset($parts[0]) && ctype_digit($parts[0])) {
        array_shift($parts);
      }
      // "meta" names a property of the reference itself, not of its target.
      if ($parts !== []
        && $parts[0] !== 'meta'
        && $resourceType->getFieldByPublicName($field) instanceof ResourceTypeRelationship) {
        return NULL;
      }
    }
    return $resourceType->getBundle();
  }

  /**
   * Applies the attested portable-policy floor to a live access result.
   *
   * A local / classification forbid already won and is never widened. When
   * the prior result is allow or neutral, simulate() against the active
   * attestation may still refuse (bundle deny or emergency deny). Every
   * consulted result carries CACHE_TAG so activate / revoke / rollback /
   * emergency deny can drop a stale allow.
   *
   * @param string $operation
   *   Drupal operation id (view, update, create, delete, or config aliases).
   * @param \Drupal\Core\Access\AccessResult $prior
   *   The result after local gates.
   * @param bool $auditDeny
   *   FALSE when the caller will write its own HMAC row for this deny.
   * @param \Drupal\Core\Entity\EntityInterface|null $resource
   *   The resolved resource, when available.
   *
   * @return \Drupal\Core\Access\AccessResult
   *   The prior result, or a forbidden result with BUNDLE_DENIAL_CODE.
   */
  public function checkBundleFloor(
    string $operation,
    AccessResult $prior,
    bool $auditDeny = TRUE,
    ?EntityInterface $resource = NULL,
  ): AccessResult {
    if ($this->policyBundles === NULL) {
      return $prior;
    }
    $operation = match ($operation) {
      'view label', 'read' => 'view',
      'write' => 'update',
      default => $operation,
    };
    if ($prior->isForbidden()) {
      return $prior;
    }
    $this->applyBundleCacheability($prior);
    $sim = $this->policyBundles->simulate($operation, FALSE);
    if ($sim['allow']) {
      return $prior;
    }
    $deny = $this->refuseAccess(self::BUNDLE_DENIAL_CODE, $auditDeny, resource: $resource)
      ->addCacheableDependency($prior);
    $this->applyBundleCacheability($deny);
    return $deny;
  }

  /**
   * Tags a result and caps its max-age to the attested remaining TTL.
   */
  private function applyBundleCacheability(AccessResult $result): void {
    $result->addCacheTags([McpPolicyBundleRegistry::CACHE_TAG]);
    $ttl = $this->policyBundles?->remainingTtl();
    if ($ttl === NULL) {
      return;
    }
    $current = $result->getCacheMaxAge();
    if ($current === Cache::PERMANENT || $current > $ttl) {
      $result->setCacheMaxAge($ttl);
    }
  }

  /**
   * Cache tags for the settings object and every matched source profile.
   *
   * A composed view's own id is not a CMI object. Tagging the source
   * profiles keeps a cached allow from surviving an edit to any of them.
   *
   * @param \Drupal\mcp_sentinel\McpPolicyProfileInterface $profile
   *   The resolved profile.
   *
   * @return string[]
   *   Cache tags.
   */
  private function profileCacheTags(McpPolicyProfileInterface $profile): array {
    $ids = $profile->getMatchedProfileIds();
    if ($ids === []) {
      $id = $profile->id();
      $ids = is_string($id) && $id !== '' ? [$id] : [];
    }
    // The list tag covers a profile that starts to apply later.
    $tags = Cache::mergeTags(
      ['config:mcp_sentinel.settings'],
      $this->entityTypeManager?->getDefinition('mcp_policy_profile')->getListCacheTags() ?? [],
    );
    foreach ($ids as $id) {
      $tags[] = 'config:mcp_sentinel.mcp_policy_profile.' . $id;
    }
    return $tags;
  }

  /**
   * Forbidden result whose reason is safe for JSON:API callers.
   *
   * The original rule is written to the operator log and HMAC row.
   *
   * @param string $reason
   *   Operator-facing deny reason. Must not contain secrets.
   * @param bool $audit
   *   FALSE when the caller already wrote an HMAC row for this deny.
   * @param string|null $entityType
   *   Entity type of the refused subject, when known.
   * @param string|null $entityId
   *   Entity id of the refused subject, or '(new)'.
   * @param string|null $operation
   *   Entity operation that was refused, when known.
   * @param \Drupal\Core\Entity\EntityInterface|null $resource
   *   The resolved resource, when available.
   *
   * @return \Drupal\Core\Access\AccessResult
   *   Forbidden with CALLER_MESSAGE as the reason.
   */
  private function refuseAccess(
    string $reason,
    bool $audit = TRUE,
    ?string $entityType = NULL,
    ?string $entityId = NULL,
    ?string $operation = NULL,
    ?EntityInterface $resource = NULL,
  ): AccessResult {
    return AccessResult::forbidden(
      $this->denyExplainer?->refuse(
        $reason,
        NULL,
        $audit,
        $entityType,
        $entityId,
        $operation,
        $resource,
      ) ?? McpDenyExplainer::CALLER_MESSAGE,
    );
  }

}
