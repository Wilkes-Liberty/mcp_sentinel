<?php

declare(strict_types=1);

namespace Drupal\mcp_sentinel\Service;

use Drupal\mcp_sentinel\McpPolicyProfileInterface;

/**
 * Merges matching policy profiles into one request-time view.
 *
 * Allow flags that a role earns (read, write, delete, GraphQL mutations,
 * config read, config write) are the union: any matching profile that grants
 * the capability is enough. Restrictions are the most restrictive value
 * across the set: denylists and redaction are the union of every match,
 * deny_publish and deny_external_redirects win, positive caps take the
 * minimum, and schemaless config write, raw SQL, and scheduled publish stay
 * allowed only when every matching profile allows them. Empty allowlists
 * mean "no restriction"; intersecting two non-empty allowlists that share
 * no entry must not become empty, because empty means unrestricted.
 *
 * Composition is order-independent aside from max_moderation_state, which
 * takes the first non-empty value after sorting by weight descending, then
 * profile id ascending.
 */
final class McpPolicyComposer {

  /**
   * Sentinel stored when an entity-type allowlist intersection is empty.
   *
   * Access treats an empty allowed_entity_types list as "all types". A
   * composed intersection of {node} and {taxonomy_term} would otherwise
   * fail open. This value matches no entity type, so every real type is
   * refused.
   */
  public const EMPTY_ALLOWLIST_SENTINEL = '__none__';

  /**
   * CIDR stored when an IP allowlist intersection is empty.
   *
   * Access treats an empty allowed_ips list as "all IPs". 0.0.0.0/32
   * matches only the unspecified address, which is never a client IP, so
   * every real client is refused.
   */
  public const EMPTY_IP_SENTINEL = '0.0.0.0/32';

  /**
   * Builds create() values for a composed policy profile.
   *
   * @param \Drupal\mcp_sentinel\McpPolicyProfileInterface[] $profiles
   *   Matching enabled profiles. Order is ignored.
   * @param string[] $classificationLabels
   *   Ordered classification vocabulary, lowest label first. Used to pick
   *   the most restrictive egress ceiling per surface.
   *
   * @return array<string, mixed>
   *   Values suitable for McpPolicyProfile::create().
   *
   * @throws \InvalidArgumentException
   *   When $profiles is empty.
   */
  public static function compose(array $profiles, array $classificationLabels = []): array {
    if ($profiles === []) {
      throw new \InvalidArgumentException('Cannot compose an empty profile set.');
    }

    $sorted = self::sortProfiles($profiles);
    $ids = [];
    foreach ($sorted as $profile) {
      $ids[] = (string) $profile->id();
    }
    // Identity keys stay sorted by id so a weight edit does not rename the
    // composed view or split rate-limit buckets.
    $identityIds = $ids;
    sort($identityIds, SORT_STRING);

    $allowRead = FALSE;
    $allowWrite = FALSE;
    $allowDelete = FALSE;
    $allowGraphql = FALSE;
    $allowConfigRead = FALSE;
    $allowConfigWrite = FALSE;
    $allowSchemaless = TRUE;
    $allowRawSql = TRUE;
    $allowScheduled = TRUE;
    $denyPublish = FALSE;
    $denyExternalRedirects = FALSE;
    $maxWeight = NULL;
    $maxModeration = '';
    $roles = [];
    $deniedEntityTypes = [];
    $redactedFields = [];
    $deniedConfigTypes = [];
    $forbidden = [];
    $acknowledged = [];
    $evidence = [];
    $allowedEntityLists = [];
    $allowedIpLists = [];
    $redirectHostLists = [];
    $rateLimitRequests = [];
    $rateLimitWindows = [];
    $resultCaps = [];
    $sizeCaps = [];
    $entityTypes = [];
    $egressBySurface = [];

    foreach ($sorted as $profile) {
      $allowRead = $allowRead || $profile->allowsRead();
      $allowWrite = $allowWrite || $profile->allowsWrite();
      $allowDelete = $allowDelete || $profile->allowsDelete();
      $allowGraphql = $allowGraphql || $profile->allowsGraphqlMutations();
      $allowConfigRead = $allowConfigRead || $profile->allowsConfigRead();
      $allowConfigWrite = $allowConfigWrite || $profile->allowsConfigWrite();
      $allowSchemaless = $allowSchemaless && $profile->allowsSchemalessConfigWrite();
      $allowRawSql = $allowRawSql && $profile->allowsRawSql();
      $allowScheduled = $allowScheduled && $profile->allowsScheduledPublishForEntityType('');
      $denyPublish = $denyPublish || $profile->deniesPublish();
      $denyExternalRedirects = $denyExternalRedirects || $profile->deniesExternalRedirects();
      $weight = $profile->getWeight();
      if ($maxWeight === NULL || $weight > $maxWeight) {
        $maxWeight = $weight;
      }
      if ($maxModeration === '' && $profile->getMaxModerationState() !== '') {
        $maxModeration = $profile->getMaxModerationState();
      }
      $roles = array_merge($roles, $profile->getRoles());
      $deniedEntityTypes = array_merge($deniedEntityTypes, $profile->getDeniedEntityTypes());
      $redactedFields = array_merge($redactedFields, $profile->getRedactedFields());
      $deniedConfigTypes = array_merge($deniedConfigTypes, $profile->getDeniedConfigTypes());
      $forbidden = array_merge($forbidden, $profile->getForbiddenRolePermissions());
      $acknowledged = array_merge($acknowledged, $profile->getAcknowledgedRolePermissions());
      $evidence = array_merge($evidence, $profile->getEvidenceRequiredActions());
      $allowedEntityLists[] = $profile->getAllowedEntityTypes();
      $allowedIpLists[] = $profile->getAllowedIps();
      $redirectHostLists[] = $profile->getAllowedRedirectHosts();
      $rateLimitRequests[] = $profile->getRateLimitRequests();
      $rateLimitWindows[] = $profile->getRateLimitWindow();
      $resultCaps[] = $profile->getResultCountCap();
      $sizeCaps[] = $profile->getResponseSizeCap();
      foreach (array_keys($profile->getEntityRules()) as $type) {
        $entityTypes[(string) $type] = TRUE;
      }
      foreach ($profile->getEgressCeilings() as $surface => $label) {
        $egressBySurface[(string) $surface][] = (string) $label;
      }
    }

    $rules = [];
    foreach (array_keys($entityTypes) as $type) {
      $typeDelete = FALSE;
      $typeWrite = FALSE;
      $typeDenyPublish = FALSE;
      $typeScheduled = TRUE;
      foreach ($sorted as $profile) {
        $typeDelete = $typeDelete || $profile->allowsDeleteForEntityType($type);
        $typeWrite = $typeWrite || $profile->allowsWriteForEntityType($type);
        $typeDenyPublish = $typeDenyPublish || $profile->deniesPublishForEntityType($type);
        $typeScheduled = $typeScheduled && $profile->allowsScheduledPublishForEntityType($type);
      }
      $rule = [];
      if ($typeDelete !== $allowDelete) {
        $rule['allow_delete'] = $typeDelete;
      }
      if ($typeWrite !== $allowWrite) {
        $rule['allow_write'] = $typeWrite;
      }
      if ((!$typeDenyPublish) !== (!$denyPublish)) {
        $rule['allow_publish'] = !$typeDenyPublish;
      }
      if ($typeScheduled !== $allowScheduled) {
        $rule['allow_scheduled_publish'] = $typeScheduled;
      }
      if ($rule !== []) {
        $rules[$type] = $rule;
      }
    }

    $ceilings = [];
    foreach ($egressBySurface as $surface => $labels) {
      $ceilings[$surface] = self::mostRestrictiveLabel($labels, $classificationLabels);
    }

    return [
      'id' => self::composedId($identityIds),
      'label' => 'Composed (' . implode(', ', $identityIds) . ')',
      'weight' => (int) $maxWeight,
      'status' => TRUE,
      'roles' => self::uniqueSorted($roles),
      'allow_read' => $allowRead,
      'allow_write' => $allowWrite,
      'allow_delete' => $allowDelete,
      'allow_graphql_mutations' => $allowGraphql,
      'allowed_entity_types' => self::intersectAllowlists(
        $allowedEntityLists,
        self::EMPTY_ALLOWLIST_SENTINEL,
      ),
      'denied_entity_types' => self::uniqueSorted($deniedEntityTypes),
      'redacted_fields' => self::uniqueSorted($redactedFields),
      'rate_limit_requests' => self::minPositive($rateLimitRequests),
      'rate_limit_window' => self::maxPositive($rateLimitWindows) ?: 60,
      'result_count_cap' => self::minPositive($resultCaps),
      'response_size_cap' => self::minPositive($sizeCaps),
      'allowed_ips' => self::intersectAllowlists(
        $allowedIpLists,
        self::EMPTY_IP_SENTINEL,
      ),
      'allow_config_read' => $allowConfigRead,
      'allow_config_write' => $allowConfigWrite,
      'allow_schemaless_config_write' => $allowSchemaless,
      'denied_config_types' => self::uniqueSorted($deniedConfigTypes),
      'deny_publish' => $denyPublish,
      'max_moderation_state' => $maxModeration,
      'allow_scheduled_publish' => $allowScheduled,
      'deny_external_redirects' => $denyExternalRedirects,
      'allowed_redirect_hosts' => self::intersectRedirectHosts($redirectHostLists),
      'entity_rules' => $rules,
      'forbidden_role_permissions' => self::uniqueSorted($forbidden),
      'acknowledged_role_permissions' => self::uniqueSorted($acknowledged),
      'allow_raw_sql' => $allowRawSql,
      'evidence_required_actions' => self::uniqueSorted($evidence),
      'egress_ceilings' => $ceilings,
      'matched_profile_ids' => $identityIds,
    ];
  }

  /**
   * Audit/telemetry keys for a resolved profile.
   *
   * Single-profile tokens keep the historical `profile` key only.
   * Composed views also name every matched source profile.
   *
   * @param \Drupal\mcp_sentinel\McpPolicyProfileInterface $profile
   *   The resolved profile.
   *
   * @return array{profile: string, matched_profiles?: string[]}
   *   Attribution fields safe to write on an audit row.
   */
  public static function auditFields(McpPolicyProfileInterface $profile): array {
    $fields = ['profile' => (string) $profile->id()];
    $matched = $profile->getMatchedProfileIds();
    if (count($matched) > 1) {
      $fields['matched_profiles'] = $matched;
    }
    return $fields;
  }

  /**
   * Highest weight first; ties break on the profile id.
   *
   * @param \Drupal\mcp_sentinel\McpPolicyProfileInterface[] $profiles
   *   Profiles in any order.
   *
   * @return \Drupal\mcp_sentinel\McpPolicyProfileInterface[]
   *   Deterministically ordered profiles.
   */
  public static function sortProfiles(array $profiles): array {
    $sorted = array_values($profiles);
    usort($sorted, static function (
      McpPolicyProfileInterface $a,
      McpPolicyProfileInterface $b,
    ): int {
      $weight = $b->getWeight() <=> $a->getWeight();
      return $weight !== 0 ? $weight : strcmp((string) $a->id(), (string) $b->id());
    });
    return $sorted;
  }

  /**
   * Deterministic composed machine id.
   *
   * @param string[] $ids
   *   Already-sorted matched profile ids.
   */
  private static function composedId(array $ids): string {
    $joined = implode('__', $ids);
    if (strlen($joined) <= 64) {
      return $joined;
    }
    return 'composed_' . substr(hash('sha256', implode("\n", $ids)), 0, 32);
  }

  /**
   * Intersection of allowlists, treating empty as unrestricted.
   *
   * @param list<string[]> $lists
   *   Per-profile allowlists.
   * @param string $emptySentinel
   *   Value stored when the intersection of restricted lists is empty.
   *
   * @return string[]
   *   The composed allowlist.
   */
  private static function intersectAllowlists(array $lists, string $emptySentinel): array {
    $restricted = [];
    foreach ($lists as $list) {
      if ($list !== []) {
        $restricted[] = array_values($list);
      }
    }
    if ($restricted === []) {
      return [];
    }
    $intersection = $restricted[0];
    array_shift($restricted);
    foreach ($restricted as $list) {
      $intersection = array_values(array_intersect($intersection, $list));
    }
    if ($intersection === []) {
      return [$emptySentinel];
    }
    return self::uniqueSorted($intersection);
  }

  /**
   * Intersection of extra redirect hosts.
   *
   * Empty means the site's own hosts, not "every host", so empty is an
   * empty extra-host set rather than an unrestricted universe.
   *
   * @param list<string[]> $lists
   *   Per-profile extra-host lists.
   *
   * @return string[]
   *   The composed extra-host list.
   */
  private static function intersectRedirectHosts(array $lists): array {
    if ($lists === []) {
      return [];
    }
    $intersection = array_values($lists[0]);
    array_shift($lists);
    foreach ($lists as $list) {
      $intersection = array_values(array_intersect($intersection, $list));
    }
    return self::uniqueSorted($intersection);
  }

  /**
   * Smallest positive integer, or 0 when every value is unlimited.
   *
   * @param int[] $values
   *   Caps or request budgets; 0 means unlimited.
   */
  private static function minPositive(array $values): int {
    $positive = array_values(array_filter($values, static fn(int $value): bool => $value > 0));
    return $positive === [] ? 0 : min($positive);
  }

  /**
   * Largest positive integer, or 0 when every value is zero.
   *
   * @param int[] $values
   *   Rate-limit windows.
   */
  private static function maxPositive(array $values): int {
    $positive = array_values(array_filter($values, static fn(int $value): bool => $value > 0));
    return $positive === [] ? 0 : max($positive);
  }

  /**
   * Deduplicated, sorted string list.
   *
   * @param string[] $values
   *   Values that may contain duplicates or empties.
   *
   * @return string[]
   *   Unique non-empty values in natural order.
   */
  private static function uniqueSorted(array $values): array {
    $unique = [];
    foreach ($values as $value) {
      $value = (string) $value;
      if ($value !== '') {
        $unique[$value] = $value;
      }
    }
    ksort($unique, SORT_STRING);
    return array_values($unique);
  }

  /**
   * Lowest-index (most restrictive) label in the site vocabulary.
   *
   * Classification labels are ordered lowest sensitivity first, and an
   * egress ceiling is the maximum data label a principal may receive.
   * A lower index is therefore more restrictive. Labels missing from
   * the vocabulary rank below every known label so an unknown ceiling
   * cannot loosen a known one.
   *
   * An empty vocabulary cannot rank candidates. Substituting the default
   * labels would treat `restricted` as a known high index and can widen
   * a custom vocabulary that was not passed through. Fail closed instead:
   * do not emit a high-index default name as the composed ceiling.
   *
   * @param string[] $labels
   *   Candidate ceilings for one surface.
   * @param string[] $vocabulary
   *   Ordered classification labels, lowest first.
   */
  private static function mostRestrictiveLabel(array $labels, array $vocabulary): string {
    if ($vocabulary === []) {
      return self::failClosedUnrankedCeiling($labels);
    }
    $best = (string) reset($labels);
    $bestRank = self::labelRank($best, $vocabulary);
    foreach ($labels as $label) {
      $rank = self::labelRank((string) $label, $vocabulary);
      if ($rank < $bestRank) {
        $best = (string) $label;
        $bestRank = $rank;
      }
    }
    return $best;
  }

  /**
   * Fail-closed ceiling when the site vocabulary was not passed.
   *
   * Unknown names (relative to the shipped default list) are treated as
   * the lowest ceiling at enforcement. Known default names are compared
   * lowest-index first so `public` beats `restricted`. The default list
   * is not substituted as the site vocabulary.
   *
   * @param string[] $labels
   *   Candidate ceilings for one surface.
   */
  private static function failClosedUnrankedCeiling(array $labels): string {
    $unknown = NULL;
    $lowestKnown = NULL;
    $lowestKnownRank = PHP_INT_MAX;
    foreach ($labels as $label) {
      $label = (string) $label;
      $rank = array_search($label, McpClassificationResolver::DEFAULT_LABELS, TRUE);
      if ($rank === FALSE) {
        if ($unknown === NULL) {
          $unknown = $label;
        }
        continue;
      }
      if ($rank < $lowestKnownRank) {
        $lowestKnown = $label;
        $lowestKnownRank = $rank;
      }
    }
    if ($unknown !== NULL) {
      return $unknown;
    }
    return $lowestKnown ?? (string) reset($labels);
  }

  /**
   * Vocabulary index of a label, or -1 when unknown.
   *
   * Unknown ceilings are stricter than the lowest known label, matching
   * McpClassificationResolver::normaliseCeiling() fail-closed semantics.
   *
   * @param string $label
   *   Classification label.
   * @param string[] $vocabulary
   *   Ordered classification labels, lowest first.
   */
  private static function labelRank(string $label, array $vocabulary): int {
    $index = array_search($label, array_values($vocabulary), TRUE);
    return $index === FALSE ? -1 : $index;
  }

}
