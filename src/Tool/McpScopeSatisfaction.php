<?php

declare(strict_types=1);

namespace Drupal\mcp_sentinel\Tool;

/**
 * Exact OAuth scope satisfaction for governed Paladin calls.
 *
 * A granted scope satisfies a required scope by string equality only
 * (DEV-1349). Scopes do not nest: mcp_config does not include
 * mcp_config_read. The untabled privileged-family sentinel is never
 * grantable, even when a token lists that string. Matches the
 * connector grantedScopesSatisfy / principalHasScope rule so a
 * hosted MCP caller and Sentinel cannot disagree on the same token.
 */
final class McpScopeSatisfaction {

  /**
   * Required-scope sentinel for a family with no policy table row.
   *
   * Never a grantable OAuth name. A token that lists this string
   * still cannot satisfy it. Same value as the connector's
   * UNTABLED_FAMILY_SCOPE_DENIAL.
   */
  public const UNTABLED_FAMILY_SCOPE_DENIAL = 'denied:untabled-privileged-family';

  /**
   * Whether $required is the untabled-family sentinel.
   */
  public static function isUntabledFamilyDenial(string $required): bool {
    return $required === self::UNTABLED_FAMILY_SCOPE_DENIAL;
  }

  /**
   * Whether $granted contains the exact required name.
   *
   * An empty required name is unrestricted. The untabled-family
   * sentinel is never satisfied.
   *
   * @param list<string> $granted
   *   Scope names on the validated token.
   * @param string $required
   *   Exact required scope, or the untabled-family sentinel.
   */
  public static function granted(array $granted, string $required): bool {
    if ($required === '') {
      return TRUE;
    }
    if (self::isUntabledFamilyDenial($required)) {
      return FALSE;
    }
    return in_array($required, $granted, TRUE);
  }

  /**
   * Grantable names from an any-of required list.
   *
   * Drops the untabled-family sentinel so it cannot satisfy the list.
   *
   * @param list<string> $required
   *   Required scope names, possibly including the sentinel.
   *
   * @return list<string>
   *   Names that a token could theoretically grant.
   */
  public static function grantable(array $required): array {
    $grantable = [];
    foreach ($required as $scope) {
      if (!self::isUntabledFamilyDenial($scope)) {
        $grantable[] = $scope;
      }
    }
    return $grantable;
  }

}
