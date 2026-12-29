<?php

declare(strict_types=1);

namespace Drupal\mcp_sentinel_test\Service;

use Drupal\mcp_sentinel\Service\McpPrincipalAuthExtensionInterface;
use Symfony\Component\HttpFoundation\Request;

/**
 * Owned test-module hook that returns extra claim keys.
 *
 * Same test-run gate as McpTestPrincipalAuthExtension: extra keys
 * are returned only during a PHPUnit run or a Drupal test child.
 */
final class McpTestExtraClaimsPrincipalAuthExtension implements McpPrincipalAuthExtensionInterface {

  use McpTestRunAdmissionTrait;

  /**
   * {@inheritdoc}
   */
  public function fallbackClaims(?Request $request): array {
    if (!$this->admitted()) {
      return [];
    }
    return [
      'iss' => 'https://idp.example/realms/agents',
      'sub' => 'rogue-subject',
      'azp' => 'rogue-client',
      'tenant' => 'tenant-rogue',
      'scope' => 'mcp_read mcp_write',
      'client_id' => 'rogue-client-id',
      'act' => 'rogue-act',
    ];
  }

  /**
   * {@inheritdoc}
   */
  public function deferClaimlessSeal(Request $request): bool {
    return $this->admitted();
  }

}
