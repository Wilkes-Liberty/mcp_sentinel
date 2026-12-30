<?php

declare(strict_types=1);

namespace Drupal\mcp_sentinel_graphql\PageCache;

use Drupal\Core\PageCache\RequestPolicyInterface;
use Drupal\Core\Session\AccountProxyInterface;
use Drupal\mcp_sentinel\Enum\McpGovernedSurface;
use Drupal\mcp_sentinel\Service\McpGovernanceReadiness;
use Symfony\Component\HttpFoundation\Request;

/**
 * Keeps the dynamic page cache from answering a refused GraphQL request.
 *
 * A GET query can be stored in the dynamic page cache, and a hit there stops
 * the request before GraphqlGovernanceSubscriber runs. A response stored
 * before the flag was turned off, or for an ungoverned request of the same
 * account, would otherwise still be served.
 */
final class RefusedGraphqlRequestPolicy implements RequestPolicyInterface {

  /**
   * Constructs the policy.
   *
   * @param \Drupal\mcp_sentinel\Service\McpGovernanceReadiness $readiness
   *   Resolves the profile that governs the request.
   * @param \Drupal\Core\Session\AccountProxyInterface $currentUser
   *   The current account.
   */
  public function __construct(
    private readonly McpGovernanceReadiness $readiness,
    private readonly AccountProxyInterface $currentUser,
  ) {}

  /**
   * {@inheritdoc}
   */
  public function check(Request $request): ?string {
    if (!$request->attributes->has('_graphql')) {
      return NULL;
    }
    $profile = $this->readiness->evaluate(
      McpGovernedSurface::Graphql,
      $this->currentUser,
      ['mcp_read', 'mcp_write'],
    )->profile();
    return $profile !== NULL && !$profile->allowsGraphqlQueries()
      ? static::DENY
      : NULL;
  }

}
