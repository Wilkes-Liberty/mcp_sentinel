<?php

declare(strict_types=1);

namespace Drupal\mcp_sentinel\PageCache;

use Drupal\Core\PageCache\RequestPolicyInterface;
use Drupal\Core\Session\AccountProxyInterface;
use Drupal\mcp_sentinel\Enum\McpGovernedSurface;
use Drupal\mcp_sentinel\Service\McpGovernanceReadiness;
use Drupal\mcp_sentinel\Service\McpOauthContext;
use Drupal\mcp_sentinel\Value\McpPrincipalContext;
use Symfony\Component\HttpFoundation\Request;

/**
 * Keeps governed API requests out of the dynamic page cache.
 *
 * A cache hit answers the request at priority 27 and stops the event, so
 * McpJsonApiPageLimitSubscriber::onRequest() at -20 never runs. That method
 * applies the principal, IP allowlist, request budget and page budget gates,
 * which must run for every governed request and cannot be expressed as cache
 * contexts. Ungoverned requests keep the cache.
 */
final class GovernedApiRequestPolicy implements RequestPolicyInterface {

  /**
   * Constructs the policy.
   *
   * @param \Drupal\mcp_sentinel\Service\McpGovernanceReadiness $readiness
   *   Decides whether Sentinel governs the request.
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
    $surface = McpGovernedSurface::fromPath($request->getPathInfo());
    if ($surface === NULL) {
      return NULL;
    }
    // A governed token that is not admitted is still refused by the request
    // gate, so a cached response must not answer it either.
    if ($request->attributes->has(McpPrincipalContext::CLAIMS_ATTRIBUTE)
      || $request->attributes->has(McpOauthContext::SEALED_ATTRIBUTE)) {
      return static::DENY;
    }
    // Only whether the request is governed matters here, not whether it is
    // ready. The scope does not change that answer.
    return $this->readiness->evaluate($surface, $this->currentUser, ['mcp_read', 'mcp_write'])->isApplicable()
      ? static::DENY
      : NULL;
  }

}
