<?php

declare(strict_types=1);

namespace Drupal\mcp_sentinel\PageCache;

use Drupal\Core\PageCache\RequestPolicyInterface;
use Drupal\mcp_sentinel\Service\McpTenantResourceBoundary;
use Symfony\Component\HttpFoundation\Request;

/**
 * Keeps the dynamic page cache away from requests that carry a tenant.
 *
 * The cache key has no tenant. The same account can present another tenant, or
 * none, on the next request and would get the stored answer.
 */
final class TenantRequestPolicy implements RequestPolicyInterface {

  /**
   * Constructs the policy.
   *
   * @param \Drupal\mcp_sentinel\Service\McpTenantResourceBoundary $boundary
   *   The tenant boundary.
   */
  public function __construct(
    private readonly McpTenantResourceBoundary $boundary,
  ) {}

  /**
   * {@inheritdoc}
   */
  public function check(Request $request): ?string {
    return $this->boundary->applies() ? static::DENY : NULL;
  }

}
