<?php

declare(strict_types=1);

namespace Drupal\mcp_sentinel_tenant_test\EventSubscriber;

use Drupal\Core\Site\Settings;
use Drupal\mcp_sentinel\Service\McpTestRunEnvironment;
use Drupal\mcp_sentinel\Value\McpPrincipalContext;
use Symfony\Component\EventDispatcher\EventSubscriberInterface;
use Symfony\Component\HttpKernel\Event\RequestEvent;
use Symfony\Component\HttpKernel\KernelEvents;

/**
 * Puts verified claims from settings.php on a request of a test site.
 *
 * Stands in for the token verification that runs before the principal is
 * sealed. Does nothing outside a test run.
 */
final class TestClaimsSubscriber implements EventSubscriberInterface {

  /**
   * The settings.php key that holds the claims.
   */
  public const SETTINGS_KEY = 'mcp_sentinel_tenant_test_claims';

  /**
   * Constructs the subscriber.
   */
  public function __construct(
    private readonly McpTestRunEnvironment $testRun,
  ) {}

  /**
   * {@inheritdoc}
   */
  public static function getSubscribedEvents(): array {
    // Before authentication (300) and the principal seal (30).
    return [KernelEvents::REQUEST => ['onRequest', 310]];
  }

  /**
   * Stamps the claims on the main request.
   */
  public function onRequest(RequestEvent $event): void {
    $claims = Settings::get(self::SETTINGS_KEY);
    if ($event->isMainRequest() && $this->testRun->inTestRun() && is_array($claims)) {
      $request = $event->getRequest();
      $request->attributes->set(McpPrincipalContext::CLAIMS_ATTRIBUTE, $claims);
      $request->attributes->set(McpPrincipalContext::NETWORK_ATTRIBUTE, TRUE);
    }
  }

}
