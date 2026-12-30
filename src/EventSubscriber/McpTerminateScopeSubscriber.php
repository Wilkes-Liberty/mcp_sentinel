<?php

declare(strict_types=1);

namespace Drupal\mcp_sentinel\EventSubscriber;

use Drupal\mcp_sentinel\Service\McpJobScopeHandle;
use Drupal\mcp_sentinel\Service\McpPrincipalContextHolder;
use Drupal\mcp_sentinel\Service\McpPrincipalContextJob;
use Symfony\Component\EventDispatcher\EventSubscriberInterface;
use Symfony\Component\HttpKernel\Event\RequestEvent;
use Symfony\Component\HttpKernel\KernelEvents;

/**
 * Hides the principal of a request from the work that runs after its response.
 *
 * Automated cron, indexing and other deferred work serve the whole site. The
 * scope stays open for destructable services, which run after the terminate
 * event, and closes when the same process handles another request.
 */
final class McpTerminateScopeSubscriber implements EventSubscriberInterface {

  /**
   * The open scope, if any.
   */
  private ?McpJobScopeHandle $scope = NULL;

  /**
   * Constructs the subscriber.
   *
   * @param \Drupal\mcp_sentinel\Service\McpPrincipalContextHolder $holder
   *   The sealed principal for this request.
   * @param \Drupal\mcp_sentinel\Service\McpPrincipalContextJob $job
   *   Hides the sealed principal for the length of a job.
   */
  public function __construct(
    private readonly McpPrincipalContextHolder $holder,
    private readonly McpPrincipalContextJob $job,
  ) {}

  /**
   * {@inheritdoc}
   */
  public static function getSubscribedEvents(): array {
    // Before any other subscriber.
    return [
      KernelEvents::REQUEST => ['onRequest', 1000],
      KernelEvents::TERMINATE => ['onTerminate', 1000],
    ];
  }

  /**
   * Closes a scope that an earlier request of this process left open.
   */
  public function onRequest(RequestEvent $event): void {
    if ($this->scope !== NULL && $event->isMainRequest()) {
      $this->job->release($this->scope);
      $this->scope = NULL;
    }
  }

  /**
   * Opens the scope.
   */
  public function onTerminate(): void {
    if ($this->scope === NULL && $this->holder->get() !== NULL) {
      $this->scope = $this->job->begin();
    }
  }

}
