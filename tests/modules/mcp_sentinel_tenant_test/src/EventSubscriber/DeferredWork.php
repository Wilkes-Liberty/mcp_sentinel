<?php

declare(strict_types=1);

namespace Drupal\mcp_sentinel_tenant_test\EventSubscriber;

use Drupal\Core\DestructableInterface;
use Drupal\Core\Entity\EntityTypeManagerInterface;
use Drupal\Core\State\StateInterface;
use Symfony\Component\EventDispatcher\EventSubscriberInterface;
use Symfony\Component\HttpKernel\KernelEvents;

/**
 * Records how many nodes an access-checked query finds in deferred work.
 */
final class DeferredWork implements EventSubscriberInterface, DestructableInterface {

  /**
   * Prefix of the state keys.
   */
  public const STATE = 'mcp_sentinel_tenant_test.';

  /**
   * Constructs the recorder.
   */
  public function __construct(
    private readonly EntityTypeManagerInterface $entityTypeManager,
    private readonly StateInterface $state,
  ) {}

  /**
   * {@inheritdoc}
   */
  public static function getSubscribedEvents(): array {
    return [KernelEvents::TERMINATE => ['onTerminate', 200]];
  }

  /**
   * Records from the terminate event.
   */
  public function onTerminate(): void {
    $this->record('terminate');
  }

  /**
   * {@inheritdoc}
   */
  public function destruct(): void {
    $this->record('destruct');
  }

  /**
   * Stores the number of nodes under a name.
   */
  public function record(string $name): void {
    $this->state->set(self::STATE . $name, (int) $this->entityTypeManager->getStorage('node')->getQuery()
      ->accessCheck(TRUE)
      ->count()
      ->execute());
  }

}
