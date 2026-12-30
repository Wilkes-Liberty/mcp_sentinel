<?php

declare(strict_types=1);

namespace Drupal\mcp_sentinel\EventSubscriber;

use Drupal\mcp_sentinel\Enum\McpGovernedSurface;
use Drupal\mcp_sentinel\Exception\McpWriteRefusedException;
use Drupal\mcp_sentinel\Service\McpDenyExplainer;
use Drupal\mcp_sentinel\Service\McpWritePreconditions;
use Symfony\Component\EventDispatcher\EventSubscriberInterface;
use Symfony\Component\HttpKernel\Event\ExceptionEvent;
use Symfony\Component\HttpKernel\Exception\HttpException;
use Symfony\Component\HttpKernel\Exception\HttpExceptionInterface;
use Symfony\Component\HttpKernel\KernelEvents;

/**
 * Gives a write refused inside an entity hook its HTTP status.
 *
 * Without it JSON:API reports the exception as a 500 and copies the message,
 * rule code included, into the document.
 */
final class McpWriteRefusedSubscriber implements EventSubscriberInterface {

  /**
   * {@inheritdoc}
   */
  public static function getSubscribedEvents(): array {
    // Before the JSON:API (-50) and serialization (-75) error documents, and
    // before exception logging (50), so a refusal is not logged as a PHP error.
    return [
      KernelEvents::EXCEPTION => ['onException', 100],
    ];
  }

  /**
   * Replaces the exception; the format's own subscriber renders it.
   *
   * @param \Symfony\Component\HttpKernel\Event\ExceptionEvent $event
   *   The exception event.
   */
  public function onException(ExceptionEvent $event): void {
    $exception = $event->getThrowable();
    $request = $event->getRequest();
    if ($exception instanceof HttpExceptionInterface
      || McpGovernedSurface::fromPath($request->getPathInfo()) === NULL) {
      return;
    }
    $refusal = McpWriteRefusedException::find($exception);
    if ($refusal === NULL) {
      return;
    }
    // The refusal is not passed on as the previous exception. With verbose
    // error reporting, JSON:API prints the chain to an account with "access
    // site reports".
    $event->setThrowable(match ($refusal->reasonCode) {
      McpWritePreconditions::CONFLICT_LOCK,
      McpWritePreconditions::CONFLICT_STALE => new HttpException(
        // A delete has no validation step, so no other seam sets its status.
        // Other writes match the 422 of the McpWriteConflict constraint.
        $request->isMethod('DELETE') ? 409 : 422,
        // The outer message can add what was rolled back.
        str_starts_with($exception->getMessage(), $refusal->getMessage())
          ? $exception->getMessage()
          : $refusal->getMessage(),
      ),
      default => new HttpException(403, McpDenyExplainer::CALLER_MESSAGE),
    });
  }

}
