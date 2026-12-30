<?php

declare(strict_types=1);

namespace Drupal\mcp_sentinel\Exception;

/**
 * Aborts a governed save or delete that policy refuses.
 *
 * Entity hooks have no return value to refuse with, so they throw. Entity
 * storage wraps the exception in an EntityStorageException.
 */
final class McpWriteRefusedException extends \RuntimeException {

  /**
   * Constructs the refusal.
   *
   * @param string $reasonCode
   *   A McpWritePreconditions::CONFLICT_* or McpEvidenceGuard::REASON_* code.
   * @param string $message
   *   The operator-facing message. It may name the rule, so a caller only
   *   gets it for a write conflict.
   */
  public function __construct(
    public readonly string $reasonCode,
    string $message,
  ) {
    parent::__construct($message);
  }

  /**
   * Finds a refusal in an exception or in what it wraps.
   */
  public static function find(\Throwable $exception): ?self {
    for ($current = $exception; $current !== NULL; $current = $current->getPrevious()) {
      if ($current instanceof self) {
        return $current;
      }
    }
    return NULL;
  }

}
