<?php

declare(strict_types=1);

namespace Drupal\mcp_sentinel_test\Hook;

use Drupal\Core\Database\Connection;
use Drupal\Core\Entity\EntityInterface;
use Drupal\Core\Hook\Attribute\Hook;
use Drupal\Core\Hook\Order\Order;
use Drupal\Core\State\StateInterface;

/**
 * Acts on a save after validation and before the MCP Sentinel presave hook.
 */
final class McpTestPresaveHooks {

  public function __construct(
    private readonly StateInterface $state,
    private readonly Connection $database,
  ) {}

  /**
   * Implements hook_entity_presave().
   *
   * State mcp_sentinel_test.presave is "lock" for a lock that someone else
   * takes at this moment, or "fail" for an unrelated error.
   */
  #[Hook('entity_presave', order: Order::First)]
  public function entityPresave(EntityInterface $entity): void {
    $action = $this->state->get('mcp_sentinel_test.presave');
    if ($entity->getEntityTypeId() !== 'node' || $entity->isNew()) {
      return;
    }
    if ($action === 'lock') {
      $this->database->insert('mcp_sentinel_content_locks')
        ->fields([
          'entity_type' => 'node',
          'entity_id' => (string) $entity->id(),
          'locked_by' => 1,
          'locked_at' => time(),
          'expires_at' => 0,
          'reason' => 'test',
        ])
        ->execute();
    }
    if ($action === 'fail') {
      throw new \RuntimeException('Unrelated failure.');
    }
  }

}
