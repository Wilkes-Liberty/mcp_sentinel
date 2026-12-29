<?php

declare(strict_types=1);

namespace Drupal\mcp_sentinel\Service;

use Drupal\mcp_sentinel\McpPolicyProfileInterface;
use Drupal\workflows\StateInterface;
use Drupal\workflows\WorkflowTypeInterface;

/**
 * Finds the moderation ceiling a policy profile sets in one workflow.
 *
 * State order belongs to the workflow, so ceilings from several matching
 * profiles can only be compared where a workflow is known.
 */
final class McpModerationCeiling {

  /**
   * The strictest ceiling that the workflow defines.
   *
   * @param \Drupal\mcp_sentinel\McpPolicyProfileInterface $profile
   *   The resolved profile.
   * @param \Drupal\workflows\WorkflowTypeInterface $type
   *   The entity's workflow type plugin.
   *
   * @return \Drupal\workflows\StateInterface|null
   *   The lowest-weight ceiling state, or NULL when no ceiling applies. A
   *   ceiling that names a state outside this workflow is skipped.
   */
  public static function resolve(McpPolicyProfileInterface $profile, WorkflowTypeInterface $type): ?StateInterface {
    $strictest = NULL;
    foreach ($profile->getModerationCeilings() as $id) {
      if (!$type->hasState($id)) {
        continue;
      }
      $state = $type->getState($id);
      if ($strictest === NULL || $state->weight() < $strictest->weight()) {
        $strictest = $state;
      }
    }
    return $strictest;
  }

}
