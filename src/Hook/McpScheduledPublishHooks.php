<?php

declare(strict_types=1);

namespace Drupal\mcp_sentinel\Hook;

use Drupal\Core\Extension\ProceduralCall;
use Drupal\Core\Hook\Attribute\RemoveHook;

/**
 * Removes SCMI's entity access hook (d.o #3627557).
 *
 * The scheduled-publish gate calls
 * scheduler_content_moderation_integration_entity_access() from
 * mcp_sentinel_entity_access() for every request Sentinel does not take over.
 * The original must not also run on its own, or its forbidden result would
 * still lock a governed agent out of content it was allowed to schedule.
 *
 * Removing an implementation that does not exist (SCMI not installed) is a
 * no-op.
 */
#[RemoveHook(
  'entity_access',
  class: ProceduralCall::class,
  method: 'scheduler_content_moderation_integration_entity_access',
)]
final class McpScheduledPublishHooks {
}
