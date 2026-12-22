<?php

declare(strict_types=1);

namespace Drupal\mcp_sentinel\Install\Requirements;

use Drupal\Core\Extension\InstallRequirementsInterface;
use Drupal\Core\Extension\Requirement\RequirementSeverity;
use Drupal\Core\StringTranslation\TranslatableMarkup;

/**
 * Install-phase requirements for MCP Sentinel.
 *
 * Runs before the module is installed, so it may not use services. The
 * runtime and update phases reuse it through McpSentinelRequirementsHooks.
 */
final class McpSentinelRequirements implements InstallRequirementsInterface {

  /**
   * {@inheritdoc}
   *
   * MCP Sentinel refuses reserved look-alike argument keys with intl
   * Spoofchecker. Without it, governed tool calls fail closed, so a missing
   * Spoofchecker is an ERROR in every phase.
   */
  public static function getRequirements(): array {
    if (class_exists(\Spoofchecker::class)) {
      return [];
    }
    return [
      'mcp_sentinel_spoofchecker' => [
        'title' => new TranslatableMarkup('MCP Sentinel: ext-intl Spoofchecker is missing'),
        'value' => new TranslatableMarkup('Required PHP extension missing'),
        'severity' => RequirementSeverity::Error,
        'description' => new TranslatableMarkup(
          'MCP Sentinel refuses reserved look-alike argument keys with intl Spoofchecker (UTS #39). Without <code>ext-intl</code> / <code>Spoofchecker</code>, governed tool calls fail closed (<code>lookalike_check_unavailable</code>). Install the PHP intl extension.',
        ),
      ],
    ];
  }

}
