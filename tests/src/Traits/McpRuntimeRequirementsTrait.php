<?php

declare(strict_types=1);

namespace Drupal\Tests\mcp_sentinel\Traits;

use Drupal\Core\Extension\Requirement\RequirementSeverity;

/**
 * Collects a module's status-report rows the way core does.
 *
 * The status report calls hook_runtime_requirements() through the module
 * handler. Calling a procedural function directly would pass even when core
 * never reaches it, and Drupal 12 removes the REQUIREMENT_* constants the old
 * hook used. This helper fails unless the module implements the runtime hook
 * and every severity is a RequirementSeverity case.
 */
trait McpRuntimeRequirementsTrait {

  /**
   * Invokes hook_runtime_requirements() for one module.
   *
   * @param string $module
   *   The module whose requirements to collect.
   *
   * @return array<string, array<string, mixed>>
   *   The requirements keyed by ID.
   */
  protected function runtimeRequirements(string $module = 'mcp_sentinel'): array {
    $module_handler = \Drupal::moduleHandler();
    $this->assertTrue(
      $module_handler->hasImplementations('runtime_requirements', $module),
      "$module implements hook_runtime_requirements().",
    );
    $requirements = $module_handler->invoke($module, 'runtime_requirements');
    $this->assertIsArray($requirements);
    foreach ($requirements as $id => $requirement) {
      if (array_key_exists('severity', $requirement)) {
        $this->assertInstanceOf(RequirementSeverity::class, $requirement['severity'], "$id severity is a RequirementSeverity case.");
      }
    }
    return $requirements;
  }

}
