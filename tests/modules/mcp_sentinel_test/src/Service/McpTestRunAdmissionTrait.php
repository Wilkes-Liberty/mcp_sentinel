<?php

declare(strict_types=1);

namespace Drupal\mcp_sentinel_test\Service;

use Drupal\mcp_sentinel\Service\McpTestRunEnvironment;

/**
 * Admits test-module principal hooks only during a Drupal test run.
 *
 * PHPUnit kernel and unit tests, and Functional children
 * (DRUPAL_TEST_IN_CHILD_SITE from drupal_valid_test_ua()), are
 * admitted. Tests inject McpTestRunEnvironment(FALSE) to prove
 * the refuse path. Module presence is not a permit.
 */
trait McpTestRunAdmissionTrait {

  /**
   * Constructs the extension.
   *
   * @param \Drupal\mcp_sentinel\Service\McpTestRunEnvironment|null $testRun
   *   Process probe. NULL reads the live process.
   */
  public function __construct(
    private readonly ?McpTestRunEnvironment $testRun = NULL,
  ) {}

  /**
   * TRUE when this process is a PHPUnit run or a Drupal test child.
   */
  private function admitted(): bool {
    return ($this->testRun ?? McpTestRunEnvironment::detect())->inTestRun();
  }

}
