<?php

declare(strict_types=1);

namespace Drupal\mcp_sentinel\Service;

/**
 * Whether this process is a Drupal test run.
 *
 * PHPUnit kernel and unit tests define PHPUNIT_COMPOSER_INSTALL (or
 * __PHPUNIT_PHAR__). Functional test children do not: core sets
 * DRUPAL_TEST_IN_CHILD_SITE from the drupal_valid_test_ua() request
 * HMAC. Tests inject FALSE so a production process can be proven
 * without clearing those constants.
 *
 * @internal
 */
final class McpTestRunEnvironment {

  /**
   * Constructs the probe.
   *
   * @param bool $inTestRun
   *   TRUE when this process is a PHPUnit run or a Drupal test child.
   */
  public function __construct(
    private readonly bool $inTestRun,
  ) {}

  /**
   * Reads the live process.
   */
  public static function detect(): self {
    return new self(self::live());
  }

  /**
   * TRUE when this process is a PHPUnit run or a Drupal test child.
   */
  public static function live(): bool {
    if (defined('PHPUNIT_COMPOSER_INSTALL') || defined('__PHPUNIT_PHAR__')) {
      return TRUE;
    }
    if (defined('DRUPAL_TEST_IN_CHILD_SITE')
      && constant('DRUPAL_TEST_IN_CHILD_SITE') === TRUE) {
      return TRUE;
    }
    if (function_exists('drupal_valid_test_ua')) {
      $prefix = drupal_valid_test_ua();
      if (is_string($prefix) && $prefix !== '') {
        return TRUE;
      }
    }
    return FALSE;
  }

  /**
   * TRUE when this process is a PHPUnit run or a Drupal test child.
   */
  public function inTestRun(): bool {
    return $this->inTestRun;
  }

}
