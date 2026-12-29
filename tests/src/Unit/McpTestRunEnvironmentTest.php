<?php

declare(strict_types=1);

namespace Drupal\Tests\mcp_sentinel\Unit;

use Drupal\mcp_sentinel\Service\McpTestRunEnvironment;
use Drupal\Tests\UnitTestCase;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Group;

/**
 * Test-run detection: PHPUnit live, injected production probe.
 *
 * @coversDefaultClass \Drupal\mcp_sentinel\Service\McpTestRunEnvironment
 *
 * @group mcp_sentinel
 */
#[CoversClass(McpTestRunEnvironment::class)]
#[Group('mcp_sentinel')]
final class McpTestRunEnvironmentTest extends UnitTestCase {

  /**
   * Live detection is TRUE under PHPUnit.
   *
   * @covers ::detect
   * @covers ::live
   * @covers ::inTestRun
   */
  public function testDetectIsTrueUnderPhpunit(): void {
    $this->assertTrue(
      defined('PHPUNIT_COMPOSER_INSTALL') || defined('__PHPUNIT_PHAR__'),
    );
    $this->assertTrue(McpTestRunEnvironment::live());
    $this->assertTrue(McpTestRunEnvironment::detect()->inTestRun());
  }

  /**
   * An injected production probe is FALSE.
   *
   * @covers ::inTestRun
   */
  public function testInjectedProductionProbeIsFalse(): void {
    $this->assertFalse((new McpTestRunEnvironment(FALSE))->inTestRun());
    $this->assertTrue((new McpTestRunEnvironment(TRUE))->inTestRun());
  }

}
