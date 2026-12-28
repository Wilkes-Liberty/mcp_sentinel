<?php

declare(strict_types=1);

namespace Drupal\Tests\mcp_sentinel\Unit;

use Drupal\mcp_sentinel\Tool\McpScopeSatisfaction;
use Drupal\Tests\UnitTestCase;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Group;

/**
 * Exact scope match; scopes do not nest; untabled family never grants.
 *
 * @coversDefaultClass \Drupal\mcp_sentinel\Tool\McpScopeSatisfaction
 *
 * @group mcp_sentinel
 */
#[CoversClass(McpScopeSatisfaction::class)]
#[Group('mcp_sentinel')]
final class McpScopeSatisfactionTest extends UnitTestCase {

  /**
   * A granted name satisfies only that exact required name.
   *
   * @covers ::granted
   */
  public function testExactMatchSatisfies(): void {
    $this->assertTrue(McpScopeSatisfaction::granted(['mcp_read'], 'mcp_read'));
    $this->assertFalse(McpScopeSatisfaction::granted(['mcp_read'], 'mcp_write'));
    $this->assertFalse(McpScopeSatisfaction::granted([], 'mcp_read'));
  }

  /**
   * Config write scope does not include mcp_config_read (DEV-1349).
   *
   * @covers ::granted
   */
  public function testScopesDoNotNest(): void {
    $this->assertFalse(
      McpScopeSatisfaction::granted(['mcp_config'], 'mcp_config_read'),
    );
    $this->assertTrue(
      McpScopeSatisfaction::granted(['mcp_config'], 'mcp_config'),
    );
    $this->assertFalse(
      McpScopeSatisfaction::granted(['mcp_read'], 'mcp'),
    );
  }

  /**
   * The untabled-family sentinel is never grantable.
   *
   * A token that lists the sentinel still cannot satisfy it. Dropping
   * this check would let an untabled privileged family through.
   *
   * @covers ::granted
   * @covers ::isUntabledFamilyDenial
   */
  public function testUntabledFamilySentinelIsNeverGranted(): void {
    $sentinel = McpScopeSatisfaction::UNTABLED_FAMILY_SCOPE_DENIAL;
    $this->assertTrue(McpScopeSatisfaction::isUntabledFamilyDenial($sentinel));
    $this->assertFalse(McpScopeSatisfaction::granted([$sentinel], $sentinel));
    $this->assertFalse(McpScopeSatisfaction::granted(['mcp_write'], $sentinel));
    $this->assertFalse(McpScopeSatisfaction::granted([], $sentinel));
  }

  /**
   * An empty required name is unrestricted; grantable() drops the sentinel.
   *
   * @covers ::granted
   * @covers ::grantable
   */
  public function testEmptyRequiredIsUnrestrictedAndGrantableDropsSentinel(): void {
    $this->assertTrue(McpScopeSatisfaction::granted(['mcp_read'], ''));
    $this->assertSame(
      ['mcp_read'],
      McpScopeSatisfaction::grantable([
        McpScopeSatisfaction::UNTABLED_FAMILY_SCOPE_DENIAL,
        'mcp_read',
      ]),
    );
    $this->assertSame(
      [],
      McpScopeSatisfaction::grantable([
        McpScopeSatisfaction::UNTABLED_FAMILY_SCOPE_DENIAL,
      ]),
    );
  }

}
