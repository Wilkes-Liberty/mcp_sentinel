<?php

declare(strict_types=1);

namespace Drupal\Tests\mcp_sentinel\Unit;

use Drupal\mcp_sentinel\Draft\McpDraftFieldLocks;
use Drupal\Tests\UnitTestCase;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Group;

/**
 * Pins the shared draft lock lists so component and nested denies cannot drift.
 *
 * Value equality against the class constants is a tautology PHPStan already
 * proves. These tests read the callers so a copied private list fails.
 */
#[CoversClass(McpDraftFieldLocks::class)]
#[Group('mcp_sentinel')]
final class McpDraftFieldLocksTest extends UnitTestCase {

  /**
   * Component saves refuse bookkeeping through the shared component list.
   */
  public function testDraftResourceUsesTheSharedComponentLocks(): void {
    $source = $this->readModuleFile('src/Controller/McpDraftResource.php');
    $this->assertStringContainsString('McpDraftFieldLocks::COMPONENT', $source);
    $this->assertDoesNotMatchRegularExpression(
      '/private const COMPONENT_LOCKED_FIELDS\s*=\s*\[/',
      $source,
    );
  }

  /**
   * Nested replacement extends that list instead of repeating the names.
   */
  public function testNestedReplacementUsesTheSharedNestedLocks(): void {
    $source = $this->readModuleFile('src/Draft/McpNestedReplacement.php');
    $this->assertStringContainsString('McpDraftFieldLocks::NESTED', $source);
    $this->assertDoesNotMatchRegularExpression(
      '/private const LOCKED_FIELDS\s*=\s*\[/',
      $source,
    );
  }

  /**
   * Nested locks are the component list plus identity and moderation keys.
   */
  public function testNestedLocksAreComposedFromTheComponentList(): void {
    $source = $this->readModuleFile('src/Draft/McpDraftFieldLocks.php');
    $this->assertStringContainsString('...self::COMPONENT', $source);
    $this->assertStringContainsString('...self::NESTED_EXTRA', $source);
    foreach ([
      'changed',
      'vid',
      'nid',
      'mid',
      'id',
      'revision_id',
      'uuid',
      'type',
      'uid',
      'revision_uid',
      'moderation_state',
    ] as $name) {
      $this->assertStringContainsString("'" . $name . "'", $source, $name);
    }
  }

  /**
   * Reads one module file or fails the test.
   *
   * @param string $relative
   *   Path from the module root.
   *
   * @return string
   *   File contents.
   */
  private function readModuleFile(string $relative): string {
    $path = dirname(__DIR__, 3) . '/' . $relative;
    $source = file_get_contents($path);
    if (!is_string($source)) {
      $this->fail($relative . ' is not readable.');
    }
    return $source;
  }

}
