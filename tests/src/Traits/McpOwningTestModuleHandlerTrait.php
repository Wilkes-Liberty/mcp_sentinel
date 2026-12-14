<?php

declare(strict_types=1);

namespace Drupal\Tests\mcp_sentinel\Traits;

use Drupal\Core\Extension\Extension;
use Drupal\Core\Extension\ModuleHandlerInterface;
use Drupal\mcp_sentinel_test\Service\McpTestPrincipalAuthExtension;
use Drupal\mcp_sentinel_test\Spoof\NsSpoofPrincipalAuthExtension;

/**
 * Shared unit-test stubs for the mcp_sentinel_test principal-auth fixture.
 *
 * Ownership is the test-module path, not a namespace prefix. Tests that
 * admit the hook must report mcp_sentinel_test at its real info.yml path.
 * Tests that refuse a same-namespace spoof load that class from a
 * foreign directory without enabling the spoof module.
 *
 * Hosts must be PHPUnit TestCase subclasses so createMock() is available.
 */
trait McpOwningTestModuleHandlerTrait {

  /**
   * Handler stub that reports mcp_sentinel_test at its real path.
   *
   * The moduleExists(), getModule(), and getModuleList() stubs all name the
   * live fixture module. A handler that lies about the path would admit a
   * foreign class under the test-module namespace.
   *
   * @return \Drupal\Core\Extension\ModuleHandlerInterface
   *   Mock handler whose mcp_sentinel_test pathname is the shipped fixture.
   */
  protected function owningTestModuleHandler(): ModuleHandlerInterface {
    $file = (new \ReflectionClass(McpTestPrincipalAuthExtension::class))
      ->getFileName() ?: '';
    $info = dirname($file, 3) . '/mcp_sentinel_test.info.yml';
    $module = $this->extensionAt($info);
    $handler = $this->createMock(ModuleHandlerInterface::class);
    $handler->method('moduleExists')->willReturnCallback(
      static fn (string $name): bool => $name === 'mcp_sentinel_test',
    );
    $handler->method('getModule')->willReturn($module);
    $handler->method('getModuleList')->willReturn([
      'mcp_sentinel_test' => $module,
    ]);
    return $handler;
  }

  /**
   * Extension whose pathname is $info.
   *
   * Factory tests that need a live module map (not only mcp_sentinel_test)
   * pass that module's info.yml path.
   *
   * @param string $info
   *   Absolute path to an *.info.yml file.
   *
   * @return \Drupal\Core\Extension\Extension
   *   Mock extension whose pathname and path match $info.
   */
  protected function extensionAt(string $info): Extension {
    $module = $this->createMock(Extension::class);
    $module->method('getPathname')->willReturn($info);
    $module->method('getPath')->willReturn(dirname($info));
    return $module;
  }

  /**
   * Loads the foreign-path spoof (not a Drupal\mcp_sentinel_test\ file).
   *
   * Unit tests do not enable mcp_sentinel_ns_spoof, so Composer does
   * not autoload this class. Ownership checks require_once it so a
   * Drupal\mcp_sentinel_test\ type from a foreign path can be refused.
   */
  protected function loadNsSpoofClass(): void {
    if (class_exists(NsSpoofPrincipalAuthExtension::class, FALSE)) {
      return;
    }
    require_once dirname(__DIR__, 2)
      . '/modules/mcp_sentinel_ns_spoof/src/NsSpoofPrincipalAuthExtension.php';
  }

}
