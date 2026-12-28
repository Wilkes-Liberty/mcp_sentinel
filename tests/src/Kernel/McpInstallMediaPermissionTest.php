<?php

declare(strict_types=1);

namespace Drupal\Tests\mcp_sentinel\Kernel;

use ColinODell\PsrTestLogger\TestLogger;
use Drupal\Core\Logger\RfcLogLevel;
use Drupal\KernelTests\KernelTestBase;
use Drupal\user\Entity\Role;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;

/**
 * The install hook grants 'view media' only when Media defines it.
 *
 * @group mcp_sentinel
 *
 * @runTestsInSeparateProcesses
 */
#[Group('mcp_sentinel')]
#[RunTestsInSeparateProcesses]
final class McpInstallMediaPermissionTest extends KernelTestBase {

  /**
   * {@inheritdoc}
   */
  protected static $modules = [
    'system', 'user', 'field', 'filter', 'text', 'options',
    'file', 'image', 'node', 'tool', 'key',
    'serialization', 'jsonapi', 'consumers', 'simple_oauth', 'encrypt',
    'audit_chain', 'mcp_sentinel',
  ];

  /**
   * Without Media, the hook logs no invalid permission.
   */
  public function testInstallWithoutMedia(): void {
    $logger = $this->runInstallHook();

    $role = Role::load('mcp_api');
    $this->assertNotNull($role);
    $this->assertTrue($role->hasPermission('access mcp sentinel context'));
    $this->assertFalse($role->hasPermission('view media'));
    $this->assertSame([], $this->errors($logger));
  }

  /**
   * With Media, the role still receives the permission.
   */
  public function testInstallWithMedia(): void {
    $this->enableModules(['media']);
    $logger = $this->runInstallHook();

    $this->assertTrue(Role::load('mcp_api')?->hasPermission('view media'));
    $this->assertSame([], $this->errors($logger));
  }

  /**
   * Returns the logged errors. Drupal passes RFC 5424 integers as levels.
   *
   * @return string[]
   *   The untranslated messages.
   */
  private function errors(TestLogger $logger): array {
    $errors = array_filter(
      $logger->records,
      static fn (array $record): bool => $record['level'] <= RfcLogLevel::ERROR,
    );
    return array_values(array_map(
      static fn (array $record): string => (string) $record['message'],
      $errors,
    ));
  }

  /**
   * Runs the install hook with a recording logger.
   */
  private function runInstallHook(): TestLogger {
    $this->installEntitySchema('user');
    $logger = new TestLogger();
    $this->container->get('logger.factory')->addLogger($logger);
    $this->container->get('module_handler')->loadInclude('mcp_sentinel', 'install');
    mcp_sentinel_install();
    return $logger;
  }

}
