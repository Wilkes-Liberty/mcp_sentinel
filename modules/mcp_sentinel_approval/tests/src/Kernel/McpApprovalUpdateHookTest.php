<?php

declare(strict_types=1);

namespace Drupal\Tests\mcp_sentinel_approval\Kernel;

use Drupal\KernelTests\KernelTestBase;
use Drupal\Tests\mcp_sentinel\Traits\McpAuditSchemaTestTrait;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;

/**
 * Kernel tests for mcp_sentinel_approval update hooks 10001–10004.
 *
 * Direct invocation, same approach as McpUpdateHookChainTest: each hook runs
 * on a simulated pre-upgrade schema. Production hooks are not changed here.
 */
#[Group('mcp_sentinel')]
#[Group('mcp_sentinel_approval')]
#[RunTestsInSeparateProcesses]
final class McpApprovalUpdateHookTest extends KernelTestBase {

  use McpAuditSchemaTestTrait;

  /**
   * {@inheritdoc}
   */
  protected static $modules = [
    'system',
    'user',
    'field',
    'serialization',
    'file',
    'image',
    'options',
    'consumers',
    'simple_oauth',
    'encrypt',
    'key',
    'tool',
    'audit_chain',
    'mcp_sentinel',
    'mcp_sentinel_approval',
  ];

  /**
   * {@inheritdoc}
   */
  protected function setUp(): void {
    parent::setUp();
    $this->installEntitySchema('user');
    $this->installEntitySchema('mcp_approval_request');
    $this->installEntitySchema('mcp_admin_grant');
    $this->installAuditChainSchema();
    $this->installSchema('mcp_sentinel', ['mcp_sentinel_content_locks']);
    $this->installSchema('mcp_sentinel_approval', ['mcp_sentinel_manifest_used']);
    $this->installConfig(['mcp_sentinel', 'mcp_sentinel_approval']);

    require_once \Drupal::root() . '/' . \Drupal::service('extension.list.module')
      ->getPath('mcp_sentinel_approval') . '/mcp_sentinel_approval.install';
  }

  /**
   * Update 10001 installs the break-glass grant entity type.
   */
  public function testUpdate10001InstallsGrantEntityType(): void {
    $manager = $this->container->get('entity.definition_update_manager');
    $type = $manager->getEntityType('mcp_admin_grant');
    $this->assertNotNull($type, 'Guard: setUp must install mcp_admin_grant.');
    // Last-installed state is the current entity type. Uninstall it so the
    // hook's install path runs the way a site that predates break-glass did.
    $manager->uninstallEntityType($type);
    $this->assertNull($manager->getEntityType('mcp_admin_grant'));

    $message = mcp_sentinel_approval_update_10001();
    $this->assertStringContainsString('mcp_admin_grant', $message);
    $this->assertNotNull($manager->getEntityType('mcp_admin_grant'));

    $again = mcp_sentinel_approval_update_10001();
    $this->assertStringContainsString('already installed', $again);
  }

  /**
   * Update 10002 adds the sealed action-manifest field.
   */
  public function testUpdate10002InstallsRequestManifestField(): void {
    $manager = $this->container->get('entity.definition_update_manager');
    $definition = $manager->getFieldStorageDefinition('manifest', 'mcp_approval_request');
    $this->assertNotNull($definition, 'Guard: current schema includes manifest.');
    $manager->uninstallFieldStorageDefinition($definition);
    $this->assertNull(
      $manager->getFieldStorageDefinition('manifest', 'mcp_approval_request'),
    );

    $message = mcp_sentinel_approval_update_10002();
    $this->assertStringContainsString('sealed action-manifest', $message);
    $this->assertNotNull(
      $manager->getFieldStorageDefinition('manifest', 'mcp_approval_request'),
    );

    $again = mcp_sentinel_approval_update_10002();
    $this->assertStringContainsString('already installed', $again);
  }

  /**
   * Update 10003 creates the consumed-manifest idempotency table.
   */
  public function testUpdate10003CreatesIdempotencyTable(): void {
    $schema = $this->container->get('database')->schema();
    $this->assertTrue($schema->tableExists('mcp_sentinel_manifest_used'));
    $schema->dropTable('mcp_sentinel_manifest_used');
    $this->assertFalse($schema->tableExists('mcp_sentinel_manifest_used'));

    $message = mcp_sentinel_approval_update_10003();
    $this->assertStringContainsString('idempotency table', $message);
    $this->assertTrue($schema->tableExists('mcp_sentinel_manifest_used'));
    $this->assertTrue($schema->fieldExists('mcp_sentinel_manifest_used', 'idempotency_key'));
    $this->assertTrue($schema->fieldExists('mcp_sentinel_manifest_used', 'request_id'));
    $this->assertTrue($schema->fieldExists('mcp_sentinel_manifest_used', 'used'));

    $again = mcp_sentinel_approval_update_10003();
    $this->assertStringContainsString('already installed', $again);
  }

  /**
   * Update 10004 adds the sealed grant-manifest field.
   */
  public function testUpdate10004InstallsGrantManifestField(): void {
    $manager = $this->container->get('entity.definition_update_manager');
    $definition = $manager->getFieldStorageDefinition('manifest', 'mcp_admin_grant');
    $this->assertNotNull($definition, 'Guard: current schema includes grant manifest.');
    $manager->uninstallFieldStorageDefinition($definition);
    $this->assertNull(
      $manager->getFieldStorageDefinition('manifest', 'mcp_admin_grant'),
    );

    $message = mcp_sentinel_approval_update_10004();
    $this->assertStringContainsString('sealed grant-manifest', $message);
    $this->assertNotNull(
      $manager->getFieldStorageDefinition('manifest', 'mcp_admin_grant'),
    );

    $again = mcp_sentinel_approval_update_10004();
    $this->assertStringContainsString('already installed', $again);
  }

}
