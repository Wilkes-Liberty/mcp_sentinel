<?php

declare(strict_types=1);

namespace Drupal\Tests\mcp_sentinel\Kernel;

use Drupal\Core\Utility\UpdateException;
use Drupal\KernelTests\KernelTestBase;
use Drupal\mcp_sentinel\Entity\McpPolicyProfile;
use Drupal\mcp_sentinel\Service\McpKillSwitch;
use Drupal\mcp_sentinel\Service\McpOperatorBindingUidSchema;
use Drupal\mcp_sentinel\Value\McpOperatorIdentity;
use Drupal\Tests\mcp_sentinel\Traits\McpAuditSchemaTestTrait;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;

/**
 * Kernel tests for the update hooks still in the install file.
 *
 * Hooks 10001 through 10028 are removed. A site below schema 10028
 * must update to 2.34.1 or 3.0.0 first. These tests call each remaining
 * hook on a fresh install, including a second call, and check that the
 * audit chain still verifies.
 *
 * @group mcp_sentinel
 *
 * @runTestsInSeparateProcesses
 */
#[Group('mcp_sentinel')]
#[RunTestsInSeparateProcesses]
final class McpUpdateHookChainTest extends KernelTestBase {

  use McpAuditSchemaTestTrait;

  /**
   * Excludes mcp_sentinel.settings from schema checks.
   *
   * Remaining hooks still write keys the active schema no longer
   * defines, so the checker would fail the fixture before the hook runs.
   *
   * A method, not the $configSchemaCheckerExclusions property: Drupal 12
   * types that property and Drupal 11 does not, so no redeclaration loads on
   * both.
   *
   * @return string[]
   *   Config names excluded from schema checking.
   */
  protected function getConfigSchemaExclusions(): array {
    return [...parent::getConfigSchemaExclusions(), 'mcp_sentinel.settings'];
  }

  /**
   * {@inheritdoc}
   */
  protected static $modules = [
    'system',
    'user',
    'field',
    'filter',
    'text',
    'file',
    'node',
    'serialization',
    'jsonapi',
    'tool',
    'key',
    'image',
    'options',
    'path_alias',
    'consumers',
    'simple_oauth',
    'encrypt',
    'audit_chain',
    'mcp_sentinel',
    'mcp_sentinel_kill_hook_probe',
  ];

  /**
   * {@inheritdoc}
   */
  protected function setUp(): void {
    parent::setUp();
    $this->installAuditChainSchema();
    $this->installSchema('mcp_sentinel', [
      'mcp_sentinel_content_locks',
      'mcp_sentinel_webhook_delivery',
    ]);
    $this->installEntitySchema('user');
    $this->installEntitySchema('node');
    // hook_install() renders a settings-page link via Url::fromRoute(),
    // which resolves path aliases. Install that schema so the lookup
    // has its table when tests invoke the hook directly.
    $this->installEntitySchema('path_alias');
    $this->installConfig(['mcp_sentinel']);

    // Load the .install file so all update hook functions are available.
    // Resolve the module path dynamically — the module is not always at
    // modules/contrib/ (e.g. on Drupal.org CI it lives at the project root).
    require_once \Drupal::root() . '/' . \Drupal::service('extension.list.module')
      ->getPath('mcp_sentinel') . '/mcp_sentinel.install';
  }

  /**
   * Hooks that remain after the 10028 floor apply without throwing.
   *
   * A fresh install is already at the current schema, so each hook
   * takes its idempotent path. The shipped profile defaults and the
   * audit chain are checked after that pass.
   */
  public function testRemainingUpdateChainAppliesWithoutException(): void {
    $this->assertSame(10028, mcp_sentinel_update_last_removed());
    foreach ([
      'mcp_sentinel_update_10029',
      'mcp_sentinel_update_10030',
      'mcp_sentinel_update_10031',
      'mcp_sentinel_update_10032',
      'mcp_sentinel_update_10033',
      'mcp_sentinel_update_10034',
      'mcp_sentinel_update_10036',
      'mcp_sentinel_update_10037',
      'mcp_sentinel_update_10038',
      'mcp_sentinel_update_10039',
      'mcp_sentinel_update_10040',
      'mcp_sentinel_update_10041',
    ] as $hook) {
      $hook();
    }

    $schema = $this->container->get('database')->schema();
    $this->assertTrue($schema->tableExists('mcp_sentinel_webhook_delivery'));
    $this->assertTrue($schema->tableExists('mcp_sentinel_tenant_resource'));

    // The default profile must exist with expected fields.
    \Drupal::entityTypeManager()
      ->getStorage('mcp_policy_profile')
      ->resetCache();
    $profile = McpPolicyProfile::load('default');
    $this->assertNotNull($profile,
      'Full update chain: the default profile must exist.');
    $this->assertIsArray($profile->getAllowedIps(),
      'Full update chain: allowed_ips must be an array on the default profile.');
    $this->container->get('config.factory')->reset();
    $default = $this->config('mcp_sentinel.mcp_policy_profile.default');
    $this->assertFalse($default->get('allow_config_read'),
      'Full update chain: allow_config_read must default off.');
    $this->assertFalse($default->get('allow_config_write'),
      'Full update chain: allow_config_write must default off.');
    $this->assertSame([], $default->get('denied_config_types'),
      'Full update chain: denied_config_types must default empty.');
    $this->assertTrue($default->get('deny_publish'),
      'Full update chain: deny_publish must default on.');
    $this->assertTrue($default->get('deny_external_redirects'),
      'Full update chain: deny_external_redirects must default on.');
    $this->assertFalse($default->get('allow_raw_sql'),
      'Full update chain: allow_raw_sql must default off.');
    $this->assertSame(
      McpPolicyProfile::DEFAULT_FORBIDDEN_ROLE_PERMISSIONS,
      $default->get('forbidden_role_permissions'),
      'Full update chain: forbidden_role_permissions must be the shipped list.',
    );
    $this->assertSame([], $default->get('evidence_required_actions'),
      'Full update chain: evidence_required_actions must default empty.');

    // 4. Write audit entries and verify the chain is intact.
    $logger = $this->container->get('mcp_sentinel.audit_logger');
    $logger->log('entity_save', [
      'entity_type' => 'node',
      'id' => '100',
      'label' => 'Post-update node',
    ]);
    $logger->log('entity_save', [
      'entity_type' => 'node',
      'id' => '101',
      'label' => 'Post-update node 2',
    ]);

    $verify = $logger->verifyChain();
    $this->assertTrue($verify['ok'],
      'Full update chain: audit hash chain must be intact after applying all hooks.');
  }

  /**
   * Update 10029 creates the tenant ownership table and is idempotent.
   */
  public function testUpdate10029CreatesTenantResourceTable(): void {
    $schema = $this->container->get('database')->schema();
    if ($schema->tableExists('mcp_sentinel_tenant_resource')) {
      $schema->dropTable('mcp_sentinel_tenant_resource');
    }
    $this->assertFalse($schema->tableExists('mcp_sentinel_tenant_resource'));

    $message = mcp_sentinel_update_10029();
    $this->assertStringContainsString(
      'Created mcp_sentinel_tenant_resource',
      $message,
    );
    $this->assertTrue($schema->tableExists('mcp_sentinel_tenant_resource'));

    $again = mcp_sentinel_update_10029();
    $this->assertStringContainsString('already exists', $again);
  }

  /**
   * Update 10030 creates the kill-block table and seeds TTL defaults.
   */
  public function testUpdate10030CreatesKillBlockTable(): void {
    $schema = $this->container->get('database')->schema();
    if ($schema->tableExists('mcp_sentinel_kill_block')) {
      $schema->dropTable('mcp_sentinel_kill_block');
    }
    $this->config('mcp_sentinel.settings')
      ->clear('kill_switch_default_ttl')
      ->clear('kill_switch_max_ttl')
      ->clear('kill_switch_confirm_window')
      ->save();
    $this->assertFalse($schema->tableExists('mcp_sentinel_kill_block'));

    $message = mcp_sentinel_update_10030();
    $this->assertStringContainsString('Created mcp_sentinel_kill_block', $message);
    $this->assertTrue($schema->tableExists('mcp_sentinel_kill_block'));
    $this->container->get('config.factory')->reset('mcp_sentinel.settings');
    $this->assertSame(86400, $this->config('mcp_sentinel.settings')->get('kill_switch_default_ttl'));
    $this->assertSame(604800, $this->config('mcp_sentinel.settings')->get('kill_switch_max_ttl'));
    $this->assertSame(900, $this->config('mcp_sentinel.settings')->get('kill_switch_confirm_window'));

    $again = mcp_sentinel_update_10030();
    $this->assertStringContainsString('already exists', $again);
  }

  /**
   * Update 10031 creates the operator-binding table and is idempotent.
   */
  public function testUpdate10031CreatesOperatorBindingTable(): void {
    $schema = $this->container->get('database')->schema();
    if ($schema->tableExists('mcp_sentinel_operator_binding')) {
      $schema->dropTable('mcp_sentinel_operator_binding');
    }
    $this->assertFalse($schema->tableExists('mcp_sentinel_operator_binding'));

    $message = mcp_sentinel_update_10031();
    $this->assertStringContainsString(
      'Created mcp_sentinel_operator_binding',
      $message,
    );
    $this->assertTrue($schema->tableExists('mcp_sentinel_operator_binding'));

    $again = mcp_sentinel_update_10031();
    $this->assertStringContainsString('already exists', $again);
  }

  /**
   * Update 10032 adds unbind columns and deletes dead Paladin keys.
   */
  public function testUpdate10032AddsUnbindColumns(): void {
    $schema = $this->container->get('database')->schema();
    $this->assertTrue($schema->tableExists('mcp_sentinel_operator_binding'));
    if ($schema->indexExists('mcp_sentinel_operator_binding', 'unbind_batch_id')) {
      $schema->dropIndex('mcp_sentinel_operator_binding', 'unbind_batch_id');
    }
    foreach ([
      'unbind_batch_id',
      'unbind_requested_by',
      'unbind_requested_at',
      'unbind_confirm_until',
    ] as $field) {
      if ($schema->fieldExists('mcp_sentinel_operator_binding', $field)) {
        $schema->dropField('mcp_sentinel_operator_binding', $field);
      }
    }
    $this->assertFalse($schema->fieldExists('mcp_sentinel_operator_binding', 'unbind_batch_id'));
    $this->config('mcp_sentinel.settings')
      ->set('paladin_introspection_url', 'https://stale.example/introspect')
      ->set('paladin_introspection_client_id', 'stale-client')
      ->set('paladin_introspection_client_secret_key', 'stale-secret-key')
      ->save();

    $message = mcp_sentinel_update_10032();
    $this->assertStringContainsString('unbind_batch_id', $message);
    $this->assertStringContainsString('paladin_introspection_url', $message);
    $this->assertTrue($schema->fieldExists('mcp_sentinel_operator_binding', 'unbind_batch_id'));
    $this->assertTrue($schema->fieldExists('mcp_sentinel_operator_binding', 'unbind_requested_by'));
    $this->container->get('config.factory')->reset('mcp_sentinel.settings');
    $this->assertNull($this->config('mcp_sentinel.settings')->get('paladin_introspection_url'));
    $this->assertNull($this->config('mcp_sentinel.settings')->get('paladin_introspection_client_id'));
    $this->assertNull($this->config('mcp_sentinel.settings')->get('paladin_introspection_client_secret_key'));

    $again = mcp_sentinel_update_10032();
    $this->assertStringContainsString('already present', $again);
  }

  /**
   * Update 10033 deletes paladin_introspection_* keys an earlier 10032 wrote.
   */
  public function testUpdate10033DeletesDeadPaladinIntrospectionConfig(): void {
    $this->config('mcp_sentinel.settings')
      ->set('paladin_introspection_url', 'https://stale.example/introspect')
      ->set('paladin_introspection_client_id', 'stale-client')
      ->set('paladin_introspection_client_secret_key', 'stale-secret-key')
      ->save();

    $message = mcp_sentinel_update_10033();
    $this->assertStringContainsString('paladin_introspection_url', $message);
    $this->container->get('config.factory')->reset('mcp_sentinel.settings');
    $this->assertNull($this->config('mcp_sentinel.settings')->get('paladin_introspection_url'));
    $this->assertNull($this->config('mcp_sentinel.settings')->get('paladin_introspection_client_id'));
    $this->assertNull($this->config('mcp_sentinel.settings')->get('paladin_introspection_client_secret_key'));

    $again = mcp_sentinel_update_10033();
    $this->assertStringContainsString('already absent', $again);
  }

  /**
   * Update 10034 adds the operator-binding uid column and is idempotent.
   */
  public function testUpdate10034AddsOperatorBindingUid(): void {
    $schema = $this->container->get('database')->schema();
    $this->assertTrue($schema->tableExists('mcp_sentinel_operator_binding'));
    if ($schema->indexExists('mcp_sentinel_operator_binding', 'uid')) {
      $schema->dropIndex('mcp_sentinel_operator_binding', 'uid');
    }
    if ($schema->fieldExists('mcp_sentinel_operator_binding', 'uid')) {
      $schema->dropField('mcp_sentinel_operator_binding', 'uid');
    }
    $this->assertFalse($schema->fieldExists('mcp_sentinel_operator_binding', 'uid'));

    $message = mcp_sentinel_update_10034();
    $this->assertStringContainsString('uid', $message);
    $this->assertTrue($schema->fieldExists('mcp_sentinel_operator_binding', 'uid'));
    $this->assertTrue($schema->indexExists('mcp_sentinel_operator_binding', 'uid'));

    $again = mcp_sentinel_update_10034();
    $this->assertStringContainsString('already present', $again);
    $this->assertFalse((new McpOperatorBindingUidSchema($this->container->get('database')))->exists());
  }

  /**
   * Update 10036 adds hold-queue columns and the escalation stamp.
   */
  public function testUpdate10036AddsHoldAndEscalationColumns(): void {
    $schema = $this->container->get('database')->schema();
    $delivery = 'mcp_sentinel_webhook_delivery';
    $this->assertTrue($schema->tableExists($delivery));
    foreach (['principal_key', 'human_key', 'tenant', 'released'] as $field) {
      if ($schema->indexExists($delivery, $field)) {
        $schema->dropIndex($delivery, $field);
      }
      if ($schema->fieldExists($delivery, $field)) {
        $schema->dropField($delivery, $field);
      }
    }
    $kill = 'mcp_sentinel_kill_block';
    if ($schema->fieldExists($kill, 'escalated_at')) {
      $schema->dropField($kill, 'escalated_at');
    }
    $this->assertFalse($schema->fieldExists($delivery, 'principal_key'));
    $this->assertFalse($schema->fieldExists($kill, 'escalated_at'));

    $id = (int) $this->container->get('database')
      ->insert($delivery)
      ->fields([
        'endpoint_id' => 'ep1',
        'event_name' => 'mcp.entity.presave',
        'payload_hash' => hash('sha256', '{}'),
        'payload' => '{}',
        'status' => 'pending',
        'attempts' => 0,
        'created' => 1,
      ])->execute();
    $this->container->get('database')->insert($kill)
      ->fields([
        'selector_hash' => hash('sha256', 'upgrade-hold'),
        'selector_type' => 'tenant',
        'selector_key' => 'upgrade',
        'status' => 'kill_pending',
        'batch_id' => 'upgrade-batch',
        'block_until' => 2147483647,
        'ttl' => 86400,
        'reason' => 'upgrade',
        'requested_by' => 'paladin:upgrade',
        'requested_at' => 1,
        'changed' => 1,
      ])->execute();

    $message = mcp_sentinel_update_10036();
    $this->assertStringContainsString('principal_key', $message);
    $this->assertStringContainsString('released', $message);
    $this->assertStringContainsString('escalated_at', $message);
    $this->assertStringContainsString('Drain or review the webhook queue before updb', $message);
    $this->assertTrue($schema->fieldExists($delivery, 'principal_key'));
    $this->assertTrue($schema->fieldExists($delivery, 'human_key'));
    $this->assertTrue($schema->fieldExists($delivery, 'tenant'));
    $this->assertTrue($schema->fieldExists($delivery, 'released'));
    $this->assertTrue($schema->fieldExists($kill, 'escalated_at'));
    $held = $this->container->get('database')
      ->select($delivery, 'd')
      ->fields('d', ['status'])
      ->condition('id', $id)
      ->execute()
      ->fetchField();
    $this->assertSame('held', $held);
    $this->assertStringContainsString('Held ', $message);

    $again = mcp_sentinel_update_10036();
    $this->assertStringContainsString('already present', $again);
    $this->assertStringContainsString('Drain or review the webhook queue before updb', $again);
  }

  /**
   * Update 10036 then 10037 then 10038 from a real pre-10036 schema.
   */
  public function testUpdate10036Then10037RunsInOrder(): void {
    $connection = $this->container->get('database');
    $this->dropPre10036Columns();
    $this->container->get('keyvalue')->get('system.schema')->set('mcp_sentinel', 10035);
    $this->assertSame(10035, (int) $this->container->get('keyvalue')->get('system.schema')->get('mcp_sentinel'));
    $this->assertFalse($this->container->get('database')->schema()
      ->fieldExists('mcp_sentinel_kill_block', 'escalated_at'));
    (new McpOperatorBindingUidSchema($connection))->drop();

    $connection->insert('mcp_sentinel_operator_binding')
      ->fields([
        'identity_hash' => hash('sha256', "paladin\0order-a"),
        'identity_kind' => McpOperatorIdentity::KIND_PALADIN,
        'identity_id' => 'https://idp.example/realms/agents|order-a',
        'operator_id' => '00000000-0000-4000-8000-000000000061',
        'uid' => 9,
        'unbind_batch_id' => '',
        'unbind_requested_by' => '',
        'unbind_requested_at' => 0,
        'unbind_confirm_until' => 0,
      ])
      ->execute();
    $connection->insert('mcp_sentinel_kill_block')
      ->fields([
        'selector_hash' => hash('sha256', 'human_key:order-pending'),
        'selector_type' => 'human_key',
        'selector_key' => 'https://idp.example/realms/agents|order-pending',
        'status' => 'kill_pending',
        'batch_id' => '00000000-0000-4000-8000-000000000062',
        'requested_by' => 'drush:' . str_repeat('b', 64),
        'requested_at' => 1,
        'confirm_until' => 999999999,
        'block_until' => 2147483647,
        'ttl' => 86400,
        'reason' => 'upgrade',
        'changed' => 1,
      ])
      ->execute();

    $from10036 = mcp_sentinel_update_10036();
    $this->assertStringContainsString('escalated_at', $from10036);
    $this->assertTrue($this->container->get('database')->schema()
      ->fieldExists('mcp_sentinel_kill_block', 'escalated_at'));

    $from10037 = mcp_sentinel_update_10037();
    $this->assertStringContainsString('Reset 1 operator binding uid(s)', $from10037);
    $uid = $connection->select('mcp_sentinel_operator_binding', 'b')
      ->fields('b', ['uid'])
      ->condition('identity_id', 'https://idp.example/realms/agents|order-a')
      ->execute()
      ->fetchField();
    $this->assertSame('0', (string) $uid);
    $kept = $connection->select('mcp_sentinel_kill_block', 'k')
      ->fields('k', ['status'])
      ->condition('batch_id', '00000000-0000-4000-8000-000000000062')
      ->execute()
      ->fetchField();
    $this->assertSame('kill_pending', $kept);
    $this->assertTrue((new McpOperatorBindingUidSchema($connection))->exists());

    $from10038 = mcp_sentinel_update_10038();
    $this->assertStringContainsString('pre-upgrade max delivery id', $from10038);
    $this->assertNotNull($this->container->get('state')->get(
      \MCP_SENTINEL_WEBHOOK_PRE_UPGRADE_MAX_ID,
    ));
  }

  /**
   * Update 10037 resets unproven uids, clears Drush rows, and keeps freezes.
   */
  public function testUpdate10037ResetsUidsAndKeepsFreezes(): void {
    $schema = $this->container->get('database')->schema();
    $connection = $this->container->get('database');
    $this->assertTrue($schema->tableExists('mcp_sentinel_operator_binding'));
    if (!$schema->fieldExists('mcp_sentinel_operator_binding', 'uid')) {
      mcp_sentinel_update_10034();
    }
    (new McpOperatorBindingUidSchema($connection))->drop();

    $connection->insert('mcp_sentinel_operator_binding')
      ->fields([
        'identity_hash' => hash('sha256', "paladin\0dup-a"),
        'identity_kind' => McpOperatorIdentity::KIND_PALADIN,
        'identity_id' => 'https://idp.example/realms/agents|dup-a',
        'operator_id' => '00000000-0000-4000-8000-000000000041',
        'uid' => 7,
        'unbind_batch_id' => '',
        'unbind_requested_by' => '',
        'unbind_requested_at' => 0,
        'unbind_confirm_until' => 0,
      ])
      ->execute();
    $connection->insert('mcp_sentinel_operator_binding')
      ->fields([
        'identity_hash' => hash('sha256', "paladin\0dup-b"),
        'identity_kind' => McpOperatorIdentity::KIND_PALADIN,
        'identity_id' => 'https://idp.example/realms/agents|dup-b',
        'operator_id' => '00000000-0000-4000-8000-000000000042',
        'uid' => 7,
        'unbind_batch_id' => '',
        'unbind_requested_by' => '',
        'unbind_requested_at' => 0,
        'unbind_confirm_until' => 0,
      ])
      ->execute();
    $connection->insert('mcp_sentinel_operator_binding')
      ->fields([
        'identity_hash' => hash('sha256', "paladin\0hole"),
        'identity_kind' => McpOperatorIdentity::KIND_PALADIN,
        'identity_id' => 'https://idp.example/realms/agents|hole',
        'operator_id' => '00000000-0000-4000-8000-000000000043',
        'uid' => 11,
        'unbind_batch_id' => '',
        'unbind_requested_by' => '',
        'unbind_requested_at' => 0,
        'unbind_confirm_until' => 0,
      ])
      ->execute();
    $connection->insert('mcp_sentinel_operator_binding')
      ->fields([
        'identity_hash' => hash('sha256', "drush\0legacy"),
        'identity_kind' => McpOperatorIdentity::KIND_DRUSH,
        'identity_id' => str_repeat('a', 64),
        'operator_id' => '00000000-0000-4000-8000-000000000044',
        'uid' => 3,
        'unbind_batch_id' => '',
        'unbind_requested_by' => '',
        'unbind_requested_at' => 0,
        'unbind_confirm_until' => 0,
      ])
      ->execute();
    $connection->insert('mcp_sentinel_kill_block')
      ->fields([
        'selector_hash' => hash('sha256', 'human_key:drush-pending'),
        'selector_type' => 'human_key',
        'selector_key' => 'https://idp.example/realms/agents|drush-pending',
        'status' => 'kill_pending',
        'batch_id' => '00000000-0000-4000-8000-000000000045',
        'requested_by' => 'drush:' . str_repeat('a', 64),
        'requested_at' => 1,
        'confirm_until' => 999999999,
        'block_until' => 2147483647,
        'ttl' => 86400,
        'reason' => 'upgrade',
        'changed' => 1,
      ])
      ->execute();
    $connection->insert('mcp_sentinel_kill_block')
      ->fields([
        'selector_hash' => hash('sha256', 'human_key:drush-unkill'),
        'selector_type' => 'human_key',
        'selector_key' => 'https://idp.example/realms/agents|drush-unkill',
        'status' => 'unkill_pending',
        'batch_id' => '00000000-0000-4000-8000-000000000046',
        'requested_by' => 'paladin:https://idp.example/realms/agents|other',
        'unkill_batch_id' => '00000000-0000-4000-8000-000000000047',
        'unkill_requested_by' => 'drush:' . str_repeat('a', 64),
        'unkill_confirm_until' => 999999999,
        'block_until' => 2147483647,
        'ttl' => 86400,
        'reason' => 'restore',
        'changed' => 1,
      ])
      ->execute();

    $GLOBALS['mcp_sentinel_kill_hook_probe'] = [];
    $message = mcp_sentinel_update_10037();
    $this->assertStringContainsString('Reset 3 operator binding uid(s)', $message);
    $this->assertStringContainsString('Drush', $message);
    $this->assertTrue((new McpOperatorBindingUidSchema($connection))->exists());

    $uids = $connection->select('mcp_sentinel_operator_binding', 'b')
      ->fields('b', ['uid'])
      ->condition('identity_kind', McpOperatorIdentity::KIND_PALADIN)
      ->execute()
      ->fetchCol();
    $this->assertSame(['0', '0', '0'], array_values(array_map('strval', $uids)));
    $remainingDrush = (int) $connection->select('mcp_sentinel_operator_binding', 'b')
      ->condition('identity_kind', McpOperatorIdentity::KIND_DRUSH)
      ->countQuery()
      ->execute()
      ->fetchField();
    $this->assertSame(0, $remainingDrush);
    $kept = $connection->select('mcp_sentinel_kill_block', 'k')
      ->fields('k', ['status'])
      ->condition('batch_id', '00000000-0000-4000-8000-000000000045')
      ->execute()
      ->fetchField();
    $this->assertSame('kill_pending', $kept);
    $this->assertSame([], $GLOBALS['mcp_sentinel_kill_hook_probe'] ?? []);
    $escalated = $connection->select('mcp_sentinel_kill_block', 'k')
      ->fields('k', ['escalated_at'])
      ->condition('batch_id', '00000000-0000-4000-8000-000000000045')
      ->execute()
      ->fetchField();
    $this->assertSame('0', (string) $escalated);
    $reverted = $connection->select('mcp_sentinel_kill_block', 'k')
      ->fields('k', ['status'])
      ->condition('selector_hash', hash('sha256', 'human_key:drush-unkill'))
      ->execute()
      ->fetchField();
    $this->assertSame('killed', $reverted);

    $resetCount = (int) $connection->select('audit_chain_log', 'l')
      ->condition('l.operation', 'operator_binding_uid_reset')
      ->countQuery()
      ->execute()
      ->fetchField();
    $this->assertSame(3, $resetCount);
    $clearedCount = (int) $connection->select('audit_chain_log', 'l')
      ->condition('l.operation', 'operator_binding_cleared')
      ->countQuery()
      ->execute()
      ->fetchField();
    $this->assertSame(1, $clearedCount);
    $keptCount = (int) $connection->select('audit_chain_log', 'l')
      ->condition('l.operation', 'operator_binding_upgrade_pending_kept')
      ->countQuery()
      ->execute()
      ->fetchField();
    $this->assertSame(1, $keptCount);
    $expireRows = $connection->select('audit_chain_log', 'l')
      ->fields('l', ['metadata'])
      ->condition('l.operation', McpKillSwitch::AUDIT_EXPIRE)
      ->execute()
      ->fetchCol();
    $this->assertCount(1, $expireRows);
    $expireMeta = $this->container->get('mcp_sentinel.audit_logger')
      ->decodeMetadata((string) $expireRows[0]);
    $this->assertSame('operator_binding_upgrade', $expireMeta['reason']);

    $again = mcp_sentinel_update_10037();
    $this->assertStringContainsString('already applied', $again);
    $keptAgain = (int) $connection->select('audit_chain_log', 'l')
      ->condition('l.operation', 'operator_binding_upgrade_pending_kept')
      ->countQuery()
      ->execute()
      ->fetchField();
    $this->assertSame(1, $keptAgain);
    $this->assertSame([], $GLOBALS['mcp_sentinel_kill_hook_probe'] ?? []);
  }

  /**
   * Schema spec for the upgrade-only released column.
   *
   * Update 10036 adds this column; 10038 drops it. hook_schema
   * no longer declares it.
   *
   * @return array<string, mixed>
   *   Schema API field specification.
   */
  private function releasedColumnSpec(): array {
    return [
      'type' => 'int',
      'unsigned' => TRUE,
      'not null' => TRUE,
      'default' => 0,
    ];
  }

  /**
   * Drops hold-queue and escalation columns so 10036 can run for real.
   */
  private function dropPre10036Columns(): void {
    $schema = $this->container->get('database')->schema();
    $delivery = 'mcp_sentinel_webhook_delivery';
    if ($schema->tableExists($delivery)) {
      foreach (['principal_key', 'human_key', 'tenant', 'released'] as $field) {
        if ($schema->indexExists($delivery, $field)) {
          $schema->dropIndex($delivery, $field);
        }
        if ($schema->fieldExists($delivery, $field)) {
          $schema->dropField($delivery, $field);
        }
      }
    }
    $kill = 'mcp_sentinel_kill_block';
    if ($schema->tableExists($kill) && $schema->fieldExists($kill, 'escalated_at')) {
      $schema->dropField($kill, 'escalated_at');
    }
  }

  /**
   * Update 10038 records the max id, drops released, and audits a keyless hold.
   */
  public function testUpdate10038RecordsMaxIdAndDropsReleased(): void {
    $schema = $this->container->get('database')->schema();
    $delivery = 'mcp_sentinel_webhook_delivery';
    $kill = 'mcp_sentinel_kill_block';
    $this->container->get('state')->delete(
      \MCP_SENTINEL_WEBHOOK_PRE_UPGRADE_MAX_ID,
    );
    if (!$schema->fieldExists($delivery, 'released')) {
      $schema->addField(
        $delivery,
        'released',
        $this->releasedColumnSpec(),
      );
    }
    $this->container->get('database')->delete($delivery)->execute();
    $this->container->get('database')->delete($kill)->execute();
    $id = (int) $this->container->get('database')
      ->insert($delivery)
      ->fields([
        'endpoint_id' => 'ep1',
        'event_name' => 'mcp.entity.presave',
        'payload_hash' => hash('sha256', '{}'),
        'payload' => '{}',
        'status' => 'pending',
        'attempts' => 0,
        'created' => 1,
        'principal_key' => '',
        'human_key' => '',
        'tenant' => '',
      ])->execute();
    $this->container->get('database')->insert($kill)
      ->fields([
        'selector_hash' => hash('sha256', 'upgrade-hold-38'),
        'selector_type' => 'tenant',
        'selector_key' => 'upgrade-38',
        'status' => 'kill_pending',
        'batch_id' => 'upgrade-batch-38',
        'block_until' => 2147483647,
        'ttl' => 86400,
        'reason' => 'upgrade',
        'requested_by' => 'paladin:upgrade',
        'requested_at' => 1,
        'changed' => 1,
      ])->execute();

    $beforeHolds = $this->countAuditOperation('agent_side_effect_hold');
    $message = mcp_sentinel_update_10038();
    $this->assertStringContainsString('Dropped unused', $message);
    $this->assertStringContainsString(
      'Recorded pre-upgrade max delivery id ' . $id,
      $message,
    );
    $this->assertStringContainsString(
      '0 keyless pending webhook row(s) remain',
      $message,
    );
    $this->assertFalse($schema->fieldExists($delivery, 'released'));
    $this->assertTrue($schema->indexExists($delivery, 'principal_key'));
    $this->assertTrue($schema->indexExists($delivery, 'human_key'));
    $held = $this->container->get('database')
      ->select($delivery, 'd')
      ->fields('d', ['status'])
      ->condition('id', $id)
      ->execute()
      ->fetchField();
    $this->assertSame('held', $held);
    $this->assertStringContainsString('Held ', $message);
    $this->assertSame(
      $id,
      (int) $this->container->get('state')->get(
        \MCP_SENTINEL_WEBHOOK_PRE_UPGRADE_MAX_ID,
      ),
    );
    $this->assertSame(
      $beforeHolds + 1,
      $this->countAuditOperation('agent_side_effect_hold'),
    );

    $again = mcp_sentinel_update_10038();
    $this->assertStringContainsString(
      'Pre-upgrade max delivery id already recorded.',
      $again,
    );
    $this->assertStringContainsString(
      '0 keyless pending webhook row(s) remain',
      $again,
    );
    $this->assertSame(
      $beforeHolds + 1,
      $this->countAuditOperation('agent_side_effect_hold'),
    );
  }

  /**
   * Update 10038 leaves keyless rows pending when no stop is active.
   */
  public function testUpdate10038LeavesKeylessPendingWhenNoStop(): void {
    $delivery = 'mcp_sentinel_webhook_delivery';
    $this->container->get('database')->delete('mcp_sentinel_kill_block')->execute();
    $id = (int) $this->container->get('database')
      ->insert($delivery)
      ->fields([
        'endpoint_id' => 'ep1',
        'event_name' => 'mcp.entity.presave',
        'payload_hash' => hash('sha256', '{}'),
        'payload' => '{}',
        'status' => 'pending',
        'attempts' => 0,
        'created' => 1,
        'principal_key' => '',
        'human_key' => '',
        'tenant' => '',
      ])->execute();

    $beforeHolds = $this->countAuditOperation('agent_side_effect_hold');
    $message = mcp_sentinel_update_10038();
    $this->assertStringContainsString(
      '1 keyless pending webhook row(s) remain',
      $message,
    );
    $this->assertStringContainsString(
      'Recorded pre-upgrade max delivery id',
      $message,
    );
    $status = $this->container->get('database')
      ->select($delivery, 'd')
      ->fields('d', ['status'])
      ->condition('id', $id)
      ->execute()
      ->fetchField();
    $this->assertSame('pending', $status);
    $this->assertSame(
      $beforeHolds,
      $this->countAuditOperation('agent_side_effect_hold'),
    );
    $this->assertSame(
      $id,
      (int) $this->container->get('state')->get(
        \MCP_SENTINEL_WEBHOOK_PRE_UPGRADE_MAX_ID,
      ),
    );
  }

  /**
   * Update 10038 fails closed when the audit logger is missing.
   *
   * Calls mcp_sentinel_update_10038() itself so a missing
   * logger is the hook body, not a test wrapper.
   */
  public function testUpdate10038FailsWithoutAuditLogger(): void {
    $delivery = 'mcp_sentinel_webhook_delivery';
    $kill = 'mcp_sentinel_kill_block';
    $this->container->get('database')->delete($delivery)->execute();
    $this->container->get('database')->delete($kill)->execute();
    $this->container->get('database')
      ->insert($delivery)
      ->fields([
        'endpoint_id' => 'ep1',
        'event_name' => 'mcp.entity.presave',
        'payload_hash' => hash('sha256', '{}'),
        'payload' => '{}',
        'status' => 'pending',
        'attempts' => 0,
        'created' => 1,
        'principal_key' => '',
        'human_key' => '',
        'tenant' => '',
      ])->execute();
    $this->container->get('database')->insert($kill)
      ->fields([
        'selector_hash' => hash('sha256', 'upgrade-hold-logger'),
        'selector_type' => 'tenant',
        'selector_key' => 'upgrade-logger',
        'status' => 'kill_pending',
        'batch_id' => 'upgrade-batch-logger',
        'block_until' => 2147483647,
        'ttl' => 86400,
        'reason' => 'upgrade',
        'requested_by' => 'paladin:upgrade',
        'requested_at' => 1,
        'changed' => 1,
      ])->execute();
    $id = (int) $this->container->get('database')
      ->select($delivery, 'd')
      ->fields('d', ['id'])
      ->range(0, 1)
      ->execute()
      ->fetchField();
    $this->container->set('mcp_sentinel.audit_logger', new \stdClass());
    try {
      mcp_sentinel_update_10038();
      $this->fail('A missing audit logger must fail the keyless hold.');
    }
    catch (UpdateException $e) {
      $this->assertStringContainsString('audit_logger', $e->getMessage());
    }
    $status = $this->container->get('database')
      ->select($delivery, 'd')
      ->fields('d', ['status'])
      ->condition('id', $id)
      ->execute()
      ->fetchField();
    $this->assertSame('pending', (string) $status);
  }

  /**
   * Fresh installs omit released and do not write the max-id state key.
   */
  public function testFreshInstallOmitsReleased(): void {
    $schema = $this->container->get('database')->schema();
    $delivery = 'mcp_sentinel_webhook_delivery';
    $this->assertArrayNotHasKey(
      'released',
      mcp_sentinel_schema()[$delivery]['fields'],
    );
    $this->assertFalse($schema->fieldExists($delivery, 'released'));
    $state = $this->container->get('state');
    $state->delete(\MCP_SENTINEL_WEBHOOK_PRE_UPGRADE_MAX_ID);
    mcp_sentinel_install();
    $this->assertFalse($schema->fieldExists($delivery, 'released'));
    $this->assertNull($state->get(\MCP_SENTINEL_WEBHOOK_PRE_UPGRADE_MAX_ID));
  }

  /**
   * Update 10039 deletes the unused pre-upgrade max-id state key.
   */
  public function testUpdate10039DeletesPreUpgradeMaxId(): void {
    $state = $this->container->get('state');
    $state->set(\MCP_SENTINEL_WEBHOOK_PRE_UPGRADE_MAX_ID, 42);
    $message = mcp_sentinel_update_10039();
    $this->assertStringContainsString('Deleted unused', $message);
    $this->assertNull($state->get(\MCP_SENTINEL_WEBHOOK_PRE_UPGRADE_MAX_ID));
    $again = mcp_sentinel_update_10039();
    $this->assertStringContainsString('already absent', $again);
  }

  /**
   * Update 10040 seeds compose_policy_profiles off and is idempotent.
   */
  public function testUpdate10040SeedsComposePolicyProfiles(): void {
    $config = $this->config('mcp_sentinel.settings');
    $config->clear('compose_policy_profiles')->save();
    $this->assertNull(
      $this->config('mcp_sentinel.settings')->get('compose_policy_profiles'),
    );
    $message = mcp_sentinel_update_10040();
    $this->assertStringContainsString('Seeded compose_policy_profiles', $message);
    $this->assertFalse(
      (bool) $this->config('mcp_sentinel.settings')->get('compose_policy_profiles'),
    );
    $again = mcp_sentinel_update_10040();
    $this->assertStringContainsString('already present', $again);
    $this->assertFalse(
      (bool) $this->config('mcp_sentinel.settings')->get('compose_policy_profiles'),
    );
  }

  /**
   * Update 10041 keeps GraphQL on only where a profile could already use it.
   *
   * Failure modes: an upgrade that stops a working GraphQL client, one that
   * opens GraphQL on a profile that had none, and a second run that undoes an
   * operator's choice.
   */
  public function testUpdate10041KeepsExistingGraphqlAccess(): void {
    $cases = [
      'reads' => [['allow_read' => TRUE, 'allow_graphql_mutations' => FALSE], TRUE],
      'mutates' => [['allow_read' => FALSE, 'allow_graphql_mutations' => TRUE], TRUE],
      'neither' => [['allow_read' => FALSE, 'allow_graphql_mutations' => FALSE], FALSE],
    ];
    $factory = $this->container->get('config.factory');
    $prefix = 'mcp_sentinel.mcp_policy_profile.';
    foreach ($cases as $id => [$values]) {
      McpPolicyProfile::create(['id' => $id, 'label' => $id] + $values)->save();
      $factory->getEditable($prefix . $id)->clear('allow_graphql_queries')->save();
    }
    // An operator already chose for this one.
    McpPolicyProfile::create([
      'id' => 'chosen',
      'label' => 'chosen',
      'allow_read' => TRUE,
      'allow_graphql_queries' => FALSE,
    ])->save();

    $message = mcp_sentinel_update_10041();

    $storage = $this->container->get('entity_type.manager')->getStorage('mcp_policy_profile');
    $storage->resetCache();
    foreach ($cases as $id => [, $expected]) {
      $this->assertSame($expected, $factory->get($prefix . $id)->get('allow_graphql_queries'), $id);
      $profile = $storage->load($id);
      $this->assertInstanceOf(McpPolicyProfile::class, $profile);
      $this->assertSame($expected, $profile->allowsGraphqlQueries(), $id);
    }
    $this->assertFalse($factory->get($prefix . 'chosen')->get('allow_graphql_queries'));
    $this->assertStringContainsString('On: mutates, reads. Off: neither.', $message);

    // Turning it off afterwards survives another run.
    $factory->getEditable($prefix . 'reads')->set('allow_graphql_queries', FALSE)->save();
    $this->assertStringContainsString('already present', mcp_sentinel_update_10041());
    $this->assertFalse($factory->get($prefix . 'reads')->get('allow_graphql_queries'));
  }

  /**
   * Number of audit_chain_log rows for an operation.
   */
  private function countAuditOperation(string $operation): int {
    return (int) $this->container->get('database')
      ->select('audit_chain_log', 'l')
      ->condition('l.operation', $operation)
      ->countQuery()
      ->execute()
      ->fetchField();
  }

}
