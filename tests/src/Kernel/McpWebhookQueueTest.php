<?php

declare(strict_types=1);

namespace Drupal\Tests\mcp_sentinel\Kernel;

use Drupal\KernelTests\KernelTestBase;
use Drupal\mcp_sentinel\McpWebhookEvents;
use Drupal\mcp_sentinel\Service\McpWebhookQueueManager;
use Drupal\node\Entity\Node;
use Drupal\node\Entity\NodeType;
use Drupal\Tests\mcp_sentinel\Traits\McpAuditSchemaTestTrait;
use Drupal\Tests\mcp_sentinel\Traits\McpWebhookRefusedAuditTestTrait;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;

/**
 * Tests the webhook delivery log table and queue manager dispatch.
 *
 * @coversDefaultClass \Drupal\mcp_sentinel\Service\McpWebhookQueueManager
 * @group mcp_sentinel
 *
 * @runTestsInSeparateProcesses
 */
#[Group('mcp_sentinel')]
#[RunTestsInSeparateProcesses]
final class McpWebhookQueueTest extends KernelTestBase {

  use McpAuditSchemaTestTrait;
  use McpWebhookRefusedAuditTestTrait;

  /**
   * {@inheritdoc}
   *
   * Update 10008 still writes leftover webhook keys so 10022 can clear them.
   * Those keys are off the schema on purpose.
   */
  protected static $configSchemaCheckerExclusions = [
    'mcp_sentinel.settings',
  ];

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
    'key',
    'tool',
    'image',
    'options',
    'path_alias',
    'consumers',
    'simple_oauth',
    'encrypt',
    'audit_chain',
    'mcp_sentinel',
  ];

  /**
   * {@inheritdoc}
   */
  protected function setUp(): void {
    parent::setUp();
    $this->installEntitySchema('user');
    $this->installEntitySchema('node');
    // Requirements descriptions build routed URLs; URL generation consults
    // the alias repository, which needs the path_alias storage.
    $this->installEntitySchema('path_alias');
    $this->installSchema('mcp_sentinel', ['mcp_sentinel_webhook_delivery']);
    $this->installAuditChainSchema();
    $this->installConfig(['mcp_sentinel']);
    NodeType::create(['type' => 'page', 'name' => 'Page'])->save();
  }

  /**
   * Enables one empty-filter HTTPS endpoint.
   */
  private function enableEmptyFilterEndpoint(): void {
    \Drupal::configFactory()->getEditable('mcp_sentinel.settings')
      ->set('webhook_endpoints', [
        [
          'id' => 'all_events',
          'label' => 'All',
          'url' => 'https://example.com/all',
          'secret_key' => '',
          'events' => [],
          'enabled' => TRUE,
          'allow_internal' => FALSE,
        ],
      ])->save();
  }

  /**
   * Asserts that nothing was queued or written to the delivery log.
   */
  private function assertNoWebhookDelivery(): void {
    $this->assertSame(
      0,
      \Drupal::queue('mcp_sentinel_webhook_delivery')->numberOfItems(),
    );
    $this->assertSame(
      0,
      (int) \Drupal::database()->select('mcp_sentinel_webhook_delivery', 'd')
        ->countQuery()
        ->execute()
        ->fetchField(),
    );
  }

  /**
   * Inserts a delivery row with the given status fields (test helper).
   */
  private function seedDeliveryRow(array $overrides = []): int {
    $now = \Drupal::time()->getRequestTime();
    return (int) $this->container->get('database')
      ->insert('mcp_sentinel_webhook_delivery')
      ->fields($overrides + [
        'endpoint_id'  => 'ep1',
        'event_name'   => 'mcp.entity.presave',
        'payload_hash' => hash('sha256', '{}'),
        'payload'      => '{}',
        'status'       => 'pending',
        'attempts'     => 0,
        'created'      => $now,
      ])->execute();
  }

  /**
   * Cron reclaims rows stranded in_progress by a dead worker (#3613242).
   *
   * @covers \Drupal\mcp_sentinel\Service\McpWebhookQueueManager::reclaimStaleClaims
   */
  public function testReclaimStaleClaims(): void {
    $now = \Drupal::time()->getRequestTime();
    $stale = $this->seedDeliveryRow([
      'status' => 'in_progress',
      'attempts' => 1,
      'last_attempt' => $now - 7200,
    ]);
    $fresh = $this->seedDeliveryRow([
      'status' => 'in_progress',
      'attempts' => 1,
      'last_attempt' => $now - 60,
    ]);

    $reclaimed = $this->container->get('mcp_sentinel.webhook_queue_manager')
      ->reclaimStaleClaims();
    $this->assertSame(1, $reclaimed);

    $db = $this->container->get('database');
    $staleRow = $db->select('mcp_sentinel_webhook_delivery', 'd')
      ->fields('d')->condition('id', $stale)->execute()->fetchAssoc();
    // Reclaimed: pending again, with the attempt counter bumped so a row that
    // deterministically kills its worker still converges on MAX_ATTEMPTS.
    $this->assertSame('pending', $staleRow['status']);
    $this->assertSame('2', (string) $staleRow['attempts']);

    $freshRow = $db->select('mcp_sentinel_webhook_delivery', 'd')
      ->fields('d')->condition('id', $fresh)->execute()->fetchAssoc();
    // A live claim inside the TTL is untouched.
    $this->assertSame('in_progress', $freshRow['status']);
    $this->assertSame('1', (string) $freshRow['attempts']);
  }

  /**
   * Accumulated permanent delivery failures warn on the status report.
   *
   * #3613242: 1968 permanently failed deliveries once accumulated with no
   * signal anywhere; this pins the hook_requirements() surface that makes the
   * silence loud.
   */
  public function testRequirementsWarnsOnPermanentFailures(): void {
    include_once DRUPAL_ROOT . '/core/includes/install.inc';
    \Drupal::moduleHandler()->loadInclude('mcp_sentinel', 'install');

    $requirements = mcp_sentinel_requirements('runtime');
    $this->assertArrayNotHasKey('mcp_sentinel_webhook_failures', $requirements);

    $this->seedDeliveryRow(['status' => 'failed', 'last_attempt' => \Drupal::time()->getRequestTime()]);
    $this->seedDeliveryRow(['status' => 'failed_redirect', 'last_attempt' => \Drupal::time()->getRequestTime()]);

    $requirements = mcp_sentinel_requirements('runtime');
    $this->assertArrayHasKey('mcp_sentinel_webhook_failures', $requirements);
    $this->assertSame(REQUIREMENT_WARNING, $requirements['mcp_sentinel_webhook_failures']['severity']);
    $this->assertStringContainsString('2', (string) $requirements['mcp_sentinel_webhook_failures']['value']);
  }

  /**
   * Requirements pre-flight warns when an enabled endpoint's key is bad.
   *
   * #3613291: the worker refuses deliveries for an unresolvable signing key;
   * this surfaces the misconfiguration on the status report before a single
   * delivery is attempted.
   */
  public function testRequirementsWarnsOnUnresolvableSigningKey(): void {
    include_once DRUPAL_ROOT . '/core/includes/install.inc';
    \Drupal::moduleHandler()->loadInclude('mcp_sentinel', 'install');

    $requirements = mcp_sentinel_requirements('runtime');
    $this->assertArrayNotHasKey('mcp_sentinel_webhook_signing_keys', $requirements);

    \Drupal::configFactory()->getEditable('mcp_sentinel.settings')
      ->set('webhook_endpoints', [
        [
          'id' => 'bad',
          'label' => 'Bad key endpoint',
          'url' => 'https://example.com/hook',
          'secret_key' => 'does_not_exist',
          'events' => [],
          'enabled' => TRUE,
          'allow_internal' => FALSE,
        ],
      ])->save();

    $requirements = mcp_sentinel_requirements('runtime');
    $this->assertArrayHasKey('mcp_sentinel_webhook_signing_keys', $requirements);
    $this->assertSame(REQUIREMENT_WARNING, $requirements['mcp_sentinel_webhook_signing_keys']['severity']);
    $this->assertStringContainsString('does_not_exist', (string) $requirements['mcp_sentinel_webhook_signing_keys']['value']);
  }

  /**
   * The delivery log table is created by the module schema.
   */
  public function testDeliveryLogTableExists(): void {
    $this->assertTrue(
      \Drupal::database()->schema()->tableExists('mcp_sentinel_webhook_delivery')
    );
  }

  /**
   * The delivery log table has the payload column (Fix 4).
   */
  public function testDeliveryLogTableHasPayloadColumn(): void {
    $this->assertTrue(
      \Drupal::database()->schema()->fieldExists('mcp_sentinel_webhook_delivery', 'payload'),
      'The payload column must exist for faithful replay.'
    );
  }

  /**
   * The webhook_endpoints setting exists and defaults to an array.
   */
  public function testWebhookEndpointsSettingExists(): void {
    $this->assertIsArray(
      \Drupal::config('mcp_sentinel.settings')->get('webhook_endpoints')
    );
  }

  /**
   * Dispatch enqueues a pending delivery for an enabled, matching endpoint.
   *
   * Also verifies the payload is stored in the delivery row (Fix 4).
   *
   * @covers ::enqueueForEvent
   */
  public function testDispatchEnqueuesForEnabledEndpoint(): void {
    \Drupal::configFactory()->getEditable('mcp_sentinel.settings')
      ->set('webhook_endpoints', [
        [
          'id' => 'ep1',
          'label' => 'Test',
          'url' => 'https://example.com/hook',
          'secret_key' => '',
          'events' => [],
          'enabled' => TRUE,
          'allow_internal' => FALSE,
        ],
      ])->save();

    $node = Node::create(['type' => 'page', 'title' => 'T', 'uid' => 1]);
    \Drupal::service('mcp_sentinel.event_dispatcher')
      ->dispatch('mcp.entity.presave', $node);

    $queue = \Drupal::queue('mcp_sentinel_webhook_delivery');
    $this->assertSame(1, $queue->numberOfItems());

    $row = \Drupal::database()->select('mcp_sentinel_webhook_delivery', 'd')
      ->fields('d')->execute()->fetchAssoc();
    $this->assertSame('pending', $row['status']);
    $this->assertSame('ep1', $row['endpoint_id']);
    $this->assertSame('mcp.entity.presave', $row['event_name']);
    // Fix 4: the payload column must contain valid JSON, not be empty.
    $this->assertNotEmpty($row['payload'],
      'Payload must be stored in the delivery row for faithful replay.');
    $decoded = json_decode($row['payload'], TRUE);
    $this->assertIsArray($decoded,
      'Stored payload must be valid JSON.');
    // payload_hash must match the stored payload.
    $this->assertSame(hash('sha256', $row['payload']), $row['payload_hash'],
      'payload_hash must match hash of stored payload.');
  }

  /**
   * A disabled endpoint produces no queue item.
   *
   * @covers ::enqueueForEvent
   */
  public function testDisabledEndpointNotEnqueued(): void {
    \Drupal::configFactory()->getEditable('mcp_sentinel.settings')
      ->set('webhook_endpoints', [
        [
          'id' => 'ep1',
          'label' => 'Off',
          'url' => 'https://example.com/hook',
          'secret_key' => '',
          'events' => [],
          'enabled' => FALSE,
          'allow_internal' => FALSE,
        ],
      ])->save();

    $node = Node::create(['type' => 'page', 'title' => 'T', 'uid' => 1]);
    \Drupal::service('mcp_sentinel.event_dispatcher')
      ->dispatch('mcp.entity.presave', $node);

    $this->assertSame(
      0,
      \Drupal::queue('mcp_sentinel_webhook_delivery')->numberOfItems()
    );
  }

  /**
   * Per-event filtering: an endpoint only receives events it lists.
   *
   * @covers ::enqueueForEvent
   */
  public function testEventTypeFilteringSelectsEndpoints(): void {
    \Drupal::configFactory()->getEditable('mcp_sentinel.settings')
      ->set('webhook_endpoints', [
        [
          'id' => 'deletes_only',
          'label' => 'Deletes',
          'url' => 'https://example.com/del',
          'secret_key' => '',
          'events' => ['mcp.entity.delete'],
          'enabled' => TRUE,
          'allow_internal' => FALSE,
        ],
        [
          'id' => 'all_events',
          'label' => 'All',
          'url' => 'https://example.com/all',
          'secret_key' => '',
          'events' => [],
          'enabled' => TRUE,
          'allow_internal' => FALSE,
        ],
      ])->save();

    $node = Node::create(['type' => 'page', 'title' => 'T', 'uid' => 1]);
    \Drupal::service('mcp_sentinel.event_dispatcher')
      ->dispatch('mcp.entity.presave', $node);

    // Only the all-events endpoint should match a presave event.
    $rows = \Drupal::database()->select('mcp_sentinel_webhook_delivery', 'd')
      ->fields('d', ['endpoint_id'])->execute()->fetchCol();
    $this->assertSame(['all_events'], $rows);
    $this->assertSame(
      1,
      \Drupal::queue('mcp_sentinel_webhook_delivery')->numberOfItems()
    );
  }

  /**
   * A non-HTTPS endpoint URL is rejected at enqueue time.
   *
   * @covers ::enqueueForEvent
   */
  public function testNonHttpsEndpointRejectedAtEnqueue(): void {
    \Drupal::configFactory()->getEditable('mcp_sentinel.settings')
      ->set('webhook_endpoints', [
        [
          'id' => 'insecure',
          'label' => 'HTTP',
          'url' => 'http://example.com/hook',
          'secret_key' => '',
          'events' => [],
          'enabled' => TRUE,
          'allow_internal' => FALSE,
        ],
      ])->save();

    $node = Node::create(['type' => 'page', 'title' => 'T', 'uid' => 1]);
    \Drupal::service('mcp_sentinel.event_dispatcher')
      ->dispatch('mcp.entity.presave', $node);

    $this->assertSame(
      0,
      \Drupal::queue('mcp_sentinel_webhook_delivery')->numberOfItems()
    );
  }

  /**
   * An unknown event name is not dispatched.
   *
   * Fails when only the dispatch() guard is removed. The enqueue
   * sibling is testUnknownEventNameIsNotEnqueued.
   *
   * @covers \Drupal\mcp_sentinel\Service\McpEventDispatcher::dispatch
   */
  public function testUnknownEventNameIsNotDispatched(): void {
    $this->enableEmptyFilterEndpoint();
    $node = Node::create(['type' => 'page', 'title' => 'T', 'uid' => 1]);
    $heard = FALSE;
    // A listener on the retired name must stay silent: dispatch refuses
    // before the in-process event fires.
    $this->container->get('event_dispatcher')->addListener(
      'mcp.entity.save',
      static function () use (&$heard): void {
        $heard = TRUE;
      },
    );
    \Drupal::service('mcp_sentinel.event_dispatcher')
      ->dispatch('mcp.entity.save', $node);
    $this->assertFalse(
      $heard,
      'Unknown names must not fire the in-process event.',
    );
    $this->assertNoWebhookDelivery();
    $meta = $this->latestRefusedAudit();
    $this->assertSame('mcp.entity.save', $meta['event']);
    $this->assertSame(McpWebhookQueueManager::SURFACE_DISPATCH, $meta['surface']);
    $this->assertArrayNotHasKey('payload', $meta);
  }

  /**
   * An unknown event name is not enqueued.
   *
   * Fails when only the enqueueForEvent() guard is removed. Direct
   * enqueue is the alert-dispatcher path.
   *
   * @covers ::enqueueForEvent
   */
  public function testUnknownEventNameIsNotEnqueued(): void {
    $this->enableEmptyFilterEndpoint();
    \Drupal::service('mcp_sentinel.webhook_queue_manager')
      ->enqueueForEvent('mcp.not.a.live.event', ['event' => 'ghost']);
    $this->assertNoWebhookDelivery();
    $meta = $this->latestRefusedAudit();
    $this->assertSame('mcp.not.a.live.event', $meta['event']);
    $this->assertSame(McpWebhookQueueManager::SURFACE_ENQUEUE, $meta['surface']);
    $this->assertArrayNotHasKey('payload', $meta);
  }

  /**
   * A refused enqueue stores at most 128 characters of the name.
   *
   * @covers ::enqueueForEvent
   */
  public function testRefusedEventNameIsTruncatedInAudit(): void {
    $this->enableEmptyFilterEndpoint();
    $long = str_repeat('é', 200);
    \Drupal::service('mcp_sentinel.webhook_queue_manager')
      ->enqueueForEvent($long, ['event' => 'ghost', 'payload' => 'no']);
    $meta = $this->latestRefusedAudit();
    $event = (string) $meta['event'];
    $this->assertTrue(mb_check_encoding($event, 'UTF-8'));
    $this->assertSame(str_repeat('é', 128), $event);
    $this->assertSame(128, mb_strlen($event, 'UTF-8'));
    $this->assertArrayNotHasKey('payload', $meta);
    $this->assertNoWebhookDelivery();
  }

  /**
   * A stored-row refusal cuts endpoint_id at ENDPOINT_ID_MAX characters.
   *
   * Pins auditRefusedEventName(), the one call site that writes
   * endpoint_id on webhook_event_refused. Worker, requeue, and
   * replay pass the stored id through that method. The fixture
   * starts with one ASCII byte so substr(..., 0, 64) splits a
   * following é (2 bytes) and fails mb_check_encoding. The
   * length and equality checks still fail if the cut is removed.
   *
   * @covers ::auditRefusedEventName
   */
  public function testRefusedAuditEndpointIdIsTruncated(): void {
    $long = 'a' . str_repeat('é', 100);
    \Drupal::service('mcp_sentinel.webhook_queue_manager')
      ->auditRefusedEventName(
        'mcp.not.a.live.event',
        McpWebhookQueueManager::SURFACE_REPLAY,
        1,
        $long,
      );
    $meta = $this->latestRefusedAudit();
    $endpoint = (string) $meta['endpoint_id'];
    $this->assertTrue(mb_check_encoding($endpoint, 'UTF-8'));
    $this->assertSame(
      'a' . str_repeat('é', McpWebhookEvents::ENDPOINT_ID_MAX - 1),
      $endpoint,
    );
    $this->assertSame(
      McpWebhookEvents::ENDPOINT_ID_MAX,
      mb_strlen($endpoint, 'UTF-8'),
    );
  }

  /**
   * Dispatch refuses mcp.anomaly.alert on an entity.
   *
   * The alert name is live for enqueueForEvent() but dispatch()
   * takes an EntityInterface and must not fire an entity-shaped
   * event under it. Fails if the dispatch guard uses isLive().
   *
   * @covers \Drupal\mcp_sentinel\Service\McpEventDispatcher::dispatch
   */
  public function testAnomalyAlertIsNotDispatchedOnEntity(): void {
    $this->enableEmptyFilterEndpoint();
    $node = Node::create(['type' => 'page', 'title' => 'T', 'uid' => 1]);
    $heard = FALSE;
    $this->container->get('event_dispatcher')->addListener(
      McpWebhookEvents::ANOMALY_ALERT,
      static function () use (&$heard): void {
        $heard = TRUE;
      },
    );
    \Drupal::service('mcp_sentinel.event_dispatcher')
      ->dispatch(McpWebhookEvents::ANOMALY_ALERT, $node);
    $this->assertFalse(
      $heard,
      'mcp.anomaly.alert must not fire as an entity event.',
    );
    $this->assertNoWebhookDelivery();
    $meta = $this->latestRefusedAudit();
    $this->assertSame(McpWebhookEvents::ANOMALY_ALERT, $meta['event']);
    $this->assertSame(McpWebhookQueueManager::SURFACE_DISPATCH, $meta['surface']);
    $this->assertArrayNotHasKey('payload', $meta);
  }

  /**
   * Requeue refuses a stored unknown event_name.
   *
   * Fails when only the requeue allowlist check is removed.
   *
   * @covers ::requeueDuePendingRows
   */
  public function testRequeueRefusesUnknownEventName(): void {
    $this->enableEmptyFilterEndpoint();
    $id = $this->seedDeliveryRow([
      'endpoint_id' => 'all_events',
      'event_name' => 'mcp.not.a.live.event',
      'status' => 'pending',
      'next_attempt' => \Drupal::time()->getRequestTime() - 10,
    ]);
    $requeued = \Drupal::service('mcp_sentinel.webhook_queue_manager')
      ->requeueDuePendingRows();
    $this->assertSame(0, $requeued);
    $this->assertSame(
      0,
      \Drupal::queue('mcp_sentinel_webhook_delivery')->numberOfItems(),
    );
    $row = \Drupal::database()->select('mcp_sentinel_webhook_delivery', 'd')
      ->fields('d')->condition('id', $id)->execute()->fetchAssoc();
    $this->assertSame(McpWebhookQueueManager::STATUS_FAILED, $row['status']);
    $this->assertStringContainsString(
      McpWebhookQueueManager::REASON_UNKNOWN_EVENT,
      (string) $row['last_response_body'],
    );
    $meta = $this->latestRefusedAudit();
    $this->assertSame('mcp.not.a.live.event', $meta['event']);
    $this->assertSame(McpWebhookQueueManager::SURFACE_REQUEUE, $meta['surface']);
    $this->assertArrayHasKey('delivery_id', $meta);
    $this->assertSame($id, (int) $meta['delivery_id']);
    $this->assertArrayHasKey('endpoint_id', $meta);
    $this->assertSame('all_events', $meta['endpoint_id']);
    $this->assertArrayNotHasKey('payload', $meta);
  }

  /**
   * Replay refuses a stored unknown event_name.
   *
   * Fails when only the replay allowlist check is removed. A sent
   * row stays sent.
   *
   * @covers ::replayDelivery
   */
  public function testReplayRefusesUnknownEventName(): void {
    $this->enableEmptyFilterEndpoint();
    $id = $this->seedDeliveryRow([
      'endpoint_id' => 'all_events',
      'event_name' => 'mcp.not.a.live.event',
      'status' => 'sent',
      'attempts' => 1,
    ]);
    $replayed = \Drupal::service('mcp_sentinel.webhook_queue_manager')
      ->replayDelivery($id);
    $this->assertFalse($replayed);
    $manager = \Drupal::service('mcp_sentinel.webhook_queue_manager');
    $this->assertSame(
      'mcp.not.a.live.event',
      $manager->refusedReplayEventName($id),
    );
    $this->assertNull($manager->replayHoldStatus($id));
    $this->assertSame(
      0,
      \Drupal::queue('mcp_sentinel_webhook_delivery')->numberOfItems(),
    );
    $row = \Drupal::database()->select('mcp_sentinel_webhook_delivery', 'd')
      ->fields('d')->condition('id', $id)->execute()->fetchAssoc();
    $this->assertSame('sent', $row['status']);
    $meta = $this->latestRefusedAudit();
    $this->assertSame('mcp.not.a.live.event', $meta['event']);
    $this->assertSame(McpWebhookQueueManager::SURFACE_REPLAY, $meta['surface']);
    $this->assertArrayHasKey('delivery_id', $meta);
    $this->assertSame($id, (int) $meta['delivery_id']);
    $this->assertArrayHasKey('endpoint_id', $meta);
    $this->assertSame('all_events', $meta['endpoint_id']);
    $this->assertArrayNotHasKey('payload', $meta);
  }

  /**
   * A held unknown name is not reported as a refused replay.
   *
   * Replay returns before the allowlist check, so no refusal audit
   * is written. The operator message must not say "refused".
   *
   * @covers ::replayDelivery
   * @covers ::refusedReplayEventName
   * @covers ::replayHoldStatus
   */
  public function testReplayHeldUnknownEventNameIsNotRefused(): void {
    $this->enableEmptyFilterEndpoint();
    $id = $this->seedDeliveryRow([
      'endpoint_id' => 'all_events',
      'event_name' => 'mcp.not.a.live.event',
      'status' => McpWebhookQueueManager::STATUS_HELD,
    ]);
    $manager = \Drupal::service('mcp_sentinel.webhook_queue_manager');
    $this->assertFalse($manager->replayDelivery($id));
    $this->assertSame(
      McpWebhookQueueManager::STATUS_HELD,
      $manager->replayHoldStatus($id),
    );
    $this->assertNull($manager->refusedReplayEventName($id));
    $count = (int) \Drupal::database()->select('audit_chain_log', 'l')
      ->condition('l.operation', McpWebhookQueueManager::AUDIT_EVENT_REFUSED)
      ->countQuery()
      ->execute()
      ->fetchField();
    $this->assertSame(0, $count);
  }

  /**
   * A discarded unknown name is not reported as a refused replay.
   *
   * Same early return as held: no refusal audit, no "refused"
   * operator wording.
   *
   * @covers ::replayDelivery
   * @covers ::refusedReplayEventName
   * @covers ::replayHoldStatus
   */
  public function testReplayDiscardedUnknownEventNameIsNotRefused(): void {
    $this->enableEmptyFilterEndpoint();
    $id = $this->seedDeliveryRow([
      'endpoint_id' => 'all_events',
      'event_name' => 'mcp.not.a.live.event',
      'status' => McpWebhookQueueManager::STATUS_DISCARDED,
    ]);
    $manager = \Drupal::service('mcp_sentinel.webhook_queue_manager');
    $this->assertFalse($manager->replayDelivery($id));
    $this->assertSame(
      McpWebhookQueueManager::STATUS_DISCARDED,
      $manager->replayHoldStatus($id),
    );
    $this->assertNull($manager->refusedReplayEventName($id));
    $count = (int) \Drupal::database()->select('audit_chain_log', 'l')
      ->condition('l.operation', McpWebhookQueueManager::AUDIT_EVENT_REFUSED)
      ->countQuery()
      ->execute()
      ->fetchField();
    $this->assertSame(0, $count);
  }

  /**
   * Update_10008 migrates a legacy single webhook into webhook_endpoints.
   *
   * Also verifies that the migrated endpoint has allow_internal=FALSE (Fix 5).
   */
  public function testUpdate10008MigratesLegacyEndpoint(): void {
    $config = \Drupal::configFactory()->getEditable('mcp_sentinel.settings');
    $config
      ->set('webhook_enabled', TRUE)
      ->set('webhook_url', 'https://legacy.example.com/hook')
      ->set('webhook_secret_key', 'mcp_sentinel_webhook')
      ->set('webhook_endpoints', [])
      ->clear('webhook_delivery_retention_days')
      ->save();

    require_once \Drupal::root() . '/' . \Drupal::service('extension.list.module')
      ->getPath('mcp_sentinel') . '/mcp_sentinel.install';
    mcp_sentinel_update_10008();
    mcp_sentinel_update_10022();

    $reloaded = \Drupal::configFactory()->get('mcp_sentinel.settings');
    $endpoints = $reloaded->get('webhook_endpoints');
    $this->assertCount(1, $endpoints);
    $this->assertSame('default', $endpoints[0]['id']);
    $this->assertSame('https://legacy.example.com/hook', $endpoints[0]['url']);
    $this->assertSame('mcp_sentinel_webhook', $endpoints[0]['secret_key']);
    $this->assertTrue($endpoints[0]['enabled']);
    $this->assertSame([], $endpoints[0]['events']);
    $this->assertSame(30, $reloaded->get('webhook_delivery_retention_days'));
    // Fix 5: migrated endpoint must have allow_internal=FALSE by default.
    $this->assertFalse($endpoints[0]['allow_internal'],
      'Migrated endpoint must default allow_internal to FALSE.');
    // Legacy keys are gone after 10022.
    $this->assertNull($reloaded->get('webhook_url'));
    $this->assertNull($reloaded->get('webhook_enabled'));
    $this->assertNull($reloaded->get('webhook_secret_key'));
  }

  /**
   * PruneOldDeliveries removes rows older than the retention window.
   *
   * @covers ::pruneOldDeliveries
   */
  public function testPruneRemovesOldRows(): void {
    \Drupal::configFactory()->getEditable('mcp_sentinel.settings')
      ->set('webhook_delivery_retention_days', 30)->save();
    $now = \Drupal::time()->getRequestTime();
    $db = \Drupal::database();
    // One old, one fresh.
    $db->insert('mcp_sentinel_webhook_delivery')->fields([
      'endpoint_id' => 'ep',
      'event_name' => 'e',
      'payload_hash' => 'h',
      'payload' => '{}',
      'status' => 'sent',
      'attempts' => 1,
      'created' => $now - (40 * 86400),
    ])->execute();
    $db->insert('mcp_sentinel_webhook_delivery')->fields([
      'endpoint_id' => 'ep',
      'event_name' => 'e',
      'payload_hash' => 'h',
      'payload' => '{}',
      'status' => 'sent',
      'attempts' => 1,
      'created' => $now - (5 * 86400),
    ])->execute();

    $deleted = \Drupal::service('mcp_sentinel.webhook_queue_manager')
      ->pruneOldDeliveries();
    $this->assertSame(1, $deleted);
    $this->assertSame(
      1,
      (int) $db->select('mcp_sentinel_webhook_delivery')->countQuery()
        ->execute()->fetchField()
    );
  }

  /**
   * Fix 6: requeueDuePendingRows re-enqueues due pending rows only.
   *
   * @covers ::requeueDuePendingRows
   */
  public function testRequeueDuePendingRowsEnqueuesDueRows(): void {
    \Drupal::configFactory()->getEditable('mcp_sentinel.settings')
      ->set('webhook_endpoints', [
        [
          'id' => 'ep1',
          'label' => 'Test',
          'url' => 'https://example.com/hook',
          'secret_key' => '',
          'events' => [],
          'enabled' => TRUE,
          'allow_internal' => FALSE,
        ],
      ])->save();

    $now = \Drupal::time()->getRequestTime();
    $db = \Drupal::database();

    // Row 1: due now (next_attempt in the past).
    $dueId = (int) $db->insert('mcp_sentinel_webhook_delivery')->fields([
      'endpoint_id'  => 'ep1',
      'event_name'   => 'mcp.entity.presave',
      'payload_hash' => hash('sha256', '{}'),
      'payload'      => '{}',
      'status'       => 'pending',
      'attempts'     => 1,
      'next_attempt' => $now - 10,
      'created'      => $now,
    ])->execute();

    // Row 2: not yet due (next_attempt in the future).
    $notDueId = (int) $db->insert('mcp_sentinel_webhook_delivery')->fields([
      'endpoint_id'  => 'ep1',
      'event_name'   => 'mcp.entity.presave',
      'payload_hash' => hash('sha256', '{}'),
      'payload'      => '{}',
      'status'       => 'pending',
      'attempts'     => 1,
      'next_attempt' => $now + 3600,
      'created'      => $now,
    ])->execute();

    // Row 3: fresh (no next_attempt — needs first delivery).
    $freshId = (int) $db->insert('mcp_sentinel_webhook_delivery')->fields([
      'endpoint_id'  => 'ep1',
      'event_name'   => 'mcp.entity.presave',
      'payload_hash' => hash('sha256', '{}'),
      'payload'      => '{}',
      'status'       => 'pending',
      'attempts'     => 0,
      'created'      => $now,
    ])->execute();

    $requeued = \Drupal::service('mcp_sentinel.webhook_queue_manager')
      ->requeueDuePendingRows();

    // Only the due row and the fresh row should be re-enqueued.
    $this->assertSame(2, $requeued,
      'Only due and fresh (no next_attempt) pending rows are re-enqueued.');
    $this->assertSame(
      2,
      \Drupal::queue('mcp_sentinel_webhook_delivery')->numberOfItems()
    );

    // Verify item_id updated for due and fresh rows, not for not-due.
    $dueRow = $db->select('mcp_sentinel_webhook_delivery', 'd')
      ->fields('d')->condition('d.id', $dueId)->execute()->fetchAssoc();
    $notDueRow = $db->select('mcp_sentinel_webhook_delivery', 'd')
      ->fields('d')->condition('d.id', $notDueId)->execute()->fetchAssoc();
    $freshRow = $db->select('mcp_sentinel_webhook_delivery', 'd')
      ->fields('d')->condition('d.id', $freshId)->execute()->fetchAssoc();

    $this->assertNotNull($dueRow['item_id'], 'Due row must have item_id set.');
    $this->assertNull($notDueRow['item_id'], 'Not-due row must NOT be re-enqueued.');
    $this->assertNotNull($freshRow['item_id'], 'Fresh row must have item_id set.');
  }

  /**
   * Fix 4: replayDelivery re-uses the stored payload byte-for-byte.
   *
   * @covers ::replayDelivery
   */
  public function testReplayUsesStoredPayload(): void {
    \Drupal::configFactory()->getEditable('mcp_sentinel.settings')
      ->set('webhook_endpoints', [
        [
          'id' => 'ep1',
          'label' => 'Test',
          'url' => 'https://example.com/hook',
          'secret_key' => '',
          'events' => [],
          'enabled' => TRUE,
          'allow_internal' => FALSE,
        ],
      ])->save();

    $originalPayload = '{"event":"mcp.entity.presave","entity_type":"node","entity_id":"99"}';
    $db = \Drupal::database();
    $id = (int) $db->insert('mcp_sentinel_webhook_delivery')->fields([
      'endpoint_id'  => 'ep1',
      'event_name'   => 'mcp.entity.presave',
      'payload_hash' => hash('sha256', $originalPayload),
      'payload'      => $originalPayload,
      'status'       => 'failed',
      'attempts'     => 5,
      'created'      => \Drupal::time()->getRequestTime(),
    ])->execute();

    $replayed = \Drupal::service('mcp_sentinel.webhook_queue_manager')
      ->replayDelivery($id);
    $this->assertTrue($replayed);

    // The queue item must carry the original payload.
    $queue = \Drupal::queue('mcp_sentinel_webhook_delivery');
    $item = $queue->claimItem();
    $this->assertNotFalse($item, 'A queue item must be created by replay.');
    \assert(is_object($item));
    $this->assertSame($originalPayload, $item->data['payload'],
      'Replay must enqueue the stored payload byte-for-byte.');
  }

}
