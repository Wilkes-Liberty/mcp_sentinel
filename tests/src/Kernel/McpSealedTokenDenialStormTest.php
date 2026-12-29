<?php

declare(strict_types=1);

namespace Drupal\Tests\mcp_sentinel\Kernel;

use ColinODell\PsrTestLogger\TestLogger;
use Drupal\Core\Database\Connection;
use Drupal\Core\State\StateInterface;
use Drupal\KernelTests\KernelTestBase;
use Drupal\mcp_sentinel\Enum\McpSealedTokenDenyReason;
use Drupal\mcp_sentinel\Service\McpAuditLogger;
use Drupal\mcp_sentinel\Service\McpSealedTokenDenialAuditor;
use Drupal\mcp_sentinel\Service\McpSealedTokenManager;
use Drupal\Tests\mcp_sentinel\Traits\McpSealedTokenDenialAuditTestTrait;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;
use Psr\Log\LoggerInterface;

/**
 * Suppressed sealed-token denials still trip Denied access storm.
 *
 * Repeat denials share one chain row per window. The storm rule
 * (20 in 300 s) must count the suppressed repeats. A throwing
 * fallback logger must not drop that count. A failed audit write
 * still denies.
 *
 * @coversDefaultClass \Drupal\mcp_sentinel\Service\McpSealedTokenDenialAuditor
 *
 * @group mcp_sentinel
 *
 * @runTestsInSeparateProcesses
 */
#[CoversClass(McpSealedTokenDenialAuditor::class)]
#[Group('mcp_sentinel')]
#[RunTestsInSeparateProcesses]
final class McpSealedTokenDenialStormTest extends KernelTestBase {

  use McpSealedTokenDenialAuditTestTrait;

  /**
   * Shipped Denied access storm threshold.
   */
  private const STORM_THRESHOLD = 20;

  /**
   * Shipped Denied access storm window, in seconds.
   */
  private const STORM_WINDOW = 300;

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
    'image',
    'options',
    'path_alias',
    'serialization',
    'jsonapi',
    'tool',
    'key',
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
    $this->installSealedTokenDenialAudit();
    $this->enableStormRule();
  }

  /**
   * A flood of suppressed sealed denials trips the shipped storm.
   *
   * @covers ::record
   */
  public function testSuppressedFloodTripsStorm(): void {
    $this->flood($this->auditor(), self::STORM_THRESHOLD);
    $this->assertCount(1, $this->sealedTokenDenialRows());
    $fired = $this->container->get('mcp_sentinel.anomaly_detector')->evaluate();
    $this->assertCount(1, $fired);
    $this->assertSame('denied_access_storm', $fired[0]['rule']['id']);
    $this->assertSame(self::STORM_THRESHOLD, $fired[0]['count']);
  }

  /**
   * One below the shipped threshold does not fire.
   *
   * @covers ::record
   */
  public function testBelowThresholdDoesNotTripStorm(): void {
    $this->flood($this->auditor(), self::STORM_THRESHOLD - 1);
    $this->assertCount(1, $this->sealedTokenDenialRows());
    $this->assertSame(
      [],
      $this->container->get('mcp_sentinel.anomaly_detector')->evaluate(),
    );
  }

  /**
   * A throwing fallback logger still records volume and denies.
   *
   * @covers ::record
   */
  public function testThrowingFallbackLoggerStillRecords(): void {
    $logger = $this->createMock(LoggerInterface::class);
    $logger->method('error')->willThrowException(
      new \RuntimeException('log down'),
    );
    $audit = $this->createMock(McpAuditLogger::class);
    $audit->method('logAlways')->willThrowException(
      new \RuntimeException('audit down'),
    );
    $auditor = $this->auditor($audit, $logger);
    $this->flood($auditor, self::STORM_THRESHOLD);
    $this->assertSame([], $this->sealedTokenDenialRows());
    $fired = $this->container->get('mcp_sentinel.anomaly_detector')->evaluate();
    $this->assertCount(1, $fired);
    $this->assertSame(self::STORM_THRESHOLD, $fired[0]['count']);

    $manager = new McpSealedTokenManager(
      $this->container->get('database'),
      $this->container->get('config.factory'),
      $this->container->get('entity_type.manager'),
      $this->container->get('datetime.time'),
      $this->container->get('uuid'),
      $this->container->get('private_key'),
      $this->container->get('settings'),
      $audit,
      $auditor,
    );
    $this->assertNull(
      $manager->verify(McpSealedTokenManager::PREFIX . 'forged.not.real'),
    );
  }

  /**
   * N sequential suppressed records yield exactly N.
   *
   * @covers ::record
   * @covers ::suppressedVolume
   */
  public function testSequentialSuppressedRecordsYieldExactCount(): void {
    $n = 12;
    $audit = $this->createMock(McpAuditLogger::class);
    $audit->method('logAlways')->willThrowException(
      new \RuntimeException('audit down'),
    );
    $this->flood($this->auditor($audit), $n);
    $this->assertSame(
      $n,
      McpSealedTokenDenialAuditor::suppressedVolume(
        $this->container->get('database'),
        $this->container->get('datetime.time')->getRequestTime() - self::STORM_WINDOW,
      ),
    );
  }

  /**
   * Volume writes do not touch site state.
   *
   * @covers ::record
   */
  public function testVolumeDoesNotWriteState(): void {
    $real = $this->container->get('state');
    $sentinel = 'mcp_sentinel.volume_probe';
    $real->set($sentinel, 'keep');
    $sets = [];
    $spy = $this->createMock(StateInterface::class);
    $spy->method('get')->willReturnCallback(
      fn(string $key, mixed $default = NULL) => $real->get($key, $default),
    );
    $spy->method('getMultiple')->willReturnCallback(
      fn(array $keys) => $real->getMultiple($keys),
    );
    $spy->method('set')->willReturnCallback(
      function (string $key, mixed $value) use ($real, &$sets): void {
        $sets[] = $key;
        $real->set($key, $value);
      },
    );
    $spy->method('setMultiple')->willReturnCallback(
      function (array $data) use ($real, &$sets): void {
        foreach (array_keys($data) as $key) {
          $sets[] = $key;
        }
        $real->setMultiple($data);
      },
    );
    $spy->method('delete')->willReturnCallback(
      fn(string $key) => $real->delete($key),
    );
    $spy->method('deleteMultiple')->willReturnCallback(
      fn(array $keys) => $real->deleteMultiple($keys),
    );
    $spy->method('resetCache')->willReturnCallback(
      fn() => $real->resetCache(),
    );
    $spy->method('getValuesSetDuringRequest')->willReturnCallback(
      fn(string $key) => $real->getValuesSetDuringRequest($key),
    );
    $this->container->set('state', $spy);
    $this->flood($this->auditor(), 8);
    $this->assertSame([], $sets);
    $this->assertSame('keep', $real->get($sentinel));
  }

  /**
   * A throwing volume store cannot escape record() and still denies.
   *
   * @covers ::record
   */
  public function testThrowingVolumeStoreStillDenies(): void {
    $database = $this->createMock(Connection::class);
    $database->method('databaseType')->willReturn('sqlite');
    $database->method('merge')->willThrowException(
      new \RuntimeException('kv down'),
    );
    $auditor = $this->auditor(NULL, NULL, $database);
    $auditor->record(McpSealedTokenDenyReason::Malformed, [
      'uid' => 5,
    ]);
    $manager = new McpSealedTokenManager(
      $this->container->get('database'),
      $this->container->get('config.factory'),
      $this->container->get('entity_type.manager'),
      $this->container->get('datetime.time'),
      $this->container->get('uuid'),
      $this->container->get('private_key'),
      $this->container->get('settings'),
      $this->container->get('mcp_sentinel.audit_logger'),
      $auditor,
    );
    $this->assertNull(
      $manager->verify(McpSealedTokenManager::PREFIX . 'forged.not.real'),
    );
  }

  /**
   * Enables the shipped Denied access storm rule without debounce.
   */
  private function enableStormRule(): void {
    $this->config('mcp_sentinel.settings')
      ->set('anomaly_enabled', TRUE)
      ->set('anomaly_rules', [[
        'id'                => 'denied_access_storm',
        'label'             => 'Denied access storm',
        'operation_pattern' => 'denied_access',
        'window_seconds'    => self::STORM_WINDOW,
        'threshold'         => self::STORM_THRESHOLD,
        'debounce_seconds'  => 0,
        'enabled'           => TRUE,
      ],
      ])->save();
    $this->container->get('state')->delete(
      'mcp_sentinel.anomaly_last_alert.denied_access_storm',
    );
  }

  /**
   * Records $n sealed-token denials of the same reason and principal.
   */
  private function flood(McpSealedTokenDenialAuditor $auditor, int $n): void {
    for ($i = 0; $i < $n; $i++) {
      $auditor->record(McpSealedTokenDenyReason::Malformed, [
        'uid' => 5,
      ]);
    }
  }

  /**
   * Builds an auditor.
   *
   * @param \Drupal\mcp_sentinel\Service\McpAuditLogger|null $audit
   *   Audit writer. NULL uses the container logger.
   * @param \Psr\Log\LoggerInterface|null $logger
   *   Fallback logger. NULL uses a test logger.
   * @param \Drupal\Core\Database\Connection|null $database
   *   Volume store. NULL uses the container database.
   */
  private function auditor(
    ?McpAuditLogger $audit = NULL,
    ?LoggerInterface $logger = NULL,
    ?Connection $database = NULL,
  ): McpSealedTokenDenialAuditor {
    return new McpSealedTokenDenialAuditor(
      $audit ?? $this->container->get('mcp_sentinel.audit_logger'),
      $this->container->get('config.factory'),
      $this->container->get('datetime.time'),
      $this->container->get('request_stack'),
      $logger ?? new TestLogger(),
      $this->container->get('keyvalue.expirable'),
      $database ?? $this->container->get('database'),
    );
  }

}
