<?php

declare(strict_types=1);

namespace Drupal\Tests\mcp_sentinel\Kernel;

use ColinODell\PsrTestLogger\TestLogger;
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
   */
  private function auditor(
    ?McpAuditLogger $audit = NULL,
    ?LoggerInterface $logger = NULL,
  ): McpSealedTokenDenialAuditor {
    return new McpSealedTokenDenialAuditor(
      $audit ?? $this->container->get('mcp_sentinel.audit_logger'),
      $this->container->get('config.factory'),
      $this->container->get('datetime.time'),
      $this->container->get('request_stack'),
      $logger ?? new TestLogger(),
      $this->container->get('keyvalue.expirable'),
      $this->container->get('state'),
    );
  }

}
