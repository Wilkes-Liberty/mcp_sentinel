<?php

declare(strict_types=1);

namespace Drupal\mcp_sentinel\Drush\Commands;

use Drupal\Component\Datetime\TimeInterface;
use Drupal\Core\Config\ConfigFactoryInterface;
use Drupal\Core\Database\Connection;
use Drupal\Core\Entity\EntityTypeManagerInterface;
use Drupal\Core\State\StateInterface;
use Drupal\mcp_sentinel\Service\McpAnomalyEvidence;
use Drupal\mcp_sentinel\Service\McpAuditLogger;
use Drupal\mcp_sentinel\Service\McpContentLock;
use Drupal\mcp_sentinel\Service\McpGovernanceReadiness;
use Drupal\mcp_sentinel\Service\McpInstallVerifier;
use Drupal\mcp_sentinel\Service\McpRoleAssertions;
use Drupal\mcp_sentinel\Service\McpUrgentConditions;
use Drupal\mcp_sentinel\Service\McpWebhookQueueManager;
use Drupal\mcp_sentinel\Value\McpLastVerify;
use Drush\Attributes as CLI;
use Drush\Commands\AutowireTrait;
use Drush\Commands\DrushCommands;
use Symfony\Component\DependencyInjection\Attribute\Autowire;

/**
 * Drush commands for MCP Sentinel maintenance and inspection.
 *
 * Most maintenance commands here (audit-purge, lock-clear, webhook-prune) are
 * manual triggers for work that also runs on cron; running them by hand simply
 * performs the same cleanup immediately. The inspection commands (status,
 * verify, audit-verify) report state and use their exit code to signal
 * health: a non-zero exit from audit-verify means whole-history
 * verification was unsuccessful, which includes a tampered row and the
 * documented unsigned prefix. verify fails on a skipped check as well
 * as a finding.
 */
final class McpSentinelCommands extends DrushCommands {

  use AutowireTrait;

  /**
   * Constructs a new McpSentinelCommands object.
   */
  public function __construct(
    private readonly ConfigFactoryInterface $configFactory,
    #[Autowire(service: 'mcp_sentinel.audit_logger')]
    private readonly McpAuditLogger $auditLogger,
    #[Autowire(service: 'mcp_sentinel.content_lock')]
    private readonly McpContentLock $contentLock,
    #[Autowire(service: 'database')]
    private readonly Connection $database,
    #[Autowire(service: 'entity_type.manager')]
    private readonly EntityTypeManagerInterface $entityTypeManager,
    #[Autowire(service: 'mcp_sentinel.webhook_queue_manager')]
    private readonly McpWebhookQueueManager $webhookQueueManager,
    #[Autowire(service: 'state')]
    private readonly StateInterface $state,
    #[Autowire(service: 'datetime.time')]
    private readonly TimeInterface $time,
    #[Autowire(service: 'mcp_sentinel.urgent_conditions')]
    private readonly McpUrgentConditions $urgentConditions,
    #[Autowire(service: 'mcp_sentinel.role_assertions')]
    private readonly McpRoleAssertions $roleAssertions,
    #[Autowire(service: 'mcp_sentinel.governance_readiness')]
    private readonly McpGovernanceReadiness $governanceReadiness,
    #[Autowire(service: 'mcp_sentinel.install_verifier')]
    private readonly McpInstallVerifier $installVerifier,
    #[Autowire(service: 'mcp_sentinel.anomaly_evidence')]
    private readonly McpAnomalyEvidence $anomalyEvidence,
  ) {
    parent::__construct();
  }

  /**
   * Verify that this install carries the secure, tenant-neutral floor.
   *
   * Posture checks always run and never write. Hostile-input probes run
   * only with --live and also never persist: they decide through
   * validate() / access / the redirect classifier. A skipped check
   * fails the run; a not-applicable check does not.
   */
  #[CLI\Command(name: 'mcp-sentinel:verify', aliases: ['mcps:verify'])]
  #[CLI\Option(name: 'live', description: 'Also run the hostile-input probes (still no writes).')]
  #[CLI\Option(name: 'content-target', description: 'UUID of an existing node for the live-content-edit probe.')]
  #[CLI\Option(name: 'bundle', description: 'Node type for the in-memory draft and publish probes.')]
  #[CLI\Option(name: 'json', description: 'Print the evidence document as JSON.')]
  #[CLI\Usage(name: 'drush mcp-sentinel:verify', description: 'Run the read-only posture checks.')]
  #[CLI\Usage(name: 'drush mcp-sentinel:verify --live', description: 'Also run the hostile-input probes; nothing is saved.')]
  #[CLI\Usage(name: 'drush mcp-sentinel:verify --live --content-target=UUID --json', description: 'Live probes plus JSON evidence.')]
  public function verify(
    array $options = [
      'live' => FALSE,
      'content-target' => NULL,
      'bundle' => NULL,
      'json' => FALSE,
    ],
  ): int {
    $result = $this->installVerifier->verify(
      (bool) $options['live'],
      isset($options['content-target']) && $options['content-target'] !== ''
        ? (string) $options['content-target']
        : NULL,
      isset($options['bundle']) && $options['bundle'] !== ''
        ? (string) $options['bundle']
        : NULL,
    );

    if (!empty($options['json'])) {
      $this->output()->writeln(
        (string) json_encode($result->toArray(), JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES),
      );
      return $result->isOk() ? self::EXIT_SUCCESS : self::EXIT_FAILURE;
    }

    $this->io()->title('MCP Sentinel verify');
    $rows = [];
    foreach ($result->checks() as $check) {
      $detail = $check->findings() === []
        ? ''
        : implode(' ', $check->findings());
      $rows[] = [
        $check->id(),
        strtoupper($check->status()),
        $check->title(),
        $detail,
        implode(',', $check->evidenceIds()),
      ];
    }
    $this->io()->table(['Check', 'Status', 'Claim', 'Findings', 'Evidence'], $rows);

    $summary = $result->summary();
    $this->output()->writeln(sprintf(
      'Summary: %d pass, %d fail, %d skipped, %d n/a. Mode=%s.',
      $summary['pass'],
      $summary['fail'],
      $summary['skipped'],
      $summary['notApplicable'],
      $result->mode(),
    ));
    foreach ($result->residuals() as $residual) {
      $this->output()->writeln(sprintf(
        'Residual %s (%s): %s',
        $residual['id'],
        $residual['status'],
        $residual['detail'],
      ));
    }

    if (!$result->isOk()) {
      $this->logger()->error('Install verification failed. Skipped checks fail the run; they are not passes.');
      return self::EXIT_FAILURE;
    }
    $this->logger()->notice('Install verification passed. Residuals above are managed, not solved.');
    return self::EXIT_SUCCESS;
  }

  /**
   * Show a summary of the current MCP Sentinel configuration and state.
   */
  #[CLI\Command(name: 'mcp-sentinel:status', aliases: ['mcps:status'])]
  #[CLI\Usage(name: 'drush mcp-sentinel:status', description: 'Print the source-contract readiness, active policy, audit, and lock state.')]
  public function status(): int {
    $config = $this->configFactory->get('mcp_sentinel.settings');
    $bool = static fn(?bool $v): string => $v ? 'yes' : 'no';
    $list = static fn(?array $v): string => $v ? implode(', ', $v) : '(none)';

    $audit_count = (int) $this->database->select('audit_chain_log', 'l')
      ->condition('l.channel', McpAuditLogger::READ_CHANNELS, 'IN')
      ->countQuery()->execute()->fetchField();
    $lock_count = (int) $this->database->select('mcp_sentinel_content_locks')->countQuery()->execute()->fetchField();

    $enabled_webhook_ids = [];
    foreach ((array) ($config->get('webhook_endpoints') ?? []) as $endpoint) {
      if (!empty($endpoint['enabled'])) {
        $id = trim((string) ($endpoint['id'] ?? ''));
        $enabled_webhook_ids[] = $id !== '' ? $id : '(unnamed)';
      }
    }

    $rows = [
      ['MCP access enabled', $bool($config->get('enabled'))],
      ['Audit logging', $bool($config->get('audit_enabled'))],
      ['Log reads', $bool($config->get('audit_log_reads'))],
      ['Audit retention (days)', (string) ((int) $config->get('audit_retention_days'))],
      ['Audit log entries', (string) $audit_count],
      [
        'Webhook endpoints',
        $enabled_webhook_ids === []
          ? '0 enabled'
          : sprintf(
            '%d enabled (%s)',
            count($enabled_webhook_ids),
            implode(', ', $enabled_webhook_ids),
        ),
      ],
      ['Active content locks', (string) $lock_count],
    ];
    $rows[] = ['Governed roles', $list($config->get('governed_roles'))];
    // OAuth agent-channel settings (Phase 2).
    $oauthClients = $config->get('agent_oauth_clients') ?? [];
    $oauthScopes = $config->get('agent_scopes') ?? [];
    $rows[] = [
      'OAuth agent channel',
      sprintf(
        'clients=%s | scopes=%s | role_fallback=%s',
        $oauthClients ? implode(',', $oauthClients) : '(none — not production ready)',
        $oauthScopes ? implode(',', $oauthScopes) : '(none)',
        $bool($config->get('governed_role_fallback')),
      ),
    ];

    // Config governance posture — surfaced explicitly so the report never
    // implies config governance is live when it is not (never fail open). A
    // critical config_governance condition flips the command's exit code.
    $conditions = $this->urgentConditions->evaluate();
    $configCondition = NULL;
    foreach ($conditions as $condition) {
      if ($condition['key'] === 'config_governance') {
        $configCondition = $condition;
        break;
      }
    }
    $rows[] = [
      'Config governance',
      $configCondition === NULL
        ? 'live'
        : strtoupper((string) $configCondition['severity']) . ': ' . $configCondition['message'],
    ];

    // Reuse the same typed contract evaluated by the runtime readiness route,
    // governed Tools, settings page, and install requirements. This is only a
    // source wiring/availability claim; it does not claim policy
    // effectiveness, audit-chain verification, or hosted readiness.
    $contract = $this->governanceReadiness->contractStatus();
    $rows[] = [
      'Source governance contract',
      $contract->isReady()
        ? 'ready (source wiring and availability only)'
        : 'NOT READY: ' . $contract->reason()->value,
    ];

    $output = $this->output();
    $this->io()->title('MCP Sentinel status');
    $this->io()->table(['Setting', 'Value'], $rows);

    /** @var \Drupal\mcp_sentinel\McpPolicyProfileInterface[] $profiles */
    $profiles = $this->entityTypeManager->getStorage('mcp_policy_profile')->loadMultiple();
    if ($profiles) {
      $output->writeln('');
      foreach ($profiles as $profile) {
        $output->writeln(sprintf(
          'Profile %s (roles: %s) read=%d write=%d delete=%d gql_query=%d gql_mut=%d cfg_read=%d cfg_write=%d deny_pub=%d redacted=[%s]',
          $profile->id(),
          $profile->getRoles() ? implode(',', $profile->getRoles()) : 'default',
          (int) $profile->allowsRead(),
          (int) $profile->allowsWrite(),
          (int) $profile->allowsDelete(),
          (int) $profile->allowsGraphqlQueries(),
          (int) $profile->allowsGraphqlMutations(),
          (int) $profile->allowsConfigRead(),
          (int) $profile->allowsConfigWrite(),
          (int) $profile->deniesPublish(),
          implode(',', $profile->getRedactedFields()),
        ));
      }
    }

    // Non-zero exit whenever the source contract or config-governance floor is
    // not ready so deployment and monitoring cannot mistake partial wiring for
    // governed service availability.
    if (!$contract->isReady()
      || ($configCondition !== NULL && $configCondition['severity'] === 'critical')) {
      return self::EXIT_FAILURE;
    }

    return self::EXIT_SUCCESS;
  }

  /**
   * Check audit log entries against the configured retention period.
   */
  #[CLI\Command(name: 'mcp-sentinel:audit-purge', aliases: ['mcps:audit-purge'])]
  #[CLI\Usage(name: 'drush mcp-sentinel:audit-purge', description: 'Check audit retention now (also runs on cron). Audit Chain 1.8.0 and later keeps expired entries.')]
  public function auditPurge(): int {
    $retention = (int) $this->configFactory->get('mcp_sentinel.settings')->get('audit_retention_days');
    if ($retention <= 0) {
      $this->logger()->notice('Audit retention has no target (0). Nothing to check.');
      return self::EXIT_SUCCESS;
    }
    $deleted = $this->auditLogger->pruneOldEntries();
    if ($deleted === 0) {
      $this->logger()->notice(sprintf('No audit log entries were deleted. Audit Chain 1.8.0 and later keeps entries older than %d days to preserve the hash chain.', $retention));
      return self::EXIT_SUCCESS;
    }
    $this->logger()->notice(sprintf('Purged %d audit log entr%s older than %d days.', $deleted, $deleted === 1 ? 'y' : 'ies', $retention));
    return self::EXIT_SUCCESS;
  }

  /**
   * Release all expired content locks.
   */
  #[CLI\Command(name: 'mcp-sentinel:lock-clear', aliases: ['mcps:lock-clear'])]
  #[CLI\Usage(name: 'drush mcp-sentinel:lock-clear', description: 'Release expired content locks now (also runs on cron).')]
  public function lockClear(): int {
    $released = $this->contentLock->releaseExpired();
    $this->logger()->notice(sprintf('Released %d expired content lock%s.', $released, $released === 1 ? '' : 's'));
    return self::EXIT_SUCCESS;
  }

  /**
   * Prune webhook delivery log rows older than the retention period.
   */
  #[CLI\Command(name: 'mcp-sentinel:webhook-prune', aliases: ['mcps:webhook-prune'])]
  #[CLI\Usage(name: 'drush mcp-sentinel:webhook-prune', description: 'Delete webhook delivery rows past the retention window (also runs on cron).')]
  public function webhookPrune(): int {
    $pruned = $this->webhookQueueManager->pruneOldDeliveries();
    $this->logger()->notice(sprintf('Pruned %d webhook delivery row%s.', $pruned, $pruned === 1 ? '' : 's'));
    return self::EXIT_SUCCESS;
  }

  /**
   * Re-enqueue a webhook delivery row for another delivery attempt.
   *
   * Resets the row to 'pending' and re-queues it so the worker replays the
   * stored payload byte-for-byte. Exits with a failure code when no positive
   * delivery ID is given, the row is held or discarded, the event name is
   * not live, or the row/endpoint no longer exists.
   */
  #[CLI\Command(name: 'mcp-sentinel:webhook-replay', aliases: ['mcps:webhook-replay'])]
  #[CLI\Argument(name: 'deliveryId', description: 'Delivery log row ID to replay.')]
  #[CLI\Usage(name: 'drush mcp-sentinel:webhook-replay 42', description: 'Reset delivery 42 to pending and re-queue it.')]
  public function webhookReplay(int $deliveryId = 0): int {
    if ($deliveryId <= 0) {
      $this->logger()->error('Provide a positive delivery row ID, e.g. drush mcp-sentinel:webhook-replay 42.');
      return self::EXIT_FAILURE;
    }
    if (!$this->webhookQueueManager->replayDelivery($deliveryId)) {
      $hold = $this->webhookQueueManager->replayHoldStatus($deliveryId);
      $refused = $this->webhookQueueManager->refusedReplayEventName($deliveryId);
      if ($hold !== NULL) {
        $this->logger()->error(sprintf(
          'Delivery %d could not be replayed (%s).',
          $deliveryId,
          $hold,
        ));
      }
      elseif ($refused !== NULL) {
        $this->logger()->error(sprintf(
          'Delivery %d could not be replayed: event name %s was refused.',
          $deliveryId,
          $refused,
        ));
      }
      else {
        $this->logger()->error(sprintf(
          'Delivery %d not found or its endpoint is no longer configured.',
          $deliveryId,
        ));
      }
      return self::EXIT_FAILURE;
    }
    $this->logger()->notice(sprintf('Delivery %d reset to pending and re-queued for replay.', $deliveryId));
    return self::EXIT_SUCCESS;
  }

  /**
   * Verify the tamper-evident hash chain of the audit log.
   *
   * Walks all audit rows in insertion order, recomputing each row's SHA-256
   * hash from its stored prev_hash and canonical content. Prints OK if the
   * chain is intact. A documented unsigned prefix, or a disclosed historical
   * exception whose recovery successor verifies, is a warning. Any other
   * failure names the first broken link. Exits non-zero whenever
   * whole-history verification is unsuccessful, including those two cases.
   *
   * The outcome is also persisted to the 'mcp_sentinel.last_verify' state key
   * so the dashboard chain-integrity widget reflects this run without having to
   * re-walk the whole log on every page load.
   */
  #[CLI\Command(name: 'mcp-sentinel:audit-verify', aliases: ['mcps:audit-verify'])]
  #[CLI\Usage(name: 'drush mcp-sentinel:audit-verify', description: 'Verify the tamper-evident audit log hash chain.')]
  public function auditVerify(): int {
    $result = $this->auditLogger->verifyChain();

    // Persist the verification outcome so the dashboard chain-integrity widget
    // (McpMetrics::chainIntegrity()) and the urgent-conditions alert reflect
    // this run without re-running the full walk on every request.
    //
    // The dashboard "Verify now" action writes this same state key with the
    // same shape so the widget stays live.
    // Shape read by chainIntegrity(): ok, broken_at, time (-> verified_at),
    // unsigned_prefix and historical_exception.
    $rowCount = (int) $this->database
      ->select('audit_chain_log', 'l')
      ->condition('l.channel', McpAuditLogger::READ_CHANNELS, 'IN')
      ->countQuery()
      ->execute()
      ->fetchField();
    $successor = $this->auditLogger->recoverySuccessor();
    $stored = McpLastVerify::fromVerifyResult($result, $rowCount, $this->time->getRequestTime(), $successor);
    $this->state->set('mcp_sentinel.last_verify', $stored);

    if ($stored['ok']) {
      $this->logger()->notice('Audit log hash chain OK — no tampering detected.');
      return self::EXIT_SUCCESS;
    }
    if (McpLastVerify::isDocumentedUnsignedPrefix($stored)) {
      $this->logger()->warning(sprintf(
        'Audit log documented unsigned prefix — %d entries through row id %d were hashed with unkeyed SHA-256 and are not cryptographically verifiable. Those rows stay in the log. Do not re-sign them and do not delete them. Whole-history verification stays unsuccessful.',
        (int) $result['unkeyed_rows'],
        (int) ($result['unkeyed_through'] ?? 0),
      ));
      return self::EXIT_FAILURE;
    }
    if (McpLastVerify::isDocumentedHistoricalException($stored)) {
      $this->logger()->warning(sprintf(
        'Audit log documented historical exception at row id %d. Recovery successor %s verifies. The preserved rows stay in the log. This is not a new break. Whole-history verification stays unsuccessful.',
        (int) $result['broken_at'],
        (string) ($successor['segment_id'] ?? ''),
      ));
      return self::EXIT_FAILURE;
    }
    $this->logger()->error(sprintf(
      'Audit log hash chain BROKEN at row id %d. One or more rows have been tampered with.',
      (int) $result['broken_at'],
    ));
    return self::EXIT_FAILURE;
  }

  /**
   * Summarize denied_access rows in a lookback window.
   *
   * Read-only. Groups by host, client, Origin, IP, and reason code so an
   * operator can triage a denied-access storm on this site. The run is
   * itself written to the audit chain; the summary is not printed if that
   * write fails. Never prints tokens, Authorization headers, or bodies.
   *
   * A prefix pattern such as `denied*` on an anomaly rule would also
   * count these `denied_access_summary` rows. The shipped storm rule
   * matches `denied_access` exactly.
   *
   * @param array<string, mixed> $options
   *   Command options.
   */
  #[CLI\Command(name: 'mcp-sentinel:denied-access-summary', aliases: ['mcps:denied-access-summary'])]
  #[CLI\Option(name: 'window-seconds', description: 'Lookback window in seconds (1..604800, default 300).')]
  #[CLI\Option(name: 'top', description: 'Maximum groups to print (1..32, default 8).')]
  #[CLI\Option(name: 'json', description: 'Print the summary as JSON.')]
  #[CLI\Usage(name: 'drush mcp-sentinel:denied-access-summary', description: 'Summarize denied_access rows in the last 300 seconds.')]
  #[CLI\Usage(name: 'drush mcp-sentinel:denied-access-summary --window-seconds=3600 --json', description: 'One-hour window as JSON.')]
  public function deniedAccessSummary(
    array $options = [
      'window-seconds' => 300,
      'top' => 8,
      'json' => FALSE,
    ],
  ): int {
    $window = (int) $options['window-seconds'];
    $top = (int) $options['top'];
    if ($window < 1 || $window > McpAnomalyEvidence::WINDOW_MAX) {
      return $this->refuseDeniedAccessSummary(
        $window,
        'invalid_window',
        sprintf(
          'window-seconds must be an integer from 1 to %d.',
          McpAnomalyEvidence::WINDOW_MAX,
        ),
      );
    }
    if ($top < 1 || $top > McpAnomalyEvidence::TOP_MAX) {
      return $this->refuseDeniedAccessSummary(
        $window,
        'invalid_top',
        sprintf(
          'top must be an integer from 1 to %d.',
          McpAnomalyEvidence::TOP_MAX,
        ),
      );
    }

    try {
      $summary = $this->anomalyEvidence->deniedAccessSummary($window, $top);
    }
    catch (\Throwable) {
      try {
        $this->anomalyEvidence->auditOperatorSummary($window, 0, 0, 'error');
      }
      catch (\Throwable) {
        $this->logger()->error('Denied-access summary failed and was not audited; nothing was printed.');
        return self::EXIT_FAILURE;
      }
      $this->logger()->error('Denied-access summary failed; nothing was printed.');
      return self::EXIT_FAILURE;
    }
    try {
      $this->anomalyEvidence->auditOperatorSummary(
        $window,
        $summary['count'],
        count($summary['groups']),
        'read',
      );
    }
    catch (\Throwable) {
      $this->logger()->error('Denied-access summary was not printed because the audit write failed.');
      return self::EXIT_FAILURE;
    }

    if (!empty($options['json'])) {
      return $this->writeDeniedAccessSummaryJson($summary);
    }

    $site = $summary['site'];
    $this->output()->writeln('Site: ' . $site['site']);
    $this->output()->writeln('Host: ' . $site['host']);
    $this->output()->writeln('Environment: ' . $site['environment']);
    $this->output()->writeln('Window: ' . $summary['window_seconds'] . ' s');
    if ($summary['truncated']) {
      $this->output()->writeln(sprintf(
        'Count: %d (scanned %d, truncated)',
        $summary['count'],
        $summary['scanned'],
      ));
    }
    else {
      $this->output()->writeln('Count: ' . $summary['count']);
    }
    $this->output()->writeln('Groups (host, client, origin, ip, reason):');
    if ($summary['groups'] === []) {
      $this->output()->writeln('- ' . McpAnomalyEvidence::MISSING);
      return self::EXIT_SUCCESS;
    }
    foreach ($summary['groups'] as $group) {
      $this->output()->writeln(sprintf(
        '- host=%s client=%s mcp_client=%s (self-reported) origin=%s ip=%s reason=%s count=%d',
        $group['host'],
        $group['client'],
        $group['mcp_client'],
        $group['origin'],
        $group['ip'],
        $group['reason'],
        $group['count'],
      ));
    }
    return self::EXIT_SUCCESS;
  }

  /**
   * Audits a refused summary and prints nothing.
   */
  private function refuseDeniedAccessSummary(
    int $window,
    string $outcome,
    string $message,
  ): int {
    try {
      $this->anomalyEvidence->auditOperatorSummary($window, 0, 0, $outcome);
    }
    catch (\Throwable) {
      $this->logger()->error('Denied-access summary refusal was not audited; nothing was printed.');
      return self::EXIT_FAILURE;
    }
    $this->logger()->error($message);
    return self::EXIT_FAILURE;
  }

  /**
   * Prints the summary as JSON, or nothing on encode failure.
   *
   * @param array<string, mixed> $summary
   *   Denied-access summary.
   */
  private function writeDeniedAccessSummaryJson(array $summary): int {
    try {
      $json = json_encode(
        $summary,
        JSON_PRETTY_PRINT
        | JSON_UNESCAPED_SLASHES
        | JSON_INVALID_UTF8_SUBSTITUTE
        | JSON_THROW_ON_ERROR,
      );
    }
    catch (\JsonException) {
      $this->logger()->error('Denied-access summary JSON encoding failed; nothing was printed.');
      return self::EXIT_FAILURE;
    }
    $this->output()->writeln($json);
    return self::EXIT_SUCCESS;
  }

  /**
   * Assert that no governed role holds an escape-hatch permission.
   *
   * The deploy-time gate for #65. Exits non-zero on any violation so a pipeline
   * step fails on it: a permission grant that walks around the policy is
   * usually introduced by a config import, which is exactly the moment nobody
   * is reading the status report.
   */
  #[CLI\Command(name: 'mcp-sentinel:role-audit', aliases: ['mcps:role-audit'])]
  #[CLI\Usage(name: 'drush mcp-sentinel:role-audit', description: 'Fail if a governed role holds a permission its policy profile forbids.')]
  public function roleAudit(): int {
    $violations = $this->roleAssertions->violations();

    if ($violations === []) {
      $this->logger()->notice('No governed role holds a forbidden permission.');
      return self::EXIT_SUCCESS;
    }

    foreach ($violations as $violation) {
      $this->logger()->error($this->roleAssertions->describe($violation));
    }
    return self::EXIT_FAILURE;
  }

}
