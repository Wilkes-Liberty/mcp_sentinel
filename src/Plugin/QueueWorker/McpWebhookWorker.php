<?php

declare(strict_types=1);

namespace Drupal\mcp_sentinel\Plugin\QueueWorker;

use Drupal\Component\Datetime\TimeInterface;
use Drupal\Core\Database\Connection;
use Drupal\Core\Plugin\ContainerFactoryPluginInterface;
use Drupal\Core\Queue\Attribute\QueueWorker;
use Drupal\Core\Queue\QueueWorkerBase;
use Drupal\Core\StringTranslation\TranslatableMarkup;
use Drupal\key\KeyRepositoryInterface;
use Drupal\mcp_sentinel\McpWebhookEvents;
use Drupal\mcp_sentinel\Service\McpJobScopeHandle;
use Drupal\mcp_sentinel\Service\McpPrincipalContextJob;
use Drupal\mcp_sentinel\Service\McpWebhookQueueManager;
use Drupal\mcp_sentinel\Value\McpStoredValue;
use GuzzleHttp\ClientInterface;
use Psr\Log\LoggerInterface;
use Symfony\Component\DependencyInjection\ContainerInterface;

/**
 * Processes MCP webhook deliveries with retry, backoff and an SSRF guard.
 *
 * Each queue item references a row in mcp_sentinel_webhook_delivery. The worker
 * atomically claims the row via an in_progress status update before POSTing
 * (preventing double-send on concurrent workers). It enforces HTTPS at send
 * time, resolves the hostname ONCE, validates resolved IPs against the SSRF
 * guard, then pins the validated IP via CURLOPT_RESOLVE so the TCP connection
 * goes to the exact IP that passed the check (defeating DNS-rebind TOCTOU).
 * Payloads are stored in the delivery row at enqueue time and re-sent byte-
 * for-byte on replay. Newly queued bodies include a string delivery_id.
 * Each attempt adds a send-time X-MCP-Timestamp, the
 * X-MCP-Delivery row id and an X-MCP-Signature-256 over both.
 */
#[QueueWorker(
  id: 'mcp_sentinel_webhook_delivery',
  title: new TranslatableMarkup('MCP Sentinel webhook delivery'),
  cron: ['time' => 30],
)]
final class McpWebhookWorker extends QueueWorkerBase implements ContainerFactoryPluginInterface {

  /**
   * Maximum delivery attempts before marking a permanent failure.
   */
  private const MAX_ATTEMPTS = 5;

  /**
   * Per-attempt backoff in seconds: 30 s, 5 min, 30 min, 2 h, 8 h.
   */
  private const BACKOFF = [30, 300, 1800, 7200, 28800];

  /**
   * PHPUnit-only: skip the pre-claim hold check.
   */
  public const WEAKEN_SKIP_PRE_CLAIM_CHECK = 'skip_pre_claim_check';

  /**
   * PHPUnit-only: skip the post-claim hold re-check.
   */
  public const WEAKEN_SKIP_POST_CLAIM_RECHECK = 'skip_post_claim_recheck';

  /**
   * PHPUnit-only: skip the in_progress status guard on retry writes.
   */
  public const WEAKEN_SKIP_RETRY_STATUS_GUARD = 'skip_retry_status_guard';

  /**
   * Test-only weaken flags. Empty in production.
   *
   * Stays non-private: DependencySerializationTrait cannot
   * serialize private properties on this plugin.
   *
   * @var array<string, true>
   *
   * @internal
   */
  protected array $weakenForTest = [];

  /**
   * PHPUnit-only callback between the pre-claim check and the claim.
   *
   * Stays non-private: DependencySerializationTrait cannot
   * serialize private properties on this plugin.
   *
   * @internal
   */
  protected ?\Closure $betweenCheckAndClaimForTest = NULL;

  /**
   * PHPUnit-only callback after the post-claim re-check, before POST.
   *
   * Stays non-private: DependencySerializationTrait cannot
   * serialize private properties on this plugin.
   *
   * @internal
   */
  protected ?\Closure $afterClaimForTest = NULL;

  /**
   * Returns the backoff delay (seconds) before the given attempt's retry.
   *
   * @param int $attempt
   *   The 1-based number of the just-completed attempt.
   *
   * @return int
   *   The number of seconds to wait before the next attempt.
   */
  public static function backoffSeconds(int $attempt): int {
    $index = max(0, min($attempt - 1, count(self::BACKOFF) - 1));
    return self::BACKOFF[$index];
  }

  /**
   * Computes the X-MCP-Signature-256 header value for one delivery attempt.
   *
   * HMAC-SHA256 over "{timestamp}.{body}", so a receiver can check the send
   * time and the body with one comparison. Public and static so the format
   * has a single definition that receivers and tests can match.
   *
   * @param string $secret
   *   The endpoint's signing secret.
   * @param string $timestamp
   *   The X-MCP-Timestamp value (unix seconds at send time).
   * @param string $body
   *   The raw request body.
   *
   * @return string
   *   "sha256=" followed by the lowercase hex digest.
   */
  public static function timestampedSignature(string $secret, string $timestamp, string $body): string {
    return 'sha256=' . hash_hmac('sha256', $timestamp . '.' . $body, $secret);
  }

  /**
   * Determines whether an IP address is in a private/reserved/loopback range.
   *
   * Public and static so the SSRF policy is unit-testable in isolation.
   *
   * @param string $ip
   *   The IP address (v4 or v6).
   *
   * @return bool
   *   TRUE if the IP is internal, link-local, loopback or otherwise reserved.
   */
  public static function ipIsInternal(string $ip): bool {
    $public = filter_var(
      $ip,
      FILTER_VALIDATE_IP,
      FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE,
    );
    return $public === FALSE;
  }

  /**
   * Classifies a set of resolved IPs (v4 and v6) against the SSRF guard.
   *
   * Pure and static so the resolution-handling policy is unit-testable without
   * mocking DNS. Given the list of IP addresses a hostname resolved to (any mix
   * of IPv4 A records and IPv6 AAAA records), it applies the fail-closed rule:
   * if ANY resolved IP is internal/reserved the whole destination is blocked
   * (an attacker returning a mix of public and private addresses must not slip
   * the private one through). Otherwise it returns the first public IP so the
   * caller can pin it via CURLOPT_RESOLVE.
   *
   * @param string[] $ips
   *   The list of resolved IP addresses (IPv4 and/or IPv6).
   *
   * @return string|false|null
   *   NULL when any resolved IP is internal (SSRF-blocked); the first public IP
   *   string when all resolved IPs are public; FALSE when the list is empty
   *   (nothing resolved — the caller lets the HTTP layer fail it normally).
   */
  public static function classifyResolvedIps(array $ips): string|false|null {
    $validatedIp = FALSE;
    foreach ($ips as $ip) {
      if ($ip === '') {
        continue;
      }
      if (self::ipIsInternal($ip)) {
        // Any internal IP in the result set blocks the whole request.
        return NULL;
      }
      if ($validatedIp === FALSE) {
        // Capture the first public IP to pin via CURLOPT_RESOLVE.
        $validatedIp = $ip;
      }
    }
    return $validatedIp;
  }

  /**
   * Builds the CURLOPT_RESOLVE pin entry for a host/port/IP triple.
   *
   * The CURLOPT_RESOLVE format is "host:port:address"; for an IPv6 literal the
   * address must be wrapped in square brackets ("host:port:[::1]"). This helper
   * applies the correct bracket format so an AAAA-resolved IPv6 destination is
   * pinned the same way the IPv4 path pins its address.
   *
   * @param string $host
   *   The request hostname.
   * @param int $port
   *   The request port.
   * @param string $ip
   *   The validated public IP (v4 or v6) to pin.
   *
   * @return string
   *   The CURLOPT_RESOLVE entry string.
   */
  public static function curlResolveEntry(string $host, int $port, string $ip): string {
    // An IPv6 literal (contains a colon) must be bracketed for CURLOPT_RESOLVE.
    $pinned = str_contains($ip, ':') ? '[' . $ip . ']' : $ip;
    return "{$host}:{$port}:{$pinned}";
  }

  /**
   * Constructs a new McpWebhookWorker.
   *
   * The injected services are protected and NOT readonly, both deliberately.
   * PluginBase brings in DependencySerializationTrait, whose __wakeup() cannot
   * restore a private property declared in a child class — and on PHP below
   * 8.4 cannot reinitialize a readonly one either, because it is out of the
   * declaring scope. A queue worker is serialized into the queue and woken on
   * the other side, so either modifier means the database connection and HTTP
   * client come back unusable at the point of use rather than at the point of
   * the mistake. menu_autopilot 1.0.1 fixed the same defect on a form.
   *
   * @param array $configuration
   *   The plugin configuration.
   * @param string $plugin_id
   *   The plugin ID.
   * @param mixed $plugin_definition
   *   The plugin definition.
   * @param \Drupal\Core\Database\Connection $database
   *   The database connection.
   * @param \GuzzleHttp\ClientInterface $httpClient
   *   The HTTP client.
   * @param \Drupal\key\KeyRepositoryInterface $keyRepository
   *   The key repository for resolving signing secrets.
   * @param \Drupal\Component\Datetime\TimeInterface $time
   *   The time service.
   * @param \Psr\Log\LoggerInterface $logger
   *   The MCP Sentinel logger channel.
   * @param \Drupal\mcp_sentinel\Service\McpPrincipalContextJob $principalJob
   *   Internal job-boundary overlay (per queue item).
   * @param \Drupal\mcp_sentinel\Service\McpWebhookQueueManager $webhookQueue
   *   Hold decisions and audited hold writes.
   */
  public function __construct(
    array $configuration,
    $plugin_id,
    $plugin_definition,
    protected Connection $database,
    protected ClientInterface $httpClient,
    protected KeyRepositoryInterface $keyRepository,
    protected TimeInterface $time,
    protected LoggerInterface $logger,
    protected McpPrincipalContextJob $principalJob,
    protected McpWebhookQueueManager $webhookQueue,
  ) {
    parent::__construct($configuration, $plugin_id, $plugin_definition);
  }

  /**
   * {@inheritdoc}
   */
  public static function create(
    ContainerInterface $container,
    array $configuration,
    $plugin_id,
    $plugin_definition,
  ): static {
    return new static(
      $configuration,
      $plugin_id,
      $plugin_definition,
      $container->get('database'),
      $container->get('http_client'),
      $container->get('key.repository'),
      $container->get('datetime.time'),
      $container->get('logger.channel.mcp_sentinel'),
      $container->get('mcp_sentinel.principal_context_job'),
      $container->get('mcp_sentinel.webhook_queue_manager'),
    );
  }

  /**
   * {@inheritdoc}
   */
  public function processItem(mixed $data): void {
    $handle = $this->beginJobScope($data);
    try {
      $this->processClaimedItem($data);
    }
    finally {
      $this->principalJob->release($handle);
    }
  }

  /**
   * Opens the deny-only overlay, carrying kill-check keys when present.
   *
   * @param mixed $data
   *   Queue item payload.
   *
   * @return \Drupal\mcp_sentinel\Service\McpJobScopeHandle
   *   Overlay handle.
   */
  private function beginJobScope(mixed $data): McpJobScopeHandle {
    $principalKey = '';
    $humanKey = '';
    $tenant = '';
    if (is_array($data)) {
      $item = $this->stringKeyed($data);
      $principalKey = trim(McpStoredValue::string($item['principal_key'] ?? ''));
      $humanKey = trim(McpStoredValue::string($item['human_key'] ?? ''));
      $tenant = trim(McpStoredValue::string($item['tenant'] ?? ''));
    }
    if ($principalKey !== '' || $humanKey !== '' || $tenant !== '') {
      return $this->principalJob->beginCarrying($principalKey, $humanKey, $tenant);
    }
    return $this->principalJob->begin();
  }

  /**
   * Processes one delivery under the deny-only job overlay.
   *
   * @param mixed $data
   *   The queue item payload.
   */
  private function processClaimedItem(mixed $data): void {
    $item = $this->stringKeyed(is_array($data) ? $data : []);
    $deliveryId = McpStoredValue::int($item['delivery_id'] ?? 0);
    $row = $this->loadRow($deliveryId);
    if ($row === NULL) {
      return;
    }
    $status = McpStoredValue::string($row['status'] ?? '');
    if (in_array($status, [
      'sent',
      McpWebhookQueueManager::STATUS_FAILED,
      'failed_ssrf',
      'failed_redirect',
      'failed_key',
      McpWebhookQueueManager::STATUS_HELD,
      McpWebhookQueueManager::STATUS_DISCARDED,
    ], TRUE)) {
      // Terminal or held: already delivered, failed, held, or discarded.
      return;
    }
    // in_progress rows were claimed by another worker; skip without re-sending.
    if ($status === 'in_progress') {
      return;
    }

    $fromItem = $item;
    $checkRow = $this->itemMergedRow($row, $fromItem);
    if (!$this->weakened(self::WEAKEN_SKIP_PRE_CLAIM_CHECK)
      && $this->shouldHoldStoredOrItem($row, $checkRow)) {
      $this->webhookQueue->markHeld($deliveryId);
      return;
    }

    if (is_callable($this->betweenCheckAndClaimForTest)) {
      ($this->betweenCheckAndClaimForTest)();
    }

    $attempts = McpStoredValue::int($row['attempts'] ?? 0);
    if ($attempts >= self::MAX_ATTEMPTS) {
      $this->updateRow($deliveryId, McpWebhookQueueManager::STATUS_FAILED, NULL, 'Max attempts reached.', $attempts);
      return;
    }

    // A row inserted by import or hand can carry an unknown name.
    // Do not POST it. The row is the source of truth; the item is
    // the fallback for a legacy empty column.
    $eventName = McpStoredValue::string($row['event_name'] ?? '');
    if ($eventName === '') {
      $eventName = McpStoredValue::string($item['event_name'] ?? '');
    }
    if (!McpWebhookEvents::isLive($eventName)) {
      $this->webhookQueue->auditRefusedEventName(
        $eventName,
        McpWebhookQueueManager::SURFACE_WORKER,
        $deliveryId,
        McpStoredValue::string($row['endpoint_id'] ?? ''),
      );
      $this->updateRow(
        $deliveryId,
        McpWebhookQueueManager::STATUS_FAILED,
        NULL,
        McpWebhookQueueManager::REASON_UNKNOWN_EVENT,
        $attempts,
      );
      return;
    }

    // A row whose next_attempt has not yet arrived is not-yet-due; return
    // without re-queuing. The hook_cron scan re-enqueues when due so there is
    // no busy-loop from RequeueException.
    $next = $row['next_attempt'] !== NULL ? McpStoredValue::int($row['next_attempt']) : 0;
    if ($next > $this->time->getRequestTime()) {
      return;
    }

    $endpointRaw = $item['endpoint'] ?? [];
    $endpoint = is_array($endpointRaw) ? $this->stringKeyed($endpointRaw) : [];
    $url = McpStoredValue::string($endpoint['url'] ?? '');

    // Enforce HTTPS at the worker (sender) level, not just at enqueue.
    // A row can be replayed or directly inserted after an operator edits an
    // endpoint — catching it here prevents cleartext sends.
    if (!str_starts_with($url, 'https://')) {
      $this->updateRow($deliveryId, 'failed_ssrf', NULL,
        'HTTPS required: URL scheme is not https.', $attempts);
      $this->logger->error(
        'Webhook blocked for delivery @id: URL must use HTTPS (got @url).',
        ['@id' => $deliveryId, '@url' => $url],
      );
      return;
    }

    // Resolve the host ONCE, validate the IP(s), then pin via
    // CURLOPT_RESOLVE so the TCP connect uses the validated IP, not a
    // subsequent DNS resolution (defeats DNS-rebind TOCTOU).
    $allowInternal = ($endpoint['allow_internal'] ?? FALSE) === TRUE
      || ($endpoint['allow_internal'] ?? NULL) === 1;
    $resolvedIp = $this->validateAndResolveHost($url, $allowInternal);
    if ($resolvedIp === NULL) {
      // NULL means SSRF-blocked (internal/unresolvable literal).
      $this->updateRow($deliveryId, 'failed_ssrf', NULL,
        'SSRF blocked: hostname resolves to an internal address.', $attempts);
      $this->logger->error(
        'Webhook SSRF blocked (DNS) for delivery @id: @url',
        ['@id' => $deliveryId, '@url' => $url],
      );
      return;
    }
    // FALSE means unresolvable hostname — let the HTTP layer fail it normally.
    $curlResolvePin = [];
    if ($resolvedIp !== FALSE) {
      $host = trim(McpStoredValue::string(parse_url($url, PHP_URL_HOST)), '[]');
      $portRaw = parse_url($url, PHP_URL_PORT);
      $port = is_int($portRaw) && $portRaw > 0 ? $portRaw : 443;
      // Pin the validated IP to the host:port so libcurl skips a second DNS
      // lookup and connects to the exact address we checked. An IPv6 address
      // (AAAA-resolved) is bracket-wrapped per the CURLOPT_RESOLVE format.
      $curlResolvePin = [
        CURLOPT_RESOLVE => [self::curlResolveEntry($host, $port, $resolvedIp)],
      ];
    }

    // Fail closed on an unresolvable signing key (#3613291). An endpoint
    // with no secret_key sends unsigned by design; one that DECLARES a
    // secret_key whose Key entity is missing or resolves to an empty value
    // is misconfigured, and sending anyway silently voids an explicitly
    // configured security control — a month of production deliveries once
    // went out unsigned exactly this way. Terminal, like the SSRF and
    // redirect classes: retrying cannot fix configuration.
    $keyId = McpStoredValue::string($endpoint['secret_key'] ?? '');
    $secret = $this->resolveSecret($endpoint);
    if ($keyId !== '' && $secret === '') {
      $this->updateRow($deliveryId, 'failed_key', NULL,
        "Signing key '" . $keyId . "' is missing or resolves to an empty value — delivery refused rather than sent unsigned. Fix the Key entity or remove secret_key from the endpoint.",
        $attempts);
      $this->logger->error(
        'Webhook delivery @id refused: signing key @key on endpoint @endpoint is missing or resolves empty. Fix the Key entity or remove secret_key.',
        [
          '@id' => $deliveryId,
          '@key' => $keyId,
          '@endpoint' => McpStoredValue::string($endpoint['id'] ?? ''),
        ],
      );
      return;
    }

    // Atomic claim — update status from 'pending' to 'in_progress'
    // only if status is still 'pending'. A return value of 0 means another
    // worker already claimed or delivered the row.
    $now = $this->time->getRequestTime();
    $claimed = $this->database->update('mcp_sentinel_webhook_delivery')
      ->condition('id', $deliveryId)
      ->condition('status', 'pending')
      ->fields(['status' => 'in_progress', 'last_attempt' => $now])
      ->execute();
    if (!is_int($claimed) || $claimed < 1) {
      // Another worker already claimed or sent this delivery.
      return;
    }

    $fresh = $this->loadRow($deliveryId);
    if (is_array($fresh)) {
      $row = $fresh;
      $checkRow = $this->itemMergedRow($row, $fromItem);
    }
    if (!$this->weakened(self::WEAKEN_SKIP_POST_CLAIM_RECHECK)
      && $this->shouldHoldStoredOrItem($row, $checkRow)) {
      $this->webhookQueue->holdClaimed($deliveryId);
      return;
    }

    if (is_callable($this->afterClaimForTest)) {
      ($this->afterClaimForTest)();
    }

    // Use the stored payload for byte-identical delivery and replay.
    // Fall back to the queue-item payload if the column is empty (legacy rows).
    $storedPayload = McpStoredValue::string($row['payload'] ?? '');
    if ($storedPayload === '') {
      $storedPayload = McpStoredValue::string($item['payload'] ?? '');
      if ($storedPayload === '') {
        $this->logger->warning(
          'Webhook delivery @id has no stored payload; sending empty body.',
          ['@id' => $deliveryId],
        );
      }
    }
    $payload = $storedPayload;
    // The body keeps its event-time timestamp on every attempt, so a receiver
    // that checks freshness on the body rejects every late retry (#3628672).
    // X-MCP-Timestamp is the time this attempt leaves, read now rather than
    // at the start of the cron run, and X-MCP-Signature-256 binds it to the
    // body. X-MCP-Delivery is the row id, stable across retries and replays.
    $sentAt = (string) $this->time->getCurrentTime();
    $headers = [
      'Content-Type' => 'application/json',
      'User-Agent'   => 'mcp-sentinel-webhook/1.0',
      'X-MCP-Delivery' => (string) $deliveryId,
      'X-MCP-Timestamp' => $sentAt,
    ];
    if ($secret !== '') {
      $headers['X-MCP-Signature'] = 'sha256=' . hash_hmac('sha256', $payload, $secret);
      $headers['X-MCP-Signature-256'] = self::timestampedSignature($secret, $sentAt, $payload);
    }

    $newAttempts = $attempts + 1;
    $requestOptions = [
      'headers' => $headers,
      'body'    => $payload,
      'timeout' => 10,
      'verify'  => TRUE,
      'http_errors' => FALSE,
      // Never follow redirects (#3613242). A 301/302 makes the HTTP client
      // re-issue the signed POST as a bodyless GET, and any hop re-sends the
      // request to a host the SSRF guard and CURLOPT_RESOLVE pin above never
      // validated. A webhook receiver must be addressed by its exact URL; a
      // 3xx answer is handled below as a terminal configuration failure.
      'allow_redirects' => FALSE,
    ];
    if ($curlResolvePin !== []) {
      $requestOptions['curl'] = $curlResolvePin;
    }

    try {
      $response = $this->httpClient->request('POST', $url, $requestOptions);
      $code = $response->getStatusCode();
      $body = substr($response->getBody()->getContents(), 0, 512);
      if ($code >= 200 && $code < 300) {
        $this->updateRow($deliveryId, 'sent', $code, $body, $newAttempts, TRUE);
        return;
      }
      if ($code >= 300 && $code < 400) {
        // A redirecting endpoint is a configuration error, not a transient
        // failure — retrying cannot fix it, and following it would rewrite
        // the signed request (#3613242). Fail terminally and record where the
        // endpoint pointed so the delivery log says what to fix.
        $location = $response->getHeaderLine('Location');
        $this->updateRow($deliveryId, 'failed_redirect', $code,
          'Endpoint redirects to ' . ($location !== '' ? $location : '(no Location header)')
          . ' — configure the exact receiver URL; signed webhooks are never delivered through a redirect.',
          $newAttempts, TRUE);
        $this->logger->error(
          'Webhook delivery @id blocked: endpoint @url answered @code redirecting to @loc. Configure the exact receiver URL.',
          [
            '@id' => $deliveryId,
            '@url' => $url,
            '@code' => $code,
            '@loc' => $location === '' ? '(no Location header)' : $location,
          ],
        );
        return;
      }
      $this->scheduleRetry($deliveryId, $newAttempts, $code, $body);
    }
    catch (\Throwable $e) {
      $this->scheduleRetry($deliveryId, $newAttempts, NULL,
        substr($e->getMessage(), 0, 512));
    }
  }

  /**
   * Schedules the next retry or marks the row failed when attempts run out.
   *
   * @param int $id
   *   The delivery row ID.
   * @param int $attempts
   *   The new attempt count.
   * @param int|null $code
   *   The last HTTP response code, if any.
   * @param string|null $body
   *   The last response/error body, truncated.
   */
  private function scheduleRetry(int $id, int $attempts, ?int $code, ?string $body): void {
    if ($attempts >= self::MAX_ATTEMPTS) {
      $this->updateRow($id, McpWebhookQueueManager::STATUS_FAILED, $code, $body, $attempts, TRUE);
      return;
    }
    // The attempt count is 1-based for the just-completed try; the next wait
    // uses the backoff slot for the upcoming attempt.
    $backoff = self::backoffSeconds($attempts);
    $now = $this->time->getRequestTime();
    $nextAttempt = $now + $backoff;
    if (!$this->weakened(self::WEAKEN_SKIP_RETRY_STATUS_GUARD)
      && $this->webhookQueue->holdAfterAttempt($id, $attempts, $code, $body, $nextAttempt)) {
      return;
    }
    $query = $this->database->update('mcp_sentinel_webhook_delivery')
      ->condition('id', $id);
    if (!$this->weakened(self::WEAKEN_SKIP_RETRY_STATUS_GUARD)) {
      $query->condition('status', 'in_progress');
    }
    $query->fields([
      'status'             => 'pending',
      'attempts'           => $attempts,
      'last_attempt'       => $now,
      'next_attempt'       => $nextAttempt,
      'last_response_code' => $code,
      'last_response_body' => $body,
    ])->execute();
  }

  /**
   * Writes a terminal/sent status update to a delivery row.
   *
   * @param int $id
   *   The delivery row ID.
   * @param string $status
   *   The new status.
   * @param int|null $code
   *   The last HTTP response code, if any.
   * @param string|null $body
   *   The last response/error body, truncated.
   * @param int $attempts
   *   The attempt count to store.
   * @param bool $requireInProgress
   *   TRUE after a successful claim so a held row is not overwritten.
   */
  private function updateRow(int $id, string $status, ?int $code, ?string $body, int $attempts, bool $requireInProgress = FALSE): void {
    $query = $this->database->update('mcp_sentinel_webhook_delivery')
      ->condition('id', $id);
    if (!$this->weakened(self::WEAKEN_SKIP_RETRY_STATUS_GUARD)) {
      $query->condition('status', $requireInProgress ? 'in_progress' : 'pending');
    }
    $query->fields([
      'status'             => $status,
      'attempts'           => $attempts,
      'last_attempt'       => $this->time->getRequestTime(),
      'last_response_code' => $code,
      'last_response_body' => $body,
    ])->execute();
  }

  /**
   * Holds when the stored row or the item-merged keys are stopped.
   *
   * Both views are checked so a keyless stored row stays held even
   * when the queue item supplies keys. Re-evaluated after claim
   * because a stop can start between the pre-claim check and send.
   *
   * @param array<string, mixed> $stored
   *   Delivery row from the table.
   * @param array<string, mixed> $merged
   *   Row with empty keys filled from the queue item.
   *
   * @return bool
   *   TRUE when either view is still stopped.
   */
  private function shouldHoldStoredOrItem(array $stored, array $merged): bool {
    return $this->webhookQueue->shouldHoldRow($stored)
      || $this->webhookQueue->shouldHoldRow($merged);
  }

  /**
   * Copies empty stored keys from the queue item for a second hold view.
   *
   * @param array<string, mixed> $row
   *   Stored delivery row.
   * @param array<string, mixed> $fromItem
   *   Queue item payload.
   *
   * @return array<string, mixed>
   *   Row with item keys applied.
   */
  private function itemMergedRow(array $row, array $fromItem): array {
    $merged = $row;
    $merged['principal_key'] = $this->rowOrItemKey($row, $fromItem, 'principal_key');
    $merged['human_key'] = $this->rowOrItemKey($row, $fromItem, 'human_key');
    $merged['tenant'] = $this->rowOrItemKey($row, $fromItem, 'tenant');
    return $merged;
  }

  /**
   * Loads a delivery row by ID.
   *
   * @param int $id
   *   The delivery row ID.
   *
   * @return array<string, mixed>|null
   *   The row as an associative array, or NULL if missing.
   */
  private function loadRow(int $id): ?array {
    $row = $this->database->select('mcp_sentinel_webhook_delivery', 'd')
      ->fields('d')->condition('d.id', $id)->execute()?->fetchAssoc();
    if (!is_array($row)) {
      return NULL;
    }
    return $this->stringKeyed($row);
  }

  /**
   * SSRF Layer-2: resolves the host ONCE and validates all resolved IPs.
   *
   * Returns the first validated (public) IP to use for CURLOPT_RESOLVE
   * pinning, FALSE when the host is unresolvable (let the HTTP layer handle
   * it), or NULL when the destination is blocked as SSRF.
   *
   * Literal IPs are validated directly; hostnames are resolved via DNS. Each
   * resolved IP is checked; the first one that passes the public-IP guard is
   * returned so the caller can pin it. If ANY IP is internal the whole
   * resolution is blocked (NULL).
   *
   * @param string $url
   *   The endpoint URL.
   * @param bool $allowInternal
   *   Per-endpoint opt-out of the private-IP guard (e.g. internal/VPN targets).
   *   HTTPS is always enforced regardless of this flag.
   *
   * @return string|false|null
   *   The validated public IP string to pin, FALSE if unresolvable, or NULL if
   *   SSRF-blocked.
   */
  private function validateAndResolveHost(string $url, bool $allowInternal): string|false|null {
    if ($allowInternal) {
      // The operator has explicitly opted this endpoint in for internal
      // delivery (e.g. an internal webhook receiver on a VPN). Skip IP checks
      // but return a sentinel so the caller does not attempt to pin (the host
      // may itself be a hostname pointing to an internal address).
      return FALSE;
    }
    $host = strtolower(McpStoredValue::string(parse_url($url, PHP_URL_HOST)));
    $host = trim($host, '[]');
    if ($host === '') {
      return NULL;
    }
    if (in_array($host, ['localhost', '::1'], TRUE)) {
      return NULL;
    }

    // A literal IP (v4 or v6) is validated directly — no DNS lookup needed.
    if (filter_var($host, FILTER_VALIDATE_IP) !== FALSE) {
      return self::ipIsInternal($host) ? NULL : $host;
    }

    // Resolve BOTH A (IPv4) and AAAA (IPv6) records for the hostname. A
    // hostname with only an AAAA record (e.g. pointing at ::1 or fd00::/8)
    // would otherwise return no IPv4 from gethostbynamel() and slip through
    // unpinned, letting cURL connect to a private IPv6 at send time (SSRF
    // bypass). We collect every resolved address and run them all through the
    // internal-IP guard: if ANY resolved IP (v4 or v6) is internal the whole
    // destination is blocked (fail-closed against split A/AAAA results).
    $records = @gethostbynamel($host);
    $ips = ($records === FALSE) ? [] : $records;

    // AAAA lookup via dns_get_record(). gethostbyname*() are IPv4-only, so this
    // is the only path that surfaces IPv6-only hosts.
    $aaaa = @dns_get_record($host, DNS_AAAA);
    if (is_array($aaaa)) {
      foreach ($aaaa as $record) {
        $ipv6 = $record['ipv6'] ?? '';
        if (is_string($ipv6) && $ipv6 !== '') {
          $ips[] = $ipv6;
        }
      }
    }

    if ($ips === []) {
      // Last-resort IPv4 lookup (covers resolvers where gethostbynamel() fails
      // but gethostbyname() succeeds).
      $ip = @gethostbyname($host);
      // Unresolvable: the host value equals the input when lookup fails.
      if ($ip === $host) {
        // Return FALSE so the HTTP layer generates a normal network error and
        // the delivery can be retried.
        return FALSE;
      }
      $ips = [$ip];
    }

    // Delegate the public/internal classification to the pure, unit-testable
    // helper so the fail-closed policy has exactly one implementation.
    return self::classifyResolvedIps($ips);
  }

  /**
   * Resolves the HMAC signing secret from the endpoint's Key entity.
   *
   * @param array<string, mixed> $endpoint
   *   The endpoint configuration map.
   *
   * @return string
   *   The signing secret, or an empty string when none is configured.
   */
  private function resolveSecret(array $endpoint): string {
    $keyId = McpStoredValue::string($endpoint['secret_key'] ?? '');
    if ($keyId === '') {
      return '';
    }
    $key = $this->keyRepository->getKey($keyId);
    if ($key === NULL) {
      return '';
    }
    return McpStoredValue::string($key->getKeyValue());
  }

  /**
   * Row value when non-empty, otherwise the queue-item value.
   *
   * @param array<string, mixed> $row
   *   Delivery row.
   * @param array<string, mixed> $fromItem
   *   Queue item payload.
   * @param string $key
   *   Column / item key.
   *
   * @return string
   *   Stored value, or the item value when the stored value is empty.
   */
  private function rowOrItemKey(array $row, array $fromItem, string $key): string {
    $fromRow = trim(McpStoredValue::string($row[$key] ?? ''));
    return $fromRow !== '' ? $fromRow : trim(McpStoredValue::string($fromItem[$key] ?? ''));
  }

  /**
   * String-keyed map from a mixed array.
   *
   * @param array<mixed, mixed> $data
   *   Queue item or endpoint map.
   *
   * @return array<string, mixed>
   *   Values whose keys are strings.
   */
  private function stringKeyed(array $data): array {
    $out = [];
    foreach ($data as $key => $value) {
      if (is_string($key)) {
        $out[$key] = $value;
      }
    }
    return $out;
  }

  /**
   * PHPUnit-only injection that disables one worker invariant.
   *
   * @param string $flag
   *   One of the WEAKEN_* constants.
   *
   * @throws \LogicException
   *   When called outside PHPUnit.
   */
  public function weakenForTest(string $flag): void {
    $this->assertPhpunitSeam();
    $this->weakenForTest[$flag] = TRUE;
  }

  /**
   * Whether a PHPUnit weaken flag is on.
   */
  private function weakened(string $flag): bool {
    return isset($this->weakenForTest[$flag]);
  }

  /**
   * PHPUnit-only: kill between the registry check and the claim.
   *
   * @throws \LogicException
   *   When called outside PHPUnit.
   */
  public function killBetweenCheckAndClaimForTest(\Closure $callback): void {
    $this->assertPhpunitSeam();
    $this->betweenCheckAndClaimForTest = $callback;
  }

  /**
   * PHPUnit-only: run after a successful claim, before the POST.
   *
   * @throws \LogicException
   *   When called outside PHPUnit.
   */
  public function afterClaimForTest(\Closure $callback): void {
    $this->assertPhpunitSeam();
    $this->afterClaimForTest = $callback;
  }

  /**
   * Test seams exist only under PHPUnit.
   *
   * @throws \LogicException
   *   When called outside PHPUnit.
   */
  private function assertPhpunitSeam(): void {
    if (!defined('PHPUNIT_COMPOSER_INSTALL') && !defined('__PHPUNIT_PHAR__')) {
      throw new \LogicException(
        'Webhook worker test seams can be set only under PHPUnit.',
      );
    }
  }

}
