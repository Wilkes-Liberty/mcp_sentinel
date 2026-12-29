<?php

declare(strict_types=1);

namespace Drupal\mcp_sentinel\Service;

use Drupal\Component\Datetime\TimeInterface;
use Drupal\Core\Config\ConfigFactoryInterface;
use Drupal\Core\Database\Connection;
use Drupal\Core\Database\DatabaseException;
use Drupal\Core\KeyValueStore\DatabaseStorage;
use Drupal\Core\KeyValueStore\KeyValueExpirableFactoryInterface;
use Drupal\Core\KeyValueStore\KeyValueStoreExpirableInterface;
use Drupal\mcp_sentinel\Enum\McpSealedTokenDenyReason;
use Psr\Log\LoggerInterface;
use Symfony\Component\HttpFoundation\RequestStack;

/**
 * Writes one sealed-token denial to audit_chain, with bounded flood safety.
 *
 * Denials stay fail-closed: a write or dedupe failure never becomes an
 * allow. Repeat denials of the same reason and principal inside
 * one time window share a single chain row. The row keeps
 * the site and path of the first denial in the window.
 * Neither is part of the key. The window is
 * {@see self::DEFAULT_WINDOW} seconds unless
 * mcp_sentinel.settings:sealed_token_deny_audit_window is a value in
 * 1..3600.
 *
 * Suppressed repeats increment a per-minute counter in the
 * key_value table (collection
 * mcp_sentinel.sealed_token_deny_volume) with n = n + 1 so a
 * count-based denied_access storm rule (20 in 300 s) still sees
 * the volume without a site-wide state cache invalidation.
 * Fallback logger->error() is itself guarded: a throwing logger
 * cannot escape record() or drop the count.
 *
 * @internal
 */
final class McpSealedTokenDenialAuditor {

  /**
   * Default aggregation window, in seconds.
   */
  public const DEFAULT_WINDOW = 60;

  /**
   * Maximum configurable window, in seconds.
   */
  public const MAX_WINDOW = 3600;

  /**
   * Key-value collection for the in-window denial bucket.
   */
  public const KV_COLLECTION = 'mcp_sentinel.sealed_token_deny';

  /**
   * Hex length of a token SHA-256 prefix when no jti is known.
   */
  public const HASH_PREFIX_LENGTH = 12;

  /**
   * Key-value collection for suppressed sealed-token denial volume.
   *
   * One row per minute bucket. The count is an ASCII integer so
   * a merge can do n = n + 1 without serializing PHP and without
   * invalidating the state cache.
   */
  public const VOLUME_COLLECTION = 'mcp_sentinel.sealed_token_deny_volume';

  /**
   * Name of the last-pruned minute bucket in key_value.
   *
   * Sorts after numeric bucket names so a name < cutoff delete
   * cannot remove it.
   */
  public const VOLUME_PRUNE_KEY = '~';

  /**
   * How long suppressed volume is kept, in seconds.
   *
   * Longer than the shipped storm window (300) and equal to
   * {@see self::MAX_WINDOW}.
   */
  public const VOLUME_TTL = 3600;

  /**
   * Audit metadata keys that may be stored. Everything else is dropped.
   *
   * @var list<string>
   */
  private const CONTEXT_KEYS = [
    'jti',
    'uid',
    'client_id',
    'path',
    'site',
    'token_hash_prefix',
  ];

  /**
   * Constructs the auditor.
   */
  public function __construct(
    private readonly McpAuditLogger $auditLogger,
    private readonly ConfigFactoryInterface $configFactory,
    private readonly TimeInterface $time,
    private readonly RequestStack $requestStack,
    private readonly LoggerInterface $logger,
    private readonly KeyValueExpirableFactoryInterface $keyValueFactory,
    private readonly Connection $database,
  ) {}

  /**
   * Records one sealed-token denial without throwing to the caller.
   *
   * @param \Drupal\mcp_sentinel\Enum\McpSealedTokenDenyReason $reason
   *   Enumerated denial reason.
   * @param array<string, mixed> $context
   *   Non-secret context. Unknown keys, the bearer, and signatures
   *   are discarded.
   */
  public function record(McpSealedTokenDenyReason $reason, array $context = []): void {
    try {
      $this->recordInner($reason, $context);
    }
    catch (\Throwable) {
      // A denial must never throw to the caller.
    }
  }

  /**
   * Records one denial. Failures are logged without escaping.
   *
   * @param \Drupal\mcp_sentinel\Enum\McpSealedTokenDenyReason $reason
   *   Enumerated denial reason.
   * @param array<string, mixed> $context
   *   Non-secret context already filtered by the caller.
   */
  private function recordInner(McpSealedTokenDenyReason $reason, array $context): void {
    $context = $this->allowedContext($context);
    $metadata = $this->metadata($reason, $context);
    try {
      if ($this->inWindow($reason, $metadata)) {
        $this->recordSuppressedVolume();
        return;
      }
    }
    catch (\Throwable $exception) {
      $this->logFailure(
        'Sealed-token denial audit dedupe failed with @class.',
        $exception,
      );
    }
    try {
      $this->auditLogger->logAlways('denied_access', $metadata);
    }
    catch (\Throwable $exception) {
      $this->logFailure(
        'Sealed-token denial audit write failed with @class.',
        $exception,
      );
      $this->recordSuppressedVolume();
      return;
    }
    try {
      $this->remember($reason, $metadata);
    }
    catch (\Throwable $exception) {
      $this->logFailure(
        'Sealed-token denial audit dedupe failed with @class.',
        $exception,
      );
    }
  }

  /**
   * Logs a fallback error without throwing.
   *
   * @param string $message
   *   Logger message. The only placeholder is @class.
   * @param \Throwable $exception
   *   The failure being reported.
   */
  private function logFailure(string $message, \Throwable $exception): void {
    try {
      $this->logger->error($message, ['@class' => $exception::class]);
    }
    catch (\Throwable) {
      // Logging must not replace the denial or drop the count.
    }
  }

  /**
   * Adds one suppressed denial to the storm-visible volume.
   */
  private function recordSuppressedVolume(): void {
    try {
      $now = $this->time->getRequestTime();
      $bucket = (string) intdiv($now, 60);
      $this->incrementVolumeBucket($bucket);
      $this->pruneVolumeBuckets($bucket, $now);
    }
    catch (\Throwable) {
      // Volume persistence must not throw past record().
    }
  }

  /**
   * Atomically adds one to the minute-bucket counter.
   *
   * INSERT 1 on first write; UPDATE n = n + 1 after that. A racing
   * insert retries as an update. The value is an ASCII integer, not
   * serialized PHP, so the expression can increment it.
   *
   * @param string $bucket
   *   Minute bucket (unix time divided by 60).
   */
  private function incrementVolumeBucket(string $bucket): void {
    [$expression, $arguments] = $this->volumeIncrementExpression();
    try {
      $this->mergeVolumeBucket($bucket, $expression, $arguments);
    }
    catch (\Exception $exception) {
      // Kernel tests and a first-boot site have no key_value table
      // until DatabaseStorage creates it. Match that lazy create.
      if (!$this->ensureVolumeTable()) {
        throw $exception;
      }
      $this->mergeVolumeBucket($bucket, $expression, $arguments);
    }
  }

  /**
   * Merges n = n + 1 into one minute bucket.
   *
   * @param string $bucket
   *   Minute bucket (unix time divided by 60).
   * @param string $expression
   *   SQL increment expression.
   * @param array<string, int> $arguments
   *   Placeholder arguments for the expression.
   */
  private function mergeVolumeBucket(string $bucket, string $expression, array $arguments): void {
    $this->database->merge('key_value')
      ->keys([
        'collection' => self::VOLUME_COLLECTION,
        'name' => $bucket,
      ])
      ->insertFields([
        'collection' => self::VOLUME_COLLECTION,
        'name' => $bucket,
        'value' => '1',
      ])
      ->expression('value', $expression, $arguments)
      ->execute();
  }

  /**
   * Creates the core key_value table when it is missing.
   *
   * Uses Drupal's DatabaseStorage schema. This is not a module
   * schema; no updatedb.
   *
   * @return bool
   *   TRUE when the table exists or was created.
   */
  private function ensureVolumeTable(): bool {
    try {
      $this->database->schema()->createTable(
        'key_value',
        DatabaseStorage::schemaDefinition(),
      );
    }
    catch (DatabaseException) {
      // Another request created the table.
    }
    catch (\Exception) {
      return FALSE;
    }
    return TRUE;
  }

  /**
   * SQL expression that increments an ASCII integer in key_value.value.
   *
   * @return array{0: string, 1: array<string, int>}
   *   Expression and placeholder arguments.
   */
  private function volumeIncrementExpression(): array {
    if ($this->database->databaseType() === 'pgsql') {
      return [
        "convert_to((COALESCE(CAST(NULLIF(convert_from(value, 'UTF8'), '') AS INTEGER), 0) + :one)::text, 'UTF8')",
        [':one' => 1],
      ];
    }
    return ['value + :one', [':one' => 1]];
  }

  /**
   * Drops volume buckets older than VOLUME_TTL, at most once per minute.
   *
   * @param string $bucket
   *   Current minute bucket.
   * @param int $now
   *   Request time.
   */
  private function pruneVolumeBuckets(string $bucket, int $now): void {
    $last = $this->database->select('key_value', 'kv')
      ->fields('kv', ['value'])
      ->condition('collection', self::VOLUME_COLLECTION)
      ->condition('name', self::VOLUME_PRUNE_KEY)
      ->execute()
      ->fetchField();
    if (is_resource($last)) {
      $last = stream_get_contents($last);
    }
    if ((string) $last === $bucket) {
      return;
    }
    $cutoff = (string) intdiv($now - self::VOLUME_TTL, 60);
    $this->database->delete('key_value')
      ->condition('collection', self::VOLUME_COLLECTION)
      ->condition('name', $cutoff, '<')
      ->condition('name', self::VOLUME_PRUNE_KEY, '<>')
      ->execute();
    $this->database->merge('key_value')
      ->keys([
        'collection' => self::VOLUME_COLLECTION,
        'name' => self::VOLUME_PRUNE_KEY,
      ])
      ->fields(['value' => $bucket])
      ->execute();
  }

  /**
   * Suppressed sealed-token denials newer than $since.
   *
   * These are repeats that did not write a chain row. Add them
   * to a denied_access row count so a storm rule sees volume.
   *
   * @param \Drupal\Core\Database\Connection $database
   *   Database connection.
   * @param int $since
   *   Exclusive lower bound on stored timestamps.
   *
   * @return int
   *   Non-negative suppressed count in the lookback.
   */
  public static function suppressedVolume(Connection $database, int $since): int {
    try {
      $minBucket = (string) intdiv($since + 1, 60);
      $rows = $database->select('key_value', 'kv')
        ->fields('kv', ['name', 'value'])
        ->condition('collection', self::VOLUME_COLLECTION)
        ->condition('name', $minBucket, '>=')
        ->condition('name', self::VOLUME_PRUNE_KEY, '<>')
        ->execute();
    }
    catch (\Throwable) {
      return 0;
    }
    $total = 0;
    foreach ($rows as $row) {
      $name = (string) $row->name;
      if ($name === '' || !ctype_digit($name)) {
        continue;
      }
      $raw = $row->value;
      if (is_resource($raw)) {
        $raw = stream_get_contents($raw);
      }
      $n = (int) $raw;
      if ($n > 0) {
        $total += $n;
      }
    }
    return $total;
  }

  /**
   * Keeps only non-secret, enumerated context keys.
   *
   * @param array<string, mixed> $context
   *   Caller-supplied context. Token, signature, and unknown keys
   *   are dropped.
   *
   * @return array<string, mixed>
   *   Filtered context.
   */
  private function allowedContext(array $context): array {
    $allowed = [];
    foreach (self::CONTEXT_KEYS as $key) {
      if (array_key_exists($key, $context)) {
        $allowed[$key] = $context[$key];
      }
    }
    return $allowed;
  }

  /**
   * Builds the audit metadata payload.
   *
   * @param \Drupal\mcp_sentinel\Enum\McpSealedTokenDenyReason $reason
   *   Enumerated denial reason.
   * @param array<string, mixed> $context
   *   Caller-supplied non-secret context.
   *
   * @return array<string, mixed>
   *   Metadata written to the chain.
   */
  private function metadata(McpSealedTokenDenyReason $reason, array $context): array {
    $request = $this->requestStack->getCurrentRequest();
    $path = $this->boundedString($context['path'] ?? NULL);
    if ($path === '' && $request !== NULL) {
      $path = $this->boundedString($request->getPathInfo());
    }
    $site = $this->boundedString($context['site'] ?? NULL);
    if ($site === '' && $request !== NULL) {
      $site = $this->boundedString($request->getHost());
    }
    if ($site === '') {
      $site = $this->boundedString(
        $this->configFactory->get('system.site')->get('name'),
      );
    }

    $metadata = [
      'tool' => 'sealed_token',
      'reason' => $this->reasonCode($reason),
      'window_seconds' => $this->window(),
      'count' => 1,
    ];
    $jti = $this->boundedString($context['jti'] ?? NULL);
    if ($jti !== '') {
      $metadata['jti'] = $jti;
    }
    $prefix = $this->boundedString($context['token_hash_prefix'] ?? NULL);
    if ($jti === '' && $prefix !== '') {
      $metadata['token_hash_prefix'] = substr(
        $prefix,
        0,
        self::HASH_PREFIX_LENGTH,
      );
    }
    if (isset($context['uid']) && is_numeric($context['uid'])) {
      $metadata['uid'] = (int) $context['uid'];
    }
    $clientId = $this->boundedString($context['client_id'] ?? NULL);
    if ($clientId !== '') {
      $metadata['client_id'] = $clientId;
    }
    if ($site !== '') {
      $metadata['site'] = $site;
    }
    if ($path !== '') {
      $metadata['path'] = $path;
    }
    return $metadata;
  }

  /**
   * Backed reason code. Exhaustive so a new case cannot ship unaudited.
   */
  private function reasonCode(McpSealedTokenDenyReason $reason): string {
    return match ($reason) {
      McpSealedTokenDenyReason::Malformed,
      McpSealedTokenDenyReason::BadSignature,
      McpSealedTokenDenyReason::Expired,
      McpSealedTokenDenyReason::UnknownToken,
      McpSealedTokenDenyReason::Revoked,
      McpSealedTokenDenyReason::HashMismatch,
      McpSealedTokenDenyReason::ClientNotDesignated,
      McpSealedTokenDenyReason::AudienceMismatch,
      McpSealedTokenDenyReason::ConsumerMissing,
      McpSealedTokenDenyReason::ConsumerUnpublished,
      McpSealedTokenDenyReason::OwnerMismatch,
      McpSealedTokenDenyReason::AccountMissing,
      McpSealedTokenDenyReason::AccountBlocked => $reason->value,
    };
  }

  /**
   * Whether this denial already has a chain row in the current window.
   *
   * @param \Drupal\mcp_sentinel\Enum\McpSealedTokenDenyReason $reason
   *   Enumerated denial reason.
   * @param array<string, mixed> $metadata
   *   Metadata that will be (or was) written.
   *
   * @return bool
   *   TRUE when a further chain write should be skipped.
   */
  private function inWindow(McpSealedTokenDenyReason $reason, array $metadata): bool {
    $store = $this->store();
    $key = $this->bucketKey($reason, $metadata);
    $entry = $store->get($key);
    if (!is_array($entry)) {
      return FALSE;
    }
    $entry['count'] = (int) ($entry['count'] ?? 1) + 1;
    $store->setWithExpire($key, $entry, $this->window());
    return TRUE;
  }

  /**
   * Records that this window now has a chain row.
   *
   * @param \Drupal\mcp_sentinel\Enum\McpSealedTokenDenyReason $reason
   *   Enumerated denial reason.
   * @param array<string, mixed> $metadata
   *   Metadata that was written.
   */
  private function remember(McpSealedTokenDenyReason $reason, array $metadata): void {
    $this->store()->setWithExpire(
      $this->bucketKey($reason, $metadata),
      ['count' => 1],
      $this->window(),
    );
  }

  /**
   * Bucket key for reason + principal + window.
   *
   * Random tokens do not get their own rows. The row keeps the
   * site and path of the first denial in the window. Neither
   * is part of the key: both come from the request and are
   * attacker-chosen.
   *
   * @param \Drupal\mcp_sentinel\Enum\McpSealedTokenDenyReason $reason
   *   Enumerated denial reason.
   * @param array<string, mixed> $metadata
   *   Metadata used for the principal (uid, or '-' when absent).
   *
   * @return string
   *   Key-value key.
   */
  private function bucketKey(McpSealedTokenDenyReason $reason, array $metadata): string {
    $principal = isset($metadata['uid']) ? (string) (int) $metadata['uid'] : '-';
    $window = $this->window();
    $bucket = intdiv($this->time->getRequestTime(), $window);
    return hash(
      'sha256',
      $reason->value . "\0" . $principal . "\0" . (string) $bucket,
    );
  }

  /**
   * Configured aggregation window, or the safe default.
   */
  private function window(): int {
    $raw = $this->configFactory
      ->get('mcp_sentinel.settings')
      ->get('sealed_token_deny_audit_window');
    $window = is_numeric($raw) ? (int) $raw : self::DEFAULT_WINDOW;
    if ($window < 1 || $window > self::MAX_WINDOW) {
      return self::DEFAULT_WINDOW;
    }
    return $window;
  }

  /**
   * Expirable store for denial buckets.
   */
  private function store(): KeyValueStoreExpirableInterface {
    return $this->keyValueFactory->get(self::KV_COLLECTION);
  }

  /**
   * Returns a bounded UTF-8 string, or empty when unusable.
   *
   * @param mixed $value
   *   Raw value.
   *
   * @return string
   *   At most 256 characters, never a secret-looking blob.
   */
  private function boundedString(mixed $value): string {
    if (!is_string($value) && !is_int($value)) {
      return '';
    }
    return mb_strcut(mb_scrub((string) $value, 'UTF-8'), 0, 256, 'UTF-8');
  }

}
