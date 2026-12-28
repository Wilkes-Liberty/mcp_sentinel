<?php

declare(strict_types=1);

namespace Drupal\mcp_sentinel\Service;

use Drupal\Core\Site\Settings;
use Drupal\mcp_sentinel\Exception\McpPrincipalContextDeniedException;
use Drupal\mcp_sentinel\Exception\McpPrincipalKeyException;
use Drupal\mcp_sentinel\Tool\McpScopeSatisfaction;
use Drupal\mcp_sentinel\Value\McpPrincipalContext;
use Psr\Log\LoggerInterface;
use Symfony\Component\HttpFoundation\RequestStack;

/**
 * Dispatches a tool handler as handler(args, ctx).
 *
 * Identity and tenant come only from the frozen token context. The
 * reserved-key and principal checks run on the exact argument array
 * passed to the handler / doExecute() — never a raw HTTP body. A
 * network or sealed-token HTTP call without a tenant claim fails
 * closed. Every denial writes a denied_access audit row that carries
 * the verified principal keys (or an unverified marker),
 * principal_source, azp, jti, and granted/required scopes.
 * Claimed but unverified values use claimed_* names. Denial rows
 * are always written; audit_enabled gates allow rows only.
 * Successful /mcp reads stamp the same frozen principal and tenant
 * via stampGovernedReadFields(); missing identity fails closed.
 */
final class McpPrincipalContextDispatcher {

  /**
   * Deny-row reason under a job overlay. Never sent to the caller.
   */
  private const OVERLAY_DENY_REASON = 'job_overlay';

  /**
   * Caller-facing refusal used for both a missing principal and a kill.
   *
   * A killed principal must not produce a distinct signal.
   */
  public const GENERIC_REFUSAL = 'A verified principal context is required.';

  /**
   * Stable event id for an unaudited principal-context denial.
   *
   * Logged at critical when denied_access cannot be written.
   * Operators can alert on this string. The caller is still denied.
   */
  public const DENIED_ACCESS_WRITE_FAILED = 'denied_access_write_failed';

  /**
   * Identity keys never taken from caller metadata on a governed read.
   */
  private const READ_AUDIT_IDENTITY_KEYS = [
    'principal_key',
    'human_key',
    'iss',
    'sub',
    'azp',
    'actor',
    'tenant',
    'jti',
    'granted_scopes',
    'required_scopes',
    'principal_source',
    'principal_unverified',
    'claimed_iss',
    'claimed_sub',
    'claimed_azp',
    'claimed_tenant',
    'claimed_jti',
    'claimed_granted_scopes',
  ];

  /**
   * Constructs the dispatcher.
   *
   * @param \Drupal\mcp_sentinel\Service\McpPrincipalContextFactory $factory
   *   Builds the frozen context from the validated token.
   * @param \Symfony\Component\HttpFoundation\RequestStack $requestStack
   *   Request stack used to key the write-once holder.
   * @param \Drupal\mcp_sentinel\Service\McpPrincipalContextGuard $guard
   *   On/off switch (always on outside PHPUnit injection).
   * @param \Drupal\mcp_sentinel\Service\McpPrincipalContextHolder $holder
   *   Write-once sealed context for this request.
   * @param \Drupal\mcp_sentinel\Service\McpAuditLogger $auditLogger
   *   Writes denied_access rows.
   * @param \Psr\Log\LoggerInterface $logger
   *   Critical fallback when a denial audit write fails. The
   *   event id is DENIED_ACCESS_WRITE_FAILED. Watchdog is the
   *   fallback record; a second chain write is not attempted.
   * @param \Drupal\mcp_sentinel\Service\McpKillEnforcerInterface $killSwitch
   *   Kill registry checked on every admit() before doExecute.
   * @param \Drupal\mcp_sentinel\Service\McpDenyExplainer|null $denyExplainer
   *   Operator explainer recorded on the HMAC row. Nullable for a
   *   cached container that predates this argument.
   * @param \Drupal\Core\Site\Settings|null $settings
   *   Pinned Paladin issuer. Nullable for a cached container
   *   that predates this argument; then Settings::getInstance()
   *   is used.
   */
  public function __construct(
    private readonly McpPrincipalContextFactory $factory,
    private readonly RequestStack $requestStack,
    private readonly McpPrincipalContextGuard $guard,
    private readonly McpPrincipalContextHolder $holder,
    private readonly McpAuditLogger $auditLogger,
    private readonly LoggerInterface $logger,
    private readonly McpKillEnforcerInterface $killSwitch,
    private readonly ?McpDenyExplainer $denyExplainer = NULL,
    private readonly ?Settings $settings = NULL,
  ) {}

  /**
   * Runs handler($args, $ctx) after the identity/tenant preflight.
   *
   * @param callable(array<string, mixed>, \Drupal\mcp_sentinel\Value\McpPrincipalContext): mixed $handler
   *   The tool handler. Receives arguments and the frozen context.
   * @param array<string, mixed> $arguments
   *   Caller-supplied tool arguments (the exact handler/doExecute map).
   * @param string $toolId
   *   Real tool plugin id for the audit row.
   * @param list<string> $reservedExceptions
   *   Declared schema input names that may be exempted.
   * @param array<string, array{allow?: list<string>, refuse?: list<string>}> $nestedMapRules
   *   Field-definition rules for named nested maps (e.g. fields).
   *
   * @return mixed
   *   Whatever the handler returns.
   *
   * @throws \Drupal\mcp_sentinel\Exception\McpPrincipalContextDeniedException
   *   Reserved identity keys, missing principal, or missing tenant.
   */
  public function dispatch(
    callable $handler,
    array $arguments,
    string $toolId = 'mcp_principal_dispatch',
    array $reservedExceptions = [],
    array $nestedMapRules = [],
  ): mixed {
    $ctx = $this->admit(
      $arguments,
      $toolId,
      $reservedExceptions,
      $nestedMapRules,
    );
    return $handler($arguments, $ctx);
  }

  /**
   * Preflight + seal for the exact values about to reach doExecute().
   *
   * @param array<string, mixed> $arguments
   *   The array ToolBase::execute() will pass to doExecute().
   * @param string $toolId
   *   Real tool plugin id for the audit row.
   * @param list<string> $reservedExceptions
   *   Declared schema input names that may be exempted.
   * @param array<string, array{allow?: list<string>, refuse?: list<string>}> $nestedMapRules
   *   Field-definition rules for named nested maps (e.g. fields).
   *
   * @return \Drupal\mcp_sentinel\Value\McpPrincipalContext
   *   The sealed context.
   *
   * @throws \Drupal\mcp_sentinel\Exception\McpPrincipalContextDeniedException
   *   When the guard is on and the call is not allowed.
   */
  public function admit(
    array $arguments,
    string $toolId,
    array $reservedExceptions = [],
    array $nestedMapRules = [],
  ): McpPrincipalContext {
    if ($this->holder->inJobScope()) {
      $this->assertNotKilled($toolId);
      // A queue overlay carries kill keys only. It is not a sealed
      // principal, so a tool inside the job fails closed until a hop
      // token seals one.
      $this->deny(
        $toolId,
        McpPrincipalContextDeniedException::MISSING_PRINCIPAL,
        self::GENERIC_REFUSAL,
        self::OVERLAY_DENY_REASON,
      );
    }
    $this->sealOnceFromRequest($toolId);
    $this->assertArgumentsAllowed(
      $arguments,
      $toolId,
      $reservedExceptions,
      $nestedMapRules,
    );
    // Hand out the sealed slot only. Never fall back to a rebuild
    // from attributes that may have been replaced since the seal.
    $sealed = $this->holder->get();
    if (!$sealed instanceof McpPrincipalContext) {
      $this->deny(
        $toolId,
        McpPrincipalContextDeniedException::MISSING_PRINCIPAL,
        self::GENERIC_REFUSAL,
      );
    }
    $this->assertContextAllowed($sealed, $toolId);
    $this->assertNotKilled($toolId, $sealed);
    return $sealed;
  }

  /**
   * Refuses reserved identity keys, a missing principal, or tenant.
   *
   * Uses the sealed context, or seals once from the current request
   * when nothing is sealed. Never rebuilds from live attributes
   * after a seal, and never inherits identity under a job overlay.
   *
   * @param array<string, mixed> $arguments
   *   Caller-supplied tool arguments.
   * @param string $toolId
   *   Real tool plugin id for the audit row.
   * @param list<string> $reservedExceptions
   *   Declared schema input names that may be exempted.
   * @param array<string, array{allow?: list<string>, refuse?: list<string>}> $nestedMapRules
   *   Field-definition rules for named nested maps (e.g. fields).
   * @param list<string> $requiredScopes
   *   Any-of OAuth scopes the sealed token must carry. Empty skips
   *   the check. Role-fallback and kernel fixture sources skip the
   *   check. A Paladin or sealed-token context with no granted
   *   scopes is refused.
   *
   * @throws \Drupal\mcp_sentinel\Exception\McpPrincipalContextDeniedException
   *   When the guard is on and the call is not allowed.
   */
  public function assertDispatchAllowed(
    array $arguments,
    string $toolId,
    array $reservedExceptions = [],
    array $nestedMapRules = [],
    array $requiredScopes = [],
  ): void {
    if ($this->holder->inJobScope()) {
      $this->assertNotKilled($toolId);
      // A queue overlay carries kill keys only. It is not a sealed
      // principal, so a tool inside the job fails closed until a hop
      // token seals one.
      $this->deny(
        $toolId,
        McpPrincipalContextDeniedException::MISSING_PRINCIPAL,
        self::GENERIC_REFUSAL,
        self::OVERLAY_DENY_REASON,
      );
    }
    $this->sealOnceFromRequest($toolId);
    $this->assertArgumentsAllowed(
      $arguments,
      $toolId,
      $reservedExceptions,
      $nestedMapRules,
    );
    $sealed = $this->holder->get();
    if (!$sealed instanceof McpPrincipalContext) {
      // Behind the guard so disableForTest() admits a missing
      // principal and the surface deny tests can go red.
      if (!$this->guard->required()) {
        return;
      }
      $this->deny(
        $toolId,
        McpPrincipalContextDeniedException::MISSING_PRINCIPAL,
        self::GENERIC_REFUSAL,
      );
    }
    $this->assertContextAllowed($sealed, $toolId);
    $this->assertNotKilled($toolId, $sealed);
    $this->assertScopesAllowed($sealed, $toolId, $requiredScopes);
  }

  /**
   * Refuses reserved identity keys in the exact handler argument map.
   *
   * @param array<string, mixed> $arguments
   *   Caller-supplied tool arguments.
   * @param string $toolId
   *   Real tool plugin id for the audit row.
   * @param list<string> $reservedExceptions
   *   Declared schema input names that may be exempted.
   * @param array<string, array{allow?: list<string>, refuse?: list<string>}> $nestedMapRules
   *   Field-definition rules for named nested maps (e.g. fields).
   *
   * @throws \Drupal\mcp_sentinel\Exception\McpPrincipalContextDeniedException
   *   When the guard is on and a reserved key is present.
   */
  private function assertArgumentsAllowed(
    array $arguments,
    string $toolId,
    array $reservedExceptions,
    array $nestedMapRules = [],
  ): void {
    if (!$this->guard->required()) {
      return;
    }
    try {
      $reserved = McpPrincipalContext::reservedKeysIn(
        $arguments,
        $reservedExceptions,
        $nestedMapRules,
      );
    }
    catch (McpPrincipalContextDeniedException $e) {
      $this->deny($toolId, $e->reasonCode, $e->getMessage());
    }
    if ($reserved !== []) {
      $this->deny(
        $toolId,
        McpPrincipalContextDeniedException::RESERVED_IDENTITY_ARGUMENT,
        'Tool arguments must not carry identity or tenant keys ('
        . implode(', ', $reserved)
        . '). Identity comes from the validated token context.',
      );
    }
  }

  /**
   * Seals once from the current request when the holder is empty.
   *
   * Callers run this before reserved-key checks so a denial row can
   * name the sealed principal. Never rebuilds from live attributes
   * after a seal.
   *
   * @param string $toolId
   *   Real tool plugin id for the audit row.
   *
   * @throws \Drupal\mcp_sentinel\Exception\McpPrincipalContextDeniedException
   *   When the request cannot be sealed.
   */
  private function sealOnceFromRequest(string $toolId): void {
    $request = $this->requestStack->getCurrentRequest();
    if ($this->holder->get() !== NULL || $request === NULL) {
      return;
    }
    try {
      $this->holder->seal($this->factory->fromCurrentRequest(), $request);
    }
    catch (McpPrincipalContextDeniedException $e) {
      $this->writeDenialAudit($toolId, $e->reasonCode);
      throw $e;
    }
  }

  /**
   * Refuses a context with no tenant on a network call or no principal.
   *
   * @param \Drupal\mcp_sentinel\Value\McpPrincipalContext $ctx
   *   The context the handler would receive.
   * @param string $toolId
   *   Real tool plugin id for the audit row.
   *
   * @throws \Drupal\mcp_sentinel\Exception\McpPrincipalContextDeniedException
   *   When the guard is on and the context is not allowed.
   */
  private function assertContextAllowed(McpPrincipalContext $ctx, string $toolId): void {
    if (!$this->guard->required()) {
      return;
    }
    if ($ctx->fromSealedToken()
      || $ctx->issuer() === McpSealedTokenManager::ISSUER) {
      $this->deny(
        $toolId,
        McpPrincipalContextDeniedException::NON_IDP_ISSUER,
        'Paladin is the sole issuer for governed tools.',
      );
    }
    $this->assertIssuerPinned($ctx, $toolId);
    if ($ctx->isNetwork() && $ctx->tenant() === '') {
      $this->deny(
        $toolId,
        McpPrincipalContextDeniedException::MISSING_TENANT_CLAIM,
        'Network calls require a tenant claim on the validated token.',
      );
    }
    try {
      McpPrincipalKey::fromClaims($ctx->keyClaims());
    }
    catch (McpPrincipalKeyException $e) {
      // An azp that uses the delegated actor prefix is still a
      // missing principal to the caller (same generic refusal
      // as a kill). The audit row names actor_claim_collision.
      if ($e->reasonCode === McpPrincipalKeyException::ACTOR_CLAIM_COLLISION) {
        $this->deny(
          $toolId,
          McpPrincipalContextDeniedException::MISSING_PRINCIPAL,
          self::GENERIC_REFUSAL,
          McpPrincipalKeyException::ACTOR_CLAIM_COLLISION,
        );
      }
      $this->deny(
        $toolId,
        McpPrincipalContextDeniedException::MISSING_PRINCIPAL,
        'A verified principal is required (iss, sub, and azp or act.sub): '
        . $e->reasonCode
        . '.',
      );
    }
  }

  /**
   * Refuses a token whose granted scopes miss every required name.
   *
   * Empty $requiredScopes skips. Role-fallback and kernel fixture
   * sources skip. A Paladin or sealed-token context is refused when
   * it grants none of the required names, including an empty list.
   * The untabled privileged-family sentinel is never grantable.
   *
   * @param \Drupal\mcp_sentinel\Value\McpPrincipalContext $ctx
   *   The sealed context.
   * @param string $toolId
   *   Surface or tool id for the audit row.
   * @param list<string> $requiredScopes
   *   Any-of required scope names.
   *
   * @throws \Drupal\mcp_sentinel\Exception\McpPrincipalContextDeniedException
   *   When the guard is on and no required scope is granted.
   */
  private function assertScopesAllowed(
    McpPrincipalContext $ctx,
    string $toolId,
    array $requiredScopes,
  ): void {
    if (!$this->guard->required()
      || $requiredScopes === []
      || $ctx->fromRoleFallback()
      || $ctx->fromFixture()) {
      return;
    }
    $grantable = McpScopeSatisfaction::grantable($requiredScopes);
    if ($grantable === []) {
      $this->deny(
        $toolId,
        McpPrincipalContextDeniedException::UNTABLED_PRIVILEGED_FAMILY,
        'This tool family is not on the policy table and cannot be granted.',
        NULL,
        $requiredScopes,
      );
    }
    foreach ($grantable as $scope) {
      if (McpScopeSatisfaction::granted($ctx->scopes(), $scope)) {
        return;
      }
    }
    $this->deny(
      $toolId,
      McpPrincipalContextDeniedException::REQUIRED_SCOPE_MISSING,
      'The token is missing the exact required OAuth scope.',
      NULL,
      $requiredScopes,
    );
  }

  /**
   * Refuses a Paladin context whose iss does not match the pin.
   *
   * Role-fallback and kernel fixtures skip: they are not Paladin
   * tokens. An empty pin leaves today's admit() behavior so
   * tests without settings.php still run.
   *
   * @param \Drupal\mcp_sentinel\Value\McpPrincipalContext $ctx
   *   The sealed context.
   * @param string $toolId
   *   Real tool plugin id for the audit row.
   *
   * @throws \Drupal\mcp_sentinel\Exception\McpPrincipalContextDeniedException
   *   When the guard is on and iss does not match the pin.
   */
  private function assertIssuerPinned(
    McpPrincipalContext $ctx,
    string $toolId,
  ): void {
    if ($ctx->fromRoleFallback() || $ctx->fromFixture()) {
      return;
    }
    $pinned = $this->pinnedIssuer();
    if ($pinned === '' || $ctx->issuer() === $pinned) {
      return;
    }
    $this->deny(
      $toolId,
      McpPrincipalContextDeniedException::NON_IDP_ISSUER,
      'Paladin is the sole issuer for governed tools.',
    );
  }

  /**
   * Paladin issuer from settings.php, or empty when unset.
   */
  private function pinnedIssuer(): string {
    try {
      $settings = $this->settings ?? Settings::getInstance();
    }
    catch (\BadMethodCallException) {
      return '';
    }
    $issuer = $settings->get('mcp_sentinel.paladin.issuer', '');
    return is_string($issuer) ? $issuer : '';
  }

  /**
   * Sealed context for the current request. Never a live rebuild.
   *
   * Inside a job overlay this refuses: the overlay hides the request
   * and never holds a caller-built context.
   */
  public function context(): McpPrincipalContext {
    if ($this->holder->inJobScope()) {
      $this->assertNotKilled('mcp_principal_context');
      $this->deny(
        'mcp_principal_context',
        McpPrincipalContextDeniedException::MISSING_PRINCIPAL,
        self::GENERIC_REFUSAL,
        self::OVERLAY_DENY_REASON,
      );
    }
    $sealed = $this->holder->get();
    if ($sealed instanceof McpPrincipalContext) {
      $this->assertNotKilled('mcp_principal_context', $sealed);
      return $sealed;
    }
    $this->deny(
      'mcp_principal_context',
      McpPrincipalContextDeniedException::MISSING_PRINCIPAL,
      self::GENERIC_REFUSAL,
    );
  }

  /**
   * Sealed context tools must read. Never the request attribute.
   *
   * @throws \Drupal\mcp_sentinel\Exception\McpPrincipalContextDeniedException
   *   When nothing is sealed or the sealed context has no subject.
   */
  public function sealedContext(): McpPrincipalContext {
    $ctx = $this->holder->get();
    if ($ctx instanceof McpPrincipalContext && $ctx->subject() !== '') {
      return $ctx;
    }
    throw new McpPrincipalContextDeniedException(
      McpPrincipalContextDeniedException::MISSING_PRINCIPAL,
      self::GENERIC_REFUSAL,
    );
  }

  /**
   * Writes a denied_access row with verified keys or an unverified marker.
   *
   * Written through logAlways(), the same as break-glass: a principal
   * denial is recorded even when audit_enabled is off. The principal is
   * the sealed context when one is visible; under an overlay it is an
   * empty deny-only context. X-MCP-Client is not set here. The logger
   * records it as mcp_client, labeled self-reported only.
   */
  public function writeDenialAudit(string $toolId, string $reasonCode): void {
    $this->logDenial($toolId, $reasonCode, $this->auditContext());
  }

  /**
   * Writes one denied_access row for $ctx.
   *
   * @param string $toolId
   *   Real tool plugin id for the audit row.
   * @param string $reasonCode
   *   Denial reason.
   * @param \Drupal\mcp_sentinel\Value\McpPrincipalContext $ctx
   *   Principal recorded on the row.
   * @param string $detail
   *   Optional deny message folded into metadata.explain. Must not
   *   contain secrets.
   * @param \Drupal\mcp_sentinel\Service\McpAuditEvidenceProjectionInterface|null $projection
   *   Request projection when already selected.
   * @param list<string> $requiredScopes
   *   Policy-required scopes for this refusal, when known.
   */
  private function logDenial(
    string $toolId,
    string $reasonCode,
    McpPrincipalContext $ctx,
    string $detail = '',
    ?McpAuditEvidenceProjectionInterface $projection = NULL,
    array $requiredScopes = [],
  ): void {
    $metadata = self::denialAuditMetadata(
      $toolId,
      $reasonCode,
      $ctx,
      $requiredScopes,
    );
    $carried = $this->holder->carriedPrincipal();
    if ($carried !== NULL) {
      $metadata['principal_key'] = 'unverified';
      $metadata['human_key'] = 'unverified';
      $metadata['principal_unverified'] = 'carried_queue_key';
    }
    $explainer = $this->denyExplainer ?? new McpDenyExplainer();
    $seed = $detail !== '' ? $reasonCode . ' ' . $detail : $reasonCode;
    $projection ??= $this->auditLogger->evidenceProjection();
    $metadata['explain'] = $explainer->operatorNotice($seed, projection: $projection);
    $metadata['rule'] = $explainer->explain($seed)->ruleId;
    if ($projection !== NULL) {
      $this->auditLogger->logProjectedDenial($metadata, $projection);
    }
    else {
      $this->auditLogger->logAlways('denied_access', $metadata);
    }
  }

  /**
   * Denial context with no principal.
   *
   * @return \Drupal\mcp_sentinel\Value\McpPrincipalContext
   *   An empty context.
   */
  private function emptyDenialContext(): McpPrincipalContext {
    return new McpPrincipalContext('', '', '', '', [], '', [], FALSE);
  }

  /**
   * Metadata for a principal-context denial.
   *
   * @param string $toolId
   *   Real tool plugin id for the audit row.
   * @param string $reasonCode
   *   Denial reason.
   * @param \Drupal\mcp_sentinel\Value\McpPrincipalContext $ctx
   *   Principal recorded on the row.
   * @param list<string> $requiredScopes
   *   Policy-required scopes for this refusal, when known.
   *
   * @return array<string, mixed>
   *   Audit metadata including principal_key / human_key or unverified.
   */
  public static function denialAuditMetadata(
    string $toolId,
    string $reasonCode,
    McpPrincipalContext $ctx,
    array $requiredScopes = [],
  ): array {
    $meta = [
      'tool' => $toolId !== '' ? $toolId : 'unknown_tool',
      'entity_type' => 'principal',
      'id' => $ctx->subject() !== '' ? $ctx->subject() : 'unverified',
      'operation' => 'dispatch',
      'reason' => $reasonCode,
    ];
    $meta = self::stampPrincipalFields($meta, $ctx, $requiredScopes);
    if (isset($meta['principal_unverified'])) {
      $meta['unverified_reason'] = $reasonCode;
    }
    return $meta;
  }

  /**
   * Stamps frozen Paladin principal and tenant onto a governed-read row.
   *
   * Identity is the sealed holder only. Request input, tool
   * arguments, and caller metadata cannot supply subject or tenant.
   * A missing principal, or a network call with no tenant, fails
   * closed. Success rows never use claimed_* names.
   *
   * @param array<string, mixed> $meta
   *   Existing read-audit metadata. Identity keys are stripped.
   *
   * @return array<string, mixed>
   *   Metadata with verified principal fields.
   *
   * @throws \Drupal\mcp_sentinel\Exception\McpPrincipalContextDeniedException
   *   When the sealed principal or tenant is missing.
   */
  public function stampGovernedReadFields(array $meta): array {
    foreach (self::READ_AUDIT_IDENTITY_KEYS as $key) {
      unset($meta[$key]);
    }
    $ctx = $this->holder->get();
    if (!$ctx instanceof McpPrincipalContext || $ctx->subject() === '') {
      throw new McpPrincipalContextDeniedException(
        McpPrincipalContextDeniedException::MISSING_PRINCIPAL,
        self::GENERIC_REFUSAL,
      );
    }
    if ($ctx->isNetwork() && $ctx->tenant() === '') {
      throw new McpPrincipalContextDeniedException(
        McpPrincipalContextDeniedException::MISSING_TENANT_CLAIM,
        'Network calls require a tenant claim on the validated token.',
      );
    }
    try {
      McpPrincipalKey::fromClaims($ctx->keyClaims());
    }
    catch (McpPrincipalKeyException) {
      throw new McpPrincipalContextDeniedException(
        McpPrincipalContextDeniedException::MISSING_PRINCIPAL,
        self::GENERIC_REFUSAL,
      );
    }
    return self::stampPrincipalFields($meta, $ctx);
  }

  /**
   * Stamps verified principal fields, or claimed_* when unverified.
   *
   * Verified names (iss, sub, azp, tenant, jti, granted_scopes) are
   * written only when fromClaims() succeeds. Claimed but unverified
   * values use claimed_* so an operator cannot mistake them for a
   * composed principal. principal_source is factory provenance, not
   * a token claim, so it keeps that name on both paths. Never
   * records a raw token.
   *
   * @param array<string, mixed> $meta
   *   Existing denial metadata.
   * @param \Drupal\mcp_sentinel\Value\McpPrincipalContext|null $ctx
   *   Sealed context, or NULL when the holder is missing.
   * @param list<string> $requiredScopes
   *   Policy-required scopes for this refusal, when known.
   *
   * @return array<string, mixed>
   *   Metadata with principal fields.
   */
  public static function stampPrincipalFields(
    array $meta,
    ?McpPrincipalContext $ctx,
    array $requiredScopes = [],
  ): array {
    if ($requiredScopes !== []) {
      $meta['required_scopes'] = $requiredScopes;
    }
    if ($ctx === NULL) {
      $meta['principal_key'] = 'unverified';
      $meta['human_key'] = 'unverified';
      return $meta;
    }
    $source = $ctx->source();
    if ($source !== '') {
      $meta['principal_source'] = $source;
    }
    try {
      $keys = McpPrincipalKey::fromClaims($ctx->keyClaims());
      $meta['principal_key'] = $keys['principalKey'];
      $meta['human_key'] = $keys['humanKey'];
      self::copyIfPresent($meta, 'iss', $ctx->issuer());
      self::copyIfPresent($meta, 'sub', $ctx->subject());
      self::copyIfPresent($meta, 'azp', $ctx->azp());
      self::copyIfPresent($meta, 'tenant', $ctx->tenant());
      self::copyIfPresent($meta, 'jti', $ctx->tokenId());
      if ($ctx->scopes() !== []) {
        $meta['granted_scopes'] = $ctx->scopes();
      }
      $parts = explode(McpPrincipalKey::SEPARATOR, $keys['principalKey']);
      $meta['actor'] = $parts[2] ?? '';
    }
    catch (McpPrincipalKeyException $e) {
      $meta['principal_key'] = 'unverified';
      $meta['human_key'] = 'unverified';
      $meta['principal_unverified'] = $e->reasonCode;
      self::copyIfPresent($meta, 'claimed_iss', $ctx->issuer());
      self::copyIfPresent($meta, 'claimed_sub', $ctx->subject());
      self::copyIfPresent($meta, 'claimed_azp', $ctx->azp());
      self::copyIfPresent($meta, 'claimed_tenant', $ctx->tenant());
      self::copyIfPresent($meta, 'claimed_jti', $ctx->tokenId());
      if ($ctx->scopes() !== []) {
        $meta['claimed_granted_scopes'] = $ctx->scopes();
      }
    }
    return $meta;
  }

  /**
   * Copies a non-empty string onto metadata.
   *
   * @param array<string, mixed> $meta
   *   Metadata being built.
   * @param string $key
   *   Metadata key.
   * @param string $value
   *   Value to copy when non-empty.
   */
  private static function copyIfPresent(
    array &$meta,
    string $key,
    string $value,
  ): void {
    if ($value !== '') {
      $meta[$key] = $value;
    }
  }

  /**
   * Context for a denial row. Never a live request rebuild.
   *
   * The sealed context when one is visible. Otherwise an empty
   * deny-only context: no identity from request attributes.
   */
  private function auditContext(): McpPrincipalContext {
    $held = $this->holder->get();
    if ($held instanceof McpPrincipalContext) {
      return $held;
    }
    return $this->emptyDenialContext();
  }

  /**
   * Whether a request principal is visible outside any job overlay.
   *
   * A local operator command has none. A deny-only overlay hides any
   * request seal and never inherits identity.
   */
  public function hasSealedContext(): bool {
    return !$this->holder->inJobScope()
      && $this->holder->get() instanceof McpPrincipalContext;
  }

  /**
   * Writes a denied_access row and throws.
   *
   * An audit outage must not replace the denial. The caller still
   * receives the access exception and can return 403 or a non-zero
   * exit instead of an uncaught 500.
   *
   * A failed write is a governance gap, not an allow. It is
   * logged at critical with DENIED_ACCESS_WRITE_FAILED so a
   * SIEM or dblog alert can page on an unaudited denial.
   * The line names a bounded or hashed @tool and @principal.
   * Only @class is logged, never the raw exception message
   * (it can contain SQL fragments), matching the sealed-token
   * auditor. A second chain write is not attempted: if the
   * chain is down the fallback would fail the same way.
   * Watchdog is the fallback record.
   *
   * $auditReason may differ from $reasonCode so a kill records
   * principal_killed on the row while the caller still sees the
   * generic missing-principal refusal.
   *
   * @param string $toolId
   *   Real tool plugin id for the audit row.
   * @param string $reasonCode
   *   Caller-facing denial reason.
   * @param string $message
   *   Exception message. Must not contain secrets.
   * @param string|null $auditReason
   *   Row reason when it differs from $reasonCode.
   * @param list<string> $requiredScopes
   *   Policy-required scopes for this refusal, when known.
   *
   * @throws \Drupal\mcp_sentinel\Exception\McpPrincipalContextDeniedException
   */
  private function deny(
    string $toolId,
    string $reasonCode,
    string $message,
    ?string $auditReason = NULL,
    array $requiredScopes = [],
  ): never {
    $rowReason = $auditReason ?? $reasonCode;
    $projection = $this->auditLogger->evidenceProjection();
    try {
      $this->logDenial(
        $toolId,
        $rowReason,
        $this->auditContext(),
        $message,
        $projection,
        $requiredScopes,
      );
    }
    catch (\Throwable $e) {
      if ($projection !== NULL) {
        $this->auditLogger->withoutRequestDetails(fn () => $this->logger->critical(
          self::DENIED_ACCESS_WRITE_FAILED . ': principal-context denial was not recorded.',
        ));
      }
      else {
        $this->logger->critical(
        '@event: principal-context denial was not recorded '
        . '(@reason) for @tool (@principal): @class',
        [
          '@event' => self::DENIED_ACCESS_WRITE_FAILED,
          '@reason' => $rowReason,
          '@tool' => $this->watchdogBoundId(
            $toolId !== '' ? $toolId : 'unknown_tool',
          ),
          '@principal' => $this->watchdogPrincipalKey(),
          '@class' => $e::class,
        ],
        );
      }
    }
    throw new McpPrincipalContextDeniedException(
      $reasonCode,
      $reasonCode === McpPrincipalContextDeniedException::REQUIRED_SCOPE_MISSING
        ? McpDenyExplainer::CALLER_MESSAGE
        : $message,
    );
  }

  /**
   * Bounded or hashed principal for the unaudited-denial watchdog line.
   *
   * A carried overlay is unverified on the row, so it stays
   * unverified here. A composed key is passed through
   * boundChainIdentity() so a 771-character subject becomes
   * sha256:<hex> instead of a watchdog line that cannot fit.
   * A missing key, or a key that cannot be composed, is
   * "unverified". This helper must not throw: the caller
   * still has to deny.
   */
  private function watchdogPrincipalKey(): string {
    if ($this->holder->carriedPrincipal() !== NULL) {
      return 'unverified';
    }
    try {
      $key = $this->auditContext()->principalKey();
    }
    catch (\Throwable) {
      $key = 'unverified';
    }
    return $this->watchdogBoundId($key);
  }

  /**
   * Bounds or hashes a watchdog field the way entity_id is bounded.
   *
   * Tool and principal placeholders share this helper so an
   * oversize plugin id cannot blow the critical line.
   *
   * @param string $value
   *   Tool id or principal key.
   *
   * @return string
   *   The original when it fits, otherwise sha256:<hex>.
   */
  private function watchdogBoundId(string $value): string {
    $bounded = McpAuditLogger::boundChainIdentity(['id' => $value]);
    return (string) $bounded['id'];
  }

  /**
   * Refuses a killed sealed or carried principal with a generic deny.
   *
   * Behind the principal-context guard so a red run that injects
   * disableForTest() does not enforce the kill.
   *
   * @param string $toolId
   *   Real tool plugin id for the audit row.
   * @param \Drupal\mcp_sentinel\Value\McpPrincipalContext|null $ctx
   *   Sealed context when one is visible.
   *
   * @throws \Drupal\mcp_sentinel\Exception\McpPrincipalContextDeniedException
   */
  private function assertNotKilled(string $toolId, ?McpPrincipalContext $ctx = NULL): void {
    if (!$this->guard->required()
      || $this->guard->weakened(McpPrincipalContextGuard::WEAKEN_SKIP_KILL)) {
      return;
    }
    $carried = $this->holder->carriedPrincipal();
    if (!$this->killSwitch->isContextKilled($ctx, $carried)) {
      return;
    }
    $this->deny(
      $toolId,
      McpPrincipalContextDeniedException::MISSING_PRINCIPAL,
      self::GENERIC_REFUSAL,
      McpKillSwitch::DENY_REASON,
    );
  }

}
