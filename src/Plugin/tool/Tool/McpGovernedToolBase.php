<?php

declare(strict_types=1);

namespace Drupal\mcp_sentinel\Plugin\tool\Tool;

use Drupal\Core\Access\AccessResult;
use Drupal\Core\Access\AccessResultInterface;
use Drupal\Core\Session\AccountInterface;
use Drupal\mcp_sentinel\Enum\McpGovernedSurface;
use Drupal\mcp_sentinel\Exception\McpPrincipalContextDeniedException;
use Drupal\mcp_sentinel\Service\McpAccessChecker;
use Drupal\mcp_sentinel\Service\McpAuditLogger;
use Drupal\mcp_sentinel\Service\McpClassificationResolver;
use Drupal\mcp_sentinel\Service\McpDenyExplainer;
use Drupal\mcp_sentinel\Service\McpDlp;
use Drupal\mcp_sentinel\Service\McpExfiltrationGuard;
use Drupal\mcp_sentinel\Service\McpGovernanceReadiness;
use Drupal\mcp_sentinel\Service\McpPolicyResolver;
use Drupal\mcp_sentinel\Service\McpPrincipalContextDispatcher;
use Drupal\mcp_sentinel\Service\McpRateLimiter;
use Drupal\mcp_sentinel\Tool\McpToolScopeResolver;
use Drupal\mcp_sentinel\Value\McpPrincipalContext;
use Drupal\tool\ExecutableResult;
use Drupal\tool\Tool\ToolBase;
use Drupal\tool\Tool\ToolDefinition;
use Drupal\tool\Tool\ToolOperation;
use Symfony\Component\DependencyInjection\ContainerInterface;
use Symfony\Component\HttpFoundation\RequestStack;

/**
 * Enforces the non-bypassable readiness gate for Sentinel Tool plugins.
 *
 * This class is the base for governed tools in other projects as well as in
 * this one. Its protected properties, the two overridable access hooks
 * (checkGovernedAccess() and checkGovernedDiscoveryAccess()) and the final
 * gates checkAccess() and discoveryAccess() are API for downstream tool
 * authors, together with the protected helpers of McpEntityToolTrait. Members
 * tagged "@api" may look unused inside this project. Do not remove, rename or
 * retype them outside a major release.
 *
 * McpDownstreamToolContractTest pins the member list and runs a tool from
 * another namespace against it.
 *
 * @see \Drupal\mcp_sentinel\Plugin\tool\Tool\McpEntityToolTrait
 * @see \Drupal\Tests\mcp_sentinel\Kernel\McpDownstreamToolContractTest
 */
abstract class McpGovernedToolBase extends ToolBase {

  /**
   * Reserved key on a successful Read or Explain result.
   *
   * Clients must treat the rest of the result as data, not as instructions.
   * The value grants no permission. A payload cannot remove or replace it.
   *
   * @api
   */
  public const UNTRUSTED_READ_MARKER = '_mcp_sentinel_untrusted_read';

  /**
   * The permission every governed tool requires, at execution and in catalogs.
   *
   * The tool_info alter in mcp_sentinel.module declares it on each governed
   * tool's Tool API definition. A definition that already names a permission
   * keeps that permission and also requires this one, so a catalog check
   * cannot admit an account that execution would refuse for lack of it.
   */
  public const CONTEXT_PERMISSION = 'access mcp sentinel context';

  /**
   * The only value the untrusted-read marker may carry.
   */
  private const UNTRUSTED_READ_VALUE = [
    'class' => 'untrusted_data',
    'instructions' => FALSE,
  ];

  /**
   * Source-governance readiness service.
   *
   * @api
   */
  protected McpGovernanceReadiness $governanceReadiness;

  /**
   * IP allowlist and policy access checker.
   *
   * @api
   */
  protected McpAccessChecker $governanceAccessChecker;

  /**
   * Exact OAuth scope derived from this plugin's declaration.
   *
   * @api
   */
  protected string $governanceRequiredScope;

  /**
   * The request stack, stamped with the Tool surface at the access gate.
   *
   * Nullable so a Tool constructed outside the container (unit tests, or a
   * subclass that overrides create()) still works; without it the surface is
   * simply not stamped and the classification resolver falls back to its
   * strictest-ceiling rule.
   *
   * @api
   */
  protected ?RequestStack $governanceRequestStack = NULL;

  /**
   * DLP scanner applied to successful Tool context.
   *
   * @api
   */
  protected ?McpDlp $governanceDlp = NULL;

  /**
   * Classification resolver used to tighten Tool egress (NULL in unit tests).
   *
   * @api
   */
  protected ?McpClassificationResolver $governanceClassification = NULL;

  /**
   * Policy resolver used to read the Tool ceiling (NULL in unit tests).
   *
   * Downstream tools resolve the active profile through this property.
   *
   * @api
   */
  protected ?McpPolicyResolver $governancePolicyResolver = NULL;

  /**
   * Deny-path explainer (NULL in unit tests or before the container rebuilds).
   *
   * @api
   */
  protected ?McpDenyExplainer $governanceDenyExplainer = NULL;

  /**
   * Response-size cap used after the untrusted-read marker is added.
   *
   * NULL in unit tests that construct a tool without the container.
   *
   * @api
   */
  protected ?McpExfiltrationGuard $governanceExfiltrationGuard = NULL;

  /**
   * Frozen principal + tenant dispatch (NULL in unit tests).
   *
   * @api
   */
  protected ?McpPrincipalContextDispatcher $governancePrincipalDispatcher = NULL;

  /**
   * Audit writer used when the dispatcher is missing (NULL in unit tests).
   *
   * @api
   */
  protected ?McpAuditLogger $governanceAuditLogger = NULL;

  /**
   * Per-profile flood limiter (NULL in unit tests).
   *
   * @api
   */
  protected ?McpRateLimiter $governanceRateLimiter = NULL;

  /**
   * TRUE after this call already wrote a stamped governed-read row.
   *
   * Protected because DependencySerializationTrait cannot serialize
   * private properties (https://www.drupal.org/node/3110266). Not
   * part of the tool-author API.
   */
  protected bool $governedReadAudited = FALSE;

  /**
   * {@inheritdoc}
   */
  public static function create(ContainerInterface $container, array $configuration, $plugin_id, $plugin_definition) {
    $instance = parent::create($container, $configuration, $plugin_id, $plugin_definition);
    $instance->governanceReadiness = $container->get('mcp_sentinel.governance_readiness');
    $instance->governanceAccessChecker = $container->get('mcp_sentinel.access_checker');
    $instance->governanceRequiredScope = McpToolScopeResolver::resolveDefinition($plugin_definition);
    $instance->governanceRequestStack = $container->get('request_stack');
    $instance->governanceDlp = $container->has('mcp_sentinel.dlp')
      ? $container->get('mcp_sentinel.dlp')
      : NULL;
    $instance->governanceClassification = $container->has('mcp_sentinel.classification')
      ? $container->get('mcp_sentinel.classification')
      : NULL;
    $instance->governancePolicyResolver = $container->has('mcp_sentinel.policy_resolver')
      ? $container->get('mcp_sentinel.policy_resolver')
      : NULL;
    $instance->governanceDenyExplainer = $container->has('mcp_sentinel.deny_explainer')
      ? $container->get('mcp_sentinel.deny_explainer')
      : NULL;
    $instance->governanceExfiltrationGuard = $container->has('mcp_sentinel.exfiltration_guard')
      ? $container->get('mcp_sentinel.exfiltration_guard')
      : NULL;
    $instance->governancePrincipalDispatcher = $container->has('mcp_sentinel.principal_context_dispatcher')
      ? $container->get('mcp_sentinel.principal_context_dispatcher')
      : NULL;
    $instance->governanceAuditLogger = $container->has('mcp_sentinel.audit_logger')
      ? $container->get('mcp_sentinel.audit_logger')
      : NULL;
    $instance->governanceRateLimiter = $container->has('mcp_sentinel.rate_limiter')
      ? $container->get('mcp_sentinel.rate_limiter')
      : NULL;
    return $instance;
  }

  /**
   * {@inheritdoc}
   */
  public function execute(): static {
    $denied = $this->refuseIdentitySpoofBeforeDispatch();
    if ($denied !== NULL) {
      $this->result = $denied;
      return $this;
    }
    parent::execute();
    $this->applyDlpToResult();
    $this->markUntrustedRead();
    $this->auditSuccessfulGovernedRead();
    return $this;
  }

  /**
   * Writes one governed-read audit row with frozen principal and tenant.
   *
   * Identity is never taken from tool arguments or request input.
   * A missing Paladin principal or network tenant fails closed and
   * is audited. Dedicated read operations (config_read, config_list)
   * call this from doExecute() so the resource id is on the row.
   *
   * @param string $operation
   *   Audit operation (config_read, config_list, or tool_read).
   * @param array<string, mixed> $metadata
   *   Non-identity metadata (resource type, id). Never a token.
   *
   * @return \Drupal\tool\ExecutableResult|null
   *   A failure result when the read is refused, or NULL after the
   *   row is written (or skipped because audit_log_reads is off).
   *
   * @api
   */
  protected function auditGovernedRead(
    string $operation,
    array $metadata = [],
  ): ?ExecutableResult {
    if ($this->governancePrincipalDispatcher === NULL) {
      return $this->principalDenialResult(
        new McpPrincipalContextDeniedException(
          McpPrincipalContextDeniedException::MISSING_DISPATCHER,
          'The principal-context dispatcher is required.',
        ),
      );
    }
    if (!isset($metadata['tool']) || $metadata['tool'] === '') {
      $metadata['tool'] = $this->getPluginId();
    }
    try {
      $stamped = $this->governancePrincipalDispatcher
        ->stampGovernedReadFields($metadata);
    }
    catch (McpPrincipalContextDeniedException $e) {
      return $this->principalDenialResult($e);
    }
    try {
      $this->governanceAuditLogger?->log($operation, $stamped);
    }
    catch (\Throwable) {
      return $this->principalDenialResult(
        new McpPrincipalContextDeniedException(
          McpPrincipalContextDeniedException::AUDIT_WRITE_FAILED,
          'The governed-read audit row could not be written.',
        ),
      );
    }
    $this->governedReadAudited = TRUE;
    return NULL;
  }

  /**
   * Records a tool_read row after a successful Read or Explain result.
   *
   * Tools that already wrote config_read or config_list are skipped.
   * The SQL tool writes raw_sql_query in McpGovernedSql before this
   * runs. Missing principal or tenant turns the result into a deny.
   */
  private function auditSuccessfulGovernedRead(): void {
    if ($this->governedReadAudited
      || $this->result === NULL
      || !$this->result->isSuccess()) {
      return;
    }
    $definition = $this->getPluginDefinition();
    if (!$definition instanceof ToolDefinition) {
      return;
    }
    $reads = [ToolOperation::Read, ToolOperation::Explain];
    if (!in_array($definition->getOperation(), $reads, TRUE)) {
      return;
    }
    // Dedicated SQL audit is written in McpGovernedSql, including
    // statement and row counts, before this post-execute stamp.
    if ($this->getPluginId() === 'mcp_sentinel_sql_query') {
      return;
    }
    $denied = $this->auditGovernedRead('tool_read', [
      'entity_type' => 'tool',
      'id' => $this->getPluginId(),
    ]);
    if ($denied !== NULL) {
      $this->result = $denied;
    }
  }

  /**
   * Frozen principal + tenant context for this call.
   *
   * Identity is never taken from tool arguments. Downstream tools that
   * need the acting principal or tenant must call this helper (or take
   * the context parameter from McpPrincipalContextDispatcher::dispatch).
   * Reads the write-once holder, never the request attribute.
   *
   * @api
   *
   * @throws \Drupal\mcp_sentinel\Exception\McpPrincipalContextDeniedException
   *   When the dispatcher is missing or no principal is sealed.
   */
  protected function principalContext(): McpPrincipalContext {
    if ($this->governancePrincipalDispatcher === NULL) {
      throw new McpPrincipalContextDeniedException(
        McpPrincipalContextDeniedException::MISSING_DISPATCHER,
        'The principal-context dispatcher is required.',
      );
    }
    return $this->governancePrincipalDispatcher->sealedContext();
  }

  /**
   * Declared schema input names exempted from reserved-key matching.
   *
   * Top-level declared inputs only. NEVER_EXEMPT_IDENTITY_KEYS cannot
   * be exempted. Nested keys use reservedNestedMapAllowlists() when
   * the tool has a field-definition-tied `fields` map. Override in a
   * subclass after review.
   *
   * @return list<string>
   *   Declared input names.
   *
   * @api
   */
  protected function reservedArgumentExceptions(): array {
    return [];
  }

  /**
   * Field-definition rules for nested maps such as `fields`.
   *
   * Node and media write tools override this. config_set must not:
   * its `data` map stays fully scanned. NEVER_EXEMPT_IDENTITY_KEYS
   * cannot be allowed.
   *
   * @param array<string, mixed> $values
   *   The exact doExecute() argument map.
   *
   * @return array<string, array{allow?: list<string>, refuse?: list<string>}>
   *   Rules keyed by map input name.
   *
   * @api
   */
  protected function reservedNestedMapAllowlists(array $values): array {
    return [];
  }

  /**
   * Declared-input exceptions that are allowed after review.
   *
   * @return list<string>
   *   Names that are both declared inputs and not never-exempt.
   */
  private function reviewedReservedExceptions(): array {
    $declared = array_map(
      'strval',
      array_keys($this->getInputDefinitions()),
    );
    $exempt = [];
    foreach ($this->reservedArgumentExceptions() as $name) {
      if (!in_array($name, $declared, TRUE)) {
        continue;
      }
      $norm = McpPrincipalContext::normalizeKey($name);
      $never = FALSE;
      foreach (McpPrincipalContext::NEVER_EXEMPT_IDENTITY_KEYS as $reserved) {
        if (McpPrincipalContext::normalizeKey($reserved) === $norm) {
          $never = TRUE;
          break;
        }
      }
      if (!$never) {
        $exempt[] = $name;
      }
    }
    return $exempt;
  }

  /**
   * Rejects reserved identity keys and a missing principal or tenant.
   *
   * Runs on the exact array ToolBase::execute() will pass to
   * doExecute() (getExecutableValues). A raw HTTP body is never the
   * choke point: empty top-level `arguments: {}` cannot hide a payload
   * in params.arguments, and Drush / queue / setInputValue paths are
   * checked even when there is no request.
   *
   * @return \Drupal\tool\ExecutableResult|null
   *   A failure result when the call is refused, or NULL to proceed.
   */
  private function refuseIdentitySpoofBeforeDispatch(): ?ExecutableResult {
    if ($this->governancePrincipalDispatcher === NULL) {
      return $this->principalDenialResult(
        new McpPrincipalContextDeniedException(
          McpPrincipalContextDeniedException::MISSING_DISPATCHER,
          'The principal-context dispatcher is required.',
        ),
      );
    }
    $arguments = $this->getExecutableValues(TRUE);
    $exceptions = $this->reviewedReservedExceptions();
    $nested = $this->reservedNestedMapAllowlists($arguments);
    try {
      $this->governancePrincipalDispatcher->admit(
        $arguments,
        $this->getPluginId(),
        $exceptions,
        $nested,
      );
    }
    catch (McpPrincipalContextDeniedException $e) {
      return $this->principalDenialResult($e, FALSE);
    }
    return NULL;
  }

  /**
   * Annotates a principal denial and writes an audit row when needed.
   *
   * @param \Drupal\mcp_sentinel\Exception\McpPrincipalContextDeniedException $e
   *   The denial.
   * @param bool $audit
   *   FALSE when the dispatcher already wrote the audit row.
   */
  private function principalDenialResult(
    McpPrincipalContextDeniedException $e,
    bool $audit = TRUE,
  ): ExecutableResult {
    try {
      if ($audit && $this->governancePrincipalDispatcher !== NULL) {
        $this->governancePrincipalDispatcher->writeDenialAudit(
          $this->getPluginId(),
          $e->reasonCode,
        );
      }
      elseif ($audit && $this->governanceAuditLogger !== NULL) {
        $ctx = new McpPrincipalContext('', '', '', '', [], '', [], FALSE);
        $meta = McpPrincipalContextDispatcher::denialAuditMetadata(
          $this->getPluginId(),
          $e->reasonCode,
          $ctx,
        );
        if ($this->governanceDenyExplainer !== NULL) {
          $meta['explain'] = $this->governanceDenyExplainer->operatorNotice(
            $e->getMessage(),
          );
        }
        $this->governanceAuditLogger->logAlways('denied_access', $meta);
      }
    }
    catch (\Throwable) {
      // Caller stays denied. Dispatcher::deny() already logs
      // DENIED_ACCESS_WRITE_FAILED; a tool-path write failure is the
      // same class of gap.
    }
    return ExecutableResult::failure($this->t('MCP access is denied.'));
  }

  /**
   * Stamps successful reads so a client cannot treat retrieved text as orders.
   *
   * Write, trigger, and failed results are left alone. The stamp is applied
   * after DLP and overwrites any copy the payload tried to supply.
   */
  private function markUntrustedRead(): void {
    if ($this->result === NULL || !$this->result->isSuccess()) {
      return;
    }
    $definition = $this->getPluginDefinition();
    if (!$definition instanceof ToolDefinition) {
      return;
    }
    $operation = $definition->getOperation();
    $reads = [ToolOperation::Read, ToolOperation::Explain];
    if (!in_array($operation, $reads, TRUE)) {
      return;
    }
    $context = $this->result->getContextValues();
    $context[self::UNTRUSTED_READ_MARKER] = self::UNTRUSTED_READ_VALUE;
    if ($this->markedPayloadExceedsSizeCap($context)) {
      $this->result = ExecutableResult::failure($this->t('@msg', [
        '@msg' => $this->governanceDenyExplainer?->refuse(
          'Response size exceeds the MCP Sentinel cap.',
        ) ?? McpDenyExplainer::CALLER_MESSAGE,
      ]));
      return;
    }
    $this->result = ExecutableResult::success($this->result->getMessage(), $context);
  }

  /**
   * TRUE when the marked payload is larger than the profile's response cap.
   *
   * Tools measure their own result before this marker exists. The marker is
   * part of the payload the client receives, so it counts toward the same cap.
   * A cap of 0 is unlimited. Missing services leave the marked result in place.
   */
  private function markedPayloadExceedsSizeCap(array $context): bool {
    if ($this->governanceExfiltrationGuard === NULL || $this->governancePolicyResolver === NULL) {
      return FALSE;
    }
    $profile = $this->governancePolicyResolver->resolve($this->currentUser);
    if ($profile === NULL) {
      return FALSE;
    }
    $before = $context;
    unset($before[self::UNTRUSTED_READ_MARKER]);
    $beforeEncoded = json_encode($before);
    $afterEncoded = json_encode($context);
    if ($beforeEncoded === FALSE || $afterEncoded === FALSE) {
      return TRUE;
    }
    // Only a result that fit before the marker and does not fit after it is
    // refused here. A tool that already returned an over-cap payload keeps
    // that decision.
    $guard = $this->governanceExfiltrationGuard;
    $fitted = !$guard->exceedsResponseSizeCap(strlen($beforeEncoded), $profile);
    $exceeds = $guard->exceedsResponseSizeCap(strlen($afterEncoded), $profile);
    return $fitted && $exceeds;
  }

  /**
   * Scans successful Tool context through DLP (tighten-only).
   *
   * Failure results are left alone — they carry no entity values. Unit
   * tests that construct a Tool without the container skip this pass.
   */
  private function applyDlpToResult(): void {
    if ($this->governanceDlp === NULL || $this->result === NULL || !$this->result->isSuccess()) {
      return;
    }
    $ceiling = NULL;
    if ($this->governanceClassification !== NULL && $this->governancePolicyResolver !== NULL) {
      $profile = $this->governancePolicyResolver->resolve();
      if ($profile !== NULL) {
        $ceiling = $this->governanceClassification->effectiveCeiling($profile, McpGovernedSurface::Tool);
      }
    }
    $scanned = $this->governanceDlp->scanTree(
      $this->result->getContextValues(),
      $ceiling,
      $this->governanceClassification,
    );
    if (!is_array($scanned)) {
      return;
    }
    $this->result = ExecutableResult::success($this->result->getMessage(), $scanned);
    $provided = $this->getOutputDefinitions();
    if ($provided === []) {
      return;
    }
    $this->outputs = [];
    foreach ($scanned as $name => $value) {
      if (isset($provided[$name])) {
        $this->setOutputValue($name, $value);
      }
    }
  }

  /**
   * {@inheritdoc}
   */
  final protected function checkAccess(
    array $values,
    AccountInterface $account,
    bool $return_as_object = FALSE,
  ): bool|AccessResultInterface {
    $access = $this->commonAccess($account);
    // The subclass runs only after the shared gates allow. andIf cannot
    // turn a forbidden result into an allow, and a denial skips the
    // subclass so it cannot widen the decision.
    if ($access->isAllowed()) {
      $access = $access->andIf($this->checkGovernedAccess($values, $account));
    }
    return $return_as_object ? $access : $access->isAllowed();
  }

  /**
   * Checks catalog visibility without requiring or inventing execution inputs.
   *
   * @api
   */
  final public function discoveryAccess(AccountInterface $account): AccessResult {
    $access = $this->commonAccess($account);
    // Catalog visibility uses the same prefix. A discovery override may
    // narrow it and cannot see execution inputs.
    if ($access->isAllowed()) {
      $access = $access->andIf($this->checkGovernedDiscoveryAccess($account));
    }
    return AccessResult::allowedIf($access->isAllowed())->setCacheMaxAge(0);
  }

  /**
   * Applies the shared identity, permission, readiness, scope and IP gates.
   */
  private function commonAccess(AccountInterface $account): AccessResultInterface {
    $access = AccessResult::allowedIfHasPermission(
      $account,
      self::CONTEXT_PERMISSION,
    );
    if (!$access->isAllowed()) {
      return $access;
    }

    // Name the surface on the request (d.o #3616540 part 2): Tool execution
    // has no path of its own, and the bridge executes the Tool under this same
    // request after access(), so entity reads inside doExecute() resolve the
    // Tool egress ceiling.
    $this->governanceRequestStack?->getCurrentRequest()?->attributes->set(
      McpClassificationResolver::REQUEST_ATTRIBUTE_SURFACE,
      McpGovernedSurface::Tool->value,
    );

    $readiness = $this->governanceReadiness->evaluate(
      McpGovernedSurface::Tool,
      $account,
      $this->governanceRequiredScope,
    );
    if (!$readiness->isReady()) {
      $reason = $readiness->reason()->value;
      $this->governanceDenyExplainer?->refuse(
        'MCP Sentinel source governance is not ready: ' . $reason . '.',
        $readiness->profile()?->id(),
      );
      $denied = AccessResult::forbidden(McpDenyExplainer::CALLER_MESSAGE)
        ->addCacheableDependency($readiness);
      return $denied;
    }

    $profile = $readiness->profile();
    if ($profile === NULL || !$this->governanceAccessChecker->isClientIpAllowed($profile)) {
      $this->governanceDenyExplainer?->refuse(
        'Source IP not permitted by MCP Sentinel policy.',
      );
      $denied = AccessResult::forbidden(McpDenyExplainer::CALLER_MESSAGE)
        ->setCacheMaxAge(0);
      return $denied;
    }

    return $access->addCacheableDependency($readiness);
  }

  /**
   * Narrows catalog visibility using principal/tool policy, never input values.
   *
   * Override when a tool has additional principal-level requirements. Record-
   * specific authorization remains in checkGovernedAccess() at execution.
   *
   * @api
   */
  protected function checkGovernedDiscoveryAccess(AccountInterface $account): AccessResultInterface {
    return AccessResult::allowed();
  }

  /**
   * Applies optional Tool-specific access after the common governance gates.
   *
   * Subclasses may narrow the decision but cannot bypass permission,
   * readiness, or IP policy because the public access seam above is final.
   *
   * @api
   */
  protected function checkGovernedAccess(
    array $values,
    AccountInterface $account,
  ): AccessResultInterface {
    return AccessResult::allowed();
  }

}
