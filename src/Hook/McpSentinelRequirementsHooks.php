<?php

declare(strict_types=1);

namespace Drupal\mcp_sentinel\Hook;

use Drupal\Core\Config\ConfigFactoryInterface;
use Drupal\Core\Database\Connection;
use Drupal\Core\Datetime\DateFormatterInterface;
use Drupal\Core\Entity\EntityTypeManagerInterface;
use Drupal\Core\Extension\ModuleHandlerInterface;
use Drupal\Core\Extension\Requirement\RequirementSeverity;
use Drupal\Core\Hook\Attribute\Hook;
use Drupal\Core\StringTranslation\StringTranslationTrait;
use Drupal\Core\Url;
use Drupal\mcp_sentinel\Enum\McpGovernanceReadinessReason;
use Drupal\mcp_sentinel\Install\Requirements\McpSentinelRequirements as InstallRequirements;
use Drupal\mcp_sentinel\McpStatusReportOverlap;
use Drupal\mcp_sentinel\Service\McpClassificationResolver;
use Drupal\mcp_sentinel\Service\McpEvidenceGuard;
use Drupal\mcp_sentinel\Service\McpGovernanceReadiness;
use Drupal\mcp_sentinel\Service\McpRoleAssertions;
use Drupal\mcp_sentinel\Service\McpTestRunEnvironment;
use Drupal\mcp_sentinel\Service\McpTranslationDraftReporter;
use Drupal\mcp_sentinel\Service\McpUrgentConditions;
use Symfony\Component\DependencyInjection\Attribute\Autowire;

/**
 * Status-report and update requirements for MCP Sentinel.
 *
 * Drupal 11.2 split hook_requirements() by phase and replaced the
 * REQUIREMENT_* constants with RequirementSeverity. Drupal 12 removes the
 * constants, so the procedural hook is gone. The install phase lives in
 * \Drupal\mcp_sentinel\Install\Requirements\McpSentinelRequirements.
 */
final class McpSentinelRequirementsHooks {

  use StringTranslationTrait;

  public function __construct(
    private readonly ModuleHandlerInterface $moduleHandler,
    private readonly ConfigFactoryInterface $configFactory,
    private readonly EntityTypeManagerInterface $entityTypeManager,
    private readonly Connection $database,
    private readonly DateFormatterInterface $dateFormatter,
    #[Autowire(service: 'mcp_sentinel.evidence_guard')]
    private readonly McpEvidenceGuard $evidenceGuard,
    #[Autowire(service: 'mcp_sentinel.governance_readiness')]
    private readonly McpGovernanceReadiness $governanceReadiness,
    #[Autowire(service: 'mcp_sentinel.classification')]
    private readonly McpClassificationResolver $classification,
    #[Autowire(service: 'mcp_sentinel.urgent_conditions')]
    private readonly McpUrgentConditions $urgentConditions,
    #[Autowire(service: 'mcp_sentinel.translation_draft_reporter')]
    private readonly McpTranslationDraftReporter $translationDraftReporter,
    #[Autowire(service: 'mcp_sentinel.role_assertions')]
    private readonly McpRoleAssertions $roleAssertions,
    #[Autowire(service: 'mcp_sentinel.test_run_environment')]
    private readonly McpTestRunEnvironment $testRun,
  ) {}

  /**
   * Implements hook_update_requirements().
   *
   * A missing Spoofchecker is an ERROR in every phase.
   *
   * @return array<string, array<string, mixed>>
   *   Requirements keyed by ID.
   */
  #[Hook('update_requirements')]
  public function update(): array {
    return InstallRequirements::getRequirements();
  }

  /**
   * Implements hook_runtime_requirements().
   *
   * Fail-loud guard against the silent no-op failure mode: when the module is
   * enabled but governance can never engage, it fails open without telling
   * anyone. A missing Spoofchecker is an ERROR in every phase.
   * Enabling mcp_sentinel_test outside a PHPUnit run or Drupal test
   * child is an ERROR: that module admits a test principal.
   * This emits a runtime status-report WARNING in either of the two situations
   * where no request can ever be governed and gated:
   *
   *   - No channel can trigger governance.
   *     McpOauthContext::isAgentChannel() can only return TRUE when
   *     agent_oauth_clients or agent_scopes is non-empty, and the local-dev
   *     role fallback (McpPolicyResolver::isGoverned()) only applies when
   *     governed_role_fallback is on AND a non-forbidden governed role is
   *     configured. If neither path can ever fire, isGoverned() is always
   *     FALSE and no entity-access gate runs.
   *   - No policy profile exists. Even when a request is governed,
   *     McpPolicyResolver::resolve() returns NULL when there is no policy
   *     profile to resolve to, so no read/write/delete gate is ever applied.
   *
   * The check mirrors how isAgentChannel()/McpPolicyResolver actually decide so
   * the warning is accurate, and links to the settings form so the operator can
   * fix it. Install does not need these checks because a fresh install ships
   * sensible defaults.
   *
   * When that WARNING names the same gap as the source-contract ERROR
   * (agent_scopes_missing or active_profile_missing), the Status report keeps
   * both severities on the one ERROR row instead of repeating the gap. Distinct
   * gaps stay two rows. What is reported does not change; only the overlap is
   * presented once.
   *
   * @return array<string, array<string, mixed>>
   *   Requirements keyed by ID.
   */
  #[Hook('runtime_requirements')]
  public function runtime(): array {
    $requirements = InstallRequirements::getRequirements();

    // The hidden test module admits a principal. That is never safe
    // on a live site. Check before every other runtime row so a
    // disabled-governance early-return cannot hide it. Tests inject
    // McpTestRunEnvironment(FALSE) to prove the error; a live PHPUnit
    // or Drupal test child stays silent so existing Functional tests
    // keep a green status report.
    if ($this->moduleHandler->moduleExists('mcp_sentinel_test')
      && !$this->testRun->inTestRun()) {
      $requirements['mcp_sentinel_test_enabled'] = [
        'title' => $this->t(
          'MCP Sentinel: test module enabled outside a test run',
        ),
        'value' => $this->t('mcp_sentinel_test is enabled'),
        'severity' => RequirementSeverity::Error,
        'description' => $this->t('The hidden <code>mcp_sentinel_test</code> module admits a functional-test principal and defers the claimless seal. It must run only under PHPUnit or a Drupal test child (<code>DRUPAL_TEST_IN_CHILD_SITE</code>). Uninstall it with <code>drush pmu mcp_sentinel_test</code>.'),
      ];
    }

    // Deliberately before the governance early-return below: without
    // audit_chain this module cannot record anything at all,
    // which is true whether or not governance is switched on. McpAuditLogger
    // throws rather than recording nothing quietly, so in this state governed
    // writes are refused — the status report has to say why.
    if (!$this->moduleHandler->moduleExists('audit_chain')) {
      $requirements['mcp_sentinel_audit_chain_missing'] = [
        'title' => $this->t('MCP Sentinel: audit_chain is not enabled'),
        'value' => $this->t('Required module missing'),
        'severity' => RequirementSeverity::Error,
        'description' => $this->t('MCP Sentinel records every governed operation through the <code>audit_chain</code> module, which is not enabled. Governed operations are refused rather than performed unaudited. Run <code>drush en audit_chain</code> and then <code>drush updatedb</code>.'),
      ];
      return $requirements;
    }

    // Uncertain evidence receipts (#3616539): a governed evidence-required
    // mutation is durable but its execution receipt has not committed. Cron
    // retries reconciliation; until the ledger drains, the gap is an ERROR —
    // a high-assurance action without its proof is exactly what the
    // evidence-required class exists to prevent, and it must never sit green.
    // Before the enabled early-return on purpose: disabling governance after
    // the fact must not hide a ledger that has not drained.
    $uncertain = $this->evidenceGuard->uncertainCount();
    if ($uncertain > 0) {
      $requirements['mcp_sentinel_evidence_uncertain'] = [
        'title' => $this->t('MCP Sentinel: evidence receipts awaiting reconciliation'),
        'value' => $this->t('@count uncertain receipt(s) pending', ['@count' => $uncertain]),
        'severity' => RequirementSeverity::Error,
        'description' => $this->t('One or more governed evidence-required mutations are durable but their execution receipts could not commit to the audit chain. Reconciliation retries on cron; if this persists, check the audit chain storage and signing key. These outcomes are recorded as uncertain and are not reported as proven successes.'),
      ];
    }

    $config = $this->configFactory->get('mcp_sentinel.settings');
    if (!$config->get('enabled')) {
      // The operator has explicitly turned governance off; nothing to warn
      // about.
      return $requirements;
    }

    // Report the same connector-facing source contract enforced at runtime.
    // This is intentionally stricter than the legacy "a channel could fire"
    // warning below: a non-empty scope string is not production readiness when
    // server/OAuth/audit/tool registration or designated identity wiring is
    // absent. Reuse the typed evaluator so the status report, readiness
    // endpoint, Tool base, and API subscribers cannot drift into conflicting
    // answers.
    // Keep the typed reason so the WARNING block below can fold the same gap
    // onto this ERROR row instead of emitting a second requirement key.
    $contract_reason = NULL;
    $contract = $this->governanceReadiness->contractStatus();
    if (!$contract->isReady()) {
      $contract_reason = $contract->reason();
      // denied() always pairs not-ready with a reason; contractStatus()
      // never returns not-applicable. Keep the ERROR row even if that
      // contract is ever broken — the status report must not fatal.
      $reason = $contract_reason instanceof McpGovernanceReadinessReason
        ? $contract_reason->value
        : 'not_ready';
      $requirements['mcp_sentinel_contract_not_ready'] = [
        'title' => $this->t('MCP Sentinel: source-governance contract not ready'),
        'value' => $this->t('Not ready (@reason)', ['@reason' => $reason]),
        'severity' => RequirementSeverity::Error,
        'description' => $this->t('Governed MCP product paths are refused until the source contract is complete. Review the <a href=":url">MCP Sentinel settings</a>, enable the required server/bridge/OAuth/audit modules, provision a designated active Consumer whose owner resolves to an applicable role-bound profile, and register every Tool with required authentication and its exact derived scope. The readiness signal does not claim policy effectiveness, verified evidence, or overall security posture.', [
          ':url' => Url::fromRoute('mcp_sentinel.settings')->toString(),
        ]),
      ];
    }

    // The finite-read-budget override is a deliberate, visible weakening
    // (#3616540): with require_finite_read_budgets FALSE, an unlimited (0)
    // profile budget really is unlimited and nothing bounds a mass read. That
    // is acceptable only as a non-production posture, so it can never sit
    // silently green — a secure-install verification must always see this row.
    if ($config->get('require_finite_read_budgets') === FALSE) {
      $requirements['mcp_sentinel_read_budgets'] = [
        'title' => $this->t('MCP Sentinel: unlimited read budgets permitted'),
        'value' => $this->t('Non-production override active'),
        'severity' => RequirementSeverity::Warning,
        'description' => $this->t('require_finite_read_budgets is disabled, so profiles with unlimited (0) rate, result, size, or page budgets impose no mass-read/exfiltration floor. This override is for non-production use only; remove it (or set finite budgets on every governed profile) before treating this install as production-secure.'),
      ];
    }

    // Classification without ceilings (d.o #3616540 part 2): the site has
    // labelled data above the floor, but a production-oriented profile — one
    // bound to agent roles; the role-less default is a fallback, not a
    // production policy — sets no egress ceiling, so nothing enforces those
    // labels for it. Not silent nothing: an advisory warning until ceilings
    // are set (or the labels removed). The mechanism itself ships dark, so
    // this row is the only place the gap is visible.
    if ($this->classification->assignsAboveLowest()) {
      $without_ceilings = [];
      /** @var \Drupal\mcp_sentinel\McpPolicyProfileInterface[] $profiles */
      $profiles = $this->entityTypeManager->getStorage('mcp_policy_profile')->loadMultiple();
      foreach ($profiles as $profile) {
        if ($profile->status() && $profile->getRoles() !== [] && $profile->getEgressCeilings() === []) {
          $without_ceilings[] = $profile->id();
        }
      }
      if ($without_ceilings !== []) {
        $requirements['mcp_sentinel_classification_ceilings'] = [
          'title' => $this->t('MCP Sentinel: classified data without egress ceilings'),
          'value' => $this->t('Profile(s) without ceilings: @profiles', ['@profiles' => implode(', ', $without_ceilings)]),
          'severity' => RequirementSeverity::Warning,
          'description' => $this->t('The classification map labels data above the lowest label, but the listed role-bound policy profile(s) set no egress ceilings, so those labels are not enforced for the principals they govern. Set per-surface ceilings (egress_ceilings) on each profile, or remove the labels if classification is not intended here.'),
        ];
      }
    }

    // Permanently failed webhook deliveries are otherwise invisible
    // (#3613242): rows land in failed / failed_ssrf / failed_redirect and sit
    // silently until retention prunes them — a month of 100% delivery failure
    // was once only discovered by querying the table by hand. Surface any
    // accumulation on the status report, before the governance early-return
    // below so it shows regardless of governance health.
    // The table guard scopes ONLY this webhook check — the governance checks
    // below must still run without it. The module can be enabled while its
    // schema is not yet (or no longer) installed: mid-install, mid-uninstall,
    // and kernel tests that enable the module without installing the schema all
    // reach runtime requirements in that state, and a status check must never
    // itself crash (nor swallow the other warnings).
    if ($this->database->schema()->tableExists('mcp_sentinel_webhook_delivery')) {
      $failedQuery = $this->database->select('mcp_sentinel_webhook_delivery', 'd')
        ->condition('d.status', ['failed', 'failed_ssrf', 'failed_redirect', 'failed_key'], 'IN');
      $failedQuery->addExpression('COUNT(*)', 'n');
      $failedQuery->addExpression('MAX(last_attempt)', 'latest');
      $failedRow = $failedQuery->execute()->fetchAssoc();
      if ((int) ($failedRow['n'] ?? 0) > 0) {
        $requirements['mcp_sentinel_webhook_failures'] = [
          'title' => $this->t('MCP Sentinel: webhook deliveries permanently failing'),
          'value' => $this->t('@count delivery(ies) permanently failed; most recent attempt @when', [
            '@count' => (int) $failedRow['n'],
            '@when' => $this->dateFormatter->format((int) $failedRow['latest'], 'custom', 'Y-m-d H:i'),
          ]),
          'severity' => RequirementSeverity::Warning,
          'description' => $this->t('Webhook events are silently not reaching their destination. Inspect the <a href=":url">delivery log</a> — the per-row status and last response say why (unreachable endpoint, redirect, SSRF block, non-2xx receiver). Rows prune after the configured retention period, but the cause does not fix itself.', [
            ':url' => Url::fromRoute('mcp_sentinel.webhook_delivery')->toString(),
          ]),
        ];
      }
    }

    // Pre-flight every enabled endpoint's signing key (#3613291): a declared
    // secret_key whose Key entity is missing or resolves empty means the worker
    // will refuse every delivery for that endpoint (fail closed) — surface the
    // misconfiguration before a single delivery is attempted. Same helper as
    // the urgent banner so the two surfaces cannot drift.
    $issues = $this->urgentConditions->webhookEndpointSigningIssues();
    $badKeys = array_map(
      static function (array $issue): string {
        $id = $issue['id'] !== '' ? $issue['id'] : '?';
        return $id . ' → ' . $issue['secret_key'];
      },
      $issues,
    );
    if ($badKeys !== []) {
      $requirements['mcp_sentinel_webhook_signing_keys'] = [
        'title' => $this->t('MCP Sentinel: webhook signing key unresolvable'),
        'value' => $this->t('@list', ['@list' => implode(', ', $badKeys)]),
        'severity' => RequirementSeverity::Warning,
        'description' => $this->t('These enabled endpoints declare a signing key that is missing or resolves to an empty value. Every delivery for them is refused (failed_key) rather than sent unsigned. Fix the Key entity or remove secret_key from the endpoint.'),
      ];
    }

    // Multi-pending translation drafts (#3626879): revise-over-working can
    // leave two languages pending on different revisions. Publishing one in
    // the UI drops the other. Surface the nodes so the drop is not silent.
    $multi = $this->translationDraftReporter->findMultiPendingEntities();
    if ($multi !== []) {
      $items = array_map(
        static function (array $row): string {
          return $row['entity_type'] . ':' . $row['id'] . ' (' . implode(', ', $row['languages']) . ')';
        },
        $multi,
      );
      $requirements['mcp_sentinel_multi_pending_translations'] = [
        'title' => $this->t('MCP Sentinel: multiple pending translation drafts'),
        'value' => $this->t('@count entities with more than one language pending', [
          '@count' => count($multi),
        ]),
        'severity' => RequirementSeverity::Warning,
        'description' => [
          '#theme' => 'item_list',
          '#items' => $items,
          '#prefix' => '<p>' . $this->t(
            'Publishing one pending language in the Drupal UI drops the other pending drafts. That is core revision behavior; Sentinel does not hide it. Publish or discard the remaining drafts deliberately, or re-draft a dropped language from its last draft revision (<code>working_vid</code> on GET .../mcp-translations).'
          ) . '</p>',
        ],
      ];
    }

    // Escape-hatch permissions on governed roles (#65). Reported at ERROR, not
    // WARNING, and deliberately before the governance early-return below:
    // unlike a misconfiguration, this is a control that *looks* configured
    // while not being a boundary at all — the profile still advertises its
    // deny lists and redactions while the role can step around them without
    // making an MCP request. A live case had the agent role holding 'bypass
    // file gate' alongside 18 profile permissions, and nothing surfaced it.
    $roleViolations = $this->roleAssertions->violations();
    if ($roleViolations !== []) {
      $assertions = $this->roleAssertions;
      $items = array_map(
        static fn(array $violation): string => $assertions->describe($violation),
        $roleViolations,
      );
      $requirements['mcp_sentinel_role_escape_hatch'] = [
        'title' => $this->t('MCP Sentinel: governed role holds an escape-hatch permission'),
        'value' => $this->t('@count governed-role violation(s)', ['@count' => count($roleViolations)]),
        'severity' => RequirementSeverity::Error,
        'description' => [
          '#theme' => 'item_list',
          '#items' => $items,
          '#prefix' => '<p>' . $this->t("A policy profile constrains what an agent may do through the MCP channel. These permissions let the same role act <em>outside</em> that channel, where no policy, redaction or audit applies — so the profile below is not the boundary it appears to be. Revoke the permission, or record the exception in the profile's <code>acknowledged_role_permissions</code>.") . '</p>',
        ],
      ];
    }

    // Mirror McpOauthContext::isAgentChannel(): the agent channel can only ever
    // fire when at least one client_id or one scope is configured.
    $has_agent_clients = !empty($config->get('agent_oauth_clients'));
    $has_agent_scopes = !empty($config->get('agent_scopes'));
    $channel_can_fire = $has_agent_clients || $has_agent_scopes;

    // Mirror McpPolicyResolver::isGoverned(): the local-dev role fallback can
    // only govern when it is enabled AND a usable (non-forbidden) governed
    // role exists.
    $forbidden_roles = ['anonymous', 'authenticated'];
    $governed_roles = array_diff((array) ($config->get('governed_roles') ?? []), $forbidden_roles);
    $role_fallback_can_fire = (bool) $config->get('governed_role_fallback') && !empty($governed_roles);

    $can_be_governed = $channel_can_fire || $role_fallback_can_fire;

    // Mirror McpPolicyResolver::resolve(): without a policy profile, even a
    // governed request resolves to NULL and no gate is applied.
    $has_profile = (bool) $this->entityTypeManager
      ->getStorage('mcp_policy_profile')
      ->getQuery()
      ->accessCheck(FALSE)
      ->range(0, 1)
      ->count()
      ->execute();

    if ($can_be_governed && $has_profile) {
      // Governance can engage; no warning needed.
      return $requirements;
    }

    // Split each WARNING reason: fold it into the contract ERROR when that
    // ERROR already names the same gap, otherwise keep it on the legacy
    // WARNING row. One problem stays one row; two problems stay two rows.
    // Drupal paints a requirement from a single severity, so a folded row
    // stays RequirementSeverity::Error and names WARNING in value and
    // description.
    $channel_item = $this->t('No request can be recognised as a governed agent request: <code>agent_scopes</code> and <code>agent_oauth_clients</code> are both empty, and the local-dev role fallback is not usable. Configure <code>agent_scopes</code> (e.g. <code>mcp_read</code>, <code>mcp_write</code>) and/or <code>agent_oauth_clients</code>.');
    $profile_item = $this->t('No policy profile exists, so even a governed request resolves to no policy and no read/write/delete gate is applied. Create at least one policy profile.');
    $overlapping = [];
    $remaining = [];
    if (!$can_be_governed) {
      if (McpStatusReportOverlap::coversChannel($contract_reason)) {
        $overlapping[] = $channel_item;
      }
      else {
        $remaining[] = $channel_item;
      }
    }
    if (!$has_profile) {
      if (McpStatusReportOverlap::coversProfile($contract_reason)) {
        $overlapping[] = $profile_item;
      }
      else {
        $remaining[] = $profile_item;
      }
    }

    if (
      $overlapping !== []
      && $contract_reason instanceof McpGovernanceReadinessReason
      && isset($requirements['mcp_sentinel_contract_not_ready'])
    ) {
      $contract_row = &$requirements['mcp_sentinel_contract_not_ready'];
      $contract_row['value'] = $this->t(
        'ERROR: Not ready (@reason). WARNING: Enabled but not governing',
        ['@reason' => $contract_reason->value],
      );
      // Keep the original contract copy (fail-closed product paths) and
      // append the WARNING items (fail-open ungoverned traffic) so both
      // signals stay operator-visible on this one ERROR row.
      $contract_description = (string) $contract_row['description'];
      $contract_row['description'] = [
        '#theme' => 'item_list',
        '#items' => $overlapping,
        '#prefix' => '<p>' . $this->t('ERROR (source-governance contract) and WARNING (not governing) describe the same gap, so they share this row. The row is ERROR so it cannot sit as warning-only.') . '</p><p>' . $contract_description . '</p>',
      ];
      unset($contract_row);
    }

    if ($remaining === []) {
      return $requirements;
    }

    $requirements['mcp_sentinel_not_governing'] = [
      'title' => $this->t('MCP Sentinel: not governing any request'),
      'value' => $this->t('Enabled but not governing'),
      'severity' => RequirementSeverity::Warning,
      'description' => [
        '#theme' => 'item_list',
        '#items' => $remaining,
        '#prefix' => '<p>' . $this->t('MCP Sentinel is enabled but cannot govern any request, so it is failing open silently. Fix one or more of the following, then review the <a href=":url">MCP Sentinel settings</a>:', [
          ':url' => Url::fromRoute('mcp_sentinel.settings')->toString(),
        ]) . '</p>',
      ],
    ];

    return $requirements;
  }

}
