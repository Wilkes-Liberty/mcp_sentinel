<?php

declare(strict_types=1);

namespace Drupal\mcp_sentinel\Form;

use Drupal\Core\Entity\EntityTypeManagerInterface;
use Drupal\Core\Form\ConfigFormBase;
use Drupal\Core\Form\FormStateInterface;
use Drupal\Core\Url;
use Drupal\encrypt\EncryptionProfileManagerInterface;
use Drupal\mcp_sentinel\Enum\McpEvidenceState;
use Drupal\mcp_sentinel\McpWebhookEvents;
use Drupal\mcp_sentinel\Service\McpAdminStatus;
use Drupal\mcp_sentinel\Service\McpAuditLogger;
use Drupal\mcp_sentinel\Service\McpClassificationResolver;
use Drupal\mcp_sentinel\Service\McpConfigSecretRedactor;
use Drupal\mcp_sentinel\Service\McpDlp;
use Drupal\mcp_sentinel\Service\McpGovernanceReadiness;
use Drupal\mcp_sentinel\Service\McpRoleAssertions;
use Symfony\Component\DependencyInjection\ContainerInterface;

/**
 * MCP Sentinel administration settings form.
 *
 * Covers the global master switch, governed roles, audit logging, and webhook
 * settings. Per-agent access policy (allowed operations, entity types, field
 * redaction) is managed through policy profiles.
 */
class McpSettingsForm extends ConfigFormBase {

  use McpListEditorTrait;

  /**
   * How many unknown event names one validation error lists.
   */
  public const UNKNOWN_EVENT_ECHO_MAX = 3;

  /**
   * The entity type manager.
   */
  protected EntityTypeManagerInterface $entityTypeManager;

  /**
   * The encryption profile manager.
   */
  protected EncryptionProfileManagerInterface $encryptionProfileManager;

  /**
   * The role-assertion service.
   */
  protected McpRoleAssertions $roleAssertions;

  /**
   * Connector-facing source-governance readiness evaluator.
   */
  protected McpGovernanceReadiness $governanceReadiness;

  /**
   * Admin status strip assembler.
   */
  protected ?McpAdminStatus $adminStatus = NULL;

  /**
   * Classification vocabulary for the optional DLP pattern label.
   */
  protected ?McpClassificationResolver $classification = NULL;

  /**
   * Audit logger for an operator-typed webhook filter change.
   */
  protected McpAuditLogger $auditLogger;

  /**
   * {@inheritdoc}
   */
  public static function create(ContainerInterface $container): static {
    $instance = parent::create($container);
    $instance->entityTypeManager = $container->get('entity_type.manager');
    $instance->encryptionProfileManager = $container->get('encrypt.encryption_profile.manager');
    $instance->roleAssertions = $container->get('mcp_sentinel.role_assertions');
    $instance->governanceReadiness = $container->get('mcp_sentinel.governance_readiness');
    $instance->adminStatus = $container->has('mcp_sentinel.admin_status')
      ? $container->get('mcp_sentinel.admin_status')
      : NULL;
    $instance->classification = $container->has('mcp_sentinel.classification')
      ? $container->get('mcp_sentinel.classification')
      : NULL;
    $instance->auditLogger = $container->get('mcp_sentinel.audit_logger');
    return $instance;
  }

  /**
   * {@inheritdoc}
   */
  protected function getEditableConfigNames(): array {
    // audit_chain.settings is written on submit for the three audit fields
    // (hash key, SIEM stream, encryption profile). ConfigFormBase requires
    // every name that submitForm() calls getEditable() on to appear here —
    // otherwise the form cache / override handling is incomplete.
    return ['mcp_sentinel.settings', 'audit_chain.settings'];
  }

  /**
   * {@inheritdoc}
   */
  public function getFormId(): string {
    return 'mcp_sentinel_settings';
  }

  /**
   * {@inheritdoc}
   */
  public function buildForm(array $form, FormStateInterface $form_state): array {
    $config = $this->config('mcp_sentinel.settings');
    // The chain's own knobs live in audit_chain.settings since the chain was
    // extracted. They stay on this form — an operator configuring MCP auditing
    // should not have to know which module owns the table — but they are read
    // from and written to their real home, never mirrored. A mirrored copy is
    // a copy that drifts, and a drifted signing key reads as tampering.
    $chainConfig = $this->config('audit_chain.settings');

    $form['tabs'] = ['#type' => 'vertical_tabs', '#default_tab' => 'edit-status'];
    if ($this->adminStatus !== NULL) {
      $form['admin_strip'] = [
        '#theme' => 'mcp_sentinel_status_strip',
        '#strip' => $this->adminStatus->build(),
        '#weight' => -102,
        '#attached' => [
          'library' => ['mcp_sentinel/status_strip'],
        ],
      ];
    }

    // Cross-link to the operational views. Settings live under Configuration
    // and the governance dashboard under Reports, so without this an operator
    // configuring the module has no path to the dashboard or audit log. Shown
    // only to users who can view them; the dashboard's quick-actions strip
    // provides the reverse link back to Settings.
    if ($this->currentUser()->hasPermission('view mcp sentinel audit log')) {
      $form['operational_links'] = [
        '#type' => 'container',
        '#weight' => -101,
        '#attributes' => ['class' => ['mcp-sentinel-operational-links']],
        'links' => [
          '#theme' => 'links',
          '#links' => [
            'dashboard' => [
              'title' => $this->t('Governance dashboard'),
              'url' => Url::fromRoute('mcp_sentinel.dashboard'),
            ],
            'audit_log' => [
              'title' => $this->t('Audit log'),
              'url' => Url::fromRoute('mcp_sentinel.audit_log'),
            ],
            'tokens' => [
              'title' => $this->t('Sealed tokens'),
              'url' => Url::fromRoute('mcp_sentinel.sealed_token'),
            ],
          ],
          '#attributes' => ['class' => ['inline']],
        ],
      ];
    }

    // Unobtrusive, collapsed setup guide for site builders. Sits above the
    // vertical tabs (lower weight) but stays closed by default. This is a
    // curated quickstart — the README/INSTALL and the module help page remain
    // the source of truth, so it links out rather than duplicating them.
    $profiles_url = '/admin/config/services/mcp-sentinel/profiles';
    $keys_url = '/admin/config/system/keys';
    $form['setup_help'] = [
      '#type' => 'details',
      '#title' => $this->t('Setup &amp; configuration guide'),
      '#open' => FALSE,
      '#weight' => -100,
      'body' => [
        '#theme' => 'item_list',
        '#title' => $this->t('Quick start for site builders'),
        '#list_type' => 'ol',
        '#items' => [
          ['#markup' => $this->t("<strong>Install &amp; enable:</strong> <code>composer require drupal/mcp_sentinel 'drupal/tool:^1.0@RC' 'drupal/mcp_server:^2.0@beta' 'drupal/mcp_server_tool_bridge:^1.0@beta' 'drupal/mcp_server_oauth:^1.0@alpha'</code>, then <code>drush en mcp_sentinel mcp_sentinel_server mcp_server_tool_bridge mcp_server_oauth -y</code> and <code>drush cr</code>.")],
          ['#markup' => $this->t('<strong>Create the OAuth scopes and the agent role.</strong> The module ships no scopes. Grant the role its permissions.')],
          ['#markup' => $this->t('<strong>Define per-agent policy</strong> at <a href=":profiles">MCP policy profiles</a> (allowed operations, entity scope, redaction, rate limits). Bind an enabled profile to the agent role. The shipped default profile is bound to no role.', [':profiles' => $profiles_url])],
          ['#markup' => $this->t('<strong>Provision the agent account and its Consumer:</strong> <code>drush mcp-sentinel:agent-provision &lt;tier&gt; --env=&lt;env&gt;</code>. Then set the Consumer secret yourself.')],
          // Overlapping contract ERROR and not-governing WARNING share one
          // Status report row; distinct gaps stay two rows.
          ['#markup' => $this->t('<strong>Make requests governable:</strong> set the governed roles (<em>MCP Access</em> tab) and the OAuth agent scopes / client IDs (<em>OAuth agent channel</em> tab). Until a request can match the agent channel, the Status report warns that the module is <em>not governing any request</em>. When the source-governance contract ERROR already names that same gap, both severities share that one ERROR row.')],
          ['#markup' => $this->t('<strong>Register the Tool plugins</strong> with mcp_server: <code>drush mcp-sentinel:setup</code>. It fails until a Consumer has been provisioned.')],
          ['#markup' => $this->t('<strong>Choose an Audit Chain signing key,</strong> then check the install: <code>drush mcp-sentinel:verify</code>.')],
          ['#markup' => $this->t('<strong>For signed webhooks or at-rest audit encryption,</strong> create a <a href=":keys">Key</a> and select it in the <em>Audit Logging</em> / <em>Reliable webhooks</em> tabs.', [':keys' => $keys_url])],
        ],
      ],
      'docs' => [
        '#markup' => '<p>' . $this->t('Full setup, the trust model, and Drush commands are in the project <code>README.md</code>, <code>INSTALL.md</code>, and <code>API.md</code> shipped with the module, and on the module help page when core Help is enabled.') . '</p>',
      ],
    ];

    $form['status'] = [
      '#type' => 'details',
      '#title' => $this->t('MCP Access'),
      '#group' => 'tabs',
      '#open' => TRUE,
    ];
    $contract = $this->governanceReadiness->contractStatus();
    $form['status']['contract_status'] = [
      '#type' => 'item',
      '#title' => $this->t('Source-governance contract'),
      '#markup' => $contract->isReady()
        ? $this->t('Ready')
        : $this->t('Not ready: <code>@reason</code>', [
          '@reason' => $contract->reason()->value,
        ]),
      '#description' => $this->t('This is the same fail-closed source-contract check used by governed Tool, context, JSON:API, and GraphQL paths. Ready means required local configuration and services are available; it does not claim policy effectiveness, verified evidence, or overall security posture.'),
    ];
    $form['status']['enabled'] = [
      '#type' => 'checkbox',
      '#title' => $this->t('Enable MCP API access'),
      '#description' => $this->t('Master switch. When disabled, all MCP requests receive 403 regardless of credentials or profile.'),
      '#default_value' => $config->get('enabled') ?? TRUE,
    ];
    /** @var \Drupal\user\RoleInterface[] $roles */
    $roles = $this->entityTypeManager->getStorage('user_role')->loadMultiple();
    $role_options = [];
    foreach ($roles as $rid => $role) {
      $role_options[$rid] = (string) $role->label();
    }
    unset($role_options['anonymous'], $role_options['authenticated']);
    $form['status']['governed_roles'] = [
      '#type' => 'checkboxes',
      '#title' => $this->t('Governed roles'),
      '#description' => $this->t('Agents holding any of these roles are governed by MCP Sentinel. Per-agent policy is configured under <a href=":url">policy profiles</a>.', [
        ':url' => '/admin/config/services/mcp-sentinel/profiles',
      ]),
      '#options' => $role_options,
      '#default_value' => $config->get('governed_roles') ?? ['mcp_api'],
    ];

    $lines = static fn (array $v): string => implode("\n", $v);
    $form['oauth'] = [
      '#type' => 'details',
      '#title' => $this->t('OAuth agent channel'),
      '#description' => $this->t('Governance triggers when a request is authenticated via the OAuth agent channel (a designated consumer or an agent scope on the access token). See the connector runbook for setup.'),
      '#group' => 'tabs',
    ];
    $form['oauth']['agent_scopes'] = [
      '#type' => 'textarea',
      '#title' => $this->t('Agent scopes'),
      '#description' => $this->t('One OAuth scope per line. A token carrying any of these scopes is on the agent channel.'),
      '#default_value' => $lines($config->get('agent_scopes') ?? [
        'mcp_read',
        'mcp_write',
        'mcp_config',
        'mcp_config_read',
      ]),
      '#rows' => 4,
    ];
    $form['oauth']['agent_oauth_clients'] = [
      '#type' => 'textarea',
      '#title' => $this->t('Agent OAuth client IDs (optional)'),
      '#description' => $this->t('One consumer client_id per line. When set, only tokens from these consumers are on the agent channel; leave empty to match purely on scope.'),
      '#default_value' => $lines($config->get('agent_oauth_clients') ?? []),
      '#rows' => 3,
    ];
    $form['oauth']['governed_role_fallback'] = [
      '#type' => 'checkbox',
      '#title' => $this->t('Govern by role without an OAuth token (local dev only)'),
      '#description' => $this->t('When enabled, a governed-role session without an OAuth token is governed only if settings.php also sets mcp_sentinel_allow_role_fallback to TRUE (config import cannot set that flag). Use that flag only on local-only stacks. Header-based proxy detection misses a proxy that adds no Forwarded or X-Forwarded-* headers (nginx proxy_pass adds none by default). The path is refused when reverse_proxy is on or when any of those headers is present. PHPUnit may use the path without the settings.php flag. Functional tests must set the flag in settings.php. Leave OFF in production so the admin UI stays ungoverned.'),
      '#default_value' => $config->get('governed_role_fallback') ?? FALSE,
    ];
    $form['oauth']['compose_policy_profiles'] = [
      '#type' => 'checkbox',
      '#title' => $this->t('Combine matching policy profiles'),
      '#description' => $this->t('When an agent holds roles from more than one enabled profile, merge those profiles instead of applying only the highest-weight winner. Allow flags (read, write, delete, GraphQL mutations, config read, config write) are the union. Explicit denials, denylists, redaction, evidence-required actions, and the lowest positive caps win. Schemaless config write, raw SQL, and scheduled publish stay allowed only when every matching profile allows them. Leave off to keep highest-weight-wins selection.'),
      '#default_value' => $config->get('compose_policy_profiles') ?? FALSE,
    ];

    $form['audit'] = [
      '#type' => 'details',
      '#title' => $this->t('Audit Logging'),
      '#group' => 'tabs',
    ];
    $form['audit']['audit_enabled'] = [
      '#type'          => 'checkbox',
      '#title'         => $this->t('Enable audit logging'),
      '#description'   => $this->t('Record governed allow operations to the tamper-evident audit log. Denials (denied_access) are always written, even when this is off. Turning this off still disables the dashboard, chain verification, and SIEM streaming for allow rows.'),
      '#default_value' => $config->get('audit_enabled') ?? TRUE,
    ];
    $form['audit']['audit_log_reads'] = [
      '#type'          => 'checkbox',
      '#title'         => $this->t('Log read operations (high volume)'),
      '#description'   => $this->t('Also record read, list, and get operations. These are high volume; enable only when you need a full read trail. Writes and denials are logged either way.'),
      '#default_value' => $config->get('audit_log_reads') ?? FALSE,
      '#states'        => ['visible' => ['[name="audit_enabled"]' => ['checked' => TRUE]]],
    ];
    $form['audit']['audit_retention_days'] = [
      '#type'          => 'number',
      '#title'         => $this->t('Retention target (days, 0 = no target)'),
      '#description'   => $this->t('Audit Chain 1.8.0 and later keeps entries older than this, because deleting one would break the hash chain. Cron logs a warning and the status report asks you to review retention and storage. 0 stops the check, but a status report warning already raised stays.'),
      '#default_value' => $config->get('audit_retention_days') ?? 90,
      '#min' => 0,
      '#max' => 3650,
      '#states'        => ['visible' => ['[name="audit_enabled"]' => ['checked' => TRUE]]],
    ];
    $form['audit']['evidence_stale_after'] = [
      '#type'          => 'number',
      '#title'         => $this->t('Chain evidence stays current for (seconds)'),
      '#description'   => $this->t('After this long, a chain verify reads as stale even if no new audit rows were written. Minimum @min. The default of 86400 is one day.', ['@min' => McpEvidenceState::MIN_STALE_AFTER]),
      '#default_value' => $config->get('evidence_stale_after') ?? McpEvidenceState::STALE_AFTER,
      '#min' => McpEvidenceState::MIN_STALE_AFTER,
      '#states'        => ['visible' => ['[name="audit_enabled"]' => ['checked' => TRUE]]],
    ];
    $form['audit']['evidence_stale_rows'] = [
      '#type'          => 'number',
      '#title'         => $this->t('New governed rows allowed before chain evidence is stale'),
      '#description'   => $this->t('A chain verify reads as stale once more governed audit rows than this land after it. 0 means any new row. On a site with steady agent traffic, a higher value keeps the dashboard from reading stale minutes after every verify; the age limit above still applies. Critical chain conditions are never softened by this setting.'),
      '#default_value' => $config->get('evidence_stale_rows') ?? 0,
      '#min' => 0,
      '#states'        => ['visible' => ['[name="audit_enabled"]' => ['checked' => TRUE]]],
    ];
    // The three fields below are presented on this form for the operator, but
    // each is written only to audit_chain.settings. They must never become
    // stored copies in mcp_sentinel.settings again — that is how update 10016
    // left silent no-ops behind (fixed by 10018).
    $form['audit']['audit_hash_key'] = [
      '#type'          => 'key_select',
      '#title'         => $this->t('Audit hash signing key (HMAC-SHA256)'),
      '#description'   => $this->t('Select a <a href=":url">Key</a> to sign the audit hash chain with HMAC-SHA256 instead of plain SHA-256. Recommended: use a File or Environment key provider so the secret never appears in exported configuration. Stored in <code>audit_chain.settings</code>.', [
        ':url' => '/admin/config/system/keys',
      ]),
      '#default_value' => $chainConfig->get('hash_key') ?? '',
      '#empty_option'  => $this->t('- None (plain SHA-256) -'),
      '#states'        => ['visible' => ['[name="audit_enabled"]' => ['checked' => TRUE]]],
    ];
    $form['audit']['siem_enabled'] = [
      '#type'          => 'checkbox',
      '#title'         => $this->t('Enable SIEM streaming'),
      '#description'   => $this->t('When enabled, each audit write is also emitted to the <code>audit_chain</code> logger channel as a structured JSON record (<code>audit_chain_event</code>). Route this channel to syslog or Monolog to stream events to a SIEM without DB polling. Stored in <code>audit_chain.settings:stream_enabled</code> — not a local copy.'),
      '#default_value' => $chainConfig->get('stream_enabled') ?? FALSE,
      '#states'        => ['visible' => ['[name="audit_enabled"]' => ['checked' => TRUE]]],
    ];

    $profiles = $this->encryptionProfileManager->getAllEncryptionProfiles();
    $profile_options = ['' => $this->t('- None (plaintext) -')];
    foreach ($profiles as $profile_id => $profile) {
      $profile_options[$profile_id] = (string) $profile->label();
    }
    $form['audit']['audit_encryption_profile'] = [
      '#type'          => 'select',
      '#title'         => $this->t('Audit metadata encryption profile'),
      '#description'   => $this->t('Select an <a href=":url">Encryption Profile</a> to encrypt audit metadata at rest. When set, the metadata column is encrypted on write and decrypted on read. Pre-existing plaintext rows remain readable (decryption failure gracefully falls back to JSON decode). Changing the profile later prevents decryption (and tamper-verification) of rows already encrypted under the previous profile — export or re-encrypt existing audit rows before rotating. Stored in <code>audit_chain.settings</code>.', [
        ':url' => '/admin/config/system/encryption/profiles',
      ]),
      '#options'       => $profile_options,
      '#default_value' => $chainConfig->get('encryption_profile') ?? '',
      '#states'        => ['visible' => ['[name="audit_enabled"]' => ['checked' => TRUE]]],
    ];
    $form['audit']['audit_sensitive_config_keys'] = [
      '#type'          => 'textarea',
      '#title'         => $this->t('Additional secret config key names'),
      '#description'   => $this->t('One key name per line. A config value under one of these names is never written to the audit log or returned by a config tool, at any depth. This list adds to the built-in names (@names). It cannot remove one.', [
        '@names' => implode(', ', McpConfigSecretRedactor::SENSITIVE_KEYS),
      ]),
      '#default_value' => implode("\n", (array) ($config->get('audit_sensitive_config_keys') ?? [])),
      '#rows'          => 3,
    ];
    $form['audit']['audit_secret_config_prefixes'] = [
      '#type'          => 'textarea',
      '#title'         => $this->t('Additional secret-bearing config name prefixes'),
      '#description'   => $this->t('One config name prefix per line. For a matching config object the audit log records which paths changed and no values, and a config tool returns its structure only. This list adds to the built-in prefixes (@prefixes). It cannot remove one.', [
        '@prefixes' => implode(', ', McpConfigSecretRedactor::SECRET_CONFIG_PREFIXES),
      ]),
      '#default_value' => implode("\n", (array) ($config->get('audit_secret_config_prefixes') ?? [])),
      '#rows'          => 3,
    ];

    $form['dlp'] = [
      '#type' => 'details',
      '#title' => $this->t('Data Loss Prevention (DLP)'),
      '#description' => $this->t('Value-pattern scanning for PII in governed field output. Off by default — opt in by enabling below.'),
      '#group' => 'tabs',
    ];
    $form['dlp']['dlp_enabled'] = [
      '#type'          => 'checkbox',
      '#title'         => $this->t('Enable DLP value-pattern scanning'),
      '#description'   => $this->t('When enabled, outbound governed field values are scanned against the configured patterns and masked before delivery. GraphQL field results and Tool success context are scanned; a classified hit may tighten the response ceiling and never raise it. JSON:API, REST, context schema and governed drush SQL are named residuals.'),
      '#default_value' => $config->get('dlp_enabled') ?? FALSE,
    ];
    $form['dlp']['dlp_mask_mode'] = [
      '#type'          => 'select',
      '#title'         => $this->t('Mask mode'),
      '#description'   => $this->t('<strong>Redact:</strong> replace the full PII match with <code>[REDACTED]</code>. <strong>Partial:</strong> keep the last 4 characters and mask the rest with <code>*</code> (e.g. <code>************4567</code> for a credit-card number).'),
      '#options'       => [
        'redact'  => $this->t('Redact (replace with [REDACTED])'),
        'partial' => $this->t('Partial (keep last 4 chars, mask the rest with *)'),
      ],
      '#default_value' => $config->get('dlp_mask_mode') ?? 'redact',
      '#states'        => ['visible' => ['[name="dlp_enabled"]' => ['checked' => TRUE]]],
    ];

    $stored_patterns = array_values(array_filter(
      (array) ($config->get('dlp_patterns') ?? []),
      'is_array',
    ));
    $dlp_count = $this->rowCount($form_state, 'dlp_patterns_rows', count($stored_patterns));
    $form['dlp']['dlp_patterns_help'] = [
      '#type' => 'item',
      '#title' => $this->t('Custom DLP patterns'),
      '#description' => $this->t('Each row is a pattern: <code>label</code>, <code>regex</code>, an optional <code>mask</code> (defaults to <code>*</code>), and an optional classification. A hit of a classified pattern tightens the effective egress ceiling for that response and is refused when it exceeds the ceiling; it can never raise a ceiling. The <code>regex</code> is a PCRE body WITHOUT delimiters — wrapped in <code>#…#i</code> automatically (example: <code>EMP-\d{6}</code>). Leave all rows blank to fall back to the four built-in defaults (email, US phone, SSN, credit card). Invalid regular expressions are rejected.'),
      '#states' => ['visible' => ['[name="dlp_enabled"]' => ['checked' => TRUE]]],
    ];
    $form['dlp']['dlp_patterns_rows'] = [
      '#type' => 'container',
      '#tree' => TRUE,
      '#prefix' => '<div id="mcp-dlp-rows-wrapper">',
      '#suffix' => '</div>',
      '#states' => ['visible' => ['[name="dlp_enabled"]' => ['checked' => TRUE]]],
    ];
    $vocab = $this->classification?->labels() ?? McpClassificationResolver::DEFAULT_LABELS;
    $classification_options = ['' => $this->t('- None -')];
    foreach ($vocab as $vocab_label) {
      $classification_options[$vocab_label] = $vocab_label;
    }
    for ($i = 0; $i < $dlp_count; $i++) {
      $row = $stored_patterns[$i] ?? [];
      $form['dlp']['dlp_patterns_rows'][$i] = [
        '#type' => 'fieldset',
        '#title' => $this->t('Pattern @n', ['@n' => $i + 1]),
        '#attributes' => ['class' => ['mcp-sentinel-row']],
      ];
      $form['dlp']['dlp_patterns_rows'][$i]['label'] = [
        '#type' => 'textfield',
        '#title' => $this->t('Label'),
        '#default_value' => (string) ($row['label'] ?? ''),
        '#size' => 24,
        '#maxlength' => 128,
      ];
      $form['dlp']['dlp_patterns_rows'][$i]['regex'] = [
        '#type' => 'textfield',
        '#title' => $this->t('Pattern (regex)'),
        '#default_value' => (string) ($row['regex'] ?? ''),
        '#size' => 40,
      ];
      $form['dlp']['dlp_patterns_rows'][$i]['mask'] = [
        '#type' => 'textfield',
        '#title' => $this->t('Mask'),
        '#default_value' => (string) ($row['mask'] ?? ''),
        '#size' => 6,
        '#maxlength' => 16,
      ];
      $form['dlp']['dlp_patterns_rows'][$i]['classification'] = [
        '#type' => 'select',
        '#title' => $this->t('Classification'),
        '#options' => $classification_options,
        '#default_value' => (string) ($row['classification'] ?? ''),
        '#description' => $this->t('Optional. A hit is treated as this label: it may tighten the response ceiling and is refused when it exceeds the ceiling. It can never raise a ceiling.'),
      ];
      $form['dlp']['dlp_patterns_rows'][$i]['remove'] = [
        '#type' => 'submit',
        '#name' => 'dlp_remove_' . $i,
        '#value' => $this->t('Remove pattern @n', ['@n' => $i + 1]),
        '#submit' => ['::dlpRemoveRow'],
        '#limit_validation_errors' => [],
        '#mcp_editor_parents' => ['dlp', 'dlp_patterns_rows'],
        '#mcp_editor_input' => ['dlp_patterns_rows'],
        '#mcp_editor_row' => $i,
        '#ajax' => [
          'callback' => '::listEditorAjax',
          'wrapper' => 'mcp-dlp-rows-wrapper',
        ],
      ];
    }
    $form['dlp']['dlp_patterns_rows']['add'] = [
      '#type' => 'submit',
      '#name' => 'dlp_add',
      '#value' => $this->t('Add pattern'),
      '#submit' => ['::dlpAddRow'],
      '#limit_validation_errors' => [],
      '#mcp_editor_parents' => ['dlp', 'dlp_patterns_rows'],
      '#ajax' => [
        'callback' => '::listEditorAjax',
        'wrapper' => 'mcp-dlp-rows-wrapper',
      ],
    ];

    $form['classification'] = [
      '#type' => 'details',
      '#title' => $this->t('Classification'),
      '#description' => $this->t('Label data by configuration, not content inspection: an ordered vocabulary of classification labels and a map assigning labels to entity types, bundles or fields. Unlabelled data carries the lowest label. Nothing is enforced until a policy profile sets per-surface egress ceilings; profiles that govern agent roles without ceilings are flagged on the status report.'),
      '#group' => 'tabs',
    ];
    $stored_labels = array_values(array_filter(
      array_map('strval', (array) ($config->get('classification_labels') ?? [])),
      static fn (string $label): bool => $label !== '',
    ));
    $form['classification']['classification_labels'] = [
      '#type' => 'textarea',
      '#title' => $this->t('Classification labels (lowest first)'),
      '#description' => $this->t('One label per line, ordered from least to most sensitive. Leave empty to use the built-in <code>public</code>, <code>internal</code>, <code>restricted</code>. Labels used in the map or on profile ceilings must appear here.'),
      '#default_value' => implode("\n", $stored_labels),
      '#rows' => 3,
    ];
    $form['classification']['context_schema_label'] = [
      '#type' => 'textfield',
      '#title' => $this->t('Schema document label'),
      '#description' => $this->t('The label of the site schema served by <code>/drupal-mcp/context</code> and the site-context tool. Schema is metadata, classified <code>internal</code> by default; a profile whose context or tool ceiling is lower does not receive it.'),
      '#default_value' => (string) ($config->get('context_schema_label') ?? 'internal'),
      '#size' => 24,
      '#maxlength' => 64,
    ];
    $stored_map = array_values(array_filter((array) ($config->get('classification_map') ?? []), 'is_array'));
    $map_count = $this->rowCount($form_state, 'classification_map_rows', count($stored_map));
    $form['classification']['classification_map_help'] = [
      '#type' => 'item',
      '#title' => $this->t('Classification map'),
      '#description' => $this->t('Each row labels an entity type; leave <em>bundle</em> empty for every bundle and <em>field</em> empty for the entity itself. A bundle row beats a type row; a field row beats the entity label. Rows without an entity type or label are dropped.'),
    ];
    $form['classification']['classification_map_rows'] = [
      '#type' => 'container',
      '#tree' => TRUE,
      '#prefix' => '<div id="mcp-classification-rows-wrapper">',
      '#suffix' => '</div>',
    ];
    for ($i = 0; $i < $map_count; $i++) {
      $row = $stored_map[$i] ?? [];
      $form['classification']['classification_map_rows'][$i] = [
        '#type' => 'fieldset',
        '#title' => $this->t('Assignment @n', ['@n' => $i + 1]),
        '#attributes' => ['class' => ['mcp-sentinel-row']],
      ];
      $form['classification']['classification_map_rows'][$i]['entity_type'] = [
        '#type' => 'textfield',
        '#title' => $this->t('Entity type'),
        '#default_value' => (string) ($row['entity_type'] ?? ''),
        '#size' => 20,
        '#maxlength' => 64,
      ];
      $form['classification']['classification_map_rows'][$i]['bundle'] = [
        '#type' => 'textfield',
        '#title' => $this->t('Bundle'),
        '#default_value' => (string) ($row['bundle'] ?? ''),
        '#size' => 20,
        '#maxlength' => 64,
      ];
      $form['classification']['classification_map_rows'][$i]['field'] = [
        '#type' => 'textfield',
        '#title' => $this->t('Field'),
        '#default_value' => (string) ($row['field'] ?? ''),
        '#size' => 20,
        '#maxlength' => 64,
      ];
      $form['classification']['classification_map_rows'][$i]['label'] = [
        '#type' => 'textfield',
        '#title' => $this->t('Label'),
        '#default_value' => (string) ($row['label'] ?? ''),
        '#size' => 16,
        '#maxlength' => 64,
      ];
      $form['classification']['classification_map_rows'][$i]['remove'] = [
        '#type' => 'submit',
        '#name' => 'classification_remove_' . $i,
        '#value' => $this->t('Remove assignment @n', ['@n' => $i + 1]),
        '#submit' => ['::classificationRemoveRow'],
        '#limit_validation_errors' => [],
        '#mcp_editor_parents' => ['classification', 'classification_map_rows'],
        '#mcp_editor_input' => ['classification_map_rows'],
        '#mcp_editor_row' => $i,
        '#ajax' => [
          'callback' => '::listEditorAjax',
          'wrapper' => 'mcp-classification-rows-wrapper',
        ],
      ];
    }
    $form['classification']['classification_map_rows']['add'] = [
      '#type' => 'submit',
      '#name' => 'classification_add',
      '#value' => $this->t('Add assignment'),
      '#submit' => ['::classificationAddRow'],
      '#limit_validation_errors' => [],
      '#mcp_editor_parents' => ['classification', 'classification_map_rows'],
      '#ajax' => [
        'callback' => '::listEditorAjax',
        'wrapper' => 'mcp-classification-rows-wrapper',
      ],
    ];

    $form['anomaly'] = [
      '#type' => 'details',
      '#title' => $this->t('Anomaly detection'),
      '#description' => $this->t('Evaluates thresholds over the audit log on cron. All rules ship disabled; enable and tune per-site to avoid false positives during content imports.'),
      '#group' => 'tabs',
    ];
    $form['anomaly']['anomaly_enabled'] = [
      '#type' => 'checkbox',
      '#title' => $this->t('Enable anomaly detection'),
      '#description' => $this->t('Turn on the cron-based anomaly detector. Individual rules are configured below and ship disabled, so nothing fires until you enable and tune them.'),
      '#default_value' => $config->get('anomaly_enabled') ?? FALSE,
    ];
    $form['anomaly']['anomaly_alert_log'] = [
      '#type' => 'checkbox',
      '#title' => $this->t('Log alerts to MCP Sentinel logger channel'),
      '#description' => $this->t('Write each fired rule to the MCP Sentinel logger channel (visible under Recent log messages). Low-noise and recommended as the baseline alert sink.'),
      '#default_value' => $config->get('anomaly_alert_log') ?? TRUE,
      '#states' => ['visible' => ['[name="anomaly_enabled"]' => ['checked' => TRUE]]],
    ];
    $form['anomaly']['anomaly_alert_email'] = [
      '#type' => 'email',
      '#title' => $this->t('Alert email address (empty = disabled)'),
      '#default_value' => $config->get('anomaly_alert_email') ?? '',
      '#description' => $this->t('When non-empty, an email is sent to this address for each fired rule. The install default is empty (email disabled) so a new site does not mail a tenant-specific inbox. Set this in site configuration to the operator mailbox that should receive alerts. Requires a working mail setup. Each email names the site, host, window, top sources, reason codes, and tenants.'),
      '#states' => ['visible' => ['[name="anomaly_enabled"]' => ['checked' => TRUE]]],
    ];
    $form['anomaly']['anomaly_alert_webhook'] = [
      '#type' => 'checkbox',
      '#title' => $this->t('Send alerts via webhook queue (requires configured endpoints)'),
      '#description' => $this->t('Enqueues an <code>mcp.anomaly.alert</code> event for each fired rule. Endpoints whose event filter includes <code>mcp.anomaly.alert</code> (or an empty filter) receive it.'),
      '#default_value' => $config->get('anomaly_alert_webhook') ?? FALSE,
      '#states' => ['visible' => ['[name="anomaly_enabled"]' => ['checked' => TRUE]]],
    ];
    $form['anomaly']['anomaly_hours_enabled'] = [
      '#type' => 'checkbox',
      '#title' => $this->t('Enable operating-hours schedule'),
      '#description' => $this->t('When enabled, rules whose signal is <em>Off-hours</em> fire on governed activity outside this window. Days use ISO weekdays (1 = Monday).'),
      '#default_value' => (bool) $config->get('anomaly_hours_enabled'),
      '#states' => ['visible' => ['[name="anomaly_enabled"]' => ['checked' => TRUE]]],
    ];
    $form['anomaly']['anomaly_hours_timezone'] = [
      '#type' => 'textfield',
      '#title' => $this->t('Timezone'),
      '#default_value' => (string) ($config->get('anomaly_hours_timezone') ?? 'UTC'),
      '#description' => $this->t('IANA timezone name, for example <code>UTC</code> or <code>America/New_York</code>.'),
      '#size' => 32,
      '#states' => ['visible' => ['[name="anomaly_enabled"]' => ['checked' => TRUE]]],
    ];
    $day_options = [
      1 => $this->t('Monday'),
      2 => $this->t('Tuesday'),
      3 => $this->t('Wednesday'),
      4 => $this->t('Thursday'),
      5 => $this->t('Friday'),
      6 => $this->t('Saturday'),
      7 => $this->t('Sunday'),
    ];
    $form['anomaly']['anomaly_hours_days'] = [
      '#type' => 'checkboxes',
      '#title' => $this->t('Operating days'),
      '#options' => $day_options,
      '#default_value' => array_map('intval', (array) ($config->get('anomaly_hours_days') ?? [1, 2, 3, 4, 5])),
      '#states' => ['visible' => ['[name="anomaly_enabled"]' => ['checked' => TRUE]]],
    ];
    $form['anomaly']['anomaly_hours_start'] = [
      '#type' => 'textfield',
      '#title' => $this->t('Start (HH:MM)'),
      '#default_value' => (string) ($config->get('anomaly_hours_start') ?? '09:00'),
      '#size' => 8,
      '#maxlength' => 5,
      '#states' => ['visible' => ['[name="anomaly_enabled"]' => ['checked' => TRUE]]],
    ];
    $form['anomaly']['anomaly_hours_end'] = [
      '#type' => 'textfield',
      '#title' => $this->t('End (HH:MM)'),
      '#default_value' => (string) ($config->get('anomaly_hours_end') ?? '17:00'),
      '#size' => 8,
      '#maxlength' => 5,
      '#states' => ['visible' => ['[name="anomaly_enabled"]' => ['checked' => TRUE]]],
    ];

    // At least two rows are shown so an operator can add several rules without
    // round trips.
    $stored_rules = array_values(array_filter(
      (array) ($config->get('anomaly_rules') ?? []),
      'is_array',
    ));
    $anomaly_seed = max(count($stored_rules), 1);
    $anomaly_count = $this->rowCount($form_state, 'anomaly_rules_rows', $anomaly_seed);
    $form['anomaly']['anomaly_rules_help'] = [
      '#type' => 'item',
      '#title' => $this->t('Rules'),
      '#description' => $this->t('Each row is one rule. The <code>operation_pattern</code> is an <strong>exact match by default</strong> — <code>entity_delete</code> matches only <code>entity_delete</code>. Append <code>*</code> for a prefix match — <code>entity*</code> matches both <code>entity_save</code> and <code>entity_delete</code>. All rules ship disabled; tick <em>Enabled</em> per rule.'),
      '#states' => ['visible' => ['[name="anomaly_enabled"]' => ['checked' => TRUE]]],
    ];
    $form['anomaly']['anomaly_rules_rows'] = [
      '#type' => 'container',
      '#tree' => TRUE,
      '#prefix' => '<div id="mcp-anomaly-rows-wrapper">',
      '#suffix' => '</div>',
      '#states' => ['visible' => ['[name="anomaly_enabled"]' => ['checked' => TRUE]]],
    ];
    for ($i = 0; $i < $anomaly_count; $i++) {
      $rule = $stored_rules[$i] ?? [];
      $form['anomaly']['anomaly_rules_rows'][$i] = [
        '#type' => 'fieldset',
        '#title' => $this->t('Rule @n', ['@n' => $i + 1]),
        '#attributes' => ['class' => ['mcp-sentinel-row']],
      ];
      $form['anomaly']['anomaly_rules_rows'][$i]['id'] = [
        '#type' => 'textfield',
        '#title' => $this->t('Machine ID'),
        '#default_value' => (string) ($rule['id'] ?? ''),
        '#size' => 24,
        '#maxlength' => 64,
      ];
      $form['anomaly']['anomaly_rules_rows'][$i]['label'] = [
        '#type' => 'textfield',
        '#title' => $this->t('Label'),
        '#default_value' => (string) ($rule['label'] ?? ''),
        '#size' => 24,
        '#maxlength' => 128,
      ];
      $form['anomaly']['anomaly_rules_rows'][$i]['signal'] = [
        '#type' => 'select',
        '#title' => $this->t('Signal'),
        '#options' => [
          'count' => $this->t('Count (operation threshold)'),
          'off_hours' => $this->t('Off-hours'),
          'bulk_read' => $this->t('Bulk-read (complete / near-complete)'),
        ],
        '#default_value' => (string) ($rule['signal'] ?? 'count'),
      ];
      $form['anomaly']['anomaly_rules_rows'][$i]['operation_pattern'] = [
        '#type' => 'textfield',
        '#title' => $this->t('Operation pattern'),
        '#default_value' => (string) ($rule['operation_pattern'] ?? ''),
        '#size' => 24,
      ];
      $form['anomaly']['anomaly_rules_rows'][$i]['window_seconds'] = [
        '#type' => 'number',
        '#title' => $this->t('Window (s)'),
        '#default_value' => (int) ($rule['window_seconds'] ?? 300),
        '#min' => 1,
        '#size' => 8,
      ];
      $form['anomaly']['anomaly_rules_rows'][$i]['threshold'] = [
        '#type' => 'number',
        '#title' => $this->t('Threshold'),
        '#default_value' => (int) ($rule['threshold'] ?? 10),
        '#min' => 1,
        '#size' => 8,
      ];
      $form['anomaly']['anomaly_rules_rows'][$i]['debounce_seconds'] = [
        '#type' => 'number',
        '#title' => $this->t('Debounce (s)'),
        '#default_value' => (int) ($rule['debounce_seconds'] ?? 3600),
        '#min' => 0,
        '#size' => 8,
      ];
      $form['anomaly']['anomaly_rules_rows'][$i]['enabled'] = [
        '#type' => 'checkbox',
        '#title' => $this->t('Enabled'),
        '#default_value' => !empty($rule['enabled']),
      ];
      $form['anomaly']['anomaly_rules_rows'][$i]['remove'] = [
        '#type' => 'submit',
        '#name' => 'anomaly_remove_' . $i,
        '#value' => $this->t('Remove rule @n', ['@n' => $i + 1]),
        '#submit' => ['::anomalyRemoveRow'],
        '#limit_validation_errors' => [],
        '#mcp_editor_parents' => ['anomaly', 'anomaly_rules_rows'],
        '#mcp_editor_input' => ['anomaly_rules_rows'],
        '#mcp_editor_row' => $i,
        '#ajax' => [
          'callback' => '::listEditorAjax',
          'wrapper' => 'mcp-anomaly-rows-wrapper',
        ],
      ];
    }
    $form['anomaly']['anomaly_rules_rows']['add'] = [
      '#type' => 'submit',
      '#name' => 'anomaly_add',
      '#value' => $this->t('Add rule'),
      '#submit' => ['::anomalyAddRow'],
      '#limit_validation_errors' => [],
      '#mcp_editor_parents' => ['anomaly', 'anomaly_rules_rows'],
      '#ajax' => [
        'callback' => '::listEditorAjax',
        'wrapper' => 'mcp-anomaly-rows-wrapper',
      ],
    ];

    $form['webhooks'] = [
      '#type' => 'details',
      '#title' => $this->t('Reliable webhooks'),
      '#description' => $this->t('Configure one or more HTTPS endpoints. Each matching event records a delivery row and is queued for delivery with HMAC-SHA256 signing, retry/backoff (5 attempts over 30 s–8 h) and an SSRF guard. Review the <a href=":url">webhook delivery log</a>.', [
        ':url' => '/admin/reports/mcp-sentinel/webhooks',
      ]),
      '#tree' => TRUE,
      '#group' => 'tabs',
    ];
    $form['webhooks']['webhook_delivery_retention_days'] = [
      '#type'          => 'number',
      '#title'         => $this->t('Delivery log retention (days, 0 = forever)'),
      '#description'   => $this->t('Purge webhook delivery-log rows older than this many days on cron. 0 keeps them forever.'),
      '#default_value' => $config->get('webhook_delivery_retention_days') ?? 30,
      '#min'           => 0,
      '#max'           => 3650,
    ];

    /** @var \Drupal\key\KeyInterface[] $keys */
    $keys = $this->entityTypeManager->getStorage('key')->loadMultiple();
    $key_options = ['' => $this->t('- None -')];
    foreach ($keys as $key_id => $key) {
      $key_options[$key_id] = (string) $key->label();
    }

    // Render existing endpoints as dynamic add/remove rows. The row count is
    // tracked in form-state storage and seeds from the stored endpoint count
    // (plus a blank trailing slot) on first build. Field names are kept stable
    // (webhooks[endpoints][N][...]) so validation/submit are unchanged.
    $endpoints = array_values((array) ($config->get('webhook_endpoints') ?? []));
    // Seed at least one row so an empty editor still shows a blank slot (plus
    // the trailing slot the trait always adds).
    $slots = $this->rowCount($form_state, 'webhook_endpoints_rows', max(count($endpoints), 1));
    $form['webhooks']['endpoints'] = [
      '#type' => 'container',
      '#tree' => TRUE,
      '#prefix' => '<div id="mcp-webhook-endpoints-wrapper">',
      '#suffix' => '</div>',
    ];
    for ($i = 0; $i < $slots; $i++) {
      $ep = $endpoints[$i] ?? [];
      $form['webhooks']['endpoints'][$i] = [
        '#type' => 'details',
        '#title' => $this->t('Endpoint @n', ['@n' => $i + 1]),
        '#open' => $i < count($endpoints),
      ];
      $form['webhooks']['endpoints'][$i]['id'] = [
        '#type' => 'textfield',
        '#title' => $this->t('Machine ID'),
        '#default_value' => (string) ($ep['id'] ?? ''),
        '#size' => 32,
        '#maxlength' => 64,
        '#description' => $this->t('Lowercase letters, numbers and underscores. Leave the whole endpoint blank to skip it.'),
      ];
      $form['webhooks']['endpoints'][$i]['label'] = [
        '#type' => 'textfield',
        '#title' => $this->t('Label'),
        '#default_value' => (string) ($ep['label'] ?? ''),
        '#size' => 40,
        '#maxlength' => 128,
      ];
      $form['webhooks']['endpoints'][$i]['url'] = [
        '#type' => 'url',
        '#title' => $this->t('Endpoint URL (HTTPS required)'),
        '#default_value' => (string) ($ep['url'] ?? ''),
      ];
      $form['webhooks']['endpoints'][$i]['secret_key'] = [
        '#type' => 'select',
        '#title' => $this->t('Signing secret (Key)'),
        '#options' => $key_options,
        '#default_value' => (string) ($ep['secret_key'] ?? ''),
      ];
      $form['webhooks']['endpoints'][$i]['events'] = [
        '#type' => 'textarea',
        '#title' => $this->t(
          'Event filter (one per line; empty = all live events)',
        ),
        // Only the LIVE allowlist is ever queued. Unknown names are
        // refused on save so a typo cannot persist as a silent miss.
        '#description' => $this->t(
          'Live names only: <code>@presave</code> (entity write, before commit), <code>@delete</code>, and <code>@alert</code>. Leave empty to receive every live event. Unknown names are refused on save, and <code>dispatch()</code> / <code>enqueueForEvent()</code> refuse them too. A stored <code>@retired</code> filter is shown as stored; type <code>@presave</code> to receive entity writes.',
          [
            '@presave' => McpWebhookEvents::ENTITY_PRESAVE,
            '@delete' => McpWebhookEvents::ENTITY_DELETE,
            '@alert' => McpWebhookEvents::ANOMALY_ALERT,
            '@retired' => McpWebhookEvents::RETIRED_ENTITY_SAVE,
          ],
        ),
        // Show the stored name, including a retired mcp.entity.save filter.
        // Rewriting it here would persist on any later save.
        '#default_value' => implode("\n", (array) ($ep['events'] ?? [])),
        '#rows' => 3,
      ];
      $form['webhooks']['endpoints'][$i]['enabled'] = [
        '#type' => 'checkbox',
        '#title' => $this->t('Enabled'),
        '#default_value' => !empty($ep['enabled']),
      ];
      $form['webhooks']['endpoints'][$i]['allow_internal'] = [
        '#type' => 'checkbox',
        '#title' => $this->t('Allow internal/VPN destination (disables SSRF DNS guard for this endpoint only)'),
        '#description' => $this->t('Only enable for a receiver that genuinely lives on an internal network or VPN. HTTPS is still required regardless of this setting.'),
        '#default_value' => !empty($ep['allow_internal']),
      ];
      $form['webhooks']['endpoints'][$i]['remove'] = [
        '#type' => 'submit',
        '#name' => 'webhook_remove_' . $i,
        '#value' => $this->t('Remove endpoint @n', ['@n' => $i + 1]),
        '#submit' => ['::webhookRemoveRow'],
        '#limit_validation_errors' => [],
        '#mcp_editor_parents' => ['webhooks', 'endpoints'],
        '#mcp_editor_input' => ['webhooks', 'endpoints'],
        '#mcp_editor_row' => $i,
        '#ajax' => [
          'callback' => '::listEditorAjax',
          'wrapper' => 'mcp-webhook-endpoints-wrapper',
        ],
      ];
    }
    $form['webhooks']['endpoints']['add'] = [
      '#type' => 'submit',
      '#name' => 'webhook_add',
      '#value' => $this->t('Add endpoint'),
      '#submit' => ['::webhookAddRow'],
      '#limit_validation_errors' => [],
      '#mcp_editor_parents' => ['webhooks', 'endpoints'],
      '#ajax' => [
        'callback' => '::listEditorAjax',
        'wrapper' => 'mcp-webhook-endpoints-wrapper',
      ],
    ];

    $form['broadcast'] = [
      '#type' => 'details',
      '#title' => $this->t('Dashboard broadcast'),
      '#group' => 'tabs',
    ];
    $broadcast = (array) ($config->get('dashboard_broadcast') ?? []);
    $form['broadcast']['dashboard_broadcast_message'] = [
      '#type' => 'textfield',
      '#title' => $this->t('Operator broadcast message'),
      '#description' => $this->t('Shown as a banner on the governance dashboard. Leave empty for none.'),
      '#default_value' => (string) ($broadcast['message'] ?? ''),
      '#maxlength' => 255,
    ];
    $form['broadcast']['dashboard_broadcast_severity'] = [
      '#type' => 'select',
      '#title' => $this->t('Broadcast severity'),
      '#options' => [
        'info' => $this->t('Info'),
        'warning' => $this->t('Warning'),
        'critical' => $this->t('Critical (also shown site-wide to admins)'),
      ],
      '#default_value' => (string) ($broadcast['severity'] ?? 'info'),
    ];

    return parent::buildForm($form, $form_state);
  }

  /**
   * {@inheritdoc}
   */
  public function validateForm(array &$form, FormStateInterface $form_state): void {
    parent::validateForm($form, $form_state);

    $staleAfter = $form_state->getValue('evidence_stale_after');
    if (!is_numeric($staleAfter) || (int) $staleAfter < McpEvidenceState::MIN_STALE_AFTER) {
      $form_state->setErrorByName('evidence_stale_after', $this->t('Chain evidence must stay current for at least @min seconds.', ['@min' => McpEvidenceState::MIN_STALE_AFTER]));
    }
    $staleRows = $form_state->getValue('evidence_stale_rows');
    if (!is_numeric($staleRows) || (int) $staleRows < 0) {
      $form_state->setErrorByName('evidence_stale_rows', $this->t('The number of new governed rows allowed cannot be negative.'));
    }

    // Refuse to govern an admin role. It holds every permission implicitly, so
    // no policy profile constrains it and no forbidden-permission list can
    // enumerate what it might use — "governed" would be a label, not a fact.
    // Rejected here rather than only reported afterwards; see
    // McpRoleAssertions for why an already-configured admin role is still
    // governed at runtime instead of being silently dropped.
    foreach (array_filter((array) $form_state->getValue('governed_roles')) as $roleId) {
      if ($this->roleAssertions->isAdminRole((string) $roleId)) {
        $form_state->setErrorByName('governed_roles', $this->t(
          'Role %role is an administrator role, so it holds every permission on the site and cannot be constrained by a policy profile. Govern a purpose-built role instead.',
          ['%role' => $roleId],
        ));
      }
    }

    // Validate the classification vocabulary, map and schema label together:
    // every label named must exist in the vocabulary being submitted (not the
    // stored one), so a vocabulary change and its dependents land in one save.
    $labels = $this->submittedClassificationLabels($form_state);
    $schema_label = trim((string) ($form_state->getValue('context_schema_label') ?? ''));
    if ($schema_label !== '' && !in_array($schema_label, $labels, TRUE)) {
      $form_state->setErrorByName(
        'classification][context_schema_label',
        $this->t('The schema document label "@label" is not in the classification vocabulary.', ['@label' => $schema_label]),
      );
    }
    foreach ((array) ($form_state->getValue('classification_map_rows') ?? []) as $i => $row) {
      if (!is_array($row)) {
        continue;
      }
      $type = trim((string) ($row['entity_type'] ?? ''));
      $label = trim((string) ($row['label'] ?? ''));
      $bundle = trim((string) ($row['bundle'] ?? ''));
      $field = trim((string) ($row['field'] ?? ''));
      if ($type === '' && $label === '' && $bundle === '' && $field === '') {
        continue;
      }
      if ($type === '') {
        $form_state->setErrorByName(
          "classification][classification_map_rows][$i][entity_type",
          $this->t('Classification assignment @n needs an entity type.', ['@n' => (int) $i + 1]),
        );
      }
      elseif (!$this->entityTypeManager->hasDefinition($type)) {
        $form_state->setErrorByName(
          "classification][classification_map_rows][$i][entity_type",
          $this->t('Classification assignment @n names "@type", which is not an entity type on this site.', [
            '@n' => (int) $i + 1,
            '@type' => $type,
          ]),
        );
      }
      if ($label === '') {
        $form_state->setErrorByName(
          "classification][classification_map_rows][$i][label",
          $this->t('Classification assignment @n needs a label.', ['@n' => (int) $i + 1]),
        );
      }
      elseif (!in_array($label, $labels, TRUE)) {
        $form_state->setErrorByName(
          "classification][classification_map_rows][$i][label",
          $this->t('Classification assignment @n uses "@label", which is not in the classification vocabulary.', [
            '@n' => (int) $i + 1,
            '@label' => $label,
          ]),
        );
      }
    }

    $dlp_rows = (array) ($form_state->getValue('dlp_patterns_rows') ?? []);
    foreach ($dlp_rows as $i => $row) {
      if (!is_array($row)) {
        continue;
      }
      $label = trim((string) ($row['label'] ?? ''));
      $regex = trim((string) ($row['regex'] ?? ''));
      if ($label === '' && $regex === '') {
        continue;
      }
      if ($label === '' || $regex === '') {
        $form_state->setErrorByName(
          "dlp][dlp_patterns_rows][$i][label",
          $this->t(
            'DLP pattern @n is invalid: it must contain both a label and a pattern.',
            ['@n' => (int) $i + 1],
          ),
        );
        continue;
      }
      // Validate the regex by running a test match with the same wrapped form
      // the service uses at runtime.
      $wrapped = McpDlp::wrapPattern($regex);
      if (@preg_match($wrapped, '') === FALSE) {
        $form_state->setErrorByName(
          "dlp][dlp_patterns_rows][$i][regex",
          $this->t(
            'DLP pattern "@label" has an invalid regular expression: <code>@regex</code>.',
            ['@label' => $label, '@regex' => $regex],
          ),
        );
      }
      $classification = trim((string) ($row['classification'] ?? ''));
      if ($classification !== '') {
        $vocab = $this->classification?->labels() ?? McpClassificationResolver::DEFAULT_LABELS;
        if (!in_array($classification, $vocab, TRUE)) {
          $form_state->setErrorByName(
            "dlp][dlp_patterns_rows][$i][classification",
            $this->t('DLP pattern "@label" uses "@classification", which is not in the classification vocabulary.', [
              '@label' => $label,
              '@classification' => $classification,
            ]),
          );
        }
      }
    }

    if ($form_state->getValue('anomaly_enabled')) {
      $rule_rows = (array) ($form_state->getValue('anomaly_rules_rows') ?? []);
      $seenRuleIds = [];
      foreach ($rule_rows as $i => $row) {
        if (!is_array($row)) {
          continue;
        }
        $rId = trim((string) ($row['id'] ?? ''));
        $rOp = trim((string) ($row['operation_pattern'] ?? ''));
        $rWin = (int) ($row['window_seconds'] ?? 0);
        $rThr = (int) ($row['threshold'] ?? 0);
        if ($rId === '' && $rOp === '') {
          continue;
        }
        if ($rId === '') {
          $form_state->setErrorByName("anomaly][anomaly_rules_rows][$i][id", $this->t('Anomaly rule @n: id must not be empty.', ['@n' => (int) $i + 1]));
        }
        elseif (!preg_match('/^[a-z0-9_]+$/', $rId)) {
          $form_state->setErrorByName("anomaly][anomaly_rules_rows][$i][id", $this->t('Anomaly rule @n: id must be lowercase letters, numbers and underscores only.', ['@n' => (int) $i + 1]));
        }
        elseif (isset($seenRuleIds[$rId])) {
          $form_state->setErrorByName("anomaly][anomaly_rules_rows][$i][id", $this->t('Duplicate anomaly rule id "@id".', ['@id' => $rId]));
        }
        $seenRuleIds[$rId] = TRUE;
        if ($rOp === '') {
          $form_state->setErrorByName("anomaly][anomaly_rules_rows][$i][operation_pattern", $this->t('Anomaly rule @n: operation_pattern must not be empty.', ['@n' => (int) $i + 1]));
        }
        if ($rWin <= 0) {
          $form_state->setErrorByName("anomaly][anomaly_rules_rows][$i][window_seconds", $this->t('Anomaly rule @n: window must be a positive integer.', ['@n' => (int) $i + 1]));
        }
        if ($rThr <= 0) {
          $form_state->setErrorByName("anomaly][anomaly_rules_rows][$i][threshold", $this->t('Anomaly rule @n: threshold must be a positive integer.', ['@n' => (int) $i + 1]));
        }
      }
    }

    $alertEmail = trim((string) ($form_state->getValue('anomaly_alert_email') ?? ''));
    if ($alertEmail !== '' && !filter_var($alertEmail, FILTER_VALIDATE_EMAIL)) {
      $form_state->setErrorByName('anomaly_alert_email', $this->t('Alert email address is not a valid email address.'));
    }

    $keyStorage = $this->entityTypeManager->getStorage('key');
    $endpoints = (array) ($form_state->getValue(['webhooks', 'endpoints']) ?? []);
    $seen_ids = [];
    foreach ($endpoints as $i => $ep) {
      // Skip the editor's Add/Remove button values (non-array siblings).
      if (!is_array($ep)) {
        continue;
      }
      $id = trim((string) ($ep['id'] ?? ''));
      $url = trim((string) ($ep['url'] ?? ''));
      if ($id === '' && $url === '') {
        continue;
      }
      if ($id === '') {
        $form_state->setErrorByName("webhooks][endpoints][$i][id", $this->t('Endpoint @n needs a machine ID.', ['@n' => $i + 1]));
      }
      elseif (!preg_match('/^[a-z0-9_]+$/', $id)) {
        $form_state->setErrorByName("webhooks][endpoints][$i][id", $this->t('Endpoint @n machine ID must contain only lowercase letters, numbers and underscores.', ['@n' => $i + 1]));
      }
      elseif (isset($seen_ids[$id])) {
        $form_state->setErrorByName("webhooks][endpoints][$i][id", $this->t('Duplicate endpoint machine ID "@id".', ['@id' => $id]));
      }
      $seen_ids[$id] = TRUE;
      if ($url === '' || !str_starts_with($url, 'https://')) {
        $form_state->setErrorByName("webhooks][endpoints][$i][url", $this->t('Endpoint @n URL must use HTTPS.', ['@n' => $i + 1]));
      }
      elseif ($this->isInternalHost($url)) {
        $form_state->setErrorByName("webhooks][endpoints][$i][url", $this->t('Endpoint @n URL points at an internal/loopback host.', ['@n' => $i + 1]));
      }
      $secret = trim((string) ($ep['secret_key'] ?? ''));
      if ($secret !== '' && !$keyStorage->load($secret)) {
        $form_state->setErrorByName("webhooks][endpoints][$i][secret_key", $this->t(
          'Endpoint @n signing key "@key" does not exist.',
          ['@n' => $i + 1, '@key' => $secret],
        ));
      }
      // Names that are not in LIVE never fire. Do not rewrite a retired
      // mcp.entity.save filter to presave: that would start entity-write
      // deliveries nobody chose. The operator must type a live name.
      //
      // Disabled endpoints are validated too. A disabled row is still
      // exported config and can be re-enabled; leaving an unknown name
      // there would be a stored lie. Enqueue already refuses unknown
      // names, so this does not widen delivery. A rejected save is a
      // validation error, not a persisted change, so it is not a
      // webhook_event_filter audit row — that operation is for
      // successful filter changes only.
      $events = $this->splitWebhookEventNames((string) ($ep['events'] ?? ''));
      $endpointLabel = $id !== ''
        ? McpWebhookEvents::boundText($id, McpWebhookEvents::ENDPOINT_ID_MAX)
        : $this->t('endpoint @n', ['@n' => $i + 1]);
      $unknown = [];
      foreach ($events as $eventName) {
        if (McpWebhookEvents::isLive($eventName)) {
          continue;
        }
        if ($eventName === McpWebhookEvents::RETIRED_ENTITY_SAVE) {
          $form_state->setErrorByName(
            "webhooks][endpoints][$i][events]",
            $this->t(
              'Endpoint %endpoint still filters on @retired, which is never dispatched. Type @live (entity write, before commit) to receive entity writes.',
              [
                '%endpoint' => $endpointLabel,
                '@retired' => McpWebhookEvents::RETIRED_ENTITY_SAVE,
                '@live' => McpWebhookEvents::ENTITY_PRESAVE,
              ],
            ),
          );
          continue;
        }
        $unknown[] = McpWebhookEvents::boundName($eventName);
      }
      // One error per field: Drupal keeps the first setErrorByName for
      // a name, so list every unknown name here. That also shows the
      // case-variant typo next to mcp.entity.update. The list is capped
      // so a pasted block cannot turn the error into a page-length dump.
      if ($unknown !== []) {
        $form_state->setErrorByName(
          "webhooks][endpoints][$i][events]",
          $this->formatPlural(
            count($unknown),
            'Endpoint %endpoint filters on @event, which is not a live webhook event. Live names: @live.',
            'Endpoint %endpoint filters on @event, which are not live webhook events. Live names: @live.',
            [
              '%endpoint' => $endpointLabel,
              '@event' => $this->formatUnknownEventEcho($unknown),
              '@live' => implode(', ', McpWebhookEvents::LIVE),
            ],
          ),
        );
      }
    }
  }

  /**
   * Lists the first UNKNOWN_EVENT_ECHO_MAX unknown names.
   *
   * @param list<string> $unknown
   *   Already-bounded unknown names.
   *
   * @return string
   *   Comma-separated names, with ", and N more" when the list is longer.
   */
  private function formatUnknownEventEcho(array $unknown): string {
    $shown = array_slice($unknown, 0, self::UNKNOWN_EVENT_ECHO_MAX);
    $text = implode(', ', $shown);
    $more = count($unknown) - count($shown);
    if ($more > 0) {
      $text .= (string) $this->t(', and @count more', ['@count' => $more]);
    }
    return $text;
  }

  /**
   * Fast (DNS-free) check for an obviously internal/loopback webhook host.
   *
   * @param string $url
   *   The endpoint URL.
   *
   * @return bool
   *   TRUE if the host is localhost or a loopback literal.
   */
  private function isInternalHost(string $url): bool {
    $host = strtolower((string) parse_url($url, PHP_URL_HOST));
    $host = trim($host, '[]');
    if (in_array($host, ['localhost', '::1', '0.0.0.0'], TRUE)) {
      return TRUE;
    }
    return str_starts_with($host, '127.');
  }

  /**
   * Submit handler: adds a DLP pattern row.
   */
  public function dlpAddRow(array &$form, FormStateInterface $form_state): void {
    $this->addRow($form, $form_state, 'dlp_patterns_rows');
  }

  /**
   * Submit handler: removes a DLP pattern row.
   */
  public function dlpRemoveRow(array &$form, FormStateInterface $form_state): void {
    $this->removeRow($form, $form_state, 'dlp_patterns_rows');
  }

  /**
   * Submit handler: adds a classification assignment row.
   */
  public function classificationAddRow(array &$form, FormStateInterface $form_state): void {
    $this->addRow($form, $form_state, 'classification_map_rows');
  }

  /**
   * Submit handler: removes a classification assignment row.
   */
  public function classificationRemoveRow(array &$form, FormStateInterface $form_state): void {
    $this->removeRow($form, $form_state, 'classification_map_rows');
  }

  /**
   * The vocabulary as submitted: trimmed, non-empty, de-duplicated, in order.
   *
   * Empty falls back to the built-in default so the map and the schema label
   * validate against what will actually be in force.
   *
   * @return string[]
   *   The ordered labels.
   */
  private function submittedClassificationLabels(FormStateInterface $form_state): array {
    $labels = [];
    foreach (explode("\n", (string) ($form_state->getValue('classification_labels') ?? '')) as $label) {
      $label = trim($label);
      if ($label !== '' && !in_array($label, $labels, TRUE)) {
        $labels[] = $label;
      }
    }
    return $labels === [] ? McpClassificationResolver::DEFAULT_LABELS : $labels;
  }

  /**
   * Submit handler: adds an anomaly rule row.
   */
  public function anomalyAddRow(array &$form, FormStateInterface $form_state): void {
    $this->addRow($form, $form_state, 'anomaly_rules_rows');
  }

  /**
   * Submit handler: removes an anomaly rule row.
   */
  public function anomalyRemoveRow(array &$form, FormStateInterface $form_state): void {
    $this->removeRow($form, $form_state, 'anomaly_rules_rows');
  }

  /**
   * Submit handler: adds a webhook endpoint row.
   */
  public function webhookAddRow(array &$form, FormStateInterface $form_state): void {
    $this->addRow($form, $form_state, 'webhook_endpoints_rows');
  }

  /**
   * Submit handler: removes a webhook endpoint row.
   */
  public function webhookRemoveRow(array &$form, FormStateInterface $form_state): void {
    $this->removeRow($form, $form_state, 'webhook_endpoints_rows');
  }

  /**
   * {@inheritdoc}
   */
  public function submitForm(array &$form, FormStateInterface $form_state): void {
    // Written straight to audit_chain.settings — see buildForm() on why these
    // three are not stored here as well.
    $this->configFactory()->getEditable('audit_chain.settings')
      ->set('hash_key', (string) ($form_state->getValue('audit_hash_key') ?? ''))
      ->set('stream_enabled', (bool) $form_state->getValue('siem_enabled'))
      ->set('encryption_profile', (string) ($form_state->getValue('audit_encryption_profile') ?? ''))
      ->save();

    $split = fn (string $v): array => $this->splitWebhookEventNames($v);

    // Assemble the DLP patterns sequence-of-maps from the row editor, dropping
    // rows that lack a label or pattern.
    $dlp_patterns = [];
    foreach ((array) ($form_state->getValue('dlp_patterns_rows') ?? []) as $row) {
      if (!is_array($row)) {
        continue;
      }
      $label = trim((string) ($row['label'] ?? ''));
      $regex = trim((string) ($row['regex'] ?? ''));
      $mask = trim((string) ($row['mask'] ?? ''));
      $classification = trim((string) ($row['classification'] ?? ''));
      if ($label !== '' && $regex !== '') {
        $entry = [
          'label' => $label,
          'regex' => $regex,
          'mask'  => $mask !== '' ? $mask : '*',
        ];
        if ($classification !== '') {
          $entry['classification'] = $classification;
        }
        $dlp_patterns[] = $entry;
      }
    }
    // Assemble the classification map from the row editor, dropping rows that
    // lack an entity type or label (validation has already refused partial
    // rows and unknown labels).
    $classification_map = [];
    foreach ((array) ($form_state->getValue('classification_map_rows') ?? []) as $row) {
      if (!is_array($row)) {
        continue;
      }
      $type = trim((string) ($row['entity_type'] ?? ''));
      $label = trim((string) ($row['label'] ?? ''));
      if ($type === '' || $label === '') {
        continue;
      }
      $classification_map[] = [
        'entity_type' => $type,
        'bundle' => trim((string) ($row['bundle'] ?? '')),
        'field' => trim((string) ($row['field'] ?? '')),
        'label' => $label,
      ];
    }

    // Assemble the anomaly rules sequence-of-maps from the row editor, dropping
    // rows that lack an id or operation pattern. Keys the editor does not
    // expose (complete_ratio, entity_type on a bulk_read rule) are copied
    // from the stored rule of the same id so a YAML-tuned ratio or type
    // filter survives an unrelated Save. Same idea as the profile form
    // keeping non-delete entity_rules keys.
    $previous_rules = [];
    $stored_rules = (array) ($this->config('mcp_sentinel.settings')
      ->get('anomaly_rules') ?? []);
    foreach ($stored_rules as $stored) {
      if (is_array($stored) && ($stored['id'] ?? '') !== '') {
        $previous_rules[(string) $stored['id']] = $stored;
      }
    }
    $anomaly_rules = [];
    foreach ((array) ($form_state->getValue('anomaly_rules_rows') ?? []) as $row) {
      if (!is_array($row)) {
        continue;
      }
      $rId = trim((string) ($row['id'] ?? ''));
      $rOp = trim((string) ($row['operation_pattern'] ?? ''));
      if ($rId === '' || $rOp === '') {
        continue;
      }
      $signal = (string) ($row['signal'] ?? 'count');
      if (!in_array($signal, ['count', 'off_hours', 'bulk_read'], TRUE)) {
        $signal = 'count';
      }
      $entry = [
        'id' => $rId,
        'label' => trim((string) ($row['label'] ?? '')),
        'operation_pattern' => $rOp,
        'window_seconds' => max(1, (int) ($row['window_seconds'] ?? 300)),
        'threshold' => max(1, (int) ($row['threshold'] ?? 10)),
        'debounce_seconds' => max(0, (int) ($row['debounce_seconds'] ?? 3600)),
        'enabled' => !empty($row['enabled']),
      ];
      // Count is the historical default; omit it so existing rules stay
      // byte-identical on a no-op save.
      if ($signal !== 'count') {
        $entry['signal'] = $signal;
      }
      $previous = $previous_rules[$rId] ?? [];
      foreach (['complete_ratio', 'entity_type'] as $key) {
        if (array_key_exists($key, $previous)) {
          $entry[$key] = $previous[$key];
        }
      }
      $anomaly_rules[] = $entry;
    }

    // Serialize the webhook endpoint slots into the config sequence, dropping
    // entirely blank slots. Unknown names, including mcp.entity.save, are
    // refused in validateForm(); submit stores only live names the
    // operator typed (or an empty filter, meaning all live events).
    $previousEventsById = [];
    foreach ((array) ($this->config('mcp_sentinel.settings')->get('webhook_endpoints') ?? []) as $stored) {
      if (is_array($stored) && ($stored['id'] ?? '') !== '') {
        $previousEventsById[(string) $stored['id']] = (array) ($stored['events'] ?? []);
      }
    }
    $webhook_endpoints = [];
    $savedEventsById = [];
    foreach ((array) ($form_state->getValue(['webhooks', 'endpoints']) ?? []) as $ep) {
      // Skip the editor's Add/Remove button values (non-array siblings).
      if (!is_array($ep)) {
        continue;
      }
      $id = trim((string) ($ep['id'] ?? ''));
      $url = trim((string) ($ep['url'] ?? ''));
      if ($id === '' && $url === '') {
        continue;
      }
      $events = $split((string) ($ep['events'] ?? ''));
      $webhook_endpoints[] = [
        'id'             => $id,
        'label'          => trim((string) ($ep['label'] ?? '')),
        'url'            => $url,
        'secret_key'     => trim((string) ($ep['secret_key'] ?? '')),
        'events'         => $events,
        'enabled'        => (bool) ($ep['enabled'] ?? FALSE),
        'allow_internal' => (bool) ($ep['allow_internal'] ?? FALSE),
      ];
      if ($id !== '') {
        $savedEventsById[$id] = $events;
      }
    }
    // A settings-form filter change is accountable. drush cset, config
    // import, and recipe apply of the same key do not write this row.
    // Human settings saves skip the governed config_save subscriber.
    // An empty filter still means "all events"; a missing endpoint is
    // added or removed, not rewritten as [].
    $filterAudits = [];
    $endpointIds = array_unique(array_merge(
      array_keys($previousEventsById),
      array_keys($savedEventsById),
    ));
    foreach ($endpointIds as $endpointId) {
      $audit = $this->webhookEventFilterAudit(
        $endpointId,
        $previousEventsById,
        $savedEventsById,
      );
      if ($audit !== NULL) {
        $filterAudits[] = $audit;
      }
    }

    // An empty textarea clears to [] (falls back to default patterns at runtime
    // via McpDlp::createFromConfig, which calls defaultPatterns() when empty).
    $this->config('mcp_sentinel.settings')
      ->set('enabled', (bool) $form_state->getValue('enabled'))
      ->set('governed_roles', array_values(array_filter($form_state->getValue('governed_roles'))))
      ->set('agent_scopes', $split($form_state->getValue('agent_scopes')))
      ->set('agent_oauth_clients', $split($form_state->getValue('agent_oauth_clients')))
      ->set('governed_role_fallback', (bool) $form_state->getValue('governed_role_fallback'))
      ->set('compose_policy_profiles', (bool) $form_state->getValue('compose_policy_profiles'))
      ->set('audit_enabled', (bool) $form_state->getValue('audit_enabled'))
      ->set('audit_log_reads', (bool) $form_state->getValue('audit_log_reads'))
      ->set('audit_retention_days', (int) $form_state->getValue('audit_retention_days'))
      ->set('evidence_stale_after', (int) $form_state->getValue('evidence_stale_after'))
      ->set('evidence_stale_rows', (int) $form_state->getValue('evidence_stale_rows'))
      ->set('audit_sensitive_config_keys', $split((string) $form_state->getValue('audit_sensitive_config_keys')))
      ->set('audit_secret_config_prefixes', $split((string) $form_state->getValue('audit_secret_config_prefixes')))
      ->set('dlp_enabled', (bool) $form_state->getValue('dlp_enabled'))
      ->set('dlp_mask_mode', (string) ($form_state->getValue('dlp_mask_mode') ?? 'redact'))
      ->set('dlp_patterns', $dlp_patterns)
      ->set('classification_labels', $this->submittedClassificationLabels($form_state))
      ->set('classification_map', $classification_map)
      ->set('context_schema_label', trim((string) ($form_state->getValue('context_schema_label') ?? '')) ?: 'internal')
      ->set('anomaly_enabled', (bool) $form_state->getValue('anomaly_enabled'))
      ->set('anomaly_alert_log', (bool) $form_state->getValue('anomaly_alert_log'))
      ->set('anomaly_alert_email', trim((string) ($form_state->getValue('anomaly_alert_email') ?? '')))
      ->set('anomaly_alert_webhook', (bool) $form_state->getValue('anomaly_alert_webhook'))
      ->set('anomaly_hours_enabled', (bool) $form_state->getValue('anomaly_hours_enabled'))
      ->set('anomaly_hours_timezone', $this->normalizedTimezone((string) ($form_state->getValue('anomaly_hours_timezone') ?? 'UTC')))
      ->set('anomaly_hours_days', $this->submittedHoursDays($form_state))
      ->set('anomaly_hours_start', $this->normalizedClock((string) ($form_state->getValue('anomaly_hours_start') ?? '09:00'), '09:00'))
      ->set('anomaly_hours_end', $this->normalizedClock((string) ($form_state->getValue('anomaly_hours_end') ?? '17:00'), '17:00'))
      ->set('anomaly_rules', $anomaly_rules)
      ->set('webhook_endpoints', $webhook_endpoints)
      ->set('webhook_delivery_retention_days', (int) $form_state->getValue([
        'webhooks', 'webhook_delivery_retention_days',
      ]))
      ->set('dashboard_broadcast', [
        'message' => trim((string) $form_state->getValue('dashboard_broadcast_message')),
        'severity' => (string) $form_state->getValue('dashboard_broadcast_severity'),
      ])
      ->save();

    // logAlways: a filter change is accountable even when audit_enabled
    // is off. Human settings saves skip the governed config_save listener.
    foreach ($filterAudits as $audit) {
      $this->auditLogger->logAlways('webhook_event_filter', $audit);
    }

    parent::submitForm($form, $form_state);
  }

  /**
   * Splits a textarea of webhook event names into a list.
   *
   * @param string $value
   *   One name per line.
   *
   * @return string[]
   *   Trimmed non-empty names, order preserved.
   */
  private function splitWebhookEventNames(string $value): array {
    return array_values(array_filter(array_map('trim', explode("\n", $value))));
  }

  /**
   * Builds a webhook_event_filter audit payload, or NULL when unchanged.
   *
   * An empty events list means "all events". A missing endpoint is
   * added or removed, so that side is null — not [].
   *
   * @param string $endpointId
   *   Endpoint machine ID.
   * @param array<string, string[]> $previousById
   *   Stored filters keyed by id.
   * @param array<string, string[]> $savedById
   *   Submitted filters keyed by id.
   *
   * @return array{endpoint_id: string, change: string, from: list<string>|null, to: list<string>|null}|null
   *   Audit metadata, or NULL when the endpoint filter did not change.
   */
  private function webhookEventFilterAudit(
    string $endpointId,
    array $previousById,
    array $savedById,
  ): ?array {
    $had = array_key_exists($endpointId, $previousById);
    $has = array_key_exists($endpointId, $savedById);
    if (!$had) {
      if (!$has) {
        return NULL;
      }
      return [
        'endpoint_id' => $endpointId,
        'change' => 'added',
        'from' => NULL,
        'to' => $savedById[$endpointId],
      ];
    }
    if (!$has) {
      return [
        'endpoint_id' => $endpointId,
        'change' => 'removed',
        'from' => $previousById[$endpointId],
        'to' => NULL,
      ];
    }
    if ($previousById[$endpointId] === $savedById[$endpointId]) {
      return NULL;
    }
    return [
      'endpoint_id' => $endpointId,
      'change' => 'changed',
      'from' => $previousById[$endpointId],
      'to' => $savedById[$endpointId],
    ];
  }

  /**
   * Operating days as a list of ISO weekday numbers.
   *
   * @return int[]
   *   Selected weekdays, 1–7.
   */
  private function submittedHoursDays(FormStateInterface $form_state): array {
    $days = [];
    foreach ((array) $form_state->getValue('anomaly_hours_days') as $day => $checked) {
      if ($checked) {
        $days[] = (int) $day;
      }
    }
    return $days;
  }

  /**
   * A valid IANA timezone, or UTC when the submitted value is unknown.
   */
  private function normalizedTimezone(string $name): string {
    $name = trim($name);
    if ($name === '') {
      return 'UTC';
    }
    try {
      new \DateTimeZone($name);
      return $name;
    }
    catch (\Throwable) {
      return 'UTC';
    }
  }

  /**
   * A HH:MM clock value, or $fallback when the submitted value is not one.
   */
  private function normalizedClock(string $value, string $fallback): string {
    $value = trim($value);
    return preg_match('/^\d{2}:\d{2}$/', $value) === 1 ? $value : $fallback;
  }

}
