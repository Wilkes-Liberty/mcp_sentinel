<?php

declare(strict_types=1);

namespace Drupal\Tests\mcp_sentinel\Kernel;

use Drupal\Tests\mcp_sentinel\Traits\McpAuditSchemaTestTrait;
use Drupal\KernelTests\KernelTestBase;
use Drupal\mcp_sentinel\Controller\McpContextController;
use Drupal\mcp_sentinel\Service\McpAccessChecker;
use Drupal\mcp_sentinel\Value\McpPrincipalContext;
use Drupal\field\Entity\FieldConfig;
use Drupal\field\Entity\FieldStorageConfig;
use Drupal\node\Entity\NodeType;
use Drupal\mcp_sentinel\Entity\McpPolicyProfile;
use Drupal\Tests\user\Traits\UserCreationTrait;
use Drupal\user\Entity\Role;
use Drupal\user\RoleInterface;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;
use Symfony\Component\HttpFoundation\Request;

/**
 * @coversDefaultClass \Drupal\mcp_sentinel\Controller\McpContextController
 * @group mcp_sentinel
 *
 * @runTestsInSeparateProcesses
 */
#[Group('mcp_sentinel')]
#[RunTestsInSeparateProcesses]
final class McpContextControllerTest extends KernelTestBase {

  use McpAuditSchemaTestTrait;

  use UserCreationTrait;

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
    'taxonomy',
    'serialization',
    'jsonapi',
    'tool',
    'key',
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
    $this->installConfig(['mcp_sentinel']);
  }

  /**
   * @covers ::context
   */
  public function testContextOmitsDrupalVersion(): void {
    $this->switchToDevelopmentGovernedUser();
    $this->stampDefaultPrincipalContext();
    $controller = McpContextController::create($this->container);
    $payload = json_decode($controller->context()->getContent(), TRUE);

    $this->assertArrayHasKey('site', $payload);
    $this->assertArrayNotHasKey(
      'drupal_version',
      $payload['site'],
      'The context endpoint must not disclose the Drupal version.'
    );
    // The non-sensitive site info is still present.
    $this->assertArrayHasKey('name', $payload['site']);
  }

  /**
   * @covers ::context
   */
  public function testContextFailsClosedBeforeReturningSchema(): void {
    $this->config('mcp_sentinel.settings')->set('enabled', FALSE)->save();
    $controller = McpContextController::create($this->container);

    $response = $controller->context();
    $payload = json_decode((string) $response->getContent(), TRUE);

    $this->assertSame(503, $response->getStatusCode());
    $this->assertSame('MCP access is denied.', $payload['error'] ?? NULL);
    $this->assertArrayNotHasKey('reason', $payload);
    $this->assertArrayNotHasKey('rule', $payload);
    $this->assertArrayNotHasKey('explain', $payload);
    $this->assertArrayNotHasKey('next_step', $payload);
    $this->assertStringNotContainsString('module_disabled', (string) $response->getContent());
    $this->assertArrayNotHasKey('site', $payload);
  }

  /**
   * @covers ::readiness
   */
  public function testReadinessIsContractSignalNotPostureClaim(): void {
    $this->switchToAuthenticatedUser();
    $controller = McpContextController::create($this->container);

    $response = $controller->readiness();
    $payload = json_decode((string) $response->getContent(), TRUE);

    $this->assertSame(503, $response->getStatusCode());
    $this->assertFalse($payload['contract_ready']);
    $this->assertSame('server_module_missing', $payload['reason']);
    $this->assertSame('source_governance_contract', $payload['scope']);
    $this->assertFalse($payload['claims']['policy_effectiveness']);
    $this->assertFalse($payload['claims']['evidence_chain_verified']);
    $this->assertFalse($payload['claims']['overall_posture']);
  }

  /**
   * Anonymous callers never receive the readiness document (DEV-435).
   *
   * Granting the context permission to anonymous is the hostile case the
   * live hop found; the controller must still refuse.
   *
   * @covers ::readiness
   */
  public function testReadinessRefusesAnonymousEvenWhenContextPermissionGranted(): void {
    $role = Role::load(RoleInterface::ANONYMOUS_ID);
    if (!$role) {
      $role = Role::create([
        'id' => RoleInterface::ANONYMOUS_ID,
        'label' => 'Anonymous',
      ]);
    }
    $role->grantPermission('access mcp sentinel context');
    $role->save();

    $controller = McpContextController::create($this->container);
    $response = $controller->readiness();
    $payload = json_decode((string) $response->getContent(), TRUE);

    $status = $response->getStatusCode();
    $this->assertFalse(
      $status >= 200 && $status < 300,
      'Anonymous GET readiness must not be 2xx after a hostile permission grant.',
    );
    $this->assertSame(403, $response->getStatusCode());
    $this->assertSame('unauthenticated', $payload['reason']);
    $this->assertSame('MCP access is denied.', $payload['error']);
    $this->assertArrayNotHasKey('contract_ready', $payload);
  }

  /**
   * Text fields report allowed_formats; other fields omit the key.
   *
   * A content-tier token cannot read field_config. This document is the
   * list that token can enforce. An empty list means the field does not
   * restrict formats.
   *
   * @covers \Drupal\mcp_sentinel\Service\McpSiteSchemaBuilder
   */
  public function testContextReportsTextAllowedFormats(): void {
    $this->installConfig(['filter', 'node']);
    NodeType::create(['type' => 'solution', 'name' => 'Solution'])->save();

    FieldStorageConfig::create([
      'field_name' => 'field_summary',
      'entity_type' => 'node',
      'type' => 'text_long',
    ])->save();
    FieldConfig::create([
      'field_name' => 'field_summary',
      'entity_type' => 'node',
      'bundle' => 'solution',
      'label' => 'Summary',
      'settings' => [
        'allowed_formats' => ['plain_text'],
      ],
    ])->save();

    FieldStorageConfig::create([
      'field_name' => 'field_notes',
      'entity_type' => 'node',
      'type' => 'text_long',
    ])->save();
    FieldConfig::create([
      'field_name' => 'field_notes',
      'entity_type' => 'node',
      'bundle' => 'solution',
      'label' => 'Notes',
      'settings' => [
        'allowed_formats' => [],
      ],
    ])->save();

    FieldStorageConfig::create([
      'field_name' => 'field_weight',
      'entity_type' => 'node',
      'type' => 'string',
    ])->save();
    FieldConfig::create([
      'field_name' => 'field_weight',
      'entity_type' => 'node',
      'bundle' => 'solution',
      'label' => 'Weight',
    ])->save();

    $this->container->get('entity_field.manager')->clearCachedFieldDefinitions();
    $this->switchToDevelopmentGovernedUser();
    $this->stampDefaultPrincipalContext();
    $response = McpContextController::create($this->container)->context();
    $this->assertSame(200, $response->getStatusCode());
    $payload = json_decode((string) $response->getContent(), TRUE);
    $fields = $payload['content_types']['solution']['fields'];

    $this->assertSame(['plain_text'], $fields['field_summary']['allowed_formats']);
    $this->assertSame([], $fields['field_notes']['allowed_formats']);
    $this->assertArrayNotHasKey('allowed_formats', $fields['field_weight']);
    $this->assertArrayNotHasKey('allowed_formats', $fields['title']);
  }

  /**
   * Disabled checkbox leftovers are not advertised as format IDs.
   *
   * @covers \Drupal\mcp_sentinel\Service\McpSiteSchemaBuilder
   */
  public function testAllowedFormatsDropDisabledCheckboxValues(): void {
    $builder = $this->container->get('mcp_sentinel.site_schema_builder');
    $method = new \ReflectionMethod($builder, 'normalizeAllowedFormats');
    $formats = $method->invoke($builder, [
      'plain_text' => 'plain_text',
      'headless_clean' => 0,
      'basic_html' => '0',
      'blank' => '',
    ]);
    $this->assertSame(['plain_text'], $formats);
  }

  /**
   * The schema document consumes the per-principal request budget (#3616540).
   */
  public function testContextConsumesRequestBudget(): void {
    $this->installAuditChainSchema();
    $this->switchToDevelopmentGovernedUser();
    \Drupal::configFactory()->getEditable('mcp_sentinel.settings')
      ->set('require_finite_read_budgets', TRUE)
      ->set('read_budget_defaults', ['requests' => 1, 'request_window' => 60])
      ->save();

    $controller = McpContextController::create($this->container);
    $this->assertSame(200, $controller->context()->getStatusCode());

    $profile = McpPolicyProfile::load('default');
    $this->assertNotNull($profile);
    $uid = (int) $this->container->get('current_user')->id();
    /** @var \Drupal\mcp_sentinel\Service\McpRateLimiter $limiter */
    $limiter = $this->container->get('mcp_sentinel.rate_limiter');
    $this->assertFalse(
      $limiter->check($profile, $uid, NULL),
      'Context must consume the profile-wide flood key shared with JSON:API and GraphQL.',
    );

    $second = $controller->context();
    $this->assertSame(429, $second->getStatusCode());
    $this->assertStringContainsString('MCP access is denied.', (string) $second->getContent());
    $this->assertStringNotContainsString('read_budget_exceeded', (string) $second->getContent());
  }

  /**
   * Switches the request account to a non-anonymous principal.
   */
  private function switchToAuthenticatedUser(): void {
    $account = $this->createUser();
    $this->container->get('current_user')->setAccount($account);
  }

  /**
   * Switches the request account onto the explicit development-only seam.
   */
  private function switchToDevelopmentGovernedUser(): void {
    if (!Role::load('mcp_api')) {
      Role::create(['id' => 'mcp_api', 'label' => 'MCP API'])->save();
    }
    $this->config('mcp_sentinel.settings')
      ->set('enabled', TRUE)
      ->set('audit_enabled', TRUE)
      ->set('governed_role_fallback', TRUE)
      ->set('governed_roles', ['mcp_api'])
      ->save();
    $account = $this->createUser([], NULL, FALSE, ['roles' => ['mcp_api']]);
    $this->container->get('current_user')->setAccount($account);
  }

  /**
   * The schema document is refused below its classification label.
   *
   * The context document is metadata classified `internal` by default: a
   * profile whose context ceiling is lower may not receive it, one at or
   * above the label receives it unchanged.
   */
  public function testContextRefusedWhenSchemaLabelExceedsCeiling(): void {
    $this->installAuditChainSchema();
    $this->switchToDevelopmentGovernedUser();

    \Drupal::configFactory()->getEditable('mcp_sentinel.mcp_policy_profile.default')
      ->set('egress_ceilings', ['context' => 'public'])
      ->save();
    \Drupal::entityTypeManager()->getStorage('mcp_policy_profile')->resetCache();
    $response = McpContextController::create($this->container)->context();
    $this->assertSame(403, $response->getStatusCode());
    $payload = json_decode((string) $response->getContent(), TRUE);
    $this->assertSame('MCP access is denied.', $payload['errors'][0]['title'] ?? NULL);
    $this->assertArrayNotHasKey('code', $payload['errors'][0]);
    $this->assertArrayNotHasKey('site', $payload);

    \Drupal::configFactory()->getEditable('mcp_sentinel.mcp_policy_profile.default')
      ->set('egress_ceilings', ['context' => 'internal'])
      ->save();
    \Drupal::entityTypeManager()->getStorage('mcp_policy_profile')->resetCache();
    $response = McpContextController::create($this->container)->context();
    $this->assertSame(200, $response->getStatusCode());
    $this->assertArrayHasKey('site', json_decode((string) $response->getContent(), TRUE));
  }

  /**
   * Context classification 403 writes denied_access with audit off.
   */
  public function testContextClassificationDenyWritesDeniedAccessWhenAuditDisabled(): void {
    $this->installAuditChainSchema();
    $this->switchToDevelopmentGovernedUser();
    $this->stampDefaultPrincipalContext();
    \Drupal::configFactory()
      ->getEditable('mcp_sentinel.mcp_policy_profile.default')
      ->set('egress_ceilings', ['context' => 'public'])
      ->save();
    \Drupal::entityTypeManager()
      ->getStorage('mcp_policy_profile')
      ->resetCache();
    $this->container->get('database')->delete('audit_chain_log')->execute();

    $response = McpContextController::create($this->container)->context();
    $this->assertSame(403, $response->getStatusCode());
    $payload = json_decode((string) $response->getContent(), TRUE);
    $this->assertSame(
      'MCP access is denied.',
      $payload['errors'][0]['title'] ?? NULL,
    );
    $this->assertArrayNotHasKey('code', $payload['errors'][0]);
    $this->assertClassificationDeniedAccessRow();
    $this->assertClassificationLabelOnDeniedAccess('internal');

    $this->config('mcp_sentinel.settings')
      ->set('audit_enabled', FALSE)
      ->save();
    $this->container->get('database')->delete('audit_chain_log')->execute();
    $request = Request::create('/drupal-mcp/context');
    $stack = $this->container->get('request_stack');
    $current = $stack->getCurrentRequest();
    if ($current !== NULL && $current->hasSession()) {
      $request->setSession($current->getSession());
    }
    $request->attributes->set(McpPrincipalContext::FIXTURE_ATTRIBUTE, TRUE);
    $request->attributes->set(McpPrincipalContext::CLAIMS_ATTRIBUTE, [
      'iss' => 'https://idp.example/realms/agents',
      'sub' => 'kernel-test',
      'azp' => 'kernel-test-client',
      'tenant' => 'kernel-test',
    ]);
    $stack->push($request);
    $holder = $this->principalContextHolder();
    $holder->resetForTest();
    $ctx = $this->container->get('mcp_sentinel.principal_context_factory')
      ->fromRequest($request);
    $holder->seal($ctx, $request);
    $response = $this->container->get('mcp_sentinel.classification')
      ->refusalResponse();
    $this->assertSame(403, $response->getStatusCode());
    $this->assertClassificationDeniedAccessRow();
  }

  /**
   * Bundles classified above the ceiling are omitted from the schema document.
   */
  public function testContextOmitsOverCeilingBundles(): void {
    $this->installAuditChainSchema();
    $this->installConfig(['filter', 'node']);
    NodeType::create(['type' => 'memo', 'name' => 'Memo'])->save();
    NodeType::create(['type' => 'article', 'name' => 'Article'])->save();
    $this->switchToDevelopmentGovernedUser();
    $this->config('mcp_sentinel.settings')
      ->set('classification_map', [
        ['entity_type' => 'node', 'bundle' => 'memo', 'field' => '', 'label' => 'restricted'],
      ])
      ->save();

    \Drupal::configFactory()->getEditable('mcp_sentinel.mcp_policy_profile.default')
      ->set('egress_ceilings', ['context' => 'internal'])
      ->save();
    \Drupal::entityTypeManager()->getStorage('mcp_policy_profile')->resetCache();
    $payload = json_decode((string) McpContextController::create($this->container)->context()->getContent(), TRUE);
    $this->assertArrayHasKey('article', $payload['content_types']);
    $this->assertArrayNotHasKey('memo', $payload['content_types'], 'A restricted bundle is not described to an internal-ceiling principal.');

    \Drupal::configFactory()->getEditable('mcp_sentinel.mcp_policy_profile.default')
      ->set('egress_ceilings', ['context' => 'restricted'])
      ->save();
    \Drupal::entityTypeManager()->getStorage('mcp_policy_profile')->resetCache();
    $payload = json_decode((string) McpContextController::create($this->container)->context()->getContent(), TRUE);
    $this->assertArrayHasKey('memo', $payload['content_types']);
  }

  /**
   * Emergency deny refuses the schema document (d.o #3617702).
   *
   * @covers ::context
   */
  public function testContextRefusedUnderEmergencyDeny(): void {
    $this->switchToDevelopmentGovernedUser();
    $this->stampDefaultPrincipalContext();
    $this->container->get('mcp_sentinel.policy_bundle_registry')->emergencyDeny();
    $response = McpContextController::create($this->container)->context();
    $this->assertSame(403, $response->getStatusCode());
    $payload = json_decode((string) $response->getContent(), TRUE);
    $this->assertSame('MCP access is denied.', $payload['error'] ?? NULL);
    $this->assertStringNotContainsString(McpAccessChecker::BUNDLE_DENIAL_CODE, (string) $response->getContent());
    $this->assertArrayNotHasKey('site', $payload);
  }

  /**
   * Asserts the denied_access row names the classification label.
   */
  private function assertClassificationLabelOnDeniedAccess(string $label): void {
    $meta = $this->lastDenialMetadata();
    $this->assertSame(
      $label,
      $meta['classification'] ?? NULL,
      'A classification refuse must name the label on the denied_access row.',
    );
  }

  /**
   * Asserts one denied_access row for a classification refuse.
   */
  private function assertClassificationDeniedAccessRow(): void {
    $this->assertSame(1, $this->deniedAccessCount());
    $meta = $this->lastDenialMetadata();
    $this->assertSame('classification_egress_denied', $meta['rule'] ?? NULL);
    $this->assertStringContainsString(
      'classification_egress_denied',
      (string) ($meta['explain'] ?? ''),
    );
    $this->assertSame(
      'https://idp.example/realms/agents|kernel-test|kernel-test-client',
      $meta['principal_key'] ?? NULL,
    );
  }

  /**
   * Counts denied_access rows written during this test.
   */
  private function deniedAccessCount(): int {
    return (int) $this->container->get('database')
      ->select('audit_chain_log', 'l')
      ->condition('l.operation', 'denied_access')
      ->countQuery()
      ->execute()
      ->fetchField();
  }

  /**
   * Decodes the latest denied_access metadata.
   *
   * @return array<string, mixed>
   *   Metadata keys.
   */
  private function lastDenialMetadata(): array {
    $row = $this->container->get('database')
      ->select('audit_chain_log', 'l')
      ->fields('l', ['entity_id', 'metadata'])
      ->condition('l.operation', 'denied_access')
      ->orderBy('l.id', 'DESC')
      ->range(0, 1)
      ->execute()
      ->fetchAssoc();
    $this->assertIsArray($row);
    $meta = $this->container->get('mcp_sentinel.audit_logger')
      ->decodeMetadata((string) $row['metadata']);
    $meta['id'] = (string) $row['entity_id'];
    return $meta;
  }

}
