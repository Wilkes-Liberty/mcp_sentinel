<?php

declare(strict_types=1);

namespace Drupal\Tests\mcp_sentinel\Kernel;

use Drupal\Component\Plugin\Exception\PluginNotFoundException;
use Drupal\Core\Access\AccessResult;
use Drupal\Core\Access\AccessResultReasonInterface;
use Drupal\KernelTests\KernelTestBase;
use Drupal\mcp_sentinel\Entity\McpPolicyProfile;
use Drupal\mcp_sentinel\Plugin\tool\Tool\McpGovernedToolBase;
use Drupal\mcp_sentinel\Service\McpAuditLogger;
use Drupal\mcp_sentinel\Service\McpDenyExplainer;
use Drupal\mcp_sentinel\Service\McpOauthContext;
use Drupal\mcp_sentinel\Service\McpSealedTokenManager;
use Drupal\mcp_sentinel\Value\McpPrincipalContext;
use Drupal\mcp_sentinel_downstream_test\Plugin\tool\Tool\PrincipalContextProbeTool;
use Drupal\Tests\mcp_sentinel\Traits\McpAuditSchemaTestTrait;
use Drupal\Tests\user\Traits\UserCreationTrait;
use Drupal\user\Entity\Role;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;
use Symfony\Component\HttpFoundation\Request;

/**
 * Paladin-governed tools admit policy-permitted calls (DEV-966).
 *
 * Kernel tool tests historically turned on governed_role_fallback so
 * evaluate() skipped contractStatus(). Hosted MCP (DEV-1388) uses
 * Paladin with fallback off. This class stamps Paladin on the main
 * request and keeps fallback off so the over-deny cannot hide.
 *
 * @group mcp_sentinel
 *
 * @runTestsInSeparateProcesses
 */
#[Group('mcp_sentinel')]
#[RunTestsInSeparateProcesses]
final class McpGovernedPaladinAdmissionTest extends KernelTestBase {

  use McpAuditSchemaTestTrait;
  use UserCreationTrait;

  /**
   * Paladin issuer used by the fixtures.
   */
  private const ISS = 'https://idp.example/realms/agents';

  /**
   * Designated agent client id (azp).
   */
  private const CLIENT = 'agent-client';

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
    'mcp_sentinel_downstream_test',
  ];

  /**
   * {@inheritdoc}
   */
  protected function setUp(): void {
    parent::setUp();
    $this->installAuditChainSchema();
    $this->installEntitySchema('user');
    $this->installConfig(['system', 'user', 'mcp_sentinel']);

    $role = Role::load('mcp_api') ?? Role::create([
      'id' => 'mcp_api',
      'label' => 'MCP API',
    ]);
    $role->grantPermission(McpGovernedToolBase::CONTEXT_PERMISSION)->save();

    $this->config('mcp_sentinel.settings')
      ->set('enabled', TRUE)
      ->set('governed_role_fallback', FALSE)
      ->set('governed_roles', ['mcp_api'])
      ->set('agent_oauth_clients', [self::CLIENT])
      ->set('audit_enabled', TRUE)
      ->set('audit_log_reads', TRUE)
      ->save();
    $profile = McpPolicyProfile::load('default');
    if ($profile instanceof McpPolicyProfile) {
      $profile->set('allow_config_read', TRUE);
      $profile->save();
    }
    $this->setUpCurrentUser(['roles' => ['mcp_api']]);
  }

  /**
   * A designated Paladin token with mcp_read is admitted and audited.
   *
   * Restoring evaluate()'s contractStatus() call fails this test:
   * mcp_sentinel_server / mcp_server_oauth are not enabled here.
   */
  public function testPolicyPermittedPaladinCallSucceeds(): void {
    $this->stampPaladinOnMainRequest($this->paladinClaims());
    $account = $this->container->get('current_user');
    $tool = $this->probeTool();
    $access = $tool->access($account, TRUE);
    $this->assertInstanceOf(AccessResult::class, $access);
    $this->assertTrue(
      $access->isAllowed(),
      'A policy-permitted Paladin tool call must be allowed when the MCP server stack is not installed.',
    );
    $tool->execute();
    $this->assertTrue($tool->getResultStatus(), (string) $tool->getResultMessage());
    $this->assertSame(1, $this->operationCount('tool_read'));
    $this->assertSame(0, $this->deniedAccessCount());
  }

  /**
   * Write scope does not satisfy a mcp_read tool.
   *
   * Dropping the exact-scope check fails this test.
   */
  public function testInsufficientScopeIsDenied(): void {
    $claims = $this->paladinClaims();
    $claims['scope'] = 'mcp_write';
    $this->stampPaladinOnMainRequest($claims);
    $access = $this->probeTool()->access(
      $this->container->get('current_user'),
      TRUE,
    );
    $this->assertInstanceOf(AccessResult::class, $access);
    $this->assertTrue($access->isForbidden());
    $this->assertInstanceOf(AccessResultReasonInterface::class, $access);
    $this->assertSame(McpDenyExplainer::CALLER_MESSAGE, $access->getReason());
    $this->assertGreaterThanOrEqual(1, $this->deniedAccessCount());
  }

  /**
   * A Paladin token whose azp is not designated is refused.
   *
   * Dropping the designated-client check fails this test.
   */
  public function testWrongConsumerIsDenied(): void {
    $claims = $this->paladinClaims();
    $claims['azp'] = 'other-client';
    $this->stampPaladinOnMainRequest($claims);
    $access = $this->probeTool()->access(
      $this->container->get('current_user'),
      TRUE,
    );
    $this->assertInstanceOf(AccessResult::class, $access);
    $this->assertTrue($access->isForbidden());
    $this->assertGreaterThanOrEqual(1, $this->deniedAccessCount());
  }

  /**
   * A sealed-token issuer is refused on the Paladin tool path.
   *
   * Dropping the Paladin-only evaluate() check, or the non-IdP issuer
   * check on execute, fails this test.
   */
  public function testWrongAudienceSealedTokenIsDenied(): void {
    $this->assertFalse(
      $this->container->get('module_handler')->moduleExists('mcp_server_oauth'),
    );
    $this->stampSealedOnMainRequest();
    $tool = $this->probeTool();
    $access = $tool->access($this->container->get('current_user'), TRUE);
    $this->assertInstanceOf(AccessResult::class, $access);
    $this->assertTrue($access->isForbidden());
    $this->assertGreaterThanOrEqual(1, $this->deniedAccessCount());
    $tool->execute();
    $this->assertFalse($tool->getResultStatus());
    $this->assertSame(
      McpDenyExplainer::CALLER_MESSAGE,
      (string) $tool->getResultMessage(),
    );
    $this->assertSame(0, $this->operationCount('tool_read'));
    $this->assertGreaterThanOrEqual(1, $this->deniedAccessCount());
  }

  /**
   * A failed success-path audit write turns the allow into a deny.
   *
   * Swallowing the log() exception and returning success fails this test.
   */
  public function testFailedAuditWriteDeniesTheCall(): void {
    $this->stampPaladinOnMainRequest($this->paladinClaims());
    $logger = $this->createMock(McpAuditLogger::class);
    $logger->method('log')->willThrowException(
      new \RuntimeException('audit chain down'),
    );
    $logger->method('logAlways')->willThrowException(
      new \RuntimeException('audit chain down'),
    );
    $this->container->set('mcp_sentinel.audit_logger', $logger);
    $tool = $this->probeTool();
    $access = $tool->access($this->container->get('current_user'), TRUE);
    $this->assertInstanceOf(AccessResult::class, $access);
    $this->assertTrue($access->isAllowed());
    $tool->execute();
    $this->assertFalse($tool->getResultStatus());
    $this->assertSame(
      McpDenyExplainer::CALLER_MESSAGE,
      (string) $tool->getResultMessage(),
    );
    $this->assertSame(0, $this->operationCount('tool_read'));
    $this->assertGreaterThanOrEqual(1, $this->deniedAccessCount());
  }

  /**
   * An unknown tool name is not a plugin and cannot be admitted.
   *
   * Registering a catch-all or stub for unknown ids fails this test.
   */
  public function testUnknownToolNameCannotBeAdmitted(): void {
    $this->stampPaladinOnMainRequest($this->paladinClaims());
    $manager = $this->container->get('plugin.manager.tool');
    $this->assertFalse($manager->hasDefinition('mcp_sentinel_not_a_tool'));
    $this->assertFalse($manager->hasDefinition('rm'));
    $this->expectException(PluginNotFoundException::class);
    $manager->createInstance('mcp_sentinel_not_a_tool');
  }

  /**
   * Role fallback cannot grant a scope the Paladin token does not have.
   *
   * Taking the fallback path while Paladin claims are present fails
   * this test.
   */
  public function testFallbackOnDoesNotGrantMissingPaladinScope(): void {
    $this->config('mcp_sentinel.settings')
      ->set('governed_role_fallback', TRUE)
      ->save();
    $claims = $this->paladinClaims();
    $claims['scope'] = 'mcp_write';
    $this->stampPaladinOnMainRequest($claims);
    $access = $this->probeTool()->access(
      $this->container->get('current_user'),
      TRUE,
    );
    $this->assertInstanceOf(AccessResult::class, $access);
    $this->assertTrue($access->isForbidden());
    $this->assertGreaterThanOrEqual(1, $this->deniedAccessCount());
    $this->assertSame(0, $this->operationCount('tool_read'));
  }

  /**
   * Cookie sessions stay denied when mcp_server_oauth is missing.
   *
   * Admitting a non-Paladin principal on the Paladin tool path fails
   * this test.
   */
  public function testCookiePrincipalIsDeniedWhenOauthProviderMissing(): void {
    $this->assertFalse(
      $this->container->get('module_handler')->moduleExists('mcp_server_oauth'),
    );
    $this->stampCookieOnMainRequest();
    $access = $this->probeTool()->access(
      $this->container->get('current_user'),
      TRUE,
    );
    $this->assertInstanceOf(AccessResult::class, $access);
    $this->assertTrue($access->isForbidden());
    $this->assertGreaterThanOrEqual(1, $this->deniedAccessCount());
    $this->assertSame(0, $this->operationCount('tool_read'));
  }

  /**
   * Verified Paladin claims for a designated mcp_read token.
   *
   * @return array<string, mixed>
   *   Claim set.
   */
  private function paladinClaims(): array {
    return [
      'iss' => self::ISS,
      'sub' => 'human-1',
      'azp' => self::CLIENT,
      'tenant' => 'tenant-a',
      'scope' => 'mcp_read',
    ];
  }

  /**
   * Replaces the request stack with one Paladin main request.
   *
   * Paladin claims must sit on the main request. A pushed child
   * request would hide them and force the role-fallback escape.
   *
   * @param array<string, mixed> $claims
   *   Validated Paladin claims.
   */
  private function stampPaladinOnMainRequest(array $claims): void {
    $this->principalContextHolder()->resetForTest();
    $stack = $this->container->get('request_stack');
    $session = $stack->getMainRequest()?->hasSession()
      ? $stack->getMainRequest()->getSession()
      : NULL;
    while ($stack->getCurrentRequest() !== NULL) {
      $stack->pop();
    }
    $request = Request::create('/mcp', 'POST');
    if ($session !== NULL) {
      $request->setSession($session);
    }
    $request->attributes->set(McpPrincipalContext::CLAIMS_ATTRIBUTE, $claims);
    $request->attributes->set(McpPrincipalContext::NETWORK_ATTRIBUTE, TRUE);
    $stack->push($request);
  }

  /**
   * Replaces the request stack with a sealed-token main request.
   */
  private function stampSealedOnMainRequest(): void {
    $this->principalContextHolder()->resetForTest();
    $stack = $this->container->get('request_stack');
    $session = $stack->getMainRequest()?->hasSession()
      ? $stack->getMainRequest()->getSession()
      : NULL;
    while ($stack->getCurrentRequest() !== NULL) {
      $stack->pop();
    }
    $request = Request::create('/mcp', 'POST');
    if ($session !== NULL) {
      $request->setSession($session);
    }
    $request->attributes->set(McpOauthContext::SEALED_ATTRIBUTE, [
      'iss' => McpSealedTokenManager::ISSUER,
      'sub' => 'c2b8c8d6-0000-4000-8000-000000000001',
      'client_id' => self::CLIENT,
      'azp' => self::CLIENT,
      'scopes' => ['mcp_read'],
      'tenant' => 'tenant-a',
    ]);
    $request->attributes->set(McpPrincipalContext::NETWORK_ATTRIBUTE, TRUE);
    $stack->push($request);
  }

  /**
   * Replaces the request stack with a cookie-session main request.
   */
  private function stampCookieOnMainRequest(): void {
    $this->principalContextHolder()->resetForTest();
    $stack = $this->container->get('request_stack');
    $session = $stack->getMainRequest()?->hasSession()
      ? $stack->getMainRequest()->getSession()
      : NULL;
    while ($stack->getCurrentRequest() !== NULL) {
      $stack->pop();
    }
    $request = Request::create('/mcp', 'POST');
    if ($session !== NULL) {
      $request->setSession($session);
    }
    $stack->push($request);
  }

  /**
   * Instantiates the probe tool with a note input.
   */
  private function probeTool(): PrincipalContextProbeTool {
    $tool = $this->container->get('plugin.manager.tool')
      ->createInstance('mcp_sentinel_principal_context_probe');
    $this->assertInstanceOf(PrincipalContextProbeTool::class, $tool);
    $tool->setInputValue('note', 'ok');
    return $tool;
  }

  /**
   * Counts rows for one audit operation.
   */
  private function operationCount(string $operation): int {
    return (int) $this->container->get('database')
      ->select('audit_chain_log', 'l')
      ->condition('l.operation', $operation)
      ->countQuery()
      ->execute()
      ->fetchField();
  }

  /**
   * Counts denied_access rows written during this test.
   */
  private function deniedAccessCount(): int {
    return $this->operationCount('denied_access');
  }

}
