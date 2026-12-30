<?php

declare(strict_types=1);

namespace Drupal\Tests\mcp_sentinel_graphql\Kernel;

use Drupal\Core\Database\Statement\FetchAs;
use Drupal\Tests\mcp_sentinel\Traits\McpAuditSchemaTestTrait;
use Drupal\Core\Cache\CacheBackendInterface;
use Drupal\Core\Config\ConfigCrudEvent;
use Drupal\graphql\Event\OperationEvent;
use Drupal\graphql\GraphQL\Execution\ResolveContext;
use Drupal\KernelTests\KernelTestBase;
use Drupal\mcp_sentinel\Entity\McpPolicyProfile;
use Drupal\mcp_sentinel_graphql\EventSubscriber\GraphqlGovernanceSubscriber;
use Drupal\Tests\user\Traits\UserCreationTrait;
use Drupal\user\Entity\Role;
use GraphQL\Error\Error;
use GraphQL\Server\OperationParams;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;
use Symfony\Component\HttpFoundation\Request;

/**
 * Kernel tests for GraphqlGovernanceSubscriber::onOperation().
 *
 * Original scope (regression guard):
 *  - onOperation() must never fatal on the removed isMcpRequest().
 *  - onOperation() throws a GraphQL Error when the master switch is off.
 *
 * Also covered:
 *  - Mutation blocked when allow_graphql_mutations = FALSE.
 *  - Query allowed when allow_read = TRUE.
 *  - Query blocked when allow_read = FALSE.
 *  - A blocked mutation still produces an audit row (audit-before-throw).
 *  - Subscriptions require the read gate; unknown types are refused.
 *
 * @coversDefaultClass \Drupal\mcp_sentinel_graphql\EventSubscriber\GraphqlGovernanceSubscriber
 * @group mcp_sentinel
 * @group mcp_sentinel_graphql
 *
 * @runTestsInSeparateProcesses
 */
#[Group('mcp_sentinel')]
#[Group('mcp_sentinel_graphql')]
#[RunTestsInSeparateProcesses]
final class GraphqlGovernanceSubscriberTest extends KernelTestBase {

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
    $this->installAuditChainSchema();
    $this->installSchema('mcp_sentinel', [
      'mcp_sentinel_content_locks',
    ]);
    $this->installConfig(['mcp_sentinel']);
  }

  /**
   * Proves onOperation returns early for a non-governed user without fataling.
   *
   * Regression: if isMcpRequest() were re-added to McpAuditLogger and called
   * from onOperation(), this test would throw an Error (undefined method)
   * rather than returning cleanly.
   *
   * @covers ::onOperation
   */
  public function testNonGovernedUserDoesNotFatal(): void {
    // No governed_roles configured, so the anonymous current user is not
    // governed. McpPolicyResolver::resolve() returns NULL → early return.
    $event = $this->makeEvent('query');

    // The core regression assertion: calling onOperation() must not throw.
    // Any Throwable (including a fatal "call to undefined method") propagates
    // as a PHPUnit error and fails this test. Reaching the assertion below
    // proves no exception was thrown.
    $this->subscriber()->onOperation($event);
    $this->addToAssertionCount(1);
  }

  /**
   * Proves onOperation throws a GraphQL Error when master switch is disabled.
   *
   * Confirms the gating logic still runs for a governed user, i.e. the test
   * is not accidentally vacuous because of an overly broad early return.
   *
   * @covers ::onOperation
   */
  public function testGovernedUserBlockedWhenDisabled(): void {
    // Set up a governed role and a matching profile. This test exercises the
    // role path without an OAuth token, so the local-dev role fallback must be
    // enabled (Phase 2 keys governance on the OAuth agent channel by default).
    $this->config('mcp_sentinel.settings')
      ->set('governed_roles', ['mcp_api'])
      ->set('governed_role_fallback', TRUE)
      ->set('enabled', FALSE)
      ->save();

    if (!Role::load('mcp_api')) {
      Role::create(['id' => 'mcp_api', 'label' => 'MCP API'])->save();
    }

    // The 'default' profile is installed with mcp_sentinel config; load and
    // re-save it to ensure it is enabled and readable.
    $default = McpPolicyProfile::load('default');
    if (!$default) {
      McpPolicyProfile::create([
        'id' => 'default',
        'label' => 'Default',
        'roles' => [],
        'allow_read' => TRUE,
        'allow_write' => FALSE,
      ])->save();
    }

    // Swap in a user that carries the governed role.
    $agent = $this->createUser(
      [],
      NULL,
      FALSE,
      ['roles' => ['mcp_api']]
    );
    $this->container->get('current_user')->setAccount($agent);

    $this->expectException(Error::class);
    $this->expectExceptionMessage('MCP access is denied.');

    $this->subscriber()->onOperation($this->makeEvent('query'));
  }

  /**
   * A governed agent cannot run a GraphQL mutation when write gate is off.
   *
   * The profile has allow_write = FALSE and allow_graphql_mutations = FALSE.
   * onOperation() must throw a GraphQL Error with the mutation-gate message.
   *
   * @covers ::onOperation
   */
  public function testMutationBlockedWhenWriteGateOff(): void {
    $this->setUpGovernedAgent(['allow_write' => FALSE, 'allow_graphql_mutations' => FALSE]);

    $this->expectException(Error::class);
    $this->expectExceptionMessage('MCP access is denied.');

    $this->subscriber()->onOperation($this->makeEvent('mutation'));
  }

  /**
   * A role-fallback agent is not a principal.
   *
   * The operation must be refused and audited before the read gate runs.
   *
   * @covers ::onOperation
   */
  public function testOperationDeniedWithoutPrincipal(): void {
    $this->setUpGovernedAgent(['allow_read' => TRUE]);
    $this->dropStampedPrincipal();
    $before = (int) $this->container->get('database')
      ->select('audit_chain_log', 'l')
      ->condition('l.operation', 'denied_access')
      ->countQuery()
      ->execute()
      ->fetchField();

    try {
      $this->subscriber()->onOperation($this->makeEvent('query'));
      $this->fail('A GraphQL operation was admitted without a principal.');
    }
    catch (Error $exception) {
      $this->assertSame('MCP access is denied.', $exception->getMessage());
      $this->assertStringNotContainsString('[rule:', $exception->getMessage());
      $this->assertStringNotContainsString('missing_principal', $exception->getMessage());
    }

    $after = (int) $this->container->get('database')
      ->select('audit_chain_log', 'l')
      ->condition('l.operation', 'denied_access')
      ->countQuery()
      ->execute()
      ->fetchField();
    $this->assertSame($before + 1, $after);
    $row = $this->container->get('database')
      ->select('audit_chain_log', 'l')
      ->fields('l', ['metadata'])
      ->condition('l.operation', 'denied_access')
      ->orderBy('l.id', 'DESC')
      ->range(0, 1)
      ->execute()
      ->fetchAssoc();
    $this->assertIsArray($row);
    $metadata = $this->container->get('mcp_sentinel.audit_logger')
      ->decodeMetadata((string) $row['metadata']);
    $this->assertSame('graphql', $metadata['tool']);
    $this->assertSame('missing_principal', $metadata['reason']);
    $this->assertStringContainsString('[rule:', (string) ($metadata['explain'] ?? ''));
    $this->assertStringContainsString('missing_principal', (string) ($metadata['explain'] ?? ''));
    $this->assertNotContains('graphql_query', $this->container->get('database')
      ->select('audit_chain_log', 'l')
      ->fields('l', ['operation'])
      ->execute()
      ->fetchCol());
  }

  /**
   * A governed agent can run a GraphQL query when the read gate is on.
   *
   * The profile has allow_read = TRUE. onOperation() must not throw for a
   * 'query' operation type, and no GraphQL Error must propagate.
   *
   * @covers ::onOperation
   */
  public function testQueryAllowedWhenReadGateOn(): void {
    $this->setUpGovernedAgent(['allow_read' => TRUE]);

    // No exception expected — reaching the assertion proves success.
    $this->subscriber()->onOperation($this->makeEvent('query'));
    $this->addToAssertionCount(1);
  }

  /**
   * A governed agent is blocked from running a query when the read gate is off.
   *
   * The profile has allow_read = FALSE. onOperation() must throw a GraphQL
   * Error with the read-access-disabled message.
   *
   * @covers ::onOperation
   */
  public function testQueryBlockedWhenReadGateOff(): void {
    $this->setUpGovernedAgent(['allow_read' => FALSE]);

    $this->expectException(Error::class);
    $this->expectExceptionMessage('MCP access is denied.');

    $this->subscriber()->onOperation($this->makeEvent('query'));
  }

  /**
   * A blocked mutation still produces an audit row (audit-before-throw).
   *
   * The subscriber audits the attempt BEFORE throwing so that blocked
   * operations are still recorded. A 'graphql_mutation' row must appear in
   * audit_chain_log even though the mutation was denied.
   *
   * @covers ::onOperation
   */
  public function testBlockedMutationStillAudited(): void {
    $this->config('mcp_sentinel.settings')
      ->set('audit_enabled', TRUE)
      ->save();
    $this->setUpGovernedAgent(['allow_write' => FALSE, 'allow_graphql_mutations' => FALSE]);

    try {
      $this->subscriber()->onOperation($this->makeEvent('mutation'));
    }
    catch (Error $e) {
      // Expected — we only care about the audit row.
    }

    $rows = $this->container->get('database')
      ->select('audit_chain_log', 'l')
      ->fields('l', ['operation'])
      ->execute()
      ->fetchAll(FetchAs::Associative);

    $operations = array_column($rows, 'operation');
    $this->assertContains(
      'graphql_mutation',
      $operations,
      "A 'graphql_mutation' audit row must be written even for a blocked mutation.",
    );
  }

  /**
   * A subscription is gated as a read when the profile forbids reads.
   *
   * @covers ::onOperation
   */
  public function testSubscriptionRequiresReadGate(): void {
    $this->setUpGovernedAgent(['allow_read' => FALSE, 'allow_write' => FALSE]);

    $this->expectException(Error::class);
    $this->expectExceptionMessage('MCP access is denied.');
    $this->subscriber()->onOperation($this->makeEvent('subscription'));
  }

  /**
   * Governed queries disable the operation cache when read audit is on.
   *
   * Field resolvers write entity_read; a cache hit never re-runs that hook.
   * mergeCacheMaxAge(0) on the resolve context prevents the graphql module
   * from storing the result, so repeat collection reads stay visible to
   * bulk_read (#3616612).
   *
   * @covers ::onOperation
   */
  public function testGovernedQueryDisablesOperationCacheWhenReadAuditOn(): void {
    $this->config('mcp_sentinel.settings')
      ->set('audit_enabled', TRUE)
      ->set('audit_log_reads', TRUE)
      ->save();
    $this->setUpGovernedAgent(['allow_read' => TRUE]);

    $params = OperationParams::create(['query' => '{ __typename }']);
    $context = $this->createMock(ResolveContext::class);
    $context->method('getType')->willReturn('query');
    $context->method('getOperation')->willReturn($params);
    $context->expects($this->atLeastOnce())
      ->method('mergeCacheMaxAge')
      ->with(0)
      ->willReturnSelf();

    $this->subscriber()->onOperation(new OperationEvent($context));
  }

  /**
   * Stamps the GraphQL operation type so field resolvers can skip write echoes.
   *
   * @covers ::onOperation
   */
  public function testOperationTypeStampedOnRequest(): void {
    $this->setUpGovernedAgent([
      'allow_write' => TRUE,
      'allow_graphql_mutations' => TRUE,
    ]);
    $request = Request::create('/graphql', 'POST');
    $stack = $this->container->get('request_stack');
    $master = $stack->getCurrentRequest();
    if ($master !== NULL && $master->hasSession()) {
      $request->setSession($master->getSession());
    }
    $stack->push($request);
    // The audit fixture sealed a principal on an earlier request. Seal
    // it onto this request so the operation gate admits the call.
    $this->stampDefaultPrincipalContext();

    $this->subscriber()->onOperation($this->makeEvent('mutation'));
    $this->assertSame(
      'mutation',
      $request->attributes->get(GraphqlGovernanceSubscriber::OPERATION_TYPE_ATTRIBUTE),
    );
  }

  /**
   * Turning on Log reads evicts cache.graphql.results so the next query misses.
   *
   * The mergeCacheMaxAge(0) call cannot un-cache a document already stored.
   * Enabling audit_log_reads must delete that bin or a warm collection query
   * never re-runs field resolvers and entity_read stays missing (#3616612).
   *
   * @covers ::onSettingsSave
   */
  public function testEnablingReadAuditEvictsGraphqlResultsCache(): void {
    $cache = $this->createMock(CacheBackendInterface::class);
    $cache->expects($this->once())->method('deleteAll');

    $editable = $this->config('mcp_sentinel.settings');
    $editable->set('audit_enabled', TRUE)->set('audit_log_reads', TRUE);

    $this->subscriber($cache)->onSettingsSave(new ConfigCrudEvent($editable));
  }

  /**
   * An unchanged or disabled read-audit save must not wipe GraphQL results.
   *
   * @covers ::onSettingsSave
   */
  public function testReadAuditSaveWithoutEnableDoesNotEvictGraphqlResults(): void {
    $this->config('mcp_sentinel.settings')
      ->set('audit_enabled', TRUE)
      ->set('audit_log_reads', TRUE)
      ->save();

    $cache = $this->createMock(CacheBackendInterface::class);
    $cache->expects($this->never())->method('deleteAll');

    $alreadyOn = $this->config('mcp_sentinel.settings');
    $alreadyOn->set('audit_retention_days', 30);
    $this->subscriber($cache)->onSettingsSave(new ConfigCrudEvent($alreadyOn));

    $turningOff = $this->config('mcp_sentinel.settings');
    $turningOff->set('audit_log_reads', FALSE);
    $this->subscriber($cache)->onSettingsSave(new ConfigCrudEvent($turningOff));
  }

  /**
   * Emergency deny refuses a GraphQL query that the profile would allow.
   *
   * @covers ::onOperation
   */
  public function testQueryRefusedUnderEmergencyDeny(): void {
    $this->setUpGovernedAgent(['allow_read' => TRUE]);
    $this->container->get('mcp_sentinel.policy_bundle_registry')->emergencyDeny();

    $this->expectException(Error::class);
    $this->expectExceptionMessage('MCP access is denied.');

    $this->subscriber()->onOperation($this->makeEvent('query'));
  }

  /**
   * With GraphQL queries off, no operation type runs, mutations included.
   *
   * Write and mutations stay on: a mutation returns a selection set, so it
   * must not be a way to read when queries are refused.
   *
   * @covers ::onOperation
   */
  public function testEveryOperationRefusedWhenQueriesOff(): void {
    $this->setUpGovernedAgent(['allow_graphql_queries' => FALSE]);
    foreach (['query', 'subscription', 'mutation'] as $type) {
      try {
        $this->subscriber()->onOperation($this->makeEvent($type));
        $this->fail("A GraphQL $type ran with allow_graphql_queries off.");
      }
      catch (Error $exception) {
        $this->assertSame('MCP access is denied.', $exception->getMessage(), $type);
      }
    }
  }

  /**
   * A stored profile that lacks the key is refused.
   *
   * @covers ::onOperation
   */
  public function testQueryRefusedWhenKeyIsAbsent(): void {
    $this->setUpGovernedAgent();
    $this->config('mcp_sentinel.mcp_policy_profile.w1t2_profile')
      ->clear('allow_graphql_queries')
      ->save();
    $this->container->get('entity_type.manager')->getStorage('mcp_policy_profile')->resetCache();

    $this->expectException(Error::class);
    $this->subscriber()->onOperation($this->makeEvent('query'));
  }

  /**
   * GraphQL queries on does not open reads on its own.
   *
   * @covers ::onOperation
   */
  public function testQueriesFlagDoesNotReplaceReadGate(): void {
    $this->setUpGovernedAgent(['allow_read' => FALSE, 'allow_graphql_queries' => TRUE]);

    $this->expectException(Error::class);
    $this->subscriber()->onOperation($this->makeEvent('query'));
  }

  /**
   * Returns a fresh GraphqlGovernanceSubscriber from real container services.
   *
   * @param \Drupal\Core\Cache\CacheBackendInterface|null $graphqlResultsCache
   *   Optional GraphQL results cache (tests that assert eviction).
   */
  private function subscriber(
    ?CacheBackendInterface $graphqlResultsCache = NULL,
  ): GraphqlGovernanceSubscriber {
    return new GraphqlGovernanceSubscriber(
      $this->container->get('mcp_sentinel.audit_logger'),
      $this->container->get('config.factory'),
      $this->container->get('mcp_sentinel.governance_readiness'),
      $this->container->get('current_user'),
      $this->container->get('mcp_sentinel.access_checker'),
      $graphqlResultsCache,
      $this->container->get('request_stack'),
      $this->container->get('mcp_sentinel.principal_context_dispatcher'),
      $this->container->get('mcp_sentinel.deny_explainer'),
    );
  }

  /**
   * Builds a minimal OperationEvent wrapping a mocked ResolveContext.
   *
   * Only getType(), getOperation(), and mergeCacheMaxAge() are exercised by
   * onOperation(), so a partial mock is sufficient and avoids the heavy
   * graphql Server entity setup that a full ResolveContext would require.
   *
   * @param string $type
   *   The operation type ('query', 'mutation', etc.).
   */
  private function makeEvent(string $type): OperationEvent {
    $params = OperationParams::create(['query' => '{ __typename }']);

    $context = $this->createMock(ResolveContext::class);
    $context->method('getType')->willReturn($type);
    $context->method('getOperation')->willReturn($params);
    $context->method('mergeCacheMaxAge')->willReturnSelf();

    return new OperationEvent($context);
  }

  /**
   * Sets up a governed agent as the current user with a policy profile.
   *
   * Enables governed_role_fallback and creates the mcp_api role, a matching
   * profile, and sets a governed user as the current user. The master switch
   * is kept ON (enabled = TRUE) so gating tests exercise the gate logic rather
   * than the master-off path.
   *
   * @param array<string, mixed> $profileOverrides
   *   Profile field values to override. Supported keys: allow_read,
   *   allow_write, allow_graphql_queries, allow_graphql_mutations. All default
   *   to TRUE/FALSE as appropriate for the profile to resolve correctly.
   */
  private function setUpGovernedAgent(array $profileOverrides = []): void {
    $this->config('mcp_sentinel.settings')
      ->set('governed_roles', ['mcp_api'])
      ->set('governed_role_fallback', TRUE)
      ->set('enabled', TRUE)
      ->save();

    if (!Role::load('mcp_api')) {
      Role::create(['id' => 'mcp_api', 'label' => 'MCP API'])->save();
    }

    $defaults = [
      'id' => 'w1t2_profile',
      'label' => 'W1-T2 profile',
      'roles' => ['mcp_api'],
      'weight' => 10,
      'allow_read' => TRUE,
      'allow_write' => TRUE,
      'allow_graphql_queries' => TRUE,
      'allow_graphql_mutations' => TRUE,
    ];

    McpPolicyProfile::create(array_merge($defaults, $profileOverrides))->save();

    $agent = $this->createUser([], NULL, FALSE, ['roles' => ['mcp_api']]);
    $this->container->get('current_user')->setAccount($agent);
  }

}
