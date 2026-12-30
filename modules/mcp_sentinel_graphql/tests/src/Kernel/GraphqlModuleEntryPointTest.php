<?php

declare(strict_types=1);

namespace Drupal\Tests\mcp_sentinel_graphql\Kernel;

use Drupal\graphql\Entity\Server;
use Drupal\graphql\Event\OperationEvent;
use Drupal\graphql\Plugin\PersistedQueryPluginInterface;
use Drupal\KernelTests\KernelTestBase;
use Drupal\mcp_sentinel\Entity\McpPolicyProfile;
use Drupal\mcp_sentinel\Exception\McpPrincipalContextDeniedException;
use Drupal\mcp_sentinel\Plugin\tool\Tool\McpGovernedToolBase;
use Drupal\Tests\mcp_sentinel\Traits\McpAuditSchemaTestTrait;
use Drupal\Tests\mcp_sentinel\Traits\McpGovernedEntryPointTestTrait;
use Drupal\Tests\user\Traits\UserCreationTrait;
use Drupal\user\Entity\Role;
use GraphQL\Server\OperationParams;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;

/**
 * Batch and persisted GraphQL go through the real GraphQL executor.
 *
 * These tests prove graphql.operation.before fires once per operation
 * (including executeBatch and a persisted queryId). They skip when the
 * graphql / graphql_compose stack is not present.
 *
 * @group mcp_sentinel
 * @group mcp_sentinel_graphql
 *
 * @runTestsInSeparateProcesses
 */
#[Group('mcp_sentinel')]
#[Group('mcp_sentinel_graphql')]
#[RunTestsInSeparateProcesses]
final class GraphqlModuleEntryPointTest extends KernelTestBase {

  use McpAuditSchemaTestTrait;
  use McpGovernedEntryPointTestTrait;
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
    'typed_data',
    'graphql',
    'graphql_compose',
    'mcp_sentinel_graphql',
  ];

  /**
   * {@inheritdoc}
   */
  protected function setUp(): void {
    if (!class_exists(Server::class)) {
      $this->markTestSkipped('The graphql module is not available.');
    }
    parent::setUp();
    $this->installEntitySchema('user');
    $this->installEntitySchema('node');
    $this->installEntitySchema('graphql_server');
    $this->installAuditChainSchema();
    $this->installSchema('mcp_sentinel', ['mcp_sentinel_content_locks']);
    $this->installConfig(['mcp_sentinel', 'graphql', 'graphql_compose']);
    $this->switchToGovernedUser();
  }

  /**
   * ExecuteBatch fires one OperationEvent per operation.
   */
  public function testBatchedQueriesGateOncePerOperation(): void {
    $server = Server::load('graphql_compose_server');
    $this->assertInstanceOf(Server::class, $server);
    $this->dropStampedPrincipal();
    $before = $this->deniedAccessCount();
    $results = $server->executeBatch([
      OperationParams::create(['query' => '{ __typename }']),
      OperationParams::create(['query' => '{ __typename }']),
    ]);
    $this->assertCount(2, $results);
    foreach ($results as $result) {
      $this->assertNotEmpty($result->errors);
    }
    $this->assertSame($before + 2, $this->deniedAccessCount());
    $this->assertSame(
      McpPrincipalContextDeniedException::MISSING_PRINCIPAL,
      $this->lastDenialMetadata()['reason'],
    );
  }

  /**
   * A persisted queryId still gates once through the GraphQL executor.
   */
  public function testPersistedQueryGatesOnce(): void {
    $server = Server::load('graphql_compose_server');
    $this->assertInstanceOf(Server::class, $server);
    $plugin = $this->createMock(PersistedQueryPluginInterface::class);
    $plugin->method('getQuery')->willReturnCallback(
      static fn (string $id): ?string => $id === 'persisted-typename'
        ? '{ __typename }'
        : NULL,
    );
    $plugin->method('getPluginId')->willReturn('test_persisted');
    $plugin->method('getWeight')->willReturn(0);
    $server->addPersistedQueryInstance($plugin);
    $this->dropStampedPrincipal();
    $before = $this->deniedAccessCount();
    $result = $server->executeOperation(
      OperationParams::create(['queryId' => 'persisted-typename']),
    );
    $this->assertNotEmpty($result->errors);
    $this->assertSame($before + 1, $this->deniedAccessCount());
    $this->assertSame(
      McpPrincipalContextDeniedException::MISSING_PRINCIPAL,
      $this->lastDenialMetadata()['reason'],
    );
  }

  /**
   * No document shape gets past the flag, and the refusal names its rule.
   */
  public function testNoDocumentRunsWithQueriesOff(): void {
    $server = Server::load('graphql_compose_server');
    $this->assertInstanceOf(Server::class, $server);
    $this->setQueries(FALSE);
    $documents = [
      'plain' => ['query' => '{ __typename }'],
      'introspection' => ['query' => '{ __schema { types { name } } }'],
      'fragment' => ['query' => 'query { ...F } fragment F on Query { __typename }'],
      'inline fragment' => ['query' => '{ ... on Query { __typename } }'],
      'selected operation' => [
        'query' => 'query A { __typename } query B { __schema { types { name } } }',
        'operationName' => 'B',
      ],
    ];
    foreach ($documents as $label => $document) {
      $result = $server->executeOperation(OperationParams::create($document));
      $this->assertNotEmpty($result->errors, $label);
      $this->assertEmpty($result->data, $label);
      $this->assertSame('allow_graphql_queries', $this->lastDenialMetadata()['rule'], $label);
    }

    $results = $server->executeBatch([
      OperationParams::create(['query' => '{ __typename }']),
      OperationParams::create(['query' => '{ a: __typename }']),
    ]);
    $this->assertCount(2, $results);
    foreach ($results as $result) {
      $this->assertNotEmpty($result->errors);
      $this->assertEmpty($result->data);
    }
  }

  /**
   * A result cached while queries were on is not served once they are off.
   */
  public function testCachedResultIsRefusedWithQueriesOff(): void {
    $this->config('mcp_sentinel.settings')->set('audit_log_reads', FALSE)->save();
    $server = Server::load('graphql_compose_server');
    $this->assertInstanceOf(Server::class, $server);
    $server->set('caching', TRUE);
    $operation = OperationParams::create(['query' => '{ __typename }']);
    $this->assertSame(['__typename' => 'Query'], $server->executeOperation($operation)->data);

    $hits = 0;
    $this->container->get('event_dispatcher')->addListener(
      OperationEvent::GRAPHQL_OPERATION_CACHE_HIT,
      static function () use (&$hits): void {
        $hits++;
      },
      100,
    );
    $this->setQueries(FALSE);
    $result = $server->executeOperation($operation);

    $this->assertSame(1, $hits, 'The test needs a cached result.');
    $this->assertNotEmpty($result->errors);
    $this->assertEmpty($result->data);
  }

  /**
   * The schema tool returns the SDL only when queries are on.
   */
  public function testSchemaToolFollowsTheFlag(): void {
    $account = $this->container->get('current_user');
    $role = Role::load('mcp_api');
    $this->assertInstanceOf(Role::class, $role);
    $role->grantPermission(McpGovernedToolBase::CONTEXT_PERMISSION)->save();
    $tool = fn (): McpGovernedToolBase => $this->schemaTool();

    $this->assertTrue($tool()->discoveryAccess($account)->isAllowed());
    $this->assertTrue($tool()->access($account));

    $this->setQueries(FALSE);
    $this->assertFalse($tool()->discoveryAccess($account)->isAllowed());
    $before = $this->deniedAccessCount();
    $this->assertFalse($tool()->access($account));
    $this->assertSame($before + 1, $this->deniedAccessCount());
    $this->assertSame('allow_graphql_queries', $this->lastDenialMetadata()['rule']);
  }

  /**
   * Builds the schema tool.
   */
  private function schemaTool(): McpGovernedToolBase {
    $tool = $this->container->get('plugin.manager.tool')->createInstance('mcp_sentinel_graphql_schema');
    $this->assertInstanceOf(McpGovernedToolBase::class, $tool);
    return $tool;
  }

  /**
   * Sets allow_graphql_queries on the default profile.
   */
  private function setQueries(bool $on): void {
    $profile = McpPolicyProfile::load('default');
    $this->assertInstanceOf(McpPolicyProfile::class, $profile);
    $profile->set('allow_graphql_queries', $on)->save();
  }

}
