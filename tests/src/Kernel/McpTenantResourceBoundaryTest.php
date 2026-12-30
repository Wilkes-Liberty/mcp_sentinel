<?php

declare(strict_types=1);

namespace Drupal\Tests\mcp_sentinel\Kernel;

use Drupal\Core\Access\AccessException;
use Drupal\Core\Access\AccessResult;
use Drupal\Core\Access\AccessResultInterface;
use Drupal\Core\Access\AccessResultReasonInterface;
use Drupal\Core\CronInterface;
use Drupal\Core\Entity\EntityStorageException;
use Drupal\Core\Session\AccountInterface;
use Drupal\field\Entity\FieldConfig;
use Drupal\field\Entity\FieldStorageConfig;
use Drupal\KernelTests\KernelTestBase;
use Drupal\mcp_sentinel\Service\McpCron;
use Drupal\mcp_sentinel\Service\McpDenyExplainer;
use Drupal\mcp_sentinel\Service\McpTenantResourceBoundary;
use Drupal\mcp_sentinel\Value\McpPrincipalContext;
use Drupal\node\Entity\Node;
use Drupal\node\Entity\NodeType;
use Drupal\Tests\mcp_sentinel\Traits\McpAuditSchemaTestTrait;
use Drupal\Tests\user\Traits\UserCreationTrait;
use Drupal\user\Entity\User;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpKernel\Event\RequestEvent;
use Symfony\Component\HttpKernel\HttpKernelInterface;

/**
 * Tenant ownership at the governed resource boundary (DEV-839).
 *
 * A content entity created under one sealed network tenant is readable
 * and writable only by that tenant. Another tenant is refused with no
 * stored change. An entity with no ownership row keeps its existing
 * access. The user entity is not owned this way.
 *
 * @group mcp_sentinel
 *
 * @runTestsInSeparateProcesses
 */
#[Group('mcp_sentinel')]
#[RunTestsInSeparateProcesses]
final class McpTenantResourceBoundaryTest extends KernelTestBase {

  use McpAuditSchemaTestTrait;
  use UserCreationTrait;

  /**
   * Synthetic tenant A. Not a live tenant identifier.
   */
  private const TENANT_A = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1';

  /**
   * Synthetic tenant B. Not a live tenant identifier.
   */
  private const TENANT_B = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa2';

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
    $this->installEntitySchema('node');
    $this->installSchema('node', ['node_access']);
    $this->installSchema('mcp_sentinel', [
      'mcp_sentinel_tenant_resource',
      'mcp_sentinel_kill_block',
    ]);
    $this->installConfig([
      'field',
      'filter',
      'system',
      'node',
      'user',
      'mcp_sentinel',
    ]);
    NodeType::create(['type' => 'page', 'name' => 'Page'])->save();
  }

  /**
   * Another tenant cannot read or change an owned fixture.
   */
  public function testOtherTenantCannotReadOrChangeOwnedFixture(): void {
    // User 1 is granted every permission, including bypass node access.
    // The node handler returns before hook_entity_access() runs.
    $this->createUser();
    $editor = $this->createUser([
      'access content',
      'edit any page content',
      'delete any page content',
    ]);
    $this->assertNotSame('1', (string) $editor->id());
    $this->assertFalse($editor->hasPermission('bypass node access'));

    $this->sealTenant(self::TENANT_A, 'subject-a');
    $node = Node::create([
      'type' => 'page',
      'title' => 'fixture-a',
      'status' => 1,
    ]);
    $node->save();
    $id = (int) $node->id();
    $this->assertSame(self::TENANT_A, $this->ownerOf($node));

    $own_view = $this->nodeAccess($node, 'view', $editor);
    $this->assertFalse(
      $own_view->isForbidden(),
      'The owning tenant can view the fixture.',
    );

    $this->sealTenant(self::TENANT_B, 'subject-b');
    $view = $this->nodeAccess($node, 'view', $editor);
    $this->assertTrue(
      $view->isForbidden(),
      'Another tenant cannot view an owned fixture.',
    );
    $this->assertSame(McpDenyExplainer::CALLER_MESSAGE, $this->reason($view));
    $this->assertSame(0, $view->getCacheMaxAge());
    $update = $this->nodeAccess($node, 'update', $editor);
    $this->assertTrue(
      $update->isForbidden(),
      'Another tenant cannot update an owned fixture.',
    );
    $this->assertSame(McpDenyExplainer::CALLER_MESSAGE, $this->reason($update));

    $node->setTitle('taken');
    $this->assertStorageRefused(static fn () => $node->save());
    $storage = $this->container->get('entity_type.manager')->getStorage('node');
    $storage->resetCache([$id]);
    $stored = $storage->load($id);
    $this->assertInstanceOf(Node::class, $stored);
    $this->assertSame('fixture-a', $stored->label());

    $this->assertStorageRefused(static fn () => $stored->delete());
    $storage->resetCache([$id]);
    $this->assertInstanceOf(Node::class, $storage->load($id));

    $this->sealTenant(self::TENANT_A, 'subject-a');
    $owned = $storage->load($id);
    $owned->setTitle('fixture-a-kept');
    $owned->save();
    $storage->resetCache([$id]);
    $kept = $storage->load($id);
    $this->assertSame('fixture-a-kept', $kept->label());

    $this->principalContextHolder()->resetForTest();
    $this->container->get('entity_type.manager')
      ->getAccessControlHandler('node')
      ->resetCache();
    $open = $this->nodeAccess($kept, 'view', $editor);
    $this->assertFalse($open->isForbidden(), 'An unsealed request is not tenant-denied.');

    $shared = Node::create([
      'type' => 'page',
      'title' => 'unowned',
      'status' => 1,
    ]);
    $shared->save();
    $this->sealTenant(self::TENANT_B, 'subject-b');
    $shared_view = $this->nodeAccess($shared, 'view', $editor);
    $this->assertFalse(
      $shared_view->isForbidden(),
      'A fixture with no owner row keeps its existing access.',
    );

    $person = User::create([
      'name' => 'not-owned',
      'mail' => 'not-owned@example.com',
      'status' => 1,
    ]);
    $person->save();
    $user_view = $this->container->get('entity_type.manager')
      ->getAccessControlHandler('user')
      ->access($person, 'view', $editor, TRUE);
    $this->assertNotSame('tenant_mismatch', $this->reason($user_view));
  }

  /**
   * A tenant longer than the stored column cannot create a fixture.
   */
  public function testOversizedTenantCannotCreateFixture(): void {
    $this->sealTenant(str_repeat('b', 129), 'subject-long');
    $node = Node::create([
      'type' => 'page',
      'title' => 'too-long',
      'status' => 1,
    ]);
    $this->assertStorageRefused(static fn () => $node->save());
    $count = (int) $this->container->get('entity_type.manager')
      ->getStorage('node')
      ->getQuery()
      ->accessCheck(FALSE)
      ->count()
      ->execute();
    $this->assertSame(0, $count);
    $this->assertNull($this->ownerOf($node));
  }

  /**
   * Stored tenant for a node, or NULL when it has no owner row.
   */
  private function ownerOf(Node $node): ?string {
    $statement = $this->container->get('database')
      ->select(McpTenantResourceBoundary::TABLE, 'ownership')
      ->fields('ownership', ['tenant'])
      ->condition('entity_type', 'node')
      ->condition('uuid', (string) $node->uuid())
      ->execute();
    $value = $statement ? $statement->fetchField() : FALSE;
    return is_string($value) && $value !== '' ? $value : NULL;
  }

  /**
   * The write was rolled back with a tenant mismatch.
   *
   * Entity storage wraps the access exception and rolls the transaction
   * back. The caller checks that the fixture row is unchanged.
   */
  private function assertStorageRefused(callable $operation): void {
    try {
      $operation();
      $this->fail('The write must be refused before commit.');
    }
    catch (EntityStorageException $exception) {
      $this->assertSame('tenant_mismatch', $exception->getMessage());
      $this->assertInstanceOf(AccessException::class, $exception->getPrevious());
    }
  }

  /**
   * An access-checked entity query counts only what the tenant can read.
   *
   * Failure modes: an OR query keeps a row because another condition holds, a
   * revision query has no UUID column, a count runs without the rule, a query
   * without access check loses rows, a tenant that differs only in case or
   * looks like a pattern matches, and a tenant that is too long matches.
   */
  public function testEntityQueryLeavesOutOtherTenant(): void {
    $this->createUser();
    $this->setCurrentUser($this->createUser(['access content']));
    $create = static function (string $title): string {
      $node = Node::create(['type' => 'page', 'title' => $title, 'status' => 1]);
      $node->save();
      $node->setNewRevision();
      $node->save();
      return $node->id();
    };
    $shared = $create('shared');
    $ids = [];
    foreach (['ac_me', 'AC_ME', '%', 'a\\b', 'other'] as $tenant) {
      $this->sealTenant($tenant, 'subject');
      $ids[$tenant] = $create('owned');
    }
    $storage = $this->container->get('entity_type.manager')->getStorage('node');
    $query = static fn (string $conjunction = 'AND', bool $check = TRUE) => $storage
      ->getQuery($conjunction)->accessCheck($check)->sort('nid');

    foreach ($ids as $tenant => $id) {
      $this->sealTenant($tenant, 'subject');
      $expected = [$shared, $id];
      $this->assertSame($expected, array_values($query()->execute()), $tenant);
      $this->assertSame(2, $query()->count()->execute(), $tenant);
      $this->assertSame([$id], array_values($query()->condition('title', 'owned')->execute()), $tenant);
      $either = $query('OR')->condition('title', 'owned')->condition('title', 'shared');
      $this->assertSame($expected, array_values($either->execute()), $tenant);
      $this->assertSame([$shared, $shared, $id, $id], array_values($query()->allRevisions()->execute()), $tenant);
      $this->assertSame($expected, array_values($query()->latestRevision()->execute()), $tenant);
      $totals = $storage->getAggregateQuery()->accessCheck(TRUE)
        ->groupBy('title')->aggregate('nid', 'COUNT')->sort('title')->execute();
      $this->assertEquals([['owned', 1], ['shared', 1]], array_map(
        static fn (array $row): array => [$row['title'], $row['nid_count']],
        $totals,
      ), $tenant);
      $this->assertCount(6, $query('AND', FALSE)->execute(), $tenant);
    }

    $this->sealTenant(str_repeat('a', 129), 'subject');
    $this->assertSame([], $query()->execute());

    $this->principalContextHolder()->resetForTest();
    $this->assertCount(6, $query()->execute());
  }

  /**
   * Cron and deferred work do not carry the tenant, and the request keeps it.
   *
   * Failure modes: cron started by a request creates content for its tenant,
   * and the scope of deferred work hides the principal of the next request.
   */
  public function testCronAndDeferredWorkCarryNoTenant(): void {
    $this->sealTenant('acme', 'subject');
    $created = NULL;
    $inner = $this->createMock(CronInterface::class);
    $inner->method('run')->willReturnCallback(static function () use (&$created): bool {
      $created = Node::create(['type' => 'page', 'title' => 'by cron']);
      return (bool) $created->save();
    });
    $cron = new McpCron($inner, $this->container->get('mcp_sentinel.principal_context_job'));
    $this->assertTrue($cron->run());
    $this->assertInstanceOf(Node::class, $created);
    $this->assertNull($this->ownerOf($created));
    $this->assertInstanceOf(McpCron::class, $this->container->get('cron'));

    $boundary = $this->container->get('mcp_sentinel.tenant_resource_boundary');
    $this->assertTrue($boundary->applies());
    $subscriber = $this->container->get('mcp_sentinel.terminate_scope_subscriber');
    $subscriber->onTerminate();
    $this->assertFalse($boundary->applies());
    $subscriber->onRequest(new RequestEvent(
      $this->container->get('http_kernel'),
      Request::create('/'),
      HttpKernelInterface::MAIN_REQUEST,
    ));
    $this->assertTrue($boundary->applies());
  }

  /**
   * A path over two references stops at a node of another tenant.
   *
   * Failure mode: only the first or the last node of the path is checked.
   */
  public function testEntityQueryPathOverTwoReferences(): void {
    $this->createUser();
    $this->setCurrentUser($this->createUser(['access content']));
    FieldStorageConfig::create([
      'field_name' => 'field_next',
      'entity_type' => 'node',
      'type' => 'entity_reference',
      'settings' => ['target_type' => 'node'],
    ])->save();
    FieldConfig::create(['field_name' => 'field_next', 'entity_type' => 'node', 'bundle' => 'page'])->save();
    $create = function (string $title, ?string $tenant, ?string $next = NULL): string {
      $this->principalContextHolder()->resetForTest();
      if ($tenant !== NULL) {
        $this->sealTenant($tenant, 'subject');
      }
      $node = Node::create(['type' => 'page', 'title' => $title, 'status' => 1, 'field_next' => $next]);
      $node->save();
      return $node->id();
    };
    $starts = [];
    foreach (['shared' => NULL, 'own' => 'acme', 'other' => 'other'] as $middle => $middle_tenant) {
      foreach (['shared' => NULL, 'own' => 'acme', 'other' => 'other'] as $end => $end_tenant) {
        $starts["$middle, $end"] = $create('start', NULL, $create('middle', $middle_tenant, $create('end', $end_tenant)));
      }
    }
    $this->sealTenant('acme', 'subject');
    $found = $this->container->get('entity_type.manager')->getStorage('node')->getQuery()
      ->accessCheck(TRUE)
      ->condition('title', 'start')
      ->condition('field_next.entity:node.field_next.entity:node.title', 'end')
      ->execute();
    $this->assertSame(
      ['shared, shared', 'shared, own', 'own, shared', 'own, own'],
      array_keys(array_intersect($starts, $found)),
    );
  }

  /**
   * Seals a synthetic network principal on the current request.
   */
  private function sealTenant(string $tenant, string $subject): void {
    $request = Request::create('/mcp', 'POST');
    $request->attributes->set(McpPrincipalContext::CLAIMS_ATTRIBUTE, [
      'iss' => 'https://issuer.example/realms/disposable',
      'sub' => $subject,
      'azp' => 'drupal-mcp',
      'tenant' => $tenant,
      'scope' => 'mcp_read mcp_write',
    ]);
    $request->attributes->set(McpPrincipalContext::NETWORK_ATTRIBUTE, TRUE);
    $holder = $this->principalContextHolder();
    $holder->resetForTest();
    $stack = $this->container->get('request_stack');
    $current = $stack->getCurrentRequest();
    if ($current !== NULL && $current->hasSession()) {
      $request->setSession($current->getSession());
    }
    $stack->push($request);
    $this->container->get('entity_type.manager')
      ->getAccessControlHandler('node')
      ->resetCache();
    $context = $this->container->get('mcp_sentinel.principal_context_factory')
      ->fromRequest($request);
    $holder->seal($context, $request);
  }

  /**
   * Denial reason, or an empty string when the result has none.
   */
  private function reason(AccessResultInterface $result): string {
    return $result instanceof AccessResultReasonInterface ? $result->getReason() : '';
  }

  /**
   * Node access for one operation.
   */
  private function nodeAccess(
    Node $node,
    string $operation,
    AccountInterface $account,
  ): AccessResult {
    $result = $this->container->get('entity_type.manager')
      ->getAccessControlHandler('node')
      ->access($node, $operation, $account, TRUE);
    $this->assertInstanceOf(AccessResult::class, $result);
    return $result;
  }

}
