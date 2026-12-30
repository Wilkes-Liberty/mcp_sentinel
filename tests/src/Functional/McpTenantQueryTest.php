<?php

declare(strict_types=1);

namespace Drupal\Tests\mcp_sentinel\Functional;

use Drupal\field\Entity\FieldConfig;
use Drupal\field\Entity\FieldStorageConfig;
use Drupal\mcp_sentinel\Entity\McpPolicyProfile;
use Drupal\mcp_sentinel\Service\McpTenantResourceBoundary;
use Drupal\mcp_sentinel_tenant_test\EventSubscriber\TestClaimsSubscriber;
use Drupal\node\NodeInterface;
use Drupal\Tests\BrowserTestBase;
use Drupal\Tests\mcp_sentinel\Traits\McpGovernedRequestTrait;
use Drupal\user\Entity\Role;
use Drupal\user\UserInterface;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;

/**
 * JSON:API collections leave out content of another tenant in the query.
 *
 * Failure modes covered:
 *  - A page is short, or links to a next page, because rows of another tenant
 *    are counted by the query and dropped after loading.
 *  - A filter on another tenant's value changes the page link.
 *  - A filter or sort through a relationship reads another tenant's value.
 *  - The caller's own, shared or related content goes missing.
 *  - A page without rows has no entity to make it uncacheable, and answers
 *    the same account for another tenant.
 *  - Tenants that differ only in case count as one.
 *
 * @group mcp_sentinel
 *
 * @runTestsInSeparateProcesses
 */
#[Group('mcp_sentinel')]
#[RunTestsInSeparateProcesses]
final class McpTenantQueryTest extends BrowserTestBase {

  use McpGovernedRequestTrait;

  /**
   * {@inheritdoc}
   */
  protected static $modules = [
    'audit_chain',
    'mcp_sentinel',
    'mcp_sentinel_test',
    'mcp_sentinel_tenant_test',
    'node',
    'serialization',
    'jsonapi',
    'basic_auth',
    'dynamic_page_cache',
  ];

  /**
   * {@inheritdoc}
   */
  protected $defaultTheme = 'stark';

  /**
   * The governed account, shared by both tenants.
   */
  private UserInterface $agent;

  /**
   * Nodes keyed by title.
   *
   * @var array<string, \Drupal\node\NodeInterface>
   */
  private array $nodes = [];

  /**
   * {@inheritdoc}
   */
  protected function setUp(): void {
    parent::setUp();
    foreach (['article', 'memo'] as $type) {
      $this->drupalCreateContentType(['type' => $type, 'name' => $type]);
    }
    FieldStorageConfig::create([
      'field_name' => 'field_related',
      'entity_type' => 'node',
      'type' => 'entity_reference',
      'settings' => ['target_type' => 'node'],
    ])->save();
    FieldStorageConfig::create([
      'field_name' => 'field_note',
      'entity_type' => 'node',
      'type' => 'string',
    ])->save();
    foreach (['article' => 'field_related', 'memo' => 'field_note'] as $bundle => $field) {
      FieldConfig::create(['field_name' => $field, 'entity_type' => 'node', 'bundle' => $bundle])->save();
    }
    // Two shared articles point at memos of tenant "other". Their order by
    // memo is the reverse of their own order.
    foreach (['1' => 'zzz', '2' => 'aaa'] as $number => $value) {
      $memo = $this->createOwned('memo', "$value-memo", 'other', ['field_note' => "$value-note"]);
      $this->createOwned('article', "shared-$number", NULL, ['field_related' => $memo->id()]);
    }
    $own = $this->createOwned('memo', 'mmm-memo', 'acme', ['field_note' => 'mmm-note']);
    $this->createOwned('article', 'own', 'acme', ['field_related' => $own->id()]);
    $this->createOwned('article', 'theirs', 'other');
    $this->createOwned('article', 'case', 'ACME');
    if (!Role::load('mcp_api')) {
      Role::create(['id' => 'mcp_api', 'label' => 'MCP API'])->save();
    }
    \Drupal::configFactory()->getEditable('mcp_sentinel.settings')
      ->set('agent_oauth_clients', ['tenant-client'])->save();
    $this->actAsTenant('acme');
    $this->agent = $this->createGovernedAgentAccount(['access content']);
    $this->configureDefaultProfile();
    $profile = McpPolicyProfile::load('default');
    $this->assertInstanceOf(McpPolicyProfile::class, $profile);
    $profile->set('rate_limit_requests', 10000)->save();
    $this->container->get('router.builder')->rebuild();
  }

  /**
   * The boundary is active: only the owner can read an owned node.
   */
  public function testBoundaryIsActive(): void {
    $path = '/jsonapi/node/article/' . $this->nodes['theirs']->uuid();
    foreach (['acme' => 403, 'other' => 200] as $tenant => $status) {
      $this->actAsTenant($tenant);
      $response = $this->governedJsonApiRequest('GET', $path, [], NULL, $this->agent);
      $this->assertSame($status, $response->getStatusCode(), $tenant);
    }
  }

  /**
   * A collection counts and pages only rows the tenant can read.
   */
  public function testCollectionPages(): void {
    $this->assertSame([['shared-1', 'shared-2', 'own'], FALSE], $this->query([]));
    $this->assertSame([['shared-1', 'shared-2', 'own'], FALSE], $this->query(['page' => ['limit' => 3]]));
    $this->assertSame([['shared-1', 'shared-2'], TRUE], $this->query(['page' => ['limit' => 2]]));
    $this->assertSame([['own'], FALSE], $this->query(['page' => ['limit' => 1, 'offset' => 2]]));
    $reversed = $this->query(['sort' => '-title', 'page' => ['limit' => 3]]);
    $this->assertSame([['shared-2', 'shared-1', 'own'], FALSE], $reversed);
  }

  /**
   * A filter on the collection itself does not match another tenant's row.
   */
  public function testFilterOnCollection(): void {
    foreach (['theirs', 'case', 'nothing'] as $title) {
      $this->assertSame([[], FALSE], $this->query(['filter' => ['title' => $title]]), $title);
      $this->assertSame([['own'], FALSE], $this->query($this->ownOr('title', $title)), $title);
    }
    $this->assertSame([['own'], FALSE], $this->query(['filter' => ['title' => 'own']]));
    $this->assertSame([['own'], TRUE], $this->query($this->ownOr('title', 'shared-1', '-drupal_internal__nid')));
  }

  /**
   * A path through a relationship does not read another tenant's value.
   */
  public function testPathThroughRelationship(): void {
    foreach (['title' => 'memo', 'field_note' => 'note'] as $field => $suffix) {
      $path = "field_related.$field";
      foreach (['aaa', 'nothing'] as $guess) {
        $this->assertSame([[], FALSE], $this->query(['filter' => [$path => "$guess-$suffix"]]), "$path $guess");
        $this->assertSame([['own'], FALSE], $this->query($this->ownOr($path, "$guess-$suffix")), "$path $guess");
      }
      $this->assertSame([['own'], FALSE], $this->query(['filter' => [$path => "mmm-$suffix"]]), $path);
      // Both shared articles have no value the tenant may read, so the second
      // sort field decides, in both directions.
      foreach (['', '-'] as $direction) {
        $titles = $this->query(['sort' => "$direction$path,title"])[0];
        $this->assertSame(['shared-1', 'shared-2'], array_values(array_diff($titles, ['own'])), "$direction$path");
      }
    }
    // The reference itself is a value of the article.
    $id = $this->nodes['aaa-memo']->id();
    $this->assertSame([['shared-2'], FALSE], $this->query(['filter' => ['field_related.meta.drupal_internal__target_id' => $id]]));
  }

  /**
   * An empty page of one tenant does not answer another.
   */
  public function testEmptyPageIsNotShared(): void {
    $query = ['filter' => ['title' => 'theirs']];
    for ($i = 0; $i < 2; $i++) {
      $this->assertSame([[], FALSE], $this->query($query));
    }
    $this->actAsTenant('other');
    $this->assertSame([['theirs'], FALSE], $this->query($query));
  }

  /**
   * A page cached for the account without a tenant does not answer a tenant.
   */
  public function testPageWithoutTenantIsNotShared(): void {
    $this->actAsTenant(NULL);
    for ($i = 0; $i < 2; $i++) {
      $this->assertContains('theirs', $this->query([])[0]);
    }
    $this->actAsTenant('acme');
    $this->assertSame([['shared-1', 'shared-2', 'own'], FALSE], $this->query([]));
  }

  /**
   * An ungoverned account is not limited.
   */
  public function testUngovernedAccount(): void {
    $this->actAsTenant(NULL);
    $this->agent = $this->drupalCreateUser(['access content']);
    $this->assertSame([['shared-1', 'shared-2', 'own', 'theirs', 'case'], FALSE], $this->query([]));
    $titles = $this->query(['sort' => 'field_related.title'])[0];
    $this->assertSame(['shared-2', 'own', 'shared-1'], array_values(array_diff($titles, ['theirs', 'case'])));
  }

  /**
   * A filter for the tenant's own article OR a guess, one row a page.
   *
   * @return array<string, mixed>
   *   Query parameters.
   */
  private function ownOr(string $path, string $guess, string $sort = 'drupal_internal__nid'): array {
    return [
      'filter' => [
        'either' => ['group' => ['conjunction' => 'OR']],
        'own' => ['condition' => ['path' => 'title', 'value' => 'own', 'memberOf' => 'either']],
        'guess' => ['condition' => ['path' => $path, 'value' => $guess, 'memberOf' => 'either']],
      ],
      'page' => ['limit' => 1],
      'sort' => $sort,
    ];
  }

  /**
   * Requests the article collection.
   *
   * @param array<string, mixed> $query
   *   Query parameters.
   *
   * @return array{list<string>, bool}
   *   The titles in order, and whether there is a next page.
   */
  private function query(array $query): array {
    $response = $this->governedJsonApiRequest('GET', '/jsonapi/node/article', [], NULL, $this->agent, $query);
    $document = (array) json_decode((string) $response->getBody(), TRUE);
    $this->assertSame(200, $response->getStatusCode(), (string) $response->getBody());
    return [
      array_map(static fn (array $row): string => $row['attributes']['title'], $document['data']),
      isset($document['links']['next']),
    ];
  }

  /**
   * Creates a node and records its tenant.
   *
   * @param string $type
   *   Node type.
   * @param string $title
   *   Title.
   * @param string|null $tenant
   *   The owning tenant, or NULL for shared content.
   * @param array<string, mixed> $values
   *   Field values.
   */
  private function createOwned(string $type, string $title, ?string $tenant, array $values = []): NodeInterface {
    $node = $this->drupalCreateNode(['type' => $type, 'title' => $title] + $values);
    if ($tenant !== NULL) {
      \Drupal::database()->insert(McpTenantResourceBoundary::TABLE)
        ->fields(['entity_type' => 'node', 'uuid' => $node->uuid(), 'tenant' => $tenant])
        ->execute();
    }
    return $this->nodes[$title] = $node;
  }

  /**
   * Sends the next requests with verified claims of a tenant.
   *
   * @param string|null $tenant
   *   The tenant, or NULL to send no claims.
   */
  private function actAsTenant(?string $tenant): void {
    $this->writeSettings([
      'settings' => [
        TestClaimsSubscriber::SETTINGS_KEY => (object) [
          'value' => $tenant === NULL ? NULL : [
            'iss' => 'https://idp.example/realms/agents',
            'sub' => 'tenant-agent',
            'azp' => 'tenant-client',
            'tenant' => $tenant,
            'scopes' => ['mcp_read'],
          ],
          'required' => TRUE,
        ],
      ],
    ]);
  }

}
