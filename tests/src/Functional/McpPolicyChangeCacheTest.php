<?php

declare(strict_types=1);

namespace Drupal\Tests\mcp_sentinel\Functional;

use Drupal\Core\Access\AccessResultInterface;
use Drupal\Core\Cache\CacheableDependencyInterface;
use Drupal\field\Entity\FieldConfig;
use Drupal\field\Entity\FieldStorageConfig;
use Drupal\mcp_sentinel\Entity\McpPolicyProfile;
use Drupal\node\NodeInterface;
use Drupal\taxonomy\Entity\Term;
use Drupal\taxonomy\Entity\Vocabulary;
use Drupal\Tests\BrowserTestBase;
use Drupal\Tests\mcp_sentinel\Traits\McpGovernedRequestTrait;
use Drupal\user\Entity\Role;
use Drupal\user\UserInterface;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;

/**
 * A policy change drops the answers cached under the old policy.
 *
 * Failure modes covered:
 *  - A response cached under a permissive policy is a dynamic page cache hit
 *    after a stricter profile is created or enabled, or after the account
 *    becomes governed.
 *  - The same after a type is denied or a field redacted in the profile.
 *  - One access hook returns a tag that no profile save invalidates.
 */
#[Group('mcp_sentinel')]
#[RunTestsInSeparateProcesses]
final class McpPolicyChangeCacheTest extends BrowserTestBase {

  use McpGovernedRequestTrait;

  /**
   * Requests whose answer the stricter policy changes.
   */
  private const QUERIES = [
    'list' => [],
    'include' => ['include' => 'field_tags'],
    'filter' => ['filter' => ['title' => 'secret-title']],
    'sort' => ['sort' => 'title'],
  ];

  /**
   * {@inheritdoc}
   */
  protected static $modules = [
    'audit_chain',
    'mcp_sentinel',
    'mcp_sentinel_test',
    'node',
    'taxonomy',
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
   * The account that sends the requests.
   */
  private UserInterface $agent;

  /**
   * The node every request returns.
   */
  private NodeInterface $node;

  /**
   * {@inheritdoc}
   */
  protected function setUp(): void {
    parent::setUp();
    $this->drupalCreateContentType(['type' => 'article', 'name' => 'Article']);
    Vocabulary::create(['vid' => 'tags', 'name' => 'tags'])->save();
    FieldStorageConfig::create([
      'field_name' => 'field_tags',
      'entity_type' => 'node',
      'type' => 'entity_reference',
      'settings' => ['target_type' => 'taxonomy_term'],
    ])->save();
    FieldConfig::create([
      'field_name' => 'field_tags',
      'entity_type' => 'node',
      'bundle' => 'article',
    ])->save();
    $term = Term::create(['vid' => 'tags', 'name' => 'secret-term']);
    $term->save();
    $this->node = $this->drupalCreateNode([
      'type' => 'article',
      'title' => 'secret-title',
      'field_tags' => [$term->id()],
    ]);
    if (!Role::load('mcp_api')) {
      Role::create(['id' => 'mcp_api', 'label' => 'MCP API'])->save();
    }
    $this->enableRoleFallbackGovernance();
    $this->agent = $this->createGovernedAgentAccount(['access content']);
    $this->configureDefaultProfile();
    $this->container->get('router.builder')->rebuild();
    $this->saveProfile('default', []);
  }

  /**
   * A new profile for the role of the account applies at once.
   */
  public function testNewProfileApplies(): void {
    $this->assertPolicyChangeApplies(fn () => $this->saveStrictProfile());
  }

  /**
   * An enabled profile applies at once.
   */
  public function testEnabledProfileApplies(): void {
    $this->saveStrictProfile(['status' => FALSE]);
    $this->assertPolicyChangeApplies(fn () => $this->saveStrictProfile(['status' => TRUE]));
  }

  /**
   * An account that becomes governed is governed at once.
   */
  public function testNewlyGovernedAccount(): void {
    $settings = \Drupal::configFactory()->getEditable('mcp_sentinel.settings');
    $settings->set('governed_role_fallback', FALSE)->save();
    $this->saveStrictProfile();
    $this->assertPolicyChangeApplies(
      static fn () => $settings->set('governed_role_fallback', TRUE)->save(),
      'HIT',
    );
  }

  /**
   * A change of the profile in force applies at once.
   */
  public function testChangedProfileApplies(): void {
    $this->assertPolicyChangeApplies(fn () => $this->saveProfile('default', [
      'denied_entity_types' => ['taxonomy_term'],
      'redacted_fields' => ['title'],
    ]));
  }

  /**
   * Every access hook result depends on the profiles and the settings.
   *
   * Something that stores the result itself, such as a render cache, only has
   * these tags to go by.
   */
  public function testEveryAccessResultIsTagged(): void {
    $stale = [];
    foreach (['governed' => $this->agent, 'ungoverned' => $this->drupalCreateUser()] as $label => $account) {
      $field = $this->node->getFieldDefinition('title');
      $entity_type = $this->node->getEntityType();
      $results = [
        'entity' => mcp_sentinel_entity_access($this->node, 'view', $account),
        'create' => mcp_sentinel_entity_create_access($account, ['entity_type_id' => 'node'], 'article'),
        'field' => mcp_sentinel_entity_field_access('view', $field, $account),
        'field filter' => mcp_sentinel_jsonapi_entity_field_filter_access($field, $account),
      ] + mcp_sentinel_jsonapi_entity_filter_access($entity_type, $account);
      foreach ($results as $hook => $result) {
        $this->assertInstanceOf(AccessResultInterface::class, $result);
        $this->assertInstanceOf(CacheableDependencyInterface::class, $result);
        foreach (['profile', 'settings'] as $change) {
          \Drupal::service('cache_tags.invalidator')->resetChecksums();
          $cache = \Drupal::cache();
          $cache->set('result', TRUE, tags: $result->getCacheTags());
          if ($change === 'profile') {
            McpPolicyProfile::create(['id' => $this->randomMachineName(), 'label' => 'New', 'roles' => ['mcp_api']])->save();
          }
          else {
            \Drupal::configFactory()->getEditable('mcp_sentinel.settings')
              ->set('compose_policy_profiles', FALSE)->save();
          }
          if ($cache->get('result') !== FALSE) {
            $stale[] = "$label $hook: $change";
          }
        }
      }
    }
    $this->assertSame([], $stale);
  }

  /**
   * Repeats each query, changes the policy, and expects the new answer.
   *
   * @param \Closure $change
   *   Applies a policy that denies terms and redacts the title.
   * @param string $expected_cache
   *   Dynamic page cache result of the repeated query before the change. Only
   *   an ungoverned account gets a hit.
   */
  private function assertPolicyChangeApplies(\Closure $change, string $expected_cache = 'UNCACHEABLE (request policy)'): void {
    foreach (self::QUERIES as $label => $query) {
      $this->request($query);
      [$status, $body, $cache] = $this->request($query);
      $this->assertSame([200, $expected_cache], [$status, $cache], $label);
      $this->assertStringContainsString('"title":"secret-title"', $body, $label);
    }
    // A process invalidates each tag once. Setup already used some of them.
    \Drupal::service('cache_tags.invalidator')->resetChecksums();
    $change();
    $stale = [];
    foreach (self::QUERIES as $label => $query) {
      [, $body] = $this->request($query);
      if (str_contains($body, '"title":"secret-title"') || str_contains($body, 'secret-term')) {
        $stale[] = $label;
      }
    }
    $this->assertSame([], $stale);
  }

  /**
   * Requests the article collection.
   *
   * @param array<string, mixed> $query
   *   Query parameters.
   *
   * @return array{int, string, string}
   *   Status, body and dynamic page cache result.
   */
  private function request(array $query): array {
    $response = $this->governedJsonApiRequest('GET', '/jsonapi/node/article', [], NULL, $this->agent, $query);
    return [
      $response->getStatusCode(),
      (string) $response->getBody(),
      $response->getHeaderLine('X-Drupal-Dynamic-Cache'),
    ];
  }

  /**
   * Saves a profile for the agent role that denies terms and redacts titles.
   *
   * @param array<string, mixed> $values
   *   More profile values.
   */
  private function saveStrictProfile(array $values = []): void {
    $this->saveProfile('strict', $values + [
      'roles' => ['mcp_api'],
      'denied_entity_types' => ['taxonomy_term'],
      'redacted_fields' => ['title'],
    ]);
  }

  /**
   * Saves a profile that permits reads and excludes nothing unless given.
   *
   * @param string $id
   *   Profile ID.
   * @param array<string, mixed> $values
   *   Profile values.
   */
  private function saveProfile(string $id, array $values): void {
    $profile = McpPolicyProfile::load($id) ?? McpPolicyProfile::create(['id' => $id, 'label' => $id]);
    $values += [
      'allow_read' => TRUE,
      'denied_entity_types' => [],
      'redacted_fields' => [],
    ];
    foreach ($values as $key => $value) {
      $profile->set($key, $value);
    }
    $profile->save();
  }

}
