<?php

declare(strict_types=1);

namespace Drupal\Tests\mcp_sentinel\Functional;

use Drupal\field\Entity\FieldConfig;
use Drupal\field\Entity\FieldStorageConfig;
use Drupal\mcp_sentinel\Entity\McpPolicyProfile;
use Drupal\node\NodeInterface;
use Drupal\taxonomy\Entity\Term;
use Drupal\taxonomy\Entity\Vocabulary;
use Drupal\taxonomy\TermInterface;
use Drupal\Tests\BrowserTestBase;
use Drupal\Tests\mcp_sentinel\Traits\McpGovernedRequestTrait;
use Drupal\user\Entity\Role;
use Drupal\user\UserInterface;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;

/**
 * JSON:API filter and sort paths follow the read policy of the profile.
 *
 * Every case asks for a permitted collection, /jsonapi/node/article, and names
 * a value the profile does not let the caller read. Failure modes covered:
 *  - A filter matches for a right guess and not for a wrong one, although the
 *    profile excludes the type. JSON:API judges published, enabled and own
 *    entities apart from "all", so refusing only "all" changes nothing.
 *  - A sort orders the rows by a value of an excluded type. The entity filter
 *    hook is not asked for a sort.
 *  - The path takes two relationships, or the filter sits in an OR group.
 *  - Exclusion by allowlist, classification ceiling, read gate or policy
 *    bundle is treated differently from the denylist.
 *  - A page link shows that a withheld entity matched.
 *  - A label on one bundle's base field is missed, because a base field
 *    definition does not name a bundle.
 *  - Another module's allow for the field skips the redaction.
 *  - A cached answer outlives a change of the profile.
 *  - The fix refuses paths the profile permits, or an ungoverned request.
 *
 * @group mcp_sentinel
 *
 * @runTestsInSeparateProcesses
 */
#[Group('mcp_sentinel')]
#[RunTestsInSeparateProcesses]
final class McpJsonApiQueryAccessTest extends BrowserTestBase {

  use McpGovernedRequestTrait;

  /**
   * Paths that end on a user or a term, by one or two relationships.
   */
  private const EXCLUDED_PATHS = [
    'uid.name',
    'uid.mail',
    'field_tags.name',
    'field_tags.field_contact.name',
    'field_related.uid.name',
  ];

  /**
   * Permissions that let the account read the values without a profile.
   */
  private const PERMISSIONS = [
    'access content',
    'access user profiles',
    'view user email addresses',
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
  ];

  /**
   * {@inheritdoc}
   */
  protected $defaultTheme = 'stark';

  /**
   * The governed account.
   */
  private UserInterface $agent;

  /**
   * The articles, keyed by the prefix every value of theirs starts with.
   *
   * @var array<string, \Drupal\node\NodeInterface>
   */
  private array $articles = [];

  /**
   * The term of the first article.
   */
  private TermInterface $term;

  /**
   * {@inheritdoc}
   */
  protected function setUp(): void {
    parent::setUp();
    foreach (['article', 'memo'] as $type) {
      $this->drupalCreateContentType(['type' => $type, 'name' => $type]);
    }
    Vocabulary::create(['vid' => 'tags', 'name' => 'tags'])->save();
    $this->createReferenceField('node', 'article', 'field_tags', 'taxonomy_term');
    $this->createReferenceField('node', 'article', 'field_related', 'node');
    $this->createReferenceField('taxonomy_term', 'tags', 'field_contact', 'user');
    foreach (['aaa', 'zzz'] as $prefix) {
      $user = $this->drupalCreateUser([], $prefix . '-user', FALSE, ['mail' => $prefix . '@example.com']);
      $term = Term::create([
        'vid' => 'tags',
        'name' => $prefix . '-term',
        'field_contact' => $user->id(),
      ]);
      $term->save();
      $this->term ??= $term;
      $memo = $this->drupalCreateNode([
        'type' => 'memo',
        'title' => $prefix . '-memo',
        'uid' => $user->id(),
      ]);
      $this->articles[$prefix] = $this->drupalCreateNode([
        'type' => 'article',
        'title' => $prefix . '-article',
        'uid' => $user->id(),
        'field_tags' => [$term->id()],
        'field_related' => [$memo->id()],
      ]);
    }
    if (!Role::load('mcp_api')) {
      Role::create(['id' => 'mcp_api', 'label' => 'MCP API'])->save();
    }
    $this->enableRoleFallbackGovernance();
    $this->agent = $this->createGovernedAgentAccount(self::PERMISSIONS);
    $this->container->get('router.builder')->rebuild();
  }

  /**
   * A denylisted type gives nothing away.
   */
  public function testDenylistedTypes(): void {
    $this->setProfile(['denied_entity_types' => ['user', 'taxonomy_term']]);
    $this->assertRefusedPaths(self::EXCLUDED_PATHS);
    $this->assertRefusedPaths(['field_tags.id'], (string) $this->term->uuid());
    $this->assertUsablePaths(['title', 'field_related.title']);
  }

  /**
   * A type left out of the allowlist gives nothing away.
   */
  public function testTypesOutsideAllowlist(): void {
    $this->setProfile(['allowed_entity_types' => ['node']]);
    $this->assertRefusedPaths(self::EXCLUDED_PATHS);
    $this->assertUsablePaths(['title', 'field_related.title']);
  }

  /**
   * A reference to an excluded type can still be matched by its ID.
   *
   * The ID is a value of the permitted node, and the node document has it.
   */
  public function testReferenceIdOfPermittedTypeStaysUsable(): void {
    $this->setProfile(['denied_entity_types' => ['user', 'taxonomy_term']]);
    $path = 'field_tags.meta.drupal_internal__target_id';
    $this->assertSame(
      [200, ['aaa'], FALSE],
      $this->query(['filter' => ['a' => ['condition' => ['path' => $path, 'value' => $this->term->id()]]]]),
    );
    $this->assertSame([200, ['aaa', 'zzz'], FALSE], $this->query(['sort' => $path]));
  }

  /**
   * Types above the classification ceiling give nothing away.
   */
  public function testTypesAboveCeiling(): void {
    $this->setCeiling([
      ['entity_type' => 'user', 'bundle' => '', 'field' => 'name', 'label' => 'restricted'],
      ['entity_type' => 'taxonomy_term', 'bundle' => 'tags', 'field' => '', 'label' => 'restricted'],
    ]);
    $this->assertRefusedPaths(self::EXCLUDED_PATHS);
    $this->assertUsablePaths(['title', 'field_related.title']);
  }

  /**
   * Another bundle of the requested type above the ceiling stays closed.
   *
   * A filter is refused for the whole type. A sort by the bundle's own field
   * reads no other bundle, so it stays usable.
   */
  public function testOtherBundleAboveCeiling(): void {
    $this->setCeiling([
      ['entity_type' => 'node', 'bundle' => 'memo', 'field' => '', 'label' => 'restricted'],
    ]);
    $this->assertRefusedPaths(['field_related.title', 'field_related.uid.name']);
    $this->assertSame(403, $this->query($this->filter('title', 'aaa'))[0]);
    $this->assertSame([200, ['aaa', 'zzz'], FALSE], $this->query(['sort' => 'title']));
    $this->assertSame([200, ['zzz', 'aaa'], FALSE], $this->query(['sort' => '-title']));
    // The same field, once as the article's own and once as the memo's.
    $this->assertSame(403, $this->query(['sort' => 'title,field_related.title'])[0]);
  }

  /**
   * A label on one bundle's base field applies to a sort of that bundle.
   */
  public function testBundleBaseFieldAboveCeiling(): void {
    $this->setCeiling([
      ['entity_type' => 'node', 'bundle' => 'article', 'field' => 'title', 'label' => 'restricted'],
    ]);
    $this->assertRefusedPaths(['title']);
    $this->assertSame([200, ['aaa', 'zzz'], FALSE], $this->query(['sort' => 'drupal_internal__nid']));
  }

  /**
   * A profile that refuses reads does not answer through page links.
   */
  public function testReadGate(): void {
    $this->setProfile(['allow_read' => FALSE]);
    $this->assertRefusedPaths(['title', 'uid.name']);
  }

  /**
   * A policy bundle that refuses reads does not answer through page links.
   */
  public function testPolicyBundleFloor(): void {
    $this->setProfile([]);
    $this->container->get('mcp_sentinel.policy_bundle_registry')->emergencyDeny();
    $this->assertRefusedPaths(['title', 'uid.name']);
  }

  /**
   * Redacted fields are refused on every type that has them.
   */
  public function testRedactedFields(): void {
    $this->setProfile(['redacted_fields' => ['title', 'mail']]);
    $this->assertRefusedPaths(['title', 'field_related.title', 'uid.mail']);
    $this->assertUsablePaths(['uid.name', 'field_tags.name']);
  }

  /**
   * A cached answer does not outlive a change of the redaction list.
   */
  public function testProfileChangeDropsCachedAnswers(): void {
    $query = $this->filter('title', 'aaa');
    foreach ([[], ['title'], [], ['title']] as $redacted) {
      $this->setProfile(['redacted_fields' => $redacted]);
      for ($i = 0; $i < 2; $i++) {
        $this->assertSame($redacted === [] ? 200 : 403, $this->query($query)[0]);
      }
    }
  }

  /**
   * Another module's allow for a field does not undo its redaction.
   */
  public function testRedactedFieldAllowedByAnotherModule(): void {
    \Drupal::state()->set('mcp_sentinel_test.filterable_field', 'title');
    $this->setProfile(['redacted_fields' => ['title']]);
    $this->assertRefusedPaths(['title', 'field_related.title']);
  }

  /**
   * Neither a permissive profile nor an ungoverned request is limited.
   */
  public function testPermittedAndUngovernedRequests(): void {
    $paths = [...self::EXCLUDED_PATHS, 'title', 'field_related.title'];
    $this->setProfile([]);
    $this->assertUsablePaths($paths);

    $this->setProfile([
      'denied_entity_types' => ['user', 'taxonomy_term'],
      'redacted_fields' => ['title'],
    ]);
    $account = $this->drupalCreateUser(self::PERMISSIONS);
    $this->agent = $account;
    $this->assertUsablePaths($paths);
  }

  /**
   * Asserts that no filter or sort by the paths is answered.
   *
   * @param string[] $paths
   *   JSON:API field paths.
   * @param string $value
   *   A value, or the start of one, that the first article matches.
   */
  private function assertRefusedPaths(array $paths, string $value = 'aaa'): void {
    foreach ($paths as $path) {
      foreach ([$value, 'nomatch'] as $guess) {
        $this->assertSame([403, [], FALSE], $this->query($this->filter($path, $guess)), "$path filter $guess");
        $this->assertSame([403, [], FALSE], $this->query($this->orFilter($path, $guess)), "$path OR filter $guess");
      }
      foreach (['', '-'] as $direction) {
        $this->assertSame(
          [403, [], FALSE],
          $this->query(['sort' => $direction . $path, 'page' => ['limit' => 1]]),
          "$path sort $direction",
        );
      }
    }
  }

  /**
   * Asserts that filters and sorts by the paths work.
   *
   * @param string[] $paths
   *   JSON:API field paths.
   */
  private function assertUsablePaths(array $paths): void {
    foreach ($paths as $path) {
      $this->assertSame([200, ['aaa'], FALSE], $this->query($this->filter($path, 'aaa')), "$path filter");
      $this->assertSame([200, [], FALSE], $this->query($this->filter($path, 'nomatch')), "$path filter miss");
      $this->assertTrue($this->query($this->orFilter($path, 'aaa'))[2], "$path OR filter");
      $this->assertSame([200, ['aaa', 'zzz'], FALSE], $this->query(['sort' => $path]), "$path sort");
      $this->assertSame([200, ['zzz', 'aaa'], FALSE], $this->query(['sort' => '-' . $path]), "$path sort desc");
    }
  }

  /**
   * A filter that matches values starting with a guess.
   *
   * @return array<string, mixed>
   *   Query parameters.
   */
  private function filter(string $path, string $guess): array {
    return [
      'filter' => [
        'a' => [
          'condition' => [
            'path' => $path,
            'operator' => 'STARTS_WITH',
            'value' => $guess,
          ],
        ],
      ],
    ];
  }

  /**
   * The same filter, OR the second article, one row a page.
   *
   * A right guess matches two articles, so the page links to a next one.
   *
   * @return array<string, mixed>
   *   Query parameters.
   */
  private function orFilter(string $path, string $guess): array {
    $query = $this->filter($path, $guess);
    $query['filter']['a']['condition']['memberOf'] = 'either';
    $query['filter']['b']['condition'] = [
      'path' => 'drupal_internal__nid',
      'value' => $this->articles['zzz']->id(),
      'memberOf' => 'either',
    ];
    $query['filter']['either']['group']['conjunction'] = 'OR';
    $query['page']['limit'] = 1;
    return $query;
  }

  /**
   * Requests the article collection as the agent.
   *
   * @param array<string, mixed> $query
   *   Query parameters.
   *
   * @return array{int, list<string>, bool}
   *   The status, the prefixes of the returned articles in order, and whether
   *   the document links to a next page.
   */
  private function query(array $query): array {
    $response = $this->governedJsonApiRequest('GET', '/jsonapi/node/article', [], NULL, $this->agent, $query);
    $document = (array) json_decode((string) $response->getBody(), TRUE);
    $prefixes = array_flip(array_map(
      static fn (NodeInterface $node): string => (string) $node->uuid(),
      $this->articles,
    ));
    return [
      $response->getStatusCode(),
      array_map(
        static fn (array $row): string => $prefixes[$row['id']],
        array_values($document['data'] ?? []),
      ),
      isset($document['links']['next']),
    ];
  }

  /**
   * Sets the default profile, with no exclusions unless given.
   *
   * @param array<string, mixed> $values
   *   Profile values.
   */
  private function setProfile(array $values): void {
    $this->configureDefaultProfile();
    $profile = McpPolicyProfile::load('default');
    $this->assertInstanceOf(McpPolicyProfile::class, $profile);
    $values += [
      'denied_entity_types' => [],
      'allowed_entity_types' => [],
      'rate_limit_requests' => 10000,
    ];
    foreach ($values as $key => $value) {
      $profile->set($key, $value);
    }
    $profile->save();
    \Drupal::service('cache_tags.invalidator')->resetChecksums();
  }

  /**
   * Labels data and gives the profile an "internal" JSON:API ceiling.
   *
   * @param list<array<string, string>> $map
   *   Classification rows.
   */
  private function setCeiling(array $map): void {
    \Drupal::configFactory()->getEditable('mcp_sentinel.settings')
      ->set('classification_map', $map)->save();
    $this->setProfile(['egress_ceilings' => ['jsonapi' => 'internal']]);
  }

  /**
   * Creates an entity reference field.
   */
  private function createReferenceField(string $entity_type, string $bundle, string $name, string $target): void {
    FieldStorageConfig::create([
      'field_name' => $name,
      'entity_type' => $entity_type,
      'type' => 'entity_reference',
      'settings' => ['target_type' => $target],
    ])->save();
    FieldConfig::create([
      'field_name' => $name,
      'entity_type' => $entity_type,
      'bundle' => $bundle,
    ])->save();
  }

}
