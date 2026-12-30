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
use Psr\Http\Message\ResponseInterface;

/**
 * JSON:API requests for a resource type the profile excludes (#3650477).
 *
 * Failure modes covered:
 *  - A collection of an excluded type answers 200 with an empty list and
 *    writes one denied_access row per stored entity, so one call can trip the
 *    denied-access storm rule.
 *  - A type left out of a non-empty allowlist is treated differently from a
 *    type on the denylist.
 *  - One route shape for the type is refused and another is not.
 *  - A 200 the dynamic page cache holds for an ungoverned request answers the
 *    governed one, or the governed 403 is stored and answers someone else.
 *  - The request gate replaces the per-entity check, so an include of an
 *    excluded type leaks through a request for a permitted type.
 *  - A refused request does not count against the request budget.
 *
 * @group mcp_sentinel
 *
 * @runTestsInSeparateProcesses
 */
#[Group('mcp_sentinel')]
#[RunTestsInSeparateProcesses]
final class McpJsonApiExcludedTypeTest extends BrowserTestBase {

  use McpGovernedRequestTrait;

  /**
   * How many terms are stored. One row each was written before the gate.
   */
  private const TERM_COUNT = 4;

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
   * The governed account.
   */
  private UserInterface $agent;

  /**
   * Terms of the excluded type.
   *
   * @var \Drupal\taxonomy\TermInterface[]
   */
  private array $terms = [];

  /**
   * A permitted node that references the first term.
   */
  private NodeInterface $node;

  /**
   * {@inheritdoc}
   */
  protected function setUp(): void {
    parent::setUp();
    $this->drupalCreateContentType(['type' => 'article', 'name' => 'Article']);
    foreach (['tags', 'empty'] as $vid) {
      Vocabulary::create(['vid' => $vid, 'name' => $vid])->save();
    }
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
      'settings' => ['handler_settings' => ['target_bundles' => ['tags' => 'tags']]],
    ])->save();
    for ($i = 0; $i < self::TERM_COUNT; $i++) {
      $term = Term::create(['vid' => 'tags', 'name' => 'secret-term-' . $i]);
      $term->save();
      $this->terms[] = $term;
    }
    $this->node = $this->drupalCreateNode([
      'type' => 'article',
      'status' => 1,
      'field_tags' => [$this->firstTerm()->id()],
    ]);

    if (!Role::load('mcp_api')) {
      Role::create(['id' => 'mcp_api', 'label' => 'MCP API'])->save();
    }
    \Drupal::configFactory()->getEditable('jsonapi.settings')
      ->set('read_only', FALSE)->save();
    $this->enableRoleFallbackGovernance();
    $this->agent = $this->createGovernedAgentAccount(['access content']);
    $this->container->get('router.builder')->rebuild();
  }

  /**
   * A collection of a denied type is one 403 and one audit row.
   */
  public function testDeniedCollectionIsRefusedOnce(): void {
    $this->excludeTerms(['denied_entity_types' => ['user', 'taxonomy_term']]);
    $before = $this->deniedRows();

    $response = $this->request('GET', '/jsonapi/taxonomy_term/tags');

    $this->assertRefused($response);
    $rows = array_slice($this->deniedRows(), count($before));
    $this->assertCount(1, $rows, 'One list call writes one row, however many terms are stored.');
    $this->assertSame('jsonapi', $rows[0]['tool']);
    $this->assertSame('entity_type_denied', $rows[0]['rule']);
    $this->assertSame('taxonomy_term', $rows[0]['entity_type']);
    $this->assertSame('view', $rows[0]['operation']);
    $this->assertSame('default', $rows[0]['profile']);
  }

  /**
   * A type missing from a non-empty allowlist is refused the same way.
   */
  public function testCollectionOutsideAllowlistIsRefusedOnce(): void {
    $this->excludeTerms(['allowed_entity_types' => ['node']]);
    $before = $this->deniedRows();

    $response = $this->request('GET', '/jsonapi/taxonomy_term/tags');

    $this->assertRefused($response);
    $rows = array_slice($this->deniedRows(), count($before));
    $this->assertCount(1, $rows);
    $this->assertSame('entity_type_allowlist', $rows[0]['rule']);
  }

  /**
   * Every route shape and method for the excluded type is refused once.
   */
  public function testEveryRouteShapeForTheTypeIsRefusedOnce(): void {
    $this->excludeTerms(['denied_entity_types' => ['taxonomy_term']]);
    $uuid = (string) $this->firstTerm()->uuid();
    $base = '/jsonapi/taxonomy_term/tags';
    $document = ['data' => ['type' => 'taxonomy_term--tags', 'id' => $uuid]];
    $cases = [
      'collection HEAD' => ['HEAD', $base, []],
      'collection POST' => [
        'POST',
        $base,
        ['data' => ['type' => 'taxonomy_term--tags', 'attributes' => ['name' => 'x']]],
      ],
      'individual GET' => ['GET', "$base/$uuid", []],
      'individual PATCH' => ['PATCH', "$base/$uuid", $document],
      'individual DELETE' => ['DELETE', "$base/$uuid", []],
      'related GET' => ['GET', "$base/$uuid/vid", []],
      'relationship GET' => ['GET', "$base/$uuid/relationships/parent", []],
      'relationship PATCH' => ['PATCH', "$base/$uuid/relationships/parent", ['data' => []]],
    ];
    foreach ($cases as $label => [$method, $path, $body]) {
      $before = count($this->deniedRows());
      $response = $this->request($method, $path, $body);
      $this->assertSame(403, $response->getStatusCode(), $label);
      $this->assertStringNotContainsString('secret-term', (string) $response->getBody(), $label);
      $this->assertCount($before + 1, $this->deniedRows(), $label);
    }
  }

  /**
   * A cached ungoverned response never answers the governed request.
   *
   * An empty collection carries no entity access cacheability, so without a
   * gate ahead of the dynamic page cache the governed request is a cache hit.
   * The same account is used for both, so its permissions cannot separate them.
   */
  public function testCachedUngovernedResponseIsNotServed(): void {
    $this->excludeTerms(['denied_entity_types' => ['taxonomy_term']]);
    $path = '/jsonapi/taxonomy_term/empty';
    $this->setFallback(FALSE);
    $this->assertSame(200, $this->request('GET', $path)->getStatusCode());
    $hit = $this->request('GET', $path);
    $this->assertSame(['HIT'], $hit->getHeader('X-Drupal-Dynamic-Cache'), 'The test needs a warm cache.');

    // Flip governance without invalidating caches, the way an agent token and
    // a session of one account differ only per request.
    $this->setFallback(TRUE, FALSE);
    $this->assertRefused($this->request('GET', $path));
  }

  /**
   * The governed 403 is not stored and does not answer an ungoverned request.
   */
  public function testGovernedRefusalIsNotCached(): void {
    $this->excludeTerms(['denied_entity_types' => ['taxonomy_term']]);
    $path = '/jsonapi/taxonomy_term/tags';
    for ($i = 0; $i < 2; $i++) {
      $response = $this->request('GET', $path);
      $this->assertRefused($response);
      $this->assertStringStartsWith('UNCACHEABLE', $response->getHeaderLine('X-Drupal-Dynamic-Cache'));
      $this->assertStringContainsString('no-cache', $response->getHeaderLine('Cache-Control'));
    }

    $this->setFallback(FALSE, FALSE);
    $response = $this->request('GET', $path);
    $this->assertSame(200, $response->getStatusCode());
    $this->assertCount(self::TERM_COUNT, $this->decode($response)['data']);
  }

  /**
   * A permitted type is unaffected, and its excluded includes stay out.
   */
  public function testPermittedTypeKeepsPerEntityBackstop(): void {
    $this->excludeTerms(['denied_entity_types' => ['taxonomy_term']]);

    $response = $this->request('GET', '/jsonapi/node/article', [], ['include' => 'field_tags']);

    $this->assertSame(200, $response->getStatusCode());
    $document = $this->decode($response);
    $this->assertCount(1, $document['data']);
    $this->assertSame($this->node->uuid(), $document['data'][0]['id']);
    $this->assertSame([], $document['included'] ?? []);
    $this->assertStringNotContainsString('secret-term', (string) $response->getBody());
  }

  /**
   * Refused requests consume the request budget.
   */
  public function testRefusedRequestsCostBudget(): void {
    $this->excludeTerms([
      'denied_entity_types' => ['taxonomy_term'],
      'rate_limit_requests' => 2,
      'rate_limit_window' => 3600,
    ]);
    $path = '/jsonapi/taxonomy_term/tags';
    $this->assertSame(403, $this->request('GET', $path)->getStatusCode());
    $this->assertSame(403, $this->request('GET', $path)->getStatusCode());
    $this->assertSame(429, $this->request('GET', $path)->getStatusCode());
  }

  /**
   * Applies values to the default profile.
   *
   * @param array<string, mixed> $values
   *   Profile values to set.
   */
  private function excludeTerms(array $values): void {
    $this->configureDefaultProfile(TRUE, TRUE);
    $profile = McpPolicyProfile::load('default');
    $this->assertInstanceOf(McpPolicyProfile::class, $profile);
    $profile->set('allow_delete', TRUE);
    foreach ($values as $key => $value) {
      $profile->set($key, $value);
    }
    $profile->save();
  }

  /**
   * Turns role-fallback governance on or off for the test site.
   *
   * @param bool $on
   *   Whether the agent account is governed.
   * @param bool $invalidate
   *   FALSE to leave cached responses in place.
   */
  private function setFallback(bool $on, bool $invalidate = TRUE): void {
    if ($invalidate) {
      \Drupal::configFactory()->getEditable('mcp_sentinel.settings')
        ->set('governed_role_fallback', $on)->save();
      return;
    }
    $storage = $this->container->get('config.storage');
    $data = $storage->read('mcp_sentinel.settings');
    $this->assertIsArray($data);
    $data['governed_role_fallback'] = $on;
    $storage->write('mcp_sentinel.settings', $data);
  }

  /**
   * Requests a JSON:API path as the agent account.
   *
   * @param string $method
   *   HTTP method.
   * @param string $path
   *   Request path.
   * @param array<string, mixed> $body
   *   Request document.
   * @param array<string, mixed> $query
   *   Query parameters.
   */
  private function request(string $method, string $path, array $body = [], array $query = []): ResponseInterface {
    return $this->governedJsonApiRequest($method, $path, $body, NULL, $this->agent, $query);
  }

  /**
   * Asserts a 403 that names no rule to the caller.
   */
  private function assertRefused(ResponseInterface $response): void {
    $body = (string) $response->getBody();
    $this->assertSame(403, $response->getStatusCode(), $body);
    $this->assertSame('MCP access is denied.', $this->decode($response)['errors'][0]['detail'] ?? NULL);
    $this->assertStringNotContainsString('allowlist', $body);
  }

  /**
   * Decodes a response document.
   *
   * @return array<string, mixed>
   *   The document.
   */
  private function decode(ResponseInterface $response): array {
    return (array) json_decode((string) $response->getBody(), TRUE);
  }

  /**
   * Entity type and metadata of every denied_access row, oldest first.
   *
   * @return list<array<string, mixed>>
   *   One array per row.
   */
  private function deniedRows(): array {
    $logger = $this->container->get('mcp_sentinel.audit_logger');
    $rows = $this->container->get('database')
      ->select('audit_chain_log', 'l')
      ->fields('l', ['metadata', 'entity_type'])
      ->condition('l.operation', 'denied_access')
      ->orderBy('l.id')
      ->execute()
      ->fetchAll();
    return array_map(
      static fn (object $row): array => ['entity_type' => $row->entity_type] + $logger->decodeMetadata($row->metadata),
      $rows,
    );
  }

  /**
   * The term the node references.
   */
  private function firstTerm(): TermInterface {
    return $this->terms[0];
  }

}
