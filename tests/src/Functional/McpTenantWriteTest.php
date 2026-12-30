<?php

declare(strict_types=1);

namespace Drupal\Tests\mcp_sentinel\Functional;

use Drupal\Core\Entity\ContentEntityInterface;
use Drupal\field\Entity\FieldConfig;
use Drupal\field\Entity\FieldStorageConfig;
use Drupal\mcp_sentinel\Entity\McpPolicyProfile;
use Drupal\mcp_sentinel\Service\McpTenantResourceBoundary;
use Drupal\mcp_sentinel_tenant_test\EventSubscriber\DeferredWork;
use Drupal\mcp_sentinel_tenant_test\EventSubscriber\TestClaimsSubscriber;
use Drupal\media\Entity\Media;
use Drupal\paragraphs\Entity\ParagraphsType;
use Drupal\taxonomy\Entity\Term;
use Drupal\taxonomy\Entity\Vocabulary;
use Drupal\Tests\BrowserTestBase;
use Drupal\Tests\content_moderation\Traits\ContentModerationTestTrait;
use Drupal\Tests\mcp_sentinel\Traits\McpGovernedRequestTrait;
use Drupal\Tests\media\Traits\MediaTypeCreationTrait;
use Drupal\user\UserInterface;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;

/**
 * An agent of a tenant can author content while the query rule is in force.
 *
 * Failure modes covered:
 *  - Reference validation, which runs an access-checked query, rejects content
 *    without an owner or of the same tenant, or accepts another tenant's.
 *  - A draft that was just created or updated is missing from the listing.
 *  - Cron, a terminate subscriber or a destructable service that runs after a
 *    request of a tenant is limited to that tenant.
 *
 * @group mcp_sentinel
 *
 * @runTestsInSeparateProcesses
 */
#[Group('mcp_sentinel')]
#[RunTestsInSeparateProcesses]
final class McpTenantWriteTest extends BrowserTestBase {

  use ContentModerationTestTrait;
  use McpGovernedRequestTrait;
  use MediaTypeCreationTrait;

  /**
   * Reference fields of the page type, with field type and target type.
   */
  private const FIELDS = [
    'field_tags' => ['entity_reference', 'taxonomy_term'],
    'field_media' => ['entity_reference', 'media'],
    'field_paragraphs' => ['entity_reference_revisions', 'paragraph'],
  ];

  /**
   * {@inheritdoc}
   */
  protected static $modules = [
    'audit_chain',
    'mcp_sentinel',
    'mcp_sentinel_test',
    'mcp_sentinel_tenant_test',
    'node',
    'taxonomy',
    'media',
    'media_test_source',
    'paragraphs',
    'content_moderation',
    'serialization',
    'jsonapi',
    'basic_auth',
    'automated_cron',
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
   * {@inheritdoc}
   */
  protected function setUp(): void {
    parent::setUp();
    $this->drupalCreateContentType(['type' => 'page', 'name' => 'Page']);
    Vocabulary::create(['vid' => 'tags', 'name' => 'Tags'])->save();
    $this->createMediaType('test', ['id' => 'clip']);
    ParagraphsType::create(['id' => 'text', 'label' => 'Text'])->save();
    foreach (self::FIELDS as $name => [$type, $target]) {
      FieldStorageConfig::create([
        'field_name' => $name,
        'entity_type' => 'node',
        'type' => $type,
        'settings' => ['target_type' => $target],
      ])->save();
      FieldConfig::create(['field_name' => $name, 'entity_type' => 'node', 'bundle' => 'page'])->save();
    }
    $this->addEntityTypeAndBundleToWorkflow($this->createEditorialWorkflow(), 'node', 'page');
    \Drupal::configFactory()->getEditable('mcp_sentinel.settings')
      ->set('agent_oauth_clients', ['tenant-client'])->save();
    \Drupal::configFactory()->getEditable('jsonapi.settings')->set('read_only', FALSE)->save();
    $this->configureDefaultProfile(allowWrite: TRUE);
    // A new term is published, and the test creates one as the agent.
    McpPolicyProfile::load('default')?->set('deny_publish', FALSE)->save();
    $this->agent = $this->createGovernedAgentAccount([
      'access content',
      'create page content',
      'edit own page content',
      'view own unpublished content',
      'view latest version',
      'view media',
      'create terms in tags',
      'use editorial transition create_new_draft',
    ]);
    $this->container->get('router.builder')->rebuild();
    $this->actAsTenant('acme');
  }

  /**
   * A draft with a term, a media item and a paragraph is created and updated.
   */
  public function testDraftWithReferences(): void {
    $term = $this->send('POST', '/jsonapi/taxonomy_term/tags', 'taxonomy_term--tags', ['name' => 'Own term'], [], 201);
    $paragraph = $this->send('POST', '/jsonapi/paragraph/text', 'paragraph--text', ['parent_type' => 'node'], [], 201);
    $references = [
      'field_tags' => ['type' => 'taxonomy_term--tags', 'id' => $term['id']],
      'field_media' => ['type' => 'media--clip', 'id' => $this->media(NULL)->uuid()],
      'field_paragraphs' => [
        'type' => 'paragraph--text',
        'id' => $paragraph['id'],
        'meta' => ['target_revision_id' => $paragraph['attributes']['drupal_internal__revision_id']],
      ],
    ];
    $node = $this->send('POST', '/jsonapi/node/page', 'node--page', ['title' => 'First'], $references, 201);
    $this->assertSame('draft', $node['attributes']['moderation_state']);
    foreach (array_keys($references) as $field) {
      $this->assertSame($references[$field]['id'], $node['relationships'][$field]['data']['id'], $field);
    }
    $this->assertSame(['First'], $this->drafts());
    $this->send('PATCH', '/jsonapi/node/page/' . $node['id'], 'node--page', ['title' => 'Second'], [
      'field_tags' => ['type' => 'taxonomy_term--tags', 'id' => $this->term(NULL)->uuid()],
    ], 200, $node['id']);
    $this->assertSame(['Second'], $this->drafts());
    $this->actAsTenant('other');
    $this->assertSame([], $this->drafts());
  }

  /**
   * A reference is valid unless it points at content of another tenant.
   */
  public function testReferenceValidation(): void {
    foreach (['' => 201, 'acme' => 201, 'other' => 422] as $tenant => $status) {
      foreach (['field_tags', 'field_media'] as $field) {
        $target = $field === 'field_tags' ? $this->term($tenant ?: NULL) : $this->media($tenant ?: NULL);
        $this->send('POST', '/jsonapi/node/page', 'node--page', ['title' => "$field $tenant"], [
          $field => ['type' => $target->getEntityTypeId() . '--' . $target->bundle(), 'id' => $target->uuid()],
        ], $status);
      }
    }
    // Without a tenant the same reference is valid.
    $this->actAsTenant(NULL);
    $this->send('POST', '/jsonapi/node/page', 'node--page', ['title' => 'No tenant'], [
      'field_tags' => ['type' => 'taxonomy_term--tags', 'id' => $this->term('other')->uuid()],
    ], 201);
  }

  /**
   * Deferred work sees all content, also after a request of a tenant.
   */
  public function testDeferredWorkIsNotLimited(): void {
    foreach ([NULL, 'acme', 'other'] as $tenant) {
      $this->own($this->drupalCreateNode(['type' => 'page', 'moderation_state' => 'published']), $tenant);
    }
    $state = \Drupal::state();
    $keys = array_map(static fn (string $name): string => DeferredWork::STATE . $name, ['terminate', 'cron', 'destruct']);
    $state->deleteMultiple([...$keys, 'system.cron_last']);
    $response = $this->governedJsonApiRequest('GET', '/jsonapi/node/page', [], NULL, $this->agent);
    $this->assertCount(2, json_decode((string) $response->getBody(), TRUE)['data']);
    // The work runs after the response was sent, services last.
    for ($i = 0; $i < 50 && $state->get($keys[2]) === NULL; $i++) {
      usleep(100000);
      $state->resetCache();
    }
    $this->assertSame(array_fill_keys($keys, 3), $state->getMultiple($keys));
  }

  /**
   * Titles of the unpublished pages the agent can list.
   *
   * @return list<string>
   *   Titles.
   */
  private function drafts(): array {
    $response = $this->governedJsonApiRequest('GET', '/jsonapi/node/page', [], NULL, $this->agent, [
      'filter' => ['status' => 0],
    ]);
    $this->assertSame(200, $response->getStatusCode(), (string) $response->getBody());
    return array_column(array_column(json_decode((string) $response->getBody(), TRUE)['data'], 'attributes'), 'title');
  }

  /**
   * Sends a write and returns the resource object.
   *
   * @param string $method
   *   HTTP method.
   * @param string $path
   *   Path.
   * @param string $type
   *   Resource type.
   * @param array<string, mixed> $attributes
   *   Attributes.
   * @param array<string, array<string, mixed>> $references
   *   Resource identifiers keyed by relationship.
   * @param int $status
   *   Expected status.
   * @param string|null $id
   *   UUID of the resource, for an update.
   *
   * @return array<string, mixed>
   *   The resource object, or an empty array.
   */
  private function send(
    string $method,
    string $path,
    string $type,
    array $attributes,
    array $references,
    int $status,
    ?string $id = NULL,
  ): array {
    $data = ['type' => $type, 'attributes' => $attributes];
    if ($id !== NULL) {
      $data['id'] = $id;
    }
    foreach ($references as $name => $identifier) {
      $data['relationships'][$name] = ['data' => $identifier];
    }
    $response = $this->governedJsonApiRequest($method, $path, ['data' => $data], NULL, $this->agent);
    $body = (string) $response->getBody();
    $this->assertSame($status, $response->getStatusCode(), "$type " . json_encode($attributes) . $body);
    return json_decode($body, TRUE)['data'] ?? [];
  }

  /**
   * Creates a term owned by a tenant.
   */
  private function term(?string $tenant): ContentEntityInterface {
    return $this->own(Term::create(['vid' => 'tags', 'name' => $this->randomMachineName()]), $tenant);
  }

  /**
   * Creates a media item owned by a tenant.
   */
  private function media(?string $tenant): ContentEntityInterface {
    return $this->own(Media::create([
      'bundle' => 'clip',
      'name' => 'Clip',
      'field_media_test' => 'clip',
      'status' => 1,
    ]), $tenant);
  }

  /**
   * Saves an entity and records its tenant.
   */
  private function own(ContentEntityInterface $entity, ?string $tenant): ContentEntityInterface {
    $entity->save();
    if ($tenant !== NULL) {
      \Drupal::database()->insert(McpTenantResourceBoundary::TABLE)
        ->fields(['entity_type' => $entity->getEntityTypeId(), 'uuid' => $entity->uuid(), 'tenant' => $tenant])
        ->execute();
    }
    return $entity;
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
            'scopes' => ['mcp_read', 'mcp_write'],
          ],
          'required' => TRUE,
        ],
      ],
    ]);
  }

}
