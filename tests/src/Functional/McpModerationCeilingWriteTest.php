<?php

declare(strict_types=1);

namespace Drupal\Tests\mcp_sentinel\Functional;

use Drupal\node\Entity\Node;
use Drupal\rest\Entity\RestResourceConfig;
use Drupal\rest\RestResourceConfigInterface;
use Drupal\Tests\BrowserTestBase;
use Drupal\Tests\content_moderation\Traits\ContentModerationTestTrait;
use Drupal\Tests\mcp_sentinel\Traits\McpEditorialReviewStateTrait;
use Drupal\Tests\mcp_sentinel\Traits\McpGovernedRequestTrait;
use GuzzleHttp\RequestOptions;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;
use Psr\Http\Message\ResponseInterface;

/**
 * JSON:API and REST writes apply the profile moderation ceiling.
 *
 * The workflow transition tool already refuses a target above
 * max_moderation_state. Entity validation is the seam JSON:API and REST
 * always run, so the same ceiling must refuse those writes. The refusal is
 * entity-level: JSON:API's filterByFields() would drop a field-level
 * violation when moderation_state is not in the payload.
 *
 * @group mcp_sentinel
 *
 * @runTestsInSeparateProcesses
 */
#[Group('mcp_sentinel')]
#[RunTestsInSeparateProcesses]
final class McpModerationCeilingWriteTest extends BrowserTestBase {

  use McpGovernedRequestTrait;
  use McpEditorialReviewStateTrait;
  use ContentModerationTestTrait;

  /**
   * {@inheritdoc}
   */
  protected static $modules = [
    'audit_chain',
    'mcp_sentinel',
    'mcp_sentinel_test',
    'node',
    'serialization',
    'jsonapi',
    'rest',
    'basic_auth',
    'workflows',
    'content_moderation',
  ];

  /**
   * {@inheritdoc}
   */
  protected $defaultTheme = 'stark';

  /**
   * Machine name of the moderated content type.
   */
  private const MODERATED_TYPE = 'article';

  /**
   * Shared phrase of the moderation-ceiling refusal.
   */
  private const CEILING_MESSAGE = 'exceeds the maximum permitted state';

  /**
   * A governed agent account that holds every editorial transition.
   *
   * @var \Drupal\user\UserInterface
   */
  private $agent;

  /**
   * {@inheritdoc}
   */
  protected function setUp(): void {
    parent::setUp();
    $this->drupalCreateContentType(['type' => self::MODERATED_TYPE, 'name' => 'Article']);

    $workflow = $this->createEditorialWorkflow();
    $this->addNeedsReviewState($workflow);
    $this->addEntityTypeAndBundleToWorkflow($workflow, 'node', self::MODERATED_TYPE);

    $this->enableRoleFallbackGovernance();
    $this->configureDefaultProfile(allowWrite: TRUE, allowRead: TRUE);

    \Drupal::configFactory()
      ->getEditable('jsonapi.settings')
      ->set('read_only', FALSE)
      ->save();

    // Testing profiles may already import this resource. Load it when present
    // so setUp does not collide on the config entity id.
    $resource = RestResourceConfig::load('entity.node');
    if ($resource === NULL) {
      $resource = RestResourceConfig::create([
        'id' => 'entity.node',
        'plugin_id' => 'entity:node',
      ]);
    }
    $resource->set('granularity', RestResourceConfigInterface::RESOURCE_GRANULARITY);
    $resource->set('configuration', [
      'methods' => ['GET', 'PATCH'],
      'formats' => ['json'],
      'authentication' => ['basic_auth'],
    ]);
    $resource->save();

    $this->agent = $this->createGovernedAgentAccount([
      'access content',
      'create article content',
      'edit any article content',
      'view any unpublished content',
      'use editorial transition create_new_draft',
      'use editorial transition submit_for_review',
      'use editorial transition publish',
      'use editorial transition archive',
      'use editorial transition archived_draft',
      'use editorial transition archived_published',
      'restful get entity:node',
      'restful patch entity:node',
    ]);

    $this->container->get('router.builder')->rebuild();
    $this->drupalGet('/jsonapi/node/article');
  }

  /**
   * Reloads the default revision of a node fresh from storage.
   */
  private function reloadNode(int $id): Node {
    $storage = \Drupal::entityTypeManager()->getStorage('node');
    $storage->resetCache([$id]);
    /** @var \Drupal\node\Entity\Node $node */
    $node = $storage->load($id);
    return $node;
  }

  /**
   * Writes fields on the default profile and clears the entity cache.
   *
   * @param array<string, mixed> $values
   *   Profile field values to write.
   */
  private function setProfile(array $values): void {
    $config = \Drupal::configFactory()
      ->getEditable('mcp_sentinel.mcp_policy_profile.default');
    foreach ($values as $key => $value) {
      $config->set($key, $value);
    }
    $config->save();
    \Drupal::entityTypeManager()->getStorage('mcp_policy_profile')->resetCache();
  }

  /**
   * A saved draft article.
   */
  private function createDraftNode(): Node {
    return $this->drupalCreateNode([
      'type' => self::MODERATED_TYPE,
      'title' => 'Pending page',
      'moderation_state' => 'draft',
    ]);
  }

  /**
   * JSON:API PATCH of a node moderation state.
   */
  private function jsonApiPatchState(Node $node, string $state): ResponseInterface {
    return $this->governedJsonApiRequest(
      'PATCH',
      '/jsonapi/node/article/' . $node->uuid(),
      [
        'data' => [
          'type' => 'node--article',
          'id' => $node->uuid(),
          'attributes' => ['moderation_state' => $state],
        ],
      ],
      NULL,
      $this->agent,
    );
  }

  /**
   * REST PATCH of a node moderation state.
   */
  private function restPatchState(Node $node, string $state): ResponseInterface {
    /** @var \GuzzleHttp\ClientInterface $client */
    // @phpstan-ignore-next-line
    $client = $this->getHttpClient();
    $options = [
      RequestOptions::HEADERS => [
        'Accept' => 'application/json',
        'Content-Type' => 'application/json',
      ],
      RequestOptions::HTTP_ERRORS => FALSE,
      RequestOptions::AUTH => $this->governedBasicAuth($this->agent),
      RequestOptions::QUERY => ['_format' => 'json'],
      RequestOptions::BODY => json_encode([
        'type' => [['target_id' => self::MODERATED_TYPE]],
        'moderation_state' => [['value' => $state]],
      ], JSON_THROW_ON_ERROR),
    ];
    // @phpstan-ignore-next-line
    return $client->request(
      'PATCH',
      $this->buildUrl('/node/' . $node->id()),
      $options,
    );
  }

  /**
   * JSON:API: deny_publish on, ceiling draft, PATCH to needs_review is 422.
   */
  public function testJsonApiPatchToReviewDeniedWhenPublishDenied(): void {
    $this->setProfile([
      'deny_publish' => TRUE,
      'max_moderation_state' => 'draft',
    ]);
    $node = $this->createDraftNode();

    $response = $this->jsonApiPatchState($node, 'needs_review');
    $body = (string) $response->getBody();

    $this->assertSame(422, $response->getStatusCode(),
      'A draft ceiling must refuse JSON:API needs_review. Body: ' . $body);
    $this->assertStringContainsString(self::CEILING_MESSAGE, $body,
      'The 422 body must name the ceiling.');
    $this->assertSame(
      'draft',
      $this->reloadNode((int) $node->id())->get('moderation_state')->value,
      'The node must remain in draft.',
    );
  }

  /**
   * JSON:API: deny_publish off, ceiling draft, PATCH to published is 422.
   */
  public function testJsonApiPatchToPublishedDeniedWhenPublishAllowed(): void {
    $this->setProfile([
      'deny_publish' => FALSE,
      'max_moderation_state' => 'draft',
    ]);
    $node = $this->createDraftNode();

    $response = $this->jsonApiPatchState($node, 'published');
    $body = (string) $response->getBody();

    $this->assertSame(422, $response->getStatusCode(),
      'A draft ceiling must refuse JSON:API published when publishing is allowed. Body: ' . $body);
    $this->assertStringContainsString(self::CEILING_MESSAGE, $body,
      'The 422 body must name the ceiling.');
    $this->assertFalse(
      $this->reloadNode((int) $node->id())->isPublished(),
      'The node must not have been published.',
    );
  }

  /**
   * JSON:API: a PATCH that stays at the ceiling is allowed.
   */
  public function testJsonApiPatchToDraftAllowedAtCeiling(): void {
    $this->setProfile([
      'deny_publish' => TRUE,
      'max_moderation_state' => 'draft',
    ]);
    $node = $this->createDraftNode();

    $response = $this->jsonApiPatchState($node, 'draft');
    $this->assertContains($response->getStatusCode(), [200, 204],
      'Staying at the ceiling must pass. Body: ' . (string) $response->getBody());
  }

  /**
   * JSON:API: no ceiling and publishing allowed, PATCH to published is 200.
   */
  public function testJsonApiPatchToPublishedAllowedWithoutCeiling(): void {
    $this->setProfile([
      'deny_publish' => FALSE,
      'max_moderation_state' => '',
    ]);
    $node = $this->createDraftNode();

    $response = $this->jsonApiPatchState($node, 'published');
    $this->assertContains($response->getStatusCode(), [200, 204],
      'Without a ceiling, an allowed-publish profile must accept published. Body: '
      . (string) $response->getBody());
    $this->assertTrue($this->reloadNode((int) $node->id())->isPublished());
  }

  /**
   * REST: deny_publish on, ceiling draft, PATCH to needs_review is 422.
   */
  public function testRestPatchToReviewDeniedWhenPublishDenied(): void {
    $this->setProfile([
      'deny_publish' => TRUE,
      'max_moderation_state' => 'draft',
    ]);
    $node = $this->createDraftNode();

    $response = $this->restPatchState($node, 'needs_review');
    $body = (string) $response->getBody();

    $this->assertSame(422, $response->getStatusCode(),
      'A draft ceiling must refuse REST needs_review. Body: ' . $body);
    $this->assertStringContainsString(self::CEILING_MESSAGE, $body,
      'The 422 body must name the ceiling.');
    $this->assertSame(
      'draft',
      $this->reloadNode((int) $node->id())->get('moderation_state')->value,
      'The node must remain in draft.',
    );
  }

  /**
   * REST: deny_publish off, ceiling draft, PATCH to published is 422.
   */
  public function testRestPatchToPublishedDeniedWhenPublishAllowed(): void {
    $this->setProfile([
      'deny_publish' => FALSE,
      'max_moderation_state' => 'draft',
    ]);
    $node = $this->createDraftNode();

    $response = $this->restPatchState($node, 'published');
    $body = (string) $response->getBody();

    $this->assertSame(422, $response->getStatusCode(),
      'A draft ceiling must refuse REST published when publishing is allowed. Body: ' . $body);
    $this->assertStringContainsString(self::CEILING_MESSAGE, $body,
      'The 422 body must name the ceiling.');
    $this->assertFalse(
      $this->reloadNode((int) $node->id())->isPublished(),
      'The node must not have been published.',
    );
  }

}
