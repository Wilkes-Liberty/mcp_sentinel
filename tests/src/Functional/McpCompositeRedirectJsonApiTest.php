<?php

declare(strict_types=1);

namespace Drupal\Tests\mcp_sentinel\Functional;

use Drupal\field\Entity\FieldConfig;
use Drupal\field\Entity\FieldStorageConfig;
use Drupal\node\NodeInterface;
use Drupal\paragraphs\Entity\Paragraph;
use Drupal\paragraphs\Entity\ParagraphsType;
use Drupal\Tests\BrowserTestBase;
use Drupal\Tests\content_moderation\Traits\ContentModerationTestTrait;
use Drupal\Tests\mcp_sentinel\Traits\McpGovernedRequestTrait;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;

/**
 * End-to-end JSON:API regression test for the composite-child publish gate.
 *
 * Reproduces and guards GitHub #46: under a deny-publish profile, a direct
 * JSON:API PATCH to a paragraph pinned by a published host's default revision
 * used to mutate the live render in place (an effective publish bypassing
 * moderation). The gate now redirects a redirectable edit to a host draft
 * (leaving the published pin untouched) and denies a non-redirectable one with
 * a 422 — nothing goes live either way.
 *
 * @group mcp_sentinel
 *
 * @runTestsInSeparateProcesses
 */
#[Group('mcp_sentinel')]
#[RunTestsInSeparateProcesses]
final class McpCompositeRedirectJsonApiTest extends BrowserTestBase {

  use McpGovernedRequestTrait;
  use ContentModerationTestTrait;

  /**
   * {@inheritdoc}
   */
  protected static $modules = [
    'audit_chain',
    'mcp_sentinel',
    'mcp_sentinel_test',
    'node',
    'field',
    'serialization',
    'jsonapi',
    'basic_auth',
    'workflows',
    'content_moderation',
    'paragraphs',
    'entity_reference_revisions',
  ];

  /**
   * {@inheritdoc}
   */
  protected $defaultTheme = 'stark';

  /**
   * The paragraph reference field on the host content type.
   */
  private const HOST_FIELD = 'field_paragraphs';

  /**
   * The text field on the paragraph.
   */
  private const PARA_FIELD = 'field_text';

  /**
   * A governed deny-publish agent account.
   *
   * @var \Drupal\user\UserInterface
   */
  private $agent;

  /**
   * {@inheritdoc}
   */
  protected function setUp(): void {
    parent::setUp();

    // A paragraph type with a single text field.
    ParagraphsType::create(['id' => 'capability', 'label' => 'Capability'])->save();
    FieldStorageConfig::create([
      'field_name' => self::PARA_FIELD,
      'entity_type' => 'paragraph',
      'type' => 'string',
    ])->save();
    FieldConfig::create([
      'field_name' => self::PARA_FIELD,
      'entity_type' => 'paragraph',
      'bundle' => 'capability',
      'label' => 'Text',
    ])->save();

    // A 'page' content type with an ERR paragraph field.
    $this->drupalCreateContentType(['type' => 'page', 'name' => 'Page']);
    FieldStorageConfig::create([
      'field_name' => self::HOST_FIELD,
      'entity_type' => 'node',
      'type' => 'entity_reference_revisions',
      'settings' => ['target_type' => 'paragraph'],
      'cardinality' => -1,
    ])->save();
    FieldConfig::create([
      'field_name' => self::HOST_FIELD,
      'entity_type' => 'node',
      'bundle' => 'page',
      'label' => 'Paragraphs',
      'settings' => ['handler' => 'default:paragraph', 'handler_settings' => []],
    ])->save();

    // Put 'page' under the editorial workflow.
    $workflow = $this->createEditorialWorkflow();
    $this->addEntityTypeAndBundleToWorkflow($workflow, 'node', 'page');

    // Governed, deny-publish default profile via the role fallback.
    $this->enableRoleFallbackGovernance();
    $this->configureDefaultProfile(allowWrite: TRUE, allowRead: TRUE);
    \Drupal::configFactory()
      ->getEditable('mcp_sentinel.mcp_policy_profile.default')
      ->set('deny_publish', TRUE)
      ->save();

    // JSON:API defaults to read_only=true; enable writes.
    \Drupal::configFactory()
      ->getEditable('jsonapi.settings')
      ->set('read_only', FALSE)
      ->save();

    $this->agent = $this->createGovernedAgentAccount([
      'access content',
      'create page content',
      'edit any page content',
      'view any unpublished content',
      'use editorial transition create_new_draft',
      'use editorial transition publish',
      'use editorial transition archive',
    ]);

    $this->container->get('router.builder')->rebuild();
    $this->drupalGet('/jsonapi/node/page');
  }

  /**
   * Creates a published page pinning one capability paragraph.
   *
   * @param string $text
   *   The paragraph's initial text.
   * @param string $moderationState
   *   The node's moderation state ('published' by default).
   *
   * @return array{node: \Drupal\node\NodeInterface, paragraph: \Drupal\paragraphs\Entity\Paragraph}
   *   The saved node and paragraph.
   */
  private function createPageWithParagraph(string $text, string $moderationState = 'published'): array {
    $paragraph = Paragraph::create([
      'type' => 'capability',
      self::PARA_FIELD => $text,
    ]);
    $paragraph->save();

    $node = $this->drupalCreateNode([
      'type' => 'page',
      'title' => 'Host page',
      'moderation_state' => $moderationState,
      self::HOST_FIELD => [
        [
          'target_id' => $paragraph->id(),
          'target_revision_id' => $paragraph->getRevisionId(),
        ],
      ],
    ]);

    return ['node' => $node, 'paragraph' => $paragraph];
  }

  /**
   * Reloads a node's default revision fresh from storage.
   *
   * Node-typed rather than generic: every caller here immediately asks a
   * node-specific question (getRevisionId(), isPublished(), getTitle()), and a
   * helper returning the bare EntityInterface just pushes a cast onto each of
   * them.
   *
   * @param int $id
   *   The node ID.
   *
   * @return \Drupal\node\NodeInterface
   *   The reloaded node.
   */
  private function reloadNode(int $id): NodeInterface {
    $storage = \Drupal::entityTypeManager()->getStorage('node');
    $storage->resetCache([$id]);
    /** @var \Drupal\node\NodeInterface $node */
    $node = $storage->load($id);
    return $node;
  }

  /**
   * The text rendered by a node's default (published) revision.
   */
  private function pinnedText(NodeInterface $node): string {
    $storage = \Drupal::entityTypeManager()->getStorage('node');
    /** @var \Drupal\node\NodeInterface $default */
    $default = $storage->loadUnchanged($node->id());
    /** @var \Drupal\entity_reference_revisions\Plugin\Field\FieldType\EntityReferenceRevisionsItem $item */
    $item = $default->get(self::HOST_FIELD)->get(0);
    /** @var \Drupal\Core\Entity\RevisionableStorageInterface $paraStorage */
    $paraStorage = \Drupal::entityTypeManager()->getStorage('paragraph');
    /** @var \Drupal\paragraphs\Entity\Paragraph $pinned */
    $pinned = $paraStorage->loadRevision((int) $item->get('target_revision_id')->getValue());
    return (string) $pinned->get(self::PARA_FIELD)->value;
  }

  /**
   * PATCHing a pinned paragraph is redirected to a host draft; live unchanged.
   *
   * This is the GitHub #46 regression.
   */
  public function testDirectParagraphPatchRedirectsToDraft(): void {
    ['node' => $node, 'paragraph' => $paragraph] = $this->createPageWithParagraph('original');
    $defaultRevisionId = $this->reloadNode((int) $node->id())->getRevisionId();
    $this->assertSame('original', $this->pinnedText($node), 'Sanity: the live page renders the original text.');

    $response = $this->governedJsonApiRequest(
      'PATCH',
      '/jsonapi/paragraph/capability/' . $paragraph->uuid(),
      [
        'data' => [
          'type' => 'paragraph--capability',
          'id' => $paragraph->uuid(),
          'attributes' => [self::PARA_FIELD => 'edited'],
        ],
      ],
      NULL,
      $this->agent,
    );

    $this->assertContains($response->getStatusCode(), [200, 204],
      'A redirectable paragraph edit must succeed. Body: ' . (string) $response->getBody());

    // The published default revision is untouched: still pins the original.
    $this->assertSame('original', $this->pinnedText($node),
      'The live (published) render must be unchanged.');

    // A new draft forward revision now exists on the host, rendering the edit.
    $storage = \Drupal::entityTypeManager()->getStorage('node');
    $latestRevisionId = $storage->getLatestRevisionId($node->id());
    $this->assertNotEquals($defaultRevisionId, $latestRevisionId,
      'A host draft forward revision must have been created.');
    /** @var \Drupal\node\NodeInterface $latest */
    $latest = $storage->loadRevision($latestRevisionId);
    $this->assertSame('draft', $latest->get('moderation_state')->value,
      'The forward revision must be a draft.');
    /** @var \Drupal\Core\Entity\RevisionableStorageInterface $paraStorage */
    $paraStorage = \Drupal::entityTypeManager()->getStorage('paragraph');
    /** @var \Drupal\entity_reference_revisions\Plugin\Field\FieldType\EntityReferenceRevisionsItem $draftItem */
    $draftItem = $latest->get(self::HOST_FIELD)->get(0);
    /** @var \Drupal\paragraphs\Entity\Paragraph $draftPara */
    $draftPara = $paraStorage->loadRevision((int) $draftItem->get('target_revision_id')->getValue());
    $this->assertSame('edited', $draftPara->get(self::PARA_FIELD)->value,
      'The draft revision must carry the edited paragraph text.');
  }

  /**
   * A paragraph edit over a working copy lands in that working copy.
   *
   * Saving a host draft gives each paragraph a new revision, and that revision
   * becomes the paragraph's default. The live host keeps pinning the old one.
   * A direct paragraph write then edits the draft's revision: no second host
   * draft is built from live, the working copy keeps its own edits, and the
   * live render does not change.
   */
  public function testParagraphEditOverWorkingCopyLandsInDraft(): void {
    ['node' => $node, 'paragraph' => $paragraph] = $this->createPageWithParagraph('original');
    $storage = \Drupal::entityTypeManager()->getStorage('node');
    /** @var \Drupal\node\NodeInterface $working */
    $working = $storage->loadUnchanged($node->id());
    $working->setNewRevision(TRUE);
    $working->isDefaultRevision(FALSE);
    $working->setTitle('Working copy title');
    $working->set('moderation_state', 'draft');
    $working->save();
    $workingRevisionId = (string) $working->getRevisionId();

    $response = $this->governedJsonApiRequest(
      'PATCH',
      '/jsonapi/paragraph/capability/' . $paragraph->uuid(),
      [
        'data' => [
          'type' => 'paragraph--capability',
          'id' => $paragraph->uuid(),
          'attributes' => [self::PARA_FIELD => 'edited'],
        ],
      ],
      NULL,
      $this->agent,
    );

    $this->assertContains($response->getStatusCode(), [200, 204], (string) $response->getBody());
    $this->assertSame('original', $this->pinnedText($node),
      'The live render must be unchanged.');
    $storage->resetCache([$node->id()]);
    $this->assertSame($workingRevisionId, (string) $storage->getLatestRevisionId($node->id()),
      'No second host draft may be built over the working copy.');
    /** @var \Drupal\node\NodeInterface $latest */
    $latest = $storage->loadRevision($workingRevisionId);
    $this->assertSame('Working copy title', $latest->getTitle(),
      'The working copy must keep its edits.');
    /** @var \Drupal\Core\Entity\RevisionableStorageInterface $paraStorage */
    $paraStorage = \Drupal::entityTypeManager()->getStorage('paragraph');
    $paraStorage->resetCache();
    /** @var \Drupal\paragraphs\Entity\Paragraph $draftPara */
    $draftPara = $paraStorage->loadRevision((int) $latest->get(self::HOST_FIELD)->target_revision_id);
    $this->assertSame('edited', $draftPara->get(self::PARA_FIELD)->value,
      'The edit must land in the working copy.');
  }

  /**
   * A paragraph pinned by a published UNMODERATED host is denied with a 422.
   *
   * No safe draft state exists, so the edit cannot be redirected; it must be
   * refused rather than mutated in place.
   */
  public function testUnmoderatedHostPinDenied(): void {
    // A second, unmoderated content type hosting paragraphs.
    $this->drupalCreateContentType(['type' => 'brochure', 'name' => 'Brochure']);
    FieldConfig::create([
      'field_name' => self::HOST_FIELD,
      'entity_type' => 'node',
      'bundle' => 'brochure',
      'label' => 'Paragraphs',
      'settings' => ['handler' => 'default:paragraph', 'handler_settings' => []],
    ])->save();
    $agent = $this->createGovernedAgentAccount([
      'access content',
      'edit any brochure content',
      'view any unpublished content',
    ]);
    $this->container->get('router.builder')->rebuild();

    $paragraph = Paragraph::create(['type' => 'capability', self::PARA_FIELD => 'original']);
    $paragraph->save();
    $node = $this->drupalCreateNode([
      'type' => 'brochure',
      'title' => 'Flyer',
      'status' => 1,
      self::HOST_FIELD => [
        ['target_id' => $paragraph->id(), 'target_revision_id' => $paragraph->getRevisionId()],
      ],
    ]);

    $response = $this->governedJsonApiRequest(
      'PATCH',
      '/jsonapi/paragraph/capability/' . $paragraph->uuid(),
      [
        'data' => [
          'type' => 'paragraph--capability',
          'id' => $paragraph->uuid(),
          'attributes' => [self::PARA_FIELD => 'edited'],
        ],
      ],
      NULL,
      $agent,
    );

    $this->assertSame(422, $response->getStatusCode(),
      'A pinned paragraph with no safe draft state must be denied. Body: ' . (string) $response->getBody());

    // The paragraph must be unchanged in place.
    $paraStorage = \Drupal::entityTypeManager()->getStorage('paragraph');
    $paraStorage->resetCache([$paragraph->id()]);
    /** @var \Drupal\paragraphs\Entity\Paragraph $reloadedPara */
    $reloadedPara = $paraStorage->loadUnchanged($paragraph->id());
    $this->assertSame('original', $reloadedPara->get(self::PARA_FIELD)->value,
      'The pinned paragraph must not have been mutated.');
    $this->assertSame('original', $this->pinnedText($node),
      'The live render must be unchanged.');
  }

  /**
   * The per-type allow_publish opt-out permits in-place paragraph edits.
   */
  public function testAllowPublishOptOutMutatesInPlace(): void {
    \Drupal::configFactory()
      ->getEditable('mcp_sentinel.mcp_policy_profile.default')
      ->set('entity_rules.paragraph.allow_publish', TRUE)
      ->save();

    ['node' => $node, 'paragraph' => $paragraph] = $this->createPageWithParagraph('original');

    $response = $this->governedJsonApiRequest(
      'PATCH',
      '/jsonapi/paragraph/capability/' . $paragraph->uuid(),
      [
        'data' => [
          'type' => 'paragraph--capability',
          'id' => $paragraph->uuid(),
          'attributes' => [self::PARA_FIELD => 'edited'],
        ],
      ],
      NULL,
      $this->agent,
    );

    $this->assertContains($response->getStatusCode(), [200, 204],
      'With allow_publish, the edit is permitted. Body: ' . (string) $response->getBody());
    $this->assertSame('edited', $this->pinnedText($node),
      'With the opt-out, the in-place edit applies to the live render.');
  }

  /**
   * A governed node PATCH cascading to its paragraphs is not redirected.
   *
   * The host-cascade exemption must stand: editing the node in place (a
   * non-publish field) does not fork a draft off the paragraph write.
   */
  public function testHostCascadeNotRedirected(): void {
    ['node' => $node] = $this->createPageWithParagraph('original');

    $response = $this->governedJsonApiRequest(
      'PATCH',
      '/jsonapi/node/page/' . $node->uuid(),
      [
        'data' => [
          'type' => 'node--page',
          'id' => $node->uuid(),
          'attributes' => ['title' => 'Host page (edited)'],
        ],
      ],
      NULL,
      $this->agent,
    );

    // #3613146 overturned the in-place allowance this test used to ride on:
    // a direct edit of the published host is publish-class and refused. The
    // point of THIS test survives unchanged — the composite redirect must not
    // fire on a host cascade — so assert the refusal comes from the publish
    // gate (not the composite-redirect denial), nothing changed, and no
    // forward draft was forked by the redirect orchestrator.
    $body = (string) $response->getBody();
    $this->assertSame(422, $response->getStatusCode(),
      'An in-place edit of the published host is publish-class and refused (#3613146). Body: ' . $body);
    $this->assertStringContainsString('replace the live revision', $body,
      'The refusal must come from the publish gate.');
    $this->assertStringNotContainsString('pinned by published content', $body,
      'The composite-redirect denial must not fire for a direct host edit.');

    $default = $this->reloadNode((int) $node->id());
    $this->assertTrue($default->isPublished(), 'The host must stay published.');
    $this->assertSame('Host page', $default->getTitle(),
      'The live revision must be untouched.');
    $storage = \Drupal::entityTypeManager()->getStorage('node');
    $this->assertEquals($default->getRevisionId(), $storage->getLatestRevisionId($node->id()),
      'No forward draft revision should be forked by a refused host edit.');
  }

}
