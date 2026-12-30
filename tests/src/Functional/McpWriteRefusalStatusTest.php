<?php

declare(strict_types=1);

namespace Drupal\Tests\mcp_sentinel\Functional;

use Drupal\mcp_sentinel\Entity\McpPolicyProfile;
use Drupal\mcp_sentinel\Service\McpDenyExplainer;
use Drupal\mcp_sentinel\Service\McpWritePreconditions;
use Drupal\node\NodeInterface;
use Drupal\Tests\BrowserTestBase;
use Drupal\Tests\mcp_sentinel\Traits\McpGovernedRequestTrait;
use Drupal\user\Entity\Role;
use Drupal\user\UserInterface;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;

/**
 * HTTP status of a JSON:API write that an entity hook refuses (#3650506).
 *
 * Failure modes covered:
 *  - The refusal is an exception, so the caller gets a 500 and reads it as a
 *    broken server.
 *  - The document names the internal rule code.
 *  - Setting a status loses the audit row or lets the write through.
 *  - The new status also covers an unrelated error, or an ungoverned write.
 *
 * @group mcp_sentinel
 *
 * @runTestsInSeparateProcesses
 */
#[Group('mcp_sentinel')]
#[RunTestsInSeparateProcesses]
final class McpWriteRefusalStatusTest extends BrowserTestBase {

  use McpGovernedRequestTrait;

  /**
   * Permissions of both the governed and the ungoverned account.
   */
  private const PERMISSIONS = [
    'access content',
    'create article content',
    'edit any article content',
    'delete any article content',
  ];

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
   * The node written to.
   */
  private NodeInterface $node;

  /**
   * {@inheritdoc}
   */
  protected function setUp(): void {
    parent::setUp();
    $this->drupalCreateContentType(['type' => 'article', 'name' => 'Article']);
    $this->node = $this->drupalCreateNode(['type' => 'article', 'title' => 'Before']);
    if (!Role::load('mcp_api')) {
      Role::create(['id' => 'mcp_api', 'label' => 'MCP API'])->save();
    }
    \Drupal::configFactory()->getEditable('jsonapi.settings')
      ->set('read_only', FALSE)->save();
    $this->enableRoleFallbackGovernance();
    $this->agent = $this->createGovernedAgentAccount(self::PERMISSIONS);
    $this->setProfile([]);
    $this->container->get('router.builder')->rebuild();
  }

  /**
   * A delete of content locked by someone else is a conflict.
   */
  public function testLockedDeleteIsConflict(): void {
    $this->lockNode();
    $this->assertRefused('DELETE', 409, McpWritePreconditions::LOCK_CONFLICT_MESSAGE, 'content_lock_conflict');
  }

  /**
   * An update of locked content stays a validation error.
   */
  public function testLockedUpdateStaysValidationError(): void {
    $this->lockNode();
    [$status, $body] = $this->write('PATCH');
    $this->assertSame(422, $status, $body);
    $this->assertStringContainsString(McpWritePreconditions::LOCK_CONFLICT_MESSAGE, $body);
    $this->assertNodeUnchanged();
  }

  /**
   * A lock taken after validation gives the same status as one before it.
   */
  public function testLockTakenAfterValidation(): void {
    \Drupal::state()->set('mcp_sentinel_test.presave', 'lock');
    $this->assertRefused('PATCH', 422, McpWritePreconditions::LOCK_CONFLICT_MESSAGE, 'content_lock_conflict');
  }

  /**
   * A write whose evidence cannot be recorded is refused without the rule.
   *
   * The test site has no signing key, so the chain cannot give keyed evidence.
   */
  public function testEvidenceVetoIsForbidden(): void {
    $this->setProfile(['evidence_required_actions' => ['entity_write', 'entity_delete']]);
    foreach (['DELETE', 'PATCH', 'POST'] as $method) {
      $body = $this->assertRefused($method, 403, McpDenyExplainer::CALLER_MESSAGE, 'evidence_veto');
      $this->assertStringNotContainsStringIgnoringCase('evidence', $body, $method);
    }
  }

  /**
   * An unrelated error on a governed write is still a server error.
   */
  public function testUnrelatedErrorStaysServerError(): void {
    \Drupal::state()->set('mcp_sentinel_test.presave', 'fail');
    [$status, $body] = $this->write('PATCH');
    $this->assertSame(500, $status, $body);
    $this->assertStringContainsString('Unrelated failure.', $body);
  }

  /**
   * Neither rule applies to an ungoverned account.
   */
  public function testUngovernedWritesAreUnaffected(): void {
    $this->setProfile(['evidence_required_actions' => ['entity_write', 'entity_delete']]);
    $this->lockNode();
    $account = $this->drupalCreateUser(self::PERMISSIONS);
    $this->agent = $account;
    $this->assertSame(200, $this->write('PATCH')[0]);
    $this->assertSame(204, $this->write('DELETE')[0]);
    $this->assertSame([], $this->auditRows('content_lock_conflict'));
    $this->assertSame([], $this->auditRows('evidence_veto'));
  }

  /**
   * Asserts one refused write: status, message, one audit row, no change.
   *
   * @return string
   *   The response body.
   */
  private function assertRefused(string $method, int $status, string $detail, string $operation): string {
    $before = count($this->auditRows($operation));
    [$actual, $body] = $this->write($method);
    $this->assertSame($status, $actual, $body);
    $errors = json_decode($body, TRUE)['errors'];
    $this->assertCount(1, $errors);
    $this->assertSame($detail, $errors[0]['detail']);
    $this->assertStringNotContainsString($operation, $body);
    $this->assertCount($before + 1, $this->auditRows($operation), "$method writes one $operation row.");
    $this->assertNodeUnchanged();
    return $body;
  }

  /**
   * Sends one write to the node, or a new node for POST.
   *
   * @return array{int, string}
   *   Status and body.
   */
  private function write(string $method): array {
    $path = '/jsonapi/node/article';
    $data = ['type' => 'node--article', 'attributes' => ['title' => 'After']];
    if ($method !== 'POST') {
      $path .= '/' . $this->node->uuid();
      $data['id'] = $this->node->uuid();
    }
    $response = $this->governedJsonApiRequest($method, $path, $method === 'DELETE' ? [] : ['data' => $data], NULL, $this->agent);
    return [$response->getStatusCode(), (string) $response->getBody()];
  }

  /**
   * Asserts that the site still holds the one node, with its first title.
   */
  private function assertNodeUnchanged(): void {
    $storage = \Drupal::entityTypeManager()->getStorage('node');
    $storage->resetCache();
    $titles = array_map(static fn ($node) => $node->label(), $storage->loadMultiple());
    $this->assertSame([$this->node->id() => 'Before'], $titles);
  }

  /**
   * Locks the node for an account that is not the agent.
   */
  private function lockNode(): void {
    $owner = $this->drupalCreateUser();
    $this->container->get('current_user')->setAccount($owner);
    $this->container->get('mcp_sentinel.content_lock')->lock('node', (string) $this->node->id(), 'test');
  }

  /**
   * Sets a default profile that permits writes and deletes.
   *
   * @param array<string, mixed> $values
   *   More profile values.
   */
  private function setProfile(array $values): void {
    $this->configureDefaultProfile(TRUE);
    $profile = McpPolicyProfile::load('default');
    $this->assertInstanceOf(McpPolicyProfile::class, $profile);
    $values += ['allow_delete' => TRUE, 'deny_publish' => FALSE];
    foreach ($values as $key => $value) {
      $profile->set($key, $value);
    }
    $profile->save();
  }

  /**
   * IDs of the audit rows for an operation.
   *
   * @return list<string>
   *   Row IDs.
   */
  private function auditRows(string $operation): array {
    return array_values($this->container->get('database')
      ->select('audit_chain_log', 'l')
      ->fields('l', ['id'])
      ->condition('l.operation', $operation)
      ->execute()
      ->fetchCol());
  }

}
