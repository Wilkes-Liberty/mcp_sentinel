<?php

declare(strict_types=1);

namespace Drupal\Tests\mcp_sentinel\Functional;

use Drupal\mcp_sentinel\Entity\McpPolicyProfile;
use Drupal\node\NodeInterface;
use Drupal\Tests\BrowserTestBase;
use Drupal\Tests\mcp_sentinel\Traits\McpGovernedRequestTrait;
use Drupal\user\UserInterface;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;

/**
 * The dynamic page cache does not answer governed JSON:API requests.
 *
 * Failure modes covered:
 *  - A repeated read is a cache hit, so it costs no request or page budget.
 *  - A response cached for a permitted client IP is served to another IP.
 *  - A response cached for an ungoverned request answers a governed one.
 *  - Ungoverned requests lose the cache too.
 */
#[Group('mcp_sentinel')]
#[RunTestsInSeparateProcesses]
final class McpGovernedReadGateCacheTest extends BrowserTestBase {

  use McpGovernedRequestTrait;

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
   * A published node.
   */
  private NodeInterface $node;

  /**
   * {@inheritdoc}
   */
  protected function setUp(): void {
    parent::setUp();
    $this->drupalCreateContentType(['type' => 'article', 'name' => 'Article']);
    $this->drupalCreateContentType(['type' => 'empty', 'name' => 'Empty']);
    $this->node = $this->drupalCreateNode(['type' => 'article']);
    $this->enableRoleFallbackGovernance();
    $this->agent = $this->createGovernedAgentAccount(['access content']);
    $this->container->get('router.builder')->rebuild();
  }

  /**
   * Repeating one read uses up the request budget.
   */
  public function testRepeatedReadCostsRequestBudget(): void {
    $this->setProfile(['rate_limit_requests' => 2, 'rate_limit_window' => 3600]);
    $path = '/jsonapi/node/article/' . $this->node->uuid();
    $this->assertSame([200, 200, 429], [$this->get($path)[0], $this->get($path)[0], $this->get($path)[0]]);
  }

  /**
   * Repeating one collection read uses up the page budget.
   */
  public function testRepeatedCollectionCostsPageBudget(): void {
    \Drupal::configFactory()->getEditable('mcp_sentinel.settings')
      ->set('read_budget_defaults.pages', 1)
      ->set('read_budget_defaults.page_window', 3600)
      ->save();
    $this->setProfile([]);
    $path = '/jsonapi/node/article';
    $this->assertSame([200, 429], [$this->get($path)[0], $this->get($path)[0]]);
  }

  /**
   * A response built for a permitted IP is not served to another IP.
   */
  public function testAllowlistAppliesToRepeatedRead(): void {
    $this->setProfile(['allowed_ips' => ['127.0.0.1', '::1', '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16']]);
    // An empty collection carries no entity access cacheability.
    $paths = ['/jsonapi/node/article', '/jsonapi/node/empty'];
    foreach ($paths as $path) {
      $this->assertSame(200, $this->get($path)[0], $path);
    }
    // Change the list without invalidating caches. To the gate this is the
    // same as a request from an address outside the list.
    $this->writeRaw('mcp_sentinel.mcp_policy_profile.default', 'allowed_ips', ['203.0.113.1']);
    foreach ($paths as $path) {
      $this->assertSame(403, $this->get($path)[0], $path);
    }
  }

  /**
   * Ungoverned reads stay cached, and their entries do not answer the agent.
   */
  public function testUngovernedCacheIsKeptAndNotShared(): void {
    $this->setProfile([]);
    $path = '/jsonapi/node/empty';
    \Drupal::configFactory()->getEditable('mcp_sentinel.settings')
      ->set('governed_role_fallback', FALSE)->save();
    $this->assertSame([200, 'MISS'], $this->get($path));
    $this->assertSame([200, 'HIT'], $this->get($path));

    $this->writeRaw('mcp_sentinel.settings', 'governed_role_fallback', TRUE);
    [$status, $cache] = $this->get($path);
    $this->assertSame(200, $status);
    $this->assertStringStartsWith('UNCACHEABLE', $cache);
  }

  /**
   * GETs a path as the agent account.
   *
   * @return array{int, string}
   *   Status and dynamic page cache header.
   */
  private function get(string $path): array {
    $response = $this->governedJsonApiRequest('GET', $path, [], NULL, $this->agent);
    return [$response->getStatusCode(), $response->getHeaderLine('X-Drupal-Dynamic-Cache')];
  }

  /**
   * Sets values on a default profile that permits reads.
   *
   * @param array<string, mixed> $values
   *   Profile values.
   */
  private function setProfile(array $values): void {
    $this->configureDefaultProfile();
    $profile = McpPolicyProfile::load('default');
    $this->assertInstanceOf(McpPolicyProfile::class, $profile);
    foreach ($values as $key => $value) {
      $profile->set($key, $value);
    }
    $profile->save();
  }

  /**
   * Writes one config value without invalidating cached responses.
   */
  private function writeRaw(string $name, string $key, mixed $value): void {
    $storage = $this->container->get('config.storage');
    $data = $storage->read($name);
    $this->assertIsArray($data);
    $data[$key] = $value;
    $storage->write($name, $data);
  }

}
