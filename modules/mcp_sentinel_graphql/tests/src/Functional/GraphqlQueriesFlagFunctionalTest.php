<?php

declare(strict_types=1);

namespace Drupal\Tests\mcp_sentinel_graphql\Functional;

use Drupal\graphql\Entity\Server;
use Drupal\mcp_sentinel\Entity\McpPolicyProfile;
use Drupal\mcp_sentinel\Service\McpDenyExplainer;
use Drupal\Tests\BrowserTestBase;
use Drupal\Tests\mcp_sentinel\Traits\McpGovernedRequestTrait;
use Drupal\user\Entity\Role;
use GuzzleHttp\RequestOptions;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;
use Psr\Http\Message\ResponseInterface;

/**
 * GraphQL requests over HTTP when the profile refuses GraphQL (#3650476).
 *
 * Failure modes covered:
 *  - An invalid document is answered with validation errors that name schema
 *    fields, although no query is allowed.
 *  - A batch, or an invalid document, is refused without a denial row.
 *  - A GET response in the dynamic page cache is served after the refusal
 *    should apply.
 *  - Traffic that is not governed is refused too.
 *
 * @group mcp_sentinel
 * @group mcp_sentinel_graphql
 *
 * @runTestsInSeparateProcesses
 */
#[Group('mcp_sentinel')]
#[Group('mcp_sentinel_graphql')]
#[RunTestsInSeparateProcesses]
final class GraphqlQueriesFlagFunctionalTest extends BrowserTestBase {

  use McpGovernedRequestTrait;

  /**
   * {@inheritdoc}
   */
  protected static $modules = [
    'audit_chain',
    'mcp_sentinel',
    'mcp_sentinel_test',
    'mcp_sentinel_graphql',
    'node',
    'serialization',
    'jsonapi',
    'typed_data',
    'graphql',
    'graphql_compose',
    'dynamic_page_cache',
  ];

  /**
   * {@inheritdoc}
   */
  protected $defaultTheme = 'stark';

  /**
   * {@inheritdoc}
   */
  protected function setUp(): void {
    if (!class_exists(Server::class)) {
      $this->markTestSkipped('The graphql module is not available.');
    }
    parent::setUp();
    if (!Role::load('mcp_api')) {
      Role::create(['id' => 'mcp_api', 'label' => 'MCP API'])->save();
    }
    $this->enableRoleFallbackGovernance();
    \Drupal::configFactory()->getEditable('mcp_sentinel.settings')
      ->set('audit_log_reads', FALSE)->save();
    $this->configureDefaultProfile(TRUE, TRUE, [], 0, TRUE, TRUE);
    $role = Role::load('mcp_api');
    $this->assertInstanceOf(Role::class, $role);
    $role->grantPermission('execute graphql_compose_server arbitrary graphql requests');
    $role->grantPermission('access content');
    $role->save();
    $this->drupalLogin($this->createGovernedAgentAccount());
  }

  /**
   * With the flag off, a request is refused once and never parsed.
   */
  public function testRequestIsRefusedBeforeParsing(): void {
    $typo = ['query' => '{ __schemas { types { name } } }'];
    $this->assertStringContainsString('__schema', (string) $this->send($typo)->getBody());
    $this->assertSame('Query', $this->decode($this->send(['query' => '{ __typename }']))['data']['__typename']);

    $this->setQueries(FALSE);
    $batch = [['query' => '{ __typename }'], ['query' => '{ a: __typename }']];
    foreach (['query' => ['query' => '{ __typename }'], 'invalid' => $typo, 'batch' => $batch] as $label => $json) {
      $before = $this->deniedAccessCount();
      $this->assertRefused($this->send($json), $label);
      $this->assertSame($before + 1, $this->deniedAccessCount(), $label);
    }
  }

  /**
   * A cached GET response is not served to a refused request.
   *
   * The same account is ungoverned first and governed second, so nothing but
   * governance separates the two requests.
   */
  public function testCachedGetIsNotServedWhenRefused(): void {
    $this->setQueries(FALSE);
    $this->setFallback(FALSE);
    $this->assertSame(200, $this->get()->getStatusCode());
    $hit = $this->get();
    $this->assertSame('Query', $this->decode($hit)['data']['__typename']);
    $this->assertSame(['HIT'], $hit->getHeader('X-Drupal-Dynamic-Cache'), 'The test needs a warm cache.');

    $this->setFallback(TRUE);
    $this->assertRefused($this->get(), 'governed');

    $this->setFallback(FALSE);
    $this->assertSame(200, $this->get()->getStatusCode(), 'The refusal must not be cached.');
  }

  /**
   * Turns governance of the account on or off, leaving cached responses alone.
   */
  private function setFallback(bool $on): void {
    $storage = $this->container->get('config.storage');
    $data = $storage->read('mcp_sentinel.settings');
    $this->assertIsArray($data);
    $data['governed_role_fallback'] = $on;
    $storage->write('mcp_sentinel.settings', $data);
  }

  /**
   * Sets allow_graphql_queries on the default profile.
   */
  private function setQueries(bool $on): void {
    $profile = McpPolicyProfile::load('default');
    $this->assertInstanceOf(McpPolicyProfile::class, $profile);
    $profile->set('allow_graphql_queries', $on)->save();
  }

  /**
   * Asserts a 403 with the fixed caller message and nothing else.
   */
  private function assertRefused(ResponseInterface $response, string $label): void {
    $this->assertSame(403, $response->getStatusCode(), $label . ': ' . $response->getBody());
    $this->assertSame(['message' => McpDenyExplainer::CALLER_MESSAGE], $this->decode($response), $label);
  }

  /**
   * POSTs a GraphQL document with the login session.
   *
   * @param array<mixed> $json
   *   One operation or a batch.
   */
  private function send(array $json): ResponseInterface {
    return $this->getHttpClient()->request('POST', $this->buildUrl('/graphql', ['absolute' => TRUE]), [
      RequestOptions::HTTP_ERRORS => FALSE,
      RequestOptions::COOKIES => $this->getSessionCookies(),
      RequestOptions::HEADERS => ['Accept' => 'application/json'],
      RequestOptions::JSON => $json,
    ]);
  }

  /**
   * GETs a GraphQL query with the login session.
   */
  private function get(): ResponseInterface {
    return $this->getHttpClient()->request('GET', $this->buildUrl('/graphql', [
      'absolute' => TRUE,
      'query' => ['query' => '{ __typename }'],
    ]), [
      RequestOptions::HTTP_ERRORS => FALSE,
      RequestOptions::COOKIES => $this->getSessionCookies(),
      RequestOptions::HEADERS => ['Accept' => 'application/json'],
    ]);
  }

  /**
   * Decodes a response body.
   *
   * @return array<string, mixed>
   *   The document.
   */
  private function decode(ResponseInterface $response): array {
    return (array) json_decode((string) $response->getBody(), TRUE);
  }

  /**
   * Counts denied_access rows.
   */
  private function deniedAccessCount(): int {
    return (int) $this->container->get('database')
      ->select('audit_chain_log', 'l')
      ->condition('l.operation', 'denied_access')
      ->countQuery()
      ->execute()
      ->fetchField();
  }

}
