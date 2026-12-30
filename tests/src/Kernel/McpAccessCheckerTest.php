<?php

declare(strict_types=1);

namespace Drupal\Tests\mcp_sentinel\Kernel;

use Drupal\Core\Access\AccessResultForbidden;
use Drupal\key\Entity\Key;
use Drupal\KernelTests\KernelTestBase;
use Drupal\mcp_sentinel\Entity\McpPolicyProfile;
use Drupal\mcp_sentinel\Service\McpAccessChecker;
use Drupal\mcp_sentinel\Service\McpDenyExplainer;
use Drupal\mcp_sentinel\Service\McpPolicyBundleRegistry;
use Drupal\mcp_sentinel\Value\McpCanonicalJson;
use Drupal\Tests\mcp_sentinel\Traits\McpAuditSchemaTestTrait;
use Drupal\node\Entity\Node;
use Drupal\node\Entity\NodeType;
use Drupal\taxonomy\Entity\Term;
use Drupal\taxonomy\Entity\Vocabulary;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;

/**
 * @coversDefaultClass \Drupal\mcp_sentinel\Service\McpAccessChecker
 * @group mcp_sentinel
 *
 * @runTestsInSeparateProcesses
 */
#[Group('mcp_sentinel')]
#[RunTestsInSeparateProcesses]
final class McpAccessCheckerTest extends KernelTestBase {

  use McpAuditSchemaTestTrait;

  /**
   * {@inheritdoc}
   */
  protected static $modules = [
    'system', 'user', 'field', 'filter', 'text', 'file', 'node',
    'serialization', 'jsonapi', 'tool', 'key',
    'image', 'options', 'path_alias', 'consumers', 'simple_oauth',
    'encrypt', 'taxonomy',
    'audit_chain',
    'mcp_sentinel',
  ];

  /**
   * A node used across the access assertions.
   */
  private Node $node;

  /**
   * A taxonomy term used by the per-entity-type override assertions.
   */
  private Term $term;

  /**
   * {@inheritdoc}
   */
  protected function setUp(): void {
    parent::setUp();
    $this->installEntitySchema('user');
    $this->installEntitySchema('node');
    $this->installEntitySchema('taxonomy_term');
    $this->installConfig(['mcp_sentinel']);
    NodeType::create(['type' => 'article', 'name' => 'Article'])->save();
    $this->node = Node::create(['type' => 'article', 'title' => 'Test']);
    Vocabulary::create(['vid' => 'tags', 'name' => 'Tags'])->save();
    $this->term = Term::create(['vid' => 'tags', 'name' => 'Term']);
  }

  /**
   * Returns the access checker service.
   */
  private function checker(): McpAccessChecker {
    return $this->container->get('mcp_sentinel.access_checker');
  }

  /**
   * Creates an unsaved policy profile with the given values.
   *
   * @param array $values
   *   Profile field values to set beyond the required id/label.
   *
   * @return \Drupal\mcp_sentinel\Entity\McpPolicyProfile
   *   The unsaved profile entity.
   */
  private function profile(array $values): McpPolicyProfile {
    return McpPolicyProfile::create(['id' => 'p', 'label' => 'P'] + $values);
  }

  /**
   * Sets the master enabled flag in config.
   */
  private function setMaster(bool $enabled): void {
    $this->config('mcp_sentinel.settings')->set('enabled', $enabled)->save();
  }

  /**
   * @covers ::checkEntityAccess
   */
  public function testDisabledForbidsEverything(): void {
    $this->setMaster(FALSE);
    $p = $this->profile(['allow_write' => TRUE]);
    $this->assertTrue(
      $this->checker()->checkEntityAccess($this->node, 'update', $p)->isForbidden()
    );
  }

  /**
   * @covers ::checkEntityAccess
   */
  public function testDeniedEntityType(): void {
    $this->setMaster(TRUE);
    $p = $this->profile(['denied_entity_types' => ['node'], 'allow_write' => TRUE]);
    $this->assertTrue(
      $this->checker()->checkEntityAccess($this->node, 'update', $p)->isForbidden()
    );
  }

  /**
   * @covers ::checkEntityAccess
   */
  public function testAllowlistExcludesOthers(): void {
    $this->setMaster(TRUE);
    $p = $this->profile([
      'allowed_entity_types' => ['taxonomy_term'],
      'allow_write' => TRUE,
    ]);
    $this->assertTrue(
      $this->checker()->checkEntityAccess($this->node, 'update', $p)->isForbidden()
    );
  }

  /**
   * @covers ::checkEntityAccess
   */
  public function testReadGate(): void {
    $this->setMaster(TRUE);
    $deny = $this->profile(['allow_read' => FALSE]);
    $this->assertTrue(
      $this->checker()->checkEntityAccess($this->node, 'view', $deny)->isForbidden()
    );
    $allow = $this->profile(['allow_read' => TRUE]);
    $this->assertFalse(
      $this->checker()->checkEntityAccess($this->node, 'view', $allow)->isForbidden()
    );
  }

  /**
   * @covers ::checkEntityAccess
   */
  public function testWriteAndDeleteGates(): void {
    $this->setMaster(TRUE);
    $off = $this->profile(['allow_write' => FALSE, 'allow_delete' => FALSE]);
    $this->assertTrue(
      $this->checker()->checkEntityAccess($this->node, 'create', $off)->isForbidden()
    );
    $this->assertTrue(
      $this->checker()->checkEntityAccess($this->node, 'update', $off)->isForbidden()
    );
    $this->assertTrue(
      $this->checker()->checkEntityAccess($this->node, 'delete', $off)->isForbidden()
    );
    $on = $this->profile(['allow_write' => TRUE, 'allow_delete' => TRUE]);
    $this->assertFalse(
      $this->checker()->checkEntityAccess($this->node, 'update', $on)->isForbidden()
    );
    $this->assertFalse(
      $this->checker()->checkEntityAccess($this->node, 'delete', $on)->isForbidden()
    );
  }

  /**
   * A per-entity-type delete override opens that type only.
   *
   * With the global delete gate off and an entity_rules override granting
   * delete for taxonomy_term, a term delete is permitted while a node delete
   * stays forbidden — the global no-delete guarantee holds for other types.
   *
   * @covers ::checkEntityAccess
   */
  public function testPerTypeDeleteOverrideAllowsTaxonomyButNotNode(): void {
    $this->setMaster(TRUE);
    $p = $this->profile([
      'allow_write' => TRUE,
      'allow_delete' => FALSE,
      'entity_rules' => ['taxonomy_term' => ['allow_delete' => TRUE]],
    ]);
    $this->assertFalse(
      $this->checker()->checkEntityAccess($this->term, 'delete', $p)->isForbidden(),
      'A per-type override must permit deleting the named entity type.'
    );
    $this->assertTrue(
      $this->checker()->checkEntityAccess($this->node, 'delete', $p)->isForbidden(),
      'Types without an override must stay delete-denied under the global flag.'
    );
  }

  /**
   * Without entity_rules, deletes follow the global allow_delete flag.
   *
   * @covers ::checkEntityAccess
   */
  public function testNoEntityRulesFollowsGlobalDelete(): void {
    $this->setMaster(TRUE);
    $off = $this->profile(['allow_delete' => FALSE]);
    $this->assertTrue(
      $this->checker()->checkEntityAccess($this->term, 'delete', $off)->isForbidden(),
      'With no override and global delete off, a term delete is forbidden.'
    );
    $on = $this->profile(['allow_delete' => TRUE]);
    $this->assertFalse(
      $this->checker()->checkEntityAccess($this->term, 'delete', $on)->isForbidden(),
      'With no override and global delete on, a term delete is permitted.'
    );
  }

  /**
   * The per-type resolver overrides a present type and falls back otherwise.
   *
   * @covers \Drupal\mcp_sentinel\Entity\McpPolicyProfile::allowsDeleteForEntityType
   * @covers \Drupal\mcp_sentinel\Entity\McpPolicyProfile::allowsWriteForEntityType
   */
  public function testEntityRuleResolverFallback(): void {
    $p = $this->profile([
      'allow_write' => TRUE,
      'allow_delete' => FALSE,
      'entity_rules' => [
        'taxonomy_term' => ['allow_delete' => TRUE],
        'node' => ['allow_write' => FALSE],
      ],
    ]);
    // Delete: present override wins; absent type falls back to the global flag.
    $this->assertTrue($p->allowsDeleteForEntityType('taxonomy_term'));
    $this->assertFalse($p->allowsDeleteForEntityType('media'));
    // Write: present override wins; absent type falls back to the global flag.
    $this->assertFalse($p->allowsWriteForEntityType('node'));
    $this->assertTrue($p->allowsWriteForEntityType('media'));
  }

  /**
   * Create is forbidden when the write gate is off (create is a write).
   *
   * @covers ::checkCreateAccess
   */
  public function testCreateBlockedWhenWriteGateOff(): void {
    $this->setMaster(TRUE);
    $off = $this->profile(['allow_write' => FALSE]);
    $this->assertTrue(
      $this->checker()->checkCreateAccess('node', $off)->isForbidden(),
      'Create must be forbidden when allow_write is FALSE.'
    );
  }

  /**
   * Create is permitted when the write gate is on and the type is allowed.
   *
   * @covers ::checkCreateAccess
   */
  public function testCreateAllowedWhenWriteGateOn(): void {
    $this->setMaster(TRUE);
    $on = $this->profile(['allow_write' => TRUE]);
    $this->assertFalse(
      $this->checker()->checkCreateAccess('node', $on)->isForbidden(),
      'Create must be permitted when allow_write is TRUE and the type is allowed.'
    );
  }

  /**
   * Create is forbidden for a denied entity type even when write is allowed.
   *
   * @covers ::checkCreateAccess
   */
  public function testCreateBlockedForDeniedType(): void {
    $this->setMaster(TRUE);
    $p = $this->profile(['denied_entity_types' => ['user'], 'allow_write' => TRUE]);
    $this->assertTrue(
      $this->checker()->checkCreateAccess('user', $p)->isForbidden(),
      'Create of a denied entity type must be forbidden.'
    );
  }

  /**
   * Create is forbidden for a type outside a non-empty allowlist.
   *
   * @covers ::checkCreateAccess
   */
  public function testCreateBlockedWhenTypeNotInAllowlist(): void {
    $this->setMaster(TRUE);
    $p = $this->profile([
      'allowed_entity_types' => ['taxonomy_term'],
      'allow_write' => TRUE,
    ]);
    $this->assertTrue(
      $this->checker()->checkCreateAccess('node', $p)->isForbidden(),
      'Create of a type not in the allowlist must be forbidden.'
    );
  }

  /**
   * Create is forbidden when the master switch is disabled.
   *
   * @covers ::checkCreateAccess
   */
  public function testCreateBlockedWhenMasterDisabled(): void {
    $this->setMaster(FALSE);
    $p = $this->profile(['allow_write' => TRUE]);
    $this->assertTrue(
      $this->checker()->checkCreateAccess('node', $p)->isForbidden(),
      'Create must be forbidden when the master switch is off.'
    );
  }

  /**
   * A JSON:API filter-access deny carries the governance cache contexts.
   *
   * Without 'user.roles' + 'oauth2_scopes', JSON:API's filter-access cache can
   * serve a governed deny-result to a non-governed account sharing the bin.
   *
   * @covers ::getJsonApiFilterAccess
   */
  public function testJsonApiFilterAccessDenyHasCacheContexts(): void {
    $this->setMaster(TRUE);
    $p = $this->profile(['denied_entity_types' => ['node']]);
    $access = $this->checker()->getJsonApiFilterAccess('node', $p);
    $result = $access[JSONAPI_FILTER_AMONG_ALL] ?? NULL;
    $this->assertNotNull($result, 'A denied type must return a filter-access result.');
    $this->assertTrue($result->isForbidden());
    $contexts = $result->getCacheContexts();
    $this->assertContains('user.roles', $contexts,
      'JSON:API filter-access deny must vary by user.roles.');
    $this->assertContains('oauth2_scopes', $contexts,
      'JSON:API filter-access deny must vary by oauth2_scopes.');
    // No IP restriction → result remains cacheable (max-age not forced to 0).
    $this->assertSame(-1, $result->getCacheMaxAge(),
      'Without an IP restriction the filter-access result stays cacheable.');
  }

  /**
   * A refusal covers every subset JSON:API decides on its own.
   *
   * With only "all" refused, core's allow for published, enabled or own
   * entities still applies and the filter keeps matching.
   *
   * @covers ::getJsonApiFilterAccess
   */
  public function testJsonApiFilterAccessRefusesEverySubset(): void {
    $this->setMaster(TRUE);
    $subsets = [
      JSONAPI_FILTER_AMONG_ALL,
      JSONAPI_FILTER_AMONG_PUBLISHED,
      JSONAPI_FILTER_AMONG_ENABLED,
      JSONAPI_FILTER_AMONG_OWN,
    ];
    $refusing = [
      'denylist' => ['denied_entity_types' => ['node']],
      'allowlist' => ['allowed_entity_types' => ['taxonomy_term']],
      'read gate' => ['allow_read' => FALSE],
    ];
    foreach ($refusing as $label => $values) {
      $access = $this->checker()->getJsonApiFilterAccess('node', $this->profile($values));
      $this->assertEqualsCanonicalizing($subsets, array_keys($access), $label);
      foreach ($access as $subset => $result) {
        $this->assertTrue($result->isForbidden(), "$label: $subset");
      }
    }

    $permitted = $this->checker()->getJsonApiFilterAccess('node', $this->profile([]));
    $this->assertSame([JSONAPI_FILTER_AMONG_ALL], array_keys($permitted));
    $this->assertTrue($permitted[JSONAPI_FILTER_AMONG_ALL]->isNeutral());
  }

  /**
   * The not-in-allowlist filter-access deny also carries the cache contexts.
   *
   * @covers ::getJsonApiFilterAccess
   */
  public function testJsonApiFilterAccessAllowlistDenyHasCacheContexts(): void {
    $this->setMaster(TRUE);
    $p = $this->profile(['allowed_entity_types' => ['taxonomy_term']]);
    $access = $this->checker()->getJsonApiFilterAccess('node', $p);
    $result = $access[JSONAPI_FILTER_AMONG_ALL] ?? NULL;
    $this->assertNotNull($result);
    $this->assertTrue($result->isForbidden());
    $this->assertContains('user.roles', $result->getCacheContexts());
    $this->assertContains('oauth2_scopes', $result->getCacheContexts());
  }

  /**
   * With allowed_ips set, the filter-access deny is uncacheable (max-age 0).
   *
   * @covers ::getJsonApiFilterAccess
   */
  public function testJsonApiFilterAccessDenyUncacheableWhenIpRestricted(): void {
    $this->setMaster(TRUE);
    $p = $this->profile([
      'denied_entity_types' => ['node'],
      'allowed_ips' => ['203.0.113.0/24'],
    ]);
    $result = $this->checker()->getJsonApiFilterAccess('node', $p)[JSONAPI_FILTER_AMONG_ALL];
    $this->assertContains('user.roles', $result->getCacheContexts());
    $this->assertContains('oauth2_scopes', $result->getCacheContexts());
    $this->assertSame(0, $result->getCacheMaxAge(),
      'An IP-restricted profile must make the filter-access deny uncacheable.');
  }

  /**
   * An attested bundle deny refuses the named operation on the live path.
   *
   * @covers ::checkEntityAccess
   * @covers ::checkBundleFloor
   */
  public function testAttestedBundleDenyForbidsNamedOperation(): void {
    $this->setMaster(TRUE);
    $this->activateBundle(['delete']);
    $p = $this->profile(['allow_write' => TRUE, 'allow_delete' => TRUE]);
    $denied = $this->checker()->checkEntityAccess($this->node, 'delete', $p);
    $this->assertInstanceOf(AccessResultForbidden::class, $denied);
    $this->assertSame(McpDenyExplainer::CALLER_MESSAGE, $denied->getReason());
    $this->assertContains(McpPolicyBundleRegistry::CACHE_TAG, $denied->getCacheTags());
    $view = $this->checker()->checkEntityAccess($this->node, 'view', $p);
    $this->assertFalse($view->isForbidden(), 'A bundle that names only delete must not refuse view.');
    $this->assertContains(McpPolicyBundleRegistry::CACHE_TAG, $view->getCacheTags());
    $this->assertLessThanOrEqual(McpPolicyBundleRegistry::DEFAULT_TTL, $view->getCacheMaxAge());
    $this->assertGreaterThan(0, $view->getCacheMaxAge());
  }

  /**
   * A local deny is not widened when the attested bundle allows the operation.
   *
   * @covers ::checkEntityAccess
   * @covers ::checkBundleFloor
   */
  public function testLocalDenyIsNotWidenedByBundleAllow(): void {
    $this->setMaster(TRUE);
    $this->activateBundle([]);
    $p = $this->profile(['allow_write' => FALSE]);
    $denied = $this->checker()->checkEntityAccess($this->node, 'update', $p);
    $this->assertInstanceOf(AccessResultForbidden::class, $denied);
    $this->assertNotSame(McpAccessChecker::BUNDLE_DENIAL_CODE, $denied->getReason());
  }

  /**
   * Emergency deny refuses every live operation.
   *
   * @covers ::checkEntityAccess
   * @covers ::checkBundleFloor
   */
  public function testEmergencyDenyForbidsLiveAccess(): void {
    $this->setMaster(TRUE);
    $this->container->get('mcp_sentinel.policy_bundle_registry')->emergencyDeny();
    $p = $this->profile(['allow_write' => TRUE, 'allow_delete' => TRUE]);
    foreach (['view', 'update', 'delete'] as $operation) {
      $result = $this->checker()->checkEntityAccess($this->node, $operation, $p);
      $this->assertInstanceOf(AccessResultForbidden::class, $result, $operation . ' must be refused under emergency deny.');
      $this->assertSame(McpDenyExplainer::CALLER_MESSAGE, $result->getReason());
    }
  }

  /**
   * Revoke of the active digest arms emergency deny on the live path.
   *
   * @covers ::checkEntityAccess
   * @covers ::checkBundleFloor
   */
  public function testRevokeOfActiveDigestArmsEmergencyDeny(): void {
    $this->setMaster(TRUE);
    $digest = $this->activateBundle(['delete']);
    $this->container->get('mcp_sentinel.policy_bundle_registry')->revoke($digest);
    $p = $this->profile(['allow_write' => TRUE]);
    $result = $this->checker()->checkEntityAccess($this->node, 'view', $p);
    $this->assertInstanceOf(AccessResultForbidden::class, $result);
    $this->assertSame(McpDenyExplainer::CALLER_MESSAGE, $result->getReason());
  }

  /**
   * Create access honours a bundle that names create.
   *
   * @covers ::checkCreateAccess
   * @covers ::checkBundleFloor
   */
  public function testBundleDenyCreateAccess(): void {
    $this->setMaster(TRUE);
    $this->activateBundle(['create']);
    $p = $this->profile(['allow_write' => TRUE]);
    $result = $this->checker()->checkCreateAccess('node', $p);
    $this->assertInstanceOf(AccessResultForbidden::class, $result);
    $this->assertSame(McpDenyExplainer::CALLER_MESSAGE, $result->getReason());
  }

  /**
   * Config write honours a bundle that names update.
   *
   * @covers ::checkConfigAccess
   * @covers ::checkBundleFloor
   */
  public function testBundleDenyConfigWrite(): void {
    $this->setMaster(TRUE);
    $this->activateBundle(['update']);
    $p = $this->profile(['allow_config_write' => TRUE, 'allow_config_read' => TRUE]);
    $write = $this->checker()->checkConfigAccess('system.site', 'write', $p);
    $this->assertInstanceOf(AccessResultForbidden::class, $write);
    $this->assertSame(McpDenyExplainer::CALLER_MESSAGE, $write->getReason());
    $read = $this->checker()->checkConfigAccess('system.site', 'read', $p);
    $this->assertFalse($read->isForbidden(), 'A bundle that names only update must not refuse config read.');
  }

  /**
   * An over-depth attested document is an audited bundle deny.
   *
   * The verify() path must return NULL, not throw, so
   * simulate() emits bundle_unverified and checkBundleFloor
   * writes denied_access.
   *
   * @covers ::checkEntityAccess
   * @covers ::checkBundleFloor
   */
  public function testUnverifiableOverDepthBundleIsAuditedDeny(): void {
    $this->installAuditChainSchema();
    $this->setMaster(TRUE);
    $this->activateBundle([]);
    $state = $this->container->get('state');
    $attestation = $state->get(McpPolicyBundleRegistry::STATE_ACTIVE);
    $this->assertIsArray($attestation);
    $this->assertIsArray($attestation['bundle'] ?? NULL);
    $nested = 'leaf';
    for ($i = 0; $i < McpCanonicalJson::MAX_DEPTH + 1; $i++) {
      $nested = [$nested];
    }
    $attestation['bundle']['extra'] = $nested;
    $state->set(McpPolicyBundleRegistry::STATE_ACTIVE, $attestation);

    $before = (int) $this->container->get('database')
      ->select('audit_chain_log', 'l')
      ->condition('l.operation', 'denied_access')
      ->countQuery()
      ->execute()
      ->fetchField();
    $p = $this->profile(['allow_write' => TRUE]);
    $denied = $this->checker()->checkEntityAccess($this->node, 'view', $p);
    $this->assertInstanceOf(AccessResultForbidden::class, $denied);
    $this->assertSame(McpDenyExplainer::CALLER_MESSAGE, $denied->getReason());
    $this->assertContains(
      McpPolicyBundleRegistry::CACHE_TAG,
      $denied->getCacheTags(),
    );
    $after = (int) $this->container->get('database')
      ->select('audit_chain_log', 'l')
      ->condition('l.operation', 'denied_access')
      ->countQuery()
      ->execute()
      ->fetchField();
    $this->assertSame(
      $before + 1,
      $after,
      'The unverifiable bundle must write one denied_access row.',
    );
    $row = $this->container->get('database')
      ->select('audit_chain_log', 'l')
      ->fields('l', ['metadata'])
      ->condition('l.operation', 'denied_access')
      ->orderBy('l.id', 'DESC')
      ->range(0, 1)
      ->execute()
      ->fetchAssoc();
    $this->assertIsArray($row);
    $meta = $this->container->get('mcp_sentinel.audit_logger')
      ->decodeMetadata((string) $row['metadata']);
    $this->assertSame(McpAccessChecker::BUNDLE_DENIAL_CODE, $meta['reason']);
  }

  /**
   * JSON:API filter access honours a bundle that names view.
   *
   * @covers ::getJsonApiFilterAccess
   * @covers ::checkBundleFloor
   */
  public function testBundleDenyJsonApiFilterAccess(): void {
    $this->setMaster(TRUE);
    $this->activateBundle(['view']);
    $p = $this->profile([]);
    $access = $this->checker()->getJsonApiFilterAccess('node', $p);
    $result = $access[JSONAPI_FILTER_AMONG_ALL] ?? NULL;
    $this->assertInstanceOf(AccessResultForbidden::class, $result);
    $this->assertSame(McpDenyExplainer::CALLER_MESSAGE, $result->getReason());
  }

  /**
   * Installs a signing key, mints a bundle and attests it.
   *
   * @param string[] $deniedOperations
   *   Operations the portable floor refuses.
   *
   * @return string
   *   The attested digest.
   */
  private function activateBundle(array $deniedOperations): string {
    if (Key::load('bundle_live_key') === NULL) {
      Key::create([
        'id' => 'bundle_live_key',
        'label' => 'Bundle live key',
        'key_type' => 'authentication',
        'key_provider' => 'config',
        'key_provider_settings' => ['key_value' => 'bundle-live-deny-secret'],
      ])->save();
    }
    $this->config('audit_chain.settings')->set('hash_key', 'bundle_live_key')->save();
    $registry = $this->container->get('mcp_sentinel.policy_bundle_registry');
    $bundle = $registry->mint($deniedOperations);
    $this->assertNotNull($bundle);
    $attestation = $registry->activate($bundle);
    $this->assertNotNull($attestation);
    return $bundle->digest();
  }

}
