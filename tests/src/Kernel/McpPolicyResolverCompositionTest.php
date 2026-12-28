<?php

declare(strict_types=1);

namespace Drupal\Tests\mcp_sentinel\Kernel;

use Drupal\KernelTests\KernelTestBase;
use Drupal\mcp_sentinel\Entity\McpPolicyProfile;
use Drupal\mcp_sentinel\Service\McpPolicyComposer;
use Drupal\mcp_sentinel\Service\McpPolicyResolver;
use Drupal\Tests\user\Traits\UserCreationTrait;
use Drupal\user\Entity\Role;
use Drupal\user\UserInterface;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;

/**
 * Multi-profile composition through the policy resolver.
 *
 * @group mcp_sentinel
 *
 * @runTestsInSeparateProcesses
 */
#[Group('mcp_sentinel')]
#[RunTestsInSeparateProcesses]
final class McpPolicyResolverCompositionTest extends KernelTestBase {

  use UserCreationTrait;

  /**
   * {@inheritdoc}
   */
  protected static $modules = [
    'system',
    'user',
    'field',
    'filter',
    'text',
    'file',
    'node',
    'serialization',
    'jsonapi',
    'tool',
    'key',
    'image',
    'options',
    'path_alias',
    'consumers',
    'simple_oauth',
    'encrypt',
    'audit_chain',
    'mcp_sentinel',
  ];

  /**
   * {@inheritdoc}
   */
  protected function setUp(): void {
    parent::setUp();
    $this->installEntitySchema('user');
    $this->installConfig(['mcp_sentinel']);
    $this->config('mcp_sentinel.settings')
      ->set('governed_role_fallback', TRUE)
      ->save();
  }

  /**
   * Combination defaults off so existing sites stay winner-takes-all.
   */
  public function testCompositionDefaultsOff(): void {
    $this->assertFalse(
      $this->config('mcp_sentinel.settings')->get('compose_policy_profiles'),
    );
    $this->assertFalse($this->resolver()->composeEnabled());
  }

  /**
   * Writer plus auditor roles keep content writes and config read.
   */
  public function testMultiRoleCompositionUnionsWriterAndAuditor(): void {
    $this->enableComposition();
    $this->installWriterAndAuditor();
    $account = $this->userWithRoles(['mcp_content_editor', 'mcp_config_auditor']);
    $resolved = $this->resolver()->resolve($account);
    $this->assertNotNull($resolved);
    $this->assertSame(
      ['config_auditor', 'content_writer'],
      $resolved->getMatchedProfileIds(),
    );
    $this->assertTrue($resolved->allowsWrite());
    $this->assertTrue($resolved->allowsRead());
    $this->assertTrue($resolved->allowsConfigRead());
    $this->assertFalse($resolved->allowsConfigWrite());
    $this->assertTrue($resolved->deniesPublish());
    $this->assertSame(
      [
        'profile' => 'config_auditor__content_writer',
        'matched_profiles' => ['config_auditor', 'content_writer'],
      ],
      McpPolicyComposer::auditFields($resolved),
    );
  }

  /**
   * With combination off, the higher-weight writer still drops config read.
   */
  public function testWinnerTakesAllWhenCompositionIsOff(): void {
    $this->installWriterAndAuditor();
    $account = $this->userWithRoles(['mcp_content_editor', 'mcp_config_auditor']);
    $resolved = $this->resolver()->resolve($account);
    $this->assertNotNull($resolved);
    $this->assertSame('content_writer', $resolved->id());
    $this->assertTrue($resolved->allowsWrite());
    $this->assertFalse(
      $resolved->allowsConfigRead(),
      'Winner-takes-all still drops the auditor profile.',
    );
  }

  /**
   * A denylist on one matching profile refuses the type for the composed view.
   */
  public function testDenyWinsOnComposedEntityTypes(): void {
    $this->enableComposition();
    $this->installWriterAndAuditor();
    McpPolicyProfile::load('config_auditor')
      ->set('denied_entity_types', ['node'])
      ->save();
    $this->container->get('entity_type.manager')
      ->getStorage('mcp_policy_profile')
      ->resetCache();
    $account = $this->userWithRoles(['mcp_content_editor', 'mcp_config_auditor']);
    $resolved = $this->resolver()->resolve($account);
    $this->assertNotNull($resolved);
    $this->assertContains('node', $resolved->getDeniedEntityTypes());
    $this->assertTrue($resolved->allowsWrite());
    $this->assertTrue($resolved->allowsConfigRead());
  }

  /**
   * A token that matches only one profile is unchanged when combination is on.
   */
  public function testSingleProfileUnchangedWhenCompositionIsOn(): void {
    $this->enableComposition();
    $this->installWriterAndAuditor();
    $account = $this->userWithRoles(['mcp_content_editor']);
    $resolved = $this->resolver()->resolve($account);
    $this->assertNotNull($resolved);
    $this->assertSame('content_writer', $resolved->id());
    $this->assertSame(['content_writer'], $resolved->getMatchedProfileIds());
    $this->assertTrue($resolved->allowsWrite());
    $this->assertFalse($resolved->allowsConfigRead());
    $this->assertSame(
      ['profile' => 'content_writer'],
      McpPolicyComposer::auditFields($resolved),
    );
  }

  /**
   * Roles that match no profile fall back to default, not a union of others.
   */
  public function testUnmatchedRolesFailClosedToDefault(): void {
    $this->enableComposition();
    $this->installWriterAndAuditor();
    $this->config('mcp_sentinel.settings')
      ->set('governed_roles', ['mcp_unrelated'])
      ->save();
    $account = $this->userWithRoles(['mcp_unrelated']);
    $resolved = $this->resolver()->resolve($account);
    $this->assertNotNull($resolved);
    $this->assertSame('default', $resolved->id());
    $this->assertFalse(
      $resolved->allowsConfigRead(),
      'Unmatched roles must not inherit the auditor profile.',
    );
  }

  /**
   * An ungoverned account with no matching roles still resolves to NULL.
   */
  public function testEmptyUngovernedRolesStayNull(): void {
    $this->enableComposition();
    $this->installWriterAndAuditor();
    $account = $this->userWithRoles(['site_visitor']);
    $this->assertFalse($this->resolver()->isGoverned($account));
    $this->assertNull($this->resolver()->resolve($account));
  }

  /**
   * Equal-weight matches compose in id order and do not depend on save order.
   */
  public function testEqualWeightCompositionIsDeterministic(): void {
    $this->enableComposition();
    McpPolicyProfile::create([
      'id' => 'zeta',
      'label' => 'Zeta',
      'roles' => ['mcp_zeta'],
      'weight' => 7,
      'allow_write' => TRUE,
    ])->save();
    McpPolicyProfile::create([
      'id' => 'alpha',
      'label' => 'Alpha',
      'roles' => ['mcp_alpha'],
      'weight' => 7,
      'allow_config_read' => TRUE,
    ])->save();
    $account = $this->userWithRoles(['mcp_zeta', 'mcp_alpha']);
    $resolved = $this->resolver()->resolve($account);
    $this->assertNotNull($resolved);
    $this->assertSame(['alpha', 'zeta'], $resolved->getMatchedProfileIds());
    $this->assertSame('alpha__zeta', $resolved->id());
    $this->assertTrue($resolved->allowsWrite());
    $this->assertTrue($resolved->allowsConfigRead());
  }

  /**
   * Access cache tags name every matched source profile, not the composed id.
   */
  public function testComposedProfileCacheTagsNameSources(): void {
    $this->enableComposition();
    $this->installWriterAndAuditor();
    $account = $this->userWithRoles(['mcp_content_editor', 'mcp_config_auditor']);
    $resolved = $this->resolver()->resolve($account);
    $this->assertNotNull($resolved);
    $result = $this->container->get('mcp_sentinel.access_checker')
      ->checkConfigAccess('system.site', 'read', $resolved);
    $this->assertFalse($result->isForbidden());
    $tags = $result->getCacheTags();
    $this->assertContains('config:mcp_sentinel.mcp_policy_profile.config_auditor', $tags);
    $this->assertContains('config:mcp_sentinel.mcp_policy_profile.content_writer', $tags);
    $this->assertNotContains(
      'config:mcp_sentinel.mcp_policy_profile.config_auditor__content_writer',
      $tags,
    );
  }

  /**
   * Empty classification_labels fail closed: restricted data must not egress.
   *
   * Highest-weight profile is restricted. First-wins would pick it.
   * labels() falls back to DEFAULT_LABELS, so the composed ceiling is
   * public and enforcement refuses restricted data.
   */
  public function testEmptyClassificationLabelsFailClosed(): void {
    $this->enableComposition();
    $this->config('mcp_sentinel.settings')
      ->set('classification_labels', [])
      ->save();
    McpPolicyProfile::create([
      'id' => 'open',
      'label' => 'Open',
      'roles' => ['mcp_open'],
      'weight' => 20,
      'egress_ceilings' => ['tool' => 'restricted'],
    ])->save();
    McpPolicyProfile::create([
      'id' => 'closed',
      'label' => 'Closed',
      'roles' => ['mcp_closed'],
      'weight' => 10,
      'egress_ceilings' => ['tool' => 'public'],
    ])->save();
    $account = $this->userWithRoles(['mcp_open', 'mcp_closed']);
    $resolved = $this->resolver()->resolve($account);
    $this->assertNotNull($resolved);
    $ceiling = $resolved->getEgressCeilings()['tool'] ?? NULL;
    $this->assertSame('public', $ceiling);
    $classification = $this->container->get('mcp_sentinel.classification');
    $this->assertTrue(
      $classification->exceeds('restricted', $ceiling),
      'Empty classification_labels must fail closed: restricted data must not egress.',
    );
  }

  /**
   * Composer and enforcement agree when config has whitespace and duplicates.
   *
   * The resolver trims and de-duplicates so ' public' ranks as public. A
   * raw-config vocabulary would treat public as unknown.
   */
  public function testWhitespaceDuplicateLabelsAgreeWithEnforcement(): void {
    $this->enableComposition();
    $this->config('mcp_sentinel.settings')
      ->set('classification_labels', [
        ' public',
        'internal',
        'internal',
        'restricted',
      ])
      ->save();
    McpPolicyProfile::create([
      'id' => 'open',
      'label' => 'Open',
      'roles' => ['mcp_open'],
      'weight' => 20,
      'egress_ceilings' => ['tool' => 'restricted'],
    ])->save();
    McpPolicyProfile::create([
      'id' => 'closed',
      'label' => 'Closed',
      'roles' => ['mcp_closed'],
      'weight' => 10,
      'egress_ceilings' => ['tool' => 'public'],
    ])->save();
    $account = $this->userWithRoles(['mcp_open', 'mcp_closed']);
    $resolved = $this->resolver()->resolve($account);
    $this->assertNotNull($resolved);
    $ceiling = $resolved->getEgressCeilings()['tool'] ?? NULL;
    $this->assertSame('public', $ceiling);
    $classification = $this->container->get('mcp_sentinel.classification');
    $this->assertSame(
      ['public', 'internal', 'restricted'],
      $classification->labels(),
    );
    $this->assertTrue(
      $classification->exceeds('restricted', $ceiling),
      'Whitespace and duplicate labels must still compose the stricter ceiling.',
    );
  }

  /**
   * An untrimmed restricted label must not beat public as an unknown ceiling.
   *
   * Config stores ' restricted' (leading space). The high-weight profile
   * names tool => 'restricted'. A raw-config vocabulary treats that name
   * as unknown (rank -1), so it wins over public and enforcement then
   * trims the ceiling to the top known label: fail open. labels() trims
   * first, so public wins and restricted data cannot egress.
   */
  public function testUntrimmedRestrictedCeilingDoesNotFailOpen(): void {
    $this->enableComposition();
    $this->config('mcp_sentinel.settings')
      ->set('classification_labels', [
        'public',
        'internal',
        ' restricted',
      ])
      ->save();
    McpPolicyProfile::create([
      'id' => 'open',
      'label' => 'Open',
      'roles' => ['mcp_open'],
      'weight' => 20,
      'egress_ceilings' => ['tool' => 'restricted'],
    ])->save();
    McpPolicyProfile::create([
      'id' => 'closed',
      'label' => 'Closed',
      'roles' => ['mcp_closed'],
      'weight' => 10,
      'egress_ceilings' => ['tool' => 'public'],
    ])->save();
    $account = $this->userWithRoles(['mcp_open', 'mcp_closed']);
    $resolved = $this->resolver()->resolve($account);
    $this->assertNotNull($resolved);
    $ceiling = $resolved->getEgressCeilings()['tool'] ?? NULL;
    $this->assertSame('public', $ceiling);
    $classification = $this->container->get('mcp_sentinel.classification');
    $this->assertTrue(
      $classification->exceeds('restricted', $ceiling),
      'An untrimmed restricted vocabulary entry must not fail open.',
    );
  }

  /**
   * A composed view cannot be written back as configuration.
   */
  public function testComposedProfileCannotBeSaved(): void {
    $this->enableComposition();
    $this->installWriterAndAuditor();
    $account = $this->userWithRoles(['mcp_content_editor', 'mcp_config_auditor']);
    $resolved = $this->resolver()->resolve($account);
    $this->assertNotNull($resolved);
    $this->assertTrue($resolved instanceof McpPolicyProfile && $resolved->isComposed());
    $this->expectException(\LogicException::class);
    $resolved->save();
  }

  /**
   * Turns on profile combination.
   */
  private function enableComposition(): void {
    $this->config('mcp_sentinel.settings')
      ->set('compose_policy_profiles', TRUE)
      ->save();
  }

  /**
   * Installs the content-writer and config-auditor profiles used in #3649318.
   */
  private function installWriterAndAuditor(): void {
    McpPolicyProfile::create([
      'id' => 'content_writer',
      'label' => 'Content writer',
      'roles' => ['mcp_content_editor'],
      'weight' => 20,
      'allow_read' => TRUE,
      'allow_write' => TRUE,
      'allow_config_read' => FALSE,
      'deny_publish' => TRUE,
    ])->save();
    McpPolicyProfile::create([
      'id' => 'config_auditor',
      'label' => 'Config auditor',
      'roles' => ['mcp_config_auditor'],
      'weight' => 10,
      'allow_read' => FALSE,
      'allow_write' => FALSE,
      'allow_config_read' => TRUE,
      'deny_publish' => TRUE,
    ])->save();
  }

  /**
   * Returns the policy resolver service from the container.
   */
  private function resolver(): McpPolicyResolver {
    return $this->container->get('mcp_sentinel.policy_resolver');
  }

  /**
   * Creates a user account holding exactly the given role IDs.
   *
   * @param string[] $roles
   *   The role IDs to assign to the new user account.
   */
  private function userWithRoles(array $roles): UserInterface {
    foreach ($roles as $rid) {
      if (!Role::load($rid)) {
        Role::create(['id' => $rid, 'label' => $rid])->save();
      }
    }
    return $this->createUser([], NULL, FALSE, ['roles' => $roles]);
  }

}
