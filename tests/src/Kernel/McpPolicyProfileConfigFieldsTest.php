<?php

declare(strict_types=1);

namespace Drupal\Tests\mcp_sentinel\Kernel;

use Drupal\KernelTests\KernelTestBase;
use Drupal\mcp_sentinel\Entity\McpPolicyProfile;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;

/**
 * Covers the config-governance + publish-gate profile fields (safe defaults).
 *
 * @coversDefaultClass \Drupal\mcp_sentinel\Entity\McpPolicyProfile
 * @group mcp_sentinel
 *
 * @runTestsInSeparateProcesses
 */
#[Group('mcp_sentinel')]
#[RunTestsInSeparateProcesses]
final class McpPolicyProfileConfigFieldsTest extends KernelTestBase {

  /**
   * {@inheritdoc}
   */
  protected static $modules = [
    'system', 'user', 'field', 'tool', 'key', 'serialization',
    'consumers', 'simple_oauth', 'encrypt',
    'audit_chain',
    'mcp_sentinel',
  ];

  /**
   * {@inheritdoc}
   */
  protected function setUp(): void {
    parent::setUp();
    $this->installConfig(['mcp_sentinel']);
  }

  /**
   * A bare profile returns the safe defaults for the new fields.
   *
   * @covers ::allowsConfigRead
   * @covers ::allowsConfigWrite
   * @covers ::getDeniedConfigTypes
   * @covers ::deniesPublish
   * @covers ::getMaxModerationState
   * @covers ::deniesExternalRedirects
   * @covers ::getAllowedRedirectHosts
   */
  public function testSafeDefaults(): void {
    $profile = McpPolicyProfile::create(['id' => 'bare', 'label' => 'Bare']);
    $this->assertFalse($profile->allowsConfigRead(), 'Config read defaults off.');
    $this->assertFalse($profile->allowsConfigWrite(), 'Config write defaults off.');
    $this->assertSame([], $profile->getDeniedConfigTypes());
    $this->assertTrue($profile->deniesPublish(), 'Publishing is denied by default.');
    $this->assertSame('', $profile->getMaxModerationState());
    $this->assertTrue(
      $profile->deniesExternalRedirects(),
      'External redirects are denied by default.'
    );
    $this->assertSame([], $profile->getAllowedRedirectHosts());
    $this->assertSame([], $profile->getEntityRules(), 'Entity rules default empty.');
  }

  /**
   * A profile can be duplicated and saved under a new ID.
   */
  public function testDuplicate(): void {
    $original = McpPolicyProfile::load('default');
    $this->assertNotNull($original);

    $duplicate = $original->createDuplicate();
    $this->assertNull($duplicate->id());
    $this->assertTrue($duplicate->isNew());

    $duplicate->set('id', 'copy')->save();
    $copy = McpPolicyProfile::load('copy');
    $this->assertNotNull($copy);
    $this->assertSame($original->getRedactedFields(), $copy->getRedactedFields());
    $this->assertSame('default', McpPolicyProfile::load('default')?->id());
  }

  /**
   * The installed default profile carries the safe defaults too.
   */
  public function testInstalledDefaultProfile(): void {
    $profile = McpPolicyProfile::load('default');
    $this->assertNotNull($profile);
    $this->assertFalse($profile->allowsConfigRead());
    $this->assertFalse($profile->allowsConfigWrite());
    $this->assertTrue($profile->deniesPublish());
    $this->assertTrue($profile->deniesExternalRedirects());
  }

  /**
   * Values round-trip through save/load.
   */
  public function testRoundTrip(): void {
    McpPolicyProfile::create([
      'id' => 'dev',
      'label' => 'Dev',
      'allow_config_read' => TRUE,
      'allow_config_write' => TRUE,
      'denied_config_types' => ['system.', 'field.field.'],
      'deny_publish' => FALSE,
      'max_moderation_state' => 'needs_review',
      'deny_external_redirects' => FALSE,
      'allowed_redirect_hosts' => ['docs.example.com', 'assets.example.com'],
      'allow_delete' => FALSE,
      'entity_rules' => ['taxonomy_term' => ['allow_delete' => TRUE]],
    ])->save();

    $profile = McpPolicyProfile::load('dev');
    $this->assertTrue($profile->allowsConfigRead());
    $this->assertTrue($profile->allowsConfigWrite());
    $this->assertSame(['system.', 'field.field.'], $profile->getDeniedConfigTypes());
    $this->assertFalse($profile->deniesPublish());
    $this->assertSame('needs_review', $profile->getMaxModerationState());
    $this->assertFalse($profile->deniesExternalRedirects());
    $this->assertSame(
      ['docs.example.com', 'assets.example.com'],
      $profile->getAllowedRedirectHosts()
    );
    $this->assertSame(
      ['taxonomy_term' => ['allow_delete' => TRUE]],
      $profile->getEntityRules()
    );
    $this->assertTrue(
      $profile->allowsDeleteForEntityType('taxonomy_term'),
      'The per-type override grants delete after reload.'
    );
    $this->assertFalse(
      $profile->allowsDeleteForEntityType('node'),
      'A type without an override falls back to the global allow_delete (false).'
    );
  }

}
