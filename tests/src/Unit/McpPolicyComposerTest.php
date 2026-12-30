<?php

declare(strict_types=1);

namespace Drupal\Tests\mcp_sentinel\Unit;

use Drupal\mcp_sentinel\McpPolicyProfileInterface;
use Drupal\mcp_sentinel\Service\McpPolicyComposer;
use Drupal\Tests\UnitTestCase;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Group;

/**
 * Composition rules for matching policy profiles.
 *
 * @coversDefaultClass \Drupal\mcp_sentinel\Service\McpPolicyComposer
 *
 * @group mcp_sentinel
 */
#[CoversClass(McpPolicyComposer::class)]
#[Group('mcp_sentinel')]
final class McpPolicyComposerTest extends UnitTestCase {

  /**
   * An empty set cannot be composed.
   *
   * @covers ::compose
   */
  public function testComposeRejectsEmptySet(): void {
    $this->expectException(\InvalidArgumentException::class);
    $this->expectExceptionMessage('Cannot compose an empty profile set.');
    McpPolicyComposer::compose([]);
  }

  /**
   * Writer plus config-auditor roles union content writes and config read.
   *
   * @covers ::compose
   */
  public function testWriterAndAuditorUnionAllows(): void {
    $writer = $this->profile('content_writer', [
      'getWeight' => 20,
      'getRoles' => ['mcp_content_editor'],
      'allowsRead' => TRUE,
      'allowsWrite' => TRUE,
      'allowsConfigRead' => FALSE,
    ]);
    $auditor = $this->profile('config_auditor', [
      'getWeight' => 10,
      'getRoles' => ['mcp_config_auditor'],
      'allowsRead' => FALSE,
      'allowsWrite' => FALSE,
      'allowsGraphqlQueries' => TRUE,
      'allowsConfigRead' => TRUE,
    ]);
    $composed = McpPolicyComposer::compose([$auditor, $writer]);
    $this->assertSame('config_auditor__content_writer', $composed['id']);
    $this->assertSame(['config_auditor', 'content_writer'], $composed['matched_profile_ids']);
    $this->assertTrue($composed['allow_read']);
    $this->assertTrue($composed['allow_write']);
    $this->assertTrue($composed['allow_graphql_queries']);
    $this->assertFalse($composed['allow_graphql_mutations']);
    $this->assertTrue($composed['allow_config_read']);
    $this->assertFalse($composed['allow_config_write']);
    $this->assertFalse($composed['allow_delete']);
    $this->assertTrue($composed['deny_publish']);
    $this->assertSame(20, $composed['weight']);
    $this->assertSame(
      ['mcp_config_auditor', 'mcp_content_editor'],
      $composed['roles'],
    );
  }

  /**
   * An explicit deny in any matched profile wins over allows in the others.
   *
   * @covers ::compose
   */
  public function testDenyWinsAcrossProfiles(): void {
    $writer = $this->profile('content_writer', [
      'getWeight' => 20,
      'allowsWrite' => TRUE,
      'deniesPublish' => FALSE,
      'getDeniedEntityTypes' => [],
      'getDeniedConfigTypes' => [],
      'getRedactedFields' => ['mail'],
      'getResultCountCap' => 500,
      'getResponseSizeCap' => 0,
      'getRateLimitRequests' => 100,
      'getRateLimitWindow' => 60,
    ]);
    $strict = $this->profile('strict', [
      'getWeight' => 5,
      'allowsWrite' => TRUE,
      'deniesPublish' => TRUE,
      'getDeniedEntityTypes' => ['user', 'key'],
      'getDeniedConfigTypes' => ['system.'],
      'getRedactedFields' => ['pass'],
      'getResultCountCap' => 50,
      'getResponseSizeCap' => 1024,
      'getRateLimitRequests' => 10,
      'getRateLimitWindow' => 120,
      'allowsRawSql' => TRUE,
      'allowsSchemalessConfigWrite' => TRUE,
      'allowsScheduledPublish' => TRUE,
    ]);
    $composed = McpPolicyComposer::compose([$writer, $strict]);
    $this->assertTrue($composed['deny_publish'], 'deny_publish wins.');
    $this->assertSame(['key', 'user'], $composed['denied_entity_types']);
    $this->assertSame(['system.'], $composed['denied_config_types']);
    $this->assertSame(['mail', 'pass'], $composed['redacted_fields']);
    $this->assertSame(50, $composed['result_count_cap']);
    $this->assertSame(1024, $composed['response_size_cap']);
    $this->assertSame(10, $composed['rate_limit_requests']);
    $this->assertSame(120, $composed['rate_limit_window']);
    $this->assertFalse($composed['allow_raw_sql'], 'Raw SQL requires every profile.');
    $this->assertFalse(
      $composed['allow_schemaless_config_write'],
      'Schemaless config write requires every profile.',
    );
    $this->assertFalse(
      $composed['allow_scheduled_publish'],
      'Scheduled publish requires every profile.',
    );
  }

  /**
   * Every matched ceiling survives composition, whatever the weights.
   *
   * @covers ::compose
   */
  public function testEveryModerationCeilingIsKept(): void {
    $reviewer = $this->profile('reviewer', [
      'getWeight' => 20,
      'getMaxModerationState' => 'needs_review',
      'getModerationCeilings' => ['needs_review'],
    ]);
    $drafter = $this->profile('drafter', [
      'getWeight' => 5,
      'getMaxModerationState' => 'draft',
      'getModerationCeilings' => ['draft'],
    ]);
    $open = $this->profile('open', ['getWeight' => 50]);
    $composed = McpPolicyComposer::compose([$open, $reviewer, $drafter]);
    $this->assertSame(['draft', 'needs_review'], $composed['moderation_ceilings']);
  }

  /**
   * A single profile's gates pass through unchanged.
   *
   * @covers ::compose
   */
  public function testSingleProfileIsUnchanged(): void {
    $profile = $this->profile('content_writer', [
      'getWeight' => 15,
      'getRoles' => ['mcp_content_editor'],
      'allowsRead' => TRUE,
      'allowsWrite' => TRUE,
      'allowsConfigRead' => FALSE,
      'getDeniedEntityTypes' => ['user'],
      'getResultCountCap' => 80,
    ]);
    $composed = McpPolicyComposer::compose([$profile]);
    $this->assertSame('content_writer', $composed['id']);
    $this->assertSame(['content_writer'], $composed['matched_profile_ids']);
    $this->assertTrue($composed['allow_read']);
    $this->assertTrue($composed['allow_write']);
    $this->assertFalse($composed['allow_config_read']);
    $this->assertSame(['user'], $composed['denied_entity_types']);
    $this->assertSame(80, $composed['result_count_cap']);
    $this->assertSame(15, $composed['weight']);
  }

  /**
   * Input order does not change the composed id or matched ids.
   *
   * @covers ::compose
   * @covers ::sortProfiles
   */
  public function testOrderingIsDeterministic(): void {
    $a = $this->profile('alpha', ['getWeight' => 10, 'allowsWrite' => TRUE]);
    $b = $this->profile('beta', ['getWeight' => 10, 'allowsConfigRead' => TRUE]);
    $forward = McpPolicyComposer::compose([$a, $b]);
    $reverse = McpPolicyComposer::compose([$b, $a]);
    $this->assertSame($forward['id'], $reverse['id']);
    $this->assertSame($forward['matched_profile_ids'], $reverse['matched_profile_ids']);
    $this->assertSame(['alpha', 'beta'], $forward['matched_profile_ids']);
    $sorted = McpPolicyComposer::sortProfiles([$b, $a]);
    $this->assertSame('alpha', $sorted[0]->id());
    $this->assertSame('beta', $sorted[1]->id());
  }

  /**
   * Higher weight sorts first; equal weights break on the profile id.
   *
   * @covers ::sortProfiles
   */
  public function testSortProfilesWeightThenId(): void {
    $low = $this->profile('zeta', ['getWeight' => 1]);
    $high = $this->profile('alpha', ['getWeight' => 50]);
    $sorted = McpPolicyComposer::sortProfiles([$low, $high]);
    $this->assertSame('alpha', $sorted[0]->id());
    $this->assertSame('zeta', $sorted[1]->id());
  }

  /**
   * Empty allowlist intersections fail closed instead of meaning "all".
   *
   * @covers ::compose
   */
  public function testEmptyAllowlistIntersectionFailsClosed(): void {
    $nodes = $this->profile('nodes', [
      'getAllowedEntityTypes' => ['node'],
      'getAllowedIps' => ['203.0.113.10'],
    ]);
    $terms = $this->profile('terms', [
      'getAllowedEntityTypes' => ['taxonomy_term'],
      'getAllowedIps' => ['198.51.100.20'],
    ]);
    $composed = McpPolicyComposer::compose([$nodes, $terms]);
    $this->assertSame(
      [McpPolicyComposer::EMPTY_ALLOWLIST_SENTINEL],
      $composed['allowed_entity_types'],
    );
    $this->assertSame(
      [McpPolicyComposer::EMPTY_IP_SENTINEL],
      $composed['allowed_ips'],
    );
  }

  /**
   * An unrestricted allowlist does not wipe a restricted partner.
   *
   * @covers ::compose
   */
  public function testUnrestrictedAllowlistDoesNotWiden(): void {
    $open = $this->profile('open', [
      'getAllowedEntityTypes' => [],
      'getAllowedIps' => [],
    ]);
    $nodes = $this->profile('nodes', [
      'getAllowedEntityTypes' => ['node'],
      'getAllowedIps' => ['203.0.113.10'],
    ]);
    $composed = McpPolicyComposer::compose([$open, $nodes]);
    $this->assertSame(['node'], $composed['allowed_entity_types']);
    $this->assertSame(['203.0.113.10'], $composed['allowed_ips']);
  }

  /**
   * Config write is the union; schemaless write still requires every profile.
   *
   * @covers ::compose
   */
  public function testConfigWriteUnionAndSchemalessAnd(): void {
    $writer = $this->profile('writer', [
      'allowsConfigWrite' => TRUE,
      'allowsSchemalessConfigWrite' => FALSE,
    ]);
    $editor = $this->profile('editor', [
      'allowsConfigWrite' => FALSE,
      'allowsSchemalessConfigWrite' => TRUE,
    ]);
    $composed = McpPolicyComposer::compose([$writer, $editor]);
    $this->assertTrue($composed['allow_config_write']);
    $this->assertFalse($composed['allow_schemaless_config_write']);
  }

  /**
   * A stricter (lower-index) egress ceiling always wins per surface.
   *
   * Classification ranks lowest first: public is a tighter cap than
   * restricted. Picking the highest index would fail open.
   *
   * @covers ::compose
   */
  public function testEgressCeilingPicksMostRestrictive(): void {
    $low = $this->profile('low', [
      'getEgressCeilings' => ['tool' => 'public', 'jsonapi' => 'internal'],
    ]);
    $high = $this->profile('high', [
      'getEgressCeilings' => ['tool' => 'restricted'],
    ]);
    $composed = McpPolicyComposer::compose(
      [$low, $high],
      ['public', 'internal', 'restricted'],
    );
    $this->assertSame('public', $composed['egress_ceilings']['tool']);
    $this->assertSame('internal', $composed['egress_ceilings']['jsonapi']);
  }

  /**
   * An empty vocabulary is the default labels: public beats restricted.
   *
   * Highest weight is restricted. First-wins would pick it. Treating []
   * as DEFAULT_LABELS ranks the same way as enforcement.
   *
   * @covers ::compose
   */
  public function testEmptyVocabularyFailsClosed(): void {
    $open = $this->profile('open', [
      'getWeight' => 20,
      'getEgressCeilings' => ['tool' => 'restricted'],
    ]);
    $closed = $this->profile('closed', [
      'getWeight' => 10,
      'getEgressCeilings' => ['tool' => 'public'],
    ]);
    $composed = McpPolicyComposer::compose([$open, $closed], []);
    $this->assertSame('public', $composed['egress_ceilings']['tool']);
  }

  /**
   * An unknown ceiling is stricter than every known label, including public.
   *
   * @covers ::compose
   */
  public function testUnknownCeilingBeatsPublic(): void {
    $known = $this->profile('known', [
      'getEgressCeilings' => ['tool' => 'public'],
    ]);
    $unknown = $this->profile('unknown', [
      'getEgressCeilings' => ['tool' => 'unlisted'],
    ]);
    $composed = McpPolicyComposer::compose(
      [$known, $unknown],
      ['public', 'internal', 'restricted'],
    );
    $this->assertSame('unlisted', $composed['egress_ceilings']['tool']);
  }

  /**
   * Audit fields omit matched_profiles for a single stored profile.
   *
   * @covers ::auditFields
   */
  public function testAuditFieldsSingleProfile(): void {
    $profile = $this->createMock(McpPolicyProfileInterface::class);
    $profile->method('id')->willReturn('content_writer');
    $profile->method('getMatchedProfileIds')->willReturn(['content_writer']);
    $this->assertSame(
      ['profile' => 'content_writer'],
      McpPolicyComposer::auditFields($profile),
    );
  }

  /**
   * Audit fields name every matched source when the view is composed.
   *
   * @covers ::auditFields
   */
  public function testAuditFieldsComposedProfile(): void {
    $profile = $this->createMock(McpPolicyProfileInterface::class);
    $profile->method('id')->willReturn('config_auditor__content_writer');
    $profile->method('getMatchedProfileIds')
      ->willReturn(['config_auditor', 'content_writer']);
    $this->assertSame(
      [
        'profile' => 'config_auditor__content_writer',
        'matched_profiles' => ['config_auditor', 'content_writer'],
      ],
      McpPolicyComposer::auditFields($profile),
    );
  }

  /**
   * Builds a profile mock with shipped-profile defaults plus overrides.
   *
   * @param string $id
   *   Profile id.
   * @param array<string, mixed> $overrides
   *   Getter values to replace the defaults.
   */
  private function profile(string $id, array $overrides = []): McpPolicyProfileInterface {
    $values = [
      'id' => $id,
      'getWeight' => 0,
      'getRoles' => [],
      'allowsRead' => TRUE,
      'allowsWrite' => FALSE,
      'allowsDelete' => FALSE,
      'allowsGraphqlQueries' => FALSE,
      'allowsGraphqlMutations' => FALSE,
      'getAllowedEntityTypes' => [],
      'getDeniedEntityTypes' => [],
      'getRedactedFields' => [],
      'getRateLimitRequests' => 0,
      'getRateLimitWindow' => 60,
      'getResultCountCap' => 0,
      'getResponseSizeCap' => 0,
      'getAllowedIps' => [],
      'allowsConfigRead' => FALSE,
      'allowsConfigWrite' => FALSE,
      'allowsSchemalessConfigWrite' => FALSE,
      'getDeniedConfigTypes' => [],
      'deniesPublish' => TRUE,
      'getMaxModerationState' => '',
      'getModerationCeilings' => [],
      'deniesExternalRedirects' => TRUE,
      'getAllowedRedirectHosts' => [],
      'getEntityRules' => [],
      'getForbiddenRolePermissions' => [],
      'getAcknowledgedRolePermissions' => [],
      'allowsRawSql' => FALSE,
      'allowsScheduledPublish' => FALSE,
      'getEvidenceRequiredActions' => [],
      'getEgressCeilings' => [],
    ];
    foreach ($overrides as $key => $value) {
      $values[$key] = $value;
    }
    $profile = $this->createMock(McpPolicyProfileInterface::class);
    $profile->method('id')->willReturn($values['id']);
    $profile->method('getWeight')->willReturn($values['getWeight']);
    $profile->method('getRoles')->willReturn($values['getRoles']);
    $profile->method('allowsRead')->willReturn($values['allowsRead']);
    $profile->method('allowsWrite')->willReturn($values['allowsWrite']);
    $profile->method('allowsDelete')->willReturn($values['allowsDelete']);
    $profile->method('allowsGraphqlQueries')->willReturn($values['allowsGraphqlQueries']);
    $profile->method('allowsGraphqlMutations')->willReturn($values['allowsGraphqlMutations']);
    $profile->method('getAllowedEntityTypes')->willReturn($values['getAllowedEntityTypes']);
    $profile->method('getDeniedEntityTypes')->willReturn($values['getDeniedEntityTypes']);
    $profile->method('getRedactedFields')->willReturn($values['getRedactedFields']);
    $profile->method('getRateLimitRequests')->willReturn($values['getRateLimitRequests']);
    $profile->method('getRateLimitWindow')->willReturn($values['getRateLimitWindow']);
    $profile->method('getResultCountCap')->willReturn($values['getResultCountCap']);
    $profile->method('getResponseSizeCap')->willReturn($values['getResponseSizeCap']);
    $profile->method('getAllowedIps')->willReturn($values['getAllowedIps']);
    $profile->method('allowsConfigRead')->willReturn($values['allowsConfigRead']);
    $profile->method('allowsConfigWrite')->willReturn($values['allowsConfigWrite']);
    $profile->method('allowsSchemalessConfigWrite')->willReturn($values['allowsSchemalessConfigWrite']);
    $profile->method('getDeniedConfigTypes')->willReturn($values['getDeniedConfigTypes']);
    $profile->method('deniesPublish')->willReturn($values['deniesPublish']);
    $profile->method('getMaxModerationState')->willReturn($values['getMaxModerationState']);
    $profile->method('getModerationCeilings')->willReturn($values['getModerationCeilings']);
    $profile->method('deniesExternalRedirects')->willReturn($values['deniesExternalRedirects']);
    $profile->method('getAllowedRedirectHosts')->willReturn($values['getAllowedRedirectHosts']);
    $profile->method('getEntityRules')->willReturn($values['getEntityRules']);
    $profile->method('getForbiddenRolePermissions')->willReturn($values['getForbiddenRolePermissions']);
    $profile->method('getAcknowledgedRolePermissions')->willReturn($values['getAcknowledgedRolePermissions']);
    $profile->method('allowsRawSql')->willReturn($values['allowsRawSql']);
    $profile->method('getEvidenceRequiredActions')->willReturn($values['getEvidenceRequiredActions']);
    $profile->method('getEgressCeilings')->willReturn($values['getEgressCeilings']);
    $rules = $values['getEntityRules'];
    $profile->method('allowsDeleteForEntityType')->willReturnCallback(
      static fn(string $type): bool => (bool) ($rules[$type]['allow_delete'] ?? $values['allowsDelete']),
    );
    $profile->method('allowsWriteForEntityType')->willReturnCallback(
      static fn(string $type): bool => (bool) ($rules[$type]['allow_write'] ?? $values['allowsWrite']),
    );
    $profile->method('deniesPublishForEntityType')->willReturnCallback(
      static function (string $type) use ($rules, $values): bool {
        if (array_key_exists('allow_publish', $rules[$type] ?? [])) {
          return !(bool) $rules[$type]['allow_publish'];
        }
        return (bool) $values['deniesPublish'];
      },
    );
    $profile->method('allowsScheduledPublishForEntityType')->willReturnCallback(
      static function (string $type) use ($rules, $values): bool {
        if (array_key_exists('allow_scheduled_publish', $rules[$type] ?? [])) {
          return (bool) $rules[$type]['allow_scheduled_publish'];
        }
        return (bool) $values['allowsScheduledPublish'];
      },
    );
    return $profile;
  }

}
