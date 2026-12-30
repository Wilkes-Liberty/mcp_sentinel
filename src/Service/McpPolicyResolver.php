<?php

declare(strict_types=1);

namespace Drupal\mcp_sentinel\Service;

use Drupal\Core\Cache\Cache;
use Drupal\Core\Config\ConfigFactoryInterface;
use Drupal\Core\Entity\EntityTypeManagerInterface;
use Drupal\Core\Session\AccountInterface;
use Drupal\Core\Session\AccountProxyInterface;
use Drupal\mcp_sentinel\Entity\McpPolicyProfile;
use Drupal\mcp_sentinel\McpPolicyProfileInterface;
use Drupal\mcp_sentinel\Value\McpPrincipalContext;
use Symfony\Component\HttpFoundation\RequestStack;

/**
 * Resolves whether a request is governed and which policy profile applies.
 *
 * Governance keys on the validated OAuth agent channel (consumer client_id or
 * agent scope on the request's access token). The Phase-1 role-based check is
 * retained only as a local-dev fallback, enabled by the
 * governed_role_fallback setting plus
 * $settings['mcp_sentinel_allow_role_fallback'] or PHPUnit. That
 * settings.php flag is for local-only stacks: header-based proxy
 * detection misses a proxy that adds no Forwarded /
 * X-Forwarded-* headers. HTTP fallback is refused when
 * reverse_proxy is on or a Forwarded / X-Forwarded-* header is
 * present. Profile selection still uses the
 * account's roles so per-admin policy stays intact even on
 * OAuth-authenticated requests (TokenAuthUser returns the subject's
 * roles via getRoles()). When compose_policy_profiles is on and more
 * than one enabled profile matches those roles, the resolver returns a
 * request-time composition instead of the single highest-weight winner.
 */
final class McpPolicyResolver {

  /**
   * Roles that must never govern (they would capture all/anonymous traffic).
   */
  private const FORBIDDEN_ROLES = ['anonymous', 'authenticated'];

  /**
   * Constructs a McpPolicyResolver.
   *
   * @param \Drupal\Core\Config\ConfigFactoryInterface $configFactory
   *   The config factory service.
   * @param \Drupal\Core\Entity\EntityTypeManagerInterface $entityTypeManager
   *   The entity type manager service.
   * @param \Drupal\Core\Session\AccountProxyInterface $currentUser
   *   The current user proxy.
   * @param \Drupal\mcp_sentinel\Service\McpOauthContext $oauthContext
   *   The OAuth context service used to detect the agent channel.
   * @param \Symfony\Component\HttpFoundation\RequestStack|null $requestStack
   *   Request stack used to refuse proxied role-fallback callers and
   *   to stamp fallback provenance.
   * @param \Drupal\mcp_sentinel\Service\McpClassificationResolver|null $classification
   *   Classification vocabulary used when composing egress ceilings.
   *   Nullable so a compiled container that still passes five arguments
   *   does not fatal. When omitted, compose() ranks
   *   McpClassificationResolver::DEFAULT_LABELS.
   */
  public function __construct(
    private readonly ConfigFactoryInterface $configFactory,
    private readonly EntityTypeManagerInterface $entityTypeManager,
    private readonly AccountProxyInterface $currentUser,
    private readonly McpOauthContext $oauthContext,
    private readonly ?RequestStack $requestStack = NULL,
    private readonly ?McpClassificationResolver $classification = NULL,
  ) {}

  /**
   * Returns the full set of governed role IDs.
   *
   * Combines roles from mcp_sentinel.settings:governed_roles with roles
   * referenced by any enabled policy profile.
   *
   * @return string[]
   *   A deduplicated list of governed role IDs.
   */
  public function getGovernedRoles(): array {
    $roles = $this->configFactory
      ->get('mcp_sentinel.settings')
      ->get('governed_roles') ?? [];
    foreach ($this->loadProfiles() as $profile) {
      $roles = array_merge($roles, $profile->getRoles());
    }
    // Never let anonymous/authenticated govern — that would capture all traffic
    // regardless of how the config was set (UI or hand-edited YAML).
    $roles = array_diff($roles, self::FORBIDDEN_ROLES);
    return array_values(array_unique(array_filter($roles)));
  }

  /**
   * Determines whether the current request is a governed MCP agent request.
   *
   * Governed when the request is authenticated on the OAuth agent channel
   * (designated consumer client_id or an agent scope on the access token).
   * The role-based check is only honoured as a local-dev fallback when
   * governed_role_fallback is enabled and McpRoleFallbackGate permits
   * the caller. This ensures that an admin's cookie-session UI stays
   * ungoverned while their token-bearing agent traffic is fully
   * governed and audited.
   *
   * @param \Drupal\Core\Session\AccountInterface|null $account
   *   The account to check for role fallback, or NULL to use the current user.
   *
   * @return bool
   *   TRUE if this request is on the governed agent channel, or if the
   *   role fallback is enabled and the account holds a governed role.
   */
  public function isGoverned(?AccountInterface $account = NULL): bool {
    if ($this->oauthContext->isAgentChannel()) {
      return TRUE;
    }
    $config = $this->configFactory->get('mcp_sentinel.settings');
    if (!$config->get('governed_role_fallback')) {
      return FALSE;
    }
    $request = $this->requestStack?->getCurrentRequest();
    if (!McpRoleFallbackGate::permitted($request)) {
      return FALSE;
    }
    $account ??= $this->currentUser;
    if (!(bool) array_intersect($account->getRoles(), $this->getGovernedRoles())) {
      return FALSE;
    }
    $request?->attributes->set(
      McpPrincipalContext::FALLBACK_ATTRIBUTE,
      TRUE,
    );
    return TRUE;
  }

  /**
   * Returns the active policy profile for the given account.
   *
   * Returns the highest-weight enabled profile whose roles intersect the
   * account's roles, or a request-time composition of every matching
   * profile when compose_policy_profiles is on, falling back to the
   * 'default' profile. Returns NULL if the account is not governed.
   *
   * @param \Drupal\Core\Session\AccountInterface|null $account
   *   The account to resolve for, or NULL to use the current user.
   *
   * @return \Drupal\mcp_sentinel\McpPolicyProfileInterface|null
   *   The resolved profile, or NULL if the account is not governed.
   */
  public function resolve(
    ?AccountInterface $account = NULL,
  ): ?McpPolicyProfileInterface {
    $account ??= $this->currentUser;
    if (!$this->isGoverned($account)) {
      return NULL;
    }

    return $this->resolveForRoles($account->getRoles());
  }

  /**
   * Returns the profile that governs an arbitrary set of role IDs.
   *
   * Split out of resolve() so callers that have no account and no request —
   * notably the governed raw-SQL Drush command, which runs on the CLI where
   * there is no OAuth channel to key on — resolve a profile through exactly
   * the same weighting, tie-breaking, and optional composition as an HTTP
   * request would, instead of reimplementing it and drifting.
   *
   * This deliberately does NOT consult isGoverned(): it answers "which profile
   * covers these roles", not "is this request governed". Callers that need the
   * latter must ask separately.
   *
   * @param string[] $roles
   *   Role IDs to match profiles against.
   *
   * @return \Drupal\mcp_sentinel\McpPolicyProfileInterface|null
   *   The highest-weight matching profile, a composed view of every match
   *   when compose_policy_profiles is on, the role-less default profile when
   *   nothing matches, or NULL when no profile exists at all.
   */
  public function resolveForRoles(array $roles): ?McpPolicyProfileInterface {
    $matched = [];
    $default = NULL;
    foreach ($this->loadProfiles() as $profile) {
      $profileRoles = $profile->getRoles();
      if (!$profileRoles) {
        $default = $profile;
        continue;
      }
      if (array_intersect($profileRoles, $roles)) {
        $matched[] = $profile;
      }
    }
    if ($matched === []) {
      return $default;
    }
    $sorted = McpPolicyComposer::sortProfiles($matched);
    if (count($sorted) === 1 || !$this->composeEnabled()) {
      return $sorted[0];
    }
    $composed = McpPolicyProfile::create(
      McpPolicyComposer::compose($sorted, $this->classificationLabels()),
    );
    $composed->enforceIsNew();
    return $composed;
  }

  /**
   * Cache tags of everything that decides which policy applies.
   *
   * An answer that depends on resolve() needs them also when no profile
   * applies, because a new, enabled or changed profile can change that.
   *
   * @return string[]
   *   The tags of the settings and of the list of profiles.
   */
  public function getCacheTags(): array {
    return Cache::mergeTags(
      ['config:mcp_sentinel.settings'],
      $this->entityTypeManager->getDefinition('mcp_policy_profile')->getListCacheTags(),
    );
  }

  /**
   * Whether matching profiles are composed instead of winner-takes-all.
   */
  public function composeEnabled(): bool {
    return (bool) $this->configFactory
      ->get('mcp_sentinel.settings')
      ->get('compose_policy_profiles');
  }

  /**
   * Classification vocabulary used when composing egress ceilings.
   *
   * Delegates to McpClassificationResolver::labels() so composition
   * ranks the same trimmed, de-duplicated labels as enforcement,
   * including the default fallback when the site has configured none.
   * When the resolver was not injected, DEFAULT_LABELS is used.
   *
   * @return string[]
   *   Ordered labels, lowest first.
   */
  private function classificationLabels(): array {
    return $this->classification?->labels()
      ?? McpClassificationResolver::DEFAULT_LABELS;
  }

  /**
   * Loads all enabled policy profiles.
   *
   * @return \Drupal\mcp_sentinel\McpPolicyProfileInterface[]
   *   An array of enabled profile entities.
   */
  private function loadProfiles(): array {
    $profiles = $this->entityTypeManager
      ->getStorage('mcp_policy_profile')
      ->loadMultiple();
    $result = [];
    foreach ($profiles as $profile) {
      if ($profile instanceof McpPolicyProfileInterface && $profile->status()) {
        $result[] = $profile;
      }
    }
    return $result;
  }

}
