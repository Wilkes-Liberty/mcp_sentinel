<?php

declare(strict_types=1);

namespace Drupal\mcp_sentinel_approval\Hook;

use Drupal\Core\Entity\EntityTypeManagerInterface;
use Drupal\Core\Extension\Requirement\RequirementSeverity;
use Drupal\Core\Hook\Attribute\Hook;
use Drupal\Core\StringTranslation\StringTranslationTrait;
use Drupal\mcp_sentinel_approval\Service\McpBreakGlassManager;
use Drupal\user\RoleInterface;

/**
 * Status-report requirements for the MCP Sentinel Approval submodule.
 */
final class McpSentinelApprovalRequirementsHooks {

  use StringTranslationTrait;

  public function __construct(
    private readonly EntityTypeManagerInterface $entityTypeManager,
  ) {}

  /**
   * Implements hook_runtime_requirements().
   *
   * Break-glass is only safe as a least-privilege, time-boxed role. Report
   * ERROR when the role is missing, is_admin, or holds permissions outside the
   * allowlist (same refuse conditions as McpBreakGlassManager::grant()).
   * Report WARNING when the role is a proper subset of the allowlist — safer
   * elevation, but the documented operator shell is incomplete.
   *
   * Install and update phases run before config and entities are reliable,
   * so the break-glass role posture is only asserted at runtime.
   *
   * @return array<string, array<string, mixed>>
   *   Requirements keyed by ID.
   */
  #[Hook('runtime_requirements')]
  public function runtime(): array {
    $requirements = [];
    $role = $this->entityTypeManager->getStorage('user_role')->load(McpBreakGlassManager::ROLE_ID);
    // Entity storage is EntityInterface|null; RoleInterface is required for
    // isAdmin() / getPermissions() and for treating a non-role as "missing".
    if (!$role instanceof RoleInterface) {
      $requirements['mcp_sentinel_approval_mcp_admin_missing'] = [
        'title' => $this->t('MCP Sentinel Approval: mcp_admin role missing'),
        'value' => $this->t('Not found'),
        'severity' => RequirementSeverity::Error,
        'description' => $this->t('The approval submodule expects a non-admin <code>mcp_admin</code> role for time-boxed break-glass grants. Import the optional config shipped with this module (or create an equivalent role limited to the break-glass allowlist). Break-glass grants are refused until the role exists.'),
      ];
      return $requirements;
    }

    // is_admin is incompatible with an enumerated least-privilege break-glass
    // set: Drupal grants every permission implicitly to is_admin roles.
    if ($role->isAdmin()) {
      $requirements['mcp_sentinel_approval_mcp_admin_is_admin'] = [
        'title' => $this->t('MCP Sentinel Approval: mcp_admin is is_admin'),
        'value' => $this->t('Unsafe'),
        'severity' => RequirementSeverity::Error,
        'description' => $this->t('The <code>mcp_admin</code> role is flagged <code>is_admin</code>, so it holds every permission implicitly. Break-glass grants are refused. Clear <code>is_admin</code> and limit the role to the shipped break-glass allowlist. Do not put approve mcp sentinel operations on this role.'),
      ];
      // is_admin already implies every permission; skip set drift checks.
      return $requirements;
    }

    // Extras = role outgrew the elevation ceiling. Same severity as grant
    // refuse.
    $extras = McpBreakGlassManager::permissionExtras($role);
    if ($extras !== []) {
      $requirements['mcp_sentinel_approval_mcp_admin_extra_permissions'] = [
        'title' => $this->t('MCP Sentinel Approval: mcp_admin has extra permissions'),
        'value' => $this->t('Unsafe'),
        'severity' => RequirementSeverity::Error,
        'description' => $this->t('The <code>mcp_admin</code> role holds permissions outside the break-glass allowlist (@extras). Break-glass grants are refused until those are removed (or moved to a standing role). Allowlist: @allowlist.', [
          '@extras' => implode(', ', $extras),
          '@allowlist' => implode(', ', McpBreakGlassManager::ALLOWED_PERMISSIONS),
        ]),
      ];
    }

    // Missing shipped perms = incomplete operator shell. Narrower is safer, so
    // WARNING only; grant still succeeds on a proper subset.
    $missing = McpBreakGlassManager::permissionMissing($role);
    if ($missing !== []) {
      $requirements['mcp_sentinel_approval_mcp_admin_missing_permissions'] = [
        'title' => $this->t('MCP Sentinel Approval: mcp_admin missing shipped permissions'),
        'value' => $this->t('Incomplete'),
        'severity' => RequirementSeverity::Warning,
        'description' => $this->t('The <code>mcp_admin</code> role is missing shipped break-glass permissions (@missing). Elevation is narrower than the documented operator shell. Restore them from the optional config if operators need that shell during an incident.', [
          '@missing' => implode(', ', $missing),
        ]),
      ];
    }

    return $requirements;
  }

}
