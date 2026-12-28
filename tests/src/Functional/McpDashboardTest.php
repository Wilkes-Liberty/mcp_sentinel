<?php

declare(strict_types=1);

namespace Drupal\Tests\mcp_sentinel\Functional;

use Drupal\Tests\BrowserTestBase;
use PHPUnit\Framework\Attributes\Group;

/**
 * Functional coverage for the governance dashboard, routing move, and tabs.
 *
 * @group mcp_sentinel
 */
#[Group('mcp_sentinel')]
#[\PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses]
final class McpDashboardTest extends BrowserTestBase {

  /**
   * {@inheritdoc}
   */
  protected static $modules = ['mcp_sentinel', 'block'];

  /**
   * {@inheritdoc}
   */
  protected $defaultTheme = 'stark';

  /**
   * {@inheritdoc}
   */
  protected function setUp(): void {
    parent::setUp();
    // Stark places no blocks; surface the local-task tabs so they can be
    // asserted (Claro/Gin place this block automatically in production).
    $this->drupalPlaceBlock('local_tasks_block');
  }

  /**
   * The dashboard renders its core widgets for a permitted user.
   */
  public function testDashboardRendersForPermittedUser(): void {
    // The "Webhook deliveries" tab route requires 'administer mcp sentinel';
    // grant both so all three base tabs resolve. 'access site reports' is
    // required to view the core Reports index (/admin/reports) where the
    // dashboard's menu link is asserted below.
    $this->drupalLogin($this->drupalCreateUser([
      'view mcp sentinel audit log',
      'administer mcp sentinel',
      'access site reports',
    ]));
    $this->drupalGet('/admin/reports/mcp-sentinel');
    $this->assertSession()->statusCodeEquals(200);
    $this->assertSession()->elementExists('css', '.mcp-dashboard');
    $this->assertSession()->elementExists('css', '[data-mcp-status-strip]');
    $this->assertSession()->pageTextContains('Agent clients');
    $this->assertSession()->pageTextContains('Readiness');
    $this->assertSession()->pageTextContains('Last whoami');
    $this->assertSession()->linkExists('Add agent client');
    $this->assertSession()->linkExists('Mint sealed token');
    // Posture hero + status tiles present.
    $this->assertSession()->pageTextContains('Governance');
    // Active-controls strip present.
    $this->assertSession()->elementExists('css', '.mcp-active-controls');
    // Local tasks resolve.
    $this->assertSession()->linkExists('Dashboard');
    $this->assertSession()->linkExists('Audit log');
    $this->assertSession()->linkExists('Webhook deliveries');

    // The dashboard is discoverable from the Reports listing, and the settings
    // form from the Web services configuration listing.
    $this->drupalGet('/admin/reports');
    $this->assertSession()->statusCodeEquals(200);
    $this->assertSession()->linkByHrefExists('/admin/reports/mcp-sentinel');
    $this->drupalGet('/admin/config/services/mcp-sentinel');
    $this->assertSession()->statusCodeEquals(200);
    // The collapsed setup guide is present on the settings form and names
    // mcp_server_oauth so readiness does not fail closed after the documented
    // enable line.
    $this->assertSession()->pageTextContains('Quick start for site builders');
    $this->assertSession()->responseContains('mcp_server_oauth');
  }

  /**
   * A read-only dashboard viewer does not receive admin mint or settings links.
   */
  public function testReadOnlyViewerDoesNotSeeAdminLinks(): void {
    $this->drupalLogin($this->drupalCreateUser(['view mcp sentinel audit log']));
    $this->drupalGet('/admin/reports/mcp-sentinel');
    $this->assertSession()->statusCodeEquals(200);
    $this->assertSession()->elementExists('css', '[data-mcp-status-strip]');
    $this->assertSession()->pageTextContains('Readiness');
    $this->assertSession()->linkNotExists('Add agent client');
    $this->assertSession()->linkNotExists('Mint sealed token');
    $this->assertSession()->elementNotExists('css', '.mcp-status-strip__actions a');
  }

  /**
   * An unprivileged user is denied the dashboard.
   */
  public function testDashboardForbiddenForUnprivilegedUser(): void {
    $this->drupalLogin($this->drupalCreateUser([]));
    $this->drupalGet('/admin/reports/mcp-sentinel');
    $this->assertSession()->statusCodeEquals(403);
  }

  /**
   * The audit listing now resolves at the moved /audit path.
   */
  public function testAuditListingMovedToAuditPath(): void {
    $this->drupalLogin($this->drupalCreateUser(['view mcp sentinel audit log']));
    $this->drupalGet('/admin/reports/mcp-sentinel/audit');
    $this->assertSession()->statusCodeEquals(200);
    $this->assertSession()->pageTextContains('Filter audit log');
  }

  /**
   * The six charts render (SVG fallback) and at least one drills to the audit.
   */
  public function testSixChartsRenderWithData(): void {
    $now = \Drupal::time()->getRequestTime();
    foreach (['entity_save', 'entity_save', 'denied_access'] as $op) {
      \Drupal::database()->insert('audit_chain_log')->fields([
        'timestamp' => $now - 60,
        'uid' => 1,
        'operation' => $op,
        'entity_type' => 'node',
        'entity_id' => '1',
        'metadata' => '{}',
      ])->execute();
    }
    $this->drupalLogin($this->drupalCreateUser(['view mcp sentinel audit log']));
    $this->drupalGet('/admin/reports/mcp-sentinel');
    // Six chart cells (SVG fallback — the charts module is absent in CI).
    $this->assertSession()->elementsCount('css', '.mcp-chart-cell', 6);
    $this->assertSession()->elementExists('css', 'svg.mcp-chart__svg');
    $this->assertSession()->pageTextNotContains('No charting library found');
    // At least one chart links into the filtered audit log.
    $this->assertSession()->elementExists('css', '.mcp-chart-cell a[href*="/admin/reports/mcp-sentinel/audit"]');
  }

  /**
   * The window toggle changes the ?window= query and re-renders.
   */
  public function testWindowToggleChangesQuery(): void {
    $this->drupalLogin($this->drupalCreateUser(['view mcp sentinel audit log']));
    $this->drupalGet('/admin/reports/mcp-sentinel', ['query' => ['window' => '7d']]);
    $this->assertSession()->statusCodeEquals(200);
    $this->assertSession()->linkByHrefExists('window=30d');
  }

  /**
   * Verify-now runs, writes last_verify state, redirects, and shows a message.
   *
   * The acting user must have 'administer mcp sentinel' to hit the verify
   * route (and 'view mcp sentinel audit log' to view the dashboard from which
   * the link is rendered); the view-only permission alone is no longer
   * sufficient to reach the verify route.
   */
  public function testVerifyNowWritesStateAndRedirects(): void {
    $admin = $this->drupalCreateUser(['administer mcp sentinel', 'view mcp sentinel audit log']);
    $this->drupalLogin($admin);
    // Follow the CSRF-protected Verify-now link from the dashboard.
    $this->drupalGet('/admin/reports/mcp-sentinel');
    $this->clickLink('Verify chain now');
    $this->assertSession()->statusCodeEquals(200);
    $this->assertSession()->addressEquals('/admin/reports/mcp-sentinel');
    // The action wrote the last-verify state in the drush-compatible shape.
    $last = \Drupal::state()->get('mcp_sentinel.last_verify');
    $this->assertIsArray($last);
    $this->assertArrayHasKey('ok', $last);
    $this->assertArrayHasKey('rows', $last);
    $this->assertArrayHasKey('time', $last);
    $this->assertTrue($last['ok']);
  }

  /**
   * A view-only user gets 403 on the verify route and sees no Verify-now link.
   *
   * 'view mcp sentinel audit log' alone is insufficient to trigger the
   * expensive hash-chain walk; only 'administer mcp sentinel' may reach that
   * route, and the dashboard omits the Verify-now quick-action for view-only
   * users.
   */
  public function testVerifyNowForbiddenForAuditLogViewerOnly(): void {
    $viewer = $this->drupalCreateUser(['view mcp sentinel audit log']);
    $this->drupalLogin($viewer);
    // Direct hit on the verify route → 403 (permission denied).
    $this->drupalGet('/admin/reports/mcp-sentinel/verify');
    $this->assertSession()->statusCodeEquals(403);
    // The dashboard is visible but the Verify-now link must be absent.
    $this->drupalGet('/admin/reports/mcp-sentinel');
    $this->assertSession()->statusCodeEquals(200);
    $this->assertSession()->linkNotExists('Verify chain now');
  }

  /**
   * The Verify-now action is CSRF-protected (no token → access denied).
   *
   * An admin with the correct permission but no CSRF token still gets 403.
   */
  public function testVerifyNowRequiresCsrfToken(): void {
    $this->drupalLogin($this->drupalCreateUser(['administer mcp sentinel']));
    $this->drupalGet('/admin/reports/mcp-sentinel/verify');
    $this->assertSession()->statusCodeEquals(403);
  }

  /**
   * A broken stored chain surfaces the critical banner on the dashboard.
   */
  public function testCriticalBannerShownWhenChainBroken(): void {
    \Drupal::state()->set('mcp_sentinel.last_verify', [
      'ok' => FALSE,
      'broken_at' => 3,
      'rows' => 5,
      'time' => \Drupal::time()->getRequestTime(),
    ]);
    $this->drupalLogin($this->drupalCreateUser(['view mcp sentinel audit log']));
    $this->drupalGet('/admin/reports/mcp-sentinel');
    $this->assertSession()->elementExists('css', '.mcp-banner--critical');
    $this->assertSession()->pageTextNotContains('All clear');
    $this->assertSession()->elementAttributeContains('css', '.mcp-hero', 'data-evidence', 'failed');
  }

  /**
   * A documented unsigned prefix warns and does not call the chain tampered.
   *
   * The evidence state stays failed, so the posture hero is not all-clear.
   */
  public function testUnsignedPrefixWarnsAndIsNotAllClear(): void {
    \Drupal::state()->set('mcp_sentinel.last_verify', [
      'ok' => FALSE,
      'broken_at' => NULL,
      'rows' => 4,
      'time' => \Drupal::time()->getRequestTime(),
      'reason' => 'written_unkeyed',
      'unsigned_prefix' => TRUE,
    ]);
    $this->drupalLogin($this->drupalCreateUser(['view mcp sentinel audit log']));
    $this->drupalGet('/admin/reports/mcp-sentinel');
    $this->assertSession()->elementExists('css', '.mcp-banner--warning');
    $this->assertSession()->elementNotExists('css', '.mcp-banner--critical');
    $this->assertSession()->pageTextContains('Unsigned prefix');
    $this->assertSession()->pageTextContains('unkeyed SHA-256');
    $this->assertSession()->pageTextNotContains('Tampering');
    $this->assertSession()->pageTextNotContains('All clear');
    $this->assertSession()->pageTextContains('Evidence verification failed — posture is not clear.');
    $this->assertSession()->elementAttributeContains('css', '.mcp-hero', 'data-evidence', 'failed');
  }

  /**
   * A disclosed historical exception warns and is not called tampering.
   *
   * The evidence state stays failed, so the posture hero is not all-clear.
   */
  public function testHistoricalExceptionWarnsAndIsNotAllClear(): void {
    \Drupal::state()->set('mcp_sentinel.last_verify', [
      'ok' => FALSE,
      'broken_at' => 3,
      'rows' => 0,
      'time' => \Drupal::time()->getRequestTime(),
      'reason' => 'tampered',
      'unsigned_prefix' => FALSE,
      'historical_exception' => TRUE,
    ]);
    $this->drupalLogin($this->drupalCreateUser(['view mcp sentinel audit log']));
    $this->drupalGet('/admin/reports/mcp-sentinel');
    $this->assertSession()->elementExists('css', '.mcp-banner--warning');
    $this->assertSession()->elementNotExists('css', '.mcp-banner--critical');
    $this->assertSession()->pageTextContains('Historical exception');
    $this->assertSession()->pageTextContains('recovery successor verifies');
    $this->assertSession()->pageTextNotContains('Tampering');
    $this->assertSession()->pageTextNotContains('All clear');
    $this->assertSession()->elementAttributeContains('css', '.mcp-hero', 'data-evidence', 'failed');
  }

  /**
   * First-run never reports all-clear while the chain is unverified.
   */
  public function testFirstRunIsNotAllClear(): void {
    $this->drupalLogin($this->drupalCreateUser(['view mcp sentinel audit log']));
    $this->drupalGet('/admin/reports/mcp-sentinel');
    $this->assertSession()->pageTextNotContains('All clear');
    $this->assertSession()->elementAttributeContains('css', '.mcp-hero', 'data-evidence', 'unknown');
    $this->assertSession()->pageTextContains('Evidence not yet verified');
  }

  /**
   * A successful recent verify can report all-clear when nothing else is wrong.
   */
  public function testVerifiedChainCanBeAllClear(): void {
    \Drupal::state()->set('mcp_sentinel.last_verify', [
      'ok' => TRUE,
      'broken_at' => NULL,
      'rows' => 0,
      'time' => \Drupal::time()->getRequestTime(),
    ]);
    $this->drupalLogin($this->drupalCreateUser(['view mcp sentinel audit log']));
    $this->drupalGet('/admin/reports/mcp-sentinel');
    $this->assertSession()->pageTextContains('All clear');
    $this->assertSession()->elementAttributeContains('css', '.mcp-hero', 'data-evidence', 'verified');
  }

  /**
   * A previously verified chain that gains rows is no longer clear.
   */
  public function testStaleEvidenceIsNotAllClear(): void {
    \Drupal::state()->set('mcp_sentinel.last_verify', [
      'ok' => TRUE,
      'broken_at' => NULL,
      'rows' => 0,
      'time' => \Drupal::time()->getRequestTime() - 60,
    ]);
    $now = \Drupal::time()->getRequestTime();
    \Drupal::database()->insert('audit_chain_log')->fields([
      'timestamp' => $now - 10,
      'uid' => 1,
      'operation' => 'entity_save',
      'entity_type' => 'node',
      'entity_id' => '1',
      'metadata' => '{}',
    ])->execute();
    $this->drupalLogin($this->drupalCreateUser(['view mcp sentinel audit log']));
    $this->drupalGet('/admin/reports/mcp-sentinel');
    $this->assertSession()->pageTextNotContains('All clear');
    $this->assertSession()->elementAttributeContains('css', '.mcp-hero', 'data-evidence', 'stale');
  }

}
