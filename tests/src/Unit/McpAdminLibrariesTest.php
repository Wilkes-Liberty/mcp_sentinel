<?php

declare(strict_types=1);

namespace Drupal\Tests\mcp_sentinel\Unit;

use Drupal\Component\Serialization\Yaml;
use Drupal\Tests\UnitTestCase;
use PHPUnit\Framework\Attributes\Group;

/**
 * Locks the admin asset split so strip and banner CSS cannot drift again.
 *
 * @group mcp_sentinel
 */
#[Group('mcp_sentinel')]
final class McpAdminLibrariesTest extends UnitTestCase {

  /**
   * Parsed mcp_sentinel.libraries.yml.
   *
   * @var array<string, mixed>
   */
  private array $libraries;

  /**
   * {@inheritdoc}
   */
  protected function setUp(): void {
    parent::setUp();
    $decoded = Yaml::decode((string) file_get_contents(
      dirname(__DIR__, 3) . '/mcp_sentinel.libraries.yml',
    ));
    if (!is_array($decoded)) {
      $this->fail('mcp_sentinel.libraries.yml is not readable YAML.');
    }
    $this->libraries = $decoded;
  }

  /**
   * Banner and status-strip assets are dedicated libraries.
   */
  public function testBannerAndStatusStripAreDedicatedLibraries(): void {
    $this->assertArrayHasKey(
      'css/banner.css',
      $this->libraries['banner']['css']['theme'],
    );
    $this->assertArrayHasKey(
      'js/banner.js',
      $this->libraries['banner']['js'],
    );
    $this->assertEqualsCanonicalizing(
      ['core/drupal', 'core/once', 'core/drupalSettings'],
      $this->libraries['banner']['dependencies'],
    );
    $this->assertArrayHasKey(
      'css/status-strip.css',
      $this->libraries['status_strip']['css']['theme'],
    );
    $this->assertArrayNotHasKey('js', $this->libraries['status_strip']);
  }

  /**
   * The dashboard pulls banner, strip, and charts; it does not own their files.
   */
  public function testDashboardDependsOnSplitLibraries(): void {
    $this->assertEqualsCanonicalizing(
      [
        'mcp_sentinel/banner',
        'mcp_sentinel/status_strip',
        'mcp_sentinel/charts',
      ],
      $this->libraries['dashboard']['dependencies'],
    );
    $this->assertArrayHasKey(
      'css/dashboard.css',
      $this->libraries['dashboard']['css']['theme'],
    );
    $this->assertArrayNotHasKey('js', $this->libraries['dashboard']);
    $this->assertArrayNotHasKey(
      'css/banner.css',
      $this->libraries['dashboard']['css']['theme'],
    );
    $this->assertArrayNotHasKey(
      'css/status-strip.css',
      $this->libraries['dashboard']['css']['theme'],
    );
    $this->assertArrayNotHasKey(
      'css/status-strip.css',
      $this->libraries['admin']['css']['theme'],
    );
  }

  /**
   * Strip rules live in one sheet; admin and dashboard copies are gone.
   */
  public function testStatusStripCssIsNotDuplicated(): void {
    $strip = $this->readCss('css/status-strip.css');
    $this->assertMatchesRegularExpression(
      '/\.mcp-status-strip__item--gate \{[^}]*grid-column:\s*span 2/s',
      $strip,
    );
    $this->assertMatchesRegularExpression(
      '/\.mcp-status-strip__next \{[^}]*margin-top:\s*0\.25em/s',
      $strip,
    );

    $this->assertDoesNotMatchRegularExpression(
      '/\.mcp-status-strip\b/',
      $this->readCss('css/admin.css'),
    );
    $this->assertDoesNotMatchRegularExpression(
      '/\.mcp-status-strip\b/',
      $this->readCss('css/dashboard.css'),
    );
    $this->assertDoesNotMatchRegularExpression(
      '/\.mcp-banner\b/',
      $this->readCss('css/dashboard.css'),
    );
  }

  /**
   * Site-wide banner placement attaches the banner library, not dashboard.
   */
  public function testPageTopAttachesBannerLibrary(): void {
    $module = file_get_contents(dirname(__DIR__, 3) . '/mcp_sentinel.module');
    if (!is_string($module)) {
      $this->fail('mcp_sentinel.module is not readable.');
    }
    $this->assertMatchesRegularExpression(
      "/function mcp_sentinel_page_top\(.*?'library' => \['mcp_sentinel\/banner'\]/s",
      $module,
    );
    $this->assertDoesNotMatchRegularExpression(
      "/function mcp_sentinel_page_top\(.*?'library' => \['mcp_sentinel\/dashboard'\]/s",
      $module,
    );
  }

  /**
   * Reads a module CSS file relative to the module root.
   */
  private function readCss(string $relative): string {
    $css = file_get_contents(dirname(__DIR__, 3) . '/' . $relative);
    if (!is_string($css)) {
      $this->fail($relative . ' is not readable.');
    }
    return $css;
  }

}
