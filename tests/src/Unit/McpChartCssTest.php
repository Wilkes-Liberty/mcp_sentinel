<?php

declare(strict_types=1);

namespace Drupal\Tests\mcp_sentinel\Unit;

use Drupal\Component\Serialization\Yaml;
use Drupal\mcp_sentinel\Service\McpChartRenderer;
use Drupal\Tests\UnitTestCase;
use PHPUnit\Framework\Attributes\Group;

/**
 * Locks the chart size caps in the shared chart stylesheet.
 *
 * A grid with auto-fit and a 1fr maximum stretches a single chart across
 * the whole row, and Chart.js then draws a canvas as tall as it is wide.
 * Functional tests do not run Chart.js, so the rules are asserted here.
 *
 * @group mcp_sentinel
 */
#[Group('mcp_sentinel')]
final class McpChartCssTest extends UnitTestCase {

  /**
   * The chart stylesheet.
   */
  private string $css;

  /**
   * {@inheritdoc}
   */
  protected function setUp(): void {
    parent::setUp();
    $css = file_get_contents(dirname(__DIR__, 3) . '/css/charts.css');
    if (!is_string($css)) {
      $this->fail('charts.css is not readable.');
    }
    $this->css = $css;
  }

  /**
   * Both chart grids use fixed-maximum tracks.
   */
  public function testChartGridsUseBoundedTracks(): void {
    $pattern = '/\.mcp-charts,\s*\.mcp-audit-chart-strip \{[^}]*'
      . 'grid-template-columns:\s*'
      . 'repeat\(auto-fill,\s*minmax\(280px,\s*400px\)\)/s';
    $this->assertMatchesRegularExpression($pattern, $this->css);
  }

  /**
   * Canvas and SVG charts are capped at the renderer height.
   */
  public function testChartHeightIsCapped(): void {
    $height = McpChartRenderer::CHART_HEIGHT . 'px';
    $canvas = '/\.mcp-chart-cell canvas \{[^}]*max-height:\s*'
      . preg_quote($height, '/') . '/s';
    $svg = '/\.mcp-chart__svg \{[^}]*max-height:\s*'
      . preg_quote($height, '/') . '/s';
    $this->assertMatchesRegularExpression($canvas, $this->css);
    $this->assertMatchesRegularExpression($svg, $this->css);
  }

  /**
   * The dashboard library pulls in the chart stylesheet.
   *
   * The audit log attaches the charts library directly; that page is
   * covered by McpAuditFilterExportTest::testChartStylesheetIsLoaded().
   * Site-wide banner placement attaches banner, not dashboard, so a
   * critical banner does not load chart CSS on every admin page.
   */
  public function testDashboardLibraryDependsOnCharts(): void {
    $libraries = Yaml::decode((string) file_get_contents(
      dirname(__DIR__, 3) . '/mcp_sentinel.libraries.yml',
    ));
    $this->assertArrayHasKey(
      'css/charts.css',
      $libraries['charts']['css']['theme'],
    );
    $this->assertContains(
      'mcp_sentinel/charts',
      $libraries['dashboard']['dependencies'],
    );
    $this->assertArrayNotHasKey('js', $libraries['charts']);
  }

}
