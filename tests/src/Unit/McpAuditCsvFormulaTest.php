<?php

declare(strict_types=1);

namespace Drupal\Tests\mcp_sentinel\Unit;

use Drupal\Component\Serialization\Yaml;
use Drupal\mcp_sentinel\Controller\McpAuditController;
use Drupal\Tests\UnitTestCase;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Group;

/**
 * CSV export must not become a spreadsheet formula.
 *
 * @coversDefaultClass \Drupal\mcp_sentinel\Controller\McpAuditController
 *
 * @group mcp_sentinel
 */
#[CoversClass(McpAuditController::class)]
#[Group('mcp_sentinel')]
final class McpAuditCsvFormulaTest extends UnitTestCase {

  /**
   * Formula triggers, including after leading whitespace, are quoted.
   *
   * @param string $value
   *   The raw cell.
   * @param string $expected
   *   The exported cell.
   *
   * @covers ::neutralizeCsvCell
   * @dataProvider formulaProvider
   */
  #[DataProvider('formulaProvider')]
  public function testNeutralizeCsvCell(string $value, string $expected): void {
    $this->assertSame($expected, McpAuditController::neutralizeCsvCell($value));
  }

  /**
   * Cells that are not formulas are unchanged.
   *
   * @covers ::neutralizeCsvCell
   */
  public function testSafeCellsAreUnchanged(): void {
    $this->assertSame('Test node', McpAuditController::neutralizeCsvCell('Test node'));
    $this->assertSame('127.0.0.1', McpAuditController::neutralizeCsvCell('127.0.0.1'));
    $this->assertSame('', McpAuditController::neutralizeCsvCell(''));
    $this->assertSame('42', McpAuditController::neutralizeCsvCell('42'));
  }

  /**
   * Agent-supplied label and user agent are neutralized in column order.
   *
   * Metadata that merely contains a formula character inside JSON is
   * left as JSON. The cell itself does not start with a trigger.
   *
   * @covers ::auditExportCsvCells
   */
  public function testExportRowNeutralizesUntrustedCells(): void {
    $row = (object) [
      'id' => 7,
      'timestamp' => 1700000000,
      'uid' => 2,
      'operation' => '=denied',
      'entity_type' => 'node',
      'bundle' => 'article',
      'entity_id' => '-1',
      'entity_label' => '=HYPERLINK("http://evil.example","open")',
      'ip_address' => '127.0.0.1',
      'user_agent' => "+cmd|' /C calc'!A0",
      'prev_hash' => 'abc',
      'row_hash' => 'def',
    ];
    $cells = McpAuditController::auditExportCsvCells($row, ['note' => '@SUM(A1)']);

    $this->assertSame('7', $cells[0]);
    $this->assertSame('1700000000', $cells[1]);
    $this->assertSame("'=denied", $cells[3]);
    $this->assertSame('node', $cells[4]);
    $this->assertSame("'-1", $cells[6]);
    $this->assertSame("'=HYPERLINK(\"http://evil.example\",\"open\")", $cells[7]);
    $this->assertSame("'+cmd|' /C calc'!A0", $cells[9]);
    $this->assertStringStartsWith('{', $cells[10]);
    $this->assertStringContainsString('@SUM(A1)', $cells[10]);
    $this->assertSame('abc', $cells[11]);
  }

  /**
   * The audit-log permission is restricted and names field values.
   */
  public function testAuditLogPermissionIsRestricted(): void {
    $yaml = (string) file_get_contents(dirname(__DIR__, 3) . '/mcp_sentinel.permissions.yml');
    $matched = preg_match(
      '/^view mcp sentinel audit log:\n(.*?)\naccess mcp sentinel context:/ms',
      $yaml,
      $block,
    );
    $this->assertSame(1, $matched);
    $this->assertStringContainsString('restrict access: true', $block[1]);
    $this->assertStringContainsString('changed entity fields', $block[1]);
  }

  /**
   * Libraries omit version so Drupal.org packaging injects the release.
   */
  public function testLibraryVersionsAreOmittedForPackaging(): void {
    $libraries = Yaml::decode((string) file_get_contents(
      dirname(__DIR__, 3) . '/mcp_sentinel.libraries.yml',
    ));
    $this->assertIsArray($libraries);
    $this->assertEqualsCanonicalizing(
      ['admin', 'banner', 'charts', 'dashboard', 'sealed_token', 'status_strip'],
      array_keys($libraries),
    );
    foreach ($libraries as $definition) {
      $this->assertIsArray($definition);
      $this->assertArrayNotHasKey('version', $definition);
    }
  }

  /**
   * Formula-looking cells and the expected quoted form.
   *
   * @return array<string, array{0: string, 1: string}>
   *   Input cell and neutralized cell.
   */
  public static function formulaProvider(): array {
    return [
      'equals' => ['=1+1', "'=1+1"],
      'plus' => ['+1+1', "'+1+1"],
      'minus' => ['-1+1', "'-1+1"],
      'at' => ['@SUM(A1)', "'@SUM(A1)"],
      'leading spaces' => ['  =1+1', "'  =1+1"],
      'leading tab' => ["\t=1+1", "'\t=1+1"],
      'leading crlf' => ["\r\n@SUM(A1)", "'\r\n@SUM(A1)"],
      'leading bom' => ["\xEF\xBB\xBF=1", "'\xEF\xBB\xBF=1"],
      'already quoted' => ["'=1+1", "'=1+1"],
      'entity label' => ['Quarterly report', 'Quarterly report'],
      'user agent' => ['TestUA/1.0', 'TestUA/1.0'],
    ];
  }

}
