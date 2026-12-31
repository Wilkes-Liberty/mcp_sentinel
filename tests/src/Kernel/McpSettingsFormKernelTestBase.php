<?php

declare(strict_types=1);

namespace Drupal\Tests\mcp_sentinel\Kernel;

use Drupal\Tests\mcp_sentinel\Traits\McpAuditSchemaTestTrait;
use Drupal\Component\Utility\NestedArray;
use Drupal\Core\Render\Element;
use Drupal\KernelTests\KernelTestBase;
use Drupal\user\Entity\Role;

/**
 * Shared kernel fixture for tests that build and submit McpSettingsForm.
 *
 * Hosts keep only their assertions. This is a base class, not a trait:
 * Drupal 11.4 KernelTestBase::bootKernel() calls self::getModulesToEnable(),
 * so a trait override is never invoked, and a trait cannot declare $modules
 * (it conflicts with KernelTestBase's empty default).
 */
abstract class McpSettingsFormKernelTestBase extends KernelTestBase {

  use McpAuditSchemaTestTrait;

  /**
   * {@inheritdoc}
   */
  protected static $modules = [
    'system', 'user', 'field', 'filter', 'text', 'file', 'node',
    'serialization', 'jsonapi', 'tool', 'key', 'image', 'options',
    'path_alias', 'consumers', 'simple_oauth', 'encrypt',
    'audit_chain', 'mcp_sentinel',
  ];

  /**
   * {@inheritdoc}
   */
  protected function setUp(): void {
    parent::setUp();
    $this->installEntitySchema('user');
    $this->installEntitySchema('path_alias');
    // Settings form build counts consumers. The module is enabled, so the
    // count queries the storage; KernelTestBase does not install it.
    $this->installEntitySchema('consumer');
    $this->installAuditChainSchema();
    $this->installSchema('mcp_sentinel', [
      'mcp_sentinel_content_locks',
      'mcp_sentinel_webhook_delivery',
    ]);
    $this->installConfig(['mcp_sentinel', 'user']);
    // The shipped governed_roles default names mcp_api; the checkboxes element
    // rejects a submitted value that is not one of its options.
    Role::create(['id' => 'mcp_api', 'label' => 'MCP API'])->save();
  }

  /**
   * Collects every processed element's default value, keyed by #parents.
   *
   * Lets a test submit a form programmatically with the same values it would
   * carry untouched, then override only the elements under test.
   *
   * @param array<string, mixed> $form
   *   A form array, or a child element, from FormBuilder::getForm().
   *
   * @return array<string, mixed>
   *   Submitted values keyed as the form's #parents structure.
   */
  protected function defaultValues(array $form): array {
    $values = [];
    foreach (Element::children($form) as $key) {
      $element = $form[$key];
      if (is_array($element)
        && array_key_exists('#default_value', $element)
        && isset($element['#parents'])
        && ($element['#input'] ?? FALSE)) {
        NestedArray::setValue(
          $values,
          $element['#parents'],
          $element['#default_value'],
        );
      }
      if (is_array($element)) {
        $values = NestedArray::mergeDeep($values, $this->defaultValues($element));
      }
    }
    return $values;
  }

}
