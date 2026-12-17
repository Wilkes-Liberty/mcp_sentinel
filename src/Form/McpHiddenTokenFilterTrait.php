<?php

declare(strict_types=1);

namespace Drupal\mcp_sentinel\Form;

/**
 * Strips Drupal's hidden tokens from a GET filter form.
 *
 * The form_build_id, form_id, and form_token inputs would otherwise
 * land in the query string. Attach as a #process callback on the form.
 */
trait McpHiddenTokenFilterTrait {

  /**
   * Removes hidden system inputs from a GET form.
   *
   * @param array $element
   *   The form element being processed.
   *
   * @return array
   *   The element without the hidden system fields.
   */
  public static function removeHiddenTokens(array $element): array {
    unset($element['form_build_id'], $element['form_id'], $element['form_token']);
    return $element;
  }

}
