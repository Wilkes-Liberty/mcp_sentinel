<?php

declare(strict_types=1);

namespace Drupal\Tests\mcp_sentinel\Kernel;

use Drupal\Core\Form\FormState;
use Drupal\Core\Form\FormStateInterface;
use Drupal\mcp_sentinel\Form\McpSettingsForm;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;

/**
 * The settings form saves and validates the evidence staleness thresholds.
 *
 * @group mcp_sentinel
 *
 * @runTestsInSeparateProcesses
 */
#[Group('mcp_sentinel')]
#[RunTestsInSeparateProcesses]
final class McpSettingsEvidenceStalenessFormTest extends McpSettingsFormKernelTestBase {

  /**
   * Submits the settings form with its defaults plus the given overrides.
   *
   * @param array<string, mixed> $overrides
   *   Top-level form values to change.
   *
   * @return \Drupal\Core\Form\FormStateInterface
   *   The submitted form state.
   */
  private function submitWith(array $overrides): FormStateInterface {
    $built = \Drupal::formBuilder()->getForm(McpSettingsForm::class);
    $values = array_replace($this->defaultValues($built), $overrides);
    $form_state = (new FormState())->setValues($values);
    \Drupal::formBuilder()->submitForm(McpSettingsForm::class, $form_state);
    $this->container->get('config.factory')->reset('mcp_sentinel.settings');
    return $form_state;
  }

  /**
   * The form shows the shipped defaults and saves new values as integers.
   */
  public function testSavesThresholds(): void {
    $built = \Drupal::formBuilder()->getForm(McpSettingsForm::class);
    $values = $this->defaultValues($built);
    $this->assertSame(86400, (int) ($values['evidence_stale_after'] ?? -1));
    $this->assertSame(0, (int) ($values['evidence_stale_rows'] ?? -1));

    $state = $this->submitWith(['evidence_stale_after' => '3600', 'evidence_stale_rows' => '25']);
    $this->assertSame([], $state->getErrors());
    $config = $this->config('mcp_sentinel.settings');
    $this->assertSame(3600, $config->get('evidence_stale_after'));
    $this->assertSame(25, $config->get('evidence_stale_rows'));
  }

  /**
   * An age below the floor or a negative row count is refused.
   */
  public function testRejectsInvalidThresholds(): void {
    $state = $this->submitWith(['evidence_stale_after' => '120', 'evidence_stale_rows' => '-1']);
    $errors = $state->getErrors();
    $this->assertArrayHasKey('evidence_stale_after', $errors);
    $this->assertArrayHasKey('evidence_stale_rows', $errors);
    $config = $this->config('mcp_sentinel.settings');
    $this->assertSame(86400, $config->get('evidence_stale_after'));
    $this->assertSame(0, $config->get('evidence_stale_rows'));
  }

}
