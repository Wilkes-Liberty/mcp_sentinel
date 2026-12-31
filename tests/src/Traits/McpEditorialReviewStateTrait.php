<?php

declare(strict_types=1);

namespace Drupal\Tests\mcp_sentinel\Traits;

use Drupal\workflows\WorkflowInterface;

/**
 * Adds a non-published review state between draft and published.
 *
 * The editorial workflow shipped by ContentModerationTestTrait has only
 * draft, published and archived. A ceiling of draft can only be shown to
 * block a non-publish transition when a state exists between those two.
 */
trait McpEditorialReviewStateTrait {

  /**
   * Inserts needs_review (weight -2) and a draft → review transition.
   *
   * Editorial weights are draft -5, published 0, archived 5. Review sits
   * strictly above draft and below published, and is not a published state.
   *
   * @param \Drupal\workflows\WorkflowInterface $workflow
   *   The editorial workflow to extend.
   */
  protected function addNeedsReviewState(WorkflowInterface $workflow): void {
    $type = $workflow->getTypePlugin();
    if (!$type->hasState('needs_review')) {
      $type->addState('needs_review', 'Needs Review');
    }
    if (!$type->hasTransition('submit_for_review')) {
      $type->addTransition(
        'submit_for_review',
        'Submit for review',
        ['draft'],
        'needs_review',
      );
    }
    $config = $type->getConfiguration();
    $config['states']['needs_review']['weight'] = -2;
    $config['states']['needs_review']['published'] = FALSE;
    $config['states']['needs_review']['default_revision'] = FALSE;
    $type->setConfiguration($config);
    $workflow->save();
  }

}
