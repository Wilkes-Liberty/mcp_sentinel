<?php

declare(strict_types=1);

namespace Drupal\mcp_sentinel\Service;

use Drupal\Core\CronInterface;

/**
 * Runs cron without the principal of the request that started it.
 *
 * A web request can run cron. Core switches to the anonymous account for it,
 * but the sealed principal stays. Cron would then be limited to the tenant of
 * that request, and what it creates would belong to that tenant.
 */
final class McpCron implements CronInterface {

  /**
   * Constructs the decorator.
   *
   * @param \Drupal\Core\CronInterface $inner
   *   The decorated cron service.
   * @param \Drupal\mcp_sentinel\Service\McpPrincipalContextJob $job
   *   Hides the sealed principal for the length of a job.
   */
  public function __construct(
    private readonly CronInterface $inner,
    private readonly McpPrincipalContextJob $job,
  ) {}

  /**
   * {@inheritdoc}
   */
  public function run() {
    $scope = $this->job->begin();
    try {
      return $this->inner->run();
    }
    finally {
      $this->job->release($scope);
    }
  }

}
