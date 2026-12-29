<?php

declare(strict_types=1);

namespace Drupal\Tests\mcp_sentinel\Traits;

use Drupal\Core\Access\AccessResult;
use Drupal\Core\Session\AccountInterface;
use Drupal\tool\Tool\ToolInterface;
use Symfony\Component\HttpFoundation\Request;

/**
 * F15 IP-allowlist checkAccess() cases for governed write tools.
 *
 * Canonical coverage of the gate itself stays on
 * McpIpAllowlistToolGateTest. This trait is only the deny/allow pair
 * that four write-tool kernel classes had copied.
 *
 * Hosts must implement ipAllowlistWriteTool() and
 * ipAllowlistGovernedAccount().
 */
trait McpIpAllowlistWriteToolGateTrait {

  /**
   * Plugin ID, required inputs, and assertion label for the F15 cases.
   *
   * @return array
   *   A list of plugin id, required input values keyed by name, and
   *   the tool class label used in assertion messages.
   *
   * @phpstan-return array{0: string, 1: array<string, mixed>, 2: string}
   */
  abstract protected function ipAllowlistWriteTool(): array;

  /**
   * Governed account used by the F15 IP-gate cases.
   *
   * The host must also set this account as the current user.
   *
   * @return \Drupal\Core\Session\AccountInterface
   *   The governed account.
   */
  abstract protected function ipAllowlistGovernedAccount(): AccountInterface;

  /**
   * Sets an IP restriction on the default profile.
   *
   * @param string[] $allowedIps
   *   The list of allowed IPs/CIDRs.
   */
  protected function setProfileIps(array $allowedIps): void {
    \Drupal::configFactory()
      ->getEditable('mcp_sentinel.mcp_policy_profile.default')
      ->set('allowed_ips', $allowedIps)
      ->save();
    \Drupal::entityTypeManager()->getStorage('mcp_policy_profile')->resetCache();
  }

  /**
   * Pushes a request with the given REMOTE_ADDR onto the request stack.
   *
   * @param string $remoteAddr
   *   The connecting IP.
   */
  protected function pushRequest(string $remoteAddr): void {
    $request = Request::create('/', 'GET', [], [], [], [
      'REMOTE_ADDR' => $remoteAddr,
    ]);
    \Drupal::service('request_stack')->push($request);
  }

  /**
   * Pops the current request from the stack.
   */
  protected function popRequest(): void {
    \Drupal::service('request_stack')->pop();
  }

  /**
   * Instantiates the write tool with the host's required inputs.
   *
   * @return \Drupal\tool\Tool\ToolInterface
   *   The plugin with required inputs set so access() reaches checkAccess().
   */
  protected function createIpAllowlistWriteTool(): ToolInterface {
    [$pluginId, $inputs] = $this->ipAllowlistWriteTool();
    /** @var \Drupal\tool\Tool\ToolInterface $tool */
    $tool = \Drupal::service('plugin.manager.tool')
      ->createInstance($pluginId);
    foreach ($inputs as $name => $value) {
      $tool->setInputValue($name, $value);
    }
    return $tool;
  }

  /**
   * CheckAccess() denies a governed account from a disallowed IP (F15).
   */
  public function testCheckAccessDeniedFromDisallowedIp(): void {
    [,, $label] = $this->ipAllowlistWriteTool();
    $this->setProfileIps(['203.0.113.0/24']);
    $account = $this->ipAllowlistGovernedAccount();
    $this->pushRequest('192.0.2.1');

    $tool = $this->createIpAllowlistWriteTool();
    $result = $tool->access($account, TRUE);

    // access() returns bool|AccessResultInterface; the TRUE argument is what
    // selects the object. Asserted rather than assumed, so the checks below
    // cannot fail with "method on bool" if that ever changes.
    //
    // Narrowed to the concrete AccessResult, not AccessResultInterface: the
    // interface declares isForbidden() but not getCacheMaxAge(), which comes
    // from the cacheability side. Asserting the interface alone trades one
    // static error for another.
    $this->assertInstanceOf(AccessResult::class, $result);
    $this->assertTrue(
      $result->isForbidden(),
      sprintf(
        '%s must deny a governed account whose IP is not in the allowlist.',
        $label,
      ),
    );
    $this->assertSame(
      0,
      $result->getCacheMaxAge(),
      'An IP-gate denial must be uncacheable.',
    );
    $this->popRequest();
  }

  /**
   * CheckAccess() allows a governed account from an allowed IP (F15).
   */
  public function testCheckAccessAllowedFromAllowedIp(): void {
    [,, $label] = $this->ipAllowlistWriteTool();
    $this->setProfileIps(['203.0.113.0/24']);
    $account = $this->ipAllowlistGovernedAccount();
    $this->pushRequest('203.0.113.42');

    $tool = $this->createIpAllowlistWriteTool();
    $result = $tool->access($account, TRUE);

    $this->assertFalse(
      $result->isForbidden(),
      sprintf(
        '%s must allow a governed account whose IP is in the allowlist.',
        $label,
      ),
    );
    $this->popRequest();
  }

}
