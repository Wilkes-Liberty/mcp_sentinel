<?php

declare(strict_types=1);

namespace Drupal\Tests\mcp_sentinel\Unit;

use Drupal\mcp_sentinel\Drush\Commands\McpPrincipalContextCommands;
use Drupal\mcp_sentinel\Service\McpPrincipalContextHolder;
use Drupal\mcp_sentinel\Service\McpPrincipalContextJob;
use Drupal\Tests\UnitTestCase;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Group;
use Psr\Log\LoggerInterface;
use Symfony\Component\HttpFoundation\RequestStack;

/**
 * Drush PRE/POST_COMMAND_HOOK open a deny-only overlay per invocation.
 *
 * @coversDefaultClass \Drupal\mcp_sentinel\Drush\Commands\McpPrincipalContextCommands
 *
 * @group mcp_sentinel
 */
#[CoversClass(McpPrincipalContextCommands::class)]
#[Group('mcp_sentinel')]
final class McpPrincipalContextDrushCommandsTest extends UnitTestCase {

  /**
   * PreCommand and postCommand wrap one invocation's deny-only overlay.
   *
   * @covers ::preCommand
   * @covers ::postCommand
   */
  public function testHooksOpenDenyOnlyOverlay(): void {
    $holder = new McpPrincipalContextHolder(new RequestStack());
    $commands = $this->commands($holder);
    $commands->preCommand();
    $this->assertTrue($holder->inJobScope());
    $this->assertNull($holder->get());
    $commands->postCommand();
    $this->assertFalse($holder->inJobScope());
    $this->assertNull($holder->get());
  }

  /**
   * A second Drush invocation enters and leaves its own scope.
   *
   * @covers ::preCommand
   * @covers ::postCommand
   */
  public function testSecondInvocationDoesNotThrowResealRefused(): void {
    $holder = new McpPrincipalContextHolder(new RequestStack());
    $commands = $this->commands($holder);
    $commands->preCommand();
    $commands->postCommand();
    $commands->preCommand();
    $this->assertTrue($holder->inJobScope());
    $commands->postCommand();
    $this->assertFalse($holder->inJobScope());
  }

  /**
   * Post-command without a matching pre is a no-op (user:login dispatch).
   *
   * LoginCommands is Bootstrap NONE, so PRE_COMMAND_HOOK runs before
   * Drupal module command files exist. login() then doBootstrap(FULL),
   * DrupalBoot8::addDrupalModuleDrushCommands() constructs this class,
   * and POST_COMMAND_HOOK fires on that new instance. Throwing here
   * is what made `drush user:login` exit 1 after a successful read.
   *
   * @covers ::postCommand
   */
  public function testUserLoginDispatchPostWithoutPreIsNoOp(): void {
    $holder = new McpPrincipalContextHolder(new RequestStack());
    $commands = $this->commands($holder);
    $commands->postCommand();
    $this->assertFalse($holder->inJobScope());
    $this->assertNull($holder->get());
  }

  /**
   * A second post-command hook after a closed pair is a no-op.
   *
   * @covers ::preCommand
   * @covers ::postCommand
   */
  public function testExtraPostCommandAfterPairIsNoOp(): void {
    $holder = new McpPrincipalContextHolder(new RequestStack());
    $commands = $this->commands($holder);
    $commands->preCommand();
    $commands->postCommand();
    $commands->postCommand();
    $this->assertFalse($holder->inJobScope());
  }

  /**
   * Nested preCommand() calls each get a matching postCommand() close.
   *
   * @covers ::preCommand
   * @covers ::postCommand
   */
  public function testNestedPreCommandClosesEveryHandle(): void {
    $holder = new McpPrincipalContextHolder(new RequestStack());
    $commands = $this->commands($holder);
    $commands->preCommand();
    $commands->preCommand();
    $this->assertTrue($holder->inJobScope());
    $commands->postCommand();
    $this->assertTrue($holder->inJobScope());
    $commands->postCommand();
    $this->assertFalse($holder->inJobScope());
  }

  /**
   * Builds the hook command file against one holder.
   *
   * @param \Drupal\mcp_sentinel\Service\McpPrincipalContextHolder $holder
   *   Overlay holder for this test.
   *
   * @return \Drupal\mcp_sentinel\Drush\Commands\McpPrincipalContextCommands
   *   Command file under test.
   */
  private function commands(McpPrincipalContextHolder $holder): McpPrincipalContextCommands {
    return new McpPrincipalContextCommands(
      new McpPrincipalContextJob(
        $holder,
        $this->createMock(LoggerInterface::class),
      ),
    );
  }

}
