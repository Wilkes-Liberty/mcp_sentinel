<?php

declare(strict_types=1);

namespace Drupal\mcp_sentinel\Drush\Commands;

use Consolidation\AnnotatedCommand\Hooks\HookManager;
use Drupal\mcp_sentinel\Service\McpPrincipalContextJob;
use Drush\Attributes as CLI;
use Drush\Commands\AutowireTrait;
use Drush\Commands\DrushCommands;
use Symfony\Component\DependencyInjection\Attribute\Autowire;

/**
 * Opens a deny-only overlay for every Drush command.
 *
 * Drush dispatches ConsoleEvents::COMMAND / TERMINATE on its own
 * eventDispatcher, not Drupal's event_dispatcher. The Symfony
 * Console subscriber therefore never runs for Drush. These
 * PRE/POST_COMMAND_HOOK methods are the Drush-native overlay.
 * The hook target is `*`, so a Drush-hosted stdio server is
 * never admitted for governed tools. Governed tools refuse
 * (`missing_principal`) until a hop token supplies a Paladin
 * principal.
 *
 * user:login is Bootstrap NONE. PRE_COMMAND_HOOK therefore
 * runs before Drupal module command files exist.
 * LoginCommands::login() then calls doBootstrap(FULL).
 * DrupalBoot8::addDrupalModuleDrushCommands() registers this
 * class, and POST_COMMAND_HOOK fires on an instance whose
 * preCommand() never ran. An empty handle stack is a no-op so
 * that path cannot fail a successful read command. Every handle
 * preCommand() pushed is still closed.
 *
 * @internal Queue items open the overlay in the worker, not here.
 */
final class McpPrincipalContextCommands extends DrushCommands {

  use AutowireTrait;

  /**
   * Overlay handles opened by preCommand() and not yet closed.
   *
   * Innermost last. A stack, not a single slot: Drush can nest
   * invocations, and a post-command hook can fire twice. The
   * matching postCommand() pops. An empty stack is a no-op.
   *
   * @var list<\Drupal\mcp_sentinel\Service\McpJobScopeHandle>
   */
  private array $handles = [];

  /**
   * Constructs the Drush hook command file.
   *
   * Autowire reaches the public job helper. The holder is
   * public:false and is not retrieved from the container here.
   *
   * @param \Drupal\mcp_sentinel\Service\McpPrincipalContextJob $job
   *   Opens and closes the deny-only overlay for this invocation.
   */
  public function __construct(
    #[Autowire(service: 'mcp_sentinel.principal_context_job')]
    private readonly McpPrincipalContextJob $job,
  ) {
    parent::__construct();
  }

  /**
   * Begins a job overlay for this Drush invocation.
   */
  #[CLI\Hook(type: HookManager::PRE_COMMAND_HOOK, target: '*')]
  public function preCommand(): void {
    $this->handles[] = $this->job->begin();
  }

  /**
   * Ends the job overlay after the command returns.
   *
   * No matching preCommand() is a no-op, not an exception. The
   * user:login dispatch opens this command file only after FULL
   * bootstrap inside the command body, so POST_COMMAND_HOOK can
   * run on a fresh instance. A missing handle must not fail the
   * command; an opened handle must still be closed (fail-closed
   * overlay).
   */
  #[CLI\Hook(type: HookManager::POST_COMMAND_HOOK, target: '*')]
  public function postCommand(): void {
    if ($this->handles === []) {
      return;
    }
    $handle = array_pop($this->handles);
    $this->job->end($handle);
  }

}
