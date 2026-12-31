<?php

declare(strict_types=1);

namespace Drupal\Tests\mcp_sentinel_server\Kernel;

use Drupal\Core\Lock\DatabaseLockBackend;
use Drupal\Core\Session\UserSession;
use Drupal\KernelTests\KernelTestBase;
use Drupal\mcp_server\Controller\McpServerController;
use Drupal\mcp_server\Event\McpAuthorizationDeniedEvent;
use Drupal\Tests\mcp_sentinel\Traits\McpAuditSchemaTestTrait;
use Mcp\Schema\Request\CallToolRequest;
use Mcp\Server\Event\ErrorEvent;
use Mcp\Server\Event\RequestEvent;
use Mcp\Server\Server;
use Mcp\Server\Session\InMemorySessionStore;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\StreamedResponse;
use Symfony\Component\HttpKernel\Event\ResponseEvent;
use Symfony\Component\HttpKernel\HttpKernelInterface;
use Symfony\Component\HttpKernel\KernelEvents;

/**
 * Checks durable denial evidence through real protocol and stream cleanup.
 */
#[Group('mcp_sentinel')]
#[Group('mcp_sentinel_server')]
#[RunTestsInSeparateProcesses]
final class McpAuthorizationAuditTest extends KernelTestBase {

  use McpAuditSchemaTestTrait;

  /**
   * {@inheritdoc}
   */
  protected static $modules = [
    'system', 'user', 'field', 'filter', 'text', 'file', 'node',
    'serialization', 'jsonapi', 'tool', 'key', 'image', 'options',
    'path_alias', 'consumers', 'simple_oauth', 'encrypt', 'audit_chain',
    'mcp_sentinel',
  ];

  /**
   * {@inheritdoc}
   */
  protected function setUp(): void {
    parent::setUp();
    $list = $this->container->get('extension.list.module');
    if (!$list->exists('mcp_server') || !$list->exists('mcp_server_tool_bridge')) {
      $this->markTestSkipped('drupal/mcp_server and mcp_server_tool_bridge must be installed.');
    }
    if (!class_exists(McpAuthorizationDeniedEvent::class)) {
      // McpDeferredAuditAttributionTest covers the logger on every version.
      $this->markTestSkipped('Needs an MCP Server version with the authorization-denied event.');
    }
    // mcp/sdk 0.10 moved these off Mcp\Event. Older SDK builds skip rather
    // than fatal when the listener closures are compiled.
    if (!class_exists(ErrorEvent::class) || !class_exists(RequestEvent::class)) {
      $this->markTestSkipped('Needs mcp/sdk 0.10 event classes under Mcp\\Server\\Event.');
    }
    $this->installEntitySchema('user');
    $this->installEntitySchema('consumer');
    $this->installAuditChainSchema();
    $this->installConfig(['mcp_sentinel']);
    $this->enableModules([
      'mcp_server',
      'mcp_server_tool_bridge',
      'mcp_sentinel_server',
    ]);
    $this->installConfig(['mcp_server']);
  }

  /**
   * A denied batch member cannot discard a stream or strand its session lock.
   */
  public function testDeniedBatchMemberPreservesStreamAndSessionCleanup(): void {
    $actor = $this->container->get('current_user');
    $actor->setAccount(new UserSession(['uid' => 42]));
    /** @var \ArrayObject<string, mixed> $state */
    $state = new \ArrayObject();
    [$response, $lock_name] = $this->callSuspendingTool($state, TRUE, TRUE);
    $lock = $this->container->get('lock');
    $this->assertFalse($lock->lockMayBeAvailable($lock_name));
    $actor->setAccount(new UserSession(['uid' => 43]));
    $prior_request = $this->container->get('request_stack')->getCurrentRequest();
    $wire = '';
    ob_start(static function (string $chunk) use (&$wire): string {
      $wire .= $chunk;
      return '';
    });
    try {
      $response->sendContent();
    }
    finally {
      ob_end_clean();
    }
    $this->assertStringContainsString('Suspending tool finished', $wire, $state['error'] ?? '');
    $this->assertStringContainsString('"id":2', $wire);
    $this->assertStringContainsString('"code":-32002', $wire);
    $this->assertTrue($state['completed']);
    $this->assertFalse($state['denied_handler_ran']);
    $this->assertSame(1, $state['denial_events']);
    $rows = $this->container->get('database')->select('audit_chain_log', 'l')
      ->fields('l', ['operation', 'metadata', 'uid', 'ip_address', 'user_agent', 'timestamp'])->execute()->fetchAll();
    $this->assertCount(1, $rows, 'Exactly one denial must survive the unrelated tool rollback.');
    $this->assertSame('denied_access', $rows[0]->operation);
    $this->assertSame(42, (int) $rows[0]->uid, 'Deferred evidence must retain the denied caller.');
    $this->assertSame('192.0.2.42', $rows[0]->ip_address);
    $this->assertSame(1234567890, (int) $rows[0]->timestamp);
    $this->assertSame('Chronicle qualification', $rows[0]->user_agent);
    $this->assertSame(43, (int) $actor->id());
    $this->assertSame($prior_request, $this->container->get('request_stack')->getCurrentRequest());
    $metadata = $this->container->get('mcp_sentinel.audit_logger')->decodeMetadata($rows[0]->metadata);
    $this->assertSame('insufficient_scope', $metadata['reason']);
    $this->assertSame('original-client', $metadata['mcp_client']);
    $this->assertSame(403, $metadata['http_status']);
    $this->assertSame(
      'unverified',
      $metadata['principal_key'] ?? NULL,
      'A Server authorization denial without a sealed principal must still classify the row.',
    );
    $this->assertSame('unverified', $metadata['human_key'] ?? NULL);
    $this->assertArrayNotHasKey('token', $metadata);
    $this->assertStringNotContainsString('Private diagnostic', $rows[0]->metadata);
    $this->assertFalse($this->container->get('database')->inTransaction());
    $this->assertTrue($lock->lockMayBeAvailable($lock_name));
  }

  /**
   * Calls a tool that suspends its Fiber, through the real SDK transport.
   *
   * @param \ArrayObject<string, mixed> $state
   *   Receives a 'completed' key, TRUE once the tool resumes and returns.
   * @param bool $in_transaction
   *   Whether the tool suspends inside a transaction that it then rolls back.
   * @param bool $denied_batch
   *   Whether to include a policy-denied member in the same batch.
   *
   * @return array{\Symfony\Component\HttpFoundation\StreamedResponse, string}
   *   The unsent streamed response and the session lock name.
   */
  private function callSuspendingTool(\ArrayObject $state, bool $in_transaction, bool $denied_batch = FALSE): array {
    $state['completed'] = FALSE;
    $state['denied_handler_ran'] = FALSE;
    $state['denial_events'] = 0;
    $dispatcher = $this->container->get('event_dispatcher');
    $dispatcher->addListener(ErrorEvent::class, static function (ErrorEvent $event) use ($state): void {
      if ($event->getThrowable() !== NULL) {
        $state['error'] = $event->getThrowable()->getMessage();
      }
    });
    $dispatcher->addListener(RequestEvent::class, static function (RequestEvent $event): void {
      $request = $event->getRequest();
      if ($request instanceof CallToolRequest && $request->name === 'denied_fixture') {
        // Abort the denied member before its handler runs. mcp_server
        // 2.0.0-beta8 removed McpAuthorizationDeniedException; Protocol
        // still maps any throw from this listener to JSON-RPC. The
        // message must not land on the surviving audit row.
        throw new \RuntimeException('Private diagnostic must not leak');
      }
    });
    $dispatcher->addListener(McpAuthorizationDeniedEvent::class, static function () use ($state): void {
      $state['denial_events']++;
    });
    $database = $this->container->get('database');
    $this->container->set('lock', new DatabaseLockBackend($database));
    $server = Server::builder()
      ->setServerInfo('lock-regression', '1.0.0')
      ->setEventDispatcher($dispatcher)
      ->setSession(new InMemorySessionStore())
      ->addTool(static function () use ($database, $in_transaction, $state): string {
        $transaction = $in_transaction ? $database->startTransaction() : NULL;
        \Fiber::suspend();
        $transaction?->rollBack();
        $state['completed'] = TRUE;
        return 'Suspending tool finished';
      }, name: 'suspending_fixture')
      ->addTool(static function () use ($state): string {
        $state['denied_handler_ran'] = TRUE;
        return 'Must never execute';
      }, name: 'denied_fixture')
      ->build();
    $this->container->set('mcp_server.server', $server);
    $controller = McpServerController::create($this->container);
    $factory = $this->container->get('psr7.http_message_factory');

    $request = $this->buildJsonRpcRequest('initialize', [
      'protocolVersion' => '2025-06-18',
      'capabilities' => [],
      'clientInfo' => ['name' => 'lock-regression', 'version' => '1.0'],
    ]);
    $initialized = $controller->handle($request, $factory->createRequest($request));
    $session_id = $initialized->getHeaderLine('Mcp-Session-Id');
    $this->assertNotEmpty($session_id);

    $request = $this->buildJsonRpcRequest('tools/call', [
      'name' => 'suspending_fixture',
      'arguments' => new \stdClass(),
    ], $session_id);
    if ($denied_batch) {
      $allowed = json_decode($request->getContent(), TRUE, 512, JSON_THROW_ON_ERROR);
      $denied = [
        'jsonrpc' => '2.0',
        'id' => 2,
        'method' => 'tools/call',
        'params' => [
          'name' => 'denied_fixture',
          'arguments' => new \stdClass(),
        ],
      ];
      $request = Request::create('/mcp', 'POST', [], [], [], [
        'CONTENT_TYPE' => 'application/json',
        'HTTP_MCP_SESSION_ID' => $session_id,
        'REMOTE_ADDR' => '192.0.2.42',
        'REQUEST_TIME' => 1234567890,
        'REQUEST_TIME_FLOAT' => 1234567890.25,
        'HTTP_USER_AGENT' => 'Chronicle qualification',
        'HTTP_X_MCP_CLIENT' => 'original-client',
      ], json_encode([$allowed, $denied], JSON_THROW_ON_ERROR));
      $request->attributes->set('_route', 'mcp_server.handle');
      $this->container->get('request_stack')->push($request);
    }
    $response = $controller->handle($request, $factory->createRequest($request));
    $this->assertInstanceOf(StreamedResponse::class, $response);
    if ($denied_batch) {
      $event = new ResponseEvent($this->container->get('http_kernel'), $request, HttpKernelInterface::MAIN_REQUEST, $response);
      $dispatcher->dispatch($event, KernelEvents::RESPONSE);
      $this->container->get('request_stack')->pop();
      $this->assertSame($response, $event->getResponse(), 'The streaming response and cleanup callback must survive policy denial.');
    }

    return [$response, 'mcp_session:' . hash('sha256', $session_id)];
  }

  /**
   * Builds a POST request to /mcp with a JSON-RPC payload.
   *
   * @param string $method
   *   JSON-RPC method name.
   * @param array<string, mixed> $params
   *   Method parameters.
   * @param string|null $sessionId
   *   Optional Mcp-Session-Id header value.
   */
  private function buildJsonRpcRequest(string $method, array $params = [], ?string $sessionId = NULL): Request {
    $server = ['CONTENT_TYPE' => 'application/json'];
    if ($sessionId !== NULL) {
      $server['HTTP_MCP_SESSION_ID'] = $sessionId;
    }
    return Request::create(
      '/mcp',
      'POST',
      [],
      [],
      [],
      $server,
      json_encode(['jsonrpc' => '2.0', 'id' => 1, 'method' => $method, 'params' => $params], JSON_THROW_ON_ERROR),
    );
  }

}
