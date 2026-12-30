<?php

declare(strict_types=1);

namespace Drupal\mcp_sentinel\EventSubscriber;

use Drupal\Core\Entity\EntityInterface;
use Drupal\Core\Session\AccountProxyInterface;
use Drupal\mcp_sentinel\Enum\McpGovernedSurface;
use Drupal\mcp_sentinel\McpPolicyProfileInterface;
use Drupal\mcp_sentinel\Service\McpAccessChecker;
use Drupal\jsonapi\ResourceType\ResourceType;
use Drupal\mcp_sentinel\Exception\McpPrincipalContextDeniedException;
use Drupal\mcp_sentinel\Service\McpAuditLogger;
use Drupal\mcp_sentinel\Service\McpClassificationResolver;
use Drupal\mcp_sentinel\Service\McpDenyExplainer;
use Drupal\mcp_sentinel\Service\McpGovernanceReadiness;
use Drupal\mcp_sentinel\Service\McpOauthContext;
use Drupal\mcp_sentinel\Service\McpPrincipalContextDispatcher;
use Drupal\mcp_sentinel\Value\McpPrincipalContext;
use Drupal\mcp_sentinel\Service\McpRateLimiter;
use Drupal\mcp_sentinel\Service\McpReadBudgetResolver;
use Symfony\Component\EventDispatcher\EventSubscriberInterface;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpKernel\Event\RequestEvent;
use Symfony\Component\HttpKernel\Exception\AccessDeniedHttpException;
use Symfony\Component\HttpKernel\Exception\BadRequestHttpException;
use Symfony\Component\HttpKernel\Exception\ServiceUnavailableHttpException;
use Symfony\Component\HttpKernel\Exception\TooManyRequestsHttpException;
use Symfony\Component\HttpKernel\KernelEvents;

/**
 * Governs JSON:API and GraphQL requests: IP, budgets, entity type, result caps.
 *
 * Core has no hook_jsonapi_resource_params_alter.
 * This subscriber runs at KernelEvents::REQUEST priority -20 (after routing and
 * authentication but before the JSON:API controller parses pagination params),
 * so the database never reads excess rows for governed agents.
 *
 * Three governance gates fire here for governed (profile-resolved) JSON:API
 * traffic:
 * 1. IP allowlist — the request subscriber is the single seam that uniformly
 *    covers BOTH the collection endpoint (/jsonapi/node/article) and individual
 *    resources (/jsonapi/node/article/{uuid}) as well as writes. The individual
 *    and write paths are ALSO IP-gated by hook_entity_access (defence in
 *    depth); the collection (filter-access) path was NOT, so an agent from a
 *    disallowed IP could enumerate collections. Enforcing here closes that gap
 *    for every JSON:API shape at once. A 403 is returned when the client IP is
 *    not in the profile's non-empty allowed_ips list. An empty allowed_ips list
 *    imposes no restriction.
 * 2. result_count_cap on page[limit] — a 400 Bad Request is returned when the
 *    requested page[limit] exceeds the effective (finite-by-default) cap, an
 *    absent page[limit] is pinned to a cap smaller than JSON:API's default
 *    page size, and per-principal request and collection-page budgets bound
 *    chained calls and pagination amplification (#3616540).
 * 3. Entity type policy — a 403 with one denied_access row when the profile
 *    excludes the route's own resource type, before any query runs (#3650477).
 *    The per-entity check in hook_entity_access() stays the backstop, and is
 *    what covers included entities and the targets of a related route.
 *
 * These gates only apply to requests that:
 * 1. Have a path containing '/jsonapi/' (covers both '/jsonapi/...' and
 *    language-prefixed paths like '/en/jsonapi/...')
 * 2. Are governed (policy resolver returns a non-NULL profile).
 */
final class McpJsonApiPageLimitSubscriber implements EventSubscriberInterface {

  /**
   * Constructs an McpJsonApiPageLimitSubscriber.
   *
   * @param \Drupal\mcp_sentinel\Service\McpAccessChecker $accessChecker
   *   The MCP Sentinel access checker, used for the IP-allowlist gate.
   * @param \Drupal\mcp_sentinel\Service\McpGovernanceReadiness $readiness
   *   Source-governance readiness evaluator.
   * @param \Drupal\Core\Session\AccountProxyInterface $currentUser
   *   Current authenticated account.
   * @param \Drupal\mcp_sentinel\Service\McpRateLimiter $rateLimiter
   *   Per-principal request-budget enforcement (finite by default).
   * @param \Drupal\mcp_sentinel\Service\McpReadBudgetResolver $budgets
   *   Effective read-budget resolution.
   * @param \Drupal\mcp_sentinel\Service\McpAuditLogger $auditLogger
   *   Audit logger for bounded budget-denial evidence rows.
   * @param \Drupal\mcp_sentinel\Service\McpClassificationResolver|null $classification
   *   Classification egress ceilings (d.o #3616540 part 2). Nullable for the
   *   deploy window in which the cached container still passes six arguments;
   *   without it no ceiling is evaluated here, exactly the previous behavior.
   * @param \Drupal\mcp_sentinel\Service\McpPrincipalContextDispatcher|null $principalDispatcher
   *   Principal and tenant gate. Nullable only while a cached container
   *   still has the previous argument list; a missing dispatcher fails closed.
   * @param \Drupal\mcp_sentinel\Service\McpDenyExplainer|null $denyExplainer
   *   Operator explainer. Nullable for a cached container that predates it.
   */
  public function __construct(
    private readonly McpAccessChecker $accessChecker,
    private readonly McpGovernanceReadiness $readiness,
    private readonly AccountProxyInterface $currentUser,
    private readonly McpRateLimiter $rateLimiter,
    private readonly McpReadBudgetResolver $budgets,
    private readonly McpAuditLogger $auditLogger,
    private readonly ?McpClassificationResolver $classification = NULL,
    private readonly ?McpPrincipalContextDispatcher $principalDispatcher = NULL,
    private readonly ?McpDenyExplainer $denyExplainer = NULL,
  ) {}

  /**
   * {@inheritdoc}
   */
  public static function getSubscribedEvents(): array {
    return [
      KernelEvents::REQUEST => [
        // After routing (32) and the principal seal (30), before the dynamic
        // page cache answers (27).
        ['onRequestBeforeDynamicPageCache', 28],
        ['onRequest', -20],
      ],
    ];
  }

  /**
   * Refuses an excluded resource type before a cached response can answer.
   *
   * A response with no entities in it carries no entity access cacheability,
   * so the dynamic page cache may hold a 200 built for an ungoverned request
   * that matches this one. A cache hit stops the event before onRequest()
   * runs. Only a request that will be refused is handled here. It goes through
   * onRequest() so the principal, IP and budget gates still come first and the
   * refusal has one implementation.
   *
   * @param \Symfony\Component\HttpKernel\Event\RequestEvent $event
   *   The request event.
   */
  public function onRequestBeforeDynamicPageCache(RequestEvent $event): void {
    if (!$event->isMainRequest()) {
      return;
    }
    $request = $event->getRequest();
    $surface = McpGovernedSurface::fromPath($request->getPathInfo());
    $resourceType = $request->attributes->get('resource_type');
    if ($surface !== McpGovernedSurface::JsonApi || !$resourceType instanceof ResourceType) {
      return;
    }
    $profile = $this->readiness->evaluate(
      $surface,
      $this->currentUser,
      $this->requiredScope($surface, $request),
    )->profile();
    if ($profile !== NULL
      && $this->accessChecker->entityTypeDenialReason($resourceType->getEntityTypeId(), $profile) !== NULL) {
      $this->onRequest($event);
    }
  }

  /**
   * Checks and enforces the page[limit] cap for governed JSON:API requests.
   *
   * @param \Symfony\Component\HttpKernel\Event\RequestEvent $event
   *   The request event.
   *
   * @throws \Symfony\Component\HttpKernel\Exception\BadRequestHttpException
   *   When the requested page[limit] exceeds the profile cap.
   * @throws \Symfony\Component\HttpKernel\Exception\AccessDeniedHttpException
   *   When the dispatcher is missing, the principal gate refuses the
   *   call, or the profile excludes the requested resource type.
   */
  public function onRequest(RequestEvent $event): void {
    if (!$event->isMainRequest()) {
      return;
    }
    $request = $event->getRequest();
    $surface = McpGovernedSurface::fromPath($request->getPathInfo());
    if ($surface === NULL) {
      return;
    }

    $requiredScope = $this->requiredScope($surface, $request);
    $readiness = $this->readiness->evaluate(
      $surface,
      $this->currentUser,
      $requiredScope,
    );
    $scopes = is_array($requiredScope) ? $requiredScope : [$requiredScope];
    // Paladin or sealed-token claims fail closed even when readiness
    // is not applicable (undesignated client / contract not ready).
    // Role fallback with no bearer stays on the profile path.
    if ($this->requestHasGovernedToken($request)
      || ($readiness->isApplicable() && $readiness->isReady())) {
      $this->requirePrincipal($surface->value, $scopes);
    }
    if (!$readiness->isApplicable()) {
      return;
    }
    if (!$readiness->isReady()) {
      $reason = $readiness->reason();
      $message = $this->denyExplainer?->refuse($reason->value)
        ?? McpDenyExplainer::CALLER_MESSAGE;
      if ($reason->isAuthorizationFailure()) {
        throw new AccessDeniedHttpException($message);
      }
      throw new ServiceUnavailableHttpException(NULL, $message);
    }

    $profile = $readiness->profile();
    if ($profile === NULL) {
      throw new ServiceUnavailableHttpException(
        NULL,
        $this->denyExplainer?->refuse('active_profile_missing')
          ?? McpDenyExplainer::CALLER_MESSAGE,
      );
    }

    // IP allowlist: deny the whole JSON:API request (collection, individual or
    // write) when the client IP is not permitted. An empty allowed_ips list
    // imposes no restriction. Client IP is not a cache context, but the
    // JSON:API controller already varies/uncaches dynamic-page responses; this
    // 403 is an exception thrown before the controller runs, so no allowed
    // result can be re-served across IPs from this seam.
    if (!$this->accessChecker->isClientIpAllowed($profile)) {
      throw new AccessDeniedHttpException(
        $this->denyExplainer?->refuse('Source IP not permitted by MCP Sentinel policy.')
          ?? McpDenyExplainer::CALLER_MESSAGE,
      );
    }

    // Request budget (#3616540): every governed JSON:API request counts
    // against the finite-by-default per-principal request budget. This is the
    // source-side chained-action floor — pagination loops, retries, and
    // follow-on calls all consume it.
    $uid = (int) $this->currentUser->id();
    if (!$this->rateLimiter->check($profile, $uid, NULL)) {
      $this->auditLogger->log('read_budget_denied', [
        'surface' => $surface->value,
        'budget' => 'requests',
        'profile' => $profile->id(),
        'path' => $request->getPathInfo(),
      ]);
      throw new TooManyRequestsHttpException(NULL,
        $this->denyExplainer?->refuse(
          'MCP Sentinel request budget exceeded for the active profile (read_budget_exceeded). Retry after the current window.',
          NULL,
          FALSE,
        ) ?? McpDenyExplainer::CALLER_MESSAGE,
      );
    }
    $this->rateLimiter->register($profile, $uid, NULL);

    if ($surface === McpGovernedSurface::JsonApi) {
      $this->refuseExcludedResourceType($request, $profile);
    }

    // Classification egress ceiling (d.o #3616540 part 2): the routed
    // resource type names the entity type and bundle before the controller
    // runs, so an over-ceiling type is refused here for EVERY method — a
    // JSON:API write echoes the entity, which is egress too. Evaluated after
    // the request budget on purpose: probing costs budget.
    if ($surface === McpGovernedSurface::JsonApi && $this->classification !== NULL) {
      $resourceType = $request->attributes->get('resource_type');
      if ($resourceType instanceof ResourceType && $this->classification->assignsAboveLowest()) {
        $ceiling = $this->classification->effectiveCeiling($profile, $surface);
        $label = $this->classification->labelForEntityType($resourceType->getEntityTypeId(), $resourceType->getBundle());
        if ($ceiling !== NULL && $this->classification->exceeds($label, $ceiling)) {
          $this->classification->evidence($profile, $surface, $resourceType->getEntityTypeId(), $resourceType->getBundle(), '', $label, $ceiling);
          $event->setResponse($this->classification->refusalResponse());
          return;
        }
      }
    }

    if ($surface !== McpGovernedSurface::JsonApi) {
      // The GraphQL surface shares only the request budget at this seam; row
      // bounding happens in the graphql submodule's result pass and byte
      // bounding in the response subscriber.
      return;
    }

    // Page budget (#3616540): collection reads count against a windowed
    // per-principal page budget so pagination cannot amplify a bounded
    // per-request cap into an unbounded export.
    if (in_array($request->getMethod(), ['GET', 'HEAD'], TRUE)
      && $this->isCollectionRequest($request)) {
      if (!$this->rateLimiter->checkPageBudget($profile, $uid)) {
        $this->auditLogger->log('read_budget_denied', [
          'surface' => 'jsonapi',
          'budget' => 'pages',
          'profile' => $profile->id(),
          'path' => $request->getPathInfo(),
        ]);
        throw new TooManyRequestsHttpException(NULL,
          $this->denyExplainer?->refuse(
            'MCP Sentinel collection page budget exceeded for the active profile (page_budget_exceeded). Retry after the current window.',
            NULL,
            FALSE,
          ) ?? McpDenyExplainer::CALLER_MESSAGE,
        );
      }
      $this->rateLimiter->registerPageBudget($profile, $uid);
    }

    $cap = $this->budgets->effectiveResultCap($profile);
    if ($cap <= 0) {
      return;
    }

    // JSON:API uses page[limit] (nested in the 'page' query param array).
    $page = $request->query->all('page');
    if (!isset($page['limit'])) {
      // JSON:API's own default page size is 50. A finite cap below that must
      // bind the default page too, so the absent limit is pinned to the cap —
      // otherwise omitting page[limit] would read more rows than requesting
      // the maximum the policy allows.
      if ($cap < 50) {
        $page['limit'] = $cap;
        $request->query->set('page', $page);
      }
      return;
    }

    $limit = (int) $page['limit'];
    // A zero, negative, or non-numeric value (cast to 0) is invalid on its own
    // terms — leave it for JSON:API's own parameter validation rather than
    // treating it as a cap violation.
    if ($limit < 1) {
      return;
    }
    if ($this->budgets->limitExceedsCap($limit, $profile)) {
      $this->refuseLimitAboveCap($limit, $cap);
    }
  }

  /**
   * Throws when $limit is above a positive cap.
   *
   * @param int $limit
   *   Requested page[limit].
   * @param int $cap
   *   Effective finite cap.
   *
   * @throws \Symfony\Component\HttpKernel\Exception\BadRequestHttpException
   *   When the requested limit exceeds the cap.
   */
  public function refuseLimitAboveCap(int $limit, int $cap): void {
    if ($limit > $cap) {
      throw new BadRequestHttpException(
        $this->denyExplainer?->refuse(sprintf(
          'Requested page[limit] %d exceeds the MCP Sentinel result cap of %d '
          . 'for the active profile. Reduce page[limit] or contact the site admin.',
          $limit,
          $cap,
        )) ?? McpDenyExplainer::CALLER_MESSAGE,
      );
    }
  }

  /**
   * Refuses the request when the profile excludes the routed resource type.
   *
   * Every JSON:API route for a resource names its own type in the
   * resource_type attribute, so this covers the collection, individual,
   * related, relationship and file upload routes for every method. It runs
   * after the request budget so that probing for types costs budget.
   *
   * The exception carries no cacheability metadata. JSON:API then builds an
   * error response with max-age 0, so the 403 is never stored.
   *
   * @param \Symfony\Component\HttpFoundation\Request $request
   *   The incoming request.
   * @param \Drupal\mcp_sentinel\McpPolicyProfileInterface $profile
   *   The active profile.
   *
   * @throws \Symfony\Component\HttpKernel\Exception\AccessDeniedHttpException
   *   When the entity type is denied, or is missing from a non-empty allowlist.
   */
  private function refuseExcludedResourceType(Request $request, McpPolicyProfileInterface $profile): void {
    $resourceType = $request->attributes->get('resource_type');
    if (!$resourceType instanceof ResourceType) {
      return;
    }
    $entityTypeId = $resourceType->getEntityTypeId();
    $reason = $this->accessChecker->entityTypeDenialReason($entityTypeId, $profile);
    if ($reason === NULL) {
      return;
    }
    $entity = $request->attributes->get('entity');
    $entity = $entity instanceof EntityInterface ? $entity : NULL;
    $operation = match ($request->getMethod()) {
      'GET', 'HEAD' => 'view',
      'POST' => $entity === NULL ? 'create' : 'update',
      'DELETE' => $request->attributes->get('_on_relationship') ? 'update' : 'delete',
      default => 'update',
    };
    throw new AccessDeniedHttpException(
      $this->denyExplainer?->refuse(
        $reason,
        (string) $profile->id(),
        TRUE,
        $entityTypeId,
        $entity === NULL ? NULL : (string) $entity->id(),
        $operation,
        $entity,
      ) ?? McpDenyExplainer::CALLER_MESSAGE,
    );
  }

  /**
   * The OAuth scope a request needs, or any-of scopes for GraphQL.
   *
   * GraphQL travels over POST for queries and mutations; the HTTP seam
   * cannot see the operation type. Accept either GraphQL-relevant scope
   * so write-only mutation agents are not refused here and read-only
   * query agents are still measured. Operation scope is applied by
   * GraphqlGovernanceSubscriber. JSON:API keeps the verb-derived scope.
   *
   * @return string|list<string>
   *   One exact scope, or the acceptable scopes.
   */
  private function requiredScope(McpGovernedSurface $surface, Request $request): string|array {
    if ($surface === McpGovernedSurface::Graphql) {
      return ['mcp_read', 'mcp_write'];
    }
    return in_array($request->getMethod(), ['GET', 'HEAD'], TRUE) ? 'mcp_read' : 'mcp_write';
  }

  /**
   * Whether Paladin or sealed-token claims are on this request.
   *
   * A Simple OAuth TokenAuthUser without those attributes is not
   * included: ordinary JSON:API OAuth traffic stays ungoverned.
   */
  private function requestHasGovernedToken(Request $request): bool {
    return $request->attributes->has(McpPrincipalContext::CLAIMS_ATTRIBUTE)
      || $request->attributes->has(McpOauthContext::SEALED_ATTRIBUTE);
  }

  /**
   * Refuses a governed call missing dispatcher, principal, tenant, or scope.
   *
   * @param string $surfaceId
   *   Surface name recorded on the denial row.
   * @param list<string> $requiredScopes
   *   Any-of OAuth scopes the sealed token must carry.
   *
   * @throws \Symfony\Component\HttpKernel\Exception\AccessDeniedHttpException
   *   When the principal gate refuses the call.
   */
  private function requirePrincipal(string $surfaceId, array $requiredScopes = []): void {
    if ($this->principalDispatcher === NULL) {
      // A NULL dispatcher is a cached container that was not rebuilt,
      // not a missing caller token. Fail closed as missing_dispatcher.
      throw new AccessDeniedHttpException(
        $this->denyExplainer?->refuse(
          McpPrincipalContextDeniedException::MISSING_DISPATCHER,
        ) ?? McpDenyExplainer::CALLER_MESSAGE,
      );
    }
    try {
      // Sealed or deny-only audit context; never a live request rebuild.
      $this->principalDispatcher->assertDispatchAllowed(
        [],
        $surfaceId,
        [],
        [],
        $requiredScopes,
      );
    }
    catch (McpPrincipalContextDeniedException) {
      throw new AccessDeniedHttpException(McpDenyExplainer::CALLER_MESSAGE);
    }
  }

  /**
   * Returns TRUE when the request reads a JSON:API collection (a list page).
   *
   * Individual resources and their sub-paths end in (or contain) a UUID;
   * collection URLs end at the resource-type segment. Related/relationship
   * reads of a single resource are deliberately not counted as pages.
   *
   * @param \Symfony\Component\HttpFoundation\Request $request
   *   The incoming request.
   */
  private function isCollectionRequest(Request $request): bool {
    $path = rtrim($request->getPathInfo(), '/');
    return preg_match(
      '@[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}@i',
      $path,
    ) !== 1;
  }

}
