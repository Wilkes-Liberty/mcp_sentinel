<?php

declare(strict_types=1);

namespace Drupal\mcp_sentinel\Plugin\Validation\Constraint;

use Drupal\content_moderation\ModerationInformationInterface;
use Drupal\Core\DependencyInjection\ContainerInjectionInterface;
use Drupal\Core\Entity\ContentEntityInterface;
use Drupal\Core\Entity\EntityPublishedInterface;
use Drupal\Core\Entity\EntityTypeManagerInterface;
use Drupal\mcp_sentinel\McpPolicyProfileInterface;
use Drupal\mcp_sentinel\Service\McpCompositeRedirect;
use Drupal\mcp_sentinel\Service\McpDenyExplainer;
use Drupal\mcp_sentinel\Service\McpModerationCeiling;
use Drupal\mcp_sentinel\Service\McpModerationGate;
use Drupal\mcp_sentinel\Service\McpPolicyResolver;
use Drupal\mcp_sentinel\Service\McpUnmoderatedForwardRevision;
use Symfony\Component\DependencyInjection\ContainerInterface;
use Symfony\Component\Validator\Constraint;
use Symfony\Component\Validator\ConstraintValidator;

/**
 * Validates the deny-publish gate for governed agents.
 *
 * Fires a violation on any save that would make agent-authored content live:
 *
 * - **Moderated**: the incoming moderation_state is a published state. That
 *   covers the transition into publication AND the published → published save
 *   (#3613146): a save that keeps a published state replaces the live default
 *   revision with new content — an effective re-publish with no human in the
 *   loop, previously allowed as an "in-place edit". The remedy rides the
 *   violation message: submit the edit with a non-published moderation_state
 *   (e.g. draft) to create a forward revision for human review.
 * - **Unmoderated**: the incoming status is published, and the entity is
 *   either new or its stored status was not already published. An in-place
 *   edit of already-published content (d.o #3616542) passes validation only
 *   when it is redirectable: the presave redirect stores it as an unpublished
 *   forward revision and the live default revision is untouched. A type that
 *   cannot carry a forward revision is denied here with a stable message.
 *
 * Published → draft, draft → draft, and published → archived always pass.
 *
 * Reporting the unmoderated case here is what makes the refusal *visible*.
 * The presave backstop can only force status back to 0, which returns HTTP 200
 * with the entity silently altered: the caller cannot tell a refusal from a
 * success, and neither can anything built on top of it. A violation surfaces as
 * a 422 through JSON:API and REST, matching the moderated path.
 *
 * The validator early-returns for every non-governed entity and every entity
 * the publish gate does not govern, so the site-wide constraint attachment is
 * cheap. The moderation ceiling is applied before the early return for
 * profiles that permit publishing, so JSON:API and REST writes cannot step
 * over max_moderation_state on those profiles either.
 */
final class McpDenyPublishValidator extends ConstraintValidator implements ContainerInjectionInterface {

  /**
   * Constructs the validator.
   *
   * @param \Drupal\mcp_sentinel\Service\McpPolicyResolver $policyResolver
   *   Resolves whether the request is governed and which profile applies.
   * @param \Drupal\mcp_sentinel\Service\McpModerationGate $moderationGate
   *   Decides what the gate governs and whether a transition publishes.
   * @param \Drupal\Core\Entity\EntityTypeManagerInterface $entityTypeManager
   *   Loads the stored entity to read its pre-edit published status.
   * @param \Drupal\mcp_sentinel\Service\McpCompositeRedirect $compositeRedirect
   *   Decides whether a composite-child write must be denied (pinned by
   *   published content and not safely draftable) — see GitHub #46.
   * @param \Drupal\mcp_sentinel\Service\McpUnmoderatedForwardRevision $unmoderatedRedirect
   *   Decides whether an in-place edit of published unmoderated content is
   *   redirectable to a forward revision or must be denied (d.o #3616542).
   * @param \Drupal\content_moderation\ModerationInformationInterface|null $moderationInformation
   *   The moderation information service, or NULL when Content Moderation is
   *   not installed.
   * @param \Drupal\mcp_sentinel\Service\McpDenyExplainer|null $denials
   *   Records publish refusals when an audit projection applies.
   */
  public function __construct(
    private readonly McpPolicyResolver $policyResolver,
    private readonly McpModerationGate $moderationGate,
    private readonly EntityTypeManagerInterface $entityTypeManager,
    private readonly McpCompositeRedirect $compositeRedirect,
    private readonly McpUnmoderatedForwardRevision $unmoderatedRedirect,
    private readonly ?ModerationInformationInterface $moderationInformation = NULL,
    private readonly ?McpDenyExplainer $denials = NULL,
  ) {}

  /**
   * {@inheritdoc}
   */
  public static function create(ContainerInterface $container): static {
    return new static(
      $container->get('mcp_sentinel.policy_resolver'),
      $container->get('mcp_sentinel.moderation_gate'),
      $container->get('entity_type.manager'),
      $container->get('mcp_sentinel.composite_redirect'),
      $container->get('mcp_sentinel.unmoderated_redirect'),
      $container->has('content_moderation.moderation_information')
        ? $container->get('content_moderation.moderation_information')
        : NULL,
      $container->get('mcp_sentinel.deny_explainer'),
    );
  }

  /**
   * {@inheritdoc}
   */
  public function validate(mixed $value, Constraint $constraint): void {
    if (!$value instanceof ContentEntityInterface || !$constraint instanceof McpDenyPublish) {
      return;
    }

    // Governance scoping — identical to the module's other gates. Ungoverned
    // (cookie-session) traffic is never gated here. The moderation ceiling
    // applies even when the profile permits publishing; deny-publish runs
    // only after that check.
    if (!$this->policyResolver->isGoverned()) {
      return;
    }
    $profile = $this->policyResolver->resolve();
    if ($profile === NULL) {
      return;
    }
    $this->validateModerationCeiling($value, $constraint, $profile);
    if (!$profile->deniesPublishForEntityType($value->getEntityTypeId())) {
      return;
    }

    // Entities whose published status is not editorial go-live — composite
    // children and routing metadata — are not gated by the moderation-state
    // rules below. But a *direct* in-place edit of a composite child (a
    // paragraph)
    // pinned by a published host is itself an effective publish (GitHub #46).
    // The redirect orchestrator classifies it: a redirectable edit is allowed
    // here (the save hooks land it as a host draft), while one that cannot be
    // drafted safely is denied with a 422 — never mutated in place.
    if (!$this->moderationGate->governsPublishedStatus($value)) {
      if ($this->compositeRedirect->classify($value) === McpCompositeRedirect::DECISION_DENY) {
        $this->auditRefusal($value, $profile->id());
        $this->context->buildViolation('Publishing is denied by MCP Sentinel: this content is pinned by published content and cannot be changed in place. A human must publish a revised version.')
          ->addViolation();
      }
      return;
    }

    $moderated = $this->moderationInformation !== NULL
      && $this->moderationInformation->isModeratedEntity($value);

    if (!$moderated) {
      $this->validateUnmoderated($value, $constraint, $profile->id());
      return;
    }

    // The transition target is the entity's incoming moderation_state value.
    $target = $value->get('moderation_state')->value;
    if (!is_string($target) || $target === '') {
      return;
    }
    if (!$this->moderationGate->targetIsPublishedState($value, $target)) {
      // Draft, review, restore, archived … — never a go-live; allow.
      return;
    }

    // The target is a published state. Under deny-publish that is always
    // publish-class (#3613146). A new or unpublished entity is transitioning
    // into publication; an already-published one would have its live default
    // revision replaced with new content — observed in production as bulk
    // in-place mutations of published nodes, with no forward revision and
    // nothing for a human to approve. The previously-allowed "in-place edit"
    // case gets an actionable message naming the sanctioned path.
    $this->auditRefusal($value, $profile->id());
    if (!$value->isNew() && $this->originalIsPublishedState($value)) {
      // Reported at the ENTITY level (no property path), deliberately. The
      // JSON:API PATCH path validates with the payload's field list and
      // EntityConstraintViolationList::filterByFields() drops violations
      // attached to any field absent from the payload — and this bypass is
      // BY DEFINITION a payload with no moderation_state, so a violation at
      // ->atPath('moderation_state') is filtered away and the request sails
      // through with a 200 (how 1.12.0 shipped an incomplete fix; caught by
      // the GitLab functional pipeline). Entity-level violations survive the
      // filter on every path.
      $this->context->buildViolation($constraint->message . ' This save would replace the live revision of published content. '
        . 'Submit the edit with a non-published moderation_state (for example "draft") to create a forward revision for human review.')
        ->addViolation();
      return;
    }

    $this->context->buildViolation($constraint->message)
      ->atPath('moderation_state')
      ->addViolation();
  }

  /**
   * Refuses a target moderation state above the profile ceiling.
   *
   * Independent of deny-publish: a profile that allows publishing still
   * cannot move content past max_moderation_state. Reported at the entity
   * level so JSON:API's filterByFields() cannot drop the violation when
   * moderation_state is absent from the payload.
   *
   * @param \Drupal\Core\Entity\ContentEntityInterface $entity
   *   The entity being validated.
   * @param \Drupal\mcp_sentinel\Plugin\Validation\Constraint\McpDenyPublish $constraint
   *   The constraint carrying the ceiling message.
   * @param \Drupal\mcp_sentinel\McpPolicyProfileInterface $profile
   *   The resolved governance profile.
   */
  private function validateModerationCeiling(
    ContentEntityInterface $entity,
    McpDenyPublish $constraint,
    McpPolicyProfileInterface $profile,
  ): void {
    if ($this->moderationInformation === NULL
      || !$this->moderationInformation->isModeratedEntity($entity)
    ) {
      return;
    }
    $target = $entity->get('moderation_state')->value;
    if (!is_string($target) || $target === '') {
      return;
    }
    $workflow = $this->moderationInformation->getWorkflowForEntity($entity);
    if ($workflow === NULL) {
      return;
    }
    $type = $workflow->getTypePlugin();
    if (!$type->hasState($target)) {
      return;
    }
    $ceiling = McpModerationCeiling::resolve($profile, $type);
    if ($ceiling === NULL) {
      return;
    }
    if ($type->getState($target)->weight() <= $ceiling->weight()) {
      return;
    }
    $this->context->buildViolation($constraint->ceilingMessage, [
      '%state' => $target,
      '%ceiling' => $ceiling->id(),
    ])->addViolation();
  }

  /**
   * Reports a denied go-live on an entity that is not under Content Moderation.
   *
   * The unmoderated equivalent of the moderated go-live rule: the published
   * flag itself is the transition. An entity that is not published is not going
   * live, and an entity whose stored status is already published is being
   * edited in place, not published.
   *
   * @param \Drupal\Core\Entity\ContentEntityInterface $entity
   *   The entity being validated.
   * @param \Drupal\mcp_sentinel\Plugin\Validation\Constraint\McpDenyPublish $constraint
   *   The McpDenyPublish constraint carrying the message. Typed concretely
   *   rather than as the base Constraint: validate() has already narrowed it,
   *   and only McpDenyPublish declares the $message property read below.
   * @param string $profileId
   *   Resolved governance profile ID.
   */
  private function validateUnmoderated(ContentEntityInterface $entity, McpDenyPublish $constraint, string $profileId): void {
    if (!$entity instanceof EntityPublishedInterface || !$entity->isPublished()) {
      return;
    }
    if (!$entity->isNew() && $this->originalIsPublished($entity)) {
      // An in-place edit of live content (d.o #3616542). A revisionable type
      // passes: the presave redirect stores the edit as an unpublished forward
      // revision and the live default revision is untouched. A type that
      // cannot carry a forward revision has nowhere safe to put the edit, so
      // it is refused here. Entity-level on purpose: the bypass payload need
      // not contain the status field, and JSON:API's filterByFields() drops
      // field-level violations for absent fields (see the moderated case
      // above).
      if ($this->unmoderatedRedirect->classify($entity) === McpUnmoderatedForwardRevision::DECISION_DENY) {
        $this->auditRefusal($entity, $profileId);
        $this->context->buildViolation(McpUnmoderatedForwardRevision::IN_PLACE_DENY_MESSAGE)
          ->addViolation();
      }
      return;
    }

    $this->auditRefusal($entity, $profileId);
    $this->context->buildViolation($constraint->message)
      ->atPath('status')
      ->addViolation();
  }

  /**
   * Records evidence at the actual governed moderation refusal.
   */
  private function auditRefusal(ContentEntityInterface $entity, string $profileId): void {
    $this->denials?->auditProjectedResourceRefusal(
      'deny_publish',
      $entity,
      'publish',
      $profileId,
    );
  }

  /**
   * Whether the entity's stored (pre-edit) status is published.
   *
   * Reads the saved entity from storage rather than $entity->original, which is
   * not yet populated when JSON:API and REST validate before saving — the same
   * reason ::originalIsPublishedState() goes through the moderation information
   * service. Fails closed: when the stored entity cannot be loaded, the write
   * is treated as a go-live and denied.
   *
   * @param \Drupal\Core\Entity\ContentEntityInterface $entity
   *   The entity being validated.
   *
   * @return bool
   *   TRUE only when the stored entity is confirmed published.
   */
  private function originalIsPublished(ContentEntityInterface $entity): bool {
    $id = $entity->id();
    if ($id === NULL) {
      return FALSE;
    }
    $stored = $this->entityTypeManager
      ->getStorage($entity->getEntityTypeId())
      ->loadUnchanged($id);

    return $stored instanceof EntityPublishedInterface && $stored->isPublished();
  }

  /**
   * Whether the entity's stored (pre-edit) moderation state is published.
   *
   * Reads the stored state from the loaded revision via the moderation
   * information service — the same mechanism core's own moderation-state
   * constraint uses — rather than $entity->original, which is not yet populated
   * when JSON:API and REST validate the entity before saving it.
   *
   * @param \Drupal\Core\Entity\ContentEntityInterface $entity
   *   The entity being validated.
   *
   * @return bool
   *   TRUE only when the stored state is a known published state.
   */
  private function originalIsPublishedState(ContentEntityInterface $entity): bool {
    if ($this->moderationInformation === NULL) {
      return FALSE;
    }
    return $this->moderationInformation->getOriginalState($entity)->isPublishedState();
  }

}
