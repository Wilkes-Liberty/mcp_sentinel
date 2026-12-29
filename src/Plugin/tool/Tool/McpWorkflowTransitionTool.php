<?php

declare(strict_types=1);

namespace Drupal\mcp_sentinel\Plugin\tool\Tool;

use Drupal\Core\Entity\ContentEntityInterface;
use Drupal\Core\Entity\EntityTypeManagerInterface;
use Drupal\Core\StringTranslation\TranslatableMarkup;
use Drupal\content_moderation\ModerationInformationInterface;
use Drupal\mcp_sentinel\McpPolicyProfileInterface;
use Drupal\mcp_sentinel\Service\McpContentLock;
use Drupal\mcp_sentinel\Service\McpDenyExplainer;
use Drupal\mcp_sentinel\Service\McpModerationCeiling;
use Drupal\mcp_sentinel\Service\McpModerationGate;
use Drupal\tool\Attribute\Tool;
use Drupal\tool\Exception\RequirementsException;
use Drupal\tool\ExecutableResult;
use Drupal\tool\Tool\ToolOperation;
use Drupal\tool\TypedData\InputDefinition;
use Symfony\Component\DependencyInjection\ContainerInterface;

/**
 * Transitions a moderated entity to a new Content Moderation state.
 *
 * Requires the Content Moderation module. The transition is validated against
 * the entity's workflow, MCP Sentinel policy, core access, and content locks.
 */
#[Tool(
  id: 'mcp_sentinel_workflow_transition',
  label: new TranslatableMarkup('Transition moderation state'),
  description: new TranslatableMarkup('Moves a Content Moderation-managed entity to a new state (e.g. draft, published, archived). The transition must be valid for the configured workflow and permitted by policy.'),
  operation: ToolOperation::Trigger,
  input_definitions: [
    'entity_type' => new InputDefinition(
      data_type: 'string',
      label: new TranslatableMarkup('Entity type'),
      description: new TranslatableMarkup('Entity type ID. Defaults to node.'),
      required: FALSE,
      default_value: 'node',
    ),
    'id' => new InputDefinition(
      data_type: 'string',
      label: new TranslatableMarkup('Entity ID'),
      description: new TranslatableMarkup('The entity ID to transition.'),
      required: TRUE,
    ),
    'state' => new InputDefinition(
      data_type: 'string',
      label: new TranslatableMarkup('Target state'),
      description: new TranslatableMarkup('Machine name of the target moderation state.'),
      required: TRUE,
    ),
  ],
)]
final class McpWorkflowTransitionTool extends McpGovernedToolBase {

  use McpEntityToolTrait;

  /**
   * Storage for the entity being transitioned.
   */
  protected EntityTypeManagerInterface $entityTypeManager;

  /**
   * Blocks a transition while another principal holds the lock.
   */
  protected McpContentLock $contentLock;

  /**
   * The moderation information service, if Content Moderation is installed.
   */
  protected ?ModerationInformationInterface $moderationInformation = NULL;

  /**
   * The shared publish-gate decision service.
   */
  protected McpModerationGate $moderationGate;

  /**
   * {@inheritdoc}
   */
  public static function create(ContainerInterface $container, array $configuration, $plugin_id, $plugin_definition) {
    $instance = parent::create($container, $configuration, $plugin_id, $plugin_definition);
    $instance->entityTypeManager = $container->get('entity_type.manager');
    $instance->contentLock = $container->get('mcp_sentinel.content_lock');
    $instance->moderationGate = $container->get('mcp_sentinel.moderation_gate');
    // Content Moderation is optional; the service only exists when it is on.
    // @phpstan-ignore-next-line phpstan-drupal treats $container->has() as always true.
    if ($container->has('content_moderation.moderation_information')) {
      $instance->moderationInformation = $container->get('content_moderation.moderation_information');
    }
    return $instance;
  }

  /**
   * {@inheritdoc}
   */
  public function checkRequirements(): void {
    if ($this->moderationInformation === NULL) {
      throw new RequirementsException('The Content Moderation module is not installed.');
    }
  }

  /**
   * {@inheritdoc}
   */
  protected function doExecute(array $values): ExecutableResult {
    if ($this->moderationInformation === NULL) {
      return ExecutableResult::failure($this->t('Content Moderation is not installed.'));
    }
    $entity_type = $values['entity_type'] ?? 'node';
    $id = (string) ($values['id'] ?? '');
    $state = $values['state'] ?? '';

    if (!$this->entityTypeManager->hasDefinition($entity_type)) {
      return ExecutableResult::failure($this->t('Unknown entity type "@type".', ['@type' => $entity_type]));
    }
    // Resolve profile and enforce rate limit before any DB reads so that an
    // over-limit agent is throttled without paying the entity-load cost.
    $profile = $this->governancePolicyResolver?->resolve($this->currentUser);
    if ($profile === NULL) {
      return ExecutableResult::failure($this->t('@msg', [
        '@msg' => $this->governanceDenyExplainer?->refuse(
          'MCP Sentinel denied: no governance profile applies to this account.',
        ) ?? McpDenyExplainer::CALLER_MESSAGE,
      ]));
    }
    if ($rateLimited = $this->checkRateLimit($profile, 'mcp_sentinel_workflow_transition')) {
      return $rateLimited;
    }
    $entity = $this->entityTypeManager->getStorage($entity_type)->load($id);
    if (!$entity instanceof ContentEntityInterface) {
      return ExecutableResult::failure($this->t('@type "@id" not found.', ['@type' => $entity_type, '@id' => $id]));
    }
    if (!$this->moderationInformation->isModeratedEntity($entity)) {
      return ExecutableResult::failure($this->t('This entity is not under Content Moderation.'));
    }
    if ($this->contentLock->conflictsForActor($entity_type, $id, $entity)) {
      return ExecutableResult::failure($this->t('Entity @id is locked against MCP writes by another actor.', ['@id' => $id]));
    }
    $policyResult = $this->governanceAccessChecker->checkEntityAccess($entity, 'update', $profile, FALSE);
    if ($reason = $this->denyReason($policyResult)) {
      $this->logResolvedEntityDenial('mcp_sentinel_workflow_transition', $entity, $id, 'update', $reason);
      return ExecutableResult::failure($this->t('MCP access is denied.'));
    }
    if (!$entity->access('update', $this->currentUser)) {
      $this->logResolvedEntityDenial('mcp_sentinel_workflow_transition', $entity, $id, 'update', 'core access denied');
      return ExecutableResult::failure($this->t('You do not have permission to update this entity.'));
    }

    // Publish gate + moderation ceiling. Resolve the target state in the
    // entity's workflow so we can reason about its published-ness and weight.
    if ($denial = $this->checkPublishGate($entity, (string) $state, $profile, $entity_type, $id)) {
      return $denial;
    }

    $from = $entity->get('moderation_state')->value;
    try {
      $entity->set('moderation_state', $state);
      // The ModerationState constraint validates the transition.
      if ($violations = $this->validationMessages($entity)) {
        return ExecutableResult::failure($this->t('Invalid transition: @errors', ['@errors' => implode('; ', $violations)]));
      }
      $entity->save();
    }
    catch (\Exception $e) {
      return ExecutableResult::failure($this->t('@msg', [
        '@msg' => $this->governanceDenyExplainer?->refuse(
          'Transition failed: ' . $e->getMessage(),
          resource: $entity,
        ) ?? McpDenyExplainer::CALLER_MESSAGE,
      ]));
    }

    return ExecutableResult::success(
      $this->t('Moderation state changed from @from to @to.', ['@from' => $from, '@to' => $state]),
      ['id' => $entity->id(), 'entity_type' => $entity_type, 'from_state' => $from, 'to_state' => $state],
    );
  }

  /**
   * Enforces the MCP Sentinel publish gate and moderation-state ceiling.
   *
   * Resolves the target state within the entity's content-moderation workflow.
   * When the profile denies publishing, a transition to any published state is
   * refused (a human publisher must publish). When the profile sets a maximum
   * moderation state, a transition to a higher-weight state is refused.
   *
   * @param \Drupal\Core\Entity\ContentEntityInterface $entity
   *   The moderated entity being transitioned.
   * @param string $state
   *   The requested target state machine name.
   * @param \Drupal\mcp_sentinel\McpPolicyProfileInterface $profile
   *   The resolved policy profile.
   * @param string $entityType
   *   The entity type ID (for audit logging).
   * @param string $id
   *   The entity ID (for audit logging).
   *
   * @return \Drupal\tool\ExecutableResult|null
   *   A failure result when the transition is gated, NULL when permitted.
   */
  protected function checkPublishGate(
    ContentEntityInterface $entity,
    string $state,
    McpPolicyProfileInterface $profile,
    string $entityType,
    string $id,
  ): ?ExecutableResult {
    if ($this->moderationInformation === NULL) {
      return NULL;
    }
    $workflow = $this->moderationInformation->getWorkflowForEntity($entity);
    if ($workflow === NULL) {
      return NULL;
    }
    $typePlugin = $workflow->getTypePlugin();
    if (!$typePlugin->hasState($state)) {
      // Unknown state — leave it to the ModerationState constraint to report.
      return NULL;
    }
    $target = $typePlugin->getState($state);

    if ($profile->deniesPublish() && $this->moderationGate->targetIsPublishedState($entity, $state)) {
      $this->logResolvedEntityDenial('mcp_sentinel_workflow_transition', $entity, $id, 'publish', 'publish denied by policy');
      return ExecutableResult::failure($this->t('@msg', [
        '@msg' => $this->governanceDenyExplainer?->refuse(
          'MCP Sentinel denied the transition: publishing is not permitted for this agent. A human publisher must publish.',
          NULL,
          FALSE,
          resource: $entity,
        ) ?? McpDenyExplainer::CALLER_MESSAGE,
      ]));
    }

    $ceiling = McpModerationCeiling::resolve($profile, $typePlugin);
    if ($ceiling !== NULL) {
      if ($target->weight() > $ceiling->weight()) {
        $this->logResolvedEntityDenial('mcp_sentinel_workflow_transition', $entity, $id, 'update', 'moderation state exceeds policy ceiling');
        return ExecutableResult::failure($this->t('@msg', [
          '@msg' => $this->governanceDenyExplainer?->refuse(
            'MCP Sentinel denied the transition: state "' . $state
            . '" exceeds the maximum permitted state "' . $ceiling->id() . '".',
            NULL,
            FALSE,
            resource: $entity,
          ) ?? McpDenyExplainer::CALLER_MESSAGE,
        ]));
      }
    }

    return NULL;
  }

}
