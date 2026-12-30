<?php

declare(strict_types=1);

namespace Drupal\mcp_sentinel\Service;

use Drupal\Core\Access\AccessException;
use Drupal\Core\Access\AccessResult;
use Drupal\Core\Access\AccessResultInterface;
use Drupal\Core\Database\Connection;
use Drupal\Core\Database\Query\Condition;
use Drupal\Core\Database\Query\ConditionInterface;
use Drupal\Core\Database\Query\SelectInterface;
use Drupal\Core\Entity\ContentEntityInterface;
use Drupal\Core\Entity\EntityInterface;
use Drupal\Core\Entity\EntityTypeInterface;

/**
 * Tenant ownership for content a governed agent creates.
 *
 * The stored tenant comes from the sealed network principal. Tool
 * arguments, the hostname, and configuration cannot choose it. An
 * entity with no row keeps the access it already had. The user entity
 * is never recorded.
 */
final class McpTenantResourceBoundary {

  /**
   * Ownership table.
   */
  public const TABLE = 'mcp_sentinel_tenant_resource';

  /**
   * Stored tenant column width. A longer value fails closed.
   */
  private const TENANT_MAX = 128;

  /**
   * Constructs the boundary.
   *
   * @param \Drupal\Core\Database\Connection $connection
   *   The database connection.
   * @param \Drupal\mcp_sentinel\Service\McpPrincipalContextHolder $holder
   *   The sealed principal for this request.
   * @param \Drupal\mcp_sentinel\Service\McpDenyExplainer|null $denyExplainer
   *   Operator explainer. Nullable for the deploy window.
   */
  public function __construct(
    private readonly Connection $connection,
    private readonly McpPrincipalContextHolder $holder,
    private readonly ?McpDenyExplainer $denyExplainer = NULL,
  ) {}

  /**
   * Forbids a different tenant from using an owned content entity.
   *
   * @param \Drupal\Core\Entity\EntityInterface $entity
   *   The entity being accessed.
   * @param string $operation
   *   The entity operation.
   *
   * @return \Drupal\Core\Access\AccessResultInterface|null
   *   A forbidden result, or NULL when this boundary has no opinion.
   */
  public function denyOtherTenant(EntityInterface $entity, string $operation): ?AccessResultInterface {
    if ($operation === '' || !$this->inScope($entity)) {
      return NULL;
    }
    $tenant = $this->networkTenant();
    if ($tenant === NULL) {
      return NULL;
    }
    if (strlen($tenant) > self::TENANT_MAX || !$this->tableReady()) {
      return $this->forbidden($entity, $operation);
    }
    $owner = $this->owner($entity);
    if ($owner === NULL || $this->sameTenant($owner, $tenant)) {
      return NULL;
    }
    return $this->forbidden($entity, $operation);
  }

  /**
   * Stops a different tenant from saving or deleting an owned entity.
   *
   * Entity save does not consult hook_entity_access(), so the write
   * path has to refuse here. A new entity has no row yet.
   *
   * @param \Drupal\Core\Entity\EntityInterface $entity
   *   The entity about to be saved or deleted.
   *
   * @throws \Drupal\Core\Access\AccessException
   *   When the sealed tenant does not own the entity, or the tenant
   *   cannot be stored safely.
   */
  public function assertSameTenant(EntityInterface $entity): void {
    if (!$this->inScope($entity)) {
      return;
    }
    $tenant = $this->requireActingTenant();
    if ($tenant === NULL || $entity->isNew()) {
      return;
    }
    $this->requireTable();
    $owner = $this->owner($entity);
    if ($owner === NULL || $this->sameTenant($owner, $tenant)) {
      return;
    }
    throw new AccessException('tenant_mismatch');
  }

  /**
   * Records the sealed tenant for a content entity it just created.
   *
   * @param \Drupal\Core\Entity\EntityInterface $entity
   *   The entity that was inserted.
   *
   * @throws \Drupal\Core\Access\AccessException
   *   When the tenant cannot be stored, or another tenant already owns
   *   the entity.
   */
  public function claimNew(EntityInterface $entity): void {
    if (!$this->inScope($entity)) {
      return;
    }
    $tenant = $this->requireActingTenant();
    if ($tenant === NULL) {
      return;
    }
    $this->requireTable();
    $uuid = $this->uuid($entity);
    $owner = $this->owner($entity);
    if ($owner === NULL) {
      $this->connection->insert(self::TABLE)
        ->fields([
          'entity_type' => $entity->getEntityTypeId(),
          'uuid' => $uuid,
          'tenant' => $tenant,
        ])
        ->execute();
      return;
    }
    if (!$this->sameTenant($owner, $tenant)) {
      throw new AccessException('tenant_mismatch');
    }
  }

  /**
   * Makes an access result uncacheable while a network tenant is sealed.
   *
   * The same account can present a different tenant on a later request.
   * A cached allow would cross that boundary.
   *
   * @param \Drupal\Core\Access\AccessResult $result
   *   The access result about to be returned.
   *
   * @return \Drupal\Core\Access\AccessResult
   *   The same result, uncacheable when a network tenant is present.
   */
  public function varyByTenant(AccessResult $result): AccessResult {
    if ($this->networkTenant() === NULL) {
      return $result;
    }
    return $result->setCacheMaxAge(0);
  }

  /**
   * Whether a network tenant is sealed for this request.
   */
  public function applies(): bool {
    return $this->networkTenant() !== NULL;
  }

  /**
   * Leaves entities of another tenant out of an entity query.
   *
   * Access is decided per entity after the query ran. The query itself decides
   * how many rows there are, their order, and whether there is a next page, so
   * it has to apply the same rule. A referenced entity of another tenant reads
   * as if it had no values, and the entity that refers to it stays.
   *
   * @param \Drupal\Core\Database\Query\SelectInterface $query
   *   The SQL query of an entity query.
   * @param array<string, \Drupal\Core\Entity\EntityTypeInterface> $entity_types
   *   All entity type definitions.
   */
  public function limitQuery(SelectInterface $query, array $entity_types): void {
    $tenant = $this->networkTenant();
    if ($tenant === NULL) {
      return;
    }
    $by_table = [];
    foreach ($entity_types as $entity_type) {
      if ($this->typeInScope($entity_type) && $entity_type->getBaseTable()) {
        $by_table[$entity_type->getBaseTable()] = $entity_type;
      }
    }
    $main = $entity_types[$query->getMetaData('entity_type')] ?? NULL;
    foreach ($query->getTables() as $alias => $table) {
      // The first table can be the revision table, which has no UUID.
      $entity_type = $alias === 'base_table'
        ? ($main && $this->typeInScope($main) ? $main : NULL)
        : (is_string($table['table']) ? $by_table[$table['table']] ?? NULL : NULL);
      if ($entity_type === NULL) {
        continue;
      }
      $condition = $this->ownershipCondition(
        $entity_type,
        $alias,
        $tenant,
        $table['table'] === $entity_type->getBaseTable(),
      );
      if ($table['join type'] === NULL) {
        $this->requireCondition($query, $condition);
        continue;
      }
      $condition->compile($this->connection, $query);
      $tables = &$query->getTables();
      $tables[$alias]['condition'] = "({$table['condition']}) AND ($condition)";
      $tables[$alias]['arguments'] = $table['arguments'] + $condition->arguments();
      unset($tables);
    }
  }

  /**
   * Condition that a row has no owner, or is owned by the tenant.
   *
   * @param \Drupal\Core\Entity\EntityTypeInterface $entity_type
   *   The entity type of the row.
   * @param string $alias
   *   The table alias of the row.
   * @param string $tenant
   *   The sealed tenant.
   * @param bool $has_uuid
   *   Whether the table has the UUID column. The revision table does not.
   */
  private function ownershipCondition(
    EntityTypeInterface $entity_type,
    string $alias,
    string $tenant,
    bool $has_uuid,
  ): Condition {
    $condition = $this->connection->condition('AND');
    if (strlen($tenant) > self::TENANT_MAX || !$this->tableReady()) {
      return $condition->alwaysFalse();
    }
    $id = $entity_type->getKey('id');
    $uuid = $entity_type->getKey('uuid');
    $foreign = $this->connection->select(self::TABLE, 'ownership');
    $foreign->addExpression('1');
    $foreign->condition('ownership.entity_type', $entity_type->id());
    if ($has_uuid) {
      $foreign->where("[ownership].[uuid] = [$alias].[$uuid]");
    }
    else {
      $foreign->innerJoin(
        (string) $entity_type->getBaseTable(),
        'owned',
        "[owned].[$uuid] = [ownership].[uuid]",
      );
      $foreign->where("[owned].[$id] = [$alias].[$id]");
    }
    $differs = $this->connection->condition('OR')
      ->condition('ownership.tenant', $tenant, '<>');
    // Inequality ignores case on MySQL and SQLite. Their case-sensitive
    // operator does not understand escapes on SQLite, where inequality already
    // covers what a wildcard would let through.
    $type = $this->connection->databaseType();
    if ($type !== 'pgsql') {
      $differs->condition(
        'ownership.tenant',
        $type === 'sqlite' ? $tenant : $this->connection->escapeLike($tenant),
        'NOT LIKE BINARY',
      );
    }
    return $condition->notExists($foreign->condition($differs));
  }

  /**
   * Adds a condition that also holds for a query that combines with OR.
   */
  private function requireCondition(SelectInterface $query, ConditionInterface $condition): void {
    $conditions = &$query->conditions();
    if (strtoupper((string) $conditions['#conjunction']) !== 'AND') {
      $any = $this->connection->condition('OR');
      $group = &$any->conditions();
      $group = $conditions;
      unset($group);
      $conditions = ['#conjunction' => 'AND'];
      if (count($any) > 0) {
        $query->condition($any);
      }
    }
    unset($conditions);
    $query->condition($condition);
  }

  /**
   * Whether entities of this type can carry a tenant owner.
   */
  private function typeInScope(EntityTypeInterface $entity_type): bool {
    return $entity_type->entityClassImplements(ContentEntityInterface::class)
      && $entity_type->id() !== 'user'
      && $entity_type->hasKey('uuid');
  }

  /**
   * Whether this entity can carry a tenant owner.
   */
  private function inScope(EntityInterface $entity): bool {
    return $entity instanceof ContentEntityInterface
      && $entity->getEntityTypeId() !== 'user';
  }

  /**
   * Sealed network tenant, including a value that is too long to store.
   */
  private function networkTenant(): ?string {
    $context = $this->holder->get();
    if ($context === NULL || !$context->isNetwork()) {
      return NULL;
    }
    $tenant = $context->tenant();
    return $tenant === '' ? NULL : $tenant;
  }

  /**
   * Sealed tenant that is safe to store, or NULL when none is sealed.
   *
   * @throws \Drupal\Core\Access\AccessException
   *   When the sealed tenant is longer than the stored column.
   */
  private function requireActingTenant(): ?string {
    $tenant = $this->networkTenant();
    if ($tenant !== NULL && strlen($tenant) > self::TENANT_MAX) {
      throw new AccessException('tenant_mismatch');
    }
    return $tenant;
  }

  /**
   * Refuses the operation when the ownership table is not there.
   *
   * @throws \Drupal\Core\Access\AccessException
   *   When a network tenant is sealed and the table is missing.
   */
  private function requireTable(): void {
    if (!$this->tableReady()) {
      throw new AccessException('tenant_mismatch');
    }
  }

  /**
   * Whether the ownership table is installed.
   */
  private function tableReady(): bool {
    return $this->connection->schema()->tableExists(self::TABLE);
  }

  /**
   * Stored tenant for an entity, or NULL when it has no owner row.
   */
  private function owner(EntityInterface $entity): ?string {
    $statement = $this->connection->select(self::TABLE, 'ownership')
      ->fields('ownership', ['tenant'])
      ->condition('entity_type', $entity->getEntityTypeId())
      ->condition('uuid', $this->uuid($entity))
      ->range(0, 1)
      ->execute();
    if ($statement === NULL) {
      throw new AccessException('tenant_mismatch');
    }
    $value = $statement->fetchField();
    return is_string($value) && $value !== '' ? $value : NULL;
  }

  /**
   * Entity UUID, refusing a missing or oversized value.
   *
   * @throws \Drupal\Core\Access\AccessException
   *   When the UUID cannot be stored without truncation.
   */
  private function uuid(EntityInterface $entity): string {
    $uuid = $entity->uuid();
    if (!is_string($uuid) || $uuid === '' || strlen($uuid) > self::TENANT_MAX) {
      throw new AccessException('tenant_mismatch');
    }
    return $uuid;
  }

  /**
   * Whether two tenant strings are the same.
   */
  private function sameTenant(string $stored, string $acting): bool {
    if (strlen($stored) !== strlen($acting)) {
      return FALSE;
    }
    return hash_equals($stored, $acting);
  }

  /**
   * Uncacheable tenant denial.
   *
   * @param \Drupal\Core\Entity\EntityInterface|null $entity
   *   The refused entity, when known.
   * @param string $operation
   *   The entity operation that was refused.
   */
  private function forbidden(
    ?EntityInterface $entity = NULL,
    string $operation = '',
  ): AccessResult {
    $entityId = NULL;
    if ($entity !== NULL) {
      $entityId = $entity->isNew() ? '(new)' : (string) $entity->id();
    }
    return AccessResult::forbidden(
      $this->denyExplainer?->refuse(
        'tenant_mismatch',
        NULL,
        TRUE,
        $entity?->getEntityTypeId(),
        $entityId,
        $operation !== '' ? $operation : NULL,
        $entity,
      ) ?? McpDenyExplainer::CALLER_MESSAGE,
    )->setCacheMaxAge(0);
  }

}
