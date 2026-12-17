<?php

declare(strict_types=1);

namespace Drupal\mcp_sentinel\Service;

use Drupal\Core\Config\ConfigFactoryInterface;
use Drupal\key\KeyRepositoryInterface;

/**
 * Resolves the audit-chain signing key shared by the seal paths.
 *
 * A missing id, a missing Key entity, or empty material is unusable.
 * Callers fail closed. The chain itself may still append an unkeyed
 * row; that row does not satisfy evidence-required actions.
 */
final class McpAuditChainSigningKey {

  /**
   * Usable key material, or NULL when the key will not resolve.
   *
   * @param \Drupal\Core\Config\ConfigFactoryInterface $configFactory
   *   Config factory. Reads audit_chain.settings:hash_key.
   * @param \Drupal\key\KeyRepositoryInterface|null $keyRepository
   *   Key repository. NULL when the key module is not available.
   *
   * @return string|null
   *   The key bytes, or NULL.
   */
  public static function material(
    ConfigFactoryInterface $configFactory,
    ?KeyRepositoryInterface $keyRepository,
  ): ?string {
    $keyId = (string) ($configFactory->get('audit_chain.settings')->get('hash_key') ?? '');
    if ($keyId === '' || $keyRepository === NULL) {
      return NULL;
    }
    $key = $keyRepository->getKey($keyId);
    if ($key === NULL) {
      return NULL;
    }
    $material = (string) $key->getKeyValue();
    return $material === '' ? NULL : $material;
  }

}
