#!/usr/bin/env bash
# CI-only Drupal 12 compatibility shims for hard dependencies that have not
# released Drupal 12 support yet. Run from the scaffolded site root after
# composer install. Never ship these: sites must get upstream releases.
#
# consumers 1.x: ConsumerListBuilder::getOperations() omits the
# $cacheability parameter Drupal 12 added to EntityListBuilder, which is a
# fatal error as soon as the router builds. Each shim checks its own
# precondition, so an upstream fix turns it into a no-op instead of a
# silent edit to code that changed shape.
set -euo pipefail

file=web/modules/contrib/consumers/src/ConsumerListBuilder.php
test -f "${file}" || { echo "::error::${file} not found; the consumers layout changed."; exit 1; }
if grep -q 'getOperations(EntityInterface \$entity, ' "${file}"; then
  echo "consumers already matches the Drupal 12 getOperations() signature."
elif grep -q 'public function getOperations(EntityInterface \$entity) {' "${file}"; then
  sed -i \
    -e 's/public function getOperations(EntityInterface \$entity) {/public function getOperations(EntityInterface $entity, ?\\Drupal\\Core\\Cache\\CacheableMetadata $cacheability = NULL) {/' \
    -e 's/parent::getOperations(\$entity)/parent::getOperations($entity, $cacheability)/' \
    "${file}"
  grep -q 'parent::getOperations(\$entity, \$cacheability)' "${file}" \
    || { echo "::error::consumers getOperations() shim did not apply."; exit 1; }
  echo "Applied the consumers getOperations() shim."
else
  echo "::error::consumers getOperations() has an unexpected signature; review the shim."
  exit 1
fi
