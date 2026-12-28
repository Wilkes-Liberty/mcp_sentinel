#!/usr/bin/env bash
# Swap drupal/core-recommended for drupal/core in a new CI scaffold.
#
# Usage, from the scaffold directory before the first install:
#   use-plain-core.sh <core constraint>
#
# drupal/core-recommended 11.4.15, 11.5.1 and 12.0.1 require
# masterminds/html5 ~2.12.0. Composer blocks 2.12.0 over security
# advisories, so nothing installs (#467). drupal/core accepts the fixed
# html5 releases. Advisory blocking stays on. Remove this script and its
# calls once drupal/core-recommended accepts a fixed html5.
set -euo pipefail

constraint="${1:?Usage: use-plain-core.sh <core constraint>}"

composer remove --no-update --no-interaction drupal/core-recommended
composer require --no-update --no-interaction "drupal/core:${constraint}"
