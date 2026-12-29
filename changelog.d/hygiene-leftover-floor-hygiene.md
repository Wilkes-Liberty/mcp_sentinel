---
section: Changed
---
Omit `version` on the four asset libraries so Drupal.org packaging
injects the release version. A hardcoded `3.x` shared one cache key
across every 3.x tag. Drop the unused PHP 8.2 / Drupal 10.6 autoload
fixture and reword leftover floor comments to name core.
