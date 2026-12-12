---
section: Changed
---
Shipped `*.info.yml` files now declare `php: 8.2`, matching
`composer.json`, so Drupal's installer and status report refuse
PHP 8.1. The packaged tarball no longer includes
`phpstan.operator.neon` or `phpstan.operator-baseline.neon`.
Test modules still omit `php:`. Product behavior on PHP 8.2+ is
unchanged.
