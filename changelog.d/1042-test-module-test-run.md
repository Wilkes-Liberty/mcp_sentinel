---
section: Security
---
The hidden `mcp_sentinel_test` module no longer admits a test principal merely because it is enabled. Claims and claimless-seal deferral require a PHPUnit run or `DRUPAL_TEST_IN_CHILD_SITE` (DEV-1042). Enabling the module outside a test run is a status-report ERROR. Uninstall with `drush pmu mcp_sentinel_test`. Rebuild caches (`drush cr`); no `updatedb`.
