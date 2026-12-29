---
section: Changed
---
Dropped the stale CI ignore for `PKSA-p9gd-j6gr-6f9t` (`mcp/sdk`).
`drupal/mcp_server` 2.0.0-beta10 requires `mcp/sdk` ^0.10, which is
outside the affected range. README and INSTALL now say
`composer require drupal/graphql_compose` installs graphql-php 14.x,
and that Composer 2.10+ refuses that require unless the site adds its
own audited `policy.advisories.ignore-id` (DEV-1225).
