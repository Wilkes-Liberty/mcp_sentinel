---
section: Security
---
Governed JSON:API and GraphQL requests no longer use the dynamic page cache.
Before, a cached response was returned before the request gates ran, so a
repeated read did not count against the request or page budget and was not
checked against the profile's IP allowlist. Repeated governed reads now consume
budget and are built each time. Ungoverned requests are still cached. Rebuild
caches (`drush cr`); no `updatedb`.
