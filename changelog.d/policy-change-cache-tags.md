---
section: Security
---
A new, enabled or changed policy profile now applies to cached responses at
once. Access results carry the list cache tag of the policy profile entity type
and the tag of the module settings, also when no profile applied at the time.
The GraphQL field hook adds the same tags. Ungoverned requests are unchanged.
Rebuild caches (`drush cr`); no `updatedb`.
