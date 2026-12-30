---
section: Fixed
---
A governed JSON:API request for an entity type the policy profile excludes is
now refused with a 403 before the query runs, and writes one `denied_access`
row (#3650477). Before, a collection request returned 200 with an empty list
and wrote one row for each stored entity, so a single call could trip the
`denied_access_storm` rule. The check reads `allowed_entity_types` and
`denied_entity_types` and covers the collection, individual, related,
relationship and file upload routes. A client that treated the empty list as a
normal answer now gets an error. Ungoverned requests are unchanged. Rebuild
caches (`drush cr`); no `updatedb`.
