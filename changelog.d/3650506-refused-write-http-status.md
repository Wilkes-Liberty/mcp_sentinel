---
section: Fixed
---
A governed JSON:API write that is refused while the entity is saved or deleted
no longer answers 500 (#3650506). A delete of content locked by someone else
returns 409 with the lock message. A lock or version conflict found during a
save returns 422, the status validation already uses. A write refused because
its evidence cannot be recorded returns 403 with "MCP access is denied.". The
audit rows are unchanged, and nothing is saved or deleted. Rebuild caches
(`drush cr`); no `updatedb`.
