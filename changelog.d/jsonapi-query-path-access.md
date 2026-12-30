---
section: Security
---
JSON:API `filter` and `sort` paths now follow the read policy of the governed
profile. A path is refused with a 403 when it uses a redacted field, or
reaches an entity type that is denied, missing from the allowlist, above the
JSON:API classification ceiling, or closed by `allow_read` or the policy
bundle.

Clients that filter or sort through a relationship to an excluded type, such
as `filter[uid.name]` or `sort=field_tags.name`, now get an error. This
includes `filter[field_tags.id]`, which matches the UUID of the target. Match
the reference itself with `field_tags.meta.drupal_internal__target_id`
instead. When any bundle or field of the requested type is above the ceiling,
every filter on that type is refused, as documented. A sort by the bundle's
own fields still works. Ungoverned requests are unchanged. Rebuild caches
(`drush cr`); no `updatedb`.
