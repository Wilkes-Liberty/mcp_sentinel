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

A new, enabled or changed policy profile now applies to cached responses at
once. Access results carry the list cache tag of the policy profile entity type
and the tag of the module settings, also when no profile applied at the time.
The GraphQL field hook adds the same tags. Ungoverned requests are unchanged.
Rebuild caches (`drush cr`); no `updatedb`.

Access-checked entity queries apply the tenant boundary. Page sizes, the next
link, counts, filters and sorts in JSON:API cover only content the tenant of
the token can read. A referenced entity of another tenant reads as if it had no
values. The dynamic page cache no longer stores or answers requests that carry
a tenant. Cron and other work that runs after a response no longer carry the
principal and tenant of the request that started them. Content without an
owner, and requests without a tenant, are unchanged. Rebuild caches (`drush
cr`); no `updatedb`.
