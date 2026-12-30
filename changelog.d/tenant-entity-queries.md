---
section: Security
---
Access-checked entity queries apply the tenant boundary. Page sizes, the next
link, counts, filters and sorts in JSON:API cover only content the tenant of
the token can read. A referenced entity of another tenant reads as if it had no
values. The dynamic page cache no longer stores or answers requests that carry
a tenant. Cron and other work that runs after a response no longer carry the
principal and tenant of the request that started them. Content without an
owner, and requests without a tenant, are unchanged. Rebuild caches (`drush
cr`); no `updatedb`.
