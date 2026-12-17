---
section: Docs
---
Operator-facing headings and live comments no longer embed internal
ticket, slice, or CI run ids. Kill-switch, audit, and governed-SQL
behavior is unchanged.

CI ignores sixteen more `webonyx/graphql-php` denial-of-service
advisories, CI only. Each is fixed on 15.43.1–15.53.2 and has no 14.x
fix. `drupal/graphql` 4.x, pulled in by `graphql_compose` ^2.4, still
pins graphql-php ^14.8. Site installs still report them. README and
INSTALL now name those later advisories, not only the original three.
