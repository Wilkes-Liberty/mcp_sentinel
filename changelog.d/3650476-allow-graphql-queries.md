---
section: Added
---
Policy profiles gain `allow_graphql_queries` (#3650476). While it is off, a
governed agent is refused every GraphQL operation: queries, subscriptions,
introspection, the schema tool, and mutations, because a mutation returns a
selection set. The GraphQL route answers with one 403 before the document is
parsed. New profiles start with it off, and a profile without the key is
refused. Run `drush updatedb`: update 10041 turns it on for existing profiles
that have `allow_read` or `allow_graphql_mutations`, so current sites keep
working. **If you import configuration after `updatedb`, export the profiles
and commit the new key first.** A sync directory without the key turns GraphQL
off for governed agents, with no error. See `docs/UPGRADE.md`. Code that
implements `McpPolicyProfileInterface` must add `allowsGraphqlQueries()`.
