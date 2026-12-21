---
section: Changed
---
The packaged tarball now omits nested `modules/*/tests/` trees, not
only the root `/tests` directory, so Drupal.org `git archive` matches
the rule that a `tests/` path segment is not shipped. Product behavior
is unchanged.
