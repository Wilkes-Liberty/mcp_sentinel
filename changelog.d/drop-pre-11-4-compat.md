---
section: Removed
---
Code that only ran on Drupal 10.6: `mcp_sentinel_module_implements_alter()`
(SCMI's entity access hook is removed by `#[RemoveHook]` on every supported
core), and the `method_exists()` fallbacks for `getOriginal()`,
`setOriginal()` and `loadRevisionUnchanged()`.
- Integer fetch modes. Queries use `FetchAs::Associative`; passing
  `\PDO::FETCH_ASSOC` is deprecated since Drupal 11.2 and removed in 12.
- `changelog.d` from release packages.
