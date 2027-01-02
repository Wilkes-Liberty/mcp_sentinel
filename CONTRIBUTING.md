# Contributing to MCP Sentinel

Thanks for helping improve MCP Sentinel. Contributions of all kinds are welcome —
bug reports, patches, docs, and test coverage.

## Where development happens

- **Code and pull requests:**
  [github.com/Wilkes-Liberty/mcp_sentinel](https://github.com/Wilkes-Liberty/mcp_sentinel)
- **Mirror:** [git.drupalcode.org/project/mcp_sentinel](https://git.drupalcode.org/project/mcp_sentinel)
- **Releases:** [drupal.org/project/mcp_sentinel](https://www.drupal.org/project/mcp_sentinel)
  (installable with Composer)

Module bugs and feature requests use the [Drupal.org issue queue](https://www.drupal.org/project/issues/mcp_sentinel).
GitHub carries code, pull requests, and GitHub-specific workflow issues.
Keep the Drupal.org issue as the canonical record for module behavior; do not
duplicate it as a second GitHub issue.

## Where to file things

- **Bugs and feature requests:** the [drupal.org issue queue](https://www.drupal.org/project/issues/mcp_sentinel).
- **Security vulnerabilities:** see [SECURITY.md](SECURITY.md) — never in a
  public issue.

## Branches

- `3.x` is the active development and release branch.
- Branch your work off `3.x` with a short, descriptive name:
  `feature/<slug>`, `fix/<slug>`, or `chore/<slug>` (lowercase, hyphenated).
- Open your pull request against `3.x`.

The old `1.x` tip already contains 3.x code. For a backport, agree on a
base with a maintainer before starting work.

## Making a change

1. Fork and branch off `3.x`.
2. Make your change, following Drupal coding standards (see below).
3. Add or update tests for any behavior change.
4. Add a unique `changelog.d/<issue>-<slug>.md` fragment for anything users
   would notice. The `CHANGELOG updated` CI check is opt-in: apply the
   `changelog` label to PRs whose changes belong in the release notes and it
   enforces the entry (Dependabot PRs are exempt).
5. Open a pull request with a clear description of the problem and the fix.

## Coding standards & checks

This module targets Drupal 11.4+/12 and PHP 8.3+. Please run the same checks
CI runs:

```bash
# Drupal coding standards (use the committed ruleset)
phpcs --standard=phpcs.xml.dist .

# Static analysis
phpstan analyse -c phpstan.neon.dist

# Tests (from a Drupal codebase that contains the module)
phpunit -c web/core web/modules/contrib/mcp_sentinel
```

Security-relevant changes (policy resolution, role assertions, audit logging,
break-glass, raw SQL, OAuth channel detection) should include a test that fails
without the fix.

### Break-glass allowlist dual-edit

The break-glass permission ceiling lives in **two** places that must stay
identical:

1. `McpBreakGlassManager::ALLOWED_PERMISSIONS` (runtime refuse + status report)
2. `modules/mcp_sentinel_approval/config/optional/user.role.mcp_admin.yml`
   (what new sites import)

Never edit one without the other in the same commit. CI’s PHPUnit suite includes
`McpBreakGlassTest::testOptionalConfigYamlShipsApprovedList`, which fails if they
drift.

### Protected tool helpers are API

Other projects build governed tools on `McpGovernedToolBase` and
`McpEntityToolTrait` and call their protected members. This project does not
call all of them itself, so an unused-code search lists some as dead. Check
`API.md` ("Tool plugin contract") before removing anything tagged `@api`.
Removing, renaming or retyping one needs a major release.

`McpDownstreamToolContractTest` runs a tool from
`tests/modules/mcp_sentinel_downstream_test`, which sits in another namespace
and calls every helper. It also compares the declared members with a pinned
list. Add a new helper to the tool, the list and `API.md` in the same commit.
The same applies to Drush options: Drush rejects an option a command no longer
declares, so removing one breaks the scripts that pass it.

## Documentation

Update `README.md`, a unique `changelog.d/` fragment, and the docs in
`docs/` for any user-facing change. Keep operator-facing copy plain and
specific — lead with the concrete behavior, not with how impressive the
mechanism is.

## License

By contributing, you agree that your contributions are licensed under the
[GPL-2.0-or-later](https://www.gnu.org/licenses/old-licenses/gpl-2.0.html)
license that covers the project.

## Changelog fragments

Follow [the changelog workflow](.github/CHANGELOG.md) for independent PR notes
and lossless release compilation. Existing opt-in entry policy is unchanged.

## Verification across hosts

I use [Drupal.org CI](https://git.drupalcode.org/project/mcp_sentinel/-/pipelines)
for the shared Drupal checks. GitHub adds consumer installations, database-specific workflows, forward compatibility and the required test gate.

Compare the full commit IDs before using a result from another host.
Record any pending or failed checks in the review. After an approved
merge, mirror the reviewed branch without force and verify that revision
on Drupal.org before packaging. Review skipped and allowed failures separately.
