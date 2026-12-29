---
section: Security
---
With `compose_policy_profiles` on, every matching profile's moderation ceiling
now applies, and the strictest one in the entity's workflow is enforced.
Before, only the ceiling of the highest-weight profile that set one applied.
`McpPolicyProfileInterface` gains `getModerationCeilings()`. Rebuild caches
(`drush cr`); no `updatedb`.
