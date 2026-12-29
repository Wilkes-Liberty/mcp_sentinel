---
section: Security
---
With `compose_policy_profiles` on, the workflow transition tool, the scheduled
publish gate and the composite-redirect draft state now apply every matching
profile's moderation ceiling. The strictest one in the entity's workflow wins.
Before, they used only the ceiling of the highest-weight profile that set one.
`McpPolicyProfileInterface` gains `getModerationCeilings()`. Rebuild caches
(`drush cr`); no `updatedb`.
