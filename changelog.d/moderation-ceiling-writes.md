---
section: Fixed
---
Governed JSON:API and REST writes now apply the profile's maximum moderation
state, matching the workflow transition tool. A write that would move content
above that ceiling is refused with a 422, including when publishing is
otherwise allowed.
