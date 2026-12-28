---
section: Fixed
---
Composed policy profiles pick the most restrictive egress ceiling (lowest
classification index). An empty vocabulary falls back to the default labels,
and an unknown ceiling is stricter than every known label (#459).
