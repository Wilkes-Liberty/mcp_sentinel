---
section: Fixed
---
Composed policy profiles pick the stricter (lowest-index) egress ceiling
per surface. An unknown ceiling is stricter than every known label. An
empty classification vocabulary fails closed and does not first-win a
looser ceiling (DEV-2433, #459).
