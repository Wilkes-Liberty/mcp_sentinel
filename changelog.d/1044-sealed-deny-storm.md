---
section: Security
---
Suppressed sealed-token denials now count toward a `denied_access` storm rule (DEV-1044). Repeats still share one audit_chain row per window; the suppressed volume is kept in state so 20 denials in 300 s fire the shipped Denied access storm alert. A throwing fallback logger cannot escape the auditor or drop the count. A failed audit write still denies. Rebuild caches (`drush cr`); no `updatedb`.
