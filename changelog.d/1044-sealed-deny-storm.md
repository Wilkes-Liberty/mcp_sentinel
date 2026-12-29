---
section: Security
---
Suppressed sealed-token denials now count toward a `denied_access` storm rule (DEV-1044). Repeats still share one audit_chain row per window; the suppressed volume is an atomic per-minute `key_value` counter (`n = n + 1`) so 20 denials in 300 s fire the shipped Denied access storm alert without invalidating site state. A throwing fallback logger cannot escape the auditor or drop the count. A failed audit write still denies. Rebuild caches (`drush cr`); no `updatedb`.
