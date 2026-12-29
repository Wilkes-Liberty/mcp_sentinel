---
section: Security
---
Multi-role tokens on sites with compose_policy_profiles enabled previously
received the looser egress ceiling and now receive the stricter one (tokens
may lose access to data above their strictest role's ceiling). An unknown
ceiling is stricter than every known label. An empty classification
vocabulary is treated as the default labels (DEV-2433, #459).
