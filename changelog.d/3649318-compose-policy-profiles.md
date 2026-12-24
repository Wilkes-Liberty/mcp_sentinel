---
section: Added
---
Policy profiles can be combined when a governed token holds several matching
roles (`compose_policy_profiles`, off by default). Allow flags are the union;
explicit denials, denylists, and the lowest positive caps still win
(#3649318).
