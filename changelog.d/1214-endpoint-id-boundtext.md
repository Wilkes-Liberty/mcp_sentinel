---
section: Fixed
---
Webhook enqueue now cuts `endpoint_id` at 64 characters of valid UTF-8
(`boundText()`), matching the refusal-audit path. A byte `substr` at the
remaining sites could split a multibyte machine id and store invalid UTF-8
in the delivery row and the oversized-key refuse audit (DEV-1214).
