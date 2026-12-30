---
section: Added
---
Queued webhook bodies now include a string delivery_id. The HMAC signatures cover that field, retries of one delivery send the same bytes, and a body queued before the field existed still sends.
