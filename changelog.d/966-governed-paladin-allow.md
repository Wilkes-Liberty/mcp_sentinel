---
section: Fixed
---
Governed Paladin tool, JSON:API, and GraphQL calls that policy permits are admitted even when the MCP server installation contract is incomplete or the development role fallback is on (DEV-966, unblocks hosted MCP DEV-1388). Denied calls still deny: insufficient exact scope, an untabled privileged family, a non-designated consumer, a non-Paladin audience, and a failed governed-read audit write. `/readiness` still reports the installation contract.
