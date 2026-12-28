---
section: Fixed
---
Governed Paladin tool, JSON:API, and GraphQL calls that policy permits are admitted even when the MCP server installation contract is incomplete or the development role fallback is on (DEV-966, unblocks hosted MCP DEV-1388). Denied calls still deny: an unknown tool name, insufficient exact scope, an untabled privileged family, a non-designated consumer, a sealed or hatch token (including when mcp_server_oauth is missing), role fallback that cannot fill a Paladin token's missing scope, and a failed governed-read audit write. `/readiness` still reports the installation contract.
