---
section: Fixed
---
`drush user:login` no longer exits 1 from MCP Sentinel's post-command
hook. `user:login` is Bootstrap NONE, so the module command file is
discovered only after FULL bootstrap inside the command, and the post
hook can run with no matching pre. That path is now a no-op. Every
overlay handle `preCommand()` still opened is still closed.
