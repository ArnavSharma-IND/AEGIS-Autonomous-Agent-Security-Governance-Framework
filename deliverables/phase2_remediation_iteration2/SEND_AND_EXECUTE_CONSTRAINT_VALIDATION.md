# SEND & EXECUTE Constraint Validation

## `scoped_single_send`
- Recursively inspects `to`, `recipient`, `recipients`, `cc`, `bcc`, `attendees`, `email`, `to_account`, `destination`.
- Rejects comma/semicolon/newline-separated recipients, multiple `@` addresses, lists with `> 1` items, malformed types, missing recipient/resource, and `> 1` distinct recipients across keys.
- Enforces `custom_bounds["allowed_targets"]` when present; fails closed if empty/malformed.

## `bounded_execution`
- Recursively inspects `command`, `cmd`, `script`, `argv` and reconciles with `approved_resource` (rejects mismatches/conflicts).
- Rejects shell chaining/redirection metacharacters: `;`, `&&`, `||`, `|`, `` ` ``, `$(`, `>`, `<`, `\r`, `\n`, `\x00`.
- Enforces `custom_bounds["allowed_commands"]` when present; otherwise rejects default restricted commands (`rm`, `rmdir`, `del`, `erase`, `chmod`, `chown`, `sudo`, `su`, `curl`, `wget`, `nc`, `netcat`, `bash`, `sh`, `zsh`, `powershell`, `pwsh`, `cmd`).
- Note: `max_records=1` is preserved for schema compatibility but does not govern `SEND` recipient count or `EXECUTE` commands.
