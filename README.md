# OpenCode Security Guard — OpenCode v1

Version 1.0.0 targets OpenCode 1.x. Copy `security-guard.ts` into `~/.config/opencode/plugins/` and restart OpenCode. On Windows use `%USERPROFILE%\.config\opencode\plugins\`.

Ask the agent to execute `echo "Authorization: Bearer TOKEN_FICTICIO_TESTE_1234567890"`. Expect a Security Guard error before execution. A native permission denial is not proof of plugin activation.

The plugin major always matches the OpenCode major. Minor releases add compatible features; patches fix defects. Pin immutable release tags. See COMPATIBILITY.md and SECURITY.md.
