# Client configuration

Use the following client identifiers with the `install` and `uninstall`
commands. Each command defaults to a dry run. Use `--config <file>` to
select a workspace, named profile, or nonstandard configuration.

| Client identifier | Default file                                                                                                                                                                                                                                | Other scopes                                                                                                                                                                                                                                                                                                                                              |
| ----------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `claude-code`     | `~/.claude.json`                                                                                                                                                                                                                            | Project `.mcp.json` via `--config`. The default file includes user and project-local server entries. [Claude Code MCP scopes](https://code.claude.com/docs/en/mcp#understanding-mcp-installation-scopes)                                                                                                                                                  |
| `claude-desktop`  | Windows `%APPDATA%\Claude\claude_desktop_config.json`, macOS `~/Library/Application Support/Claude/claude_desktop_config.json`, Linux `$XDG_CONFIG_HOME/Claude/claude_desktop_config.json` or `~/.config/Claude/claude_desktop_config.json` | [MCP local server guide](https://modelcontextprotocol.io/docs/2026-07-28/develop/connect-local-servers), [VS Code MCP discovery reference](https://code.visualstudio.com/docs/agents/reference/mcp-configuration)                                                                                                                                         |
| `cursor`          | `~/.cursor/mcp.json`                                                                                                                                                                                                                        | Project `.cursor/mcp.json` via `--config`. [Cursor MCP guide](https://cursor.com/guides/coding-agent-mcp)                                                                                                                                                                                                                                                 |
| `vscode`          | Windows `%APPDATA%\Code\User\mcp.json`, macOS `~/Library/Application Support/Code/User/mcp.json`, Linux `$XDG_CONFIG_HOME/Code/User/mcp.json` or `~/.config/Code/User/mcp.json`                                                             | Open the editor-managed file with **MCP: Open User Configuration** or **MCP: Open Workspace Folder MCP Configuration**. Use its path with `--config`. [VS Code MCP reference](https://code.visualstudio.com/docs/agents/reference/mcp-configuration), [profile locations](https://code.visualstudio.com/docs/configure/profiles#_where-are-profiles-kept) |
| `codex`           | `$CODEX_HOME/config.toml`, with `~/.codex` as the default directory                                                                                                                                                                         | Project `.codex/config.toml` via `--config`. [Codex MCP configuration](https://learn.chatgpt.com/docs/extend/mcp?surface=cli), [Codex state locations](https://learn.chatgpt.com/docs/config-file/config-advanced#config-and-state-locations)                                                                                                             |

The installer rewrites local stdio entries. It preserves environment settings,
working directories and server-specific options. Remote HTTP and SSE entries
require an HTTP proxy. The VS Code adapter targets editor-managed `servers`
files, including JSON with comments and trailing commas. To select a portable
Copilot user `mcp-config.json` or workspace `.mcp.json`, pass its path with
`--config`. See the
[VS Code MCP reference](https://code.visualstudio.com/docs/agents/reference/mcp-configuration)
for how to make editor-managed servers available to that harness.

On Windows, `wrap` starts upstreams without a command shell, which can launch
only `.exe` and `.com` programs. The installer refuses a configuration whose
command names a `.cmd` or `.bat` shim explicitly or resolves only to a batch
shim in a specified directory or through `PATH`. Change that entry to the
program's `.exe` or to `node` with the package's JavaScript entry first.

This example uses an existing Cursor fixture named `mcp.json`. Preview the
number of server entries to wrap.

```sh
node dist/cli.js install cursor --config mcp.json --policy docs/example-policy.yaml
```

Add `--apply` to back up and rewrite the file. The launcher uses the absolute
Node executable and the current mcpwall CLI entry point, so this checkout must
remain at that path. Use `--wrapper <executable>` to use a separately installed
launcher. The installer resolves the optional policy path relative to the
invocation directory.

```sh
node dist/cli.js install cursor --config mcp.json --policy docs/example-policy.yaml --apply
```

Preview uninstall before restoring the original file.

```sh
node dist/cli.js uninstall cursor --config mcp.json
```

```sh
node dist/cli.js uninstall cursor --config mcp.json --apply
```

An applied rewrite prints the path to a byte-for-byte backup. It also stores
a receipt next to the configuration. Keep the original backup and receipt
until uninstall. These files may contain or describe private configuration.
Uninstall restores the original bytes only if the installed file still
matches the receipt. If the client or an editor changed the file, use the
backup to merge the original command and arguments into the current file.
Close the client and any editor modifying the file before applying a change.
The installer coordinates its own writers, while other processes can still
race it. Restart the client or reload its MCP configuration after applying.

Run the examples from a [built checkout](../README.md#install-from-git).
The test suite exercises these commands with a synthetic configuration and
verifies that uninstall restores the original bytes. Configuration from a
different client release can use a different path or format. Preview each
rewrite and check the file your client actually reads.

`jsonc-parser` and `toml-eslint-parser` validate configuration syntax and
provide offsets for editing command and argument tokens while preserving the
rest of the file.
