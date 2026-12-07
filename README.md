# mcpwall

[Português do Brasil](README.pt-BR.md)

mcpwall enforces policy on JSON-RPC traffic between an MCP client and server.
It can wrap a stdio server or serve a Streamable HTTP endpoint backed by a
stdio or HTTP server. It supports request correlation and cancellation,
including sampling and elicitation during a legacy MCP session.

## Install from Git

With Git and Node.js 22 or later, clone the repository and build the CLI.

```sh
git clone https://github.com/hadagalberto/mcpwall.git
cd mcpwall
npm ci --ignore-scripts
npm run build
```

The locked dependencies need no install hooks for the build or tests.

Start the wrapper with the repository's synthetic MCP server.

```sh
node dist/cli.js wrap -- node test/fixtures/sdk-server.mjs
```

The package exposes the same command through the `mcpwall` bin entry. Put the
upstream executable and its arguments after `wrap --`. On Windows, invoke a
JavaScript entry point through Node.js when an upstream is distributed as a
`.cmd` shim.

| Environment variable         | Meaning                                                             | Default  |
| ---------------------------- | ------------------------------------------------------------------- | -------- |
| `MCPWALL_MAX_FRAME_BYTES`    | Maximum UTF-8 payload bytes per received line, up to 256 MiB        | 16 MiB   |
| `MCPWALL_SESSION_TIMEOUT_MS` | Maximum subprocess lifetime before shutdown begins, in milliseconds | 86400000 |

The wrapper carries [MCP 2026-07-28](https://modelcontextprotocol.io/specification/2026-07-28)
per-request metadata and [MCP 2025-11-25](https://modelcontextprotocol.io/specification/2025-11-25)
handshake traffic. The endpoints handle version agreement. The SDK interop
suite covers the legacy handshake. Wire tests cover modern version errors and
subscription correlation.

## Enforce a policy

Validate the example from the repository root.

```sh
node dist/cli.js check docs/example-policy.yaml
```

Pass the file to `wrap --policy` to filter discovery, check tool calls and
apply per-session limits. Response policies can redact secrets, flag or
block suspected prompt injection, and limit result size. Use `wrap --pins`
to detect changes to advertised tool definitions. The
[policy guide](docs/policy.md) covers configuration, pin approval and error
codes. The [read-only policy](docs/readonly-policy.yaml) shows how to allow
selected path and URL arguments.

Use [approvals and audit](docs/operations.md) for human approval of `ask`
rules and verification of redacted, rotating audit logs. The
[client guide](docs/clients.md) shows how to preview, apply and undo a
configuration change for Claude Code, Claude Desktop, Cursor, VS Code or Codex.

## Serve Streamable HTTP

Start a local HTTP endpoint backed by the synthetic stdio server.

```sh
node dist/cli.js serve --port 0 --upstream node -- test/fixtures/sdk-server.mjs
```

Point a Streamable HTTP client at the `/mcp` URL printed on stdout. `--port 0`
selects an available port. Pass an HTTP(S) endpoint URL to `--upstream` to use
an HTTP upstream. `serve` accepts the same policy, scan, pin, approval and
audit options as `wrap`. See the [HTTP transport guide](docs/http.md).

## Known limitations

- The [threat model](docs/threat-model.md) describes what the proxy mediates
  and which capabilities remain with the MCP client and upstream server.
- Argument rules and result scanning require `--policy`. Upstream programs
  run with the caller's permissions. See the [policy limitations](docs/policy.md#known-limitations)
  for the scope of tool filtering, argument checks and approval decisions.
- Frame limits apply to each input line. A partial line below the limit can
  stall until the session deadline. Stdio supports up to 4096 forwarded
  requests in flight per direction. Excess requests receive JSON-RPC error
  `-32000` until a slot is released.
- Correlated IDs use strings or numbers within JavaScript's safe integer range.
  The wrapper accepts a single JSON-RPC message per line and ends the connection
  with a diagnostic on malformed input. Upstream stderr is forwarded as raw
  bytes, capped at 64 KiB per session.
- Shutdown manages the direct subprocess. Any descendant processes are the
  upstream's responsibility. Windows reports forced termination as an exit
  status.

See the [overhead benchmark](docs/benchmark.md), [changelog](CHANGELOG.md)
and [contributing guide](CONTRIBUTING.md).
