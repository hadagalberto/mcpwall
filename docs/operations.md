# Approvals and audit

## Approving calls

An `ask` rule requests form elicitation when the client advertises form
support. In MCP 2025-11-25 the request follows the legacy initialization
handshake. In MCP 2026-07-28 the result carries an elicitation request and a
single-use state token bound to the original call. A declined, cancelled,
expired or malformed response denies the call. A client that offers URL
elicitation alone uses the same path as a client without form support.
[MCP 2025-11-25 elicitation](https://modelcontextprotocol.io/specification/2025-11-25/client/elicitation)
and [MCP 2026-07-28 multi-round-trip requests](https://modelcontextprotocol.io/specification/2026-07-28/basic/patterns/mrtr)
define these wire flows.

With no form support, `wrap --approve-cmd <executable>` runs a local decision
program. Repeat `--approve-arg <argument>` for its literal arguments. The
program receives one JSON object with `name` and `arguments` on stdin. Exit
status zero approves once. To remember a successful approval, the program may
return a JSON object with a `scope` of `session` or `always` on stdout.
Nonzero exits, startup errors, timeouts and more than 16 KiB of combined stdout
and stderr deny the call. mcpwall discards the captured output after checking
the result. A call with no available approval path returns JSON-RPC error
`-32011`. Set `MCPWALL_APPROVAL_TIMEOUT_MS` to change the 60-second deadline.

Form elicitation offers one call, the current session, or standing approval
when `wrap --approvals <file>` enables persistent storage. Standing approvals
are stored as SHA-256 digests scoped to the upstream command, its arguments,
the working directory, the policy contents and an observed pin when configured.
A grant matches the tool and arguments exactly, with object keys compared
independently of order. It also matches tool call extensions, metadata
other than the progress token, and upstream continuation input. Delete the
local approvals file to revoke standing
approvals. Restart the wrapper to clear remembered session approvals.
Policy denies, pin guards, and call limits still apply.

The prompt displays a redacted summary of the arguments. Large or complex
summaries are represented by an omission marker. MCP leaves the user
interaction to the client, so use a trusted client to obtain a human decision.
The local decision program receives the original arguments, including values
that may be sensitive. Treat it as trusted code. The helper timeout manages
the direct process. Approvals bind call data and the configured command
identity, while executable contents, environment variables and resources
behind an approved argument can change. Protect writable approval files
as local authorization settings.

## Recording and examining traffic

The following command records an example session in `audit.jsonl`. Use a
separate file per active wrapper. The example server can run with empty input
and exit after recording its closing notification.

```sh
node dist/cli.js wrap --policy docs/example-policy.yaml --audit audit.jsonl -- node test/fixtures/policy-peer.mjs
```

Verify the sequence, hashes, rotation order and checkpoint. On failure, the
command exits nonzero and identifies the first bad record when possible.

```sh
node dist/cli.js audit verify audit.jsonl
```

Read the last records or count decisions after verifying the entire log.

```sh
node dist/cli.js audit tail audit.jsonl --lines 5
```

```sh
node dist/cli.js audit stats audit.jsonl
```

Each record contains a sequence, UTC timestamp, direction, method, tool,
decision, matched policy rule when known, response latency when correlated
and the previous and current SHA-256 hashes. The hash covers all record fields
except `hash`, serialized as [RFC 8785 canonical JSON](https://www.rfc-editor.org/rfc/rfc8785).
The first record uses 64 zeroes as its previous hash. Built-in and configured
redaction rules apply to recorded arguments and results. Known credential
fields are removed wholesale. MCP binary content and bodies exceeding the
audit safety limits use omission markers. Pattern matching can miss unfamiliar
credential formats and sensitive business data.

Rotation occurs before appending a record that would exceed
`MCPWALL_AUDIT_ROTATE_BYTES` (16 MiB by default). Keep the active file, all
`.segment.*` files and the `.head` checkpoint together. The checkpoint
detects truncation at the end of the log while it remains trustworthy. Keep an
external copy of the checkpoint to substantiate the history against someone
who can rewrite both the files and the checkpoint. This is an unkeyed chain.

The writer stops the affected stdio or HTTP session on an audit write failure.
An abrupt interruption may leave a lock, a partial record, or a checkpoint
behind the last written line. Inspect and preserve the files before removing a stale lock. If a writer
rotates or appends during a read, retry verification once it is idle.
