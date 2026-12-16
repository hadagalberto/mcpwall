# mcpwall — a policy firewall for MCP servers

## Purpose

AI coding agents (Claude Code, Codex, Cursor, VS Code, Claude Desktop…) call tools exposed by Model Context Protocol (MCP) servers. Those servers run with the user's privileges and their tool descriptions and results flow straight into the model's context. `mcpwall` sits between an MCP client and one MCP server and enforces a local, auditable policy on every message:

- which tools the model may see and call, with which arguments;
- what may come back (secret redaction, prompt-injection flags, size limits);
- detection of tool definitions that change after approval ("rug pull" / tool poisoning);
- a tamper-evident audit log of everything that crossed the wall.

It is a drop-in wrapper: `mcpwall wrap --policy policy.yaml -- npx some-mcp-server`.

## Protocol

- Target MCP [2026-07-28](https://modelcontextprotocol.io/specification/2026-07-28) and [2025-11-25](https://modelcontextprotocol.io/specification/2025-11-25), with both revisions pinned in code. The current revision puts version metadata in each request. The previous revision uses the `initialize` handshake. A transparent stdio wrapper relays discovery, handshake results, and version errors to let the endpoints select or reject the revision they implement.
- Work at the JSON-RPC 2.0 message level (https://www.jsonrpc.org/specification). Unknown methods and notifications are forwarded untouched unless policy says otherwise, so new protocol features keep working.
- Correctly proxy: initialize/initialized, ping, tools/list (with pagination cursors), tools/call, `resources/*`, `prompts/*`, completion, logging, notifications/progress, notifications/cancelled (cancellation must reach the server and the pending request must be cleaned up), `*/list_changed` notifications, sampling and elicitation requests that the _server_ sends to the client (reverse direction), and request id handling for both directions without collisions.
- Transports:
  - stdio: launch a single executable with literal arguments. Bound each UTF-8 frame on both inputs, defaulting to 16 MiB, and end the connection on malformed or oversized input so invalid frames never reach the other peer. Retain at most 4096 forwarded requests per direction and reject excess requests with JSON-RPC error `-32000`. This bounds correlation state when a peer keeps sending requests without waiting for replies. Forward at most 64 KiB of upstream stderr per process. Close upstream stdin on client EOF, bound cleanup with termination escalation, and propagate upstream exit codes and POSIX signals. Use a configurable total subprocess lifetime (24 hours by default) so stalled sessions have a deadline.
  - Streamable HTTP: `mcpwall serve` exposes a Streamable HTTP endpoint and forwards to an upstream that is either stdio or Streamable HTTP. Handle `Mcp-Session-Id`, SSE responses, resumability headers, and Origin validation (DNS-rebinding protection) as the spec requires. Bind to 127.0.0.1 by default.
- Use the official TypeScript SDK (`@modelcontextprotocol/sdk`) only in tests, as an independent real client and real server to prove interoperability.

Milestone 5 serves `/mcp` and uses the same router for both upstream transports.
The 2025-11-25 HTTP binding has isolated sessions and bounded SSE replay.
The 2026-07-28 binding uses request-scoped replies and cancellation on
disconnect because that revision removes transport session IDs and GET
streams. A correlated upstream subscription cancellation also closes the
downstream stream and releases its pending request. Legacy SSE resumption
uses the upstream cursor and retry interval, including cursor updates from
events whose payloads are ignored. The wall terminates each HTTP hop and
issues its own session and event IDs to keep upstream session and replay state
local. The [HTTP transport guide](docs/http.md) describes limits and the local
trust model.

## Policy

YAML file, validated against a published JSON Schema (`schema/policy.schema.json`), with clear error messages including line/column. Policy numbers must round-trip without changing their value so parsing cannot silently change a predicate or limit.

- `default: allow | deny | ask` per server.
- Rules match on tool name (exact or glob) and on arguments:
  - JSON Schema fragments for arguments;
  - regex (with a safe engine or bounded patterns: no catastrophic backtracking);
  - path rules for filesystem-like arguments: allowed roots, denied globs, canonicalisation (resolve `..`, symlinks, Windows drive letters, UNC and `\\?\` prefixes, case-insensitivity on Windows/macOS) before matching;
  - URL rules (scheme/host allow-lists, block private/loopback/link-local ranges after DNS resolution is NOT done by us — match on the literal host and document it).
- Actions: `allow`, `deny` (returns a JSON-RPC error with a stable code and a message telling the model why), `ask` (human approval), `redact` (on results).
- `tools/list` filtering: denied tools are removed from the list the client sees, and calls to them are denied even if the client guesses the name.
- Rate limits per tool (token bucket) and a max-concurrent-calls limit.
- Response rules: max result size, redaction patterns, injection scanning mode (`off | flag | block`).

Milestone 2 implements the [policy file contract](docs/policy.md) for stdio.
Rules use first-match ordering, and discovery hides tools whose name-only
rules preclude every allow or ask. A conditional allow remains discoverable
so a client can submit arguments for evaluation. The runtime enforces MCP's
recommended ASCII tool names to make wildcard decisions unambiguous.
Rate and concurrency limits are scoped to a wrapper session, where request
completion and cancellation are observable. An `ask` decision follows the
approval workflow below.

Path checks use the host filesystem and compare canonical targets. An
unresolvable path or ambiguous traversal is rejected because ancestry cannot
be established. A missing final component is permitted when its containing
directory resolves, supporting tools that create files. Windows and macOS
case differences are confirmed against filesystem identity so a case-sensitive
volume cannot alias two distinct roots in the policy. The original call
arguments are forwarded to preserve the upstream tool's argument contract.
URL host entries can be exact, `*.<name>` or `*`; wildcards never match
literal private, loopback or link-local hosts, which must be listed exactly.
The [known limitations](docs/policy.md#known-limitations) describe that
filesystem boundary and the literal-host scope of URL rules.

## Tool pinning (rug-pull detection)

On first sight, store a hash of each tool's name, description, input schema and annotations in a local pin file. On later sessions or `list_changed`, any difference is reported; policy decides `warn | block | ask`. `mcpwall pins approve` accepts the new definition.

Milestone 3 enables pins for stdio with `wrap --pins <file>`. One file
represents one upstream and authorization context. The fingerprint covers the
whole tool definition because fields such as titles, output schemas and
extensions can also influence the model. Each session checks definitions
when the client discovers them. A `list_changed` event invalidates discovery,
including outstanding list replies, until the client lists again. Using the
client's next list request preserves its authorization, protocol metadata and
pagination. Approval names the exact pending fingerprint and never overrides
argument policy or description screening. When pinning or injection blocking
requires fresh discovery, any advertised MCP 2026 tool-list TTL is set to
zero. A client can then refresh a page after restarting the wrapper or after
a pending pin is approved. See the [pin file contract](docs/policy.md#tool-pins).

## Result scanning

- Secret redaction with a documented rule set (AWS keys, GitHub tokens, OpenAI/Anthropic keys, Slack tokens, JWTs, PEM private keys, generic high-entropy assignments) plus user rules. Replacement is `[REDACTED:<rule>]`. Must handle text content, structured content and embedded resources.
- Prompt-injection heuristics on tool results and tool descriptions (instructions addressed to the model, hidden Unicode tag characters and zero-width text, markdown image exfiltration URLs, “ignore previous instructions” families in several languages including Portuguese and Spanish). This is a heuristic: document precision/recall on a labelled synthetic corpus kept in the repo, and say plainly it is not a guarantee.

The opt-in `responses` policy applies the byte limit before scanning and
after redaction because placeholders can expand a response. It covers both
success and error bodies correlated with client tool calls so an upstream
cannot sidestep scanning by returning a tool error. Task-augmented calls
(MCP 2025-11-25 `tasks/result`, the 2026-07-28 tasks extension's terminal
`tasks/get` and `notifications/tasks`) carry the deferred tool result, so
those replies and notifications are scanned too; otherwise a server could
require task execution to bypass scanning. Prompt injection
diagnostics use stderr to keep flags out of the upstream-controlled result.
In block mode, calls require a current, screened definition so guessing a
hidden tool's name cannot bypass description scanning.
JWT detection decodes the JOSE header so whitespace in a valid header does
not hide a compact token. Markdown image detection covers common inline and
reference forms, including escaped or nested brackets in alt text and a
reference destination on the next line.

## Approval (`ask`)

1. If the client declared the elicitation capability, ask through MCP elicitation.
2. Else, if `--approve-cmd` is configured, run it with the call as JSON on stdin (timeout, bounded output); exit code 0 approves.
3. Else deny, with a message saying approval was required.

Approvals can be remembered for the session or persisted (`always` for this exact tool + argument pattern).
Milestone 4 uses legacy form elicitation after a 2025-11-25 handshake and
`input_required` for 2026-07-28, whose protocol replaces reverse requests
with a retry. The retry state expires and is single-use. Approval grants
are scoped to the configured upstream, policy and observed pin so a
remembered call cannot authorize a different configuration. Pin change
approval still requires explicit approval of the pending definition.

## Audit log

Append-only JSONL. Every record has a monotonically increasing sequence, timestamp, direction, method, tool, decision, rule id, latency, and `prev_hash`/`hash` (SHA-256 chain over canonical JSON, RFC 8785 JCS). Arguments and results are stored redacted. `mcpwall audit verify` detects any modification, deletion or reordering and reports the first bad record. Log rotation keeps the chain across files.
Milestone 4 uses one writer per audit file and a separate checkpoint because
a chain alone cannot detect removal of its final records. All audit read
commands verify the entire history against that checkpoint before reporting
results. Audit write failures terminate the affected stdio or HTTP session.
Verification against an adversary who can rewrite the entire
history requires a trusted external copy of the checkpoint. See
[approvals and audit](docs/operations.md) for retention and recovery limits.

## CLI

- `mcpwall wrap [--policy <file>] [--audit <file>] [--pins <file>] [--approvals <file>] [--approve-cmd <exe>] [--approve-arg <arg>] -- <cmd> [args…]`
- `mcpwall serve --upstream <cmd|url> [--port <port>] [--host <host>] [wrap policy options] [-- args…]`
- `mcpwall check <policy.yaml>` — validate and explain the policy.
- `mcpwall test <policy.yaml> --call '<json>'` — dry-run a decision.
- `mcpwall audit verify|tail|stats <file>`
- `mcpwall pins list|approve|reset`
- `mcpwall install <client>` — rewrite the MCP config of Claude Code, Claude Desktop, Cursor, VS Code and Codex so each server runs through `mcpwall wrap`. Always `--dry-run` first by default, writes a backup, is idempotent and reversible (`mcpwall uninstall`). Config file locations must come from each client's official documentation (cite them).

The [client installer](docs/clients.md) targets local stdio entries because
`wrap` launches a process. Uninstall restores the backup when the config
still matches the installation receipt, protecting intervening client edits
from accidental overwrite.

## Quality bar

- TypeScript strict, ESM, Node ≥ 22. Zero `any` in public API. Runtime dependencies kept minimal and justified in docs.
- Tests: vitest. Unit tests for every policy primitive, property tests (fast-check) for path canonicalisation and matching, interop tests with the official SDK over stdio and Streamable HTTP, adversarial tests for every security claim (path traversal, symlink escape, Unicode confusables in tool names, id collision, oversized messages, malformed JSON, slow-loris upstream, server-initiated requests).
- Overhead benchmark (p50/p99 added latency per call, messages/s) — opt-in, results in docs.
- CI (GitHub Actions): ubuntu, windows, macos × Node 22 and 24; lint, typecheck, tests, coverage ≥ 90 % lines, package contents check (`npm pack --dry-run`, publint, attw).
- Docs: README (en) + README.pt-BR.md, `docs/policy.md`, `docs/threat-model.md` (what is and is not protected; the wall cannot stop a malicious server from doing harm outside MCP), `docs/clients.md`, CHANGELOG.
- Install from git/source documented. Nothing is published. A release workflow may exist but only `workflow_dispatch` with a dry run by default.

Source installs and CI use `npm ci --ignore-scripts`. The locked dependencies
need no install hooks, including the macOS-only `fsevents` dependency, which
ships a native binary. The flag avoids npm's warning about the unreviewed
`fsevents` install hook and retains platform-specific optional packages.

Milestone 6 exercises the policy, approval, pin, scanning and audit pipeline
with independent SDK endpoints on all three transport routes. The
[threat model](docs/threat-model.md) records the scope of those protections.
The [overhead benchmark](docs/benchmark.md) uses a direct stdio baseline
to isolate the per-call cost of transparent wrapping and policy enforcement
from server startup and network latency.
