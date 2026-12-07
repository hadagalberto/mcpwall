# Threat model

mcpwall mediates messages passing through one wrapper to its configured MCP
upstream. A client or upstream can send malformed data, request disallowed tool
calls, return misleading tool definitions, or put sensitive material in a
result. The operating system, wrapper executable, client approval UI, policy
and local state directory are part of the trust boundary. Apply a restrictive
policy to every connection that needs tool controls. A plain `wrap` command
applies transport validation without a tool policy.

## Protections covered by tests

| Boundary                          | Protection                                                                                                                                                                                            | Adversarial test vectors                                                                                                                                                                                                                              |
| --------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Stdio framing and request routing | Reject malformed UTF-8 and JSON-RPC envelopes, bound incoming frames, and correlate independent request IDs in both directions.                                                                       | Split invalid UTF-8 and oversized frames, colliding client and server IDs, and late replies after cancellation in `wire-fuzz.test.ts`, `proxy.test.ts` and `router.test.ts`.                                                                          |
| Tool discovery and calls          | Filter denied names and enforce argument rules on direct calls. Path rules compare canonical ancestry, and URL rules compare the parsed scheme and host; wildcards exclude literal private addresses. | Hidden names guessed by the client, Unicode lookalike names, duplicate argument members, path traversal, symlink escapes and NFC/NFD glob spellings, lookalike URL hosts and encoded private addresses in `policy.test.ts` and `policy-wire.test.ts`. |
| Pins and approval                 | Keep a changed or stale definition from authorizing a call in block mode. Require the configured approval for an `ask` decision, scoped to the call and observed definition.                          | Changed definitions with standing approval, late and forged approval replies, and refused approvals in `pins.test.ts`, `milestone4.test.ts` and `http.test.ts`.                                                                                       |
| Tool results                      | Apply configured size checks and pattern scanning to correlated tool result and error bodies, including deferred task results. Block mode also screens advertised tool definitions.                   | Oversized bodies before and after redaction, credentials in tool errors and task results, MCP tool-poisoning phrasing, hidden Unicode and duplicate redacted keys in `responses.test.ts`.                                                             |
| Audit history                     | Verify the record sequence and hash chain against the local checkpoint.                                                                                                                               | Edited, reordered and removed records, including removed trailing records, in `milestone4.test.ts`.                                                                                                                                                   |
| Streamable HTTP                   | Check Host and Origin, isolate legacy sessions and replay cursors, and bound body reads.                                                                                                              | Foreign origins and cursors, reused request IDs, and stalled request bodies in `http.test.ts`.                                                                                                                                                        |

The end-to-end suite uses the MCP SDK at the client and server boundaries. It
checks a declined approval, a permitted call, result redaction, an injection
block, the pin guard, and audit content over stdio and both HTTP upstream
transports.

## Limits

- The upstream runs with the permissions of its process. It can read or
  modify files, open network connections, launch other processes, and carry out
  side effects outside MCP. Use operating-system isolation for those
  capabilities. Cancellation can release protocol state after an upstream
  operation has already started. Stdio shutdown manages only the direct child.
- Tool rules cover standard `tools/list` and `tools/call`. Other MCP methods,
  extensions, notifications and raw upstream stderr can expose information
  outside result filtering. An allowed tool can perform unexpected operations.
- Path decisions use the wrapper's filesystem view at validation time and pass
  the original string to the server. Files can change before use, and the
  server can interpret the string differently. URL decisions use the literal
  host. DNS, private address ranges after resolution, redirects and later
  network connections are outside that policy check.
- Secret detectors can miss unfamiliar formats, split values and alternate
  encodings. Image and audio data stay opaque. Prompt injection screening is
  heuristic, with false positives and false negatives in the synthetic
  evaluation. Flag mode sends flagged text onward. A trusted client is
  responsible for how it renders and acts on results.
- Pinning starts from the first observed definition and checks what the server
  advertises during discovery. It cannot verify the tool implementation, force
  the server to announce changes, or secure a writable pin file. Approvals trust
  the client's interaction with the user or the configured decision program.
- The audit chain is unkeyed. Someone with write access to the history and
  checkpoint can replace both. Keep a trusted external checkpoint if that
  attacker is in scope. Pattern redaction and omission rules can still leave
  sensitive information in the log. Protect access to audit files, installer
  backups, approval files and pin files.
- The locked MCP SDK version, 1.32.2, implements revisions up to
  2025-11-25. The 2026-07-28 paths (per-request metadata, `input_required`
  approvals, request-scoped HTTP) are tested only against peers in this
  repository, not an independent implementation.
- HTTP defaults to loopback. Non-browser clients can omit or supply the
  Origin header. The listener has no built-in authentication or TLS. Put
  those controls in front of a deployment reachable by untrusted clients.
  Anonymous modern HTTP callers with the same connection identity share
  policy context.
- Frame and session bounds leave room for resource exhaustion. Partial stdio
  input can hold a session open until its deadline. Stdio limits each direction
  to 4096 forwarded requests, and large frames still consume memory during
  parsing and routing. Rate and concurrency limits
  apply per session and do not bound work after upstream cancellation.

Additional details are in the [policy guide](policy.md#known-limitations),
[HTTP guide](http.md#local-trust-model-and-limitations), and
[approvals and audit guide](operations.md).
