# Independent audit, December 2026

This review starts at `eb8e751` and covers the current `SPEC.md`, the prior
review, both READMEs, the documentation examples, CI, and the implementation.
The tests use synthetic data, local fixtures and loopback HTTP peers. External
specifications provide the oracles for wire behavior and numeric semantics.

## Findings

| ID   | Severity | Location                                   | Description                                                                                                                                                        | Fix                                                                                                                                                                      | Test or check                                                                                                                                          |
| ---- | -------- | ------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------ |
| A-01 | Medium   | `src/router.ts`                            | A stdio peer could leave an unlimited number of request IDs in the correlation tables until the session ended.                                                     | Limit forwarded requests to 4096 per direction. Reject excess requests with `-32000`, and release capacity on completion or cancellation.                                | `router.test.ts`, “bounds pending stdio requests … and reuses the released capacity” in both directions.                                               |
| A-02 | Medium   | `src/policy-load.ts`                       | YAML loading silently rounded schema values, including a decimal just above one and a nonzero value that underflowed to zero.                                      | Reject scalars that change value during conversion and report the YAML location. Preserve equivalent numeric spellings.                                                  | `policy.test.ts`, “reports a source location for an inexact policy number” and “preserves equivalent YAML core number spellings in policy schemas”.    |
| A-03 | Medium   | `src/http-session.ts`                      | The wall forwarded a server's subscription cancellation but kept its HTTP stream and request slot open.                                                            | Require cancellation to reference the subscription on that stream, deliver it, and finish the exchange.                                                                  | `http.test.ts`, “ends a cancelled modern subscription backed by …”, repeated beyond the per-session slot count over stdio and HTTP upstreams.          |
| A-04 | Low      | `src/http-wire.ts`, `src/http-upstream.ts` | The SSE parser lost cursor updates from named events it ignored, and reconnect headers accepted only visible ASCII cursors.                                        | Honor cursor updates independently of payload dispatch and encode the bounded header as UTF-8.                                                                           | `http.test.ts`, “uses the UTF-8 upstream SSE cursor from an ignored event type”.                                                                       |
| A-05 | Low      | `src/http-wire.ts`                         | A complete `retry` field was discarded at EOF unless the event ended with a blank line.                                                                            | Apply valid retry fields when parsed and discard incomplete payload data.                                                                                                | `http.test.ts`, “applies a complete SSE retry line even when its data block is incomplete”.                                                            |
| A-06 | Medium   | `src/http-session.ts`                      | A failed audit write rejected the current HTTP request but left the affected session active, contrary to the audit contract.                                       | Close the affected session. When headers have yet to be sent, report a write failure as HTTP 500.                                                                        | `http.test.ts`, “closes an HTTP session when its audit writer rejects a record”.                                                                       |
| A-07 | Low      | `src/client-install.ts`                    | An extensionless Windows command with an explicit directory skipped batch-shim detection, so the installer could rewrite an entry whose upstream could not launch. | Check `.com` and `.exe` before `.cmd` and `.bat` in the specified directory.                                                                                             | `milestone4.test.ts`, “identifies Windows commands that resolve to batch files”; host-specific install assertions run within a test on every platform. |
| A-08 | Low      | `test/readme.test.ts`                      | `prefer-offline` permitted the source-install test to contact the package registry on a cache miss.                                                                | Require offline npm for the cloned example and use a local-only Git protocol with isolated Git configuration. The initial dependency install supplies the offline cache. | `readme.test.ts`, “both READMEs install and build from a git clone”.                                                                                   |
| A-09 | Low      | `.github/workflows/ci.yml`                 | CI had push and pull-request triggers but lacked manual dispatch.                                                                                                  | Add `workflow_dispatch` and retain the Node 22/24, Ubuntu/Windows/macOS matrix, cache and validation steps.                                                              | Workflow inspection. The existing coverage step builds the CLI.                                                                                        |

Protocol oracles include JSON-RPC request correlation and server errors, MCP
legacy cancellation and resumption, modern subscription teardown, and WHATWG
SSE field interpretation. [JSON-RPC 2.0](https://www.jsonrpc.org/specification),
[MCP 2025-11-25 transports](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports),
[MCP 2026-07-28 cancellation](https://modelcontextprotocol.io/specification/2026-07-28/basic/patterns/cancellation),
[WHATWG HTML SSE](https://html.spec.whatwg.org/multipage/server-sent-events.html#event-stream-interpretation).

Other oracles include exact-value comparison, Windows process lookup, and
the npm offline option. [JSON Schema validation](https://json-schema.org/draft/2020-12/json-schema-validation#name-const),
[YAML core schema](https://yaml.org/spec/1.2.2/#103-core-schema),
[Node.js Windows launch rules](https://nodejs.org/api/child_process.html#spawning-bat-and-cmd-files-on-windows),
[libuv Windows process lookup](https://github.com/libuv/libuv/blob/v1.x/src/win/process.c),
[npm offline mode](https://docs.npmjs.com/cli/v11/using-npm/config#offline).

## Requirement coverage

| SPEC.md requirement                                                                                                                                             | Implementation and independent checks                                                                                                                                                                                                                                                                                                                                             | Result                                                                                                         |
| --------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------- |
| MCP revisions and JSON-RPC, including discovery, initialize, ping, tools, resources, prompts, completions, logging, progress, list changes and reverse requests | `jsonrpc.ts`, `router.ts`, `http-session.ts`. SDK peers exercise the legacy lifecycle and reverse requests. Wire tests exercise metadata, subscription IDs and cancellation, including late replies and equal IDs across directions. Methods without special handling share raw-message routing.                                                                                  | A-01, A-03. Modern independent interop remains open.                                                           |
| Stdio and HTTP transports                                                                                                                                       | `framing.ts`, `proxy.ts`, `http-server.ts`, `http-session.ts`, `http-stream.ts`, `http-upstream.ts`. Framing tests cover byte boundaries, split UTF-8, invalid input and incomplete frames. HTTP tests use local peers for both upstream types, body deadlines, session isolation, origins and replay. Process tests cover literal arguments, output bounds, EOF and termination. | A-01, A-03, A-04, A-05. See the resource and HTTP limits below.                                                |
| YAML, published schema, argument matchers and decision semantics                                                                                                | `policy-load.ts`, `policy-match.ts`, `policy-path.ts`, `policy-wire.ts`, `policy.ts`, `schema/policy.schema.json`. Existing checks cover schema and regex semantics, JSON Pointer, unsafe wire numbers, URL spellings, traversal and symlinks, glob normalization, discovery pagination, rate refill and concurrency release.                                                     | A-02. Filesystem and URL trust limits still apply.                                                             |
| Tool pins                                                                                                                                                       | `pins.ts`, `tool-discovery.ts`, `router.ts`. Tests cover canonical fingerprints, reloads, changed pins, exact approval, invalidation, pagination and modern TTL handling.                                                                                                                                                                                                         | Existing checks cover the documented behavior at discovery.                                                    |
| Result size, redaction and prompt-injection heuristics                                                                                                          | `responses.ts`, `redact.ts`, `injection.ts`. Tests cover tool replies, errors, deferred task results, credentials across textual fields and resource blobs, size changes during redaction, and labelled synthetic examples.                                                                                                                                                       | Existing checks cover the documented classifiers and scanned message types. Generalization remains unmeasured. |
| Human approvals and approval persistence                                                                                                                        | `approval.ts`, `router.ts`. Tests cover legacy and modern prompts, argument and context binding, retries, declines, timeouts, helper limits and the scopes of remembered grants.                                                                                                                                                                                                  | Existing checks cover the documented workflow. Approvals rely on trusted local inputs and UI.                  |
| Append-only audit, rotation, verification and redaction                                                                                                         | `audit.ts`, `jcs.ts`, `audit-content.ts`, `router.ts`. Existing tests verify canonical serialization against RFC 8785, record order, integrity across segments, checkpoint truncation detection and credential redaction.                                                                                                                                                         | A-06. The checkpoint remains part of the trust boundary.                                                       |
| CLI, client configuration, docs and examples                                                                                                                    | `cli-main.ts`, `client-install.ts`, `client-config.ts`, `readme.test.ts`, `http.test.ts`. Tests exercise CLI decisions, byte-for-byte install reversal, repeat runs, and all README and guide shell examples. The benchmark example has an opt-in gate.                                                                                                                           | A-07, A-08.                                                                                                    |
| Build, type check, formatting, coverage, packing and portability                                                                                                | `package.json`, `vitest.config.ts`, `.github/workflows/ci.yml`. CI retains lint, type check, coverage and package checks. The package checks are local and the line threshold is 90%.                                                                                                                                                                                             | A-09.                                                                                                          |

## Suspected but unconfirmed issues

- Client launchers can supply a different working directory or `PATH` from the
  installer. The Windows lookup tests exercise the installer's filesystem
  view. Different client environments were outside the synthetic run.
- Case-sensitive volumes, network mounts, and Windows reparse-point variants
  can differ from the local filesystem fixtures. The existing ancestry and
  symlink tests cover ordinary local cases.

## Remaining limitations

- The locked TypeScript SDK supplies independent endpoints for MCP 2025-11-25.
  Modern MCP tests use synthetic peers from this repository. The upstream
  HTTP server validates custom tool-parameter header mappings against its
  schema.
- Capacity limits constrain counts, frame sizes and lifetimes. Aggregate
  memory still depends on payload sizes and parallel sessions. Partial stdio
  input can wait until the session deadline. An upstream can continue work
  after cancellation, and task handles release their call slots.
- Path checks use the local filesystem at admission time. DNS decisions,
  redirects, upstream filesystem actions and process descendants remain
  outside the proxy's control.
- The heuristic and credential rules cover documented shapes and message
  types. The corpora informed detector development. Other methods, opaque
  payloads, stderr and out-of-band activity can carry sensitive content.
- HTTP relies on deployment controls for authentication and TLS. The audit
  chain relies on a trusted checkpoint, and approval and pin files rely on
  local file integrity. See the [threat model](threat-model.md).

## Local verification

The Windows suite passed 316 tests on both Node.js 22 and 24 with 92.25%
line coverage. The build, type check, lint and formatting checks, and ESM
package checks passed. The install examples used a local Git clone and an
offline npm cache. Linux and macOS remain for the GitHub Actions matrix.
