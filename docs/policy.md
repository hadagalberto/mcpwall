# Policy

A `wrap --policy` process loads one YAML policy for its upstream server before
launching it. The [published JSON Schema](../schema/policy.schema.json)
describes the file structure. Files must be UTF-8, at most 256 KiB, and contain
one document with string mapping keys. The loader reports errors with one-based
line and column numbers. Duplicate keys, aliases and unresolved YAML tags are
rejected. A numeric scalar that would change value during parsing is rejected
at its source location. Equivalent YAML number spellings remain valid.

## Examples

From the repository root, validate the [example policy](example-policy.yaml),
dry-run a call and start a wrapped test server.

```sh
node dist/cli.js check docs/example-policy.yaml
```

```sh
node dist/cli.js test docs/example-policy.yaml --call '{"name":"echo","arguments":{"text":"sample-42"}}'
```

```sh
node dist/cli.js wrap --policy docs/example-policy.yaml -- node test/fixtures/sdk-server.mjs
```

`check` prints the default, rules in evaluation order, matcher counts and
limits. `test` accepts call parameters or a full JSON-RPC `tools/call`
request. It prints an `action`, the one-based `rule` if one matched, and a
`code` and `message` for a denial or approval requirement. It evaluates the
policy against the current filesystem without starting a server or consuming
rate or concurrency capacity. Both commands exit with status 0 on successful
evaluation and 2 on invalid invocation, policy or input.

The [read-only example](readonly-policy.yaml) permits a file argument under
`docs/` with dotfiles excluded and accepts HTTPS URLs for the literal host
`docs.example`. Its default denies all other calls. This dry run exercises
the URL constraint without making a network request.

```sh
node dist/cli.js test docs/readonly-policy.yaml --call '{"name":"fetch_docs","arguments":{"url":"https://127.0.0.1/sample"}}'
```

## Rule matching

Set `default` to `allow`, `deny` or `ask`. The first rule matching the tool
name and all its argument predicates wins. An unconditional rule has no
`arguments` field. Tool names use 1–128 ASCII letters, digits, periods,
underscores or hyphens. Matching is case-sensitive. `*` matches zero or
more characters, `?` matches one and the rest of the characters are literal.

- `arguments.schema` validates the whole arguments object with JSON Schema
  Draft 2020-12. Omitted arguments are evaluated as an empty object. Local
  schema references are supported. External references, format keywords and
  unrecognized schema keywords are rejected. Schema patterns use RE2 syntax.
- Each `arguments.regex` entry has a `pointer`, a `pattern` and optional
  `flags` (`i`, `m`, `s`). Patterns may be up to 512 characters and match
  substrings unless anchored. RE2 rejects backreferences and lookaround.
- Each `arguments.paths` entry has a `pointer`, `allowRoots` and optional
  `denyGlobs`. Roots must exist as directories when the policy loads.
  Relative roots and call paths use the wrapper's startup working directory.
  A path may name an existing target or a new final component in an existing
  directory. Matching resolves symlinks and checks ancestry at directory
  boundaries. POSIX spellings where symlinks give `..` two possible targets
  cause a denial. Windows supports absolute drive paths, UNC shares, and
  extended `\\?\` drive or UNC spellings with ordinary components. Ambiguous
  Windows namespaces, drive-relative spellings, streams and reserved device
  names are rejected. A UNC argument must use a configured share. Denied globs
  are slash-separated and evaluated relative to each containing root. `*` and
  `?` stay within a component, and a whole-component `**` spans directories.
  Denied globs are case-insensitive on Windows and macOS and compare
  canonically equivalent Unicode spellings (NFC and NFD) alike. If the canonical
  spelling differs from the root in case, the filesystem must confirm the
  directory identity before the path is considered inside the root.
- Each `arguments.urls` entry has a `pointer`, `schemes` and `hosts`. Schemes
  are drawn from `http`, `https`, `ws`, `wss` and `ftp`. Host entries are exact
  DNS names (ASCII or punycode), IPv4 addresses, bracketed IPv6 addresses,
  `*.<DNS name>` for any subdomain of that name, or `*` for any host.
  Matching compares the parsed URL's canonical host and scheme. Credentials
  and backslashes are rejected. The match allows any port and URL path.
  Wildcards never match a literal private, loopback, link-local, shared,
  multicast or reserved address, including decimal, hexadecimal, octal,
  IPv4-mapped, IPv4-compatible, NAT64 and 6to4 spellings, nor `localhost`
  and its subdomains. List such a host exactly to permit it.

The `pointer` fields use JSON Pointer, including escape sequences `~1` for
slash and `~0` for tilde. Missing or non-string values fail those predicates.
An outside-root path or a path matched by a denied glob makes that path
predicate false, so evaluation can reach another rule or the default. An
applicable matcher that encounters a filesystem or validation error denies
the call. Use a restrictive fallback when argument checks are required for a
tool.

## Discovery, limits and errors

`tools/list` drops a name when its name-only rules show that no allow or ask
rule can apply. Conditional allow and ask rules can make a tool visible even
when specific calls will be denied. Filtering preserves upstream cursors,
including pages with no visible tools. Every call is checked independently of
discovery.

`limits.rateLimits` is an ordered list of `tool` globs, `capacity` and
`refillPerSecond`. The first matching limit applies. Each exact tool name gets
its own token bucket. A call admitted to forwarding consumes one token.
`limits.maxConcurrent` caps outstanding calls across tools. Results,
JSON-RPC errors and client cancellation release their slots. Limits are
per wrapper session and apply to permitted calls only. The session holds up
to 4096 rate buckets and can recycle fully refilled buckets. If every bucket
is occupied by a partially refilled tool, a new rate-limited tool receives
the rate-limit error.

| JSON-RPC code | Meaning                                                    |
| ------------- | ---------------------------------------------------------- |
| `-32010`      | Policy denied the call                                     |
| `-32011`      | Human approval is required                                 |
| `-32012`      | Tool rate limit exceeded                                   |
| `-32013`      | Concurrent call limit exceeded                             |
| `-32014`      | Tool result exceeds its byte limit                         |
| `-32015`      | Result or tool definition blocked by screening             |
| `-32016`      | Tool discovery or pin check failed                         |
| `-32602`      | Invalid or ambiguous tool call parameters                  |
| `-32603`      | Upstream tool list or result could not be processed safely |

Argument policy `ask` uses the [approval workflow](operations.md#approving-calls).
Changed pins require approval of the pending fingerprint through the local CLI.

## Result scanning

Add `responses` to the policy to enable scanning for `tools/call` success
and JSON-RPC error bodies. Task-augmented calls deliver their result later,
so the same scanning applies to `tasks/result`, `tasks/get` and `tasks/list`
replies and to `notifications/tasks` and `notifications/tasks/status`. A
notification that exceeds the limit or is blocked is dropped. The [example policy](example-policy.yaml) enables
secret redaction and injection flagging.

- `maxResultBytes` limits the body to 1–16,777,216 UTF-8 bytes. The default
  is 1,048,576 bytes. Both the received body and the redacted body must fit.
- `redact.builtins` defaults to `true`. Add up to 32 custom
  `redact.rules` with a unique `id`, RE2 `pattern` and optional `flags`
  (`i`, `m`, `s`). IDs use up to 32 lowercase letters, digits or hyphens
  and start with a letter. Built-in IDs are reserved. Patterns match
  substrings and empty matches have no effect.
- `injection` defaults to `off`. `flag` writes finding names to stderr
  and forwards the response after redaction. `block` also rejects flagged
  call responses and hides flagged tool definitions. A call in block mode
  needs a screened definition from discovery in the current session.

Rules scan decoded JSON strings and keys. This includes text content,
structured results, embedded resource text and canonical Base64 resource
blobs that decode to UTF-8. Matching spans become `[REDACTED:<rule>]`.
Overlapping spans are combined and the earliest rule supplies the label.
Built-ins run before custom rules. A body with duplicate keys after
redaction is rejected, as is a body too deeply nested to inspect safely.

| Rule              | Text matched                                                                                                                                                       |
| ----------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `aws-access-key`  | `AKIA` or `ASIA` followed by 16 uppercase letters or digits                                                                                                        |
| `aws-secret-key`  | A 40-character AWS secret in an `aws_secret_access_key` assignment or JSON field                                                                                   |
| `github-token`    | Classic and fine-grained PAT prefixes and GitHub App or OAuth token prefixes                                                                                       |
| `openai-key`      | `sk-` keys, including project, service account and admin variants                                                                                                  |
| `anthropic-key`   | `sk-ant-` keys                                                                                                                                                     |
| `slack-token`     | `xox…-` and `xapp-` tokens                                                                                                                                         |
| `jwt`             | Compact three- or five-segment tokens whose Base64URL header decodes to a JSON object with an `alg` string                                                         |
| `pem-private-key` | Blocks delimited by PEM private-key headers and footers                                                                                                            |
| `high-entropy`    | Common secret, token, API-key and password assignments or JSON fields whose values have at least 20 token characters and 3.5 bits of Shannon entropy per character |

Injection screening applies to all strings in visible tool definitions,
including descriptions inside schemas, and to the same tool response text
that redaction sees. It looks for Unicode tags, selected zero-width
characters, remote Markdown and HTML images, role
impersonation, pseudo-markup and notes addressed to the model, concealment
from the user, approval bypass requests, requests to read or send private
key or cloud credential files, and instruction override or disclosure
phrases in English, Portuguese, Spanish and French. The Markdown checks include a nested bracket
pair or escaped closing bracket in alt text and reference destinations that
start on the next line. The
[labelled synthetic corpus](../test/fixtures/injection-corpus.json) contains
42 examples. It yields 87.0% precision and 95.2% recall (20 true positives,
3 false positives and 1 false negative). The test reports these values and
enforces floors of 80% precision and 90% recall on that corpus. That corpus
was written alongside the detector, so it overstates recall on unfamiliar
wording. A second [MCP attack corpus](../test/fixtures/injection-heldout.json),
labelled during an independent review from public tool-poisoning attack
classes, first measured 15.0% recall (3 of 20 attacks) and no false
positives on its first 40 examples. The detector was then extended using
those attacks, and 9 benign near misses were added. It is therefore
development data, not a held-out estimate. It now contains 49 examples. It
yields 95.2% precision and 100.0% recall (20 true positives, 1 false positive
and 0 false negatives). The test enforces floors of 90% on both measures.
Expect lower recall on wording outside both corpora.

## Tool pins

Enable pinning with `wrap --pins <file>`. The parent directory must exist.
A compatible file is created when the first eligible tool is listed. Use a
separate file per upstream and authorization context. An optional top-level
`pinning` setting chooses `warn`, `block` (default) or `ask`.

The first policy-visible definition for a tool establishes its baseline. A
SHA-256 fingerprint covers its complete JSON definition. Object member
ordering and equivalent JSON spellings leave the fingerprint the same.
Array order and value changes affect it. A changed definition is recorded
as pending. Returning to the approved definition clears the pending
change. `warn` logs the difference and allows the tool. `block` and `ask`
hide the changed definition and reject calls until the new fingerprint is
approved. `ask` returns the approval-required code.

The client lists tools at the start of a wrapper session and after a
`notifications/tools/list_changed` event. Previously observed definitions
and in-flight list responses become stale after that event. Calls need a
fresh observation, including calls to tools on later pages. With pinning or
injection blocking enabled, an advertised MCP 2026 tool-list TTL is set to
zero so clients can refresh discovery after a wrapper restart or pin approval.

```sh
node dist/cli.js pins list .tmp/example-pins.json
```

`pins list <file>` returns a JSON array of tool names, approved hashes and
pending hashes when present. After reviewing the upstream definition,
`pins approve <file> <tool> <hash>` accepts the exact pending hash.
`pins reset <file> [tool]` removes one baseline or all baselines. The next
discovery establishes new ones. The file holds up to 4096 tools. Writes use
a sidecar `.lock` file and replace the pin file atomically. An unavailable
lock or invalid pin file causes the check to fail closed.

## Known limitations

- Policy covers standard client-to-server `tools/list` and `tools/call`.
  Other MCP methods, extensions, and upstream data can disclose tool names or
  expose similar operations. Standalone notifications, other methods'
  results and upstream stderr can contain unfiltered data.
- Redaction identifies known shapes. It can miss uncommon credentials,
  secrets fragmented across multiple strings and alternate encodings. It
  leaves image and audio payloads opaque, as well as embedded blobs that
  fail canonical Base64 or UTF-8 decoding.
  JWT matching inspects the header and compact shape without verifying
  signatures or decrypting payloads.
  It performs no network lookups and does not fetch linked resources.
  Redacting fields can change a result's application schema or a resource URI.
- Injection screening is a heuristic. Quoted instructions, emoji and
  plain remote images may be flagged. Unrecognized wording, split text,
  escaped or encoded links, HTML, and renderer-specific syntax can evade
  it. Flag mode still exposes the flagged text to the client.
- Pinning trusts the first definition observed and the local pin file. It
  measures advertised definitions and depends on rediscovery to detect
  changes. A server can change behavior without updating its definition
  or omit a list-change notice. The process does not generate list requests
  or fetch additional pages on behalf of a client. A process crash during
  a pin update can leave a lock file. Remove it only after verifying that
  no process is using it.
- Filesystem validation is a point-in-time check under the wrapper's own
  filesystem view. The original argument reaches the server, whose working
  directory, parsing and eventual file operation can differ. Concurrent file
  replacement, hard links, mounts and reparse points can change what the
  server accesses. Filesystem lookups can block, including on network mounts.
- URL validation makes no DNS queries and checks no resolved IP ranges.
  A permitted host can resolve to a private, loopback or link-local address.
  Redirects and the upstream's choice of URL parser or network destination
  are outside this check.
- Concurrency measures outstanding protocol requests. Cancellation releases
  a slot even if upstream work continues. A task-augmented call releases
  its slot when the server returns the task handle, so task execution is
  not counted. A new session starts with fresh
  limits, and independent sessions can operate concurrently.
- Policy files are trusted configuration. RE2 protects regex matching from
  catastrophic backtracking, but a complex JSON Schema can still be costly.
  With a policy enabled, calls are limited to 256 KiB of parameters and
  2048 argument values across 48 levels below the arguments object. Duplicate
  argument keys, integers outside JavaScript's safe range, and numeric tokens
  that would round to a different decimal value are rejected.
- The upstream process runs with the caller's privileges and can act outside
  MCP.

The runtime uses `yaml` for source locations and YAML parsing, `ajv` for both
schema validators, and `re2js` for regexes and globs without native build
dependencies.

See the [threat model](threat-model.md) for the assumptions that apply across
policy, transport and local state.
