# Policy

A `wrap --policy` process loads one YAML policy for its upstream server before
launching it. The [published JSON Schema](../schema/policy.schema.json)
describes the file structure. Files must be UTF-8, at most 256 KiB, and contain
one document with string mapping keys. The loader reports errors with one-based
line and column numbers. Duplicate keys, aliases and unresolved YAML tags are
rejected.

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
  Denied globs are case-insensitive on Windows and macOS. If the canonical
  spelling differs from the root in case, the filesystem must confirm the
  directory identity before the path is considered inside the root.
- Each `arguments.urls` entry has a `pointer`, `schemes` and `hosts`. Schemes
  are drawn from `http`, `https`, `ws`, `wss` and `ftp`. Host entries are exact
  DNS names (ASCII or punycode), IPv4 addresses or bracketed IPv6 addresses.
  Matching compares the parsed URL's canonical host and scheme. Credentials
  and backslashes are rejected. The match allows any port and URL path.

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

| JSON-RPC code | Meaning                                   |
| ------------- | ----------------------------------------- |
| `-32010`      | Policy denied the call                    |
| `-32011`      | Human approval is required                |
| `-32012`      | Tool rate limit exceeded                  |
| `-32013`      | Concurrent call limit exceeded            |
| `-32602`      | Invalid or ambiguous tool call parameters |
| `-32603`      | Invalid upstream tool list                |

The approval-required error implements the `ask` decision in this milestone.
Interactive approvals and approval persistence are future work.

## Known limitations

- Policy covers standard client-to-server `tools/list` and `tools/call`.
  Other MCP methods, extensions, and upstream data can disclose tool names or
  expose similar operations. Results and diagnostics remain unfiltered.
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
  a slot even if upstream work continues. A new session starts with fresh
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
