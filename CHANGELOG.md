# Changelog

## Unreleased

- Bound stdio request correlation, reject lossy YAML numbers, and release HTTP
  sessions on audit write failures. Legacy SSE replay preserves UTF-8 cursors
  and retry fields, and modern subscription cancellation frees the stream.
- Reject Windows batch shims specified by an extensionless path. Verify the
  source-install examples without registry access during tests.
- Security review fixes (docs/REVIEW-2026-12.md): task results from
  `tasks/result`, `tasks/get` and task notifications are now scanned; URL
  wildcards `*` and `*.<name>` never match literal private hosts; denied
  path globs match NFC and NFD spellings alike; the injection heuristic
  covers common MCP tool-poisoning phrasing; Windows installs refuse to
  wrap commands that resolve to `.cmd` or `.bat` files.
- Added SDK pipeline tests across stdio and Streamable HTTP, generated
  framing and JSON-RPC tests, and executable install-from-Git examples.
- Added the threat model, a read-only policy example, and an opt-in stdio
  overhead benchmark with measured results.

## 0.1.0 development

- Added the stdio wrapper and Streamable HTTP endpoint for MCP 2025-11-25 and
  2026-07-28, with request correlation, cancellation and legacy SSE replay.
- Added YAML policy validation, discovery filtering, argument rules and
  per-session tool limits.
- Added result size limits, secret redaction, injection screening and tool
  pinning.
- Added human approvals, verifiable rotating audit logs, and reversible
  configuration changes for Claude Code, Claude Desktop, Cursor, VS Code
  and Codex.
