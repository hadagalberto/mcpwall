# Contributing

Use Git and Node.js 22 or 24. Follow the [install instructions](README.md#install-from-git)
to create a checkout and install dependencies. Read [AGENTS.md](AGENTS.md)
and [SPEC.md](SPEC.md) before making a change. Update the spec and explain the
reason when changing an intentional design decision.

Write a failing test first. Derive its expected result from an official spec,
an independent implementation, or reasoning stated in a comment. Use synthetic
data. Construct token-shaped fixtures at runtime from fragments to keep
complete credentials out of the repository. Add adversarial cases for security
claims and document known limits. Keep documentation commands covered by
integration tests. Give subprocesses deadlines and bounded output, and keep
wall-clock performance measurements opt-in.

Run `npm run lint`, `npm run typecheck`, `npm run test:coverage`, and
`npm run check:package`. The coverage command builds the CLI and enforces the
90% line threshold. The package command inspects the tarball contents and runs
publint and Are the Types Wrong. CI runs those checks on Linux, Windows and
macOS with Node.js 22 and 24. Use LF line endings and portable paths and
process arguments.

Include the test results and any remaining limitations in the pull request.
For performance changes, see the [benchmark instructions](docs/benchmark.md).
Package checks run locally without publishing artifacts.
