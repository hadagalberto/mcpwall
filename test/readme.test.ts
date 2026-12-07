import { spawnSync } from "node:child_process";
import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { expect, test } from "vitest";
import { MCP_PREVIOUS_REVISION, MCP_REVISION } from "../src/jsonrpc.js";

const root = fileURLToPath(new URL("../", import.meta.url));
const readmes = ["README.md", "README.pt-BR.md"] as const;

function shellExamples(filename: string) {
  const source = readFileSync(path.join(root, filename), "utf8");
  const examples = Array.from(
    source.matchAll(/^```sh\n([\s\S]+?)\n^```$/gm),
    (match) => match[1]!,
  );
  expect(source.match(/^```\w+/gm)).toHaveLength(examples.length);
  return examples;
}

test("both READMEs install and build from a git clone", () => {
  const blocks = readmes.map((filename) => shellExamples(filename)[0]);
  const remote = "https://github.com/hadagalberto/mcpwall.git";
  // npm ci --ignore-scripts skips install hooks while retaining optional
  // platform packages: https://docs.npmjs.com/cli/v11/commands/npm-ci/#ignore-scripts
  const commands = [
    `git clone ${remote}`,
    "cd mcpwall",
    "npm ci --ignore-scripts",
    "npm run build",
  ];
  for (const block of blocks) expect(block?.split("\n")).toEqual(commands);

  mkdirSync(path.join(root, ".tmp"), { recursive: true });
  const scratch = mkdtempSync(path.join(root, ".tmp", "docs-clone-"));
  try {
    // Map only the documented Git URL to the current local checkout. Install
    // dependencies with the clone's lockfile and build in that fresh directory.
    const gitEnv = {
      ...process.env,
      GIT_CONFIG_COUNT: "1",
      GIT_CONFIG_KEY_0: `url.${pathToFileURL(path.resolve(root)).href}.insteadOf`,
      GIT_CONFIG_VALUE_0: remote,
      GIT_ALLOW_PROTOCOL: "file",
      GIT_CONFIG_GLOBAL: path.join(scratch, "empty.gitconfig"),
      GIT_CONFIG_NOSYSTEM: "1",
      GIT_TERMINAL_PROMPT: "0",
    };
    const execOptions = {
      encoding: "utf8",
      maxBuffer: 128 * 1024,
      windowsHide: true,
    } as const;
    const [git, ...clone] = blocks[0]!.split("\n")[0]!.split(" ");
    const cloned = spawnSync(git!, clone, {
      ...execOptions,
      cwd: scratch,
      env: gitEnv,
      timeout: 15000,
    });
    expect(cloned.error).toBeUndefined();
    expect(cloned.status, cloned.stderr).toBe(0);
    const [, directory] = commands[1]!.split(" ");
    const cwd = path.join(scratch, directory!);
    for (const line of blocks[0]!.split("\n").slice(2)) {
      const [, ...args] = line.split(" ");
      const npm = process.env.npm_execpath;
      const executable = npm
        ? process.execPath
        : process.platform === "win32"
          ? "cmd.exe"
          : "npm";
      const argv = npm
        ? [npm, ...args]
        : process.platform === "win32"
          ? ["/d", "/c", line]
          : args;
      const result = spawnSync(executable, argv, {
        ...execOptions,
        cwd,
        env: {
          ...process.env,
          npm_config_audit: "false",
          npm_config_fund: "false",
          // npm's offline mode forbids network fallback. CI's initial npm ci
          // supplies the exact lockfile artifacts before tests start.
          // https://docs.npmjs.com/cli/v11/using-npm/config#offline
          npm_config_offline: "true",
          npm_config_update_notifier: "false",
        },
        timeout: 45_000,
      });
      expect(result.error).toBeUndefined();
      expect(result.status, result.stderr).toBe(0);
      expect(result.stderr, line).toBe("");
    }
    const result = spawnSync(
      process.execPath,
      ["dist/cli.js", "check", "docs/example-policy.yaml"],
      { ...execOptions, cwd, timeout: 5000 },
    );
    expect(result.error).toBeUndefined();
    expect(result.status, result.stderr).toBe(0);
    expect(JSON.parse(result.stdout)).toMatchObject({ default: "deny" });
  } finally {
    rmSync(scratch, {
      recursive: true,
      force: true,
      maxRetries: 3,
      retryDelay: 20,
    });
  }
}, 110_000);

test("the documented benchmark command requires an explicit opt-in", () => {
  const [example, ...extra] = shellExamples("docs/benchmark.md");
  expect(extra).toEqual([]);
  expect(example).toBe("node --run bench:overhead");
  const result = spawnSync(process.execPath, example!.split(" ").slice(1), {
    cwd: root,
    encoding: "utf8",
    timeout: 5000,
    maxBuffer: 4096,
    windowsHide: true,
    env: { ...process.env, MCPWALL_BENCHMARK: "0" },
  });
  expect(result.error).toBeUndefined();
  expect(result.status, result.stderr).toBe(0);
  expect(result.stderr).toBe("");
  expect(result.stdout.trim()).toBe(
    "Set MCPWALL_BENCHMARK=1 to run the stdio benchmark.",
  );
});

// These are the current and previous releases listed at https://modelcontextprotocol.io/specification.
test("pins the documented MCP revisions", () => {
  expect(MCP_REVISION).toBe("2026-07-28");
  expect(MCP_PREVIOUS_REVISION).toBe("2025-11-25");
});

test.each([
  [
    { name: "read_file", arguments: { path: "docs/policy.md" } },
    { action: "allow", rule: 1 },
  ],
  [
    { name: "read_file", arguments: { path: "docs/../SPEC.md" } },
    { action: "deny", code: -32010 },
  ],
  [
    { name: "read_file", arguments: { path: "docs/.local-note" } },
    { action: "deny", code: -32010 },
  ],
  [
    { name: "fetch_docs", arguments: { url: "https://docs.example/sample" } },
    { action: "allow", rule: 2 },
  ],
  [
    { name: "fetch_docs", arguments: { url: "https://docs.example.invalid/" } },
    { action: "deny", code: -32010 },
  ],
  [
    { name: "fetch_docs", arguments: { url: "http://docs.example/" } },
    { action: "deny", code: -32010 },
  ],
  [
    { name: "write_file", arguments: { path: "docs/policy.md" } },
    { action: "deny", code: -32010 },
  ],
])("evaluates the documented read-only policy for %j", (call, expected) => {
  // The example selects a directory with a dotfile exclusion and one exact
  // HTTPS host. No network request or file write is involved in the decision.
  const result = spawnSync(
    process.execPath,
    [
      "dist/cli.js",
      "test",
      "docs/readonly-policy.yaml",
      "--call",
      JSON.stringify(call),
    ],
    {
      cwd: root,
      encoding: "utf8",
      timeout: 5000,
      maxBuffer: 32 * 1024,
      windowsHide: true,
    },
  );
  expect(result.error).toBeUndefined();
  expect(result.status, result.stderr).toBe(0);
  expect(JSON.parse(result.stdout)).toMatchObject(expected);
});

test.each([
  ["README.md", 2],
  ["README.pt-BR.md", 2],
  ["docs/policy.md", 5],
] as const)(
  "runs every shell example in %s from the repository root",
  (filename, count) => {
    const examples = shellExamples(filename);
    // Clone/build runs above. The live HTTP example runs in http.test.ts.
    const commands =
      filename === "docs/policy.md"
        ? examples
        : examples
            .slice(1)
            .filter(
              (example) => !example.startsWith("node dist/cli.js serve "),
            );
    expect(commands).toHaveLength(count);
    for (const example of commands) {
      const [program, ...args] = Array.from(
        example.matchAll(/'([^']*)'|[^\s']+/g),
        (match) => match[1] ?? match[0],
      );
      expect(program).toBe("node");
      const result = spawnSync(
        process.execPath,
        args.map((arg) => (arg === "node" ? process.execPath : arg)),
        {
          cwd: root,
          env: { ...process.env, MCPWALL_SESSION_TIMEOUT_MS: "4000" },
          // The independent SDK fixture handles the legacy initialize request.
          // https://modelcontextprotocol.io/specification/2025-11-25/basic/lifecycle
          input:
            args[1] === "wrap"
              ? JSON.stringify({
                  jsonrpc: "2.0",
                  id: 1,
                  method: "initialize",
                  params: {
                    protocolVersion: "2025-11-25",
                    capabilities: {},
                    clientInfo: { name: "readme-client", version: "1" },
                  },
                }) + "\n"
              : "",
          encoding: "utf8",
          timeout: 8000,
          maxBuffer: 80 * 1024,
          windowsHide: true,
        },
      );
      expect(result.error).toBeUndefined();
      expect(result.status).toBe(0);
      expect(result.stderr).toBe("");
      if (args[1] === "check") {
        expect(JSON.parse(result.stdout)).toMatchObject({
          default: "deny",
          rules: [
            { tool: "echo", action: "allow" },
            { tool: "review", action: "ask" },
          ],
        });
      } else if (args[1] === "test") {
        // The documented read-only policy allows public documentation at
        // its one configured host and denies the loopback URL in its example.
        if (args[2] === "docs/readonly-policy.yaml")
          expect(JSON.parse(result.stdout)).toMatchObject({
            action: "deny",
            code: -32010,
          });
        else
          expect(JSON.parse(result.stdout)).toEqual({
            action: "allow",
            rule: 1,
          });
      } else if (args[1] === "pins") {
        expect(JSON.parse(result.stdout)).toEqual([]);
      } else {
        expect(JSON.parse(result.stdout)).toMatchObject({
          jsonrpc: "2.0",
          id: 1,
          result: {
            protocolVersion: "2025-11-25",
            serverInfo: { name: "synthetic-sdk-server", version: "1.0.0" },
          },
        });
      }
    }
  },
);

test.each([
  ["docs/operations.md", 4],
  ["docs/clients.md", 4],
] as const)(
  "runs every shell example in %s in a synthetic configuration directory",
  (filename, count) => {
    mkdirSync(path.join(root, ".tmp"), { recursive: true });
    const cwd = mkdtempSync(path.join(root, ".tmp", "docs-m4-"));
    try {
      const fixture =
        JSON.stringify({
          mcpServers: {
            fixture: {
              command: process.execPath,
              args: [path.join(root, "test/fixtures/policy-peer.mjs")],
            },
          },
        }) + "\n";
      const config = path.join(cwd, "mcp.json");
      if (filename === "docs/clients.md") writeFileSync(config, fixture);
      const examples = shellExamples(filename);
      expect(examples).toHaveLength(count);
      for (const example of examples) {
        const [tool, ...argv] = example.split(" ");
        expect(tool).toBe("node");
        const args = argv.map((arg) =>
          arg === "node"
            ? process.execPath
            : /^(dist|docs|test)\//.test(arg)
              ? path.resolve(root, arg)
              : arg,
        );
        const result = spawnSync(process.execPath, args, {
          cwd,
          input: "",
          encoding: "utf8",
          timeout: 8000,
          maxBuffer: 128 * 1024,
          windowsHide: true,
          env: { ...process.env, MCPWALL_SESSION_TIMEOUT_MS: "4000" },
        });
        expect(result.error).toBeUndefined();
        expect(result.stderr).toBe("");
        expect(result.status).toBe(0);
        const output = JSON.parse(result.stdout);
        if (args[1] === "install" || args[1] === "uninstall") {
          expect(output).toMatchObject({
            changed: 1,
            dryRun: !args.includes("--apply"),
          });
          if (output.dryRun && args[1] === "install")
            expect(readdirSync(cwd)).toEqual(["mcp.json"]);
          if (!output.dryRun && args[1] === "install") {
            const { command, args: installedArgs } = JSON.parse(
              readFileSync(config, "utf8"),
            ).mcpServers.fixture;
            expect(command).toBe(process.execPath);
            expect(installedArgs.slice(0, 5)).toEqual([
              path.join(root, "dist", "cli.js"),
              "wrap",
              "--policy",
              path.join(root, "docs", "example-policy.yaml"),
              "--",
            ]);
            const launched = spawnSync(command, installedArgs, {
              cwd,
              encoding: "utf8",
              input: "",
              timeout: 8000,
              maxBuffer: 128 * 1024,
              windowsHide: true,
              env: { ...process.env, MCPWALL_SESSION_TIMEOUT_MS: "4000" },
            });
            expect(launched.error).toBeUndefined();
            expect(launched.status).toBe(0);
            expect(JSON.parse(launched.stdout)).toMatchObject({
              method: "fixture/seen",
              params: { calls: [] },
            });
          }
        } else if (args[1] === "wrap") {
          expect(output).toMatchObject({
            method: "fixture/seen",
            params: { calls: [] },
          });
        } else if (args[2] === "tail") {
          expect(output).toMatchObject({ sequence: 1, method: "fixture/seen" });
        } else {
          expect(output).toMatchObject({ records: 1 });
        }
      }
      if (filename === "docs/clients.md")
        expect(readFileSync(config, "utf8")).toBe(fixture);
    } finally {
      rmSync(cwd, {
        recursive: true,
        force: true,
        maxRetries: 3,
        retryDelay: 20,
      });
    }
  },
);
