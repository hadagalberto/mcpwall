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
import { fileURLToPath } from "node:url";
import { expect, test } from "vitest";
import { MCP_PREVIOUS_REVISION, MCP_REVISION } from "../src/jsonrpc.js";

// These are the current and previous releases listed at https://modelcontextprotocol.io/specification.
test("pins the documented MCP revisions", () => {
  expect(MCP_REVISION).toBe("2026-07-28");
  expect(MCP_PREVIOUS_REVISION).toBe("2025-11-25");
});

test.each([
  ["README.md", 2],
  ["README.pt-BR.md", 2],
  ["docs/policy.md", 4],
] as const)(
  "runs every shell example in %s from the repository root",
  (filename, count) => {
    const root = fileURLToPath(new URL("../", import.meta.url));
    const source = readFileSync(
      new URL(`../${filename}`, import.meta.url),
      "utf8",
    );
    const examples = Array.from(
      source.matchAll(/^```sh\n([^\n]+)\n```$/gm),
      (match) => match[1]!,
    );
    const commands = examples.filter(
      (example) => !example.startsWith("node dist/cli.js serve "),
    );
    expect(commands).toHaveLength(count);
    expect(source.match(/^```\w+/gm)).toHaveLength(examples.length);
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
          input: "",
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
        expect(JSON.parse(result.stdout)).toEqual({ action: "allow", rule: 1 });
      } else if (args[1] === "pins") {
        expect(JSON.parse(result.stdout)).toEqual([]);
      } else {
        expect(result.stdout).toBe("");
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
    const root = fileURLToPath(new URL("../", import.meta.url));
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
      const source = readFileSync(path.join(root, filename), "utf8");
      const examples = Array.from(
        source.matchAll(/^```sh\n([^\n]+)\n```$/gm),
        (match) => match[1]!,
      );
      expect(examples).toHaveLength(count);
      expect(source.match(/^```\w+/gm)).toHaveLength(examples.length);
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
