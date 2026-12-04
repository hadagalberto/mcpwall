import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { expect, test } from "vitest";
import { MCP_PREVIOUS_REVISION, MCP_REVISION } from "../src/jsonrpc.js";

// These are the current and previous releases listed at https://modelcontextprotocol.io/specification.
test("pins the documented MCP revisions", () => {
  expect(MCP_REVISION).toBe("2026-07-28");
  expect(MCP_PREVIOUS_REVISION).toBe("2025-11-25");
});

test.each(["README.md", "README.pt-BR.md"])(
  "runs every shell example in %s from the repository root",
  (filename) => {
    const root = fileURLToPath(new URL("../", import.meta.url));
    const source = readFileSync(
      new URL(`../${filename}`, import.meta.url),
      "utf8",
    );
    const examples = Array.from(
      source.matchAll(/^```sh\n([^\n]+)\n```$/gm),
      (match) => match[1]!,
    );
    expect(examples).toHaveLength(1);
    expect(source.match(/^```\w+/gm)).toHaveLength(examples.length);
    for (const example of examples) {
      const [program, ...args] = example.split(" ");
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
      expect(result.stdout).toBe("");
    }
  },
);
