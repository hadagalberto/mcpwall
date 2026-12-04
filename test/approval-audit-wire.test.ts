import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import path from "node:path";
import { PassThrough, Writable } from "node:stream";
import { fileURLToPath } from "node:url";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import type { Transport } from "@modelcontextprotocol/sdk/shared/transport.js";
import {
  ElicitRequestSchema,
  type JSONRPCMessage,
} from "@modelcontextprotocol/sdk/types.js";
import { afterEach, beforeEach, expect, test } from "vitest";
import { AuditLog, readAudit } from "../src/audit.js";
import { ApprovalSession } from "../src/approval.js";
import { runCli } from "../src/cli-main.js";
import { readFrames } from "../src/framing.js";
import { write } from "../src/proxy.js";

const sdk = fileURLToPath(
  new URL("./fixtures/sdk-server.mjs", import.meta.url),
);
const helper = fileURLToPath(
  new URL("./fixtures/approve.mjs", import.meta.url),
);
let dir: string;
let policy: string;
beforeEach(() => {
  mkdirSync(".tmp", { recursive: true });
  dir = mkdtempSync(path.resolve(".tmp", "approval-wire-"));
  policy = path.join(dir, "policy.yaml");
  writeFileSync(
    policy,
    "default: deny\nrules:\n  - { tool: echo, action: ask }\n",
  );
});
afterEach(() =>
  rmSync(dir, { recursive: true, force: true, maxRetries: 3, retryDelay: 20 }),
);

function approver(mode: string) {
  return [
    "--approve-cmd",
    process.execPath,
    "--approve-arg",
    helper,
    "--approve-arg",
    mode,
    "--approve-arg",
    "literal & argument",
  ];
}

async function withClient(
  options: string[],
  fn: (client: Client) => Promise<void>,
  handle?: () =>
    { action: "accept"; content: { scope: string } } | { action: "decline" },
  timeout = "3000",
) {
  const client = new Client(
    { name: "fixture", version: "1" },
    handle ? { capabilities: { elicitation: { form: {} } } } : {},
  );
  if (handle)
    client.setRequestHandler(ElicitRequestSchema, ({ params }) => {
      // The SDK validates the legacy form request and response on the wire.
      // https://modelcontextprotocol.io/specification/2025-11-25/client/elicitation
      expect(params.mode).toBe("form");
      expect(params.message).toContain("echo");
      return handle();
    });
  const stdin = new PassThrough();
  const stdout = new PassThrough();
  const stderr = new Writable({
    write(_chunk, _encoding, done) {
      done();
    },
  });
  let running: Promise<unknown>;
  let reading: Promise<void>;
  const transport: Transport = {
    async start() {
      running = runCli(
        ["wrap", "--policy", policy, ...options, "--", process.execPath, sdk],
        {
          MCPWALL_SESSION_TIMEOUT_MS: "12000",
          MCPWALL_APPROVAL_TIMEOUT_MS: timeout,
        },
        { stdin, stdout, stderr },
      ).finally(() => stdout.end());
      reading = (async () => {
        for await (const frame of readFrames(
          stdout as AsyncIterable<Buffer>,
          128 * 1024,
        ))
          transport.onmessage?.(frame.message as JSONRPCMessage);
      })();
    },
    async send(message) {
      await write(stdin, JSON.stringify(message) + "\n");
    },
    async close() {
      stdin.end();
      await Promise.all([running, reading]);
      transport.onclose?.();
    },
  };
  try {
    await client.connect(transport, { timeout: 6000 });
    await fn(client);
  } finally {
    await client.close();
  }
}

function echo(client: Client, text = "synthetic") {
  return client.callTool({ name: "echo", arguments: { text } }, undefined, {
    timeout: 6000,
  });
}

test("the helper receives raw numeric arguments without normalizing negative zero", async () => {
  const approval = new ApprovalSession({
    scope: "fixture",
    command: process.execPath,
    args: [helper, "negative-zero"],
    timeoutMs: 4000,
  });
  const signal = new AbortController().signal;
  await expect(approval.command("echo", '{"text":-0}', signal)).resolves.toBe(
    "once",
  );
  await expect(
    approval.command("echo", '{"text":0}', signal),
  ).resolves.toBeUndefined();
});

test("a complete call on a finite stdin stream receives the helper's decision and the upstream result", () => {
  const cli = fileURLToPath(new URL("../dist/cli.js", import.meta.url));
  const peer = fileURLToPath(
    new URL("./fixtures/policy-peer.mjs", import.meta.url),
  );
  const input =
    JSON.stringify({
      jsonrpc: "2.0",
      id: 42,
      method: "tools/call",
      params: { name: "echo", arguments: { text: "synthetic" } },
    }) + "\n";
  const result = spawnSync(
    process.execPath,
    [
      cli,
      "wrap",
      "--policy",
      policy,
      ...approver("once"),
      "--",
      process.execPath,
      peer,
    ],
    {
      input,
      encoding: "utf8",
      timeout: 8000,
      maxBuffer: 128 * 1024,
      windowsHide: true,
      env: {
        ...process.env,
        MCPWALL_SESSION_TIMEOUT_MS: "6000",
        MCPWALL_APPROVAL_TIMEOUT_MS: "4000",
      },
    },
  );
  expect(result.error).toBeUndefined();
  expect(result.status).toBe(0);
  expect(
    result.stdout
      .trimEnd()
      .split("\n")
      .map((line) => JSON.parse(line)),
  ).toEqual([
    {
      jsonrpc: "2.0",
      id: 42,
      result: { received: { name: "echo", arguments: { text: "synthetic" } } },
    },
    { jsonrpc: "2.0", method: "fixture/seen", params: { calls: ["echo"] } },
  ]);
});

test.each(["once", "session", "always"])(
  "the literal helper validates stdin and approves with %s scope",
  async (mode) => {
    const filename = path.join(dir, "approvals.json");
    const through = async (client: Client) => {
      await expect(echo(client)).resolves.toEqual({
        content: [{ type: "text", text: "synthetic" }],
      });
      await expect(echo(client, "changed")).rejects.toMatchObject({
        code: -32011,
      });
    };
    await withClient([...approver(mode), "--approvals", filename], through);
    if (mode === "always")
      await withClient(["--approvals", filename], async (client) => {
        await expect(echo(client)).resolves.toEqual({
          content: [{ type: "text", text: "synthetic" }],
        });
      });
  },
);

test.each(["deny", "timeout", "stdout-overflow", "stderr-overflow", "missing"])(
  "helper failure %s denies the call and leaves the client connected",
  async (mode) => {
    await withClient(
      mode === "missing"
        ? ["--approve-cmd", path.join(dir, "missing.exe")]
        : approver(mode),
      async (client) => {
        await expect(echo(client)).rejects.toMatchObject({ code: -32011 });
        await expect(client.ping({ timeout: 6000 })).resolves.toEqual({});
      },
      undefined,
      mode === "timeout" ? "150" : "4000",
    );
  },
);

test("legacy form preference prevents the fallback helper from overriding a decline", async () => {
  await withClient(
    approver("once"),
    async (client) => {
      await expect(echo(client)).rejects.toMatchObject({ code: -32011 });
    },
    () => ({ action: "decline" }),
  );
});

test("legacy SDK approval is reused within a session and stops at argument mismatch", async () => {
  let prompts = 0;
  await withClient(
    [],
    async (client) => {
      for (let i = 0; i < 2; i++)
        await expect(echo(client)).resolves.toEqual({
          content: [{ type: "text", text: "synthetic" }],
        });
      await expect(echo(client, "changed")).rejects.toMatchObject({
        code: -32011,
      });
    },
    () =>
      prompts++ === 0
        ? { action: "accept", content: { scope: "session" } }
        : { action: "decline" },
  );
  expect(prompts).toBe(2);
});

test("audit built-ins and custom redaction apply to requests and results independently of the wire", async () => {
  const filename = path.join(dir, "audit.jsonl");
  writeFileSync(
    policy,
    [
      "default: allow",
      "responses:",
      "  redact:",
      "    builtins: false",
      "    rules: [{id: fixture, pattern: 'fixture-[0-9]+'}, {id: partial, pattern: 'ghp_'}]",
    ].join("\n"),
  );
  const secret = "ghp_" + "X".repeat(36);
  const input = secret + " fixture-123";
  await withClient(["--audit", filename], async (client) => {
    // Custom policy redaction happens on the wire. Audit still applies built-ins.
    await expect(echo(client, input)).resolves.toEqual({
      content: [
        {
          type: "text",
          text: "[REDACTED:partial]" + "X".repeat(36) + " [REDACTED:fixture]",
        },
      ],
    });
    await expect(
      client.callTool({
        name: "echo",
        arguments: {
          text: "ordinary",
          password: "tiny",
          nested: { authorization: "opaque" },
        },
      }),
    ).resolves.toMatchObject({ content: [{ text: "ordinary" }] });
  });
  const log = readFileSync(filename, "utf8");
  for (const raw of [secret, "X".repeat(36), "fixture-123", "tiny", "opaque"])
    expect(log).not.toContain(raw);
  const body = log
    .trimEnd()
    .split("\n")
    .map((line) => JSON.parse(line));
  expect(body).toEqual(
    expect.arrayContaining([
      expect.objectContaining({
        method: "tools/call",
        direction: "client-to-server",
        tool: "echo",
        decision: "allow",
        rule: null,
        arguments: { text: "[REDACTED:github-token] [REDACTED:fixture]" },
      }),
      expect.objectContaining({
        method: "tools/call",
        direction: "server-to-client",
        tool: "echo",
        decision: "redact",
        result: {
          content: [
            {
              type: "text",
              text: "[REDACTED:github-token] [REDACTED:fixture]",
            },
          ],
        },
      }),
    ]),
  );
  expect(
    body.find(
      (row) =>
        row.method === "tools/call" && row.direction === "server-to-client",
    ).latency_ms,
  ).toBeGreaterThanOrEqual(0);
});

test("audit reopening verifies history and a simultaneous writer cannot change it", () => {
  const filename = path.join(dir, "audit.jsonl");
  const event = {
    direction: "client-to-server",
    method: "ping",
    tool: null,
    decision: "forward",
    rule: null,
    latency_ms: null,
  } as const;
  const audit = new AuditLog(filename);
  try {
    audit.append(event);
    expect(() => new AuditLog(filename)).toThrow();
  } finally {
    audit.close();
  }
  const resumed = new AuditLog(filename);
  try {
    resumed.append(event);
  } finally {
    resumed.close();
  }
  const [first, second] = readFileSync(filename, "utf8")
    .trimEnd()
    .split("\n")
    .map((line) => JSON.parse(line));
  // RFC 8785 §3.2.3 gives this UTF-16 ordering. Construct the canonical input
  // independently and hash it using the standard library.
  const oracle = (sequence: number, prev: string, timestamp: string) =>
    createHash("sha256")
      .update(
        '{"decision":"forward","direction":"client-to-server","latency_ms":null,"method":"ping","prev_hash":"' +
          prev +
          '","rule":null,"sequence":' +
          sequence +
          ',"timestamp":"' +
          timestamp +
          '","tool":null}',
      )
      .digest("hex");
  const root = oracle(1, "0".repeat(64), first.timestamp);
  const tip = oracle(2, root, second.timestamp);
  expect(first.hash).toBe(root);
  expect(second.prev_hash).toBe(root);
  expect(readAudit(filename)).toMatchObject({ records: 2, hash: tip });
  writeFileSync(
    filename,
    readFileSync(filename, "utf8").replace(
      '"method":"ping"',
      '"method":"pong"',
    ),
  );
  expect(() => new AuditLog(filename)).toThrow(/record 1/i);
  expect(readdirSync(dir)).not.toContain("audit.jsonl.lock");
});
