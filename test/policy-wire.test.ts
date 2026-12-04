import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import path from "node:path";
import { PassThrough, Writable } from "node:stream";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, expect, test } from "vitest";
import { runCli } from "../src/cli-main.js";
import { parseMessage } from "../src/jsonrpc.js";
import { compilePolicy } from "../src/policy-load.js";
import { toolCall } from "../src/policy-wire.js";
import { Router } from "../src/router.js";

const cli = fileURLToPath(new URL("../dist/cli.js", import.meta.url));
const peer = fileURLToPath(
  new URL("./fixtures/policy-peer.mjs", import.meta.url),
);
let temp: string;
let filename: string;
beforeAll(() => {
  mkdirSync(".tmp", { recursive: true });
  temp = mkdtempSync(path.resolve(".tmp", "policy-wire-"));
  filename = path.join(temp, "synthetic policy.yaml");
  writeFileSync(
    filename,
    [
      "default: deny",
      "rules:",
      "  - tool: 'echo'",
      "    action: allow",
      "    arguments:",
      "      schema:",
      "        required: [text]",
      "        properties:",
      "          text: { const: safe }",
      "  - tool: approve",
      "    action: ask",
      "limits:",
      "  rateLimits: [{ tool: echo, capacity: 1, refillPerSecond: 0.001 }]",
      "",
    ].join("\n"),
  );
});
afterAll(() => rmSync(temp, { recursive: true, force: true }));

const rpc = (body: object) => JSON.stringify({ jsonrpc: "2.0", ...body });
const call = (id: string | number, name: string, args?: object) =>
  rpc({
    id,
    method: "tools/call",
    params: { name, ...(args && { arguments: args }) },
  });

function run(argv: string[], input = "") {
  const result = spawnSync(process.execPath, [cli, ...argv], {
    input,
    encoding: "utf8",
    timeout: 10_000,
    maxBuffer: 80 * 1024,
    env: { ...process.env, MCPWALL_SESSION_TIMEOUT_MS: "6000" },
    windowsHide: true,
  });
  expect(result.error).toBeUndefined();
  return result;
}

test("enforces policy before forwarding and preserves pagination through the executable", () => {
  // MCP's nextCursor belongs to the upstream page even when the filtered page
  // is empty. https://modelcontextprotocol.io/specification/2025-11-25/server/tools
  // JSON-RPC §§4.1 and 5 require silent notifications and correlated error IDs.
  // https://www.jsonrpc.org/specification
  const result = run(
    ["wrap", "--policy", filename, "--", process.execPath, peer],
    [
      rpc({ id: 1, method: "tools/list" }),
      rpc({ id: 2, method: "tools/list", params: { cursor: "second" } }),
      call("guessed", "hidden"),
      call("confusable", "еcho", { text: "safe" }),
      call("unsafe", "echo", { text: "wrong" }),
      call("yes-no", "approve"),
      '{"jsonrpc":"2.0","id":"duplicate","method":"tools/call","params":{"name":"echo","arguments":{"text":"bad","\\u0074ext":"safe"}}}',
      '{"jsonrpc":"2.0","id":"duplicate-params","method":"tools/call","params":{"name":"hidden","\\u006eame":"echo","arguments":{"text":"safe"}}}',
      call("allowed", "echo", { text: "safe" }),
      call("too-fast", "echo", { text: "safe" }),
      rpc({ method: "tools/call", params: { name: "hidden" } }),
      "",
    ].join("\n"),
  );
  expect(result.status).toBe(0);
  expect(result.stderr).toBe("");
  const messages = result.stdout
    .trim()
    .split("\n")
    .map(
      (line) =>
        JSON.parse(line) as {
          jsonrpc: string;
          id?: number | string;
          result?: unknown;
          error?: { code: number };
          params?: unknown;
          method?: string;
        },
    );
  expect(messages).toHaveLength(11);
  expect(messages.every(({ jsonrpc }) => jsonrpc === "2.0")).toBe(true);
  const byId = new Map(messages.map((message) => [message.id, message]));
  expect(byId.get(1)?.result).toEqual({
    tools: [],
    nextCursor: "second",
    _meta: { extra: true },
  });
  expect(byId.get(2)?.result).toEqual({
    tools: [
      { name: "echo", inputSchema: { type: "object" } },
      { name: "approve", inputSchema: { type: "object" } },
    ],
  });
  expect(byId.get("guessed")?.error).toMatchObject({ code: -32010 });
  expect(byId.get("confusable")?.error).toMatchObject({ code: -32602 });
  expect(byId.get("unsafe")?.error).toMatchObject({ code: -32010 });
  expect(byId.get("yes-no")?.error).toMatchObject({ code: -32011 });
  expect(byId.get("duplicate")?.error).toMatchObject({ code: -32602 });
  expect(byId.get("duplicate-params")?.error).toMatchObject({ code: -32602 });
  expect(byId.get("allowed")?.result).toEqual({
    received: { name: "echo", arguments: { text: "safe" } },
  });
  expect(byId.get("too-fast")?.error).toMatchObject({ code: -32012 });
  expect(byId.get(undefined)).toMatchObject({
    method: "fixture/seen",
    params: { calls: ["echo"] },
  });
});

test("evaluates nested-quantifier near misses without unbounded backtracking", () => {
  const patterns = [
    { regex: [{ pointer: "/text", pattern: "^(a+)+b$" }] },
    { schema: { properties: { text: { pattern: "^(a+)+b$" } } } },
  ];
  for (const [index, args] of patterns.entries()) {
    const regexPolicy = path.join(temp, "regex-" + index + ".yaml");
    writeFileSync(
      regexPolicy,
      JSON.stringify({
        default: "deny",
        rules: [{ tool: "echo", action: "allow", arguments: args }],
      }),
    );
    // The pattern requires a final 'b'. A subprocess deadline bounds the
    // regression case where an engine tries every partition of the a-run.
    const result = run([
      "test",
      regexPolicy,
      "--call",
      JSON.stringify({
        name: "echo",
        arguments: { text: "a".repeat(8_000) + "c" },
      }),
    ]);
    expect(result.status).toBe(0);
    expect(JSON.parse(result.stdout)).toMatchObject({
      action: "deny",
      code: -32010,
    });
  }
});

test("does not launch the subprocess if policy loading fails", () => {
  const invalid = path.join(temp, "invalid.yaml");
  writeFileSync(invalid, "default: 123\n");
  const result = run([
    "wrap",
    "--policy",
    invalid,
    "--",
    process.execPath,
    peer,
  ]);
  expect(result.status).toBe(2);
  expect(result.stdout).toBe("");
  expect(result.stderr).toMatch(/invalid.yaml:1:10:.*allow.*deny.*ask/);
});

test("reports policy validation and dry-run decisions, including invalid call input", () => {
  const checked = run(["check", filename]);
  expect(checked.status).toBe(0);
  expect(checked.stderr).toBe("");
  expect(JSON.parse(checked.stdout)).toEqual({
    default: "deny",
    rules: [
      { tool: "echo", action: "allow", matchers: 1 },
      { tool: "approve", action: "ask", matchers: 0 },
    ],
    rateLimits: [{ tool: "echo", capacity: 1, refillPerSecond: 0.001 }],
  });
  for (const [source, expected] of [
    [
      '{"name":"echo","arguments":{"text":"safe"}}',
      { action: "allow", rule: 1 },
    ],
    [call(1, "echo", { text: "wrong" }), { action: "deny", code: -32010 }],
    ['{"name":"approve"}', { action: "ask", code: -32011, rule: 2 }],
    ['{"name":"hidden"}', { action: "deny", code: -32010 }],
  ] as const) {
    const dryRun = run(["test", filename, "--call", source]);
    expect(dryRun.status).toBe(0);
    expect(dryRun.stderr).toBe("");
    expect(JSON.parse(dryRun.stdout)).toMatchObject(expected);
  }
  for (const args of [
    ["check", filename, "extra"],
    ["test", filename, "--call", "not json"],
    ["test", filename, "--call", '{"name":"echo","arguments":[]}'],
    ["test", filename, "--call", '{"name":"echo","name":"hidden"}'],
    [
      "test",
      filename,
      "--call",
      '{"jsonrpc":"2.0","id":1,"method":"resources/read","params":{"name":"echo"}}',
    ],
    [
      "test",
      filename,
      "--call",
      '{"name":"echo","arguments":{"n":1.0000000000000000001}}',
    ],
  ]) {
    const rejected = run(args);
    expect(rejected.status).toBe(2);
    expect(rejected.stderr).toMatch(/mcpwall: /);
    expect(rejected.stdout).toBe("");
  }
});

test("explains policy and dry-runs requests through the CLI entry point", async () => {
  async function invoke(args: string[]) {
    let out = "";
    let err = "";
    const stdout = new Writable({
      write(chunk: Buffer, _, done) {
        out += chunk.toString("utf8");
        done();
      },
    });
    const stderr = new Writable({
      write(chunk: Buffer, _, done) {
        err += chunk.toString("utf8");
        done();
      },
    });
    const stdin = new PassThrough();
    try {
      const status = await runCli(args, {}, { stdin, stdout, stderr });
      return { status: status.code, out, err };
    } finally {
      stdin.destroy();
      stdout.destroy();
      stderr.destroy();
    }
  }
  const checked = await invoke(["check", filename]);
  expect(checked).toMatchObject({ status: 0, err: "" });
  expect(JSON.parse(checked.out)).toMatchObject({ default: "deny" });
  const cases = [
    ['  {"name":"approve"}  ', { action: "ask", code: -32011 }],
    [call(1, "echo", { text: "wrong" }), { action: "deny", code: -32010 }],
  ] as const;
  for (const [source, expected] of cases) {
    const tested = await invoke(["test", filename, "--call", source]);
    expect(tested).toMatchObject({ status: 0, err: "" });
    expect(JSON.parse(tested.out)).toMatchObject(expected);
  }
  for (const source of ["[]", rpc({ id: 1, method: "ping" })]) {
    await expect(
      invoke(["test", filename, "--call", source]),
    ).resolves.toMatchObject({
      status: 2,
      out: "",
      err: expect.stringContaining("Expected a tools/call"),
    });
  }
  await expect(invoke(["check", filename, "--extra"])).resolves.toMatchObject({
    status: 2,
    out: "",
  });
});

test("accepts equivalent decimal spellings without changing the forwarded arguments", () => {
  // RFC 8259 §6 allows fractional/exponent spellings and defines the
  // interoperable integer range. These tokens are independently equivalent.
  // https://www.rfc-editor.org/rfc/rfc8259.html#section-6
  const source =
    '{"name":"echo","arguments":{"tuple":[-2.50e-1,0e900,100.00e-2,9007199254740991]}}';
  expect(
    toolCall(source, JSON.parse(source), { start: 0, end: source.length }),
  ).toEqual({
    name: "echo",
    args: { tuple: [-0.25, 0, 1, 9007199254740991] },
  });
  const router = new Router(compilePolicy("default: allow").session());
  const routed = router.route(
    "client",
    parseMessage(
      '{"jsonrpc":"2.0","method":"tools/call","id":1,"params":' + source + "}",
    ),
  );
  expect(routed?.source).toContain('"params":' + source);
});

test.each([
  ['"name":"echo","arguments":[{"n":1}]', /object/],
  ['"name":"echo","arguments":{"n":9007199254740992}', /number/],
  ['"name":"echo","arguments":{"n":1.00000000000000001}', /number/],
  ['"name":"echo","arguments":{"n":1e999}', /number/],
  ['"name":"echo","arguments":{"n":1e-400}', /number/],
  [
    '"name":"echo","arguments":{"tuple":[{"key":false,"\\u006bey":true}]}',
    /Duplicate/,
  ],
  [
    '"name":"echo","arguments":{"tuple":[' + "0,".repeat(2048) + "0]}",
    /complex/,
  ],
  [
    '"name":"echo","arguments":{"tuple":' +
      "[".repeat(50) +
      "0" +
      "]".repeat(50) +
      "}",
    /complex/,
  ],
  [
    '"name":"echo","arguments":{"text":"' + "ê".repeat(140_000) + '"}',
    /256 KiB/,
  ],
] as const)(
  "rejects ambiguous or oversized arguments (%#)",
  (input, diagnostic) => {
    const source = "{" + input + "}";
    expect(() =>
      toolCall(source, JSON.parse(source), { start: 0, end: source.length }),
    ).toThrow(diagnostic);
  },
);

test("keeps concurrency attached to the correlated call through errors and cancellation", () => {
  const router = new Router(
    compilePolicy("default: allow\nlimits: { maxConcurrent: 1 }\n").session(),
  );
  const route = (side: "client" | "server", source: string) =>
    router.route(side, parseMessage(source));
  const wireId = (id: number) => {
    const forwarded = route("client", call(id, "echo"));
    expect(forwarded?.destination).toBe("server");
    return (JSON.parse(forwarded!.source) as { id: string }).id;
  };
  const first = wireId(1);
  expect(route("server", rpc({ id: 1, result: {} }))).toBeUndefined();
  expect(
    route("server", rpc({ id: first, method: "sampling/createMessage" }))
      ?.destination,
  ).toBe("client");
  expect(route("client", call(2, "echo"))).toMatchObject({
    destination: "client",
    source: expect.stringContaining('"code":-32013'),
  });
  expect(
    route(
      "server",
      rpc({ id: first, error: { code: -32603, message: "synthetic" } }),
    )?.source,
  ).toContain('"id":1');
  const second = wireId(2);
  expect(
    route(
      "client",
      rpc({ method: "notifications/cancelled", params: { requestId: 2 } }),
    )?.source,
  ).toContain(JSON.stringify(second));
  const third = wireId(3);
  expect(route("server", rpc({ id: second, result: {} }))).toBeUndefined();
  expect(route("client", call(4, "echo"))?.source).toContain('"code":-32013');
  expect(route("server", rpc({ id: third, result: {} }))?.source).toContain(
    '"id":3',
  );
  wireId(4);
});

test("filters raw list elements and fails closed on ambiguous or malformed list results", () => {
  const router = new Router(
    compilePolicy(
      "default: deny\nrules: [{tool: echo, action: allow}]\n",
    ).session(),
  );
  for (const [result, expected] of [
    [
      '"result":{"tools":[{"name":"secret"},{"name":"secret","name":"echo"},{"name":"echo","x":9007199254740993}],"x":9007199254740997}',
      '"result":{"tools":[{"name":"echo","x":9007199254740993}],"x":9007199254740997}',
    ],
    [
      '"result":{"tools":[{"name":"secret"}],"tools":[{"name":"echo"}]}',
      '"code":-32603',
    ],
    ['"result":{"tools":{}}', '"code":-32603'],
  ] as const) {
    const request = router.route(
      "client",
      parseMessage(rpc({ id: 8, method: "tools/list" })),
    );
    const { id } = JSON.parse(request!.source) as { id: string };
    const response = router.route(
      "server",
      parseMessage(
        '{"jsonrpc":"2.0","id":' + JSON.stringify(id) + "," + result + "}",
      ),
    );
    expect(response?.source).toContain('"id":8');
    expect(response?.source).toContain(expected);
  }
});
