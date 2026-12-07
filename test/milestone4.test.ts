import {
  appendFileSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import path from "node:path";
import { PassThrough, Writable } from "node:stream";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { AuditLog } from "../src/audit.js";
import { canonicalJson } from "../src/jcs.js";
import { clientConfigPath, windowsBatchTarget } from "../src/client-install.js";
import { Router } from "../src/router.js";
import { parseMessage } from "../src/jsonrpc.js";
import { compilePolicy } from "../src/policy-load.js";
import { ApprovalSession } from "../src/approval.js";
import { runCli } from "../src/cli-main.js";
import { PinStore } from "../src/pins.js";

let dir: string;
beforeEach(() => {
  mkdirSync(".tmp", { recursive: true });
  dir = mkdtempSync(path.resolve(".tmp", "milestone4-"));
});
afterEach(() =>
  rmSync(dir, { recursive: true, force: true, maxRetries: 3, retryDelay: 20 }),
);

async function cliRun(...args: string[]) {
  let stdout = "";
  let stderr = "";
  const result = await runCli(
    args,
    {},
    {
      stdin: new PassThrough(),
      stdout: new Writable({
        write(chunk: Buffer, _encoding, done) {
          stdout += chunk.toString();
          done();
        },
      }),
      stderr: new Writable({
        write(chunk: Buffer, _encoding, done) {
          stderr += chunk.toString();
          done();
        },
      }),
    },
  );
  return { status: result.code, stdout, stderr };
}

// RFC 8785 §3.2.2 and §3.2.3 sort raw UTF-16 keys, including integer-like keys,
// and use the ECMAScript number serialization illustrated in Appendix B.
test("canonicalizes nested JSON using the RFC 8785 ordering and number vectors", () => {
  expect(
    canonicalJson({
      "2": 2,
      "10": 1,
      "\uffff": 4,
      "😀": 3,
      a: [-0, 1e30, 5e-324, { z: "€\n", a: 333333333.33333329 }],
    }),
  ).toBe(
    '{"10":1,"2":2,"a":[0,1e+30,5e-324,{"a":333333333.3333333,"z":"€\\n"}],"😀":3,"￿":4}',
  );
});
test("matches the RFC 8785 §3.2.2-3.2.3 example, sorting example and Appendix B", () => {
  // Input and output copied from RFC 8785 §3.2.2 and §3.2.3.
  // https://www.rfc-editor.org/rfc/rfc8785.html#section-3.2.2
  // Spell the RFC's JSON escapes with code points so no editor or formatter
  // can turn them into the characters they denote.
  const slash = String.fromCharCode(92);
  const esc = (hex: string) => slash + "u" + hex;
  const input = `{
    "numbers": [333333333.33333329, 1E30, 4.50,
                2e-3, 0.000000000000000000000000001],
    "string": "${esc("20ac")}$${esc("000F")}${esc("000a")}A'${esc("0042")}${esc("0022")}${esc("005c")}${slash}${slash}${slash}"${slash}/",
    "literals": [null, true, false]
  }`;
  expect(canonicalJson(JSON.parse(input))).toBe(
    String.raw`{"literals":[null,true,false],"numbers":[333333333.3333333,1e+30,4.5,0.002,1e-27],"string":"€$\u000f\nA'B\"\\\\\"/"}`,
  );
  // RFC 8785 §3.2.3 property sorting example. JSON.parse would move the
  // integer-like key "1" to the front, so read the keys from the raw text.
  const sorting = String.raw`{
    "€": "Euro Sign",
    "\r": "Carriage Return",
    "דּ": "Hebrew Letter Dalet With Dagesh",
    "1": "One",
    "😀": "Emoji: Grinning Face",
    "\u0080": "Control",
    "ö": "Latin Small Letter O With Diaeresis"
  }`;
  const keys = [
    ...canonicalJson(JSON.parse(sorting)).matchAll(/"((?:[^"\\]|\\.)*)":/g),
  ].map((match) => JSON.parse('"' + match[1] + '"') as string);
  expect(keys).toEqual(["\r", "1", "\u0080", "ö", "€", "😀", "דּ"]);
  // RFC 8785 Appendix B: IEEE 754 bit patterns and their serializations.
  // https://www.rfc-editor.org/rfc/rfc8785.html#appendix-B
  for (const [bits, expected] of [
    ["0000000000000000", "0"],
    ["8000000000000000", "0"],
    ["0000000000000001", "5e-324"],
    ["8000000000000001", "-5e-324"],
    ["7fefffffffffffff", "1.7976931348623157e+308"],
    ["ffefffffffffffff", "-1.7976931348623157e+308"],
    ["4340000000000000", "9007199254740992"],
    ["c340000000000000", "-9007199254740992"],
    ["4430000000000000", "295147905179352830000"],
    ["44b52d02c7e14af5", "9.999999999999997e+22"],
    ["44b52d02c7e14af6", "1e+23"],
    ["44b52d02c7e14af7", "1.0000000000000001e+23"],
    ["444b1ae4d6e2ef4e", "999999999999999700000"],
    ["444b1ae4d6e2ef4f", "999999999999999900000"],
    ["444b1ae4d6e2ef50", "1e+21"],
    ["3eb0c6f7a0b5ed8c", "9.999999999999997e-7"],
    ["3eb0c6f7a0b5ed8d", "0.000001"],
    ["41b3de4355555553", "333333333.3333332"],
    ["41b3de4355555554", "333333333.33333325"],
    ["41b3de4355555555", "333333333.3333333"],
    ["41b3de4355555556", "333333333.3333334"],
    ["41b3de4355555557", "333333333.33333343"],
    ["becbf647612f3696", "-0.0000033333333333333333"],
    ["43143ff3c1cb0959", "1424953923781206.2"],
  ] as const)
    expect(canonicalJson(Buffer.from(bits, "hex").readDoubleBE(0))).toBe(
      expected,
    );
  // Appendix B lists NaN and Infinity as invalid.
  for (const bits of ["7fffffffffffffff", "7ff0000000000000"])
    expect(() =>
      canonicalJson(Buffer.from(bits, "hex").readDoubleBE(0)),
    ).toThrow();
});

test.each([Infinity, "\ud800", { "\udc00": 1 }])(
  "rejects non-I-JSON values %#",
  (value) => {
    expect(() => canonicalJson(value)).toThrow();
  },
);

function createAudit() {
  const filename = path.join(dir, "audit.jsonl");
  const audit = new AuditLog(filename, 500);
  for (let i = 0; i < 4; i++)
    audit.append({
      direction: "client-to-server",
      method: "tools/call",
      tool: "echo",
      decision: "allow",
      rule: 1,
      latency_ms: null,
      arguments: { text: "fixture ".repeat(8) + i },
    });
  audit.close();
  return filename;
}

test("rotation preserves the sequence, CLI tail and decision totals", async () => {
  const filename = createAudit();
  expect(
    readdirSync(dir).filter((name) => name.includes(".segment.")),
  ).toHaveLength(3);
  const verify = await cliRun("audit", "verify", filename);
  expect(verify.status).toBe(0);
  expect(JSON.parse(verify.stdout)).toMatchObject({ records: 4 });
  const tail = await cliRun("audit", "tail", filename, "--lines", "2");
  expect(tail.status).toBe(0);
  expect(
    tail.stdout
      .trimEnd()
      .split("\n")
      .map((line: string) => JSON.parse(line).sequence),
  ).toEqual([3, 4]);
  const stats = await cliRun("audit", "stats", filename);
  expect(stats.status).toBe(0);
  expect(JSON.parse(stats.stdout)).toMatchObject({
    records: 4,
    decisions: { allow: 4 },
  });
});

test.each([
  "modify",
  "delete-prefix",
  "delete-suffix",
  "truncate",
  "reorder",
  "duplicate-key",
  "append",
  "missing-head",
])("all audit commands reject %s", async (change) => {
  const filename = createAudit();
  const segments = readdirSync(dir)
    .filter((name) => name.includes(".segment."))
    .sort()
    .map((name) => path.join(dir, name));
  const [first, second] = segments as [string, string];
  if (change === "modify")
    writeFileSync(
      first,
      readFileSync(first, "utf8").replace("fixture", "altered"),
    );
  if (change === "delete-prefix") rmSync(first);
  if (change === "delete-suffix") rmSync(filename);
  if (change === "truncate") writeFileSync(filename, "");
  if (change === "reorder") {
    const a = readFileSync(first);
    writeFileSync(first, readFileSync(second));
    writeFileSync(second, a);
  }
  if (change === "duplicate-key")
    writeFileSync(
      first,
      readFileSync(first, "utf8").replace(
        '"sequence":1',
        '"sequence":1,"sequence":1',
      ),
    );
  if (change === "append") appendFileSync(filename, readFileSync(filename));
  if (change === "missing-head") rmSync(filename + ".head");
  for (const command of ["verify", "tail", "stats"]) {
    const result = await cliRun("audit", command, filename);
    expect(result.status).toBe(2);
    expect(result.stdout).toBe("");
    if (change === "missing-head")
      expect(result.stderr).toMatch(/missing checkpoint/i);
    else
      expect(result.stderr).toMatch(
        new RegExp(
          "audit record " +
            (change === "append"
              ? 5
              : change === "delete-suffix" || change === "truncate"
                ? 4
                : 1),
          "i",
        ),
      );
  }
});

const meta = {
  "io.modelcontextprotocol/protocolVersion": "2026-07-28",
  "io.modelcontextprotocol/clientCapabilities": { elicitation: { form: {} } },
};
function send(
  router: Router,
  body: object,
  side: "client" | "server" = "client",
) {
  const routed = router.route(
    side,
    parseMessage(JSON.stringify({ jsonrpc: "2.0", ...body })),
  );
  return (
    routed && { destination: routed.destination, ...JSON.parse(routed.source) }
  );
}
function review(id: number, text: string, extra: object = {}) {
  return {
    id,
    method: "tools/call",
    params: { name: "review", arguments: { text }, _meta: meta, ...extra },
  };
}
function router(file?: string, scope = "fixture", policy = "default: ask") {
  return new Router(compilePolicy(policy).session(), undefined, undefined, {
    approval: new ApprovalSession({ scope, ...(file && { filename: file }) }),
  });
}

test("audit-only wrapping correlates tool metadata and omits binary payloads and opaque state", () => {
  const filename = path.join(dir, "audit.jsonl");
  const audit = new AuditLog(filename);
  try {
    const proxy = new Router(undefined, undefined, undefined, { audit });
    const request = send(proxy, review(1, "synthetic"));
    expect(
      send(
        proxy,
        {
          id: request.id,
          result: {
            requestState: "opaque-resume-state",
            content: [
              { type: "image", data: "Zml4dHVyZQ==", mimeType: "image/png" },
              {
                type: "resource",
                resource: { uri: "fixture://resource", blob: "Zml4dHVyZQ==" },
              },
            ],
          },
        },
        "server",
      ).id,
    ).toBe(1);
  } finally {
    audit.close();
  }
  const recorded = readFileSync(filename, "utf8");
  expect(recorded).not.toContain("opaque-resume-state");
  expect(recorded).not.toContain("Zml4dHVyZQ==");
  const [, response] = recorded
    .trimEnd()
    .split("\n")
    .map((line) => JSON.parse(line));
  expect(response).toMatchObject({
    method: "tools/call",
    tool: "review",
    result: {
      requestState: "[REDACTED:credential-field]",
      content: [
        { type: "image", data: "[OMITTED:encoded-content]" },
        { type: "resource", resource: { blob: "[OMITTED:encoded-content]" } },
      ],
    },
  });
});
const accept = (scope = "once") => ({ action: "accept", content: { scope } });

// MCP 2026-07-28 MRTR requires an in-band input request and an opaque echoed state.
// https://modelcontextprotocol.io/specification/2026-07-28/basic/patterns/mrtr
test("modern elicitation binds the response to a single exact call and strips local fields", () => {
  const proxy = router();
  const prompt = send(proxy, review(1, "safe"));
  expect(prompt).toMatchObject({
    destination: "client",
    id: 1,
    result: {
      resultType: "input_required",
      inputRequests: {
        approval: { method: "elicitation/create", params: { mode: "form" } },
      },
    },
  });
  const retry = {
    requestState: prompt.result.requestState,
    inputResponses: { approval: accept() },
  };
  expect(send(proxy, review(2, "changed", retry))).toMatchObject({
    destination: "client",
    error: { code: -32011 },
  });
  const real = send(proxy, review(3, "safe"));
  const approved = { ...retry, requestState: real.result.requestState };
  expect(send(proxy, review(4, "safe", approved))).toMatchObject({
    destination: "server",
    params: review(4, "safe").params,
  });
  expect(send(proxy, review(5, "safe", approved))).toMatchObject({
    destination: "client",
    error: { code: -32011 },
  });
});

test.each(["same-id", "metadata", "expired"] as const)(
  "modern retries reject %s approval state",
  (kind) => {
    const clock = vi.spyOn(performance, "now");
    try {
      clock.mockReturnValue(0);
      const proxy = router();
      const { result } = send(proxy, review(1, "safe"));
      if (kind === "expired") clock.mockReturnValue(60_001);
      const retry = review(kind === "same-id" ? 1 : 2, "safe", {
        requestState: result.requestState,
        inputResponses: { approval: accept() },
        ...(kind === "metadata" && {
          _meta: { ...meta, fixtureTenant: "other" },
        }),
      });
      expect(send(proxy, retry)).toMatchObject({
        destination: "client",
        error: { code: -32011 },
      });
    } finally {
      clock.mockRestore();
    }
  },
);

test("a modern approval restores the original upstream continuation and correlates the retry", () => {
  const proxy = router();
  const upstream = {
    requestState: "synthetic-upstream-state",
    inputResponses: {
      upstream: { action: "accept", content: { value: "fixture" } },
    },
  };
  const { result } = send(proxy, review(1, "safe", upstream));
  const retry = send(
    proxy,
    review(2, "safe", {
      requestState: result.requestState,
      inputResponses: { approval: accept() },
    }),
  );
  expect(retry).toMatchObject({
    destination: "server",
    params: review(2, "safe", upstream).params,
  });
  expect(
    send(
      proxy,
      { id: retry.id, result: { resultType: "complete", content: [] } },
      "server",
    ),
  ).toMatchObject({
    destination: "client",
    id: 2,
    result: { resultType: "complete", content: [] },
  });
});

test("approval for a negative-zero argument does not authorize positive zero", () => {
  const proxy = router();
  const initial = JSON.stringify({
    jsonrpc: "2.0",
    ...review(1, "sentinel"),
  }).replace('"sentinel"', "-0");
  const prompt = proxy.route("client", parseMessage(initial));
  const { requestState } = JSON.parse(prompt!.source).result;
  const retry = JSON.stringify({
    jsonrpc: "2.0",
    ...review(2, "sentinel", {
      requestState,
      inputResponses: { approval: accept() },
    }),
  }).replace('"sentinel"', "0");
  expect(
    JSON.parse(proxy.route("client", parseMessage(retry))!.source),
  ).toMatchObject({ error: { code: -32011 } });
});

test.each(["decline", "cancel", "invalid", "url-only", "forged"])(
  "modern approval denies %s",
  (kind) => {
    const proxy = router();
    if (kind === "url-only") {
      expect(
        send(
          proxy,
          review(1, "safe", {
            _meta: {
              ...meta,
              "io.modelcontextprotocol/clientCapabilities": {
                elicitation: { url: {} },
              },
            },
          }),
        ),
      ).toMatchObject({ error: { code: -32011 } });
      return;
    }
    const { result } = send(proxy, review(1, "safe"));
    expect(
      send(
        proxy,
        review(2, "safe", {
          requestState:
            kind === "forged" ? result.requestState + "x" : result.requestState,
          inputResponses: {
            approval:
              kind === "invalid"
                ? accept("wildcard")
                : kind === "forged"
                  ? accept()
                  : { action: kind },
          },
        }),
      ),
    ).toMatchObject({ destination: "client", error: { code: -32011 } });
  },
);

test("session and persistent approvals are scoped to exact arguments, policy and upstream", () => {
  const filename = path.join(dir, "approvals.json");
  for (const scope of ["session", "always"]) {
    const proxy = router(filename);
    const { result } = send(proxy, review(1, scope));
    expect(
      send(
        proxy,
        review(2, scope, {
          requestState: result.requestState,
          inputResponses: { approval: accept(scope) },
        }),
      ).destination,
    ).toBe("server");
    expect(send(proxy, review(3, scope)).destination).toBe("server");
    expect(send(proxy, review(4, "other")).result.resultType).toBe(
      "input_required",
    );
  }
  expect(readFileSync(filename, "utf8")).not.toContain("always");
  expect(send(router(filename), review(1, "session")).destination).toBe(
    "client",
  );
  expect(send(router(filename), review(1, "always")).destination).toBe(
    "server",
  );
  expect(
    send(router(filename, "other-upstream"), review(1, "always")).destination,
  ).toBe("client");
  expect(
    send(router(filename, "fixture", "default: deny"), review(1, "always"))
      .error.code,
  ).toBe(-32010);
});

// An attacker on the upstream pipe must never be able to answer a local
// elicitation. MCP 2025-11-25 specifies a server-to-client request and result.
// https://modelcontextprotocol.io/specification/2025-11-25/client/elicitation
test("legacy elicitation isolates IDs and drops late approval after cancellation", () => {
  const proxy = router();
  const init = send(proxy, {
    id: 1,
    method: "initialize",
    params: {
      protocolVersion: "2025-11-25",
      capabilities: { elicitation: {} },
    },
  });
  send(
    proxy,
    { id: init.id, result: { protocolVersion: "2025-11-25" } },
    "server",
  );
  const call = {
    method: "tools/call",
    params: { name: "review", arguments: { text: "fixture" } },
  };
  const prompt = send(proxy, { id: 2, ...call });
  expect(prompt).toMatchObject({
    destination: "client",
    method: "elicitation/create",
  });
  expect(
    send(proxy, { id: prompt.id, result: accept() }, "server"),
  ).toBeUndefined();
  send(proxy, { method: "notifications/cancelled", params: { requestId: 2 } });
  expect(send(proxy, { id: prompt.id, result: accept() })).toBeUndefined();
  const next = send(proxy, { id: 3, ...call });
  expect(send(proxy, { id: next.id, result: accept() })).toMatchObject({
    destination: "server",
    ...call,
  });
  proxy.close();
});

test("a standing grant cannot bypass pin approval or follow a changed definition", () => {
  const pins = new PinStore(path.join(dir, "pins.json"));
  const proxy = new Router(
    compilePolicy("default: ask\npinning: ask").session(),
    pins,
    undefined,
    { approval: new ApprovalSession({ scope: "fixture" }) },
  );
  function discover(id: number, description: string) {
    const list = send(proxy, { id, method: "tools/list" });
    return send(
      proxy,
      {
        id: list.id,
        result: {
          tools: [
            { name: "review", description, inputSchema: { type: "object" } },
          ],
        },
      },
      "server",
    );
  }
  discover(1, "initial");
  const { result } = send(proxy, review(2, "fixture"));
  expect(
    send(
      proxy,
      review(3, "fixture", {
        requestState: result.requestState,
        inputResponses: { approval: accept("session") },
      }),
    ).destination,
  ).toBe("server");
  expect(send(proxy, review(4, "fixture")).destination).toBe("server");
  send(proxy, { method: "notifications/tools/list_changed" }, "server");
  expect(discover(5, "changed")).toMatchObject({ result: { tools: [] } });
  expect(send(proxy, review(6, "fixture"))).toMatchObject({
    error: { code: -32011, message: expect.stringContaining("pins approve") },
  });
  pins.approve("review", pins.list()[0]!.pending!);
  discover(7, "changed");
  expect(send(proxy, review(8, "fixture"))).toMatchObject({
    destination: "client",
    result: { resultType: "input_required" },
  });
});

const clients = [
  "claude-code",
  "claude-desktop",
  "cursor",
  "vscode",
  "codex",
] as const;
test.each(clients)(
  "round-trips the %s configuration with default dry runs and exact backup",
  async (client) => {
    const filename = path.join(
      dir,
      client === "codex" ? "config.toml" : "mcp.json",
    );
    const root = client === "vscode" ? "servers" : "mcpServers";
    // TOML 1.0 allows quoted dotted keys and literal Windows paths.
    // https://toml.io/en/v1.0.0#keys
    const source =
      client === "codex"
        ? "[mcp_servers.'fixture.server']\ncommand = 'C:\\synthetic\\tool.exe' # retain\nargs = ['two words', '--']\n[mcp_servers.remote]\nurl = 'https://fixture.invalid'\n"
        : "{\n" +
          (client === "vscode" ? " // retained\n" : "") +
          JSON.stringify(root) +
          ':{"fixture":{"command":"fixture-tool","args":["two words","--"],"env":{"FIXTURE":"unchanged"}},"remote":{"url":"https://fixture.invalid"}}\n}\n';
    writeFileSync(filename, source);
    const options = [
      "--config",
      filename,
      "--policy",
      path.join(dir, "synthetic policy.yaml"),
    ];
    const preview = await cliRun("install", client, ...options);
    expect(preview.status).toBe(0);
    expect(JSON.parse(preview.stdout)).toMatchObject({
      changed: 1,
      dryRun: true,
    });
    expect(readdirSync(dir)).toHaveLength(1);
    const installed = await cliRun("install", client, ...options, "--apply");
    expect(installed.status).toBe(0);
    const { backup } = JSON.parse(installed.stdout);
    expect(readFileSync(backup, "utf8")).toBe(source);
    const wrapped = readFileSync(filename, "utf8");
    expect(wrapped).toContain("mcpwall");
    expect(wrapped).toContain("fixture.invalid");
    expect(wrapped).toContain("two words");
    if (client === "codex") expect(wrapped).toContain("# retain");
    if (client === "vscode") expect(wrapped).toContain("// retained");
    expect(
      JSON.parse(
        (await cliRun("install", client, ...options, "--apply")).stdout,
      ).changed,
    ).toBe(0);
    expect(
      (await cliRun("uninstall", client, "--config", filename)).status,
    ).toBe(0);
    expect(readFileSync(filename, "utf8")).toBe(wrapped);
    expect(
      (await cliRun("uninstall", client, "--config", filename, "--apply"))
        .status,
    ).toBe(0);
    expect(readFileSync(filename, "utf8")).toBe(source);
    expect(
      JSON.parse(
        (await cliRun("uninstall", client, "--config", filename, "--apply"))
          .stdout,
      ).changed,
    ).toBe(0);
  },
);

test("identifies Windows commands that resolve to batch files", () => {
  // Without a shell, CreateProcess starts .exe and .com images, and Node.js
  // rejects .cmd/.bat files: https://nodejs.org/api/child_process.html#spawning-bat-and-cmd-files-on-windows
  const files = new Set([
    "C:\\tools\\npx.cmd",
    "C:\\bin\\node.exe",
    "C:\\tools\\node.cmd",
    "C:\\tools\\legacy.bat",
  ]);
  const exists = (file: string) => files.has(file);
  const env = { PATH: "C:\\bin;;C:\\tools" };
  expect(windowsBatchTarget("npx", env, exists)).toBe("C:\\tools\\npx.cmd");
  expect(windowsBatchTarget("legacy", env, exists)).toBe(
    "C:\\tools\\legacy.bat",
  );
  // An image anywhere on PATH launches, whatever the shim order.
  expect(windowsBatchTarget("node", env, exists)).toBeUndefined();
  expect(
    windowsBatchTarget("node", { PATH: "C:\\tools;C:\\bin" }, exists),
  ).toBeUndefined();
  expect(windowsBatchTarget("missing", env, exists)).toBeUndefined();
  expect(windowsBatchTarget("D:\\x\\run.CMD", {}, exists)).toBe(
    "D:\\x\\run.CMD",
  );
  expect(windowsBatchTarget("C:\\x\\tool.exe", env, exists)).toBeUndefined();
  // libuv's search_path checks the specified directory for executable
  // suffixes when the command includes a path. It does not fall back to PATH.
  // https://github.com/libuv/libuv/blob/v1.x/src/win/process.c
  expect(windowsBatchTarget("C:\\tools\\legacy", env, exists)).toBe(
    "C:\\tools\\legacy.bat",
  );
  expect(windowsBatchTarget("C:\\bin\\node", env, exists)).toBeUndefined();
  expect(windowsBatchTarget("C:\\bin\\npx", env, exists)).toBeUndefined();
  expect(windowsBatchTarget("npx", { Path: "C:\\tools" }, exists)).toBe(
    "C:\\tools\\npx.cmd",
  );
});

test("install handles a synthetic command according to the host launch rules", async () => {
  const filename = path.join(dir, "mcp.json");
  const source = '{"mcpServers":{"a":{"command":"npx","args":["fixture"]}}}';
  writeFileSync(filename, source);
  writeFileSync(path.join(dir, "npx.cmd"), "@echo off\r\n");
  if (process.platform !== "win32")
    writeFileSync(path.join(dir, "npx"), "#!/bin/sh\nexit 0\n", {
      mode: 0o700,
    });
  let stderr = "";
  const result = await runCli(
    ["install", "cursor", "--config", filename, "--apply"],
    { PATH: dir },
    {
      stdin: new PassThrough(),
      stdout: new PassThrough(),
      stderr: new Writable({
        write(chunk: Buffer, _encoding, done) {
          stderr += chunk.toString();
          done();
        },
      }),
    },
  );
  if (process.platform === "win32") {
    expect(result.code).toBe(2);
    expect(stderr).toContain("batch file");
    expect(readFileSync(filename, "utf8")).toBe(source);
  } else {
    // POSIX command lookup uses the executable named npx and never tries
    // the neighboring .cmd file. The wrapper must keep the original argv.
    expect(result.code).toBe(0);
    expect(stderr).toBe("");
    const server = JSON.parse(readFileSync(filename, "utf8")).mcpServers.a;
    expect(server.command).toBe(process.execPath);
    expect(server.args.slice(1)).toEqual(["wrap", "--", "npx", "fixture"]);
  }
});

test("install refuses ambiguous JSON and uninstall refuses to clobber subsequent edits", async () => {
  const filename = path.join(dir, "mcp.json");
  writeFileSync(
    filename,
    '{"mcpServers":{"a":{"command":"first","command":"second"}}}',
  );
  expect(
    (await cliRun("install", "cursor", "--config", filename, "--apply")).status,
  ).toBe(2);
  expect(readdirSync(dir)).toEqual(["mcp.json"]);
  writeFileSync(filename, '{"mcpServers":{"a":{"command":"fixture"}}}');
  expect(
    (await cliRun("install", "cursor", "--config", filename, "--apply")).status,
  ).toBe(0);
  appendFileSync(filename, "\n");
  const edited = readFileSync(filename, "utf8");
  expect(
    (await cliRun("uninstall", "cursor", "--config", filename, "--apply"))
      .status,
  ).toBe(2);
  expect(readFileSync(filename, "utf8")).toBe(edited);
});

test.each([
  "mcp_servers = { tool.command = 'fixture', tool.env.FIXTURE = 'synthetic' }\n",
  "mcp_servers.'tool'.command = 'fixture' # note\n",
  "[mcp_servers.tool]\ncommand = 'fixture' # note",
])(
  "adds missing Codex args in inline, dotted and table forms %#",
  async (source) => {
    const filename = path.join(dir, "config.toml");
    writeFileSync(filename, source);
    expect(
      (
        await cliRun(
          "install",
          "codex",
          "--config",
          filename,
          "--wrapper",
          "mcpwall",
          "--apply",
        )
      ).status,
    ).toBe(0);
    const installed = readFileSync(filename, "utf8");
    // TOML 1.0 permits table-relative keys as well as inline and dotted keys.
    // https://toml.io/en/v1.0.0#keyvalue-pair
    expect(installed).toContain('command = "mcpwall"');
    expect(installed).toContain('args = ["wrap", "--", "fixture"]');
    expect(
      (await cliRun("uninstall", "codex", "--config", filename, "--apply"))
        .status,
    ).toBe(0);
    expect(readFileSync(filename, "utf8")).toBe(source);
  },
);

test("wraps both Claude Code scopes while preserving a manually wrapped entry", async () => {
  const filename = path.join(dir, ".claude.json");
  const manual = { command: "mcpwall", args: ["wrap", "--", "different"] };
  const source = {
    mcpServers: { manual, global: { command: "fixture-global" } },
    projects: {
      "/fixture": {
        mcpServers: {
          local: { type: "stdio", command: "fixture-local", args: ["a b"] },
        },
      },
    },
  };
  writeFileSync(filename, JSON.stringify(source));
  const result = await cliRun(
    "install",
    "claude-code",
    "--config",
    filename,
    "--wrapper",
    "mcpwall",
    "--apply",
  );
  expect(JSON.parse(result.stdout)).toMatchObject({ changed: 2 });
  expect(JSON.parse(readFileSync(filename, "utf8"))).toEqual({
    mcpServers: {
      manual,
      global: { command: "mcpwall", args: ["wrap", "--", "fixture-global"] },
    },
    projects: {
      "/fixture": {
        mcpServers: {
          local: {
            type: "stdio",
            command: "mcpwall",
            args: ["wrap", "--", "fixture-local", "a b"],
          },
        },
      },
    },
  });
  const { backup } = JSON.parse(result.stdout);
  writeFileSync(backup, "altered");
  expect(
    (await cliRun("uninstall", "claude-code", "--config", filename, "--apply"))
      .status,
  ).toBe(2);
});

test("wraps the portable VS Code Copilot configuration when selected explicitly", async () => {
  const filename = path.join(dir, "mcp-config.json");
  writeFileSync(
    filename,
    '{"mcpServers":{"fixture":{"command":"node","args":["fixture.mjs"]}}}',
  );
  const result = await cliRun(
    "install",
    "vscode",
    "--config",
    filename,
    "--wrapper",
    "mcpwall",
    "--apply",
  );
  expect(JSON.parse(result.stdout)).toMatchObject({ changed: 1 });
  expect(JSON.parse(readFileSync(filename, "utf8"))).toEqual({
    mcpServers: {
      fixture: {
        command: "mcpwall",
        args: ["wrap", "--", "node", "fixture.mjs"],
      },
    },
  });
});

// Default user locations from the five official guides linked in docs/clients.md.
test.each([
  [
    "win32",
    "C:\\fixture",
    "C:\\roaming",
    "C:\\roaming\\Claude\\claude_desktop_config.json",
    "C:\\roaming\\Code\\User\\mcp.json",
  ],
  [
    "darwin",
    "/fixture",
    undefined,
    "/fixture/Library/Application Support/Claude/claude_desktop_config.json",
    "/fixture/Library/Application Support/Code/User/mcp.json",
  ],
  [
    "linux",
    "/fixture",
    undefined,
    "/fixture/.config/Claude/claude_desktop_config.json",
    "/fixture/.config/Code/User/mcp.json",
  ],
] as const)(
  "resolves official %s locations without inspecting real user files",
  (platform, home, appdata, desktop, vscode) => {
    const env = { APPDATA: appdata };
    const join = platform === "win32" ? path.win32.join : path.posix.join;
    expect(clientConfigPath("claude-desktop", platform, home, env)).toBe(
      desktop,
    );
    expect(clientConfigPath("vscode", platform, home, env)).toBe(vscode);
    expect(clientConfigPath("claude-code", platform, home, env)).toBe(
      join(home, ".claude.json"),
    );
    expect(clientConfigPath("cursor", platform, home, env)).toBe(
      join(home, ".cursor", "mcp.json"),
    );
    expect(clientConfigPath("codex", platform, home, env)).toBe(
      join(home, ".codex", "config.toml"),
    );
  },
);
