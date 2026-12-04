import { fileURLToPath } from "node:url";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import {
  CreateMessageRequestSchema,
  ElicitRequestSchema,
  LoggingMessageNotificationSchema,
  ToolListChangedNotificationSchema,
} from "@modelcontextprotocol/sdk/types.js";
import { expect, test } from "vitest";

const cli = fileURLToPath(new URL("../dist/cli.js", import.meta.url));
const server = fileURLToPath(
  new URL("./fixtures/sdk-server.mjs", import.meta.url),
);

// The official TypeScript SDK is both endpoints. See the 2025-11-25 specification:
// https://modelcontextprotocol.io/specification/2025-11-25
test("relays SDK lifecycle, paginated tools, resources, prompts, and reverse requests over stdio", async () => {
  const transport = new StdioClientTransport({
    command: process.execPath,
    args: [cli, "wrap", "--", process.execPath, server],
    stderr: "ignore",
    env: { MCPWALL_SESSION_TIMEOUT_MS: "10000" },
  });
  const client = new Client(
    { name: "synthetic-sdk-client", version: "1.0.0" },
    { capabilities: { sampling: {}, elicitation: { form: {} } } },
  );
  const logs: string[] = [];
  let listChanged = 0;
  client.setNotificationHandler(ToolListChangedNotificationSchema, () => {
    listChanged++;
  });
  client.setNotificationHandler(
    LoggingMessageNotificationSchema,
    ({ params }) => {
      logs.push(String(params.data));
    },
  );
  client.setRequestHandler(CreateMessageRequestSchema, ({ params }) => {
    expect(params.messages).toEqual([
      { role: "user", content: { type: "text", text: "Sample this" } },
    ]);
    return {
      model: "synthetic",
      role: "assistant",
      content: { type: "text", text: "sampled" },
    };
  });
  client.setRequestHandler(ElicitRequestSchema, ({ params }) => {
    expect(params.message).toBe("Provide a code");
    return { action: "accept", content: { code: "synthetic-code" } };
  });

  try {
    await client.connect(transport, { timeout: 5000 });
    expect(client.getServerVersion()).toEqual({
      name: "synthetic-sdk-server",
      version: "1.0.0",
    });
    expect(client.getServerCapabilities()?.tools).toEqual({
      listChanged: true,
    });
    await expect(client.ping()).resolves.toEqual({});
    await expect(client.listTools()).resolves.toMatchObject({
      tools: [{ name: "echo", inputSchema: { type: "object" } }],
      nextCursor: "second-page",
    });
    await expect(client.listTools({ cursor: "second-page" })).resolves.toEqual({
      tools: [
        { name: "ask", inputSchema: { type: "object" } },
        { name: "wait", inputSchema: { type: "object" } },
      ],
    });
    await expect(client.listTools({ cursor: "invalid" })).rejects.toMatchObject(
      { code: -32602 },
    );
    await expect(
      client.callTool({ name: "echo", arguments: { text: "wire text" } }),
    ).resolves.toEqual({
      content: [{ type: "text", text: "wire text" }],
    });
    expect(listChanged).toBe(1);
    expect(logs).toEqual(["synthetic log"]);
    await expect(client.listResources()).resolves.toEqual({
      resources: [{ uri: "fixture://sample", name: "sample" }],
    });
    await expect(
      client.readResource({ uri: "fixture://sample" }),
    ).resolves.toEqual({
      contents: [{ uri: "fixture://sample", text: "synthetic resource" }],
    });
    await expect(client.listPrompts()).resolves.toEqual({
      prompts: [{ name: "greet" }],
    });
    await expect(
      client.getPrompt({ name: "greet", arguments: { name: "fixture" } }),
    ).resolves.toEqual({
      messages: [
        { role: "user", content: { type: "text", text: "Hello fixture" } },
      ],
    });
    await expect(
      client.complete({
        ref: { type: "ref/prompt", name: "greet" },
        argument: { name: "name", value: "ex" },
      }),
    ).resolves.toEqual({ completion: { values: ["example"] } });
    await expect(client.callTool({ name: "ask" })).resolves.toEqual({
      content: [{ type: "text", text: "sampled:synthetic-code" }],
    });

    const controller = new AbortController();
    const progress: unknown[] = [];
    const call = client.callTool({ name: "wait" }, undefined, {
      signal: controller.signal,
      timeout: 5000,
      onprogress: (update) => {
        progress.push(update);
        controller.abort(new Error("fixture stopped"));
      },
    });
    await expect(call).rejects.toThrow("fixture stopped");
    expect(progress).toEqual([{ progress: 1, total: 2 }]);
    await expect(client.callTool({ name: "cancelled" })).resolves.toEqual({
      content: [{ type: "text", text: "true" }],
    });
  } finally {
    await client.close();
  }
});

test("filters and enforces policy with the official SDK on both sides", async () => {
  const policy = fileURLToPath(
    new URL("../docs/example-policy.yaml", import.meta.url),
  );
  const transport = new StdioClientTransport({
    command: process.execPath,
    args: [cli, "wrap", "--policy", policy, "--", process.execPath, server],
    stderr: "ignore",
    env: { MCPWALL_SESSION_TIMEOUT_MS: "10000" },
  });
  const client = new Client({
    name: "synthetic-policy-client",
    version: "1.0.0",
  });
  try {
    await client.connect(transport, { timeout: 5000 });
    await expect(client.listTools()).resolves.toEqual({
      tools: [{ name: "echo", inputSchema: { type: "object" } }],
      nextCursor: "second-page",
    });
    await expect(client.listTools({ cursor: "second-page" })).resolves.toEqual({
      tools: [],
    });
    await expect(client.callTool({ name: "wait" })).rejects.toMatchObject({
      code: -32010,
    });
    await expect(
      client.callTool({ name: "echo", arguments: { text: "INVALID" } }),
    ).rejects.toMatchObject({ code: -32010 });
    await expect(
      client.callTool({ name: "echo", arguments: { text: "sample-42" } }),
    ).resolves.toEqual({
      content: [{ type: "text", text: "sample-42" }],
    });
  } finally {
    await client.close();
  }
});
