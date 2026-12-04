import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import {
  CallToolRequestSchema,
  CompleteRequestSchema,
  GetPromptRequestSchema,
  ListPromptsRequestSchema,
  ListResourcesRequestSchema,
  ListToolsRequestSchema,
  McpError,
  ReadResourceRequestSchema,
} from "@modelcontextprotocol/sdk/types.js";
import process from "node:process";

const server = new Server(
  { name: "synthetic-sdk-server", version: "1.0.0" },
  {
    capabilities: {
      tools: { listChanged: true },
      resources: {},
      prompts: {},
      completions: {},
      logging: {},
    },
  },
);
const tool = (name) => ({ name, inputSchema: { type: "object" } });
const uri = "fixture://sample";
let cancelled = false;
let initialized = false;
server.oninitialized = () => {
  initialized = true;
};

server.setRequestHandler(ListToolsRequestSchema, ({ params }) => {
  if (params?.cursor === undefined)
    return { tools: [tool("echo")], nextCursor: "second-page" };
  if (params.cursor === "second-page")
    return { tools: [tool("ask"), tool("wait")] };
  throw new McpError(-32602, "Unknown cursor");
});
server.setRequestHandler(ListResourcesRequestSchema, () => ({
  resources: [{ uri, name: "sample" }],
}));
server.setRequestHandler(ReadResourceRequestSchema, () => ({
  contents: [{ uri, text: "synthetic resource" }],
}));
server.setRequestHandler(ListPromptsRequestSchema, () => ({
  prompts: [{ name: "greet" }],
}));
server.setRequestHandler(GetPromptRequestSchema, ({ params }) => ({
  messages: [
    {
      role: "user",
      content: { type: "text", text: `Hello ${params.arguments?.name}` },
    },
  ],
}));
server.setRequestHandler(CompleteRequestSchema, () => ({
  completion: { values: ["example"] },
}));
server.setRequestHandler(CallToolRequestSchema, async ({ params }, extra) => {
  if (!initialized)
    throw new McpError(-32600, "Expected notifications/initialized");
  switch (params.name) {
    case "echo":
      await extra.sendNotification({
        method: "notifications/tools/list_changed",
      });
      await server.sendLoggingMessage({ level: "info", data: "synthetic log" });
      return { content: [{ type: "text", text: params.arguments?.text }] };
    case "ask": {
      const options = {
        relatedRequestId: extra.requestId,
        signal: extra.signal,
        timeout: 5000,
      };
      const [sample, answer] = await Promise.all([
        server.createMessage(
          {
            messages: [
              { role: "user", content: { type: "text", text: "Sample this" } },
            ],
            maxTokens: 10,
          },
          options,
        ),
        server.elicitInput(
          {
            message: "Provide a code",
            requestedSchema: {
              type: "object",
              properties: { code: { type: "string" } },
              required: ["code"],
            },
          },
          options,
        ),
      ]);
      return {
        content: [
          {
            type: "text",
            text: `${sample.content.text}:${answer.content.code}`,
          },
        ],
      };
    }
    case "wait": {
      const aborted = new Promise((resolve) =>
        extra.signal.addEventListener(
          "abort",
          () => {
            cancelled = true;
            resolve();
          },
          { once: true },
        ),
      );
      await extra.sendNotification({
        method: "notifications/progress",
        params: {
          progressToken: params._meta.progressToken,
          progress: 1,
          total: 2,
        },
      });
      await aborted;
      return { content: [] };
    }
    case "cancelled":
      return { content: [{ type: "text", text: String(cancelled) }] };
    default:
      throw new McpError(-32602, "Unknown fixture tool");
  }
});

await server.connect(new StdioServerTransport());
process.stdin.once("end", () => {
  void server.close();
});
