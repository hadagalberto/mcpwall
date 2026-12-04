import { createInterface } from "node:readline";
import process from "node:process";

const seen = [];
const send = (body) =>
  process.stdout.write(JSON.stringify({ jsonrpc: "2.0", ...body }) + "\n");
const tool = (name) => ({ name, inputSchema: { type: "object" } });

for await (const line of createInterface({ input: process.stdin })) {
  const { id, method, params } = JSON.parse(line);
  if (method === "tools/list") {
    const result =
      params?.cursor === "second"
        ? {
            tools: [
              tool("echo"),
              tool("approve"),
              tool("еcho"),
              tool("hidden"),
            ],
          }
        : {
            tools: [tool("hidden")],
            nextCursor: "second",
            _meta: { extra: true },
          };
    send({ id, result });
  } else if (method === "tools/call") {
    seen.push(params.name);
    if (id !== undefined) send({ id, result: { received: params } });
  } else if (method === "tasks/result") {
    // Echo the task ID as the deferred CallToolResult text.
    send({ id, result: { content: [{ type: "text", text: params.taskId }] } });
  }
}
send({ method: "fixture/seen", params: { calls: seen } });
