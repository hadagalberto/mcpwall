import { createInterface } from "node:readline";

for await (const line of createInterface({ input: process.stdin })) {
  const { id, params } = JSON.parse(line);
  const response = {
    jsonrpc: "2.0",
    id,
    result: { content: [{ type: "text", text: params.arguments.text }] },
  };
  await new Promise((resolve, reject) =>
    process.stdout.write(JSON.stringify(response) + "\n", (error) =>
      error ? reject(error) : resolve(),
    ),
  );
}
