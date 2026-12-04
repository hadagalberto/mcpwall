import { expect, test } from "vitest";
import { readFrames } from "../src/framing.js";

const ping = '{"jsonrpc":"2.0","method":"ping"}';

async function collect(parts: Buffer[], bytes?: number) {
  const frames = [];
  for await (const frame of readFrames(parts, bytes)) frames.push(frame);
  return frames;
}

// https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/stdio
// RFC 8259 §§7–8.1: https://www.rfc-editor.org/rfc/rfc8259.html
test("continues across arbitrary byte boundaries, including UTF-8 and CRLF", async () => {
  const unicode =
    '{"jsonrpc":"2.0","method":"café🌱","params":{"text":"a\\nb"}}';
  const input = Buffer.from(`${unicode}\r\n${ping}\n`);
  const frames = await collect(
    Array.from(input, (byte) => Buffer.from([byte])),
  );
  expect(frames.map((frame) => frame.source)).toEqual([unicode, ping]);
  expect(frames[0]?.message).toMatchObject({
    method: "café🌱",
    params: { text: "a\nb" },
  });
});

test("reads multiple frames in one chunk and excludes the delimiter from the limit", async () => {
  expect(
    await collect([Buffer.from(`${ping}\n${ping}\n`)], ping.length),
  ).toHaveLength(2);
  expect(
    await collect([Buffer.from(`${ping}\r`), Buffer.from("\n")], ping.length),
  ).toHaveLength(1);
});

test("accepts a multi-megabyte frame at the configured byte limit", async () => {
  const text = "λ".repeat(2 * 1024 * 1024);
  const line = `{"jsonrpc":"2.0","id":1,"result":"${text}"}`;
  const data = Buffer.from(line + "\n");
  const frames = await collect(
    [data.subarray(0, 33), data.subarray(33)],
    data.length - 1,
  );
  expect(frames[0]?.message).toEqual({ jsonrpc: "2.0", id: 1, result: text });
});

test("rejects a partial frame before pulling more chunks", async () => {
  // 'é' encodes to two bytes. A peer can exceed the cap without a newline.
  async function readSlowPeer() {
    function* slowPeer() {
      yield Buffer.from("éé");
      yield Buffer.from("é");
      throw new Error("read beyond the configured limit");
    }
    for await (const frame of readFrames(slowPeer(), 5)) {
      throw new Error(`Unexpected frame: ${frame.kind}`);
    }
  }
  await expect(readSlowPeer()).rejects.toThrow("Frame exceeds 5 bytes");
});

test("rejects oversized complete frames by byte length", async () => {
  await expect(
    collect([Buffer.from(ping + "\n")], ping.length - 1),
  ).rejects.toThrow("Frame exceeds");
});

test("treats EOF without a newline as a truncated frame", async () => {
  await expect(collect([Buffer.from(ping)])).rejects.toThrow(
    "Incomplete frame at EOF",
  );
  expect(await collect([])).toEqual([]);
});

test("rejects malformed UTF-8 before parsing or forwarding", async () => {
  const prefix = Buffer.from('{"jsonrpc":"2.0","method":"');
  const bytes = Buffer.concat([
    prefix,
    Buffer.from([0xc0, 0xaf]),
    Buffer.from('"}\n'),
  ]);
  await expect(collect([bytes])).rejects.toThrow("Invalid UTF-8");
});

test.each(["{bad}\n", "\n", '{"jsonrpc":"2.0",\n"method":"ping"}\n'])(
  "rejects malformed JSON or embedded LF in %j",
  async (input) => {
    await expect(collect([Buffer.from(input)])).rejects.toThrow(
      "Malformed JSON",
    );
  },
);

test("rejects an invalid limit", async () => {
  await expect(collect([], 0)).rejects.toThrow("Invalid frame byte limit");
});

test("accepts an MCP error without an ID when the endpoint cannot identify the request", async () => {
  // MCP permits omitting an unreadable response ID. See Error Responses in
  // https://modelcontextprotocol.io/specification/2026-07-28/basic#error-responses
  const line =
    '{"jsonrpc":"2.0","error":{"code":-32700,"message":"Parse error"}}';
  const frames = await collect([Buffer.from(line + "\n")]);
  expect(frames).toEqual([
    {
      kind: "error",
      source: line,
      message: {
        jsonrpc: "2.0",
        error: { code: -32700, message: "Parse error" },
      },
    },
  ]);
});
