import fc from "fast-check";
import { expect, test } from "vitest";
import { readFrames } from "../src/framing.js";
import { parseMessage } from "../src/jsonrpc.js";

const text = fc.oneof(
  fc.string({ maxLength: 64 }),
  fc.constantFrom("ação 🌱", "line\r\nbreak", "\u0000", "\u2028", "\ud800"),
);
const id = fc.oneof(text, fc.integer(), fc.constant(null));
const json = fc.jsonValue({ maxDepth: 3, depthSize: "small" });
const object = fc.dictionary(text, json, { maxKeys: 4 });
const params = fc.oneof(object, fc.array(json, { maxLength: 5 }));

// Build labelled examples by construction from JSON-RPC 2.0 §§4–5.
// Extensions exercise transparent handling without deciding message kind.
// https://www.jsonrpc.org/specification
const messages = fc.oneof(
  fc.record({ method: text, params, id, extension: json }).map((message) => ({
    kind: "request",
    message: { jsonrpc: "2.0", ...message },
  })),
  fc.record({ method: text, params, extension: json }).map((message) => ({
    kind: "notification",
    message: { jsonrpc: "2.0", ...message },
  })),
  fc.record({ id, result: json, extension: json }).map((message) => ({
    kind: "success",
    message: { jsonrpc: "2.0", ...message },
  })),
  fc
    .record({
      id,
      error: fc.record({ code: fc.integer(), message: text, data: json }),
    })
    .map((message) => ({
      kind: "error",
      message: { jsonrpc: "2.0", ...message },
    })),
);

const splits = fc.array(fc.nat(), { maxLength: 40 });

function chunks(bytes: Buffer, positions: number[]): Buffer[] {
  const offsets = positions.map((value) => value % (bytes.length + 1));
  offsets.sort((left, right) => left - right);
  return [0, ...offsets].map((start, index) =>
    bytes.subarray(start, offsets[index] ?? bytes.length),
  );
}

// Use the native JSON decoder as the value oracle. JSON.stringify writes
// numbers such as negative zero using their wire spelling, in this case 0.
function withSource({ kind, message }: { kind: string; message: object }) {
  const source = JSON.stringify(message);
  return { kind, source, message: JSON.parse(source) as unknown };
}

test("fuzzes all four JSON-RPC envelopes and preserves their original source", () => {
  fc.assert(
    fc.property(messages, (entry) => {
      const expected = withSource(entry);
      expected.source = " \t" + expected.source + " ";
      expect(parseMessage(expected.source)).toEqual(expected);
    }),
    { numRuns: 1000 },
  );
});

test("rejects generated JSON-RPC envelopes with a forbidden field or type", () => {
  // JSON-RPC 2.0 §§4–5 define these invalid combinations. MCP stdio adds the
  // single message requirement, so even a batch of otherwise valid messages fails.
  // https://www.jsonrpc.org/specification
  // https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/stdio
  fc.assert(
    fc.property(text, id, json, (method, requestId, value) => {
      const request = { jsonrpc: "2.0", method, id: requestId };
      const reply = { jsonrpc: "2.0", id: requestId };
      const error = { code: -32602, message: method };
      const invalid = [
        { ...request, jsonrpc: "1.0" },
        { ...request, id: [requestId] },
        { ...request, method: { name: method } },
        { ...request, params: method },
        { ...request, result: value },
        { ...reply, result: value, error },
        { ...reply, error: { ...error, code: "-32602" } },
        { ...reply, error: { ...error, code: 0.5 } },
        { ...reply, error: { ...error, message: false } },
        { jsonrpc: "2.0", result: value },
        [request],
      ];
      for (const message of invalid)
        expect(() => parseMessage(JSON.stringify(message))).toThrow(
          "Invalid JSON-RPC 2.0 message",
        );
      expect(() => parseMessage(JSON.stringify(request) + ",")).toThrow(
        "Malformed JSON",
      );
    }),
    { numRuns: 500 },
  );
});

test("reassembles valid UTF-8 messages independently of byte chunk boundaries", async () => {
  // MCP stdio uses LF-delimited UTF-8. For CRLF, the optional CR is part of
  // the delimiter for this repository's byte limit (SPEC.md).
  // https://modelcontextprotocol.io/specification/2025-11-25/basic/transports#stdio
  await fc.assert(
    fc.asyncProperty(
      fc.array(fc.tuple(messages, fc.constantFrom("\n", "\r\n")), {
        minLength: 1,
        maxLength: 8,
      }),
      splits,
      async (examples, offsets) => {
        const expected = examples.map(([entry]) => withSource(entry));
        const max = Math.max(
          ...expected.map(({ source }) => Buffer.byteLength(source)),
        );
        const input = Buffer.from(
          expected
            .map(({ source }, index) => source + examples[index]![1])
            .join(""),
        );
        const actual = [];
        for await (const frame of readFrames(chunks(input, offsets), max))
          actual.push(frame);
        expect(actual).toEqual(expected);
      },
    ),
    { numRuns: 400 },
  );
});

const invalidBytes = fc.constantFrom(
  Buffer.from([0x80]), // Lone continuation.
  Buffer.from([0xc0, 0xaf]), // Overlong ASCII.
  Buffer.from([0xed, 0xa0, 0x80]), // UTF-16 surrogate.
  Buffer.from([0xf4, 0x90, 0x80, 0x80]), // Above U+10FFFF.
  Buffer.from([0xe2, 0x82]), // Missing continuation.
);

test("rejects damaged, oversized and unterminated frames after a valid frame", async () => {
  // RFC 3629 §4 disallows each sequence above. Putting it inside a string
  // detects silent replacement with U+FFFD, which would otherwise parse.
  // https://www.rfc-editor.org/rfc/rfc3629.html#section-4
  await fc.assert(
    fc.asyncProperty(
      text,
      invalidBytes,
      splits,
      async (input, invalid, offsets) => {
        const valid = '{"jsonrpc":"2.0","method":"before"}';
        const prefix =
          '{"jsonrpc":"2.0","method":"' + JSON.stringify(input).slice(1, -1);
        const suffix = '"}';
        const max = Buffer.byteLength(prefix + suffix) + valid.length + 4;
        const vectors = [
          {
            bytes: Buffer.concat([
              Buffer.from(prefix),
              invalid,
              Buffer.from(suffix + "\n"),
            ]),
            failure: "Invalid UTF-8",
            trailing: true,
          },
          {
            // Padding is valid inside the string but exceeds the cap even
            // without a delimiter. The next frame must never be returned.
            bytes: Buffer.from(prefix + "é".repeat(max) + suffix + "\r\n"),
            failure: "Frame exceeds",
            trailing: true,
          },
          {
            bytes: Buffer.from(prefix + suffix),
            failure: "Incomplete frame at EOF",
            trailing: false,
          },
        ];
        for (const { bytes, failure, trailing } of vectors) {
          const wire = Buffer.concat([
            Buffer.from(valid + "\n"),
            bytes,
            Buffer.from(trailing ? valid + "\n" : ""),
          ]);
          const frames = readFrames(chunks(wire, offsets), max);
          expect(await frames.next()).toEqual({
            done: false,
            value: {
              kind: "notification",
              source: valid,
              message: { jsonrpc: "2.0", method: "before" },
            },
          });
          await expect(frames.next()).rejects.toThrow(failure);
          expect(await frames.next()).toMatchObject({ done: true });
        }
      },
    ),
    { numRuns: 400 },
  );
});
