import { describe, expect, test } from "vitest";
import { parseMessage } from "../src/jsonrpc.js";

describe("JSON-RPC 2.0 envelope", () => {
  // JSON-RPC 2.0 §§4–6: https://www.jsonrpc.org/specification
  test.each([
    [
      '{"jsonrpc":"2.0","method":"subtract","params":[42,23],"id":1}',
      "request",
    ],
    [
      '{"jsonrpc":"2.0","method":"update","params":{"value":7},"id":""}',
      "request",
    ],
    ['{"jsonrpc":"2.0","method":"update","id":null}', "request"],
    ['{"jsonrpc":"2.0","method":"update","id":1.5}', "request"],
    ['{"jsonrpc":"2.0","method":"update"}', "notification"],
    ['{"jsonrpc":"2.0","result":19,"id":1}', "success"],
    ['{"jsonrpc":"2.0","result":null,"id":"a"}', "success"],
    [
      '{"jsonrpc":"2.0","error":{"code":-32700,"message":"Parse error"},"id":null}',
      "error",
    ],
    [
      '{"jsonrpc":"2.0","error":{"code":-32601,"message":"Unknown","data":false},"id":"a"}',
      "error",
    ],
  ])("classifies %s", (source, kind) => {
    expect(parseMessage(source)).toMatchObject({
      kind,
      message: JSON.parse(source),
    });
  });

  test.each([
    "null",
    "5",
    "[]",
    '{"jsonrpc":"1.0","method":"ping"}',
    '{"method":"ping"}',
    '{"jsonrpc":"2.0","method":1}',
    '{"jsonrpc":"2.0","method":"ping","params":null}',
    '{"jsonrpc":"2.0","method":"ping","params":2}',
    '{"jsonrpc":"2.0","method":"ping","id":false}',
    '{"jsonrpc":"2.0","method":"ping","result":{}}',
    '{"jsonrpc":"2.0","method":"ping","error":{}}',
    '{"jsonrpc":"2.0","result":{}}',
    '{"jsonrpc":"2.0","id":1}',
    '{"jsonrpc":"2.0","id":1,"result":{},"error":{"code":0,"message":"bad"}}',
    '{"jsonrpc":"2.0","id":1,"error":[]}',
    '{"jsonrpc":"2.0","id":1,"error":{"code":0.5,"message":"bad"}}',
    '{"jsonrpc":"2.0","id":1,"error":{"code":0,"message":7}}',
    '{"jsonrpc":"2.0","error":{"code":-32700,"message":"Parse error"}}',
    '{"jsonrpc":"2.0","id":1e999,"method":"ping"}',
  ])("rejects invalid envelope %s", (source) => {
    expect(() => parseMessage(source)).toThrow("Invalid JSON-RPC 2.0 message");
  });

  test("separates malformed JSON from invalid envelopes", () => {
    expect(() => parseMessage('{"jsonrpc":')).toThrow("Malformed JSON");
  });
});
