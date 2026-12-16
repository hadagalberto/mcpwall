import { expect, test } from "vitest";
import { parseMessage, type Frame } from "../src/jsonrpc.js";
import { Router, type Side } from "../src/router.js";

function transparentRouter() {
  const router = new Router();
  return {
    forward(side: Side, frame: Frame) {
      const message = router.route(side, frame);
      if (message)
        expect(message.destination).toBe(
          side === "client" ? "server" : "client",
        );
      return message?.source;
    },
  };
}

function frame(body: Record<string, unknown>) {
  return parseMessage(JSON.stringify({ jsonrpc: "2.0", ...body }));
}

// JSON-RPC §5 correlates each reply with its request's original ID.
// https://www.jsonrpc.org/specification
test("isolates simultaneous equal IDs from both peers, including numeric and string IDs", () => {
  const router = transparentRouter();
  const fromClient = router.forward(
    "client",
    frame({ id: 7, method: "tools/call" }),
  );
  const fromServer = router.forward(
    "server",
    frame({ id: 7, method: "sampling/createMessage" }),
  );
  const fromString = router.forward(
    "client",
    frame({ id: "7", method: "ping" }),
  );
  const clientWireId: unknown = JSON.parse(fromClient!).id;
  const serverWireId: unknown = JSON.parse(fromServer!).id;
  const stringWireId: unknown = JSON.parse(fromString!).id;
  expect(new Set([clientWireId, serverWireId, stringWireId]).size).toBe(3);
  expect(
    router.forward("client", frame({ id: clientWireId, result: {} })),
  ).toBeUndefined();
  expect(
    router.forward(
      "server",
      frame({ id: stringWireId, result: { string: true } }),
    ),
  ).toBe('{"jsonrpc":"2.0","id":"7","result":{"string":true}}');
  expect(
    router.forward(
      "client",
      frame({
        id: serverWireId,
        error: { code: -32601, message: "unavailable" },
      }),
    ),
  ).toBe(
    '{"jsonrpc":"2.0","id":7,"error":{"code":-32601,"message":"unavailable"}}',
  );
  expect(
    router.forward(
      "server",
      frame({ id: clientWireId, result: { client: true } }),
    ),
  ).toBe('{"jsonrpc":"2.0","id":7,"result":{"client":true}}');
  expect(
    router.forward("server", frame({ id: clientWireId, result: {} })),
  ).toBeUndefined();
});

// Cancellation is scoped to the sender's in-flight request and late replies are ignored.
// https://modelcontextprotocol.io/specification/2025-11-25/basic/utilities/cancellation
test.each([
  ["client", "server"],
  ["server", "client"],
] as const)(
  "remaps cancellation from %s, clears state, and discards the late response",
  (sender, receiver) => {
    const router = transparentRouter();
    const requestId = "fixture";
    const request = frame({ id: requestId, method: "example/wait" });
    const cancelled = frame({
      method: "notifications/cancelled",
      params: { requestId, reason: "stopped" },
    });
    const wireId: unknown = JSON.parse(router.forward(sender, request)!).id;
    expect(router.forward(receiver, cancelled)).toBeUndefined();
    expect(
      router.forward(
        sender,
        frame({ method: "notifications/cancelled", params: [] }),
      ),
    ).toBeUndefined();
    const forwarded: unknown = JSON.parse(router.forward(sender, cancelled)!);
    expect(forwarded).toEqual({
      jsonrpc: "2.0",
      method: "notifications/cancelled",
      params: { requestId: wireId, reason: "stopped" },
    });
    expect(router.forward(sender, cancelled)).toBeUndefined();
    const laterId: unknown = JSON.parse(router.forward(sender, request)!).id;
    expect(laterId).not.toEqual(wireId);
    expect(
      router.forward(receiver, frame({ id: wireId, result: { stale: true } })),
    ).toBeUndefined();
    expect(
      router.forward(
        receiver,
        frame({ id: laterId, result: { current: true } }),
      ),
    ).toBe('{"jsonrpc":"2.0","id":"fixture","result":{"current":true}}');
  },
);

test("ignores initialize cancellation and maps its reply normally", () => {
  const router = transparentRouter();
  const wireId: unknown = JSON.parse(
    router.forward(
      "client",
      frame({
        id: 8,
        method: "initialize",
        params: { protocolVersion: "1900-01-01" },
      }),
    )!,
  ).id;
  expect(
    router.forward(
      "client",
      frame({ method: "notifications/cancelled", params: { requestId: 8 } }),
    ),
  ).toBeUndefined();
  // The 2025-11-25 endpoint offers a supported version for an unknown version.
  // https://modelcontextprotocol.io/specification/2025-11-25/basic/lifecycle#version-negotiation
  expect(
    router.forward(
      "server",
      frame({ id: wireId, result: { protocolVersion: "2025-11-25" } }),
    ),
  ).toBe('{"jsonrpc":"2.0","id":8,"result":{"protocolVersion":"2025-11-25"}}');
});

test.each(["client", "server"] as const)(
  "bounds pending stdio requests from %s and reuses the released capacity",
  (sender) => {
    // MCP recommends resource bounds and cleanup on cancellation. The wall's
    // budget here is 4096 requests per direction. JSON-RPC §5.1 reserves
    // -32000 for implementation-defined server errors.
    // https://modelcontextprotocol.io/specification/2025-11-25/basic/utilities/cancellation
    // https://www.jsonrpc.org/specification
    const receiver = sender === "client" ? "server" : "client";
    const router = new Router();
    const request = (id: number) => frame({ id, method: "fixture/wait" });
    for (let id = 0; id < 4096; id++)
      expect(router.route(sender, request(id))?.destination).toBe(receiver);
    const rejected = router.route(sender, request(4096));
    expect(rejected?.destination).toBe(sender);
    expect(JSON.parse(rejected!.source)).toMatchObject({
      id: 4096,
      error: { code: -32000 },
    });
    expect(router.route(receiver, request(4096))?.destination).toBe(sender);
    expect(
      router.route(
        sender,
        frame({
          method: "notifications/cancelled",
          params: { requestId: 0 },
        }),
      )?.destination,
    ).toBe(receiver);
    expect(router.route(sender, request(4096))?.destination).toBe(receiver);
  },
);

test("rejects duplicate in-flight IDs and ambiguous duplicate control fields", () => {
  const router = transparentRouter();
  router.forward("client", frame({ id: "__proto__", method: "example/wait" }));
  expect(() =>
    router.forward("client", frame({ id: "__proto__", method: "ping" })),
  ).toThrow("Duplicate in-flight request ID");
  expect(() =>
    router.forward(
      "client",
      parseMessage('{"jsonrpc":"2.0","id":2,"\\u0069d":3,"method":"ping"}'),
    ),
  ).toThrow("Duplicate JSON member");
  expect(() =>
    router.forward(
      "client",
      parseMessage(
        '{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1,"requestId":"__proto__"}}',
      ),
    ),
  ).toThrow("Duplicate JSON member");
});

test.each([null, 0.5, 9007199254740992])(
  "rejects unsupported MCP request ID %s",
  (id) => {
    // MCP requires string/integer IDs. RFC 8259 §6 defines the interoperable integer range.
    expect(() =>
      transparentRouter().forward("client", frame({ id, method: "ping" })),
    ).toThrow("Invalid MCP request ID");
  },
);

test("preserves opaque JSON, including numeric precision and unknown fields during ID rewriting", () => {
  const router = transparentRouter();
  const source = String.raw` { "params": {"id":"inside","text":"}\\\"[","n":9007199254740993,"huge":1e999}, "\u0069d" : 4, "jsonrpc":"2.0","method":"extension/example","x": [true,null,{}] } `;
  const forwarded = router.forward("client", parseMessage(source))!;
  expect(forwarded).toContain(
    String.raw`{"id":"inside","text":"}\\\"[","n":9007199254740993,"huge":1e999}`,
  );
  expect(forwarded).toContain(
    '"method":"extension/example","x": [true,null,{}]',
  );
  expect(JSON.parse(forwarded).id).not.toBe(4);
  const progress =
    ' {"jsonrpc":"2.0","method":"notifications/progress","params":{"progressToken":"fixture","progress":0.25}} ';
  expect(router.forward("server", parseMessage(progress))).toBe(progress);
  expect(
    router.forward(
      "server",
      frame({ id: null, error: { code: -32700, message: "Parse error" } }),
    ),
  ).toBe(
    '{"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"Parse error"}}',
  );
});

test("checks numeric IDs before rounding and restores valid noncanonical integers", () => {
  // RFC 8259 §6: https://www.rfc-editor.org/rfc/rfc8259.html#section-6
  // This fraction rounds to 1 in binary64. It must not alias the valid integer 1.
  const router = transparentRouter();
  const fraction = parseMessage(
    '{"jsonrpc":"2.0","id":1.0000000000000000001,"method":"ping"}',
  );
  expect(() => router.forward("client", fraction)).toThrow(
    "Invalid MCP request ID",
  );
  const integer = parseMessage(
    '{"jsonrpc":"2.0","id":100.00e-2,"method":"ping"}',
  );
  const id: unknown = JSON.parse(router.forward("client", integer)!).id;
  expect(router.forward("server", frame({ id, result: {} }))).toBe(
    '{"jsonrpc":"2.0","id":100.00e-2,"result":{}}',
  );
});

test("preserves modern version metadata and the upstream unsupported-version error", () => {
  // https://modelcontextprotocol.io/specification/2026-07-28/basic/versioning
  const router = transparentRouter();
  const params = {
    _meta: { "io.modelcontextprotocol/protocolVersion": "1900-01-01" },
  };
  const discover: { id: unknown; method: string; params: unknown } = JSON.parse(
    router.forward(
      "client",
      frame({ id: "probe", method: "server/discover", params }),
    )!,
  );
  expect(discover).toMatchObject({ method: "server/discover", params });
  const error = {
    code: -32022,
    message: "Unsupported protocol version",
    data: { supported: ["2026-07-28", "2025-11-25"], requested: "1900-01-01" },
  };
  expect(
    JSON.parse(router.forward("server", frame({ id: discover.id, error }))!),
  ).toEqual({ jsonrpc: "2.0", id: "probe", error });
});

// The subscription ID is the original listen request ID, even inside notifications and results.
// https://modelcontextprotocol.io/specification/2026-07-28/basic/patterns/subscriptions
test("correlates modern subscription notifications, completions and server-side cancellations", () => {
  const router = transparentRouter();
  const subscriptionKey = "io.modelcontextprotocol/subscriptionId";
  const listen = (id: string) =>
    frame({
      id,
      method: "subscriptions/listen",
      params: {
        _meta: { "io.modelcontextprotocol/protocolVersion": "2026-07-28" },
      },
    });
  const first: { id: unknown } = JSON.parse(
    router.forward("client", listen("first"))!,
  );
  const second: { id: unknown } = JSON.parse(
    router.forward("client", listen("second"))!,
  );
  const ack = (id: unknown) =>
    frame({
      method: "notifications/subscriptions/acknowledged",
      params: { _meta: { [subscriptionKey]: id }, notifications: {} },
    });
  expect(
    JSON.parse(router.forward("server", ack(first.id))!).params._meta,
  ).toEqual({ [subscriptionKey]: "first" });
  expect(
    JSON.parse(router.forward("server", ack(second.id))!).params._meta,
  ).toEqual({ [subscriptionKey]: "second" });
  const complete = frame({
    id: first.id,
    result: { resultType: "complete", _meta: { [subscriptionKey]: first.id } },
  });
  expect(JSON.parse(router.forward("server", complete)!)).toMatchObject({
    id: "first",
    result: { resultType: "complete", _meta: { [subscriptionKey]: "first" } },
  });
  expect(router.forward("server", ack(first.id))).toBeUndefined();
  const end = frame({
    method: "notifications/cancelled",
    params: { requestId: second.id },
  });
  expect(JSON.parse(router.forward("server", end)!).params).toEqual({
    requestId: "second",
  });
  expect(router.forward("server", ack(second.id))).toBeUndefined();
});
