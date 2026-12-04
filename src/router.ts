import { isObject, type Frame } from "./jsonrpc.js";
import { members, rewrite, type Span } from "./json-spans.js";

export type Side = "client" | "server";
type Id = string | number;
const subscriptionKey = "io.modelcontextprotocol/subscriptionId";

interface Pending {
  original: Id;
  originalSource: string;
  forwarded: string;
  method: string;
}

class PendingRequests {
  readonly original = new Map<Id, Pending>();
  readonly forwarded = new Map<Id, Pending>();

  add(pending: Pending): void {
    if (this.original.has(pending.original))
      throw new Error("Duplicate in-flight request ID");
    this.original.set(pending.original, pending);
    this.forwarded.set(pending.forwarded, pending);
  }

  remove(pending: Pending): void {
    this.original.delete(pending.original);
    this.forwarded.delete(pending.forwarded);
  }
}

function significantDigits(digits: string): string {
  let end = digits.length;
  while (digits[end - 1] === "0") end--;
  return digits.slice(0, end);
}

function sourceId(value: unknown, source: string): value is Id {
  if (typeof value === "string") return true;
  if (typeof value !== "number" || !Number.isSafeInteger(value)) return false;

  // Check the token as well: JSON.parse can round a fraction to a safe integer.
  const [coefficient = "", exponent = "0"] = source.toLowerCase().split("e");
  const [integer = "", fraction = ""] = coefficient.replace("-", "").split(".");
  const digits = (integer + fraction).replace(/^0+/, "");
  if (value === 0) return digits === "";
  const expected = String(Math.abs(value));
  return (
    digits.length + Number(exponent) - fraction.length === expected.length &&
    significantDigits(digits) === significantDigits(expected)
  );
}

export class Router {
  private nextId = 0n;
  private readonly client = new PendingRequests();
  private readonly server = new PendingRequests();

  forward(side: Side, frame: Frame): string | undefined {
    const { source, message } = frame;
    const envelope = members(source);
    const outgoing = this[side];
    const incoming = side === "client" ? this.server : this.client;

    if (frame.kind === "request") {
      const span = envelope.get("id")!;
      const originalSource = source.slice(span.start, span.end);
      const { id, method } = frame.message;
      if (!sourceId(id, originalSource))
        throw new Error("Invalid MCP request ID");
      const forwarded = String(++this.nextId);
      outgoing.add({ original: id, originalSource, forwarded, method });
      return rewrite(source, [{ span, value: JSON.stringify(forwarded) }]);
    }

    const subscriptionMember = (body: Span | undefined) => {
      if (!body) return undefined;
      const meta = members(source, body.start).get("_meta");
      return meta && members(source, meta.start).get(subscriptionKey);
    };

    if (frame.kind === "notification") {
      const params = envelope.get("params");
      if (message.method === "notifications/cancelled") {
        if (!params || !isObject(message.params)) return undefined;
        const span = members(source, params.start).get("requestId");
        const id = message.params.requestId;
        if (!span || !sourceId(id, source.slice(span.start, span.end)))
          return undefined;
        const subscription =
          side === "server" ? incoming.forwarded.get(id) : undefined;
        if (subscription?.method === "subscriptions/listen") {
          incoming.remove(subscription);
          return rewrite(source, [
            { span, value: subscription.originalSource },
          ]);
        }
        const pending = outgoing.original.get(id);
        if (!pending || pending.method === "initialize") return undefined;
        outgoing.remove(pending);
        return rewrite(source, [
          { span, value: JSON.stringify(pending.forwarded) },
        ]);
      }
      if (
        side === "server" &&
        isObject(message.params) &&
        isObject(message.params._meta) &&
        Object.hasOwn(message.params._meta, subscriptionKey)
      ) {
        const id = message.params._meta[subscriptionKey];
        const pending =
          typeof id === "string" ? incoming.forwarded.get(id) : undefined;
        if (pending?.method !== "subscriptions/listen") return undefined;
        return rewrite(source, [
          { span: subscriptionMember(params)!, value: pending.originalSource },
        ]);
      }
      return source;
    }

    const id = frame.message.id;
    if (id === null || id === undefined)
      return frame.kind === "error" ? source : undefined;
    const pending = incoming.forwarded.get(id);
    if (!pending) return undefined;
    incoming.remove(pending);
    const edits = [
      { span: envelope.get("id")!, value: pending.originalSource },
    ];
    if (pending.method === "subscriptions/listen" && frame.kind === "success") {
      const span = subscriptionMember(envelope.get("result"));
      if (span) edits.push({ span, value: pending.originalSource });
    }
    return rewrite(source, edits);
  }
}
