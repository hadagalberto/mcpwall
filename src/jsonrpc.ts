export const MCP_REVISION = "2026-07-28";
export const MCP_PREVIOUS_REVISION = "2025-11-25";

export type JsonObject = Record<string, unknown>;
export type JsonRpcId = string | number | null;

interface Message extends JsonObject {
  jsonrpc: "2.0";
}

export interface Request extends Message {
  method: string;
  id: JsonRpcId;
  params?: JsonObject | unknown[];
}

export interface Notification extends Message {
  method: string;
  params?: JsonObject | unknown[];
}

export interface Success extends Message {
  id: JsonRpcId;
  result: unknown;
}

export interface Failure extends Message {
  id?: JsonRpcId;
  error: JsonObject & { code: number; message: string; data?: unknown };
}

export type Frame = { source: string } & (
  | { kind: "request"; message: Request }
  | { kind: "notification"; message: Notification }
  | { kind: "success"; message: Success }
  | { kind: "error"; message: Failure }
);

export function isObject(value: unknown): value is JsonObject {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isId(value: unknown): value is JsonRpcId {
  return (
    value === null ||
    typeof value === "string" ||
    (typeof value === "number" && Number.isFinite(value))
  );
}

/** Parse one JSON-RPC 2.0 message. MCP stdio carries individual messages, never batches. */
export function parseMessage(
  source: string,
  options: { allowMissingErrorId?: boolean } = {},
): Frame {
  let message: unknown;
  try {
    message = JSON.parse(source);
  } catch {
    throw new Error("Malformed JSON");
  }
  if (isObject(message) && message.jsonrpc === "2.0") {
    const hasId = Object.hasOwn(message, "id");
    const hasResult = Object.hasOwn(message, "result");
    const hasError = Object.hasOwn(message, "error");
    if (Object.hasOwn(message, "method")) {
      const validParams =
        !Object.hasOwn(message, "params") ||
        Array.isArray(message.params) ||
        isObject(message.params);
      if (
        typeof message.method === "string" &&
        validParams &&
        !hasResult &&
        !hasError
      ) {
        if (!hasId)
          return {
            kind: "notification",
            source,
            message: message as Notification,
          };
        if (isId(message.id))
          return { kind: "request", source, message: message as Request };
      }
    } else {
      const validId = hasId && isId(message.id);
      if (validId && hasResult && !hasError)
        return { kind: "success", source, message: message as Success };
      if (
        hasError &&
        !hasResult &&
        (validId || (!hasId && options.allowMissingErrorId)) &&
        isObject(message.error) &&
        Number.isInteger(message.error.code) &&
        typeof message.error.message === "string"
      ) {
        return { kind: "error", source, message: message as Failure };
      }
    }
  }
  throw new Error("Invalid JSON-RPC 2.0 message");
}
