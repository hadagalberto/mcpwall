import type { IncomingMessage, ServerResponse } from "node:http";
import { members } from "./json-spans.js";
import { isObject, MCP_REVISION, type Frame } from "./jsonrpc.js";

export const sessionHeader = "mcp-session-id";
export const versionHeader = "mcp-protocol-version";
export const cursorHeader = "last-event-id";
export const sse = "text/event-stream";
export const json = "application/json";
export const postAccept = `${json}, ${sse}`;

export function failure(
  id: unknown,
  code: number,
  message: string,
  data?: object,
): string {
  return JSON.stringify({ jsonrpc: "2.0", id, error: { code, message, data } });
}

export function mediaType(
  value: string | null | undefined,
): string | undefined {
  return value?.split(";", 1)[0]?.trim().toLowerCase();
}

export function accepts(value: string | undefined, type: string): boolean {
  return !!value?.split(",").some((entry) => {
    const [media, ...parameters] = entry.trim().toLowerCase().split(";");
    return (
      media?.trim() === type &&
      !parameters.some((parameter) =>
        /^q\s*=\s*0(?:\.0*)?\s*$/.test(parameter.trim()),
      )
    );
  });
}

export class HttpError extends Error {
  constructor(
    readonly status: number,
    message: string,
  ) {
    super(message);
  }
}

export function reply(
  response: ServerResponse,
  status: number,
  body?: string,
): void {
  response
    .writeHead(status, {
      "Cache-Control": "no-store",
      ...(body !== undefined && {
        "Content-Type": json,
        "X-Content-Type-Options": "nosniff",
      }),
    })
    .end(body);
}

export function readPost(
  request: IncomingMessage,
  max: number,
  timeout: number,
): Promise<string> {
  return new Promise((resolve, reject) => {
    if (Number(request.headers["content-length"]) > max) {
      reject(new HttpError(413, "HTTP body limit exceeded"));
      return;
    }
    const body = new BoundedBytes(max);
    const timer = setTimeout(
      () => stop(new HttpError(408, "HTTP body deadline exceeded")),
      timeout,
    );
    function clear() {
      clearTimeout(timer);
      request.off("data", data).off("end", end).off("close", closed);
    }
    function stop(error: Error) {
      clear();
      request.pause();
      reject(error);
    }
    function closed() {
      stop(new HttpError(400, "Incomplete HTTP request"));
    }
    function data(chunk: Buffer) {
      if (!body.append(chunk))
        stop(new HttpError(413, "HTTP body limit exceeded"));
    }
    function end() {
      clear();
      try {
        resolve(body.decode());
      } catch {
        reject(new HttpError(400, "Invalid UTF-8"));
      }
    }
    request.on("data", data).once("end", end).once("close", closed);
  });
}

function decode(bytes: Uint8Array): string {
  try {
    return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(
      bytes,
    );
  } catch {
    throw new Error("Invalid UTF-8");
  }
}

class BoundedBytes {
  private buffer = Buffer.alloc(0);
  length = 0;

  constructor(private readonly maximum: number) {}

  append(bytes: Uint8Array): boolean {
    const total = this.length + bytes.length;
    if (total > this.maximum) return false;
    if (total > this.buffer.length) {
      const next = Buffer.allocUnsafe(
        Math.min(this.maximum, Math.max(total, 1024, this.buffer.length * 2)),
      );
      this.buffer.copy(next, 0, 0, this.length);
      this.buffer = next;
    }
    this.buffer.set(bytes, this.length);
    this.length = total;
    return true;
  }

  decode(): string {
    return decode(this.buffer.subarray(0, this.length));
  }
}

async function* bodyChunks(
  body: ReadableStream<Uint8Array>,
): AsyncGenerator<Uint8Array> {
  const reader = body.getReader();
  try {
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      yield value;
    }
  } finally {
    void reader.cancel().catch(() => {});
    reader.releaseLock();
  }
}

export async function readJson(
  response: Response,
  max: number,
): Promise<string> {
  const body = response.body;
  if (!body) throw new Error("Missing upstream body");
  const bytes = new BoundedBytes(max);
  for await (const chunk of bodyChunks(body)) {
    if (!bytes.append(chunk)) throw new Error("Upstream body limit exceeded");
  }
  return bytes.decode();
}

interface Event {
  id?: string;
  retry?: number;
  source?: string;
}

// https://html.spec.whatwg.org/multipage/server-sent-events.html#event-stream-interpretation
export async function* readEvents(
  body: ReadableStream<Uint8Array>,
  max: number,
): AsyncGenerator<Event> {
  let lines: string[] = [];
  const lineBytes = new BoundedBytes(max + 1024);
  let eventBytes = 0;
  let event = "";
  let id: string | undefined;
  let retry: number | undefined;
  let first = true;
  let skipLF = false;
  for await (const chunk of bodyChunks(body)) {
    const bytes = Buffer.from(chunk.buffer, chunk.byteOffset, chunk.byteLength);
    for (let start = 0; start < bytes.length;) {
      if (skipLF && bytes[start] === 10) start++;
      skipLF = false;
      if (start === bytes.length) break;
      let end = start;
      while (end < bytes.length && bytes[end] !== 10 && bytes[end] !== 13)
        end++;
      const part = bytes.subarray(start, end);
      // Allow framing overhead in addition to a full JSON-RPC message.
      if (
        eventBytes + lineBytes.length + part.length > max + 1024 ||
        !lineBytes.append(part)
      )
        throw new Error("Upstream SSE event limit exceeded");
      if (end === bytes.length) break;
      skipLF = bytes[end] === 13;
      start = end + 1;
      let line = lineBytes.decode();
      if (first) line = line.replace(/^\uFEFF/, "");
      first = false;
      if (line && !line.startsWith(":")) eventBytes += lineBytes.length + 1;
      lineBytes.length = 0;
      if (!line) {
        const source = lines.join("\n");
        if (Buffer.byteLength(source) > max)
          throw new Error("Upstream SSE data limit exceeded");
        if (!event || event === "message")
          yield {
            ...(id !== undefined && { id }),
            ...(retry !== undefined && { retry }),
            ...(source && { source }),
          };
        eventBytes = 0;
        lines = [];
        event = "";
        id = undefined;
        retry = undefined;
        continue;
      }
      const colon = line.indexOf(":");
      const field = colon < 0 ? line : line.slice(0, colon);
      const value = colon < 0 ? "" : line.slice(colon + 1).replace(/^ /, "");
      if (field === "data") lines.push(value);
      if (field === "event") event = value;
      if (field === "id" && !value.includes("\0")) id = value;
      if (field === "retry" && /^\d+$/.test(value)) retry = Number(value);
    }
  }
}

const protocolKey = "io.modelcontextprotocol/protocolVersion";

export function bodyVersion(frame: Frame): unknown {
  const params = frame.message.params;
  if (isObject(params) && isObject(params._meta))
    return params._meta[protocolKey];
  return undefined;
}

export function validateModern(
  frame: Frame,
  request: IncomingMessage,
): Headers | undefined {
  const headers = new Headers();
  headers.set(versionHeader, MCP_REVISION);
  if (frame.kind === "notification")
    return frame.message.method === "notifications/cancelled"
      ? undefined
      : headers;
  if (
    frame.kind !== "request" ||
    bodyVersion(frame) !== MCP_REVISION ||
    request.headers[versionHeader] !== MCP_REVISION
  )
    return;
  // Disallow ambiguous copies of the fields that drive routing and policy.
  const params = members(frame.source).get("params");
  if (!params) return;
  const meta = members(frame.source, params.start).get("_meta");
  if (!meta) return;
  members(frame.source, meta.start);
  const { method } = frame.message;
  if (!headerValue(method) || request.headers["mcp-method"] !== method) return;
  if (request.headersDistinct["mcp-method"]?.length !== 1) return;
  headers.set("mcp-method", method);
  const nameField =
    method === "resources/read"
      ? "uri"
      : method === "tools/call" || method === "prompts/get"
        ? "name"
        : undefined;
  if (nameField) {
    const body = frame.message.params;
    const name = isObject(body) ? body[nameField] : undefined;
    const mirrored = request.headers["mcp-name"];
    if (
      typeof name !== "string" ||
      typeof mirrored !== "string" ||
      request.headersDistinct["mcp-name"]?.length !== 1 ||
      decodeHeader(mirrored) !== name
    )
      return;
    headers.set("mcp-name", mirrored);
  }
  for (const [name, value] of Object.entries(request.headers)) {
    if (!name.startsWith("mcp-param-")) continue;
    if (
      typeof value !== "string" ||
      request.headersDistinct[name]?.length !== 1 ||
      decodeHeader(value) === undefined
    )
      return;
    // Unknown custom headers belong to the ultimate HTTP server, which has the schema.
    headers.set(name, value);
  }
  return headers;
}

function headerValue(value: string): boolean {
  return value.trim() === value && /^[\x20-\x7e\t]*$/.test(value);
}

function decodeHeader(value: string): string | undefined {
  if (!headerValue(value)) return;
  if (!value.startsWith("=?base64?") || !value.endsWith("?=")) return value;
  const encoded = value.slice("=?base64?".length, -2);
  const bytes = Buffer.from(encoded, "base64");
  if (bytes.toString("base64") !== encoded) return;
  try {
    return decode(bytes);
  } catch {
    return undefined;
  }
}
