import { randomUUID } from "node:crypto";
import { once } from "node:events";
import {
  createServer,
  type IncomingMessage,
  type ServerResponse,
} from "node:http";
import { isIP } from "node:net";
import type { ApprovalSession } from "./approval.js";
import { HttpSession, type HttpSessionOptions } from "./http-session.js";
import {
  accepts,
  bodyVersion,
  cursorHeader,
  failure,
  HttpError,
  json,
  mediaType,
  readPost,
  reply,
  sessionHeader,
  sse,
  validateModern,
  versionHeader,
} from "./http-wire.js";
import { sha256 } from "./jcs.js";
import {
  MCP_PREVIOUS_REVISION,
  MCP_REVISION,
  parseMessage,
} from "./jsonrpc.js";
import { write, type ProxyExit, type ProxyIO } from "./proxy.js";

const legacyVersions = [MCP_PREVIOUS_REVISION, "2025-06-18", "2025-03-26"];
const maxSessions = 16;
const maxReading = 64;

interface ServeOptions extends Omit<HttpSessionOptions, "stderr" | "approval"> {
  host: string;
  port: number;
  interrupt?: AbortSignal;
  approval?: (owner: string) => ApprovalSession;
}

export async function runServe(
  io: ProxyIO,
  options: ServeOptions,
): Promise<ProxyExit> {
  const sessions = new Map<string, HttpSession>();
  const allowedHosts = new Set<string>();
  const allowedOrigins = new Set<string>();
  let closing = false;
  let reading = 0;
  const stderrError = () => {}; // Diagnostic output does not determine protocol success.
  io.stderr.on("error", stderrError);
  const server = createServer(
    {
      headersTimeout: options.timeoutMs,
      requestTimeout: options.timeoutMs,
      connectionsCheckingInterval: 1000,
    },
    (req, res) => {
      req.on("error", () => {});
      res.on("error", () => {});
      void handle(req, res).catch((error: unknown) => {
        if (res.destroyed) return;
        if (res.headersSent) {
          res.destroy();
          return;
        }
        const httpError =
          error instanceof HttpError
            ? error
            : new HttpError(400, "Invalid MCP HTTP request");
        if (!req.complete) res.setHeader("Connection", "close");
        reply(
          res,
          httpError.status,
          failure(undefined, -32600, httpError.message),
        );
      });
    },
  );
  server.maxConnections = 128;
  server.maxRequestsPerSocket = 128;
  server.on("checkContinue", (_req, res) => reply(res, 417));
  const close = () => {
    if (closing) return;
    closing = true;
    server.close();
    server.closeAllConnections();
  };

  async function handle(
    req: IncomingMessage,
    res: ServerResponse,
  ): Promise<void> {
    const origin = req.headers.origin;
    if (
      !allowedHosts.has(req.headers.host?.toLowerCase() ?? "") ||
      (origin !== undefined && !allowedOrigins.has(origin)) ||
      [
        "host",
        "origin",
        "authorization",
        sessionHeader,
        cursorHeader,
        versionHeader,
      ].some((name) => (req.headersDistinct[name]?.length ?? 0) > 1)
    ) {
      throw new HttpError(403, "Untrusted Host or Origin");
    }
    if (req.url !== "/mcp") throw new HttpError(404, "Unknown endpoint");
    const owner = sha256(
      JSON.stringify([
        req.socket.remoteAddress,
        origin,
        req.headers.authorization,
      ]),
    );
    const sessionId = req.headers[sessionHeader];
    const headerVersion = req.headers[versionHeader];
    if (Array.isArray(headerVersion))
      throw new HttpError(400, "Invalid MCP protocol version header");
    if (req.method !== "POST" && headerVersion === MCP_REVISION) {
      res.setHeader("Allow", "POST");
      reply(res, 405);
      return;
    }
    let session =
      typeof sessionId === "string" ? sessions.get(sessionId) : undefined;
    if (
      sessionId !== undefined &&
      (!session ||
        !session.initialized ||
        session.owner !== owner ||
        session.modern)
    ) {
      throw new HttpError(404, "Unknown MCP session");
    }
    if (session && headerVersion && headerVersion !== session.version)
      throw new HttpError(400, "MCP version differs from session version");
    if (req.method === "GET") {
      if (!session) throw new HttpError(400, "Mcp-Session-Id is required");
      if (!accepts(req.headers.accept, sse))
        throw new HttpError(406, "Accept must include text/event-stream");
      const cursor = req.headers[cursorHeader];
      session.get(res, typeof cursor === "string" ? cursor : undefined);
      return;
    }
    if (req.method === "DELETE") {
      if (!session) throw new HttpError(400, "Mcp-Session-Id is required");
      await session.close();
      reply(res, 204);
      return;
    }
    if (req.method !== "POST") {
      res.setHeader("Allow", "POST, GET, DELETE");
      reply(res, 405);
      return;
    }
    if (!accepts(req.headers.accept, sse) || !accepts(req.headers.accept, json))
      throw new HttpError(
        406,
        "Accept must include application/json and text/event-stream",
      );
    if (
      mediaType(req.headers["content-type"]) !== json ||
      (req.headers["content-encoding"] &&
        req.headers["content-encoding"] !== "identity")
    ) {
      throw new HttpError(415, "Expected an uncompressed JSON request");
    }
    if (reading >= maxReading)
      throw new HttpError(503, "Too many concurrent HTTP request bodies");
    reading++;
    let frame: ReturnType<typeof parseMessage>;
    try {
      frame = parseMessage(
        await readPost(req, options.frameBytes, options.timeoutMs),
      );
    } finally {
      reading--;
    }
    if (res.destroyed || closing) return;
    const metadata = bodyVersion(frame);
    if (
      typeof metadata === "string" &&
      metadata === headerVersion &&
      metadata !== MCP_REVISION
    ) {
      reply(
        res,
        400,
        failure(frame.message.id, -32022, "Unsupported MCP protocol version", {
          supported: [MCP_REVISION],
          requested: metadata,
        }),
      );
      return;
    }
    if (
      headerVersion &&
      headerVersion !== MCP_REVISION &&
      !legacyVersions.includes(headerVersion) &&
      metadata === undefined
    )
      throw new HttpError(400, "Unsupported MCP protocol version header");
    const modern = metadata !== undefined || headerVersion === MCP_REVISION;
    const init =
      frame.kind === "request" && frame.message.method === "initialize";
    let headers = new Headers();
    if (modern) {
      if (session || init)
        throw new HttpError(400, "Request requires the modern MCP transport");
      const validated = validateModern(frame, req);
      if (!validated) {
        reply(
          res,
          400,
          failure(
            frame.message.id,
            -32020,
            "MCP request headers do not match the body",
          ),
        );
        return;
      }
      headers = validated;
      session = sessions.get(owner);
    } else if (init && session)
      throw new HttpError(400, "Session already initialized");
    if (!session) {
      if (!init && !modern)
        throw new HttpError(400, "Mcp-Session-Id is required");
      if (sessions.size >= maxSessions)
        throw new HttpError(503, "Too many MCP sessions");
      const id = modern ? undefined : randomUUID();
      const key = id ?? owner;
      const { approval, ...shared } = options;
      session = new HttpSession(
        id,
        owner,
        {
          ...shared,
          stderr: io.stderr,
          ...(approval && { approval: approval(owner) }),
        },
        () => sessions.delete(key),
      );
      sessions.set(key, session);
    }
    if (session.closing) throw new HttpError(503, "MCP context is closing");
    try {
      session.post(frame, res, headers);
    } catch (error) {
      if (init) void session.close();
      throw error;
    }
  }

  const host = options.host;
  const hostname = isIP(host) === 6 ? `[${host}]` : host;
  try {
    server.listen(options.port, host);
    await once(server, "listening");
    const address = server.address();
    if (!address || typeof address === "string")
      throw new Error("Expected TCP listener");
    const localNames =
      host === "127.0.0.1" || host === "::1" || host === "localhost"
        ? [
            hostname,
            "localhost",
            address.family === "IPv6"
              ? `[${address.address}]`
              : address.address,
          ]
        : [hostname];
    for (const name of localNames) {
      const origin = new URL(`http://${name}:${address.port}`);
      allowedHosts.add(origin.host);
      allowedHosts.add(`${origin.hostname}:${address.port}`);
      allowedOrigins.add(origin.origin);
    }
    const listening = new URL(`http://${hostname}:${address.port}/mcp`);
    const closed = once(server, "close");
    options.interrupt?.addEventListener("abort", close, { once: true });
    if (options.interrupt?.aborted) close();
    await write(io.stdout, listening.href + "\n", options.interrupt);
    await closed;
    return { code: 0, signal: null };
  } catch (error) {
    if (options.interrupt?.aborted) return { code: 0, signal: null };
    await write(
      io.stderr,
      `mcpwall: Could not serve MCP (${error instanceof Error ? error.message : "listener error"})\n`,
    );
    return { code: 1, signal: null };
  } finally {
    options.interrupt?.removeEventListener("abort", close);
    close();
    await Promise.all([...sessions.values()].map((session) => session.close()));
    io.stderr.off("error", stderrError);
  }
}
