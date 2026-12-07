import { PassThrough, type Writable } from "node:stream";
import { randomUUID } from "node:crypto";
import type { ServerResponse } from "node:http";
import type { ApprovalSession } from "./approval.js";
import type { AuditLog } from "./audit.js";
import { readFrames } from "./framing.js";
import { EventStream } from "./http-stream.js";
import {
  HttpUpstream,
  LegacyUpstream,
  UpstreamExpired,
} from "./http-upstream.js";
import { failure, HttpError, reply, sessionHeader } from "./http-wire.js";
import { isObject, parseMessage, type Frame } from "./jsonrpc.js";
import type { PinStore } from "./pins.js";
import type { Policy } from "./policy.js";
import { runProxy, write } from "./proxy.js";
import { Router } from "./router.js";

type Id = string | number;
type Routed = NonNullable<ReturnType<Router["route"]>>;
type RequestFrame = Extract<Frame, { kind: "request" }>;
const maxPending = 16;
const maxStreams = 32;
const progressKey = "progressToken";
const subscriptionKey = "io.modelcontextprotocol/subscriptionId";

export type Upstream = URL | { command: string; args: readonly string[] };

export interface HttpSessionOptions {
  upstream: Upstream;
  frameBytes: number;
  timeoutMs: number;
  sessionTimeoutMs: number;
  stderr: Writable;
  policy?: Policy;
  pins?: PinStore;
  approval?: ApprovalSession;
  audit?: AuditLog;
}

interface Exchange {
  id: Id;
  key: Id;
  request: RequestFrame;
  response: ServerResponse;
  stream?: EventStream;
  stop: AbortController;
  timer?: NodeJS.Timeout;
  forwarded?: string;
  headers: Headers;
}

export class HttpSession {
  readonly id: string | undefined;
  readonly owner: string;
  readonly modern: boolean;
  private readonly router: Router;
  private readonly stop = new AbortController();
  private readonly lifetime: NodeJS.Timeout;
  private readonly pending = new Map<Id, Exchange>();
  private readonly streams = new Map<string, EventStream>();
  private readonly listener = new EventStream(true);
  private readonly upstream?: HttpUpstream;
  private readonly input?: PassThrough;
  private readonly process?: Promise<unknown>;
  private readonly report: (message: string) => void;
  private initComplete = false;
  private listening = false;
  private closeTask?: Promise<void>;
  version: string | undefined;

  constructor(
    id: string | undefined,
    owner: string,
    private readonly options: HttpSessionOptions,
    private readonly removed: () => void,
  ) {
    this.id = id;
    this.owner = owner;
    this.modern = id === undefined;
    let diagnosticBytes = 0;
    this.report = (message) => {
      const line = `mcpwall: ${message}\n`;
      diagnosticBytes += Buffer.byteLength(line);
      if (
        diagnosticBytes <= 16 * 1024 &&
        options.stderr.writableLength < 64 * 1024
      )
        options.stderr.write(line);
    };
    const audit = options.audit;
    this.router = new Router(
      options.policy?.session(),
      options.pins,
      this.report,
      {
        maxReverseRequests: 32,
        ...(options.approval && { approval: options.approval }),
        ...(audit && {
          audit: {
            append: (event) => {
              try {
                audit.append(event);
              } catch {
                this.report("Could not write HTTP session audit record");
                void this.close();
                throw new HttpError(500, "Could not record MCP audit event");
              }
            },
          },
        }),
        emit: (routed, key) =>
          this.dispatch(
            routed,
            key === undefined ? undefined : this.pending.get(key),
          ),
        fail: () => {
          void this.close();
        },
      },
    );
    this.lifetime = setTimeout(() => {
      void this.close();
    }, options.sessionTimeoutMs);
    this.streams.set(this.listener.id, this.listener);
    const { upstream } = options;
    if (upstream instanceof URL) {
      this.upstream = new HttpUpstream(
        upstream,
        this.stop.signal,
        options.timeoutMs,
        options.frameBytes,
      );
    } else {
      const input = (this.input = new PassThrough());
      const stdout = new PassThrough();
      const stderr = new PassThrough();
      stderr.on("data", (chunk: Buffer) => {
        if (options.stderr.writableLength < 64 * 1024)
          options.stderr.write(chunk);
      });
      // The subprocess runner supplies literal argv, bounded stderr and platform-specific cleanup.
      this.process = runProxy(
        upstream.command,
        upstream.args,
        { stdin: input, stdout, stderr },
        {
          frameBytes: options.frameBytes,
          sessionTimeoutMs: options.sessionTimeoutMs,
          interrupt: this.stop.signal,
        },
      );
      void this.readStdio(stdout);
    }
  }

  private async readStdio(stdout: PassThrough): Promise<void> {
    // End the intermediate stream only after the subprocess relay finishes draining it.
    void this.process!.then(
      () => stdout.end(),
      () => stdout.destroy(),
    );
    try {
      for await (const frame of readFrames(
        stdout as AsyncIterable<Buffer>,
        this.options.frameBytes,
      )) {
        if (this.stop.signal.aborted) return;
        const exchange = this.related(frame);
        if (this.modern && (frame.kind === "request" || !exchange)) continue;
        if (
          frame.kind === "notification" &&
          frame.message.method === "notifications/progress" &&
          !exchange
        )
          continue;
        this.receive(frame, exchange);
      }
    } catch {
      this.report("Could not read upstream process messages");
    } finally {
      void this.close();
    }
  }

  get initialized(): boolean {
    return this.initComplete && !this.closing;
  }

  get closing(): boolean {
    return this.closeTask !== undefined;
  }

  get(response: ServerResponse, cursor?: string): void {
    if (cursor === undefined) {
      const index = this.listening
        ? this.listener.lastIndex
        : this.listener.firstIndex;
      this.listening = true;
      this.listener.attach(response, index, true);
      return;
    }
    const match = /^([a-f0-9-]{36}):(0|[1-9]\d*)$/.exec(cursor);
    const stream = match && this.streams.get(match[1]!);
    const index = Number(match?.[2]);
    if (!stream || !Number.isSafeInteger(index) || !stream.canResume(index))
      throw new HttpError(404, "Unknown or expired event cursor");
    stream.attach(response, index);
  }

  post(frame: Frame, response: ServerResponse, headers: Headers): void {
    if (frame.kind === "request") {
      const id = frame.message.id;
      const key = this.modern ? randomUUID() : id;
      if (id === null || key === null || this.pending.has(key))
        throw new HttpError(400, "Invalid or duplicate request ID");
      if (this.pending.size >= maxPending)
        throw new HttpError(429, "Too many pending requests");
      const exchange: Exchange = {
        id,
        key,
        request: frame,
        response,
        headers,
        stop: new AbortController(),
      };
      this.pending.set(key, exchange);
      let routed: Routed | undefined;
      try {
        routed = this.router.route("client", frame, key);
      } catch (error) {
        this.pending.delete(key);
        throw error;
      }
      if (frame.message.method !== "subscriptions/listen") {
        exchange.timer = setTimeout(
          () => this.fail(exchange),
          this.options.timeoutMs,
        );
      }
      response.once("close", () => {
        if (
          this.modern &&
          !response.writableEnded &&
          this.pending.get(key) === exchange
        )
          this.cancel(exchange);
        else if (
          !this.initialized &&
          frame.message.method === "initialize" &&
          !response.writableEnded
        )
          void this.close();
      });
      if (!this.modern && frame.message.method !== "initialize")
        this.openStream(exchange);
      else if (
        this.input &&
        routed?.destination === "server" &&
        frame.message.method === "subscriptions/listen"
      )
        this.openStream(exchange);
      this.dispatch(routed, exchange);
      return;
    }
    const params = frame.message.params;
    const cancelledId =
      frame.kind === "notification" &&
      frame.message.method === "notifications/cancelled" &&
      isObject(params)
        ? params.requestId
        : undefined;
    const exchange =
      typeof cancelledId === "string" || typeof cancelledId === "number"
        ? this.pending.get(cancelledId)
        : undefined;
    const routed = this.router.route("client", frame);
    if (
      routed?.destination === "server" &&
      parseMessage(routed.source).kind !== "request"
    ) {
      this.dispatch(routed, undefined, headers, response);
    } else {
      this.dispatch(routed, exchange, headers);
      reply(response, 202);
    }
    if (typeof cancelledId === "string" || typeof cancelledId === "number") {
      const pending = this.pending.get(cancelledId);
      if (pending && pending.request.message.method !== "initialize")
        this.finish(pending);
    }
  }

  private openStream(exchange: Exchange): EventStream {
    const stream = new EventStream(!this.modern);
    if (!this.modern) {
      for (const [id, old] of this.streams) {
        if (this.streams.size < maxStreams) break;
        if (old.done) this.streams.delete(id);
      }
      this.streams.set(stream.id, stream);
    }
    exchange.stream = stream;
    stream.attach(exchange.response);
    return stream;
  }

  private related(frame: Frame): Exchange | undefined {
    if (frame.kind === "error" || frame.kind === "success") {
      if (typeof frame.message.id !== "string") return;
      const id = this.router.clientRequestKey(frame.message.id);
      return id === undefined ? undefined : this.pending.get(id);
    }
    if (frame.kind !== "notification") return;
    const { params, method } = frame.message;
    if (!isObject(params)) return;
    if (
      method === "notifications/cancelled" &&
      typeof params.requestId === "string"
    ) {
      const id = this.router.clientRequestKey(params.requestId);
      return id === undefined ? undefined : this.pending.get(id);
    }
    if (
      isObject(params._meta) &&
      typeof params._meta[subscriptionKey] === "string"
    ) {
      const id = this.router.clientRequestKey(params._meta[subscriptionKey]);
      return id === undefined ? undefined : this.pending.get(id);
    }
    if (
      method === "notifications/progress" &&
      Object.hasOwn(params, progressKey)
    ) {
      const matches = [...this.pending.values()].filter(({ request }) => {
        const call = request.message.params;
        return (
          isObject(call) &&
          isObject(call._meta) &&
          call._meta[progressKey] === params[progressKey]
        );
      });
      return matches.length === 1 ? matches[0] : undefined;
    }
    return undefined;
  }

  private receive(frame: Frame, exchange?: Exchange, status = 200): void {
    if (this.stop.signal.aborted) return;
    if (this.modern && exchange && this.pending.get(exchange.key) !== exchange)
      return;
    const subscriptionCancelled =
      this.modern &&
      frame.kind === "notification" &&
      frame.message.method === "notifications/cancelled";
    if (
      subscriptionCancelled &&
      (exchange?.request.message.method !== "subscriptions/listen" ||
        !isObject(frame.message.params) ||
        frame.message.params.requestId !== exchange.forwarded)
    )
      throw new Error(
        "Upstream cancellation differs from the subscription stream",
      );
    if (
      this.modern &&
      frame.kind === "notification" &&
      isObject(frame.message.params) &&
      isObject(frame.message.params._meta)
    ) {
      const subscription = frame.message.params._meta[subscriptionKey];
      if (subscription !== undefined && subscription !== exchange?.forwarded)
        throw new Error(
          "Upstream subscription ID differs from the request stream",
        );
    }
    const routed = this.router.route("server", frame);
    if (routed?.destination !== "client") return;
    this.deliver(routed.source, exchange, status);
    if (subscriptionCancelled && exchange) this.finish(exchange);
  }

  private deliver(source: string, exchange?: Exchange, status = 200): void {
    const frame = parseMessage(source, { allowMissingErrorId: true });
    if (frame.kind === "success" || frame.kind === "error") {
      const id = frame.message.id;
      if (!exchange && id !== undefined && id !== null)
        exchange = this.pending.get(id);
      if (
        !exchange ||
        id !== exchange.id ||
        this.pending.get(exchange.key) !== exchange
      )
        return;
      if (exchange.request.message.method === "initialize" && !this.modern) {
        if (
          frame.kind === "success" &&
          isObject(frame.message.result) &&
          typeof frame.message.result.protocolVersion === "string"
        ) {
          this.version = frame.message.result.protocolVersion;
          this.initComplete = true;
          exchange.response.setHeader(sessionHeader, this.id!);
        }
        reply(exchange.response, status, source);
      } else if (exchange.stream) {
        exchange.stream.send(source);
      } else {
        reply(
          exchange.response,
          this.modern &&
            frame.kind === "error" &&
            frame.message.error.code === -32601
            ? 404
            : status,
          source,
        );
      }
      this.finish(exchange);
      if (!this.modern && !this.initialized) void this.close();
      return;
    }
    if (
      exchange &&
      exchange.request.message.method !== "initialize" &&
      this.pending.get(exchange.key) === exchange
    ) {
      (exchange.stream ?? this.openStream(exchange)).send(source);
    } else if (!this.modern) this.listener.send(source);
  }

  private dispatch(
    routed: Routed | undefined,
    exchange?: Exchange,
    headers?: Headers,
    accepted?: ServerResponse,
  ): void {
    if (!routed || this.stop.signal.aborted) return;
    if (routed.destination === "client") {
      this.deliver(routed.source, exchange);
      return;
    }
    const frame = parseMessage(routed.source, { allowMissingErrorId: true });
    if (frame.kind === "request") {
      const id = this.router.clientRequestKey(String(frame.message.id));
      exchange ??= id === undefined ? undefined : this.pending.get(id);
      if (!exchange) return;
      exchange.forwarded = String(frame.message.id);
    }
    const abort =
      exchange?.stop.signal ?? AbortSignal.timeout(this.options.timeoutMs);
    const signal = AbortSignal.any([abort, this.stop.signal]);
    const task = this.upstream
      ? this.upstream.post(
          frame,
          new Headers(exchange?.headers ?? headers),
          signal,
          (incoming, status) => this.receive(incoming, exchange, status),
          () => {
            if (
              exchange &&
              !exchange.stream &&
              this.pending.get(exchange.key) === exchange
            )
              this.openStream(exchange);
          },
        )
      : write(this.input!, frame.source.replace(/[\r\n]/g, " ") + "\n", signal);
    void task
      .then(() => {
        if (accepted && !accepted.destroyed) reply(accepted, 202);
        if (
          !this.modern &&
          this.upstream &&
          frame.kind === "notification" &&
          frame.message.method === "notifications/initialized"
        ) {
          void this.upstream
            .listen((incoming) => this.receive(incoming))
            .catch((error: unknown) => {
              if (error instanceof UpstreamExpired) void this.close();
              else if (!this.stop.signal.aborted)
                this.report("Upstream SSE listener ended");
            });
        }
      })
      .catch((error: unknown) => {
        if (accepted && !accepted.destroyed)
          reply(accepted, error instanceof UpstreamExpired ? 404 : 502);
        if (exchange) this.fail(exchange, error instanceof LegacyUpstream);
        if (error instanceof UpstreamExpired) void this.close();
      });
  }

  private finish(exchange: Exchange): void {
    this.pending.delete(exchange.key);
    clearTimeout(exchange.timer);
    exchange.stop.abort();
    exchange.stream?.end();
  }

  private cancellation(exchange: Exchange): Routed | undefined {
    return this.router.route(
      "client",
      parseMessage(
        JSON.stringify({
          jsonrpc: "2.0",
          method: "notifications/cancelled",
          params: { requestId: exchange.id },
        }),
      ),
      exchange.key,
    );
  }

  private cancel(exchange: Exchange): void {
    try {
      const routed = this.cancellation(exchange);
      if (this.input) this.dispatch(routed);
    } catch {
      this.report("Could not cancel HTTP request");
      void this.close();
    } finally {
      this.finish(exchange);
    }
  }

  private fail(exchange: Exchange, legacyProbe = false): void {
    if (this.pending.get(exchange.key) !== exchange) return;
    const message = legacyProbe
      ? "Upstream did not accept the discovery probe"
      : "Upstream request failed or exceeded its deadline";
    const code = legacyProbe ? -32600 : -32000;
    const status = legacyProbe ? 400 : 502;
    try {
      if (exchange.forwarded) {
        const routed = this.router.route(
          "server",
          parseMessage(failure(exchange.forwarded, code, message)),
        );
        if (routed) {
          this.deliver(routed.source, exchange, status);
          if (
            exchange.request.message.method !== "initialize" &&
            (this.input || !this.modern)
          ) {
            this.dispatch({
              destination: "server",
              source: JSON.stringify({
                jsonrpc: "2.0",
                method: "notifications/cancelled",
                params: { requestId: exchange.forwarded },
              }),
            });
          }
          return;
        }
      } else this.cancellation(exchange);
    } catch {
      // Audit or routing failure must never expose the upstream's unfiltered reply.
      this.report("Could not finish failed HTTP request");
    }
    this.deliver(failure(exchange.id, code, message), exchange, status);
  }

  close(): Promise<void> {
    if (!this.closeTask) {
      // Defer work so failure of the initialization request cannot recurse into close.
      this.closeTask = Promise.resolve().then(async () => {
        this.stop.abort();
        clearTimeout(this.lifetime);
        for (const exchange of this.pending.values()) this.fail(exchange);
        this.router.close();
        for (const stream of this.streams.values()) stream.end();
        await Promise.allSettled([this.upstream?.close(), this.process]);
        this.removed();
      });
    }
    return this.closeTask;
  }
}
