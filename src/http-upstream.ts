import { setTimeout as delay } from "node:timers/promises";
import {
  cursorHeader,
  json,
  mediaType,
  postAccept,
  readEvents,
  readJson,
  sessionHeader,
  sse,
  versionHeader,
} from "./http-wire.js";
import { members, rewrite } from "./json-spans.js";
import { isObject, MCP_REVISION, parseMessage, type Frame } from "./jsonrpc.js";

export class UpstreamExpired extends Error {}
export class LegacyUpstream extends Error {}

export class HttpUpstream {
  private id: string | undefined;
  private version: string | undefined;
  private listening = false;

  constructor(
    private readonly url: URL,
    private readonly lifetime: AbortSignal,
    private readonly timeout: number,
    private readonly max: number,
  ) {}

  private async fetch(
    method: string,
    headers: Headers,
    signal: AbortSignal,
    source?: string,
  ): Promise<Response> {
    if (this.id) headers.set(sessionHeader, this.id);
    if (this.version && !headers.has(versionHeader))
      headers.set(versionHeader, this.version);
    const deadline = new AbortController();
    const timer = setTimeout(() => deadline.abort(), this.timeout);
    try {
      return await fetch(this.url, {
        method,
        headers,
        redirect: "error",
        signal: AbortSignal.any([signal, this.lifetime, deadline.signal]),
        ...(source !== undefined && { body: source }),
      });
    } finally {
      clearTimeout(timer);
    }
  }

  async post(
    frame: Frame,
    headers: Headers,
    signal: AbortSignal,
    receive: (frame: Frame, status: number) => void,
    onStream: () => void,
  ): Promise<void> {
    const deadline = new AbortController();
    const timer = setTimeout(() => deadline.abort(), this.timeout);
    signal = AbortSignal.any([signal, deadline.signal]);
    headers.set("accept", postAccept);
    headers.set("content-type", json);
    let response: Response | undefined;
    try {
      response = await this.fetch("POST", headers, signal, frame.source);
      if (response.status === 404 && this.id) throw new UpstreamExpired();
      if (frame.kind !== "request") {
        if (response.status !== 202)
          throw new Error("Upstream did not accept notification or response");
        return;
      }
      const modern = headers.get(versionHeader) === MCP_REVISION;
      const init = frame.message.method === "initialize";
      if (init && response.ok) {
        const id = response.headers.get(sessionHeader);
        if (id !== null && !/^[\x21-\x7e]{1,1024}$/.test(id))
          throw new Error("Invalid upstream session ID");
        this.id = id ?? undefined;
      }
      const deliver = (incoming: Frame, status: number) => {
        if (incoming.kind === "success" || incoming.kind === "error") {
          if (incoming.message.id !== frame.message.id)
            throw new Error("Unexpected upstream response ID");
          if (
            init &&
            incoming.kind === "success" &&
            isObject(incoming.message.result)
          ) {
            const version = incoming.message.result.protocolVersion;
            if (typeof version === "string") this.version = version;
          }
          receive(incoming, status);
          return true;
        }
        if (modern && incoming.kind === "request")
          throw new Error("Unexpected modern upstream request");
        receive(incoming, status);
        return false;
      };
      const type = mediaType(response.headers.get("content-type"));
      const probe =
        modern &&
        response.status === 400 &&
        frame.message.method === "server/discover";
      if (
        type === json &&
        (response.ok || (modern && [400, 404].includes(response.status)))
      ) {
        let incoming: Frame;
        try {
          const source = await readJson(response, this.max);
          incoming = parseMessage(source, { allowMissingErrorId: probe });
          if (
            probe &&
            incoming.kind === "error" &&
            incoming.message.id == null
          ) {
            const span = members(source).get("id");
            const id = JSON.stringify(frame.message.id);
            incoming = parseMessage(
              span
                ? rewrite(source, [{ span, value: id }])
                : source.replace(/^\s*\{/, `{"id":${id},`),
            );
          }
        } catch (error) {
          if (probe) throw new LegacyUpstream();
          throw error;
        }
        if (
          incoming.kind !== "error" &&
          (incoming.kind !== "success" || !response.ok)
        )
          throw new Error("Invalid upstream HTTP response");
        deliver(incoming, response.status);
        return;
      }
      if (response.ok && type === sse) {
        if (frame.message.method === "subscriptions/listen")
          clearTimeout(timer);
        if (modern) onStream();
        const status = response.status;
        await this.stream(response, signal, modern, (incoming) =>
          deliver(incoming, status),
        );
        return;
      }
      if (probe) throw new LegacyUpstream();
      throw new Error("Upstream did not provide a JSON-RPC response");
    } finally {
      clearTimeout(timer);
      void response?.body?.cancel().catch(() => {});
    }
  }

  async listen(receive: (frame: Frame) => void): Promise<void> {
    if (this.listening) return;
    this.listening = true;
    const response = await this.fetch(
      "GET",
      new Headers({ accept: sse }),
      this.lifetime,
    );
    try {
      if (response.status === 404 && this.id) throw new UpstreamExpired();
      if (response.status === 405) return;
      await this.stream(
        response,
        this.lifetime,
        false,
        (incoming) => {
          if (incoming.kind !== "request" && incoming.kind !== "notification")
            throw new Error("Unexpected upstream GET response");
          receive(incoming);
          return false;
        },
        true,
      );
    } finally {
      void response.body?.cancel().catch(() => {});
    }
  }

  private async stream(
    initial: Response,
    signal: AbortSignal,
    modern: boolean,
    receive: (frame: Frame) => boolean,
    standalone = false,
  ): Promise<void> {
    let response = initial;
    let cursor: string | undefined;
    let retry = 100;
    for (let attempts = 0; ; attempts++) {
      if (response.status === 404 && this.id) throw new UpstreamExpired();
      if (
        !response.ok ||
        !response.body ||
        mediaType(response.headers.get("content-type")) !== sse
      ) {
        void response.body?.cancel().catch(() => {});
        throw new Error("Invalid upstream SSE response");
      }
      const events = readEvents(response.body, this.max);
      try {
        for (;;) {
          let next: Awaited<ReturnType<typeof events.next>>;
          try {
            next = await events.next();
          } catch (error) {
            if (
              !(error instanceof TypeError) ||
              !cursor ||
              modern ||
              signal.aborted
            )
              throw error;
            break; // Network interruption. Resume only from a recognized cursor.
          }
          if (next.done) break;
          const event = next.value;
          if (event.retry !== undefined)
            retry = Math.min(event.retry, 2_147_483_647);
          if (event.id !== undefined) {
            // Last-Event-ID uses UTF-8, while fetch Headers takes a ByteString.
            cursor =
              event.id.length > 0 &&
              Buffer.byteLength(event.id) <= 1024 &&
              !/^ | $|\p{Cc}/u.test(event.id)
                ? Buffer.from(event.id).toString("latin1")
                : undefined;
          }
          if (event.source && receive(parseMessage(event.source))) return;
        }
      } finally {
        await events.return(undefined);
      }
      if (modern || !cursor || attempts >= 3) {
        if (standalone) return;
        throw new Error("Upstream stream ended before responding");
      }
      await delay(retry, undefined, { signal });
      response = await this.fetch(
        "GET",
        new Headers({ accept: sse, [cursorHeader]: cursor }),
        signal,
      );
    }
  }

  async close(): Promise<void> {
    if (!this.id) return;
    // Use a separate, bounded cleanup request after in-flight work has been aborted.
    try {
      const response = await fetch(this.url, {
        method: "DELETE",
        redirect: "error",
        signal: AbortSignal.timeout(Math.min(1000, this.timeout)),
        headers: {
          [sessionHeader]: this.id,
          ...(this.version && { [versionHeader]: this.version }),
        },
      });
      void response.body?.cancel().catch(() => {});
    } catch {
      /* A closed upstream needs no further cleanup. */
    }
  }
}
