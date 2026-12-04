import { randomUUID } from "node:crypto";
import type { ServerResponse } from "node:http";
import { sse } from "./http-wire.js";

const replayBytes = 128 * 1024;
const replayEvents = 64;

export class EventStream {
  readonly id = randomUUID();
  private response: ServerResponse | undefined;
  private readonly history: { data: string; bytes: number }[] = [];
  private bytes = 0;
  private sequence = 0;
  done = false;

  constructor(private readonly legacy: boolean) {}

  get lastIndex(): number {
    return this.sequence;
  }

  get firstIndex(): number {
    return this.sequence - this.history.length;
  }

  canResume(index: number): boolean {
    return index >= this.firstIndex && index <= this.sequence;
  }

  attach(
    response: ServerResponse,
    index?: number,
    prime = index === undefined,
  ): void {
    this.response?.end();
    this.response = response;
    response.once("close", () => {
      if (this.response === response) this.response = undefined;
    });
    response.writeHead(200, {
      "Content-Type": sse,
      "Cache-Control": "no-store",
      "X-Accel-Buffering": "no",
      "X-Content-Type-Options": "nosniff",
    });
    response.flushHeaders();
    if (this.legacy) {
      if (prime)
        this.write(`id: ${this.id}:${index ?? 0}\nretry: 1000\ndata:\n\n`);
      const start = index === undefined ? 0 : index - this.firstIndex;
      for (const { data } of this.history.slice(start)) this.write(data);
    }
    if (this.done) response.end();
  }

  private write(data: string): void {
    if (!this.response || this.response.destroyed) return;
    if (this.response.writableLength > replayBytes) this.response.destroy();
    else this.response.write(data);
  }

  send(source: string): void {
    // Retain the exact JSON tokens, including arbitrary-precision arguments/results.
    const data = source.replace(/[\r\n]/g, " ");
    const prefix = this.legacy ? `id: ${this.id}:${++this.sequence}\n` : "";
    const wire = `${prefix}event: message\ndata: ${data}\n\n`;
    if (this.legacy) {
      const bytes = Buffer.byteLength(wire);
      this.history.push({ data: wire, bytes });
      this.bytes += bytes;
      while (this.bytes > replayBytes || this.history.length > replayEvents) {
        this.bytes -= this.history.shift()!.bytes;
      }
    }
    this.write(wire);
  }

  end(): void {
    this.done = true;
    this.response?.end();
  }
}
