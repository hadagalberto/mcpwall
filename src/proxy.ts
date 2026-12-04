import { spawn } from "node:child_process";
import { setMaxListeners } from "node:events";
import { constants } from "node:os";
import { PassThrough, type Readable, type Writable } from "node:stream";
import type { ApprovalSession } from "./approval.js";
import type { AuditLog } from "./audit.js";
import { DEFAULT_FRAME_BYTES, readFrames } from "./framing.js";
import type { PinStore } from "./pins.js";
import type { Policy } from "./policy.js";
import { Router, type Side } from "./router.js";

export const DEFAULT_SESSION_MS = 24 * 60 * 60 * 1000;
const STDERR_BYTES = 64 * 1024;
const POLICY_DIAGNOSTIC_BYTES = 16 * 1024;
const MAX_APPROVAL_WRITES = 32;
type StopSignal = "SIGINT" | "SIGTERM";

export interface ProxyIO {
  stdin: Readable;
  stdout: Writable;
  stderr: Writable;
}

export interface ProxyExit {
  code: number;
  signal: NodeJS.Signals | null;
  force?: boolean;
}

interface Options {
  frameBytes?: number;
  sessionTimeoutMs?: number;
  shutdownGraceMs?: number;
  interrupt?: AbortSignal;
  policy?: Policy;
  pins?: PinStore;
  approval?: ApprovalSession;
  audit?: AuditLog;
}

export function write(
  stream: Writable,
  data: string | Buffer,
  signal?: AbortSignal,
): Promise<void> {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(signal.reason);
      return;
    }
    const abort = () => reject(signal?.reason);
    signal?.addEventListener("abort", abort, { once: true });
    stream.write(data, (error) => {
      signal?.removeEventListener("abort", abort);
      if (error) reject(error);
      else resolve();
    });
  });
}

export async function runProxy(
  command: string,
  args: readonly string[],
  io: ProxyIO,
  options: Options = {},
): Promise<ProxyExit> {
  const child = spawn(command, args, { stdio: "pipe", windowsHide: true });
  const stopWrites = new AbortController();
  // Each pending approval can emit one write independently of the two relays.
  setMaxListeners(MAX_APPROVAL_WRITES + 2, stopWrites.signal);
  const grace = options.shutdownGraceMs ?? 1000;
  let phaseTimer: NodeJS.Timeout | undefined;
  let stopping = false;
  let failed = false;
  let forced = false;
  let requestedSignal: StopSignal | null = null;
  let forwardedStderr = 0;
  const diagnostics = new PassThrough();
  const flushDiagnostics = (async () => {
    try {
      for await (const chunk of diagnostics as AsyncIterable<Buffer>) {
        await write(io.stderr, chunk, stopWrites.signal);
      }
    } catch {
      // A closed diagnostic pipe does not affect protocol traffic.
    }
  })();

  // Keep stderr independent of protocol traffic. Its entire queue is bounded, even if
  // the client's stderr stops draining. Each pipe still needs to be read to EOF.
  function diagnostic(data: string | Buffer): void {
    if (!diagnostics.destroyed) diagnostics.write(data);
  }
  let policyDiagnosticBytes = 0;
  const approvalWrites = new Set<Promise<boolean>>();
  const router = new Router(
    options.policy?.session(),
    options.pins,
    (message) => {
      const line = `mcpwall: ${message}\n`;
      const size = Buffer.byteLength(line);
      if (policyDiagnosticBytes + size > POLICY_DIAGNOSTIC_BYTES) return;
      policyDiagnosticBytes += size;
      diagnostic(line);
    },
    {
      ...(options.approval && { approval: options.approval }),
      ...(options.audit && { audit: options.audit }),
      emit: (routed) => {
        if (stopping) return;
        if (approvalWrites.size >= MAX_APPROVAL_WRITES) {
          fail("Too many queued approval messages");
          return;
        }
        const pending = relayWrite(routed);
        approvalWrites.add(pending);
        void pending.finally(() => approvalWrites.delete(pending));
      },
      fail: () => fail("Could not finish tool approval"),
    },
  );

  function kill(signal: NodeJS.Signals): void {
    if (child.exitCode === null && child.signalCode === null)
      child.kill(signal);
  }

  let finishDeadline: () => void;
  const deadline = new Promise<void>((resolve) => {
    finishDeadline = resolve;
  });
  function shutdown(): void {
    if (stopping) return;
    stopping = true;
    router.close();
    io.stdin.destroy();
    if (!child.stdin.destroyed) child.stdin.end();
    phaseTimer = setTimeout(() => {
      kill("SIGTERM");
      phaseTimer = setTimeout(() => {
        kill("SIGKILL");
        phaseTimer = setTimeout(() => {
          forced = true;
          stopWrites.abort(new Error("Shutdown deadline reached"));
          diagnostics.destroy();
          child.stdin.destroy();
          child.stdout.destroy();
          child.stderr.destroy();
          child.unref();
          finishDeadline();
        }, grace);
      }, grace);
    }, grace);
  }

  function fail(message: string): void {
    if (failed || forced) return;
    failed = true;
    diagnostic(`mcpwall: ${message}\n`);
    shutdown();
  }

  function onInterrupt(): void {
    requestedSignal =
      options.interrupt?.reason === "SIGINT" ? "SIGINT" : "SIGTERM";
    shutdown();
    kill(requestedSignal);
  }

  const onStdinError = () => {
    if (!stopping) fail("Could not read client stdin");
  };
  const onStdoutError = () => fail("Could not write client stdout");
  const onStderrError = () => {}; // Diagnostics are best effort.
  const onChildStdinError = () => shutdown();
  io.stdin.on("error", onStdinError);
  io.stdout.on("error", onStdoutError);
  io.stderr.on("error", onStderrError);
  child.stdin.on("error", onChildStdinError);
  child.on("error", (error: NodeJS.ErrnoException) => {
    fail(`Upstream process error (${error.code ?? error.name})`);
  });
  child.once("exit", shutdown);

  const closed = new Promise<{
    code: number | null;
    signal: NodeJS.Signals | null;
  }>((resolve) => {
    child.once("close", (code, signal) => resolve({ code, signal }));
  });
  const lifetime = setTimeout(
    () => fail("Upstream session timeout"),
    options.sessionTimeoutMs ?? DEFAULT_SESSION_MS,
  );
  options.interrupt?.addEventListener("abort", onInterrupt, { once: true });
  if (options.interrupt?.aborted) onInterrupt();

  async function relayWrite(
    routed: NonNullable<ReturnType<Router["route"]>>,
  ): Promise<boolean> {
    try {
      const destination =
        routed.destination === "client" ? io.stdout : child.stdin;
      await write(destination, routed.source + "\n", stopWrites.signal);
      return true;
    } catch {
      if (routed.destination === "client" && !forced)
        fail("Could not write client stdout");
      return false;
    }
  }

  async function relay(side: Side, source: Readable): Promise<void> {
    const frameBytes = options.frameBytes ?? DEFAULT_FRAME_BYTES;
    try {
      for await (const frame of readFrames(
        source as AsyncIterable<Buffer>,
        frameBytes,
      )) {
        if (failed || (stopping && side === "client")) return;
        const forwarded = router.route(side, frame);
        if (forwarded && !(await relayWrite(forwarded))) return;
      }
      if (side === "client" && !stopping) {
        await router.finishInput();
        await Promise.all(approvalWrites);
      }
    } catch (error) {
      if (side === "server" || !stopping) {
        const input = side === "server" ? "upstream stdout" : "client stdin";
        fail(
          `${input}: ${error instanceof Error ? error.message : "Stream error"}`,
        );
      }
    } finally {
      shutdown();
    }
  }

  child.stderr.on("data", (chunk: Buffer) => {
    const count = Math.min(chunk.length, STDERR_BYTES - forwardedStderr);
    if (count > 0) {
      forwardedStderr += count;
      diagnostic(chunk.subarray(0, count));
    }
  });
  child.stderr.on("error", () => fail("Could not read upstream stderr"));

  const drained = Promise.all([
    relay("client", io.stdin),
    relay("server", child.stdout),
    closed,
  ]).then(async ([, , status]) => {
    diagnostics.end();
    await flushDiagnostics;
    return status;
  });
  try {
    const status = await Promise.race([drained, deadline]);
    const signal = status?.signal ?? child.signalCode ?? requestedSignal;
    if (failed) return { code: 1, signal: null, force: forced };
    if (signal)
      return { code: 128 + constants.signals[signal], signal, force: forced };
    return {
      code: status?.code ?? child.exitCode ?? 1,
      signal: null,
      force: forced,
    };
  } finally {
    clearTimeout(lifetime);
    clearTimeout(phaseTimer);
    options.interrupt?.removeEventListener("abort", onInterrupt);
    io.stdin.off("error", onStdinError);
    io.stdout.off("error", onStdoutError);
    io.stderr.off("error", onStderrError);
    child.stdin.off("error", onChildStdinError);
  }
}
