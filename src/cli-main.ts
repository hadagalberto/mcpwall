import { DEFAULT_FRAME_BYTES, MAX_FRAME_BYTES } from "./framing.js";
import {
  DEFAULT_SESSION_MS,
  runProxy,
  write,
  type ProxyExit,
  type ProxyIO,
} from "./proxy.js";

function readLimit(
  env: NodeJS.ProcessEnv,
  key: string,
  defaultValue: number,
  maximum: number,
): number {
  const raw = env[key];
  if (raw === undefined) return defaultValue;
  const value = Number(raw);
  if (
    !/^\d+$/.test(raw) ||
    !Number.isSafeInteger(value) ||
    value < 1 ||
    value > maximum
  ) {
    throw new Error(`${key} must be an integer from 1 to ${maximum}`);
  }
  return value;
}

export async function runCli(
  args: readonly string[],
  env: NodeJS.ProcessEnv,
  io: ProxyIO,
  interrupt?: AbortSignal,
): Promise<ProxyExit> {
  const [verb, separator, command, ...commandArgs] = args;
  let frameBytes: number;
  let sessionTimeoutMs: number;
  try {
    if (verb !== "wrap" || separator !== "--" || !command) {
      throw new Error("Usage: mcpwall wrap -- <cmd> [args...]");
    }
    frameBytes = readLimit(
      env,
      "MCPWALL_MAX_FRAME_BYTES",
      DEFAULT_FRAME_BYTES,
      MAX_FRAME_BYTES,
    );
    sessionTimeoutMs = readLimit(
      env,
      "MCPWALL_SESSION_TIMEOUT_MS",
      DEFAULT_SESSION_MS,
      2_147_483_647,
    );
  } catch (error) {
    const message =
      error instanceof Error ? error.message : "Invalid invocation";
    await write(io.stderr, `mcpwall: ${message}\n`);
    return { code: 2, signal: null };
  }
  return runProxy(command, commandArgs, io, {
    frameBytes,
    sessionTimeoutMs,
    ...(interrupt && { interrupt }),
  });
}
