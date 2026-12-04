import { DEFAULT_FRAME_BYTES, MAX_FRAME_BYTES } from "./framing.js";
import { members } from "./json-spans.js";
import { isObject, parseMessage } from "./jsonrpc.js";
import { readPolicy } from "./policy-load.js";
import { toolCall } from "./policy-wire.js";
import type { Policy } from "./policy.js";
import {
  DEFAULT_SESSION_MS,
  runProxy,
  write,
  type ProxyExit,
  type ProxyIO,
} from "./proxy.js";

const usage =
  "Usage: mcpwall wrap [--policy <file>] -- <cmd> [args...] | check <file> | test <file> --call '<json>'";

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

function parseCall(source: string): ReturnType<typeof toolCall> {
  const value: unknown = JSON.parse(source);
  if (!isObject(value)) throw new Error("Expected a tools/call JSON object");
  if (!Object.hasOwn(value, "jsonrpc"))
    return toolCall(source, value, {
      start: source.search(/\S/),
      end: source.trimEnd().length,
    });
  const frame = parseMessage(source);
  if (frame.kind !== "request" || frame.message.method !== "tools/call")
    throw new Error("Expected a tools/call request");
  return toolCall(source, frame.message.params, members(source).get("params"));
}

export async function runCli(
  args: readonly string[],
  env: NodeJS.ProcessEnv,
  io: ProxyIO,
  interrupt?: AbortSignal,
): Promise<ProxyExit> {
  const [verb] = args;
  let frameBytes: number;
  let sessionTimeoutMs: number;
  let command: string;
  let commandArgs: readonly string[];
  let policy: Policy | undefined;
  try {
    if (verb === "check" || verb === "test") {
      const [, filename, option, source] = args;
      if (
        !filename ||
        (verb === "check"
          ? args.length !== 2
          : args.length !== 4 || option !== "--call" || !source)
      )
        throw new Error(usage);
      policy = readPolicy(filename);
      let result: object;
      if (verb === "test") {
        const call = parseCall(source!);
        result = policy.decide(call.name, call.args);
      } else {
        result = policy.describe();
      }
      await write(io.stdout, JSON.stringify(result) + "\n");
      return { code: 0, signal: null };
    }
    const withPolicy = args[1] === "--policy";
    const separator = withPolicy ? 3 : 1;
    const executable = args[separator + 1];
    if (
      verb !== "wrap" ||
      args[separator] !== "--" ||
      !executable ||
      (withPolicy && !args[2])
    )
      throw new Error(usage);
    command = executable;
    commandArgs = args.slice(separator + 2);
    if (withPolicy) policy = readPolicy(args[2]!);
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
    ...(policy && { policy }),
  });
}
