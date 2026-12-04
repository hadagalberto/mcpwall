import path from "node:path";
import { ApprovalSession, defaultApprovalTimeout } from "./approval.js";
import { AuditLog, defaultAuditBytes, readAudit } from "./audit.js";
import { configureClient } from "./client-install.js";
import { DEFAULT_FRAME_BYTES, MAX_FRAME_BYTES } from "./framing.js";
import { canonicalJson, sha256 } from "./jcs.js";
import { members } from "./json-spans.js";
import { isObject, parseMessage } from "./jsonrpc.js";
import { PinStore } from "./pins.js";
import { compilePolicy, loadPolicy, readPolicy } from "./policy-load.js";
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
  "Usage: mcpwall wrap [--policy <file>] [--pins <file>] [--audit <file>] [--approvals <file>] [--approve-cmd <exe>] [--approve-arg <arg>] -- <cmd> [args...] | check <file> | test <file> --call '<json>' | pins list <file> | pins approve <file> <tool> <hash> | pins reset <file> [tool] | audit verify|tail|stats <file> | install|uninstall <client> [--config <file>] [--apply]";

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
  let pins: PinStore | undefined;
  let approval: ApprovalSession | undefined;
  let audit: AuditLog | undefined;
  try {
    if (verb === "install" || verb === "uninstall") {
      const result = configureClient(verb, args.slice(1), env);
      await write(io.stdout, JSON.stringify(result) + "\n");
      return { code: 0, signal: null };
    }
    if (verb === "audit") {
      const [, action, filename, option, count] = args;
      if (
        !filename ||
        (action !== "verify" && action !== "tail" && action !== "stats") ||
        (args.length !== 3 &&
          !(
            action === "tail" &&
            args.length === 5 &&
            option === "--lines" &&
            count
          ))
      )
        throw new Error(usage);
      const limit =
        action === "tail"
          ? readLimit({ "--lines": count }, "--lines", 20, 100)
          : 0;
      const result = readAudit(filename, limit);
      if (action === "tail") {
        for (const line of result.tail) await write(io.stdout, line + "\n");
      } else {
        await write(
          io.stdout,
          JSON.stringify({
            records: result.records,
            hash: result.hash,
            ...(action === "stats" && { decisions: result.decisions }),
          }) + "\n",
        );
      }
      return { code: 0, signal: null };
    }
    if (verb === "pins") {
      const [, action, filename, name, hash] = args;
      if (
        !filename ||
        !(
          (action === "list" && args.length === 3) ||
          (action === "approve" && args.length === 5 && name && hash) ||
          (action === "reset" &&
            (args.length === 3 || (args.length === 4 && name)))
        )
      )
        throw new Error(usage);
      const store = new PinStore(filename);
      if (action === "reset") store.reset(name);
      else {
        const result =
          action === "list" ? store.list() : store.approve(name!, hash!);
        await write(io.stdout, JSON.stringify(result) + "\n");
      }
      return { code: 0, signal: null };
    }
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
    const separator = args.indexOf("--");
    const executable = args[separator + 1];
    if (verb !== "wrap" || separator < 1 || !executable) throw new Error(usage);
    const options = new Map<string, string>();
    const approvalArgs: string[] = [];
    for (let index = 1; index < separator; index += 2) {
      const key = args[index]!;
      const value = args[index + 1];
      if (key === "--approve-arg" && index + 1 < separator) {
        approvalArgs.push(value!);
        continue;
      }
      if (
        ![
          "--policy",
          "--pins",
          "--audit",
          "--approve-cmd",
          "--approvals",
        ].includes(key) ||
        index + 1 >= separator ||
        !value ||
        options.has(key)
      )
        throw new Error(usage);
      options.set(key, value);
    }
    command = executable;
    commandArgs = args.slice(separator + 2);
    const policyFile = options.get("--policy");
    const pinFile = options.get("--pins");
    const approvalFile = options.get("--approvals");
    const approvalCommand = options.get("--approve-cmd");
    if (approvalArgs.length && !approvalCommand)
      throw new Error("--approve-arg requires --approve-cmd");
    const loaded = policyFile ? loadPolicy(policyFile) : undefined;
    policy = loaded?.policy;
    if (policy?.pinning && !pinFile)
      throw new Error("Pinning policy requires wrap --pins <file>");
    if (pinFile) {
      pins = new PinStore(pinFile);
      policy ??= compilePolicy("default: allow");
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
    if (policy) {
      approval = new ApprovalSession({
        scope: sha256(
          canonicalJson([
            process.cwd(),
            command,
            commandArgs,
            loaded?.source ?? null,
            pinFile ? path.resolve(pinFile) : null,
          ]),
        ),
        ...(approvalCommand && {
          command: approvalCommand,
          args: approvalArgs,
        }),
        ...(approvalFile && { filename: path.resolve(approvalFile) }),
        timeoutMs: readLimit(
          env,
          "MCPWALL_APPROVAL_TIMEOUT_MS",
          defaultApprovalTimeout,
          2_147_483_647,
        ),
      });
    }
    const auditFile = options.get("--audit");
    if (auditFile)
      audit = new AuditLog(
        path.resolve(auditFile),
        readLimit(
          env,
          "MCPWALL_AUDIT_ROTATE_BYTES",
          defaultAuditBytes,
          2_147_483_647,
        ),
      );
  } catch (error) {
    const message =
      error instanceof Error ? error.message : "Invalid invocation";
    await write(io.stderr, `mcpwall: ${message}\n`);
    return { code: 2, signal: null };
  }
  try {
    return await runProxy(command, commandArgs, io, {
      frameBytes,
      sessionTimeoutMs,
      ...(interrupt && { interrupt }),
      ...(policy && { policy }),
      ...(pins && { pins }),
      ...(approval && { approval }),
      ...(audit && { audit }),
    });
  } finally {
    audit?.close();
  }
}
