import { spawn } from "node:child_process";
import { randomUUID } from "node:crypto";
import { performance } from "node:perf_hooks";
import { canonicalJson, isSha256, sha256 } from "./jcs.js";
import { members, type Span } from "./json-spans.js";
import { isObject, MCP_REVISION, type JsonObject } from "./jsonrpc.js";
import { decodeUtf8, lockFile, readLocal, replaceFile } from "./local-files.js";
import { safeBody } from "./audit-content.js";
import type { Redactor } from "./redact.js";
import { toolFingerprint } from "./pins.js";

const maxGrants = 4096;
const maxChallenges = 32;
const maxOutput = 16 * 1024;
export const defaultApprovalTimeout = 60_000;
export type Choice = "once" | "session" | "always";
const continuationFields = ["requestState", "inputResponses"] as const;

export interface ApprovalOptions {
  scope: string;
  filename?: string;
  command?: string;
  args?: readonly string[];
  timeoutMs?: number;
}

export function formSupported(capabilities: unknown): boolean {
  if (!isObject(capabilities) || !isObject(capabilities.elicitation))
    return false;
  const { elicitation } = capabilities;
  return !Object.keys(elicitation).length || isObject(elicitation.form);
}

export function modernRequest(params: JsonObject): boolean {
  return (
    isObject(params._meta) &&
    params._meta["io.modelcontextprotocol/protocolVersion"] === MCP_REVISION
  );
}

export function modernForm(params: JsonObject): boolean {
  return (
    isObject(params._meta) &&
    formSupported(params._meta["io.modelcontextprotocol/clientCapabilities"])
  );
}

function choice(value: unknown): Choice | undefined {
  return value === "once" || value === "session" || value === "always"
    ? value
    : undefined;
}

export function elicited(value: unknown): Choice | undefined {
  return isObject(value) &&
    value.action === "accept" &&
    isObject(value.content) &&
    Object.keys(value.content).length === 1
    ? choice(value.content.scope)
    : undefined;
}

function runCommand(
  command: string,
  args: readonly string[],
  input: string,
  timeout: number,
  signal: AbortSignal,
): Promise<Choice | undefined> {
  return new Promise((resolve) => {
    const child = spawn(command, args, { stdio: "pipe", windowsHide: true });
    let settled = false;
    let remaining = maxOutput;
    const stdout: Buffer[] = [];
    function settle(result?: Choice): void {
      if (settled) return;
      settled = true;
      signal.removeEventListener("abort", abort);
      clearTimeout(timer);
      resolve(result);
    }
    function abort(): void {
      if (settled) return;
      settle();
      child.kill("SIGKILL");
      child.stdin.destroy();
      child.stdout.destroy();
      child.stderr.destroy();
      child.unref();
    }
    function consume(chunk: Buffer, capture: boolean): void {
      remaining -= chunk.length;
      if (remaining < 0) abort();
      else if (capture) stdout.push(chunk);
    }
    const timer = setTimeout(abort, timeout);
    child.stdin.on("error", abort);
    child.stdout.on("error", abort);
    child.stderr.on("error", abort);
    child.stdout.on("data", (chunk: Buffer) => consume(chunk, true));
    child.stderr.on("data", (chunk: Buffer) => consume(chunk, false));
    child.on("error", abort);
    child.once("close", (code) => {
      if (code !== 0) return settle();
      try {
        const value: unknown = JSON.parse(decodeUtf8(Buffer.concat(stdout)));
        settle(isObject(value) ? (choice(value.scope) ?? "once") : "once");
      } catch {
        settle("once");
      }
    });
    signal.addEventListener("abort", abort, { once: true });
    if (signal.aborted) abort();
    else child.stdin.end(input);
  });
}

interface Challenge {
  key: string;
  originalId: string | number;
  expires: number;
  continuation: { requestState?: string; inputResponses?: string };
}

interface PreparedApproval {
  key: string;
  argsSource: string;
  continuation: Challenge["continuation"];
  baseKey: string;
  choice?: Choice;
  replacement?: string;
}

function hashes(source: string, entries: Iterable<[string, Span]>): JsonObject {
  return Object.fromEntries(
    Array.from(entries, ([name, span]) => [
      name,
      toolFingerprint(source, span, true),
    ]),
  );
}

export class ApprovalSession {
  private readonly statePrefix = "mcpwall-approval:" + randomUUID() + ":";
  private readonly session = new Set<string>();
  private readonly challenges = new Map<string, Challenge>();
  readonly timeoutMs: number;
  readonly commandConfigured: boolean;

  constructor(private readonly options: ApprovalOptions) {
    this.timeoutMs = options.timeoutMs ?? defaultApprovalTimeout;
    this.commandConfigured = options.command !== undefined;
  }

  ownsState(value: unknown): value is string {
    return typeof value === "string" && value.startsWith(this.statePrefix);
  }

  private key(
    name: string,
    argsHash: string,
    context: JsonObject,
    pin: string | undefined,
  ): string {
    return sha256(
      canonicalJson([this.options.scope, name, argsHash, context, pin ?? null]),
    );
  }

  prepare(
    source: string,
    span: Span,
    params: JsonObject,
    name: string,
    id: string | number,
    pin: string | undefined,
    state: string | undefined,
  ): PreparedApproval | undefined {
    toolFingerprint(source, span); // Reject duplicate or lossy approval inputs.
    const fields = members(source, span.start);
    const argsSpan = fields.get("arguments");
    const argsSource = argsSpan
      ? source.slice(argsSpan.start, argsSpan.end)
      : "{}";
    const argsHash = argsSpan
      ? toolFingerprint(source, argsSpan, true)
      : sha256("{}");
    const reserved = ["name", "arguments", "_meta", ...continuationFields];
    const extensions = hashes(
      source,
      [...fields].filter(([field]) => !reserved.includes(field)),
    );
    const meta = fields.get("_meta");
    if (meta && !isObject(params._meta)) return undefined;
    const metadata = meta
      ? members(source, meta.start)
      : new Map<string, Span>();
    metadata.delete("progressToken");
    const context = { extensions, metadata: hashes(source, metadata) };
    const baseKey = this.key(name, argsHash, { context }, pin);
    let continuation: Challenge["continuation"] = {};
    let choice: Choice | undefined;
    let replacement: string | undefined;
    if (state) {
      const saved = this.consume(state, baseKey, id);
      const responses = params.inputResponses;
      choice =
        isObject(responses) && Object.keys(responses).length === 1
          ? elicited(responses.approval)
          : undefined;
      if (!saved || !choice || !modernRequest(params)) return undefined;
      continuation = saved;
      for (const field of continuationFields) fields.delete(field);
      const original = [...fields].map(
        ([field, item]) =>
          JSON.stringify(field) + ":" + source.slice(item.start, item.end),
      );
      const restored = Object.entries(saved).map(
        ([field, value]) => JSON.stringify(field) + ":" + value,
      );
      replacement = "{" + [...original, ...restored].join(",") + "}";
    } else {
      for (const field of continuationFields) {
        const item = fields.get(field);
        if (item) continuation[field] = source.slice(item.start, item.end);
      }
    }
    const entries = Object.entries(continuation);
    const key = entries.length
      ? this.key(
          name,
          argsHash,
          {
            context,
            continuation: entries.map(([field, value]) => [
              field,
              toolFingerprint(value, { start: 0, end: value.length }, true),
            ]),
          },
          pin,
        )
      : baseKey;
    return {
      key,
      argsSource,
      baseKey,
      continuation,
      ...(choice && { choice }),
      ...(replacement && { replacement }),
    };
  }

  private stored(): Set<string> {
    const data =
      this.options.filename && readLocal(this.options.filename, 300 * 1024);
    if (!data) return new Set();
    const source = decodeUtf8(data);
    const value: unknown = JSON.parse(source);
    if (
      !isObject(value) ||
      value.version !== 1 ||
      !Array.isArray(value.grants) ||
      value.grants.length > maxGrants ||
      !value.grants.every(isSha256)
    )
      throw new Error("Invalid approval store");
    const grants = new Set(value.grants);
    if (
      grants.size !== value.grants.length ||
      source !== canonicalJson({ version: 1, grants: value.grants }) + "\n"
    )
      throw new Error("Invalid approval store");
    return grants;
  }

  has(key: string): boolean {
    return this.session.has(key) || this.stored().has(key);
  }

  remember(key: string, scope: Choice): void {
    if (scope === "once") return;
    if (scope === "session") {
      if (!this.session.has(key) && this.session.size >= maxGrants)
        throw new Error("Session approval limit reached");
      this.session.add(key);
      return;
    }
    const filename = this.options.filename;
    if (!filename) throw new Error("Persistent approvals are disabled");
    const unlock = lockFile(filename + ".lock");
    try {
      const grants = this.stored();
      if (grants.has(key)) return;
      if (grants.size >= maxGrants)
        throw new Error("Persistent approval limit reached");
      grants.add(key);
      replaceFile(
        filename,
        canonicalJson({ version: 1, grants: [...grants].sort() }) + "\n",
      );
    } finally {
      unlock();
    }
  }

  prompt(name: string, args: JsonObject, redactor?: Redactor): JsonObject {
    const scopes = [
      "once",
      "session",
      ...(this.options.filename ? ["always"] : []),
    ];
    const summary = canonicalJson(safeBody(args, redactor, 8192)).replace(
      /[\p{Cf}\p{Zl}\p{Zp}]/gu,
      (char) => "\\u{" + char.codePointAt(0)!.toString(16) + "}",
    );
    return {
      mode: "form",
      message:
        "mcpwall requests approval for tool " +
        name +
        "\nRedacted arguments\n" +
        summary,
      requestedSchema: {
        type: "object",
        properties: {
          scope: { type: "string", enum: scopes, title: "Approval duration" },
        },
        required: ["scope"],
      },
    };
  }

  issue(
    key: string,
    originalId: string | number,
    continuation: Challenge["continuation"],
  ): string | undefined {
    const now = performance.now();
    for (const [state, challenge] of this.challenges)
      if (challenge.expires <= now) this.challenges.delete(state);
    if (this.challenges.size >= maxChallenges) return;
    const token = this.statePrefix + randomUUID();
    this.challenges.set(token, {
      key,
      originalId,
      expires: now + this.timeoutMs,
      continuation,
    });
    return token;
  }

  private consume(
    state: string,
    key: string,
    retryId: string | number,
  ): Challenge["continuation"] | undefined {
    const challenge = this.challenges.get(state);
    this.challenges.delete(state);
    if (
      challenge?.key === key &&
      challenge.originalId !== retryId &&
      challenge.expires > performance.now()
    )
      return challenge.continuation;
    return undefined;
  }

  command(
    name: string,
    argsSource: string,
    signal: AbortSignal,
  ): Promise<Choice | undefined> {
    return runCommand(
      this.options.command!,
      this.options.args ?? [],
      '{"name":' + JSON.stringify(name) + ',"arguments":' + argsSource + "}\n",
      this.timeoutMs,
      signal,
    );
  }
}
