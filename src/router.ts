import { randomUUID } from "node:crypto";
import { performance } from "node:perf_hooks";
import {
  elicited,
  formSupported,
  modernForm,
  modernRequest,
  type ApprovalSession,
  type Choice,
} from "./approval.js";
import type { AuditEvent, AuditLog } from "./audit.js";
import { cleanText, safeBody } from "./audit-content.js";
import { isObject, MCP_PREVIOUS_REVISION, type Frame } from "./jsonrpc.js";
import { members, rewrite, type Span } from "./json-spans.js";
import { toolFingerprint, type PinStore } from "./pins.js";
import { filterTools, toolCall } from "./policy-wire.js";
import {
  humanApprovalRequired,
  invalidCall,
  validName,
  type PolicyError,
  type PolicySession,
} from "./policy.js";
import type { Redactor } from "./redact.js";
import { scanReply, suspectedInjection } from "./responses.js";
import { discoveryRequired, ToolDiscovery } from "./tool-discovery.js";

export type Side = "client" | "server";
type Id = string | number;
const subscriptionKey = "io.modelcontextprotocol/subscriptionId";
// Task-augmented tools/call results arrive through these replies and
// notifications instead of the tools/call reply. MCP 2025-11-25 returns the
// CallToolResult from tasks/result. The 2026-07-28 tasks extension embeds it
// in a terminal tasks/get reply and in notifications/tasks.
// https://modelcontextprotocol.io/specification/2025-11-25/basic/utilities/tasks
// https://modelcontextprotocol.io/specification/2026-07-28/basic/utilities/tasks
const taskReplies = new Set(["tasks/result", "tasks/get", "tasks/list"]);
const taskNotifications = new Set([
  "notifications/tasks",
  "notifications/tasks/status",
]);

interface Pending {
  key: Id;
  originalSource: string;
  forwarded: string;
  method: string;
  tool?: string;
  generation?: bigint;
  release?: () => void;
  started?: number;
  rule?: number;
  legacyForm?: boolean;
  scan?: boolean;
}

interface Routed {
  destination: Side;
  source: string;
}

interface ResumeApproval {
  resume: () => Routed | undefined;
}

interface RouterOptions {
  approval?: ApprovalSession;
  audit?: Pick<AuditLog, "append">;
  emit?: (routed: Routed, key?: Id) => void;
  fail?: () => void;
  maxReverseRequests?: number;
}

interface Grant {
  key: string;
  choice: Choice;
}

interface Waiting {
  key: Id;
  start: number;
  abort: AbortController;
  finish: (choice?: Choice) => Routed | undefined;
  promptId?: string;
  command?: Promise<void>;
}

const maxWaiting = 32;
const maxPending = 4096;

function rpcError(id: string, error: PolicyError): string {
  return (
    '{"jsonrpc":"2.0","id":' +
    id +
    ',"error":' +
    JSON.stringify({ code: error.code, message: error.message }) +
    "}"
  );
}

function cancelPrompt(id: string): Routed {
  return {
    destination: "client",
    source: JSON.stringify({
      jsonrpc: "2.0",
      method: "notifications/cancelled",
      params: { requestId: id },
    }),
  };
}

class PendingRequests {
  readonly original = new Map<Id, Pending>();
  readonly forwarded = new Map<Id, Pending>();

  add(pending: Pending): void {
    this.original.set(pending.key, pending);
    this.forwarded.set(pending.forwarded, pending);
  }

  remove(pending: Pending): void {
    this.original.delete(pending.key);
    this.forwarded.delete(pending.forwarded);
    pending.release?.();
  }
}

function significantDigits(digits: string): string {
  let end = digits.length;
  while (digits[end - 1] === "0") end--;
  return digits.slice(0, end);
}

function sourceId(value: unknown, source: string): value is Id {
  if (typeof value === "string") return true;
  if (typeof value !== "number" || !Number.isSafeInteger(value)) return false;

  // Check the token as well: JSON.parse can round a fraction to a safe integer.
  const [coefficient = "", exponent = "0"] = source.toLowerCase().split("e");
  const [integer = "", fraction = ""] = coefficient.replace("-", "").split(".");
  const digits = (integer + fraction).replace(/^0+/, "");
  if (value === 0) return digits === "";
  const expected = String(Math.abs(value));
  return (
    digits.length + Number(exponent) - fraction.length === expected.length &&
    significantDigits(digits) === significantDigits(expected)
  );
}

export class Router {
  private nextId = 0n;
  private readonly client = new PendingRequests();
  private readonly server = new PendingRequests();
  private readonly discovery: ToolDiscovery | undefined;
  private readonly auditRedactor: Redactor | undefined;
  private readonly waiting = new Map<Id, Waiting>();
  private readonly prompts = new Map<string, Waiting>();
  private legacyForm = false;

  constructor(
    private readonly policy?: PolicySession,
    pins?: PinStore,
    private readonly report: (message: string) => void = () => {},
    private readonly options: RouterOptions = {},
  ) {
    this.auditRedactor = policy?.policy.responses?.redactor.withBuiltins();
    if (
      policy &&
      (pins ||
        (policy.policy.responses &&
          policy.policy.responses.injection !== "off"))
    )
      this.discovery = new ToolDiscovery(policy.policy, pins, report);
  }

  route(side: Side, frame: Frame, key?: Id): Routed | undefined {
    return this.process(side, frame, undefined, key);
  }

  clientRequestKey(forwarded: string): Id | undefined {
    return this.client.forwarded.get(forwarded)?.key;
  }

  private process(
    side: Side,
    frame: Frame,
    grant?: Grant,
    key?: Id,
  ): Routed | undefined {
    const method =
      "method" in frame.message && typeof frame.message.method === "string"
        ? frame.message.method
        : null;
    const event: AuditEvent = {
      direction: side === "client" ? "client-to-server" : "server-to-client",
      method,
      tool: null,
      rule: null,
      latency_ms: null,
      decision: "forward",
    };
    const forwarded = this.forward(side, frame, event, grant, key);
    const routed =
      typeof forwarded === "string"
        ? {
            source: forwarded,
            destination:
              side === "client" ? ("server" as const) : ("client" as const),
          }
        : forwarded && "destination" in forwarded
          ? forwarded
          : undefined;
    if (this.options.audit) {
      const redactor = this.auditRedactor;
      const message = frame.message;
      if (
        event.method === "tools/call" &&
        isObject(message.params) &&
        validName(message.params.name)
      )
        event.tool ??= message.params.name;
      if (frame.kind === "request" || frame.kind === "notification") {
        const input =
          frame.kind === "request" &&
          event.method === "tools/call" &&
          isObject(message.params)
            ? message.params.arguments
            : message.params;
        if (input !== undefined) event.arguments = safeBody(input, redactor);
      } else {
        event.result = safeBody(
          frame.kind === "success" ? frame.message.result : frame.message.error,
          redactor,
        );
      }
      if (!routed && event.decision === "forward") event.decision = "drop";
      if (event.method) {
        const method =
          event.method.length > 1024 ? "" : cleanText(event.method, redactor);
        event.method =
          method && method.length <= 1024 ? method : "[OMITTED:content-limit]";
      }
      if (event.tool) event.tool = cleanText(event.tool, redactor);
      this.options.audit.append(event);
    }
    return forwarded && typeof forwarded !== "string" && "resume" in forwarded
      ? forwarded.resume()
      : routed;
  }

  private takeWaiting(waiting: Waiting): void {
    this.waiting.delete(waiting.key);
    if (waiting.promptId) this.prompts.delete(waiting.promptId);
    waiting.abort.abort();
  }

  close(): void {
    for (const waiting of this.waiting.values()) this.takeWaiting(waiting);
  }

  async finishInput(): Promise<void> {
    const commands: Promise<void>[] = [];
    for (const waiting of this.waiting.values()) {
      if (waiting.command) commands.push(waiting.command);
      else this.takeWaiting(waiting);
    }
    await Promise.all(commands);
  }

  private waitForApproval(
    frame: Frame & { kind: "request" },
    requestKey: Id,
    key: string,
    name: string,
    args: ReturnType<typeof toolCall>["args"],
    argsSource: string,
    legacy: boolean,
    rejection: Routed,
    rule: number | null,
  ): Routed | undefined {
    const approval = this.options.approval!;
    const abort = new AbortController();
    const waiting: Waiting = {
      key: requestKey,
      start: performance.now(),
      abort,
      finish: (choice) => {
        if (abort.signal.aborted) return;
        this.takeWaiting(waiting);
        if (choice)
          return this.process("client", frame, { key, choice }, requestKey);
        this.options.audit?.append({
          direction: "local-to-client",
          method: "tools/call",
          tool: cleanText(name, this.auditRedactor),
          decision: "deny",
          latency_ms: performance.now() - waiting.start,
          rule,
        });
        return rejection;
      },
    };
    this.waiting.set(requestKey, waiting);
    const emit = (choice?: Choice) => {
      try {
        const routed = waiting.finish(choice);
        if (routed) this.options.emit?.(routed, requestKey);
      } catch {
        this.options.fail?.();
      }
    };
    if (legacy) {
      const promptId = "mcpwall-elicitation:" + randomUUID();
      waiting.promptId = promptId;
      this.prompts.set(promptId, waiting);
      if (this.options.emit) {
        const timer = setTimeout(() => {
          this.options.emit?.(cancelPrompt(promptId), requestKey);
          emit();
        }, approval.timeoutMs);
        abort.signal.addEventListener("abort", () => clearTimeout(timer), {
          once: true,
        });
      }
      return {
        destination: "client",
        source: JSON.stringify({
          jsonrpc: "2.0",
          id: promptId,
          method: "elicitation/create",
          params: approval.prompt(name, args, this.auditRedactor),
        }),
      };
    }
    waiting.command = approval
      .command(name, argsSource, abort.signal)
      .then(emit, () => emit());
    return undefined;
  }

  private forward(
    side: Side,
    frame: Frame,
    event: AuditEvent,
    grant?: Grant,
    correlation?: Id,
  ): string | Routed | ResumeApproval | undefined {
    const { source, message } = frame;
    const envelope = members(source);
    const outgoing = this[side];
    const incoming = side === "client" ? this.server : this.client;

    if (frame.kind === "request") {
      const span = envelope.get("id")!;
      const originalSource = source.slice(span.start, span.end);
      const { id, method } = frame.message;
      if (!sourceId(id, originalSource))
        throw new Error("Invalid MCP request ID");
      const key = correlation ?? id;
      if (
        side === "server" &&
        this.options.maxReverseRequests !== undefined &&
        outgoing.forwarded.size >= this.options.maxReverseRequests
      ) {
        throw new Error("Too many pending reverse requests");
      }
      if (
        outgoing.original.has(key) ||
        (side === "client" && this.waiting.has(key))
      )
        throw new Error("Duplicate in-flight request ID");
      if (outgoing.forwarded.size === maxPending) {
        event.decision = "deny";
        return {
          destination: side,
          source: rpcError(originalSource, {
            code: -32000,
            message: "Too many pending requests",
          }),
        };
      }
      let release: (() => void) | undefined;
      let tool =
        this.options.audit &&
        side === "client" &&
        method === "tools/call" &&
        isObject(message.params) &&
        validName(message.params.name)
          ? message.params.name
          : undefined;
      const edits: { span: Span; value: string }[] = [];
      if (this.policy && side === "client" && method === "tools/call") {
        let call: ReturnType<typeof toolCall>;
        try {
          call = toolCall(source, message.params, envelope.get("params"));
        } catch {
          event.decision = "deny";
          return {
            destination: side,
            source: rpcError(originalSource, invalidCall),
          };
        }
        tool = call.name;
        event.tool = tool;
        const guard = () => this.discovery?.callError(call.name);
        let admission = this.policy.admit(tool, call.args, guard);
        event.rule = admission.rule ?? null;
        const approval = this.options.approval;
        const params = message.params as ReturnType<typeof toolCall>["args"];
        const state = approval?.ownsState(params.requestState)
          ? params.requestState
          : undefined;
        if (
          state &&
          (admission.action !== "ask" ||
            admission.message !== humanApprovalRequired.message)
        ) {
          event.decision = "deny";
          return {
            destination: side,
            source: rpcError(originalSource, humanApprovalRequired),
          };
        }
        if (
          approval &&
          admission.action === "ask" &&
          admission.message === humanApprovalRequired.message
        ) {
          const rejection: Routed = {
            destination: side,
            source: rpcError(originalSource, admission),
          };
          try {
            const span = envelope.get("params")!;
            const prepared = approval.prepare(
              source,
              span,
              params,
              tool,
              id,
              this.discovery?.fingerprint(tool),
              state,
            );
            if (!prepared) {
              event.decision = "deny";
              return rejection;
            }
            const { key, baseKey, continuation, argsSource, replacement } =
              prepared;
            let selected = prepared.choice;
            if (replacement) edits.push({ span, value: replacement });
            if (grant) {
              if (grant.key !== key) {
                event.decision = "deny";
                return rejection;
              }
              selected = grant.choice;
            }
            if (selected || approval.has(key)) {
              admission = this.policy.admit(tool, call.args, guard, true);
              if (selected && admission.action === "allow") {
                try {
                  approval.remember(key, selected);
                } catch (error) {
                  admission.release?.();
                  throw error;
                }
              }
            } else if (modernRequest(params) && modernForm(params)) {
              const token = approval.issue(baseKey, id, continuation);
              if (token) {
                event.decision = "ask";
                return {
                  destination: side,
                  source:
                    '{"jsonrpc":"2.0","id":' +
                    originalSource +
                    ',"result":' +
                    JSON.stringify({
                      resultType: "input_required",
                      requestState: token,
                      inputRequests: {
                        approval: {
                          method: "elicitation/create",
                          params: approval.prompt(
                            tool,
                            call.args,
                            this.auditRedactor,
                          ),
                        },
                      },
                    }) +
                    "}",
                };
              }
            } else {
              const legacy = !modernRequest(params) && this.legacyForm;
              if (
                this.waiting.size < maxWaiting &&
                (legacy || (approval.commandConfigured && this.options.emit))
              ) {
                event.decision = "ask";
                return this.waitForApproval(
                  frame,
                  correlation ?? id,
                  key,
                  tool,
                  call.args,
                  argsSource,
                  legacy,
                  rejection,
                  event.rule,
                );
              }
            }
          } catch {
            this.report("Could not resolve tool call approval safely");
            event.decision = "deny";
            return rejection;
          }
        }
        event.rule = admission.rule ?? null;
        event.decision = admission.action === "allow" ? "allow" : "deny";
        if (admission.action !== "allow")
          return {
            destination: side,
            source: rpcError(originalSource, admission),
          };
        release = admission.release;
      }
      const forwarded = String(++this.nextId);
      outgoing.add({
        key,
        originalSource,
        forwarded,
        method,
        ...(this.options.audit && { started: performance.now() }),
        ...(event.rule !== null && { rule: event.rule }),
        ...(side === "client" &&
          method === "initialize" &&
          isObject(message.params) && {
            legacyForm: formSupported(message.params.capabilities),
          }),
        ...(tool && { tool }),
        ...(side === "client" &&
          this.policy?.policy.responses &&
          taskReplies.has(method) && { scan: true }),
        ...(this.discovery &&
          side === "client" &&
          method === "tools/list" && {
            generation: this.discovery.generation,
          }),
        ...(release && { release }),
      });
      return rewrite(source, [
        ...edits,
        { span, value: JSON.stringify(forwarded) },
      ]);
    }

    const subscriptionMember = (body: Span | undefined) => {
      if (!body) return undefined;
      const meta = members(source, body.start).get("_meta");
      return meta && members(source, meta.start).get(subscriptionKey);
    };

    if (frame.kind === "notification") {
      const listChanged =
        side === "server" &&
        message.method === "notifications/tools/list_changed";
      if (
        this.policy &&
        side === "client" &&
        (message.method === "tools/call" || message.method === "tools/list")
      )
        return undefined;
      const params = envelope.get("params");
      if (message.method === "notifications/cancelled") {
        if (!params || !isObject(message.params)) return undefined;
        const span = members(source, params.start).get("requestId");
        const id = message.params.requestId;
        if (!span || !sourceId(id, source.slice(span.start, span.end)))
          return undefined;
        const key = correlation ?? id;
        const waiting = side === "client" ? this.waiting.get(key) : undefined;
        if (waiting) {
          this.takeWaiting(waiting);
          if (waiting.promptId) return cancelPrompt(waiting.promptId);
          return undefined;
        }
        const subscription =
          side === "server" ? incoming.forwarded.get(id) : undefined;
        if (subscription?.method === "subscriptions/listen") {
          incoming.remove(subscription);
          return rewrite(source, [
            { span, value: subscription.originalSource },
          ]);
        }
        const pending = outgoing.original.get(key);
        if (!pending || pending.method === "initialize") return undefined;
        outgoing.remove(pending);
        return rewrite(source, [
          { span, value: JSON.stringify(pending.forwarded) },
        ]);
      }
      if (
        side === "server" &&
        isObject(message.params) &&
        isObject(message.params._meta) &&
        Object.hasOwn(message.params._meta, subscriptionKey)
      ) {
        const id = message.params._meta[subscriptionKey];
        const pending =
          typeof id === "string" ? incoming.forwarded.get(id) : undefined;
        if (pending?.method !== "subscriptions/listen") return undefined;
        if (listChanged) this.discovery?.invalidate();
        return rewrite(source, [
          { span: subscriptionMember(params)!, value: pending.originalSource },
        ]);
      }
      if (listChanged) this.discovery?.invalidate();
      const responses = this.policy?.policy.responses;
      if (
        responses &&
        side === "server" &&
        params &&
        taskNotifications.has(frame.message.method)
      ) {
        const original = source.slice(params.start, params.end);
        const scanned = scanReply(original, message.params, responses);
        const blocked =
          "code" in scanned ||
          (scanned.findings.size > 0 && responses.injection === "block");
        if ("code" in scanned)
          this.report(`Dropped ${frame.message.method}: ${scanned.message}`);
        else if (scanned.findings.size)
          this.report(
            `Prompt injection ${blocked ? "blocked" : "flagged"} in ${frame.message.method} (${[...scanned.findings].join(", ")})`,
          );
        if (blocked) {
          event.decision = "block";
          return undefined;
        }
        if (scanned.value !== original) {
          event.decision = "redact";
          return rewrite(source, [{ span: params, value: scanned.value }]);
        }
      }
      return source;
    }

    const id = frame.message.id;
    if (id === null || id === undefined)
      return frame.kind === "error" ? source : undefined;
    const prompt =
      side === "client" && typeof id === "string"
        ? this.prompts.get(id)
        : undefined;
    if (prompt) {
      event.method = "elicitation/create";
      event.latency_ms = performance.now() - prompt.start;
      let answer: Choice | undefined;
      if (frame.kind === "success") {
        try {
          toolFingerprint(source, envelope.get("result")!);
          answer = elicited(frame.message.result);
        } catch {
          // Ambiguous and malformed approvals are denied.
        }
      }
      event.decision = answer ? "allow" : "deny";
      return { resume: () => prompt.finish(answer) };
    }
    const pending = incoming.forwarded.get(id);
    if (!pending) return undefined;
    incoming.remove(pending);
    event.method = pending.method;
    event.tool = pending.tool ?? null;
    event.rule = pending.rule ?? null;
    if (pending.started !== undefined)
      event.latency_ms = performance.now() - pending.started;
    const edits = [
      { span: envelope.get("id")!, value: pending.originalSource },
    ];
    if (frame.kind === "success") {
      if (side === "server" && pending.method === "initialize")
        this.legacyForm =
          !!pending.legacyForm &&
          isObject(frame.message.result) &&
          frame.message.result.protocolVersion === MCP_PREVIOUS_REVISION;
      if (pending.method === "subscriptions/listen") {
        const span = subscriptionMember(envelope.get("result"));
        if (span) edits.push({ span, value: pending.originalSource });
      }
      if (this.policy && side === "server" && pending.method === "tools/list") {
        const discovery = this.discovery;
        if (
          discovery?.guardsCalls &&
          pending.generation !== discovery.generation
        )
          return rpcError(pending.originalSource, discoveryRequired);
        try {
          const { result } = frame.message;
          const span = envelope.get("result")!;
          const edit = filterTools(
            this.policy.policy,
            source,
            result,
            span,
            discovery &&
              ((tools) =>
                discovery.assess(source, tools, BigInt(pending.forwarded))),
          );
          if (edit && "code" in edit) {
            discovery?.invalidate();
            return rpcError(pending.originalSource, edit);
          }
          if (edit) edits.push(edit);
          if (
            discovery?.guardsCalls &&
            isObject(result) &&
            result.resultType === "complete" &&
            Object.hasOwn(result, "ttlMs")
          ) {
            const ttl = members(source, span.start).get("ttlMs")!;
            edits.push({ span: ttl, value: "0" });
          }
        } catch {
          discovery?.invalidate();
          return rpcError(pending.originalSource, {
            code: -32603,
            message: "Invalid upstream tools/list result",
          });
        }
      }
    }
    const responses = this.policy?.policy.responses;
    if (responses && side === "server" && (pending.tool || pending.scan)) {
      const span = envelope.get(frame.kind === "error" ? "error" : "result")!;
      const original = source.slice(span.start, span.end);
      const scanned = scanReply(
        original,
        frame.kind === "success" ? frame.message.result : undefined,
        responses,
      );
      if ("code" in scanned) {
        event.decision = "block";
        return rpcError(pending.originalSource, scanned);
      }
      if (scanned.findings.size) {
        const blocked = responses.injection === "block";
        this.report(
          `Prompt injection ${blocked ? "blocked" : "flagged"} in result for ${pending.tool ?? pending.method} (${[...scanned.findings].join(", ")})`,
        );
        if (blocked) {
          event.decision = "block";
          return rpcError(pending.originalSource, suspectedInjection);
        }
      }
      if (scanned.value !== original) {
        event.decision = "redact";
        edits.push({ span, value: scanned.value });
      }
    }
    return rewrite(source, edits);
  }
}
