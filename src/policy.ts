import { performance } from "node:perf_hooks";
import type { JsonObject } from "./jsonrpc.js";
import type { PinMode } from "./pins.js";
import type { ResponsePolicy } from "./responses.js";

export type Action = "allow" | "deny" | "ask";
export type NameMatcher = (name: string) => boolean;
export type ArgumentMatcher = (args: JsonObject) => boolean;

export interface PolicyRule {
  tool: string;
  name: NameMatcher;
  action: Action;
  arguments: ArgumentMatcher[] | null; // A false schema can never match.
}

export interface RateLimit {
  tool: string;
  name: NameMatcher;
  capacity: number;
  refillPerSecond: number;
}

export interface PolicyError {
  code: number;
  message: string;
}

type Rejection = PolicyError & { action: "deny" | "ask"; rule?: number };
type Allow = { action: "allow"; rule?: number };
export type Decision = Allow | Rejection;
type Admission = (Allow & { release?: () => void }) | Rejection;

export const invalidCall = {
  code: -32602,
  message: "Invalid tools/call parameters",
};
export const humanApprovalRequired = {
  code: -32011,
  message: "Tool call requires human approval",
};
const rateExceeded = {
  action: "deny",
  code: -32012,
  message: "Tool call rate limit exceeded",
} as const;
const maxBuckets = 4096;

export function validName(name: unknown): name is string {
  return (
    typeof name === "string" &&
    name.length > 0 &&
    name.length <= 128 &&
    !/[^A-Za-z0-9_.-]/.test(name)
  );
}

function decision(action: Action, rule?: number): Decision {
  const matched = rule === undefined ? {} : { rule };
  switch (action) {
    case "allow":
      return { action, ...matched };
    case "deny":
      return {
        action,
        code: -32010,
        message: "Tool call denied by policy",
        ...matched,
      };
    case "ask":
      return {
        action,
        ...humanApprovalRequired,
        ...matched,
      };
  }
}

export class Policy {
  constructor(
    readonly defaultAction: Action,
    private readonly rules: PolicyRule[],
    private readonly rateLimits: RateLimit[],
    private readonly maxConcurrent?: number,
    readonly responses?: ResponsePolicy,
    readonly pinning?: PinMode,
  ) {}

  describe(): object {
    return {
      default: this.defaultAction,
      rules: this.rules.map(({ tool, action, arguments: matchers }) => ({
        tool,
        action,
        matchers: matchers?.length ?? 1,
        ...(matchers === null && { neverMatches: true }),
      })),
      rateLimits: this.rateLimits.map(
        ({ tool, capacity, refillPerSecond }) => ({
          tool,
          capacity,
          refillPerSecond,
        }),
      ),
      ...(this.maxConcurrent !== undefined && {
        maxConcurrent: this.maxConcurrent,
      }),
      ...(this.responses && {
        responses: {
          maxResultBytes: this.responses.maxResultBytes,
          injection: this.responses.injection,
        },
      }),
      ...(this.pinning && { pinning: this.pinning }),
    };
  }

  visible(name: unknown): boolean {
    if (!validName(name)) return false;
    for (const rule of this.rules) {
      if (rule.arguments === null || !rule.name(name)) continue;
      if (rule.action !== "deny") return true;
      if (rule.arguments.length === 0) return false;
    }
    return this.defaultAction !== "deny";
  }

  decide(name: string, args: JsonObject): Decision {
    if (!validName(name)) return { action: "deny", ...invalidCall };
    for (const [index, rule] of this.rules.entries()) {
      if (rule.arguments === null || !rule.name(name)) continue;
      try {
        if (rule.arguments.every((match) => match(args)))
          return decision(rule.action, index + 1);
      } catch {
        return {
          action: "deny",
          code: -32010,
          message: "Tool arguments could not be evaluated safely",
          rule: index + 1,
        };
      }
    }
    return decision(this.defaultAction);
  }

  session(now: () => number = () => performance.now()): PolicySession {
    return new PolicySession(this, this.rateLimits, this.maxConcurrent, now);
  }
}

interface Bucket {
  tokens: number;
  updated: number;
  limit: RateLimit;
}

function available(bucket: Bucket, now: number): number {
  return Math.min(
    bucket.limit.capacity,
    bucket.tokens +
      (Math.max(0, now - bucket.updated) * bucket.limit.refillPerSecond) / 1000,
  );
}

export class PolicySession {
  private readonly buckets = new Map<string, Bucket>();
  private active = 0;

  constructor(
    readonly policy: Policy,
    private readonly limits: RateLimit[],
    private readonly maxConcurrent: number | undefined,
    private readonly now: () => number,
  ) {}

  admit(
    name: string,
    args: JsonObject,
    guard?: () => PolicyError | undefined,
    approved = false,
  ): Admission {
    const result = this.policy.decide(name, args);
    if (result.action === "deny") return result;
    const rejection = guard?.();
    if (rejection)
      return {
        action: rejection.code === -32011 ? "ask" : "deny",
        ...(result.rule !== undefined && { rule: result.rule }),
        ...rejection,
      };
    if (result.action === "ask" && !approved) return result;
    const allowed: Allow = {
      action: "allow",
      ...(result.rule !== undefined && { rule: result.rule }),
    };
    if (this.maxConcurrent !== undefined && this.active >= this.maxConcurrent)
      return {
        action: "deny",
        ...(result.rule !== undefined && { rule: result.rule }),
        code: -32013,
        message: "Concurrent tool call limit exceeded",
      };

    const limit = this.limits.find((rate) => rate.name(name));
    if (limit && !this.take(name, limit))
      return {
        ...rateExceeded,
        ...(result.rule !== undefined && { rule: result.rule }),
      };
    if (this.maxConcurrent === undefined) return allowed;

    this.active++;
    let released = false;
    return {
      ...allowed,
      release: () => {
        if (released) return;
        released = true;
        this.active--;
      },
    };
  }

  private take(name: string, limit: RateLimit): boolean {
    const now = this.now();
    const bucket = this.buckets.get(name);
    const tokens = bucket ? available(bucket, now) : limit.capacity;
    if (tokens < 1) return false;
    if (!bucket && this.buckets.size === maxBuckets) {
      // Replacing an exhausted bucket would allow a caller to reset its quota
      // by varying tool names. A fully refilled bucket can be reconstructed.
      for (const [key, old] of this.buckets) {
        if (available(old, now) === old.limit.capacity) {
          this.buckets.delete(key);
          break;
        }
      }
      if (this.buckets.size === maxBuckets) return false;
    }
    this.buckets.set(name, { tokens: tokens - 1, updated: now, limit });
    return true;
  }
}
