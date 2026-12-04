import type { Span } from "./json-spans.js";
import { maxPinnedTools, toolFingerprint, type PinStore } from "./pins.js";
import type { Policy, PolicyError } from "./policy.js";
import { scanDefinition, suspectedInjection } from "./responses.js";

export const discoveryRequired: PolicyError = {
  code: -32016,
  message: "Current tool definition is unavailable; refresh tools/list",
};
export const pinUnavailable: PolicyError = {
  code: -32016,
  message: "Tool pins could not be checked",
};
const pinChanged: PolicyError = {
  code: -32016,
  message: "Tool definition changed; review and approve its pending pin",
};
const pinApprovalRequired: PolicyError = {
  code: -32011,
  message: "Changed tool definition requires approval via mcpwall pins approve",
};

interface Observation {
  request: bigint;
  blocked: boolean;
  hash?: string;
}

export class ToolDiscovery {
  generation = 0n;
  private readonly observed = new Map<string, Observation>();

  constructor(
    private readonly policy: Policy,
    private readonly pins: PinStore | undefined,
    private readonly report: (message: string) => void,
  ) {}

  get guardsCalls(): boolean {
    return !!this.pins || this.policy.responses?.injection === "block";
  }

  invalidate(): void {
    this.generation++;
    this.observed.clear();
  }

  fingerprint(name: string): string | undefined {
    return this.observed.get(name)?.hash;
  }

  callError(name: string): PolicyError | undefined {
    if (!this.guardsCalls) return;
    const tool = this.observed.get(name);
    if (tool?.blocked) return suspectedInjection;
    if (!tool) {
      return this.pins
        ? discoveryRequired
        : {
            code: suspectedInjection.code,
            message:
              "Tool definition must pass prompt-injection screening via tools/list",
          };
    }
    if (!this.pins) return;
    try {
      const approved = this.pins.approved(name);
      if (!approved) return discoveryRequired;
      if (tool.hash === approved || this.policy.pinning === "warn") return;
      return this.policy.pinning === "ask" ? pinApprovalRequired : pinChanged;
    } catch {
      return pinUnavailable;
    }
  }

  assess(
    source: string,
    tools: ReadonlyMap<string, Span>,
    request: bigint,
  ): Set<string> | PolicyError {
    const mode = this.policy.responses?.injection ?? "off";
    const blocked = new Set<string>();
    const observations = new Map<string, Observation>();
    const fingerprints = new Map<string, string>();
    for (const [name, entry] of tools) {
      const previous = this.observed.get(name);
      if (previous && previous.request > request) {
        blocked.add(name);
        continue;
      }
      const hash = this.pins && toolFingerprint(source, entry);
      if (hash) fingerprints.set(name, hash);
      if (mode !== "off") {
        const findings = scanDefinition(
          source.slice(entry.start, entry.end),
          mode,
        );
        if (findings.size)
          this.report(
            `Prompt injection ${mode === "block" ? "blocked" : "flagged"} in tool definition ${name} (${[...findings].join(", ")})`,
          );
        if (findings.size && mode === "block") {
          blocked.add(name);
          observations.set(name, {
            request,
            blocked: true,
            ...(hash && { hash }),
          });
          continue;
        }
      }
      if (this.guardsCalls)
        observations.set(name, {
          request,
          blocked: false,
          ...(hash && { hash }),
        });
    }

    if (
      observations.size > maxPinnedTools ||
      this.observed.size +
        [...observations.keys()].filter((name) => !this.observed.has(name))
          .length >
        maxPinnedTools
    )
      return discoveryRequired;
    if (this.pins) {
      try {
        for (const name of this.pins.observe(fingerprints)) {
          this.report(
            `Tool pin changed for ${name} (${this.policy.pinning ?? "block"})`,
          );
          if (this.policy.pinning !== "warn") blocked.add(name);
        }
      } catch {
        this.report("Could not update tool pins");
        return pinUnavailable;
      }
    }
    for (const [name, observation] of observations)
      this.observed.set(name, observation);
    return blocked;
  }
}
