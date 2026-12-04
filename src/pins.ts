import { createHash, randomUUID } from "node:crypto";
import {
  closeSync,
  constants,
  fstatSync,
  openSync,
  readSync,
  renameSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { sameDecimal } from "./decimal.js";
import { elements, members, type Span } from "./json-spans.js";
import { isObject } from "./jsonrpc.js";
import { validName } from "./policy.js";

export type PinMode = "warn" | "block" | "ask";
export const maxPinnedTools = 4096;
const maxFileBytes = 2 * 1024 * 1024;

interface Pin {
  name: string;
  approved: string;
  pending?: string;
}

function isHash(value: unknown): value is string {
  return (
    typeof value === "string" && value.length === 64 && !/[^a-f0-9]/.test(value)
  );
}

export function toolFingerprint(
  source: string,
  entry: Span,
  preserveNegativeZero = false,
): string {
  let count = 0;
  function canonical(span: Span, depth: number): string {
    if (++count > 8192 || depth > 48)
      throw new Error("Tool definition is too complex to pin");
    switch (source[span.start]) {
      case "{": {
        const fields = members(source, span.start);
        return (
          "{" +
          [...fields.keys()]
            .sort()
            .map(
              (key) =>
                JSON.stringify(key) +
                ":" +
                canonical(fields.get(key)!, depth + 1),
            )
            .join(",") +
          "}"
        );
      }
      case "[":
        return (
          "[" +
          Array.from(elements(source, span.start), (child) =>
            canonical(child, depth + 1),
          ).join(",") +
          "]"
        );
      default: {
        const token = source.slice(span.start, span.end);
        const value: unknown = JSON.parse(token);
        if (
          typeof value === "number" &&
          (!Number.isFinite(value) ||
            (Number.isInteger(value) && !Number.isSafeInteger(value)) ||
            !sameDecimal(token, value))
        )
          throw new Error(
            "Tool definition number cannot be pinned without rounding",
          );
        return preserveNegativeZero && Object.is(value, -0)
          ? "-0"
          : JSON.stringify(value);
      }
    }
  }
  return createHash("sha256").update(canonical(entry, 0)).digest("hex");
}

function readPinFile(filename: string): string | undefined {
  let fd: number;
  try {
    fd = openSync(filename, constants.O_RDONLY | (constants.O_NONBLOCK ?? 0));
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return undefined;
    throw error;
  }
  try {
    const stat = fstatSync(fd);
    if (!stat.isFile() || stat.size > maxFileBytes)
      throw new Error("Expected a regular pin file of at most 2 MiB");
    const buffer = Buffer.alloc(stat.size + 1);
    let offset = 0;
    while (offset < buffer.length) {
      const read = readSync(fd, buffer, offset, buffer.length - offset, null);
      if (!read) break;
      offset += read;
    }
    if (offset !== stat.size) throw new Error("Pin file changed while reading");
    return new TextDecoder("utf-8", { fatal: true }).decode(
      buffer.subarray(0, offset),
    );
  } finally {
    closeSync(fd);
  }
}

export class PinStore {
  constructor(private readonly filename: string) {
    this.read();
  }

  private read(): Map<string, Pin> {
    const source = readPinFile(this.filename);
    const pins = new Map<string, Pin>();
    if (source === undefined) return pins;
    try {
      const data: unknown = JSON.parse(source);
      const fields = members(source);
      if (
        !isObject(data) ||
        data.version !== 1 ||
        fields.size !== 2 ||
        !Array.isArray(data.tools) ||
        data.tools.length > maxPinnedTools
      )
        throw new Error("Invalid pin file envelope");
      let index = 0;
      for (const entry of elements(source, fields.get("tools")!.start)) {
        const pin: unknown = data.tools[index++];
        if (
          !isObject(pin) ||
          !validName(pin.name) ||
          !isHash(pin.approved) ||
          (Object.hasOwn(pin, "pending") &&
            (!isHash(pin.pending) || pin.pending === pin.approved)) ||
          members(source, entry.start).size !==
            (pin.pending === undefined ? 2 : 3) ||
          pins.has(pin.name)
        )
          throw new Error("Invalid pin file entry");
        pins.set(pin.name, {
          name: pin.name,
          approved: pin.approved,
          ...(typeof pin.pending === "string" && { pending: pin.pending }),
        });
      }
      return pins;
    } catch {
      throw new Error(
        "Invalid pin file (expected version 1 and unique tool names and hashes)",
      );
    }
  }

  private save(pins: Map<string, Pin>): void {
    if (pins.size > maxPinnedTools)
      throw new Error("Pin file tool limit exceeded");
    const temp = this.filename + "." + randomUUID() + ".tmp";
    try {
      const data = { version: 1, tools: this.sorted(pins) };
      writeFileSync(temp, JSON.stringify(data, null, 2) + "\n", {
        flag: "wx",
        mode: 0o600,
      });
      renameSync(temp, this.filename);
    } finally {
      rmSync(temp, { force: true });
    }
  }

  private update<T>(
    modify: (pins: Map<string, Pin>) => { result: T; changed: boolean },
  ): T {
    const lock = this.filename + ".lock";
    const fd = openSync(lock, "wx", 0o600);
    try {
      const pins = this.read();
      const { result, changed } = modify(pins);
      if (changed) this.save(pins);
      return result;
    } finally {
      closeSync(fd);
      rmSync(lock);
    }
  }

  private sorted(pins: Map<string, Pin>): Pin[] {
    return [...pins.keys()].sort().map((name) => pins.get(name)!);
  }

  list(): Pin[] {
    return this.sorted(this.read());
  }

  approved(name: string): string | undefined {
    return this.read().get(name)?.approved;
  }

  observe(fingerprints: ReadonlyMap<string, string>): Set<string> {
    if (!fingerprints.size) return new Set();
    return this.update((pins) => {
      const mismatches = new Set<string>();
      let changed = false;
      for (const [name, observed] of fingerprints) {
        const pin = pins.get(name);
        if (!pin) {
          pins.set(name, { name, approved: observed });
          changed = true;
        } else if (observed !== pin.approved) {
          mismatches.add(name);
          if (pin.pending !== observed) {
            pin.pending = observed;
            changed = true;
          }
        } else if (pin.pending !== undefined) {
          delete pin.pending;
          changed = true;
        }
      }
      return { result: mismatches, changed };
    });
  }

  approve(name: string, expected: string): Pin {
    if (!validName(name) || !isHash(expected))
      throw new Error("Expected a tool name and a lowercase SHA-256 hash");
    return this.update((pins) => {
      const pin = pins.get(name);
      if (pin?.pending !== expected)
        throw new Error("The requested hash is not pending for that tool");
      const result = { name, approved: expected };
      pins.set(name, result);
      return { result, changed: true };
    });
  }

  reset(name?: string): void {
    this.update((pins) => {
      if (name === undefined) {
        const changed = pins.size > 0;
        pins.clear();
        return { result: undefined, changed };
      }
      if (!pins.delete(name)) throw new Error("No pin for that tool");
      return { result: undefined, changed: true };
    });
  }
}
