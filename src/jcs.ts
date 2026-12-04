import { createHash } from "node:crypto";
import { isObject } from "./jsonrpc.js";

function quote(value: string): string {
  // RFC 8785 §3.2.2.2 requires rejecting unpaired UTF-16 surrogates.
  if (/[\uD800-\uDFFF]/u.test(value))
    throw new Error("Invalid Unicode in JSON");
  return JSON.stringify(value);
}

export function canonicalJson(value: unknown, depth = 0): string {
  if (depth > 64) throw new Error("JSON nesting limit exceeded");
  if (typeof value === "string") return quote(value);
  if (value === null || typeof value === "boolean" || Number.isFinite(value))
    return JSON.stringify(value);
  if (Array.isArray(value))
    return (
      "[" +
      value.map((entry: unknown) => canonicalJson(entry, depth + 1)).join(",") +
      "]"
    );
  if (isObject(value)) {
    // Sort the unescaped UTF-16 keys. Emit them directly because JSON.stringify
    // would enumerate integer-like object keys in numeric order.
    return (
      "{" +
      Object.keys(value)
        .sort()
        .map((key) => quote(key) + ":" + canonicalJson(value[key], depth + 1))
        .join(",") +
      "}"
    );
  }
  throw new Error("Invalid JSON value");
}

export function sha256(value: string | Buffer): string {
  return createHash("sha256").update(value).digest("hex");
}

export function isSha256(value: unknown): value is string {
  return typeof value === "string" && /^[a-f0-9]{64}$/.test(value);
}
