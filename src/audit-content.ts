import { canonicalJson } from "./jcs.js";
import { isObject } from "./jsonrpc.js";
import { Redactor } from "./redact.js";

const builtins = new Redactor(true, []);
const credential =
  /^(?:authorization|cookie|set-cookie|password|passwd|secret|client[_-]?secret|api[_-]?key|aws_secret_access_key|(?:access|auth|bearer|id|refresh)[_-]?token|private[_-]?key|token|credentials|requestState)$/i;

export function cleanText(text: string, redactor = builtins): string {
  return redactor.redact(text).toWellFormed();
}

export function safeBody(
  value: unknown,
  redactor: Redactor | undefined,
  bytes = 64 * 1024,
): unknown {
  let items = 0;
  function redact(input: unknown, depth: number, field?: string): unknown {
    if (++items > 8192 || depth > 48) throw new Error("Content limit");
    if (field && credential.test(field)) return "[REDACTED:credential-field]";
    if (typeof input === "string") {
      if (input.length > bytes) throw new Error("Oversized content");
      return cleanText(input, redactor);
    }
    if (Array.isArray(input))
      return input.map((item: unknown) => redact(item, depth + 1));
    if (!isObject(input)) return input;
    const entries = new Map<string, unknown>();
    for (const [key, item] of Object.entries(input)) {
      if (key.length > bytes) throw new Error("Oversized content");
      const name = cleanText(key, redactor);
      if (entries.has(name)) throw new Error("Ambiguous redacted keys");
      entries.set(
        name,
        key === "blob" ||
          (key === "data" && (input.type === "image" || input.type === "audio"))
          ? "[OMITTED:encoded-content]"
          : redact(item, depth + 1, key),
      );
    }
    return Object.fromEntries(entries);
  }
  try {
    const cleaned = redact(value, 0);
    if (Buffer.byteLength(canonicalJson(cleaned)) <= bytes) return cleaned;
  } catch {
    // Never fall back to storing a raw, partially redacted body.
  }
  return "[OMITTED:content-limit]";
}
