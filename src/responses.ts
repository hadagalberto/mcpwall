import {
  injectionFindings,
  type Finding,
  type InjectionMode,
} from "./injection.js";
import {
  elements,
  members,
  rewrite,
  skipSpace,
  stringEnd,
  type Span,
} from "./json-spans.js";
import { isObject } from "./jsonrpc.js";
import type { PolicyError } from "./policy.js";
import type { Redactor } from "./redact.js";

export interface ResponsePolicy {
  maxResultBytes: number;
  redactor: Redactor;
  injection: InjectionMode;
}

export const resultTooLarge: PolicyError = {
  code: -32014,
  message: "Upstream tool result exceeds the configured byte limit",
};
export const suspectedInjection: PolicyError = {
  code: -32015,
  message: "Tool result or definition blocked by prompt-injection policy",
};
export const invalidToolResult: PolicyError = {
  code: -32603,
  message: "Upstream tool result could not be scanned safely",
};

interface Scanned {
  value: string;
  findings: Set<Finding>;
}

function encodedPayloads(
  source: string,
  result: unknown,
  start = 0,
  blobs = new Map<number, "utf8" | "opaque">(),
): Map<number, "utf8" | "opaque"> {
  if (!isObject(result)) return blobs;
  const fields = members(source, start);
  // A task reply or notification nests the CallToolResult under `result`.
  const nested = fields.get("result");
  if (nested && isObject(result.result) && start === 0)
    encodedPayloads(source, result.result, nested.start, blobs);
  if (!Array.isArray(result.content)) return blobs;
  const content = fields.get("content");
  if (!content) return blobs;
  let index = 0;
  for (const entry of elements(source, content.start)) {
    const item: unknown = result.content[index++];
    if (!isObject(item)) continue;
    if (item.type === "resource" && isObject(item.resource)) {
      const resource = members(source, entry.start).get("resource")!;
      const blob = members(source, resource.start).get("blob");
      if (blob) blobs.set(blob.start, "utf8");
    } else if (item.type === "image" || item.type === "audio") {
      const data = members(source, entry.start).get("data");
      if (data) blobs.set(data.start, "opaque");
    }
  }
  return blobs;
}

function decodeBlob(value: string): string | undefined {
  if (value.length % 4 || /[^A-Za-z0-9+/=]/.test(value)) return undefined;
  const bytes = Buffer.from(value, "base64");
  if (bytes.toString("base64") !== value) return undefined;
  try {
    return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(
      bytes,
    );
  } catch {
    return undefined;
  }
}

interface ObjectScope {
  keys: Set<string>;
  field?: string;
}

// Scan decoded strings while preserving raw numeric tokens and untouched data.
// The enclosing frame has already been parsed as JSON.
function scanStrings(
  source: string,
  injection: InjectionMode,
  redactor?: Redactor,
  blobs?: Map<number, "utf8" | "opaque">,
): Scanned {
  const findings = new Set<Finding>();
  const edits: { span: Span; value: string }[] = [];
  const stack: (ObjectScope | undefined)[] = [];
  const delimiters = /["{}[\],]/g;
  for (let count = 0; ; count++) {
    const match = delimiters.exec(source);
    if (!match) break;
    if (count === 131_072 || stack.length > 64)
      throw new Error("Tool content is too complex");
    const scope = stack.at(-1);
    switch (match[0]) {
      case "{":
        stack.push({ keys: new Set() });
        break;
      case "[":
        stack.push(undefined);
        break;
      case "}":
      case "]":
        stack.pop();
        break;
      case ",":
        if (scope) delete scope.field;
        break;
      case '"': {
        const start = match.index;
        const end = stringEnd(source, start);
        delimiters.lastIndex = end;
        const original = JSON.parse(source.slice(start, end)) as string;
        const key = scope && source[skipSpace(source, end)] === ":";
        if (key) scope.field = original;
        const blob = blobs?.get(start);
        if (blob === "opaque") break;
        const text = blob ? decodeBlob(original) : original;
        if (text === undefined) break;
        if (injection !== "off") {
          for (const finding of injectionFindings(text)) findings.add(finding);
        }
        const scanned =
          redactor?.redact(text, key ? undefined : scope?.field) ?? text;
        if (key) {
          if (scope.keys.has(scanned))
            throw new Error("Ambiguous tool content keys");
          scope.keys.add(scanned);
        }
        if (scanned !== text) {
          const value = blob
            ? Buffer.from(scanned).toString("base64")
            : scanned;
          edits.push({ span: { start, end }, value: JSON.stringify(value) });
        }
        break;
      }
    }
  }
  return { value: edits.length ? rewrite(source, edits) : source, findings };
}

export function scanDefinition(
  source: string,
  injection: InjectionMode,
): Set<Finding> {
  return scanStrings(source, injection).findings;
}

export function scanReply(
  body: string,
  result: unknown,
  config: ResponsePolicy,
): Scanned | PolicyError {
  if (Buffer.byteLength(body) > config.maxResultBytes) return resultTooLarge;
  try {
    const scanned = scanStrings(
      body,
      config.injection,
      config.redactor,
      encodedPayloads(body, result),
    );
    return Buffer.byteLength(scanned.value) > config.maxResultBytes
      ? resultTooLarge
      : scanned;
  } catch {
    return invalidToolResult;
  }
}
