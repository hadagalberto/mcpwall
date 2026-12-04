import { sameDecimal } from "./decimal.js";
import { elements, members, type Span } from "./json-spans.js";
import { isObject, type JsonObject } from "./jsonrpc.js";
import { validName, type Policy, type PolicyError } from "./policy.js";

function checkArguments(source: string, root: Span): void {
  const pending = [{ span: root, depth: 0 }];
  let count = 0;
  while (pending.length) {
    const {
      span: { start, end },
      depth,
    } = pending.pop()!;
    if (++count > 2048 || depth > 48)
      throw new Error("Tool arguments are too complex");
    const first = source[start]!;
    const children =
      first === "{"
        ? members(source, start).values()
        : first === "["
          ? elements(source, start)
          : undefined;
    if (children) {
      for (const span of children) {
        if (pending.length + count >= 2048)
          throw new Error("Tool arguments are too complex");
        pending.push({ span, depth: depth + 1 });
      }
    } else if (first === "-" || (first >= "0" && first <= "9")) {
      const token = source.slice(start, end);
      const value = Number(token);
      if (
        !Number.isFinite(value) ||
        (Number.isInteger(value) && !Number.isSafeInteger(value)) ||
        !sameDecimal(token, value)
      )
        throw new Error(
          "Tool argument number cannot be matched without rounding",
        );
    }
  }
}

export function toolCall(
  source: string,
  params: unknown,
  span: Span | undefined,
): { name: string; args: JsonObject } {
  if (!span || !isObject(params) || !validName(params.name))
    throw new Error("Expected tools/call parameters with a valid tool name");
  if (
    span.end - span.start > 256 * 1024 ||
    Buffer.byteLength(source.slice(span.start, span.end)) > 256 * 1024
  )
    throw new Error("Tool call parameters exceed 256 KiB");
  const argumentsSpan = members(source, span.start).get("arguments");
  if (!argumentsSpan) return { name: params.name, args: {} };
  if (!isObject(params.arguments))
    throw new Error("Tool arguments must be an object");
  checkArguments(source, argumentsSpan);
  return { name: params.name, args: params.arguments };
}

export function filterTools(
  policy: Policy,
  source: string,
  result: unknown,
  span: Span,
  assess?: (tools: ReadonlyMap<string, Span>) => Set<string> | PolicyError,
): { span: Span; value: string } | PolicyError | undefined {
  const toolsSpan = members(source, span.start).get("tools");
  if (!isObject(result) || !Array.isArray(result.tools) || !toolsSpan)
    throw new Error("Invalid tools/list result");
  const eligible: { name: string; entry: Span }[] = [];
  const observations = new Map<string, Span>();
  let index = 0;
  for (const entry of elements(source, toolsSpan.start)) {
    const tool: unknown = result.tools[index++];
    if (!isObject(tool) || !validName(tool.name) || !policy.visible(tool.name))
      continue;
    try {
      members(source, entry.start); // A duplicate name can be interpreted differently by the client.
    } catch (error) {
      if (assess) throw error;
      continue;
    }
    if (assess && observations.has(tool.name))
      throw new Error("Duplicate upstream tool name");
    observations.set(tool.name, entry);
    eligible.push({ name: tool.name, entry });
  }
  const blocked = assess?.(observations);
  if (blocked && !(blocked instanceof Set)) return blocked;
  const kept = eligible
    .filter(({ name }) => !blocked?.has(name))
    .map(({ entry }) => source.slice(entry.start, entry.end));
  return kept.length === index
    ? undefined
    : { span: toolsSpan, value: "[" + kept.join(",") + "]" };
}
