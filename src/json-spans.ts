export interface Span {
  start: number;
  end: number;
}

const whitespace = /[ \t\r\n]*/y;
const stringSpecial = /["\\]/g;
const primitive = /[^,}\] \t\r\n]+/y;

export function skipSpace(source: string, start: number): number {
  whitespace.lastIndex = start;
  whitespace.test(source);
  return whitespace.lastIndex;
}

export function stringEnd(source: string, start: number): number {
  stringSpecial.lastIndex = start + 1;
  while (stringSpecial.exec(source)?.[0] === "\\") stringSpecial.lastIndex++;
  return stringSpecial.lastIndex;
}

function valueEnd(source: string, start: number): number {
  const first = source[start];
  if (first === '"') return stringEnd(source, start);
  if (first !== "{" && first !== "[") {
    primitive.lastIndex = start;
    primitive.test(source);
    return primitive.lastIndex;
  }
  let depth = 1;
  let offset = start + 1;
  while (depth > 0) {
    const character = source[offset];
    if (character === '"') {
      offset = stringEnd(source, offset);
    } else {
      if (character === "{" || character === "[") depth++;
      if (character === "}" || character === "]") depth--;
      offset++;
    }
  }
  return offset;
}

/** Locate members in an already parsed JSON object. Values are opaque and can be deeply nested. */
export function members(source: string, start = 0): Map<string, Span> {
  let offset = skipSpace(source, start);
  const spans = new Map<string, Span>();
  if (source[offset] !== "{") return spans;
  offset = skipSpace(source, offset + 1);
  while (source[offset] !== "}") {
    const nameEnd = stringEnd(source, offset);
    const name = JSON.parse(source.slice(offset, nameEnd)) as string;
    const valueStart = skipSpace(source, skipSpace(source, nameEnd) + 1);
    const end = valueEnd(source, valueStart);
    if (spans.has(name))
      throw new Error("Duplicate JSON member in protocol envelope");
    spans.set(name, { start: valueStart, end });
    offset = skipSpace(source, end);
    if (source[offset] === ",") offset = skipSpace(source, offset + 1);
  }
  return spans;
}

/** Iterate the opaque elements of an already parsed JSON array. */
export function* elements(source: string, start: number): Generator<Span> {
  let offset = skipSpace(source, start + 1);
  while (source[offset] !== "]") {
    const end = valueEnd(source, offset);
    yield { start: offset, end };
    offset = skipSpace(source, end);
    if (source[offset] === ",") offset = skipSpace(source, offset + 1);
  }
}

export function rewrite(
  source: string,
  edits: { span: Span; value: string }[],
): string {
  const parts: string[] = [];
  let cursor = 0;
  for (const { span, value } of edits.sort(
    (a, b) => a.span.start - b.span.start,
  )) {
    parts.push(source.slice(cursor, span.start), value);
    cursor = span.end;
  }
  parts.push(source.slice(cursor));
  return parts.join("");
}
