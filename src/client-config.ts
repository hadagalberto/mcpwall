import { parseTree, type Node, type ParseError } from "jsonc-parser";
import { getStaticTOMLValue, parseTOML, type AST } from "toml-eslint-parser";
import { canonicalJson } from "./jcs.js";
import { rewrite, type Span } from "./json-spans.js";

interface Edit {
  span: Span;
  value: string;
}
interface Launch {
  command: string;
  prefix: readonly string[];
  policy?: string;
  /** Receives each upstream executable that gets wrapped. */
  seen?: string[];
}

function insert(offset: number, value: string): Edit {
  return { span: { start: offset, end: offset }, value };
}

function wrapperArgs(launch: Launch, command: string): string[] {
  if (!command || command.includes("\0"))
    throw new Error("Invalid MCP executable");
  launch.seen?.push(command);
  return [
    ...launch.prefix,
    "wrap",
    ...(launch.policy ? ["--policy", launch.policy] : []),
    "--",
    command,
  ];
}

function wrapped(launch: Launch, command: string, args: unknown): boolean {
  return (
    Array.isArray(args) &&
    ((/^mcpwall(?:\.(?:exe|cmd))?$/i.test(command.split(/[/\\]/).at(-1)!) &&
      args[0] === "wrap") ||
      (command === launch.command &&
        launch.prefix.every((value, index) => value === args[index]) &&
        args[launch.prefix.length] === "wrap"))
  );
}

function jsonFields(node: Node): Map<string, Node> {
  if (node.type !== "object")
    throw new Error("Expected a JSON configuration object");
  const fields = new Map<string, Node>();
  for (const property of node.children ?? []) {
    const [key, value] = property.children!;
    if (fields.has(key!.value as string))
      throw new Error("Duplicate configuration key");
    fields.set(key!.value as string, value!);
  }
  return fields;
}

function editJson(
  source: string,
  launch: Launch,
  vscode: boolean,
  claudeCode: boolean,
): Edit[] {
  const errors: ParseError[] = [];
  const root = parseTree(source, errors, {
    disallowComments: !vscode,
    allowTrailingComma: vscode,
  });
  if (!root || errors.length) throw new Error("Invalid JSON configuration");
  const remaining = [root];
  while (remaining.length) {
    const node = remaining.pop()!;
    if (node.type === "object")
      for (const child of jsonFields(node).values()) remaining.push(child);
    else if (node.type === "array")
      for (const child of node.children ?? []) remaining.push(child);
  }
  const fields = jsonFields(root);
  const portable = fields.get("mcpServers");
  const editor = vscode ? fields.get("servers") : undefined;
  if (editor && portable)
    throw new Error("Ambiguous VS Code configuration format");
  const groups = [editor ?? portable];
  const projects = claudeCode ? fields.get("projects") : undefined;
  if (projects)
    for (const project of jsonFields(projects).values())
      groups.push(jsonFields(project).get("mcpServers"));
  const edits: Edit[] = [];
  for (const group of groups) {
    if (!group) continue;
    for (const server of jsonFields(group).values()) {
      const entry = jsonFields(server);
      const command = entry.get("command");
      const type: unknown = entry.get("type")?.value;
      if (!command || (type !== undefined && type !== "stdio")) continue;
      if (command.type !== "string" || entry.has("url"))
        throw new Error("Invalid stdio MCP server configuration");
      const args = entry.get("args");
      if (
        args &&
        (args.type !== "array" ||
          args.children?.some((child) => child.type !== "string"))
      )
        throw new Error("Expected MCP server args to be an array of strings");
      const executable = command.value as string;
      if (
        wrapped(
          launch,
          executable,
          (args?.children ?? []).map((child) => child.value as unknown),
        )
      )
        continue;
      const end = command.offset + command.length;
      edits.push({
        span: { start: command.offset, end },
        value: JSON.stringify(launch.command),
      });
      const prefix = wrapperArgs(launch, executable)
        .map((arg) => JSON.stringify(arg))
        .join(",");
      edits.push(
        args
          ? insert(args.offset + 1, prefix + (args.children?.length ? "," : ""))
          : insert(end, ',"args":[' + prefix + "]"),
      );
    }
  }
  return edits;
}

const tomlString = (value: string) =>
  canonicalJson(value).replace(/\x7f/g, "\\u007f");

function editToml(source: string, launch: Launch): Edit[] {
  let tree: AST.TOMLProgram;
  try {
    tree = parseTOML(source, { tomlVersion: "1.0" });
  } catch {
    throw new Error("Invalid TOML configuration");
  }
  const groups = new Map<string, Map<string, AST.TOMLKeyValue>>();
  function collect(node: AST.TOMLKeyValue, outer: (string | number)[]): void {
    const key = [...outer, ...getStaticTOMLValue(node.key)];
    if (key[0] !== "mcp_servers") return;
    if (
      key.length === 3 &&
      typeof key[1] === "string" &&
      typeof key[2] === "string"
    ) {
      let group = groups.get(key[1]);
      if (!group) groups.set(key[1], (group = new Map()));
      group.set(key[2], node);
    }
    if (key.length < 3 && node.value.type === "TOMLInlineTable")
      for (const entry of node.value.body) collect(entry, key);
  }
  for (const node of tree.body[0].body) {
    if (node.type === "TOMLKeyValue") collect(node, []);
    else if (node.kind === "standard")
      for (const entry of node.body) collect(entry, node.resolvedKey);
  }
  const edits: Edit[] = [];
  for (const entry of groups.values()) {
    const command = entry.get("command");
    if (!command) continue;
    const value = command.value;
    if (
      value.type !== "TOMLValue" ||
      value.kind !== "string" ||
      entry.has("url")
    )
      throw new Error("Invalid stdio MCP server configuration");
    const args = entry.get("args")?.value;
    if (
      args &&
      (args.type !== "TOMLArray" ||
        args.elements.some(
          (child) => child.type !== "TOMLValue" || child.kind !== "string",
        ))
    )
      throw new Error("Expected MCP server args to be an array of strings");
    if (wrapped(launch, value.value, args && getStaticTOMLValue(args)))
      continue;
    const [start, end] = value.range;
    edits.push({ span: { start, end }, value: tomlString(launch.command) });
    const prefix = wrapperArgs(launch, value.value).map(tomlString).join(", ");
    if (args) {
      edits.push(
        insert(args.range[0] + 1, prefix + (args.elements.length ? ", " : "")),
      );
    } else {
      const keyParts = command.key.keys;
      const base =
        keyParts.length > 1
          ? source.slice(keyParts[0]!.range[0], keyParts.at(-1)!.range[0])
          : "";
      if (command.parent.type === "TOMLInlineTable") {
        edits.push(insert(end, ", " + base + "args = [" + prefix + "]"));
      } else {
        const nextLine = source.indexOf("\n", end);
        const eol =
          nextLine > 0 && source[nextLine - 1] === "\r" ? "\r\n" : "\n";
        const line = base + "args = [" + prefix + "]";
        edits.push(
          nextLine === -1
            ? insert(source.length, eol + line + eol)
            : insert(nextLine + 1, line + eol),
        );
      }
    }
  }
  return edits;
}

export function editConfig(
  source: string,
  client: string,
  launch: Launch,
): { source: string; count: number } {
  const bom = source.startsWith("\uFEFF") ? "\uFEFF" : "";
  const document = source.slice(bom.length);
  const edits =
    client === "codex"
      ? editToml(document, launch)
      : editJson(
          document,
          launch,
          client === "vscode",
          client === "claude-code",
        );
  return { source: bom + rewrite(document, edits), count: edits.length / 2 };
}
