import {
  closeSync,
  constants,
  fstatSync,
  openSync,
  readFileSync,
  readSync,
} from "node:fs";
import {
  Ajv2020,
  type AnySchema,
  type ErrorObject,
  type ValidateFunction,
} from "ajv/dist/2020.js";
import { isMap, isScalar, LineCounter, parseAllDocuments, visit } from "yaml";
import { decimalMultiple, sameDecimal } from "./decimal.js";
import type { InjectionMode } from "./injection.js";
import { isObject } from "./jsonrpc.js";
import type { PinMode } from "./pins.js";
import {
  pathGlob,
  pathMatcher,
  pathRoot,
  regexMatcher,
  safeRegex,
  toolGlob,
  urlHost,
  urlMatcher,
} from "./policy-match.js";
import { Policy, type Action, type ArgumentMatcher } from "./policy.js";
import { builtinRules, Redactor } from "./redact.js";
import type { ResponsePolicy } from "./responses.js";

interface PolicyFile {
  default: Action;
  rules?: {
    tool: string;
    action: Action;
    arguments?: {
      schema?: AnySchema;
      regex?: { pointer: string; pattern: string; flags?: string }[];
      paths?: { pointer: string; allowRoots: string[]; denyGlobs?: string[] }[];
      urls?: { pointer: string; schemes: string[]; hosts: string[] }[];
    };
  }[];
  limits?: {
    maxConcurrent?: number;
    rateLimits?: { tool: string; capacity: number; refillPerSecond: number }[];
  };
  responses?: {
    maxResultBytes?: number;
    injection?: InjectionMode;
    redact?: {
      builtins?: boolean;
      rules?: { id: string; pattern: string; flags?: string }[];
    };
  };
  pinning?: PinMode;
}

const maxPolicyBytes = 256 * 1024;
type Location = (string | number)[];
type LocatedError = (
  where: Location,
  message: string,
  useKey?: boolean,
) => Error;
const schemaFile = new URL("../schema/policy.schema.json", import.meta.url);
const newValidator = () =>
  new Ajv2020({
    strict: true,
    strictTypes: false,
    strictTuples: false,
    strictRequired: false,
    ownProperties: true,
    allowMatchingProperties: true,
    addUsedSchema: false,
    code: {
      regExp: Object.assign((pattern: string) => safeRegex(pattern), {
        code: "safeRegex",
      }),
    },
  })
    .removeKeyword("multipleOf")
    .addKeyword({
      keyword: "multipleOf",
      type: "number",
      schemaType: "number",
      metaSchema: { type: "number", exclusiveMinimum: 0 },
      validate: decimalMultiple,
      errors: false,
    });
const validatePolicy = newValidator().compile<PolicyFile>(
  JSON.parse(readFileSync(schemaFile, "utf8")) as AnySchema,
) as ValidateFunction<PolicyFile>;

function schemaIssue(error: ErrorObject): [Location, string, boolean?] {
  const location = error.instancePath
    .split("/")
    .slice(1)
    .map((part) => part.replaceAll("~1", "/").replaceAll("~0", "~"));
  if (error.keyword === "additionalProperties") {
    const key = String(error.params.additionalProperty);
    return [
      [...location, key],
      "Unknown property " + JSON.stringify(key),
      true,
    ];
  }
  if (error.keyword === "enum") {
    const values = error.params.allowedValues as string[];
    return [location, "Must be one of " + values.join(", ")];
  }
  return [location, error.message ?? "Invalid policy value"];
}

function compileAt<T>(
  make: () => T,
  where: Location,
  description: string,
  located: LocatedError,
): T {
  try {
    return make();
  } catch (error) {
    throw located(
      where,
      description +
        ": " +
        (error instanceof Error ? error.message : "Invalid value"),
    );
  }
}

function checkFragment(
  schema: unknown,
  where: Location,
  located: LocatedError,
): void {
  if (!isObject(schema)) return;
  for (const [key, value] of Object.entries(schema)) {
    const at = [...where, key];
    switch (key) {
      case "$async":
        throw located(at, "Asynchronous argument schemas are unsupported");
      case "$ref":
      case "$dynamicRef":
        if (typeof value === "string" && !value.startsWith("#"))
          throw located(
            at,
            "Only local argument schema references are supported",
          );
        break;
      case "pattern":
        if (typeof value === "string")
          compileAt(
            () => safeRegex(value),
            at,
            "Invalid schema pattern",
            located,
          );
        break;
      case "properties":
      case "patternProperties":
      case "$defs":
      case "definitions":
      case "dependencies":
      case "dependentSchemas":
        if (!isObject(value)) break;
        for (const [name, child] of Object.entries(value)) {
          if (name === "__proto__")
            throw located(
              [...at, name],
              "Unsupported schema member name",
              true,
            );
          if (key === "patternProperties")
            compileAt(
              () => safeRegex(name),
              [...at, name],
              "Invalid schema property pattern",
              located,
            );
          checkFragment(child, [...at, name], located);
        }
        break;
      case "allOf":
      case "anyOf":
      case "oneOf":
      case "prefixItems":
        if (Array.isArray(value))
          value.forEach((child, index) =>
            checkFragment(child, [...at, index], located),
          );
        break;
      case "additionalProperties":
      case "unevaluatedProperties":
      case "propertyNames":
      case "items":
      case "unevaluatedItems":
      case "contains":
      case "contentSchema":
      case "if":
      case "then":
      case "else":
      case "not":
        checkFragment(value, at, located);
        break;
    }
  }
}

function compileRules(
  config: PolicyFile,
  located: LocatedError,
  cwd: string,
): Policy {
  const validator = newValidator();
  const rules = (config.rules ?? []).map((rule, index) => {
    const where: Location = ["rules", index, "arguments"];
    const matchers: ArgumentMatcher[] = [];
    const args = rule.arguments;
    const fragment = args?.schema;
    if (isObject(fragment) && Object.keys(fragment).length > 0) {
      const at = [...where, "schema"];
      checkFragment(fragment, at, located);
      const validate = compileAt(
        () => validator.compile(fragment),
        at,
        "Invalid argument schema",
        located,
      );
      matchers.push((value) => validate(value) === true);
    }
    for (const [i, regex] of (args?.regex ?? []).entries())
      matchers.push(
        compileAt(
          () => regexMatcher(regex.pointer, regex.pattern, regex.flags),
          [...where, "regex", i, "pattern"],
          "Invalid argument regex",
          located,
        ),
      );
    for (const [i, paths] of (args?.paths ?? []).entries()) {
      const roots = paths.allowRoots.map((root, j) =>
        compileAt(
          () => pathRoot(root, cwd),
          [...where, "paths", i, "allowRoots", j],
          "Invalid allowed root",
          located,
        ),
      );
      const globs = (paths.denyGlobs ?? []).map((glob, j) =>
        compileAt(
          () => pathGlob(glob),
          [...where, "paths", i, "denyGlobs", j],
          "Invalid denied path glob",
          located,
        ),
      );
      matchers.push(pathMatcher(paths.pointer, roots, globs, cwd));
    }
    for (const [i, urls] of (args?.urls ?? []).entries()) {
      const hosts = urls.hosts.map((host, j) =>
        compileAt(
          () => urlHost(host),
          [...where, "urls", i, "hosts", j],
          "Invalid URL host",
          located,
        ),
      );
      matchers.push(urlMatcher(urls.pointer, urls.schemes, hosts));
    }
    return {
      tool: rule.tool,
      name: toolGlob(rule.tool),
      action: rule.action,
      arguments: fragment === false ? null : matchers,
    };
  });
  const rates = (config.limits?.rateLimits ?? []).map(({ tool, ...limit }) => ({
    ...limit,
    tool,
    name: toolGlob(tool),
  }));
  return new Policy(
    config.default,
    rules,
    rates,
    config.limits?.maxConcurrent,
    compileResponses(config.responses, located),
    config.pinning,
  );
}

function compileResponses(
  config: PolicyFile["responses"],
  located: LocatedError,
): ResponsePolicy | undefined {
  if (!config) return undefined;
  const builtins = config.redact?.builtins ?? true;
  const ids = new Set(builtinRules.map(({ id }) => id));
  const rules = (config.redact?.rules ?? []).map(
    ({ id, pattern, flags }, index) => {
      const at: Location = ["responses", "redact", "rules", index];
      if (ids.has(id))
        throw located([...at, "id"], "Duplicate redaction rule ID");
      ids.add(id);
      return {
        id,
        regex: compileAt(
          () => safeRegex(pattern, flags),
          [...at, "pattern"],
          "Invalid redaction regex",
          located,
        ),
      };
    },
  );
  return {
    maxResultBytes: config.maxResultBytes ?? 1024 * 1024,
    redactor: new Redactor(builtins, rules),
    injection: config.injection ?? "off",
  };
}

export function compilePolicy(
  source: string,
  filename = "<policy>",
  cwd = process.cwd(),
): Policy {
  if (Buffer.byteLength(source) > maxPolicyBytes)
    throw new Error(filename + ":1:1: Policy exceeds 256 KiB");
  const lines = new LineCounter();
  const atOffset = (offset: number, message: string) => {
    const { line, col } = lines.linePos(offset);
    return new Error(
      "" + filename + ":" + (line || 1) + ":" + (col || 1) + ": " + message,
    );
  };
  const documents = compileAt(
    () =>
      parseAllDocuments(source, {
        lineCounter: lines,
        prettyErrors: false,
        schema: "core",
      }),
    [],
    "Could not parse policy",
    (_where, message) => atOffset(0, message),
  );
  const document = documents[0];
  if (!document)
    throw atOffset(0, "Expected one document with a policy mapping");
  for (const entry of documents) {
    const issue = entry.errors[0] ?? entry.warnings[0];
    if (issue) throw atOffset(issue.pos[0], issue.message);
  }
  if (documents.length !== 1)
    throw atOffset(
      documents[1]?.contents?.range?.[0] ?? 0,
      "Expected one document",
    );

  visit(document, {
    Alias(_key, node) {
      throw atOffset(node.range?.[0] ?? 0, "YAML aliases are unsupported");
    },
    Pair(_key, node) {
      if (!isScalar(node.key) || typeof node.key.value !== "string")
        throw atOffset(
          isScalar(node.key) ? (node.key.range?.[0] ?? 0) : 0,
          "Expected a string key",
        );
    },
    Node(_key, node, parents) {
      if (parents.length > 64)
        throw atOffset(
          node.range?.[0] ?? 0,
          "Policy nesting exceeds 64 levels",
        );
      if (isScalar(node) && typeof node.value === "number") {
        if (!Number.isFinite(node.value))
          throw atOffset(node.range?.[0] ?? 0, "Expected a finite number");
        const token = node.source!;
        const exact =
          node.format === "HEX" || node.format === "OCT"
            ? BigInt(token) === BigInt(node.value)
            : sameDecimal(token.replace(/^\+/, ""), node.value);
        if (!exact)
          throw atOffset(
            node.range?.[0] ?? 0,
            "Policy number cannot be represented without rounding",
          );
      }
    },
  });
  const located: LocatedError = (where, message, useKey) => {
    for (let size = where.length; size >= 0; size--) {
      const parent = document.getIn(where.slice(0, size - 1), true);
      if (useKey && size === where.length && isMap(parent)) {
        const key = parent.items.find(
          (item) => isScalar(item.key) && item.key.value === where[size - 1],
        )?.key;
        if (isScalar(key)) return atOffset(key.range?.[0] ?? 0, message);
      }
      const node = size
        ? document.getIn(where.slice(0, size), true)
        : document.contents;
      if (isObject(node) && Array.isArray(node.range))
        return atOffset(node.range[0] as number, message);
    }
    return atOffset(0, message);
  };
  const config: unknown = document.toJS({ maxAliasCount: 0 });
  if (!validatePolicy(config))
    throw located(...schemaIssue(validatePolicy.errors![0]!));
  return compileRules(config, located, cwd);
}

export function readPolicy(filename: string): Policy {
  return loadPolicy(filename).policy;
}

export function loadPolicy(filename: string): {
  policy: Policy;
  source: string;
} {
  let source: string;
  try {
    const fd = openSync(
      filename,
      constants.O_RDONLY | (constants.O_NONBLOCK ?? 0),
    );
    try {
      if (!fstatSync(fd).isFile())
        throw new Error("Expected a regular policy file");
      const buffer = Buffer.alloc(maxPolicyBytes + 1);
      let bytes = 0;
      while (bytes < buffer.length) {
        const count = readSync(fd, buffer, bytes, buffer.length - bytes, null);
        if (!count) break;
        bytes += count;
      }
      if (bytes > maxPolicyBytes) throw new Error("Policy exceeds 256 KiB");
      try {
        source = new TextDecoder("utf-8", { fatal: true }).decode(
          buffer.subarray(0, bytes),
        );
      } catch {
        throw new Error("Policy is not valid UTF-8");
      }
    } finally {
      closeSync(fd);
    }
  } catch (error) {
    throw new Error(
      filename +
        ":1:1: " +
        (error instanceof Error ? error.message : "Could not read policy"),
    );
  }
  return { policy: compilePolicy(source, filename), source };
}
