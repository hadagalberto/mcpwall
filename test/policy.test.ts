import {
  mkdirSync,
  mkdtempSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import path from "node:path";
import fc from "fast-check";
import { afterAll, beforeAll, expect, test } from "vitest";
import { compilePolicy, readPolicy } from "../src/policy-load.js";
import {
  canonicalPath,
  checkWindowsShare,
  windowsPath,
} from "../src/policy-path.js";

const fixture = path.resolve(".tmp");
let temp: string;
let safe: string;
let outside: string;
beforeAll(() => {
  mkdirSync(fixture, { recursive: true });
  temp = mkdtempSync(path.join(fixture, "policy-"));
  safe = path.join(temp, "allowed");
  outside = path.join(temp, "allowed-sibling");
  mkdirSync(path.join(safe, "sub"), { recursive: true });
  mkdirSync(outside);
  mkdirSync(path.join(safe, "private"));
  writeFileSync(path.join(safe, "private", "fixture.txt"), "");
  writeFileSync(path.join(outside, "fixture.txt"), "");
  // Junctions exercise Windows reparse-point resolution without Developer Mode.
  symlinkSync(
    outside,
    path.join(safe, "escape"),
    process.platform === "win32" ? "junction" : "dir",
  );
  symlinkSync(
    path.join(safe, "private"),
    path.join(safe, "alias"),
    process.platform === "win32" ? "junction" : "dir",
  );
});
afterAll(() => rmSync(temp, { recursive: true, force: true }));

const compile = (policy: object) => compilePolicy(JSON.stringify(policy));

test.each([
  ["default: allow\nrules: [\n", /:3:1:.*flow sequence/i],
  ["default: deny\ndefault: allow\n", /:2:1:.*unique/i],
  ["default: permit\n", /:1:10:.*allow.*deny.*ask/i],
  ["default: deny\nrules:\n  - tool: echo\n", /:3:5:.*action/i],
  ["default: deny\nunknown: true\n", /:2:1:.*unknown/i],
  ["default: deny\n---\ndefault: allow\n", /:3:1:.*one document/i],
  ["default: deny\nrules: [*rule]\n", /:2:9:.*alias/i],
  ["default: deny\n1: true\n", /:2:1:.*string key/i],
  ["default: !unknown deny\n", /:1:10:.*tag/i],
  [
    "default: deny\nrules:\n  - tool: 'ｅcho'\n    action: allow\n",
    /:3:11:.*pattern/i,
  ],
  ["{}\n", /:1:1:.*default/i],
] as const)(
  "reports the YAML or schema location for %j",
  (source, diagnostic) => {
    // YAML 1.2.2 §3.2.1.3 requires unique mapping keys. Locations count from one.
    // https://yaml.org/spec/1.2.2/#3213-node-comparison
    expect(() => compilePolicy(source, "fixture.yaml")).toThrow(diagnostic);
  },
);

test("rejects invalid UTF-8 when reading a policy file", () => {
  const filename = path.join(temp, "invalid.yaml");
  writeFileSync(filename, Buffer.from([0xff, 0xfe]));
  expect(() => readPolicy(filename)).toThrow(/invalid.yaml:1:1:.*UTF-8/);
  expect(() => readPolicy(path.join(temp, "missing.yaml"))).toThrow(
    /missing.yaml:1:1:.*ENOENT/,
  );
});

test("bounds policy inputs and rejects non-regular files", () => {
  const filename = path.join(temp, "too-large.yaml");
  const large = "default: allow\n# " + "x".repeat(256 * 1024);
  writeFileSync(filename, large);
  expect(() => readPolicy(filename)).toThrow(/too-large.yaml:1:1:.*256 KiB/);
  expect(() => readPolicy(temp)).toThrow(/:1:1:.*regular policy file/);
  expect(() => compilePolicy(large)).toThrow(/:1:1:.*256 KiB/);
  expect(() => compilePolicy("")).toThrow(/:1:1:.*one document/);
  expect(() =>
    compilePolicy("default: deny\nlimits: { maxConcurrent: .inf }"),
  ).toThrow(/:2:\d+:.*finite/);
  const nested = "[".repeat(66) + "null" + "]".repeat(66);
  expect(() => compilePolicy("default: deny\nunknown: " + nested)).toThrow(
    /:2:\d+:.*nesting/,
  );
});

test("evaluates local schema references and exact decimal multiples", () => {
  // Draft 2020-12 Validation §6.2.1 requires division to produce an integer.
  // https://json-schema.org/draft/2020-12/json-schema-validation#name-multipleof
  const policy = compile({
    default: "deny",
    rules: [
      {
        tool: "echo",
        action: "allow",
        arguments: {
          schema: {
            type: "object",
            required: ["amount"],
            properties: { amount: { $ref: "#/$defs/decimal" } },
            $defs: { decimal: { type: "number", multipleOf: 0.1 } },
          },
        },
      },
    ],
  });
  for (const amount of [0.3, -123.4, 0])
    expect(policy.decide("echo", { amount }).action).toBe("allow");
  for (const amount of [0.15, 0.30000000000000004, "0.3"])
    expect(policy.decide("echo", { amount }).action).toBe("deny");
});

test("uses the first matching rule and keeps Unicode confusables out of wildcard and default allows", () => {
  // MCP recommends case-sensitive ASCII identifiers of at most 128 characters.
  // https://modelcontextprotocol.io/specification/2025-11-25/server/tools#tool-names
  const policy = compile({
    default: "allow",
    rules: [
      { tool: "admin.*", action: "deny" },
      { tool: "admin.read", action: "allow" },
      { tool: "read-?", action: "ask" },
      { tool: "*", action: "allow" },
    ],
  });
  expect(policy.decide("admin.read", {})).toMatchObject({
    action: "deny",
    code: -32010,
    rule: 1,
  });
  expect(policy.decide("ADMIN.read", {})).toMatchObject({
    action: "allow",
    rule: 4,
  });
  expect(policy.decide("read-x", {})).toMatchObject({
    action: "ask",
    code: -32011,
    rule: 3,
  });
  for (const name of [
    "аdmin.read",
    "admin．read",
    "read-\u200b",
    "admin.read\n",
    "a".repeat(129),
    "",
  ]) {
    expect(policy.visible(name)).toBe(false);
    expect(policy.decide(name, {})).toMatchObject({
      action: "deny",
      code: -32602,
    });
  }
  expect(policy.visible("admin.read")).toBe(false);
  expect(policy.visible("read-x")).toBe(true);
  expect(compile({ default: "ask" }).decide("echo", {})).toMatchObject({
    action: "ask",
    code: -32011,
  });
  expect(compile({ default: "allow" }).decide("echo", {})).toEqual({
    action: "allow",
  });
});

test("matches glob patterns against a finite language of candidate strings", () => {
  const literal = fc.constantFrom("a", "b", ".", "-");
  const tokens = fc.array(
    fc.oneof(literal, fc.constant("*"), fc.constant("?")),
    { minLength: 1, maxLength: 6 },
  );
  const candidates = fc
    .array(literal, { minLength: 1, maxLength: 6 })
    .map((parts) => parts.join(""));
  // Independent oracle: enumerate all legal partitions of the name among tokens.
  function fits(pattern: readonly string[], name: string): boolean {
    const [token, ...rest] = pattern;
    if (!token) return name === "";
    if (token === "*")
      return Array.from({ length: name.length + 1 }, (_, n) => n).some((n) =>
        fits(rest, name.slice(n)),
      );
    return (
      (token === "?" ? name.length > 0 : name.startsWith(token)) &&
      fits(rest, name.slice(1))
    );
  }
  fc.assert(
    fc.property(tokens, candidates, (pattern, name) => {
      const policy = compile({
        default: "deny",
        rules: [{ tool: pattern.join(""), action: "allow" }],
      });
      expect(policy.visible(name)).toBe(fits(pattern, name));
      expect(policy.decide(name, {}).action).toBe(
        fits(pattern, name) ? "allow" : "deny",
      );
    }),
  );
});

test("filters rules whose boolean schemas make them unconditional or impossible", () => {
  // Draft 2020-12 Core §4.3.2 defines true and {} as always valid and false
  // as always invalid. https://json-schema.org/draft/2020-12/json-schema-core#name-boolean-json-schemas
  const policy = compile({
    default: "deny",
    rules: [
      { tool: "hidden", action: "allow", arguments: { schema: false } },
      { tool: "blocked", action: "deny", arguments: { schema: true } },
      { tool: "also-blocked", action: "deny", arguments: { schema: {} } },
      {
        tool: "*",
        action: "allow",
        arguments: { regex: [{ pointer: "/text", pattern: "^ok$" }] },
      },
    ],
  });
  expect(policy.visible("blocked")).toBe(false);
  expect(policy.visible("also-blocked")).toBe(false);
  expect(policy.decide("blocked", { text: "ok" })).toMatchObject({
    action: "deny",
    rule: 2,
  });
  expect(policy.visible("hidden")).toBe(true);
  expect(policy.decide("hidden", { text: "ok" })).toEqual({
    action: "allow",
    rule: 4,
  });
  const impossible = compile({
    default: "deny",
    rules: [{ tool: "hidden", action: "allow", arguments: { schema: false } }],
  });
  expect(impossible.visible("hidden")).toBe(false);
  expect(impossible.decide("hidden", {})).toMatchObject({
    action: "deny",
    code: -32010,
  });
});

test("uses JSON Schema 2020-12, a JSON Pointer, and AND across matchers", () => {
  // 2020-12 tuple handling and JSON Pointer escape decoding.
  // https://json-schema.org/draft/2020-12/json-schema-core#name-prefixitems
  // https://www.rfc-editor.org/rfc/rfc6901#section-4
  const policy = compile({
    default: "deny",
    rules: [
      {
        tool: "send",
        action: "allow",
        arguments: {
          schema: {
            type: "object",
            required: ["tuple"],
            properties: {
              tuple: {
                type: "array",
                prefixItems: [{ const: "yes" }, { type: "integer" }],
                items: false,
                minItems: 2,
              },
            },
          },
          regex: [
            {
              pointer: "/a~1b/~0field/0",
              pattern: "^safe-[0-9]+$",
              flags: "i",
            },
          ],
        },
      },
    ],
  });
  expect(policy.visible("send")).toBe(true);
  expect(policy.visible("read")).toBe(false);
  expect(
    policy.decide("send", {
      tuple: ["yes", 5],
      "a/b": { "~field": ["SAFE-42"] },
    }).action,
  ).toBe("allow");
  for (const args of [
    { tuple: ["yes", 5, 0], "a/b": { "~field": ["SAFE-42"] } },
    { tuple: ["no", 5], "a/b": { "~field": ["SAFE-42"] } },
    { tuple: ["yes", 5], "a/b": { "~field": ["xSAFE-42"] } },
    { tuple: ["yes", 5], "a/b": { "~field": { "1": "SAFE-42" } } },
    { tuple: ["yes", 5] },
  ])
    expect(policy.decide("send", args).action).toBe("deny");
  const noPrototype = compile({
    default: "deny",
    rules: [
      {
        tool: "echo",
        action: "allow",
        arguments: { schema: { required: ["constructor"] } },
      },
      {
        tool: "echo",
        action: "allow",
        arguments: {
          regex: [
            { pointer: "/message/constructor/name", pattern: "^Object$" },
          ],
        },
      },
    ],
  });
  expect(noPrototype.decide("echo", { message: {} }).action).toBe("deny");
});

test.each([
  { regex: [{ pointer: "/text", pattern: "(a)\\1" }] },
  { regex: [{ pointer: "/text", pattern: "(?=a)" }] },
  { regex: [{ pointer: "/bad~2", pattern: "a" }] },
  { schema: { type: "object", properties: { text: { pattern: "(a)\\1" } } } },
  { schema: { patternProperties: { "(?=a)": true } } },
  { schema: { type: "unrecognized" } },
  { schema: { $ref: "https://invalid.example/policy" } },
])("reports unsupported or invalid argument matcher %j", (args) => {
  expect(() =>
    compile({
      default: "deny",
      rules: [{ tool: "*", action: "allow", arguments: args }],
    }),
  ).toThrow(/<policy>:1:\d+:/);
});

test("handles near misses for nested quantifiers in standalone and schema regexes", () => {
  // A match must end in b. The NFA must not enumerate the partitions of the a-run.
  for (const args of [
    { regex: [{ pointer: "/text", pattern: "^(a+)+b$" }] },
    { schema: { properties: { text: { pattern: "^(a+)+b$" } } } },
  ]) {
    const policy = compile({
      default: "deny",
      rules: [{ tool: "echo", action: "allow", arguments: args }],
    });
    expect(policy.decide("echo", { text: "aaab" }).action).toBe("allow");
    expect(policy.decide("echo", { text: "aaac" }).action).toBe("deny");
  }
});

test("checks parsed URL scheme and host without prefix matches or userinfo", () => {
  // WHATWG URL normalizes special hosts, including mixed case and IPv6.
  // https://url.spec.whatwg.org/#host-parsing
  const policy = compile({
    default: "deny",
    rules: [
      {
        tool: "fetch",
        action: "allow",
        arguments: {
          urls: [
            {
              pointer: "/url",
              schemes: ["https"],
              hosts: ["api.example", "[2001:db8::1]"],
            },
          ],
        },
      },
    ],
  });
  for (const url of ["HTTPS://API.EXAMPLE/a", "https://[2001:0db8::1]:8443/"]) {
    expect(policy.decide("fetch", { url }).action).toBe("allow");
  }
  for (const url of [
    "//api.example/a",
    "http://api.example/a",
    "https://api.example.invalid",
    "https://аpi.example",
    "https://api.example@invalid.example/",
    "https://@api.example/",
    "https://api.example\\@invalid.example",
    "https://api.exa\nmple",
    "https:///api.example",
    "https://127.1",
    "https://[::1]",
  ])
    expect(policy.decide("fetch", { url }).action).toBe("deny");
  expect(() =>
    compile({
      default: "deny",
      rules: [
        {
          tool: "fetch",
          action: "allow",
          arguments: {
            urls: [
              {
                pointer: "/url",
                schemes: ["https"],
                hosts: ["api.example:443"],
              },
            ],
          },
        },
      ],
    }),
  ).toThrow(/host/i);
});

test("checks canonical ancestry and deny globs through traversal, symlinks, and missing leaves", () => {
  const policy = compile({
    default: "deny",
    rules: [
      {
        tool: "read",
        action: "allow",
        arguments: {
          paths: [
            {
              pointer: "/file",
              allowRoots: [safe],
              denyGlobs: ["private/**", "**/*.key"],
            },
          ],
        },
      },
    ],
  });
  const from = (relative: string) =>
    safe + path.sep + relative.replaceAll("/", path.sep);
  for (const relative of ["new.txt", "sub/../new.txt", "sub/other.txt"]) {
    expect(policy.decide("read", { file: from(relative) }).action).toBe(
      "allow",
    );
  }
  for (const relative of [
    "../allowed-sibling/fixture.txt",
    "escape/fixture.txt",
    "escape/new.txt",
    "private/fixture.txt",
    "alias/fixture.txt",
    "alias/new.txt",
    "sub/secret.key",
    "secret.key",
    "sub/not-created/file.txt",
    "sub/invalid\0file",
  ])
    expect(policy.decide("read", { file: from(relative) }).action).toBe("deny");
  expect(() =>
    compile({
      default: "deny",
      rules: [
        {
          tool: "read",
          action: "allow",
          arguments: {
            paths: [
              { pointer: "/file", allowRoots: [path.join(safe, "missing")] },
            ],
          },
        },
      ],
    }),
  ).toThrow(/root/i);
});

test("checks real path spelling and applies platform case rules to denied globs", () => {
  writeFileSync(path.join(safe, "SECRET.KEY"), "");
  const policy = compile({
    default: "deny",
    rules: [
      {
        tool: "read",
        action: "allow",
        arguments: {
          paths: [
            { pointer: "/file", allowRoots: [safe], denyGlobs: ["*.key"] },
          ],
        },
      },
    ],
  });
  expect(
    policy.decide("read", { file: path.join(safe, "SECRET.KEY") }).action,
  ).toBe(process.platform === "linux" ? "allow" : "deny");
  // If the volume permits two names differing only in case, case-folding
  // must never make the second directory a descendant of the first.
  const alternate = path.join(temp, "ALLOWED");
  let distinct = true;
  try {
    mkdirSync(alternate);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "EEXIST") throw error;
    distinct = false;
  }
  expect(
    policy.decide("read", { file: path.join(alternate, "note.txt") }).action,
  ).toBe(distinct ? "deny" : "allow");
  if (process.platform === "win32") {
    expect(
      policy.decide("read", { file: "\\\\?\\" + path.join(safe, "note.txt") })
        .action,
    ).toBe("allow");
  }
});

test("fails closed on paths the filesystem cannot resolve, even under default allow", () => {
  const policy = compile({
    default: "allow",
    rules: [
      {
        tool: "read",
        action: "deny",
        arguments: {
          paths: [{ pointer: "/file", allowRoots: [safe] }],
        },
      },
    ],
  });
  expect(
    policy.decide("read", { file: path.join(safe, "missing", "file.txt") })
      .action,
  ).toBe("deny");
  if (process.platform !== "win32") {
    const dangling = path.join(safe, "dangling");
    symlinkSync(path.join(outside, "missing"), dangling);
    expect(policy.decide("read", { file: dangling }).action).toBe("deny");
    // The kernel resolves escape first, so '..' reaches temp. Lexical
    // normalization would instead reach safe. The spelling is ambiguous.
    expect(
      policy.decide("read", { file: safe + "/escape/../new.txt" }).action,
    ).toBe("deny");
  }
});

test("canonicalises equivalent local filesystem spellings", () => {
  const part = fc.stringMatching(/^[a-z]{1,12}$/);
  const realRoot = realpathSync
    .native(safe)
    .replace(/^[a-z]:/i, (drive) => drive.toUpperCase());
  fc.assert(
    fc.property(
      part,
      fc.array(fc.constantFrom("sub", ".", ".."), { maxLength: 12 }),
      (stem, noise) => {
        // Each injected segment either stays in place or traverses existing sub and
        // immediately returns to its parent. The destination is always one leaf.
        const segments = noise.flatMap((component) =>
          component === "." ? ["."] : ["sub", ".."],
        );
        const leaf = "new-" + stem;
        expect(
          canonicalPath([safe, ...segments, leaf].join(path.sep), temp),
        ).toBe(path.join(realRoot, leaf));
      },
    ),
  );
  expect(canonicalPath("allowed/sub/../new-leaf", temp)).toMatch(
    /[\\/]allowed[\\/]new-leaf$/,
  );
});

test.each([
  ["c:/base/sub/../leaf", "C:\\base\\leaf"],
  ["\\\\?\\c:\\base\\leaf", "C:\\base\\leaf"],
  ["\\\\server\\share\\..\\leaf", "\\\\server\\share\\leaf"],
  ["\\\\?\\UNC\\server\\share\\leaf", "\\\\server\\share\\leaf"],
  ["folder\\..\\leaf", "C:\\base\\leaf"],
] as const)("normalizes Windows spelling %s", (input, expected) => {
  // Microsoft documents drive paths, UNC shares, device UNC and volume-rooted '..'.
  // https://learn.microsoft.com/en-us/dotnet/standard/io/file-path-formats
  expect(windowsPath(input, "C:\\base")).toBe(expected);
});

test.each([
  "C:relative",
  "\\drive-relative",
  "\\\\.\\C:\\base\\file",
  "\\\\?\\GLOBALROOT\\Device\\file",
  "\\\\host",
  "\\\\host\\pipe\\fixture",
  "C:\\base\\file:stream",
  "C:\\base\\NUL.txt",
  "C:\\base\\COM¹",
  "C:\\base\\folder.\\file",
  "C:\\base\\folder \\file",
  "\\\\?\\C:\\base\\..\\file",
])("rejects ambiguous or special Windows spelling %s", (input) => {
  expect(() => windowsPath(input, "C:\\base")).toThrow();
});

test("recognizes configured UNC shares before querying a filesystem", () => {
  const roots = ["\\\\fixture.invalid\\Sample\\allowed"];
  expect(() =>
    checkWindowsShare("\\\\FIXTURE.INVALID\\sample\\other", roots),
  ).not.toThrow();
  expect(() =>
    checkWindowsShare("\\\\fixture.invalid\\sample-extra\\file", roots),
  ).toThrow(/UNC share/);
  expect(() =>
    checkWindowsShare("\\\\other.invalid\\sample\\file", roots),
  ).toThrow(/UNC share/);
  expect(() => checkWindowsShare("C:\\file", roots)).not.toThrow();
});

test("reserves tokens and concurrency only for forwarded calls, with precise refill boundaries", () => {
  let now = 0;
  const policy = compile({
    default: "allow",
    limits: {
      maxConcurrent: 1,
      rateLimits: [{ tool: "*", capacity: 2, refillPerSecond: 2 }],
    },
  });
  const session = policy.session(() => now);
  const first = session.admit("one", {});
  expect(first.action).toBe("allow");
  expect(session.admit("one", {})).toMatchObject({ code: -32013 });
  if (first.action !== "allow" || !first.release)
    throw new Error("First call should have been admitted");
  first.release();
  const second = session.admit("one", {});
  expect(second.action).toBe("allow");
  if (second.action !== "allow" || !second.release)
    throw new Error("Second call should have been admitted");
  first.release();
  expect(session.admit("two", {})).toMatchObject({ code: -32013 });
  second.release();
  expect(session.admit("one", {})).toMatchObject({ code: -32012 });
  expect(policy.decide("one", {})).toEqual({ action: "allow" });
  now = 499;
  expect(session.admit("one", {})).toMatchObject({ code: -32012 });
  now = 500;
  expect(session.admit("one", {}).action).toBe("allow");
  const fresh = policy.session(() => now);
  expect(fresh.admit("one", {}).action).toBe("allow");
});

test("varying tool names cannot reset exhausted rate buckets", () => {
  let now = 0;
  const policy = compile({
    default: "allow",
    limits: {
      rateLimits: [
        { tool: "special", capacity: 2, refillPerSecond: 1 },
        { tool: "*", capacity: 1, refillPerSecond: 1 },
      ],
    },
  });
  const session = policy.session(() => now);
  expect(session.admit("special", {}).action).toBe("allow");
  expect(session.admit("special", {}).action).toBe("allow");
  expect(session.admit("special", {})).toMatchObject({ code: -32012 });
  for (let i = 1; i < 4096; i++)
    expect(session.admit("tool-" + i, {}).action).toBe("allow");
  expect(session.admit("new", {})).toMatchObject({ code: -32012 });
  expect(session.admit("tool-1", {})).toMatchObject({ code: -32012 });
  now = 1000;
  expect(session.admit("new", {}).action).toBe("allow");
  expect(session.admit("special", {}).action).toBe("allow");
  expect(session.admit("special", {})).toMatchObject({ code: -32012 });
});
