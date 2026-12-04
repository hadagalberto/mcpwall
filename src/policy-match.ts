import { statSync } from "node:fs";
import { RE2JS } from "re2js";
import { isObject, type JsonObject } from "./jsonrpc.js";
import {
  canonicalPath,
  checkWindowsShare,
  foldPathCase,
  rootRelative,
  windowsPath,
} from "./policy-path.js";
import type { ArgumentMatcher, NameMatcher } from "./policy.js";

function globPart(pattern: string, anyChar: string): string {
  return Array.from(pattern, (char) => {
    if (char === "*") return anyChar + "*";
    if (char === "?") return anyChar;
    return /[\\^$.*+?()[\]{}|]/.test(char) ? "\\" + char : char;
  }).join("");
}

export function toolGlob(pattern: string): NameMatcher {
  const glob = RE2JS.compile(globPart(pattern, "."));
  return (name) => glob.testExact(name);
}

export function pathGlob(pattern: string): NameMatcher {
  const parts = pattern.split("/");
  let regex = "";
  for (const [index, part] of parts.entries()) {
    if (
      !part ||
      part === "." ||
      part === ".." ||
      part.includes("\\") ||
      part.includes("\0")
    )
      throw new Error(
        "Denied path glob must use root-relative slash-separated components",
      );
    if (part === "**") {
      if (parts[index - 1] === "**")
        throw new Error("Consecutive globstar components");
      if (index === parts.length - 1) regex += index === 0 ? ".*" : "(?:/.*)?";
      else regex += (index === 0 ? "" : "/") + "(?:[^/]+/)*";
    } else {
      if (index > 0 && parts[index - 1] !== "**") regex += "/";
      regex += globPart(part, "[^/]");
    }
  }
  const glob = RE2JS.compile(
    regex,
    RE2JS.DOTALL | (foldPathCase ? RE2JS.CASE_INSENSITIVE : 0),
  );
  return (value) => glob.testExact(value);
}

function stringAt(
  pointer: string,
  test: (value: string) => boolean,
): ArgumentMatcher {
  const parts = pointer
    .split("/")
    .slice(1)
    .map((part) => part.replaceAll("~1", "/").replaceAll("~0", "~"));
  return (args: JsonObject) => {
    let value: unknown = args;
    for (const key of parts) {
      if (Array.isArray(value)) {
        if (!/^(?:0|[1-9][0-9]*)$/.test(key) || Number(key) >= value.length)
          return false;
        value = value[Number(key)];
      } else if (isObject(value) && Object.hasOwn(value, key)) {
        value = value[key];
      } else return false;
    }
    return typeof value === "string" && test(value);
  };
}

export function safeRegex(pattern: string, flags = ""): RE2JS {
  if (pattern.length > 512) throw new Error("Regex exceeds 512 characters");
  if (new Set(flags).size !== flags.length)
    throw new Error("Duplicate regex flag");
  return RE2JS.compile(
    pattern,
    (flags.includes("i") ? RE2JS.CASE_INSENSITIVE : 0) |
      (flags.includes("m") ? RE2JS.MULTILINE : 0) |
      (flags.includes("s") ? RE2JS.DOTALL : 0),
  );
}

export function regexMatcher(
  pointer: string,
  pattern: string,
  flags?: string,
): ArgumentMatcher {
  const regex = safeRegex(pattern, flags);
  return stringAt(pointer, (value) => regex.test(value));
}

export function pathRoot(value: string, cwd: string): string {
  const root = canonicalPath(value, cwd, false);
  if (!statSync(root).isDirectory())
    throw new Error("Allowed root must be a directory");
  return root;
}

export function pathMatcher(
  pointer: string,
  roots: readonly string[],
  globs: readonly NameMatcher[],
  cwd: string,
): ArgumentMatcher {
  return stringAt(pointer, (value) => {
    if (process.platform === "win32")
      checkWindowsShare(windowsPath(value, cwd), roots);
    const full = canonicalPath(value, cwd);
    let allowed = false;
    for (const root of roots) {
      const relative = rootRelative(root, full);
      if (relative === undefined) continue;
      if (globs.some((glob) => glob(relative))) return false;
      allowed = true;
    }
    return allowed;
  });
}

export function urlHost(host: string): string {
  if (!/^(?:[a-z0-9.-]+|\[[a-f0-9:.]+\])$/i.test(host))
    throw new Error(
      "URL host must be a DNS name, IPv4 address, or bracketed IPv6 address",
    );
  const normalized = new URL("http://" + host).hostname;
  if (!normalized) throw new Error("Invalid URL host");
  return normalized;
}

export function urlMatcher(
  pointer: string,
  schemes: readonly string[],
  hosts: readonly string[],
): ArgumentMatcher {
  const allowedSchemes = new Set(schemes);
  const allowedHosts = new Set(hosts);
  return stringAt(pointer, (value) => {
    if (
      value.length > 8192 ||
      /[\\ \p{Cc}]/u.test(value) ||
      !value.isWellFormed()
    )
      return false;
    const authority = /^[a-z]+:\/\/([^/?#]+)/i.exec(value)?.[1];
    if (!authority || authority.includes("@")) return false;
    if (!URL.canParse(value)) return false;
    const url = new URL(value);
    return (
      allowedSchemes.has(url.protocol.slice(0, -1)) &&
      allowedHosts.has(url.hostname)
    );
  });
}
