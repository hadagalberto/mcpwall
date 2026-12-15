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
  // Compare canonically equivalent Unicode spellings alike (UAX #15): the
  // on-disk name may use NFD while the policy uses NFC, or the reverse.
  const parts = pattern.normalize("NFC").split("/");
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
  return (value) => glob.testExact(value.normalize("NFC"));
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
  if (host === "*") return host;
  const wildcard = host.startsWith("*.");
  const name = wildcard ? host.slice(2) : host;
  if (
    !/^(?:[a-z0-9.-]+|\[[a-f0-9:.]+\])$/i.test(name) ||
    (wildcard && !/^[a-z0-9-]+(?:\.[a-z0-9-]+)*$/i.test(name))
  )
    throw new Error(
      "URL host must be *, *.<DNS name>, a DNS name, IPv4 address, or bracketed IPv6 address",
    );
  const normalized = new URL("http://" + name).hostname;
  if (!normalized || (wildcard && normalized !== name.toLowerCase()))
    throw new Error("Invalid URL host");
  return wildcard ? "*." + normalized : normalized;
}

function ipv4Number(host: string): number | undefined {
  const parts = /^(\d+)\.(\d+)\.(\d+)\.(\d+)$/.exec(host);
  if (!parts) return undefined;
  return parts.slice(1).reduce((value, part) => value * 256 + Number(part), 0);
}

function inIpv4Range(value: number, base: string, bits: number): boolean {
  const size = 2 ** (32 - bits);
  return Math.floor(value / size) === Math.floor(ipv4Number(base)! / size);
}

function privateIpv4(value: number): boolean {
  return (
    inIpv4Range(value, "0.0.0.0", 8) || // RFC 1122 "this network"
    inIpv4Range(value, "10.0.0.0", 8) || // RFC 1918
    inIpv4Range(value, "100.64.0.0", 10) || // RFC 6598 shared address space
    inIpv4Range(value, "127.0.0.0", 8) || // RFC 1122 loopback
    inIpv4Range(value, "169.254.0.0", 16) || // RFC 3927 link-local
    inIpv4Range(value, "172.16.0.0", 12) || // RFC 1918
    inIpv4Range(value, "192.168.0.0", 16) || // RFC 1918
    inIpv4Range(value, "224.0.0.0", 4) || // RFC 5771 multicast
    inIpv4Range(value, "240.0.0.0", 4) // RFC 1112 reserved, with broadcast
  );
}

function ipv6Groups(host: string): number[] | undefined {
  // WHATWG serializes IPv6 hosts in compressed hexadecimal form.
  const body = /^\[([0-9a-f:]+)\]$/.exec(host)?.[1];
  if (!body) return undefined;
  const [head = "", tail] = body.split("::");
  const parse = (part: string) =>
    part ? part.split(":").map((group) => parseInt(group, 16)) : [];
  const left = parse(head);
  const right = tail === undefined ? [] : parse(tail);
  const zeros = Array<number>(8 - left.length - right.length).fill(0);
  return [...left, ...zeros, ...right];
}

/** Literal hosts that name this machine or a non-public network. */
export function privateHost(hostname: string): boolean {
  const name = hostname.replace(/\.$/, "");
  // RFC 6761 §6.3 reserves localhost and its subdomains.
  if (name === "localhost" || name.endsWith(".localhost")) return true;
  const v4 = ipv4Number(name);
  if (v4 !== undefined) return privateIpv4(v4);
  const groups = ipv6Groups(name);
  if (!groups) return false;
  const [g0, g1, g2, g3, g4, g5, g6, g7] = groups as [
    number,
    number,
    number,
    number,
    number,
    number,
    number,
    number,
  ];
  const embedded = (high: number, low: number) => high * 65536 + low;
  const zeroPrefix = g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0;
  // RFC 4291 §2.5.2-2.5.5: unspecified, loopback, IPv4-compatible and
  // IPv4-mapped addresses. Their low 32 bits are an IPv4 address, so ::
  // and ::1 read as 0.0.0.0 and 0.0.0.1 in this-network 0.0.0.0/8.
  if (g0 === 0 && zeroPrefix && (g5 === 0 || g5 === 0xffff))
    return privateIpv4(embedded(g6, g7));
  // RFC 6052 NAT64 well-known prefix 64:ff9b::/96.
  if (g0 === 0x64 && g1 === 0xff9b && g2 === 0 && g3 === 0 && g4 === 0)
    return g5 === 0 && privateIpv4(embedded(g6, g7));
  // RFC 8215 local-use NAT64 prefix 64:ff9b:1::/48 is not globally
  // reachable, and its translator may sit in front of any IPv4 network.
  if (g0 === 0x64 && g1 === 0xff9b && g2 === 1) return true;
  if (g0 === 0x2002) return privateIpv4(embedded(g1, g2)); // RFC 3056 6to4
  return (
    (g0 & 0xfe00) === 0xfc00 || // RFC 4193 unique local
    (g0 & 0xffc0) === 0xfe80 || // RFC 4291 §2.5.6 link-local
    (g0 & 0xffc0) === 0xfec0 || // RFC 3879 deprecated site-local
    (g0 & 0xff00) === 0xff00 // RFC 4291 §2.7 multicast
  );
}

export function urlMatcher(
  pointer: string,
  schemes: readonly string[],
  hosts: readonly string[],
): ArgumentMatcher {
  const allowedSchemes = new Set(schemes);
  const allowedHosts = new Set(hosts);
  const anyHost = allowedHosts.has("*");
  const suffixes = hosts
    .filter((host) => host.startsWith("*."))
    .map((host) => host.slice(1));
  const permitted = (hostname: string) => {
    if (allowedHosts.has(hostname)) return true;
    // Wildcards never cover a literal private, loopback or link-local host.
    // No DNS lookup is made: a public name can still resolve privately.
    if (privateHost(hostname)) return false;
    const name = hostname.replace(/\.$/, "");
    return anyHost || suffixes.some((suffix) => name.endsWith(suffix));
  };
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
      allowedSchemes.has(url.protocol.slice(0, -1)) && permitted(url.hostname)
    );
  });
}
