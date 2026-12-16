import { lstatSync, rmSync } from "node:fs";
import { homedir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { editConfig } from "./client-config.js";
import { canonicalJson, isSha256, sha256 } from "./jcs.js";
import { isObject } from "./jsonrpc.js";
import {
  decodeUtf8,
  exclusiveFile,
  lockFile,
  readLocal,
  replaceFile,
} from "./local-files.js";

const maxConfig = 4 * 1024 * 1024;
const clients = [
  "claude-code",
  "claude-desktop",
  "cursor",
  "vscode",
  "codex",
] as const;
type Client = (typeof clients)[number];

function isClient(value: unknown): value is Client {
  return clients.some((client) => client === value);
}

// Client locations and project/profile overrides are cited in docs/clients.md.
export function clientConfigPath(
  client: Client,
  platform: NodeJS.Platform,
  home: string,
  env: NodeJS.ProcessEnv,
): string {
  const join = platform === "win32" ? path.win32.join : path.posix.join;
  if (client === "claude-code") return join(home, ".claude.json");
  if (client === "cursor") return join(home, ".cursor", "mcp.json");
  if (client === "codex")
    return join(env.CODEX_HOME || join(home, ".codex"), "config.toml");
  const config =
    platform === "win32"
      ? env.APPDATA || join(home, "AppData", "Roaming")
      : platform === "darwin"
        ? join(home, "Library", "Application Support")
        : env.XDG_CONFIG_HOME || join(home, ".config");
  return client === "vscode"
    ? join(config, "Code", "User", "mcp.json")
    : join(config, "Claude", "claude_desktop_config.json");
}

/**
 * Windows can start only .exe and .com images without a command shell.
 * Node.js refuses .cmd and .bat files without `shell: true`
 * (https://nodejs.org/api/child_process.html#spawning-bat-and-cmd-files-on-windows),
 * and mcpwall never uses a shell. Return the batch file a command would run
 * instead of an image, or undefined when it is launchable or unknown.
 */
export function windowsBatchTarget(
  command: string,
  env: NodeJS.ProcessEnv,
  exists: (file: string) => boolean = (file) => {
    try {
      return lstatSync(file).isFile();
    } catch {
      return false;
    }
  },
): string | undefined {
  const extension = path.win32.extname(command).toLowerCase();
  if (extension === ".cmd" || extension === ".bat") return command;
  if (extension) return undefined;
  const explicit = /[\\/:]/.test(command);
  const directories = (env.PATH ?? env.Path ?? "").split(";").filter(Boolean);
  // libuv searches every PATH entry for .com and .exe images only, so an
  // image anywhere on PATH launches even if a shim appears earlier.
  const candidates = (suffixes: string[]) =>
    explicit
      ? suffixes.map((suffix) => command + suffix)
      : directories.flatMap((directory) =>
          suffixes.map((suffix) =>
            path.win32.join(directory, command + suffix),
          ),
        );
  if (candidates([".com", ".exe"]).some(exists)) return undefined;
  return candidates([".cmd", ".bat"]).find(exists);
}

interface Receipt {
  version: 1;
  client: Client;
  before: string;
  after: string;
  count: number;
}

function receipt(filename: string): Receipt | undefined {
  const bytes = readLocal(filename, 1024);
  if (!bytes) return;
  const value: unknown = JSON.parse(decodeUtf8(bytes));
  if (
    !isObject(value) ||
    value.version !== 1 ||
    !isClient(value.client) ||
    !isSha256(value.before) ||
    !isSha256(value.after) ||
    value.before === value.after ||
    typeof value.count !== "number" ||
    !Number.isSafeInteger(value.count) ||
    value.count < 1
  )
    throw new Error("Invalid installer receipt");
  const parsed: Receipt = {
    version: 1,
    client: value.client,
    before: value.before,
    after: value.after,
    count: value.count,
  };
  if (decodeUtf8(bytes) !== canonicalJson(parsed) + "\n")
    throw new Error("Invalid installer receipt");
  return parsed;
}

function backup(filename: string, bytes: Buffer, hash: string): string {
  const target = filename + ".mcpwall-" + hash + ".bak";
  const previous = readLocal(target, maxConfig);
  if (!previous) exclusiveFile(target, bytes);
  else if (!previous.equals(bytes))
    throw new Error("Installer backup does not match");
  return target;
}

export function configureClient(
  verb: "install" | "uninstall",
  args: readonly string[],
  env: NodeJS.ProcessEnv,
): {
  client: Client;
  config: string;
  dryRun: boolean;
  changed: number;
  backup?: string;
} {
  const [client] = args;
  if (!isClient(client))
    throw new Error("Expected client: " + clients.join(", "));
  const options = new Map<string, string>();
  let mode: string | undefined;
  for (let i = 1; i < args.length; i++) {
    const key = args[i]!;
    if (key === "--apply" || key === "--dry-run") {
      if (mode) throw new Error("Choose one of --apply and --dry-run");
      mode = key;
    } else {
      const value = args[++i];
      if (
        !value ||
        value.startsWith("--") ||
        options.has(key) ||
        !(
          key === "--config" ||
          (verb === "install" && (key === "--policy" || key === "--wrapper"))
        )
      )
        throw new Error("Invalid installer option");
      options.set(key, value);
    }
  }
  const filename = path.resolve(
    options.get("--config") ??
      clientConfigPath(client, process.platform, homedir(), env),
  );
  const dryRun = mode !== "--apply";
  const summary = { client, config: filename, dryRun, changed: 0 };
  const journal = filename + ".mcpwall-install.json";
  const unlock = dryRun ? undefined : lockFile(journal + ".lock");
  try {
    const bytes = readLocal(filename, maxConfig);
    if (!bytes) throw new Error("MCP configuration file does not exist");
    const digest = sha256(bytes);
    const previous = receipt(journal);
    if (previous && previous.client !== client)
      throw new Error("Config is managed for a different client");
    if (previous && digest !== previous.before && digest !== previous.after)
      throw new Error(
        "Configuration changed since the installer recorded it; parent backup and current file were preserved",
      );
    if (verb === "uninstall") {
      if (!previous) return summary;
      if (digest === previous.before) {
        if (!dryRun) rmSync(journal);
        return summary;
      }
      const original = readLocal(
        filename + ".mcpwall-" + previous.before + ".bak",
        maxConfig,
      );
      if (!original || sha256(original) !== previous.before)
        throw new Error("Original installer backup is missing or changed");
      summary.changed = previous.count;
      if (dryRun) return summary;
      const saved = backup(filename, bytes, digest);
      if (!readLocal(filename, maxConfig)?.equals(bytes))
        throw new Error("Configuration changed during uninstall");
      replaceFile(filename, original, lstatSync(filename).mode & 0o777);
      rmSync(journal);
      return { ...summary, backup: saved };
    }
    if (previous && digest === previous.after) return summary;
    const wrapper = options.get("--wrapper");
    const policy = options.get("--policy");
    const seen: string[] = [];
    const edited = editConfig(decodeUtf8(bytes), client, {
      command: wrapper ?? process.execPath,
      prefix: wrapper
        ? []
        : [fileURLToPath(new URL("./cli.js", import.meta.url))],
      ...(policy && { policy: path.resolve(policy) }),
      seen,
    });
    if (process.platform === "win32")
      for (const command of seen) {
        const batch = windowsBatchTarget(command, env);
        if (batch)
          throw new Error(
            `Cannot wrap ${command}: it runs the batch file ${batch}, which Windows starts only through a command shell, and mcpwall launches upstreams without one. Point the entry at the program's .exe or at node with the package's JavaScript entry, then run install again`,
          );
      }
    summary.changed = edited.count;
    if (!edited.count || dryRun) return summary;
    if (Buffer.byteLength(edited.source) > maxConfig)
      throw new Error("Wrapped configuration exceeds its size limit");
    const saved = backup(filename, bytes, digest);
    const updated: Receipt = {
      version: 1,
      client,
      before: digest,
      after: sha256(edited.source),
      count: edited.count,
    };
    if (!readLocal(filename, maxConfig)?.equals(bytes))
      throw new Error("Configuration changed during install");
    replaceFile(journal, canonicalJson(updated) + "\n");
    replaceFile(filename, edited.source, lstatSync(filename).mode & 0o777);
    return { ...summary, backup: saved };
  } finally {
    unlock?.();
  }
}
