import { lstatSync, realpathSync, statSync } from "node:fs";
import path from "node:path";

const windows = process.platform === "win32";
export const foldPathCase = windows || process.platform === "darwin";
const pathLimit = 4096;
const reservedDevice =
  /^(?:con|prn|aux|nul|conin\$|conout\$|(?:com|lpt)[0-9¹²³]) *(?:\.|$)/i;

function checkPath(input: string): void {
  if (
    !input ||
    input.length > pathLimit ||
    input.includes("\0") ||
    !input.isWellFormed()
  )
    throw new Error("Invalid filesystem path");
}

export function windowsPath(input: string, cwd: string): string {
  checkPath(input);
  let value = input.replaceAll("/", "\\");
  const extended = value.startsWith("\\\\?\\");
  if (extended) {
    if (value !== input) throw new Error("Invalid extended Windows path");
    value = value.slice(4);
    if (/^UNC\\/i.test(value)) value = "\\\\" + value.slice(4);
    else if (!/^[a-z]:\\/i.test(value))
      throw new Error("Unsupported Windows namespace");
  }

  const unc = /^\\\\([^\\]+)\\([^\\]+)(?:\\|$)/.exec(value);
  const drive = /^[a-z]:\\/i.exec(value);
  if (
    !unc &&
    !drive &&
    (extended || value.startsWith("\\") || /^[a-z]:/i.test(value))
  )
    throw new Error("Windows path needs a drive or UNC share");
  const suffix = value.slice((unc ?? drive)?.[0].length ?? 0);
  const segments = suffix.split("\\");
  const invalidSegment = (segment: string) =>
    /[<>:"|?*\p{Cc}]/u.test(segment) ||
    /[. ]$/.test(segment) ||
    reservedDevice.test(segment);
  if (
    (unc &&
      ([unc[1]!, unc[2]!].some(invalidSegment) || /^pipe$/i.test(unc[2]!))) ||
    segments.some((segment) => {
      if (segment === "." || segment === "..") return extended;
      return invalidSegment(segment);
    })
  )
    throw new Error("Unsupported Windows path component");

  const full = path.win32.resolve(cwd, value);
  return full.replace(/^[a-z]:/i, (letter) => letter.toUpperCase());
}

function filesystemTarget(absolute: string, allowMissingLeaf: boolean): string {
  try {
    return realpathSync.native(absolute);
  } catch (error) {
    if (!allowMissingLeaf || (error as NodeJS.ErrnoException).code !== "ENOENT")
      throw error;
    // lstat sees a dangling symlink even though realpath reports ENOENT.
    try {
      lstatSync(absolute);
    } catch (missing) {
      if ((missing as NodeJS.ErrnoException).code !== "ENOENT") throw missing;
      const leaf = path.basename(absolute);
      const parent = realpathSync.native(path.dirname(absolute));
      if (
        !leaf ||
        leaf === "." ||
        leaf === ".." ||
        !statSync(parent).isDirectory()
      )
        throw error;
      return path.join(parent, leaf);
    }
    throw error;
  }
}

export function canonicalPath(
  input: string,
  cwd: string,
  allowMissingLeaf = true,
): string {
  checkPath(input);
  if (windows) {
    const absolute = windowsPath(input, cwd);
    const target = filesystemTarget(
      absolute,
      allowMissingLeaf && !/[\\/]$/.test(input),
    );
    return windowsPath(target, cwd);
  }
  // Do not normalize away '..' before realpath: it may follow a symlink.
  const physical = path.isAbsolute(input) ? input : cwd + path.sep + input;
  const lexical = path.resolve(cwd, input);
  const missingLeaf = allowMissingLeaf && !input.endsWith("/");
  const resolved = filesystemTarget(physical, missingLeaf);
  if (
    physical !== lexical &&
    input.split("/").includes("..") &&
    resolved !== filesystemTarget(lexical, missingLeaf)
  )
    throw new Error("Ambiguous parent traversal through a symlink");
  return resolved;
}

export function rootRelative(root: string, target: string): string | undefined {
  const rootParts = root.split(path.sep).filter(Boolean);
  const targetParts = target.split(path.sep).filter(Boolean);
  let checkIdentity = false;
  for (const [index, rootPart] of rootParts.entries()) {
    const part = targetParts[index];
    if (rootPart === part) continue;
    if (!foldPathCase || rootPart.toLowerCase() !== part?.toLowerCase())
      return undefined;
    checkIdentity = true;
  }
  const suffix = targetParts.slice(rootParts.length);
  if (checkIdentity) {
    // Win32 and macOS can both host case-sensitive directories. Confirm the
    // spelling difference actually refers to the configured root directory.
    const ancestor = target.slice(
      0,
      target.length -
        suffix.reduce((length, item) => length + item.length + 1, 0),
    );
    const expected = statSync(root, { bigint: true });
    const actual = statSync(
      ancestor.endsWith(":") ? ancestor + path.sep : ancestor,
      { bigint: true },
    );
    if (expected.dev !== actual.dev || expected.ino !== actual.ino)
      return undefined;
  }
  return suffix.join("/");
}

export function checkWindowsShare(
  absolute: string,
  roots: readonly string[],
): void {
  if (!absolute.startsWith("\\\\")) return;
  const share = path.win32.parse(absolute).root.toLowerCase();
  if (
    !roots.some((root) => path.win32.parse(root).root.toLowerCase() === share)
  )
    throw new Error("Windows UNC share is outside the configured volumes");
}
