import { randomUUID } from "node:crypto";
import {
  closeSync,
  constants,
  fstatSync,
  fsyncSync,
  lstatSync,
  openSync,
  readSync,
  renameSync,
  rmSync,
  writeFileSync,
} from "node:fs";

export function isMissing(error: unknown): boolean {
  return (error as NodeJS.ErrnoException).code === "ENOENT";
}

export function openRegular(filename: string): number {
  const expected = lstatSync(filename);
  if (!expected.isFile()) throw new Error("Expected a regular file");
  const fd = openSync(
    filename,
    constants.O_RDONLY |
      (constants.O_NOFOLLOW ?? 0) |
      (constants.O_NONBLOCK ?? 0),
  );
  try {
    const actual = fstatSync(fd);
    if (
      !actual.isFile() ||
      actual.dev !== expected.dev ||
      actual.ino !== expected.ino
    )
      throw new Error("File changed while opening");
    return fd;
  } catch (error) {
    closeSync(fd);
    throw error;
  }
}

export function readLocal(filename: string, limit: number): Buffer | undefined {
  let fd: number;
  try {
    fd = openRegular(filename);
  } catch (error) {
    if (isMissing(error)) return undefined;
    throw error;
  }
  try {
    const size = fstatSync(fd).size;
    if (size > limit) throw new Error("Local file exceeds its size limit");
    const data = Buffer.alloc(size + 1);
    let offset = 0;
    while (offset < data.length) {
      const count = readSync(fd, data, offset, data.length - offset, null);
      if (!count) break;
      offset += count;
    }
    if (offset !== size) throw new Error("File changed while reading");
    return data.subarray(0, size);
  } finally {
    closeSync(fd);
  }
}

export function decodeUtf8(data: Buffer): string {
  return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(
    data,
  );
}

export function exclusiveFile(
  filename: string,
  data: string | Buffer,
  mode = 0o600,
): void {
  const fd = openSync(filename, "wx", mode);
  try {
    writeFileSync(fd, data);
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
}

export function replaceFile(
  filename: string,
  data: string | Buffer,
  mode?: number,
): void {
  const temp = filename + "." + randomUUID() + ".tmp";
  try {
    exclusiveFile(temp, data, mode);
    renameSync(temp, filename);
  } finally {
    rmSync(temp, { force: true });
  }
}

export function lockFile(filename: string): () => void {
  const fd = openSync(filename, "wx", 0o600);
  return () => {
    closeSync(fd);
    rmSync(filename);
  };
}
