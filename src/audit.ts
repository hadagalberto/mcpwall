import {
  closeSync,
  constants,
  fstatSync,
  fsyncSync,
  lstatSync,
  openSync,
  readSync,
  readdirSync,
  renameSync,
  writeFileSync,
} from "node:fs";
import path from "node:path";
import { canonicalJson, isSha256, sha256 } from "./jcs.js";
import { isObject } from "./jsonrpc.js";
import {
  decodeUtf8,
  exclusiveFile,
  isMissing,
  lockFile,
  openRegular,
  readLocal,
  replaceFile,
} from "./local-files.js";

const initialHash = "0".repeat(64);
const maxLine = 256 * 1024;
export const defaultAuditBytes = 16 * 1024 * 1024;

const directions = [
  "client-to-server",
  "server-to-client",
  "local-to-client",
] as const;
const decisions = [
  "forward",
  "drop",
  "allow",
  "deny",
  "ask",
  "redact",
  "block",
] as const;

export interface AuditEvent {
  direction: (typeof directions)[number];
  decision: (typeof decisions)[number];
  method: string | null;
  tool: string | null;
  rule: number | null;
  latency_ms: number | null;
  arguments?: unknown;
  result?: unknown;
}
interface Head {
  sequence: number;
  hash: string;
}
interface RecordLine {
  record: AuditEvent & {
    sequence: number;
    timestamp: string;
    prev_hash: string;
    hash: string;
  };
  line: string;
}
const genesis: Head = { sequence: 0, hash: initialHash };

function sequenceNumber(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
}

function readHead(filename: string): Head | undefined {
  const data = readLocal(filename + ".head", 1024);
  if (!data) return;
  const source = decodeUtf8(data);
  const value: unknown = JSON.parse(source);
  if (
    !isObject(value) ||
    !sequenceNumber(value.sequence) ||
    !isSha256(value.hash) ||
    source !==
      canonicalJson({ sequence: value.sequence, hash: value.hash }) + "\n"
  )
    throw new Error("Invalid checkpoint");
  return { sequence: value.sequence, hash: value.hash };
}

function auditFiles(filename: string): { filename: string; start?: number }[] {
  const dir = path.dirname(filename);
  const prefix = path.basename(filename) + ".segment.";
  const segments = readdirSync(dir)
    .filter((name) => name.startsWith(prefix))
    .map((name) => {
      const suffix = name.slice(prefix.length);
      const start = Number(suffix);
      if (
        !sequenceNumber(start) ||
        start < 1 ||
        String(start).padStart(16, "0") !== suffix
      )
        throw new Error("Invalid audit segment filename");
      return { filename: path.join(dir, name), start };
    })
    .sort((a, b) => a.start - b.start);
  return [...segments, { filename }];
}

function* lines(filename: string): Generator<string> {
  const fd = openRegular(filename);
  try {
    const chunk = Buffer.alloc(64 * 1024);
    let pending = Buffer.alloc(0);
    let remaining = fstatSync(fd).size;
    while (remaining) {
      const read = readSync(
        fd,
        chunk,
        0,
        Math.min(chunk.length, remaining),
        null,
      );
      if (!read) throw new Error("Audit file shortened during read");
      remaining -= read;
      let start = 0;
      const part = chunk.subarray(0, read);
      while (start < read) {
        const end = part.indexOf(10, start);
        const segment = part.subarray(start, end === -1 ? read : end);
        if (pending.length + segment.length > maxLine)
          throw new Error("Audit line exceeds size limit");
        if (end === -1) {
          pending = Buffer.concat([pending, segment]);
          break;
        }
        yield decodeUtf8(Buffer.concat([pending, segment]));
        pending = Buffer.alloc(0);
        start = end + 1;
      }
    }
    if (pending.length) throw new Error("Incomplete audit line");
  } finally {
    closeSync(fd);
  }
}

function validRecord(value: unknown): value is RecordLine["record"] {
  if (!isObject(value)) return false;
  return (
    sequenceNumber(value.sequence) &&
    isSha256(value.hash) &&
    isSha256(value.prev_hash) &&
    typeof value.timestamp === "string" &&
    Number.isFinite(Date.parse(value.timestamp)) &&
    new Date(value.timestamp).toISOString() === value.timestamp &&
    directions.some((direction) => direction === value.direction) &&
    decisions.some((decision) => decision === value.decision) &&
    (value.method === null || typeof value.method === "string") &&
    (value.tool === null || typeof value.tool === "string") &&
    (value.rule === null || (sequenceNumber(value.rule) && value.rule > 0)) &&
    (value.latency_ms === null ||
      (typeof value.latency_ms === "number" &&
        Number.isFinite(value.latency_ms) &&
        value.latency_ms >= 0))
  );
}

function inspect(
  filename: string,
  head: Head,
  visit: (line: RecordLine) => void,
): number {
  let previous = genesis;
  let activeStart = 1;
  try {
    for (const file of auditFiles(filename)) {
      const start = previous.sequence + 1;
      if (file.start !== undefined && file.start !== start)
        throw new Error("Missing or reordered segment");
      for (const line of lines(file.filename)) {
        const value: unknown = JSON.parse(line);
        if (
          !validRecord(value) ||
          value.sequence !== previous.sequence + 1 ||
          value.prev_hash !== previous.hash ||
          line !== canonicalJson(value)
        )
          throw new Error("Invalid canonical record, sequence or parent hash");
        const { hash, ...body } = value;
        if (hash !== sha256(canonicalJson(body)))
          throw new Error("Record hash mismatch");
        if (value.sequence > head.sequence)
          throw new Error("Unexpected record past checkpoint");
        previous = { sequence: value.sequence, hash };
        visit({ record: value, line });
      }
      if (file.start === undefined) activeStart = start;
      else if (previous.sequence < start)
        throw new Error("Empty audit segment");
    }
    if (head.sequence !== previous.sequence || head.hash !== previous.hash)
      throw new Error("Audit checkpoint mismatch");
  } catch (error) {
    throw new Error(
      "Audit record " +
        (previous.sequence + 1) +
        ": " +
        (error instanceof SyntaxError
          ? "Malformed JSON or Unicode"
          : error instanceof Error
            ? error.message
            : "Invalid record"),
    );
  }
  return activeStart;
}

export class AuditLog {
  private head: Head;
  private start: number;
  private activeSize: number;
  private unlock: (() => void) | undefined;

  constructor(
    private readonly filename: string,
    private readonly rotateBytes = defaultAuditBytes,
  ) {
    this.unlock = lockFile(filename + ".lock");
    try {
      let head = readHead(filename);
      if (!head) {
        if (auditFiles(filename).length !== 1)
          throw new Error("Missing audit checkpoint");
        exclusiveFile(filename, "");
        this.saveHead(genesis);
        head = genesis;
      }
      this.start = inspect(filename, head, () => {});
      this.activeSize = lstatSync(filename).size;
      this.head = head;
    } catch (error) {
      this.unlock();
      throw error;
    }
  }

  private saveHead(head: Head): void {
    replaceFile(this.filename + ".head", canonicalJson(head) + "\n");
  }

  append(event: AuditEvent): void {
    if (!this.unlock) throw new Error("Audit log is closed");
    const sequence = this.head.sequence + 1;
    const body = {
      ...event,
      sequence,
      timestamp: new Date().toISOString(),
      prev_hash: this.head.hash,
    };
    const hash = sha256(canonicalJson(body));
    const line = canonicalJson({ ...body, hash }) + "\n";
    const bytes = Buffer.byteLength(line);
    if (bytes > maxLine) throw new Error("Audit record exceeds size limit");
    const current = lstatSync(this.filename);
    if (!current.isFile() || current.size !== this.activeSize)
      throw new Error("Active audit file changed");
    if (current.size && current.size + bytes > this.rotateBytes) {
      const segment =
        this.filename + ".segment." + String(this.start).padStart(16, "0");
      try {
        lstatSync(segment);
        throw new Error("Audit segment already exists");
      } catch (error) {
        if (!isMissing(error)) throw error;
      }
      renameSync(this.filename, segment);
      exclusiveFile(this.filename, "");
      this.start = sequence;
      this.activeSize = 0;
    }
    const fd = openSync(
      this.filename,
      constants.O_WRONLY | constants.O_APPEND | (constants.O_NOFOLLOW ?? 0),
    );
    try {
      const active = fstatSync(fd);
      if (!active.isFile() || active.size !== this.activeSize)
        throw new Error("Active audit file changed");
      writeFileSync(fd, line);
      fsyncSync(fd);
    } finally {
      closeSync(fd);
    }
    this.saveHead({ sequence, hash });
    this.activeSize += bytes;
    this.head = { sequence, hash };
  }

  close(): void {
    const unlock = this.unlock;
    this.unlock = undefined;
    unlock?.();
  }
}

export function readAudit(
  filename: string,
  count = 0,
): {
  records: number;
  hash: string;
  decisions: Record<string, number>;
  tail: string[];
} {
  try {
    const head = readHead(filename);
    if (!head) throw new Error("Missing checkpoint");
    const decisions: Record<string, number> = {};
    const tail: string[] = [];
    inspect(filename, head, ({ record, line }) => {
      decisions[record.decision] = (decisions[record.decision] ?? 0) + 1;
      if (count) {
        tail.push(line);
        if (tail.length > count) tail.shift();
      }
    });
    const current = readHead(filename);
    if (current?.sequence !== head.sequence || current.hash !== head.hash)
      throw new Error("Audit changed during verification; try again");
    return { records: head.sequence, hash: head.hash, decisions, tail };
  } catch (error) {
    throw new Error(
      "Audit verification failed: " +
        (error instanceof SyntaxError
          ? "Malformed checkpoint"
          : error instanceof Error
            ? error.message
            : "Invalid log"),
    );
  }
}
