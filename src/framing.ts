import { parseMessage, type Frame } from "./jsonrpc.js";

export const DEFAULT_FRAME_BYTES = 16 * 1024 * 1024;
export const MAX_FRAME_BYTES = 256 * 1024 * 1024;

/** The byte limit excludes LF and an optional preceding CR. */
export async function* readFrames(
  chunks: Iterable<Buffer> | AsyncIterable<Buffer>,
  maxBytes = DEFAULT_FRAME_BYTES,
): AsyncGenerator<Frame> {
  if (
    !Number.isInteger(maxBytes) ||
    maxBytes <= 0 ||
    maxBytes > MAX_FRAME_BYTES
  ) {
    throw new Error("Invalid frame byte limit");
  }
  const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
  let buffer = Buffer.alloc(0);
  let length = 0;
  for await (const chunk of chunks) {
    let start = 0;
    while (start < chunk.length) {
      const newline = chunk.indexOf(0x0a, start);
      const end = newline === -1 ? chunk.length : newline;
      const total = length + end - start;
      const last = end > start ? chunk[end - 1] : buffer[length - 1];
      const payload = total - Number(last === 0x0d);
      if (payload > maxBytes)
        throw new Error(`Frame exceeds ${maxBytes} bytes`);

      let line: Buffer;
      if (length === 0 && newline !== -1) {
        line = chunk.subarray(start, start + payload);
      } else {
        if (total > buffer.length) {
          const larger = Buffer.allocUnsafe(
            Math.min(maxBytes + 1, Math.max(total, buffer.length * 2, 1024)),
          );
          buffer.copy(larger, 0, 0, length);
          buffer = larger;
        }
        chunk.copy(buffer, length, start, end);
        length = total;
        if (newline === -1) break;
        line = buffer.subarray(0, payload);
      }
      let source: string;
      try {
        source = decoder.decode(line);
      } catch {
        throw new Error("Invalid UTF-8");
      }
      length = 0;
      start = newline + 1;
      yield parseMessage(source, { allowMissingErrorId: true });
    }
  }
  if (length !== 0) throw new Error("Incomplete frame at EOF");
}
