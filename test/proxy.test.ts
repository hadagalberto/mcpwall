import { fileURLToPath } from "node:url";
import { PassThrough, Writable } from "node:stream";
import { constants } from "node:os";
import { spawnSync } from "node:child_process";
import { expect, test } from "vitest";
import { runCli } from "../src/cli-main.js";
import { runProxy } from "../src/proxy.js";

const fixture = fileURLToPath(
  new URL("./fixtures/process-peer.mjs", import.meta.url),
);
const args = (mode: string) => ["wrap", "--", process.execPath, fixture, mode];

function capture(limit = 80 * 1024, onWrite?: () => void) {
  const chunks: Buffer[] = [];
  let length = 0;
  const stream = new Writable({
    write(chunk: Buffer, _encoding, callback) {
      if (length + chunk.length > limit) {
        callback(new Error("Test output exceeded capture limit"));
        return;
      }
      chunks.push(chunk);
      length += chunk.length;
      onWrite?.();
      callback();
    },
  });
  return { stream, read: () => Buffer.concat(chunks).toString("utf8") };
}

function streams(onOutput?: (stdin: PassThrough) => void) {
  const stdin = new PassThrough();
  const out = capture(80 * 1024, () => onOutput?.(stdin));
  const err = capture();
  return {
    io: { stdin, stdout: out.stream, stderr: err.stream },
    stdin,
    out,
    err,
  };
}

test("propagates upstream EOF output and exit status", async () => {
  // The stdio shutdown sequence begins by closing the upstream's stdin.
  // https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/stdio#shutdown
  const { io, stdin, out, err } = streams();
  const done = runCli(args("eof"), { MCPWALL_SESSION_TIMEOUT_MS: "5000" }, io);
  stdin.end();
  await expect(done).resolves.toMatchObject({ code: 23, signal: null });
  expect(out.read()).toBe('{"jsonrpc":"2.0","method":"fixture/closed"}\n');
  expect(err.read()).toBe("");
});

test("caps stderr at 64 KiB and keeps stdout reserved for protocol frames", async () => {
  const { io, out, err } = streams();
  await expect(
    runCli(args("stderr"), { MCPWALL_SESSION_TIMEOUT_MS: "5000" }, io),
  ).resolves.toMatchObject({ code: 0 });
  expect(out.read()).toBe('{"jsonrpc":"2.0","method":"fixture/ok"}\n');
  expect(err.read()).toBe("a".repeat(64 * 1024));
});

test.each(["malformed", "oversized"])(
  "rejects %s upstream input without echoing it",
  async (mode) => {
    const { io, out, err } = streams();
    await expect(
      runCli(
        args(mode),
        { MCPWALL_MAX_FRAME_BYTES: "1024", MCPWALL_SESSION_TIMEOUT_MS: "5000" },
        io,
      ),
    ).resolves.toMatchObject({ code: 1 });
    expect(out.read()).toBe("");
    expect(err.read()).toBe(
      mode === "malformed"
        ? "mcpwall: upstream stdout: Malformed JSON\n"
        : "mcpwall: upstream stdout: Frame exceeds 1024 bytes\n",
    );
  },
);

test("rejects malformed client input and closes the upstream", async () => {
  const { io, stdin, err } = streams();
  const done = runCli(
    args("check-input"),
    { MCPWALL_SESSION_TIMEOUT_MS: "5000" },
    io,
  );
  stdin.end('{"bad":]\n');
  await expect(done).resolves.toMatchObject({ code: 1 });
  expect(err.read()).toBe("mcpwall: client stdin: Malformed JSON\n");
});

test("reports a missing upstream executable", async () => {
  const { io, out, err } = streams();
  await expect(
    runCli(
      ["wrap", "--", fixture + ".nonexistent"],
      { MCPWALL_SESSION_TIMEOUT_MS: "5000" },
      io,
    ),
  ).resolves.toMatchObject({ code: 1 });
  expect(out.read()).toBe("");
  expect(err.read()).toContain("ENOENT");
});

test.each([
  [["wrap"], {}, "Usage"],
  [args("eof"), { MCPWALL_MAX_FRAME_BYTES: "1e3" }, "MCPWALL_MAX_FRAME_BYTES"],
  [
    args("eof"),
    { MCPWALL_MAX_FRAME_BYTES: "268435457" },
    "MCPWALL_MAX_FRAME_BYTES",
  ],
  [
    args("eof"),
    { MCPWALL_SESSION_TIMEOUT_MS: "0" },
    "MCPWALL_SESSION_TIMEOUT_MS",
  ],
] as const)("reports invalid invocation %j", async (argv, env, diagnostic) => {
  const { io, out, err } = streams();
  await expect(runCli(argv, env, io)).resolves.toMatchObject({ code: 2 });
  expect(err.read()).toContain(diagnostic);
  expect(out.read()).toBe("");
});

test("escalates shutdown when a ready peer refuses to exit on EOF", async () => {
  // POSIX child signals and Windows termination are returned by Node's exit event.
  // https://nodejs.org/api/child_process.html#event-exit
  // The peer emits this frame only after installing its signal handler.
  const { io, out } = streams((stdin) => stdin.end());
  const done = runProxy(process.execPath, [fixture, "stubborn"], io, {
    sessionTimeoutMs: 5000,
    shutdownGraceMs: 100,
  });
  const result = await done;
  const signal = process.platform === "win32" ? "SIGTERM" : "SIGKILL";
  expect(result).toMatchObject({
    code: 128 + constants.signals[signal],
    signal,
  });
  expect(out.read()).toContain("fixture/ready");
});

test("times out a subprocess even while client stdin stays open", async () => {
  const { io, err } = streams();
  await expect(
    runProxy(process.execPath, [fixture, "stubborn"], io, {
      sessionTimeoutMs: 50,
      shutdownGraceMs: 100,
    }),
  ).resolves.toMatchObject({ code: 1 });
  expect(err.read()).toBe("mcpwall: Upstream session timeout\n");
});

test("finishes shutdown when the client stops reading the upstream's final frame", async () => {
  const { io, err } = streams();
  let finalFrame = "";
  const stalledOutput = new Writable({
    write(chunk: Buffer) {
      finalFrame = chunk.toString("utf8");
    },
  });
  try {
    // The fixture writes one frame and exits with code 23. Keep client stdin
    // open so the shutdown grace starts at upstream exit, after startup.
    const done = runProxy(
      process.execPath,
      [fixture, "final-frame"],
      { ...io, stdout: stalledOutput },
      {
        sessionTimeoutMs: 5000,
        shutdownGraceMs: 250,
      },
    );
    await expect(done).resolves.toEqual({
      code: 23,
      signal: null,
      force: true,
    });
    expect(finalFrame).toBe('{"jsonrpc":"2.0","method":"fixture/closed"}\n');
    expect(err.read()).toBe("");
  } finally {
    stalledOutput.destroy();
  }
});

test("forwards a wrapper interrupt to the running subprocess", async () => {
  const interrupt = new AbortController();
  const { io, out } = streams(() => interrupt.abort("SIGINT"));
  await expect(
    runProxy(process.execPath, [fixture, "stubborn"], io, {
      sessionTimeoutMs: 5000,
      shutdownGraceMs: 250,
      interrupt: interrupt.signal,
    }),
  ).resolves.toMatchObject({ code: 130, signal: "SIGINT" });
  expect(out.read()).toBe('{"jsonrpc":"2.0","method":"fixture/ready"}\n');
});

test("passes arguments with spaces, quotes and shell metacharacters literally", async () => {
  const { io, out } = streams();
  // Node spawn without a shell passes the argument vector directly to the executable.
  // https://nodejs.org/api/child_process.html#child_processspawncommand-args-options
  const literals = [
    "path with spaces",
    '"quoted"',
    "a & b | c ; *",
    "%PATH%",
    "",
  ];
  await expect(
    runCli(
      [...args("arguments"), ...literals],
      { MCPWALL_SESSION_TIMEOUT_MS: "5000" },
      io,
    ),
  ).resolves.toMatchObject({ code: 0 });
  expect(JSON.parse(out.read())).toEqual({
    jsonrpc: "2.0",
    method: "fixture/args",
    params: { argv: literals },
  });
});

test("the executable propagates the upstream's OS termination status", () => {
  const cli = fileURLToPath(new URL("../dist/cli.js", import.meta.url));
  const result = spawnSync(process.execPath, [cli, ...args("signal")], {
    input: "",
    timeout: 8000,
    maxBuffer: 80 * 1024,
    env: { ...process.env, MCPWALL_SESSION_TIMEOUT_MS: "4000" },
    windowsHide: true,
  });
  expect(result.error).toBeUndefined();
  expect(result.signal).toBe(process.platform === "win32" ? null : "SIGTERM");
  expect(result.status).toBe(process.platform === "win32" ? 27 : null);
});
