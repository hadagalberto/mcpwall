import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { arch, cpus, platform, release } from "node:os";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("../../", import.meta.url));
const peer = fileURLToPath(new URL("echo-peer.mjs", import.meta.url));
const paths = {
  direct: [peer],
  wrap: ["dist/cli.js", "wrap", "--", process.execPath, peer],
  policy: [
    "dist/cli.js",
    "wrap",
    "--policy",
    "test/bench/policy.yaml",
    "--",
    process.execPath,
    peer,
  ],
};
const warmup = 250;
const calls = 2_000;
const outputLimit = 64 * 1024;

async function measure(args) {
  const child = spawn(process.execPath, args, {
    cwd: root,
    stdio: ["pipe", "pipe", "pipe"],
    windowsHide: true,
    timeout: 25_000,
    killSignal: "SIGKILL",
    env: {
      ...process.env,
      MCPWALL_MAX_FRAME_BYTES: String(outputLimit),
      MCPWALL_SESSION_TIMEOUT_MS: "23000",
    },
  });
  const closed = new Promise((resolve) => {
    child.once("close", (code, signal) => resolve({ code, signal }));
  });
  let problem;
  child.on("error", (error) => {
    problem = error;
  });
  child.stdin.on("error", (error) => {
    problem = error;
  });
  let diagnostics = Buffer.alloc(0);
  child.stderr.on("data", (chunk) => {
    diagnostics = Buffer.concat([
      diagnostics,
      chunk.subarray(0, 4096 - diagnostics.length),
    ]);
  });
  const stdout = child.stdout[Symbol.asyncIterator]();
  let output = Buffer.alloc(0);
  async function reply() {
    let newline = output.indexOf(0x0a);
    while (newline < 0) {
      const { done, value } = await stdout.next();
      if (done)
        throw problem ?? new Error("Peer closed before returning a reply");
      if (output.length + value.length > outputLimit)
        throw new Error("Unexpected benchmark output size");
      output = Buffer.concat([output, value]);
      newline = output.indexOf(0x0a);
    }
    const line = output.toString("utf8", 0, newline);
    output = output.subarray(newline + 1);
    return JSON.parse(line);
  }
  const times = [];
  try {
    for (let id = 0; id < calls + warmup; id++) {
      const request = JSON.stringify({
        jsonrpc: "2.0",
        method: "tools/call",
        id,
        params: { name: "echo", arguments: { text: "sample-42" } },
      });
      const start = performance.now();
      await new Promise((resolve, reject) =>
        child.stdin.write(request + "\n", (error) =>
          error ? reject(error) : resolve(),
        ),
      );
      const response = await reply();
      if (id >= warmup) times.push(performance.now() - start);
      // A successful echo must preserve the request ID and the literal text.
      assert.deepEqual(response, {
        jsonrpc: "2.0",
        id,
        result: { content: [{ type: "text", text: "sample-42" }] },
      });
    }
    child.stdin.end();
    const { code, signal } = await closed;
    if (code !== 0) throw new Error(`Peer exited with ${signal ?? code}`);
    if (diagnostics.length) throw new Error("Unexpected benchmark diagnostics");
    return times;
  } catch (error) {
    throw new Error(`${error.message}\n${diagnostics.toString("utf8")}`, {
      cause: error,
    });
  } finally {
    if (child.exitCode === null && child.signalCode === null)
      child.kill("SIGKILL");
    await closed;
  }
}

function summarize(times) {
  times.sort((left, right) => left - right);
  return {
    p50Ms: times[Math.ceil(times.length * 0.5) - 1],
    p99Ms: times[Math.ceil(times.length * 0.99) - 1],
    messagesPerSecond:
      (2 * times.length * 1000) / times.reduce((sum, time) => sum + time),
  };
}

if (process.env.MCPWALL_BENCHMARK !== "1") {
  console.log("Set MCPWALL_BENCHMARK=1 to run the stdio benchmark.");
} else {
  const names = Object.keys(paths);
  const times = Object.fromEntries(names.map((name) => [name, []]));
  for (let round = 0; round < names.length; round++) {
    for (let offset = 0; offset < names.length; offset++) {
      const name = names[(offset + round) % names.length];
      times[name].push(...(await measure(paths[name])));
    }
  }
  const direct = summarize(times.direct);
  const rows = names.map((name) => {
    const result = summarize(times[name]);
    return {
      path: name,
      p50Ms: result.p50Ms.toFixed(3),
      p99Ms: result.p99Ms.toFixed(3),
      addedP50Ms: (result.p50Ms - direct.p50Ms).toFixed(3),
      addedP99Ms: (result.p99Ms - direct.p99Ms).toFixed(3),
      messagesPerSecond: Math.round(result.messagesPerSecond),
    };
  });
  console.log(
    `${platform()} ${release()} ${arch()} | ${cpus()[0].model} | Node ${process.version}`,
  );
  console.log(
    `${times.direct.length} measured calls per path, ${warmup} warmup calls per process.`,
  );
  console.table(rows);
}
