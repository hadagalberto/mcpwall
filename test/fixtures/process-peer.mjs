import process from "node:process";
import { createInterface } from "node:readline";

function finishWithFrame() {
  process.stdout.write('{"jsonrpc":"2.0","method":"fixture/closed"}\n');
  process.exitCode = 23;
}

switch (process.argv[2]) {
  case "end-subscription":
    createInterface({ input: process.stdin }).on("line", (line) => {
      const { id } = JSON.parse(line);
      const send = (method, params) => {
        process.stdout.write(
          JSON.stringify({ jsonrpc: "2.0", method, params }) + "\n",
        );
      };
      send("notifications/subscriptions/acknowledged", {
        _meta: { "io.modelcontextprotocol/subscriptionId": id },
        notifications: { toolsListChanged: true },
      });
      send("notifications/cancelled", { requestId: id });
    });
    break;
  case "arguments":
    process.stdout.write(
      JSON.stringify({
        jsonrpc: "2.0",
        method: "fixture/args",
        params: { argv: process.argv.slice(3) },
      }) + "\n",
    );
    break;
  case "signal":
    if (process.platform === "win32") process.exitCode = 27;
    else process.kill(process.pid, "SIGTERM");
    break;
  case "eof":
    process.stdin.resume();
    process.stdin.on("end", finishWithFrame);
    break;
  case "final-frame":
    finishWithFrame();
    break;
  case "stderr":
    process.stderr.write(Buffer.alloc(256 * 1024, 0x61));
    process.stdout.write('{"jsonrpc":"2.0","method":"fixture/ok"}\n');
    break;
  case "malformed":
    process.stdout.write("untrusted fixture diagnostic\n");
    process.stdin.resume();
    break;
  case "check-input":
    process.stdin.once("data", () =>
      process.stderr.write("received client bytes\n"),
    );
    break;
  case "oversized":
    process.stdout.write("x".repeat(1025));
    process.stdin.resume();
    break;
  case "stubborn":
    process.on("SIGTERM", () => {});
    process.stdout.write('{"jsonrpc":"2.0","method":"fixture/ready"}\n');
    setInterval(() => {}, 1000);
    break;
  default:
    process.exitCode = 99;
}
