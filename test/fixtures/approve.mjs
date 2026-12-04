import process from "node:process";

const [mode, literal] = process.argv.slice(2);
if (mode === "timeout") {
  setInterval(() => {}, 1000);
} else if (mode === "stdout-overflow" || mode === "stderr-overflow") {
  const stream = mode === "stdout-overflow" ? process.stdout : process.stderr;
  stream.write("x".repeat(32 * 1024));
} else {
  let input = "";
  for await (const chunk of process.stdin) {
    input += chunk;
    if (input.length > 256 * 1024) process.exit(3);
  }
  const request = JSON.parse(input);
  const valid =
    mode === "negative-zero"
      ? request.name === "echo" && Object.is(request.arguments.text, -0)
      : request.name === "echo" &&
        request.arguments.text === "synthetic" &&
        literal === "literal & argument";
  if (!valid || mode === "deny") process.exitCode = 7;
  else if (mode === "session" || mode === "always")
    process.stdout.write(JSON.stringify({ scope: mode }));
}
