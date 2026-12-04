#!/usr/bin/env node
import process from "node:process";
import { runCli } from "./cli-main.js";

const interrupt = new AbortController();
const onInt = () => interrupt.abort("SIGINT");
const onTerm = () => interrupt.abort("SIGTERM");
process.once("SIGINT", onInt);
process.once("SIGTERM", onTerm);

const result = await runCli(
  process.argv.slice(2),
  process.env,
  process,
  interrupt.signal,
);
process.off("SIGINT", onInt);
process.off("SIGTERM", onTerm);
process.exitCode = result.code;
if (result.signal && process.platform !== "win32")
  process.kill(process.pid, result.signal);
if (result.force) process.exit(result.code);
