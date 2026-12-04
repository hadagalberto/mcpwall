# Stdio overhead benchmark

From a [built checkout](../README.md#install-from-git), set
`MCPWALL_BENCHMARK` to `1` in the environment and run the benchmark.

```sh
node --run bench:overhead
```

The driver sends one sequential `tools/call` at a time and checks the
response ID and the echoed string. It measures from writing the request to
parsing the reply. The three paths are a direct synthetic stdio peer, the
same peer behind `wrap`, and `wrap` with a policy that checks schema and
regex predicates, enforces a concurrency cap, and screens results. The
benchmark excludes startup, audit writes, pins, approval waits and HTTP.

Each path gets three fresh processes with 250 warmup calls and 2,000
measured calls per process. The run rotates the order of the paths, then
pools 6,000 measurements per path. Added latency is the wrapper's percentile
minus the direct path's corresponding percentile. Throughput counts two
messages per round trip over the sum of measured round-trip times.

## Measured result

Windows x64 build 26300, AMD Ryzen 9 7900X3D, Node.js 22.23.5.

| Path             | p50 (ms) | p99 (ms) | Added p50 (ms) | Added p99 (ms) | Messages/s |
| ---------------- | -------: | -------: | -------------: | -------------: | ---------: |
| Direct stdio     |    0.076 |    0.179 |          0.000 |          0.000 |     23,617 |
| Wrap             |    0.245 |    0.480 |          0.169 |          0.301 |      7,841 |
| Wrap with policy |    0.307 |    0.511 |          0.231 |          0.332 |      6,397 |

These values describe one local run with a small synthetic payload. Scheduler
load, platform, payload size, and enabled policy features can change the
measurements. The default test suite checks the opt-in gate without making
latency or throughput assertions.
