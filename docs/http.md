# Streamable HTTP

`mcpwall serve` listens on `127.0.0.1:8787` by default and prints its `/mcp`
URL on stdout. Set `--host` or `--port` to select the address, or use
`--port 0` to let the operating system choose a port. `--upstream` takes an
executable or a complete HTTP(S) endpoint URL. Put literal executable
arguments after `--`. Each legacy session launches its own stdio upstream
process when configured with an executable. URL upstreams may respond with
JSON or SSE. The policy, pin, approval and audit options are the same as
for `wrap`.

## Sessions and streams

In MCP 2025-11-25, send the returned `Mcp-Session-Id` and the negotiated
`MCP-Protocol-Version` on subsequent requests. A standalone GET delivers
unsolicited upstream messages. A GET with `Last-Event-ID` can reattach to a
disconnected POST or GET stream within the same session. An invalid,
expired or foreign cursor gets HTTP 404. DELETE closes the session.
mcpwall resumes interrupted upstream SSE with an upstream cursor when
available. Upstream cursors support up to 1024 UTF-8 bytes, with no control
characters or surrounding spaces. The wall uses the latest cursor even if
it arrived on an event type whose data was ignored.
Resumption sends a GET without repeating the original POST. See the
[2025-11-25 transport specification](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports).

MCP 2026-07-28 uses POST and request-scoped SSE, including for
`subscriptions/listen`. Include the version and required request metadata
headers. Closing the response cancels the request. The wall forwards a server
cancellation for the subscription on that stream and ends the response.
mcpwall retains local policy, discovery and approval state for requests from the same connection
identity. It forwards custom `Mcp-Param-*` headers to the configured modern
HTTP upstream, which validates their schema and values. The policy engine
evaluates the JSON-RPC body. See the
[2026-07-28 transport specification](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http).

| Setting                      | Default       | Applies to                                                                      |
| ---------------------------- | ------------- | ------------------------------------------------------------------------------- |
| `MCPWALL_MAX_FRAME_BYTES`    | 16 MiB        | Each incoming POST body, upstream JSON body, decoded SSE message or stdio frame |
| `MCPWALL_HTTP_TIMEOUT_MS`    | 30,000 ms     | Incoming HTTP bodies, upstream HTTP headers and ordinary RPC requests           |
| `MCPWALL_SESSION_TIMEOUT_MS` | 86,400,000 ms | Lifetime of a legacy session or modern local policy context                     |

Each session admits up to 16 pending requests and retains up to 32 legacy
streams, with 64 events and 128 KiB of replay data per stream. Replay is
kept in memory and a message larger than the replay budget can be delivered
live only. Long-lived listeners and subscriptions can stay idle until the
session deadline. A slow downstream writer can lose its live stream when
it stops draining. Legacy clients can reconnect within the replay window.

## Local trust model and limitations

- The HTTP listener accepts the configured authority and its exact HTTP
  origin. Loopback listeners also accept the registered loopback aliases.
  Present foreign origins, including `null`, are rejected. Requests without
  an Origin can come from any process that can reach the listener.
- A legacy session ID is random and bound to the socket peer address, the
  Origin and the presented Authorization header. The listener does not
  authenticate that header. A caller that obtains the ID and can present
  the same connection attributes can use the session. Deployments that
  expose the listener to untrusted clients need authentication and TLS in
  front of it. Anonymous clients with the same connection identity share
  the modern policy context.
- HTTP upstream URLs are administrator configuration. The upstream client
  does not follow redirects or forward downstream Authorization or cookies.
  OAuth and the older HTTP+SSE transport are outside this implementation.
- A disconnected legacy request can continue until cancellation, its
  deadline or session expiry. Request cancellation and session close
  cannot undo upstream side effects. A stdio server has one output channel,
  so legacy reverse requests without a wire association arrive on standalone
  GET, and simultaneous stdio calls sharing a progress token may lose those
  progress notifications.
