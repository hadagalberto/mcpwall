import { expect, test } from "vitest";
import { compilePolicy } from "../src/policy-load.js";

const anyHost = compilePolicy(
  JSON.stringify({
    default: "deny",
    rules: [
      {
        tool: "fetch",
        action: "allow",
        arguments: {
          urls: [{ pointer: "/url", schemes: ["http"], hosts: ["*"] }],
        },
      },
    ],
  }),
);
const decide = (url: string) => anyHost.decide("fetch", { url }).action;

test("wildcard hosts exclude the RFC 8215 local-use NAT64 prefix", () => {
  // RFC 8215 reserves 64:ff9b:1::/48 for local use within a domain, and
  // the IANA IPv6 Special-Purpose Address Registry marks it not globally
  // reachable. A local translator maps it to any IPv4 network, so here
  // 64:ff9b:1::a9fe:a9fe can reach 169.254.169.254 (RFC 3927 link-local).
  for (const host of [
    "[64:ff9b:1::a9fe:a9fe]",
    "[64:ff9b:1::a00:1]",
    "[64:ff9b:1::808:808]",
    "[64:ff9b:1:ffff:ffff:ffff:ffff:ffff]",
  ])
    expect(decide(`http://${host}/`), host).toBe("deny");
  // Neighbouring prefixes stay public: 64:ff9b:2::/48 is outside the
  // reservation, and RFC 6052 §3.1 well-known prefix addresses embedding a
  // public IPv4 address (8.8.8.8) are ordinary NAT64 destinations.
  for (const host of ["[64:ff9b:2::1]", "[64:ff9b::808:808]"])
    expect(decide(`http://${host}/`), host).toBe("allow");
});

test("wildcard hosts read IPv4-compatible hosts as their IPv4 value", () => {
  // RFC 4291 §2.5.5.1 puts the IPv4 address in the low 32 bits of ::/96.
  // ::2 and ::a are 0.0.0.2 and 0.0.0.10, inside RFC 1122 §3.2.1.3
  // "this network" 0.0.0.0/8, which the IPv4 spelling already excludes.
  for (const host of ["[::2]", "[::a]", "[::0.0.255.255]", "0.0.0.10"])
    expect(decide(`http://${host}/`), host).toBe("deny");
  // 8.8.8.8 is a public address in both IPv4-compatible and mapped forms.
  for (const host of ["[::8.8.8.8]", "[::ffff:8.8.8.8]"])
    expect(decide(`http://${host}/`), host).toBe("allow");
});
