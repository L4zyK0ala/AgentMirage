import { test } from "node:test";
import assert from "node:assert/strict";

import { ipAllowed, parseCidrs } from "../src/ip.js";
import { digestText } from "../src/core-digest.js";
import { withAgentMirage } from "../src/sensor.js";
import { trapsFor } from "../src/deception.js";

test("CIDR allowlist, v4 and v6", () => {
  const c = parseCidrs("192.168.1.0/24, 10.8.0.2, 2001:db8::/32, junk, 1.2.3.4/99");
  assert.equal(c.length, 3);
  assert.ok(ipAllowed("192.168.1.91", c));
  assert.ok(!ipAllowed("192.168.2.1", c));
  assert.ok(ipAllowed("10.8.0.2", c));
  assert.ok(!ipAllowed("10.8.0.3", c));
  assert.ok(ipAllowed("2001:db8:1::5", c));
  assert.ok(!ipAllowed("2001:db9::1", c));
  assert.ok(!ipAllowed("::ffff:192.168.1.5", c)); // mapped v6 is not v4 here
  assert.ok(!ipAllowed("not-an-ip", c));
  assert.ok(!ipAllowed("1.2.3.4", parseCidrs("")));
});

const quiet = { hours: 24, levels: { block: 0, suspect: 0, watch: 7 }, top: [], rules: [], sites: [] };

test("digest stays silent when nothing reached suspect", () => {
  assert.equal(digestText(quiet, "observe"), null);
});

test("digest names frameworks and says nothing was blocked in observe mode", () => {
  const s = {
    ...quiet,
    levels: { block: 1, suspect: 1, watch: 0 },
    top: [
      { ip: "203.0.113.20", sites: "shop.example", points: 100, max_level: "block", category: "ai_framework", frameworks: ["hexstrike"] },
      { ip: "203.0.113.40", sites: "blog.example", points: 70, max_level: "suspect", category: "attacker", frameworks: [] },
    ],
  };
  const text = digestText(s, "observe");
  assert.match(text, /izleme modu/);
  assert.match(text, /hexstrike — 203\.0\.113\.20 \(shop\.example\)/);
  assert.match(text, /203\.0\.113\.40 suspect\/attacker 70p/);
  assert.doesNotMatch(digestText(s, "block"), /izleme modu/);
});

test("edge sensor: chunked body inspection, cross-site honeytoken, and strict payload policy", async () => {
  const seed = "test-seed-0123456789abcdef";
  const blogTraps = await trapsFor(seed, "blog");
  const core = { verdict: async () => ({ level: "none", points: 0 }), report: async () => ({ level: "none" }) };
  const env = {
    AGENTMIRAGE: core,
    AGENTMIRAGE_SITE: "api",
    AGENTMIRAGE_SITES: "blog,api",
    AGENTMIRAGE_MODE: "block",
    AGENTMIRAGE_TRAP_SEED: seed,
    AGENTMIRAGE_PAYLOADS: "refuse",
    AGENTMIRAGE_PAYLOAD_EXEMPT: "/api/url",
  };
  const handler = withAgentMirage(async () => new Response("ok", { status: 200 }));

  // 1. Chunked POST (no Content-Length) with prototype pollution payload is refused under AGENTMIRAGE_PAYLOADS=refuse.
  const stream = new ReadableStream({
    start(c) {
      c.enqueue(new TextEncoder().encode('{"__proto__": {"admin": true}}'));
      c.close();
    },
  });
  const req1 = new Request("https://api.example/api/x", {
    method: "POST",
    body: stream,
    duplex: "half",
    headers: { "cf-connecting-ip": "198.51.100.200", "content-type": "application/json", "user-agent": "Mozilla/5.0 Chrome/142.0.0.0" },
  });
  const res1 = await handler(req1, env, {});
  assert.equal(res1.status, 403);

  // 2. Exempt path passes.
  const req2 = new Request("https://api.example/api/url?q=1%27%20OR%201=1--", {
    headers: { "cf-connecting-ip": "198.51.100.201", "user-agent": "Mozilla/5.0 Chrome/142.0.0.0" },
  });
  assert.equal((await handler(req2, env, {})).status, 200);

  // 3. Cross-site honeytoken from "blog" sent to "api" triggers deception.honeytoken (100p -> 403).
  const req3 = new Request("https://api.example/api/data", {
    headers: {
      "cf-connecting-ip": "198.51.100.202",
      "user-agent": "Mozilla/5.0 Chrome/142.0.0.0",
      authorization: `Bearer ${blogTraps.honeytoken}`,
    },
  });
  assert.equal((await handler(req3, env, {})).status, 403);
});
