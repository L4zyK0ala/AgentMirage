import { test } from "node:test";
import assert from "node:assert/strict";

import { ipAllowed, parseCidrs } from "../src/ip.js";
import { digestText } from "../src/core-digest.js";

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
