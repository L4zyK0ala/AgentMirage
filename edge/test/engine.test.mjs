import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

import { IpState, Rules, pctDecode, uaFamily } from "../src/engine.js";

const load = (name) => JSON.parse(readFileSync(new URL(`../src/generated/${name}`, import.meta.url), "utf8"));
const RULES = load("rules.json");
const DOC = load("vectors.json");

function expand(seq) {
  const out = [];
  for (const step of seq) {
    const n = step.repeat ?? 1;
    for (let i = 0; i < n; i++) {
      out.push({ ...step, t: step.t + i * (step.every ?? 0), path: step.path.replaceAll("{i}", String(i)) });
    }
  }
  return out;
}

const rules = new Rules(RULES);

for (const vec of DOC.vectors) {
  test(`vector: ${vec.name}`, () => {
    if (vec.request) {
      const r = vec.request;
      const req = {
        method: r.method ?? "GET", path: r.path ?? "/", query: r.query ?? "",
        userAgent: r.user_agent ?? "", headerNames: r.headers ?? [], body: r.body ?? "",
      };
      const { hits } = rules.match(req);
      assert.deepEqual([...hits].sort(), [...vec.expect].sort());
      if ("framework" in vec) assert.equal(rules.isFramework(req), vec.framework);
      return;
    }
    const st = new IpState();
    const shared = rules.isShared(vec.ip ?? "");
    const scored = new Set();
    let res = { level: "none" };
    for (const step of expand(vec.sequence)) {
      const ua = DOC.ua_samples[step.ua] ?? step.ua;
      const req = { path: step.path, query: step.query ?? "", userAgent: ua, headerNames: step.headers ?? [] };
      const { hits, marks } = rules.match(req);
      res = st.observe(rules, { t: step.t, path: step.path, status: step.status, family: uaFamily(ua), hits, marks,
        nav: rules.isFramework(req) }, step.extra ?? [], shared);
      res.scored.forEach((s) => scored.add(s));
    }
    for (const id of vec.fired ?? []) assert.ok(scored.has(id), `never scored ${id}; scored ${[...scored]}`);
    for (const id of vec.not_fired ?? []) assert.ok(!scored.has(id), `must not score ${id}`);
    if (vec.level) assert.equal(res.level, vec.level);
    if ("blocked" in vec) assert.equal(st.isBlocked(rules, st.lastT), vec.blocked);
    if ("refuse_alone" in vec) assert.equal(rules.refuseAlone(res.hits), vec.refuse_alone);
  });
}

test("pctDecode matches the Python engine", () => {
  assert.equal(pctDecode("%252e%252e%252f"), "../");
  assert.equal(pctDecode("%zz%41"), "%zzA");
  assert.equal(pctDecode("%C3%BC"), "ü");
});

test("uaFamily", () => {
  assert.equal(uaFamily(""), "empty");
  assert.equal(uaFamily("norma/0.4"), "other");
  assert.equal(uaFamily("aws-cli/2.17 Python/3.11 botocore/2"), "aws");
});

test("IpState survives a JSON round trip", () => {
  const st = new IpState();
  st.observe(rules, { t: 0, path: "/.env", status: 404, family: "browser", hits: ["probe.secrets_files"], marks: [] });
  const back = IpState.fromJSON(JSON.parse(JSON.stringify(st)));
  const res = back.observe(rules, { t: 1, path: "/.env", status: 404, family: "browser", hits: ["probe.secrets_files"], marks: [] });
  assert.deepEqual(res.scored, []); // still deduped after restore
  assert.ok(res.points > 19);
});

test("block sticks while points decay", () => {
  const st = new IpState();
  st.observe(rules, { t: 0, path: "/", status: 200, family: "scanner", hits: ["hexstrike.http_ua"], marks: [] });
  assert.ok(st.isBlocked(rules, 1));
  assert.ok(st.isBlocked(rules, 86399));
  assert.ok(!st.isBlocked(rules, 86401));
  const back = IpState.fromJSON(JSON.parse(JSON.stringify(st)));
  assert.ok(back.isBlocked(rules, 100));
});

test("disabled rules do not match", () => {
  const r = new Rules(RULES, ["probe.secrets_files"]);
  assert.deepEqual(r.match({ path: "/.env" }).hits, []);
});
