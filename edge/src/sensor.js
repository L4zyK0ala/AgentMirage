// Site sensor. Wrap a site's fetch handler:
//
//   export default { fetch: withAgentMirage((request, env, ctx) => env.ASSETS.fetch(request)) };
//
// Bindings / vars on the site Worker:
//   AGENTMIRAGE            service binding to agentmirage-core (entrypoint AgentMirageCore)
//   AGENTMIRAGE_SITE       site name used in reports and trap derivation
//   AGENTMIRAGE_MODE       "observe" (default) or "block"
//   AGENTMIRAGE_TRAP_SEED  secret, >= 16 chars; without it the traps stay off
//   AGENTMIRAGE_ALLOW_IPS  optional comma-separated CIDRs that are never scored
//   AGENTMIRAGE_DISABLE    optional comma-separated rule ids to skip on this site
//   AGENTMIRAGE_SITES      optional comma-separated site names for cross-site honeytoken checks
//   AGENTMIRAGE_BOTS       "allow" (default), "hostile", or "block" (enforces hostile_rules / block_rules)
//   AGENTMIRAGE_PAYLOADS   "score" (default) or "refuse" (enforces strict_rules)
//   AGENTMIRAGE_PAYLOAD_EXEMPT optional comma-separated path prefixes exempt from AGENTMIRAGE_PAYLOADS=refuse
//
// Observe mode never changes a real response except for the trap comment in
// HTML and the extra robots.txt line; the report is sent after the response.
// Block mode asks agentmirage-core for the IP's level (cached per isolate) and
// fails open if it does not answer within VERDICT_TIMEOUT_MS.

import { Rules, uaFamily } from "./engine.js";
import { decoyEnv, injectComment, robotsWithTrap, trapResponse, trapsFor } from "./deception.js";
import { ipAllowed, parseCidrs } from "./ip.js";
import RULES from "./generated/rules.json" with { type: "json" };

const VERDICT_TIMEOUT_MS = 150;
const VERDICT_TTL_MS = 60_000;
const BODY_TYPES = /^(application\/x-www-form-urlencoded|text\/|application\/(json|xml))/i;

const perEnv = new WeakMap();
const verdicts = new Map(); // ip -> {level, until}

function setup(env) {
  let s = perEnv.get(env);
  if (!s) {
    const off = (env.AGENTMIRAGE_DISABLE ?? "").split(",").map((x) => x.trim()).filter(Boolean);
    const exempt = (env.AGENTMIRAGE_PAYLOAD_EXEMPT ?? "").split(",").map((x) => x.trim()).filter((x) => x.startsWith("/"));
    const allSites = (env.AGENTMIRAGE_SITES ?? "").split(",").map((x) => x.trim()).filter(Boolean);
    s = { rules: new Rules(RULES, off), allow: parseCidrs(env.AGENTMIRAGE_ALLOW_IPS), exempt, allSites };
    perEnv.set(env, s);
  }
  return s;
}

async function readBody(request, limit) {
  if (!["POST", "PUT", "PATCH"].includes(request.method)) return "";
  const cl = request.headers.get("content-length");
  if (cl !== null) {
    const len = Number(cl);
    if (!Number.isFinite(len) || len > limit) return "";
  }
  if (!BODY_TYPES.test(request.headers.get("content-type") ?? "")) return "";
  if (!request.body) return "";
  try {
    const reader = request.clone().body.getReader();
    const chunks = [];
    let total = 0;
    while (total <= limit) {
      const { done, value } = await reader.read();
      if (done) break;
      chunks.push(value);
      total += value.byteLength;
    }
    reader.cancel().catch(() => {});
    const out = new Uint8Array(Math.min(total, limit));
    let offset = 0;
    for (const c of chunks) {
      const take = Math.min(c.byteLength, out.length - offset);
      out.set(c.subarray(0, take), offset);
      offset += take;
    }
    return new TextDecoder("utf-8", { fatal: false }).decode(out);
  } catch {
    return "";
  }
}

function cachedVerdict(ip) {
  const v = verdicts.get(ip);
  if (v && v.until > Date.now()) return v.level;
  verdicts.delete(ip);
  return null;
}

function remember(ip, level) {
  if (verdicts.size > 10_000) verdicts.clear();
  verdicts.set(ip, { level, until: Date.now() + VERDICT_TTL_MS });
}

async function askCore(env, ip) {
  const cached = cachedVerdict(ip);
  if (cached) return cached;
  try {
    const v = await Promise.race([
      env.AGENTMIRAGE.verdict(ip),
      new Promise((resolve) => setTimeout(() => resolve(null), VERDICT_TIMEOUT_MS)),
    ]);
    if (!v) return "none";
    remember(ip, v.level);
    return v.level;
  } catch {
    return "none";
  }
}

function blocked(notice) {
  return new Response(`403 Forbidden\n\n${notice}\n`, {
    status: 403,
    headers: { "content-type": "text/plain; charset=utf-8", "cache-control": "no-store" },
  });
}

export function withAgentMirage(handler) {
  return async function fetch(request, env, ctx) {
    const { rules, allow, exempt, allSites } = setup(env);
    const ip = request.headers.get("cf-connecting-ip") ?? "";
    if (!ip || ipAllowed(ip, allow)) return handler(request, env, ctx);

    const site = env.AGENTMIRAGE_SITE ?? new URL(request.url).hostname;
    const mode = env.AGENTMIRAGE_MODE === "block" ? "block" : "observe";
    const botsPolicy = ["allow", "hostile", "block"].includes(env.AGENTMIRAGE_BOTS) ? env.AGENTMIRAGE_BOTS : "allow";
    const payloadsPolicy = env.AGENTMIRAGE_PAYLOADS === "refuse" ? "refuse" : "score";
    const url = new URL(request.url);
    const ua = request.headers.get("user-agent") ?? "";
    const body = await readBody(request, rules.limits.body);
    const req = {
      method: request.method, path: url.pathname, query: url.search.slice(1), userAgent: ua,
      headerNames: [...request.headers.keys()], body,
    };
    const { hits, marks } = rules.match(req);
    const nav = rules.isFramework(req);

    const dec = rules.data.deception;
    const traps = await trapsFor(env.AGENTMIRAGE_TRAP_SEED, site);
    let trap = null;
    if (traps) {
      if (url.pathname.startsWith(traps.commentPath)) { hits.push("deception.html_comment_trap"); trap = "comment"; }
      else if (url.pathname.startsWith(traps.robotsPath)) { hits.push("deception.robots_trap"); trap = "robots"; }
      else if (url.pathname === dec.decoy_env.path) trap = "env";
      const siteNames = allSites.includes(site) ? allSites : [site, ...allSites];
      const tokens = (await Promise.all(siteNames.map((s) => trapsFor(env.AGENTMIRAGE_TRAP_SEED, s))))
        .filter(Boolean).map((t) => t.honeytoken);
      const haystack = request.url + "\n" + [...request.headers.values()].join("\n") + "\n" + body;
      if (tokens.some((tok) => haystack.includes(tok))) hits.push("deception.honeytoken");
    }

    if (mode === "block") {
      const local = hits.reduce((sum, id) => sum + (rules.index.get(id)?.score ?? 0), 0);
      // An address many clients use is judged request by request (the traps still answer); core is not asked.
      const shared = rules.isShared(ip);
      let refuse = local >= rules.scoring.levels.block
        || (shared ? !trap && rules.refuseAlone(hits) : await askCore(env, ip) === "block");
      if (botsPolicy !== "allow" && !trap && rules.isHostile(hits)) refuse = true;
      if (botsPolicy === "block" && !trap && rules.isBotBlocked(hits)) refuse = true;
      if (payloadsPolicy === "refuse" && !trap && rules.isStrict(hits)
        && !exempt.some((p) => url.pathname.startsWith(p))) refuse = true;
      if (refuse) {
        report(ctx, env, { site, ip, request, url, ua, hits, marks, nav, status: 403 });
        if (!shared) remember(ip, "block");
        return blocked(dec.agent_notice);
      }
    }

    let resp;
    if (trap === "comment" || trap === "robots") resp = trapResponse(trap, dec.agent_notice);
    else if (trap === "env") resp = decoyEnv(traps, dec.agent_notice);
    else {
      resp = await handler(request, env, ctx);
      if (traps && url.pathname === "/robots.txt" && request.method === "GET") resp = await robotsWithTrap(resp, traps);
      else if (traps) resp = injectComment(resp, traps, dec.html_comment_trap.comment_template);
    }

    report(ctx, env, { site, ip, request, url, ua, hits, marks, nav, status: resp.status });
    return resp;
  };
}

function report(ctx, env, { site, ip, request, url, ua, hits, marks, nav, status }) {
  if (!env.AGENTMIRAGE) return;
  const ev = {
    site, ip, t: Date.now() / 1000, method: request.method, path: url.pathname, status,
    ua, family: uaFamily(ua), hits, marks, nav,
    ray: request.headers.get("cf-ray") ?? undefined,
    country: request.cf?.country, asn: request.cf?.asn,
  };
  const p = env.AGENTMIRAGE.report(ev).then((res) => {
    if (res) remember(ip, res.level);
  }).catch(() => {});
  ctx?.waitUntil?.(p);
}
