// agentmirage-core: the central Worker every site sensor reports to.
//
//   AgentMirageCore (RPC entrypoint, via service binding)
//     report(event)  -> per-IP Durable Object scores it; scored hits go to D1
//     verdict(ip)    -> current level for block mode
//   IpTracker (Durable Object, one per client IP) keeps the sliding window.
//   scheduled()      -> daily digest to Telegram (only when there is something
//                       worth reading) and D1 retention.
//   fetch()          -> /healthz, and /api/summary behind a bearer token.

import { DurableObject, WorkerEntrypoint } from "cloudflare:workers";

import { digestText } from "./core-digest.js";
import { IpState, Rules, levelFor } from "./engine.js";
import RULES from "./generated/rules.json" with { type: "json" };

const SAVE_EVERY_SECONDS = 30;
const FORGET_AFTER_SECONDS = 2 * 86400;

let cachedRules = null;
function rulesFor(env) {
  if (!cachedRules) {
    const off = (env.AGENTMIRAGE_DISABLE ?? "").split(",").map((s) => s.trim()).filter(Boolean);
    cachedRules = new Rules(RULES, off);
  }
  return cachedRules;
}

export class IpTracker extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    this.state = null;
    this.lastSave = 0;
  }

  async #load() {
    if (!this.state) this.state = IpState.fromJSON(await this.ctx.storage.get("state"));
    return this.state;
  }

  /** @param {{t:number,path:string,status:number,family:string,hits:string[],marks:string[]}} ev */
  async observe(ev, shared = false) {
    const rules = rulesFor(this.env);
    const st = await this.#load();
    const res = st.observe(rules, ev, [], shared);
    if (res.scored.length || ev.t - this.lastSave >= SAVE_EVERY_SECONDS) {
      await this.ctx.storage.put("state", st.toJSON());
      this.lastSave = ev.t;
      await this.ctx.storage.setAlarm((ev.t + FORGET_AFTER_SECONDS) * 1000);
    }
    return res;
  }

  async verdict(t) {
    const rules = rulesFor(this.env);
    const st = await this.#load();
    const points = st.pointsAt(rules, t);
    return {
      level: st.isBlocked(rules, t) ? "block" : levelFor(rules, points),
      points: Math.round(points * 100) / 100,
      category: st.categoryRank === null ? null : rules.categories[st.categoryRank],
      frameworks: st.frameworks,
    };
  }

  async alarm() {
    // No traffic from this IP for FORGET_AFTER_SECONDS: drop its window.
    await this.ctx.storage.deleteAll();
    this.state = null;
  }
}

const tracker = (env, ip) => env.TRACKER.get(env.TRACKER.idFromName(ip));

const clip = (s, n) => (typeof s === "string" ? s.slice(0, n) : null);

export class AgentMirageCore extends WorkerEntrypoint {
  /**
   * @param {{site:string, ip:string, t:number, method:string, path:string, status:number,
   *          ua:string, family:string, hits:string[], marks:string[], ray?:string,
   *          country?:string, asn?:number}} ev
   */
  async report(ev) {
    if (!ev || typeof ev.ip !== "string" || !ev.ip) return null;
    const res = await tracker(this.env, ev.ip).observe({
      t: ev.t, path: clip(ev.path, 512) ?? "/", status: ev.status | 0, family: ev.family,
      hits: Array.isArray(ev.hits) ? ev.hits.slice(0, 50) : [], marks: Array.isArray(ev.marks) ? ev.marks.slice(0, 10) : [],
      nav: ev.nav === true,
    }, rulesFor(this.env).isShared(ev.ip));
    if (res.scored.length) await this.#record(ev, res);
    return res;
  }

  async verdict(ip) {
    if (typeof ip !== "string" || !ip) return { level: "none", points: 0 };
    return tracker(this.env, ip).verdict(Date.now() / 1000);
  }

  async #record(ev, res) {
    const db = this.env.DB;
    if (!db) return;
    const ts = Math.floor(ev.t);
    await db.batch([
      db.prepare(
        `INSERT INTO events (ts, site, ip, method, path, status, ua, family, country, asn, hits, scored,
                             points, level, category, frameworks, ray)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)`,
      ).bind(
        ts, clip(ev.site, 100), ev.ip, clip(ev.method, 10), clip(ev.path, 512), ev.status | 0, clip(ev.ua, 512),
        ev.family, clip(ev.country, 4), Number.isFinite(ev.asn) ? ev.asn : null, JSON.stringify(res.hits),
        JSON.stringify(res.scored), res.points, res.level, res.category, JSON.stringify(res.frameworks),
        clip(ev.ray, 40),
      ),
      db.prepare(
        `INSERT INTO clients (ip, first_seen, last_seen, sites, points, max_level, category, frameworks,
                              last_ua, country, asn)
         VALUES (?1, ?2, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
         ON CONFLICT (ip) DO UPDATE SET
           last_seen = excluded.last_seen,
           sites = CASE WHEN instr(',' || clients.sites || ',', ',' || excluded.sites || ',') > 0
                        THEN clients.sites ELSE clients.sites || ',' || excluded.sites END,
           points = excluded.points,
           max_level = CASE WHEN ${rankSql("excluded.max_level")} > ${rankSql("clients.max_level")}
                            THEN excluded.max_level ELSE clients.max_level END,
           category = excluded.category,
           frameworks = excluded.frameworks,
           last_ua = excluded.last_ua,
           country = excluded.country,
           asn = excluded.asn`,
      ).bind(
        ev.ip, ts, clip(ev.site, 100), res.points, res.level, res.category, JSON.stringify(res.frameworks),
        clip(ev.ua, 512), clip(ev.country, 4), Number.isFinite(ev.asn) ? ev.asn : null,
      ),
    ]);
  }

  async fetch(request) {
    const url = new URL(request.url);
    if (url.pathname === "/healthz") return new Response("ok\n");
    if (url.pathname === "/api/summary") {
      const token = this.env.AGENTMIRAGE_API_TOKEN;
      const auth = request.headers.get("authorization") ?? "";
      if (!token || !timingSafeEqual(auth, `Bearer ${token}`)) return new Response("unauthorized\n", { status: 401 });
      const hours = Math.min(Math.max(parseInt(url.searchParams.get("hours") ?? "24", 10) || 24, 1), 24 * 30);
      return Response.json(await summary(this.env, hours));
    }
    return new Response("not found\n", { status: 404 });
  }

  async scheduled() {
    const env = this.env;
    if (!env.DB) return;
    const days = parseInt(env.AGENTMIRAGE_RETENTION_DAYS ?? "30", 10) || 30;
    const cutoff = Math.floor(Date.now() / 1000) - days * 86400;
    await env.DB.batch([
      env.DB.prepare("DELETE FROM events WHERE ts < ?1").bind(cutoff),
      env.DB.prepare("DELETE FROM clients WHERE last_seen < ?1").bind(cutoff),
    ]);
    const s = await summary(env, 24);
    const text = digestText(s, env.AGENTMIRAGE_MODE ?? "observe", env.AGENTMIRAGE_LANG ?? "tr");
    if (text && env.TELEGRAM_BOT_TOKEN && env.TELEGRAM_CHAT_ID) {
      await fetch(`https://api.telegram.org/bot${env.TELEGRAM_BOT_TOKEN}/sendMessage`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ chat_id: env.TELEGRAM_CHAT_ID, text, disable_web_page_preview: true }),
      });
    }
  }
}

function rankSql(col) {
  return `(CASE ${col} WHEN 'block' THEN 3 WHEN 'suspect' THEN 2 WHEN 'watch' THEN 1 ELSE 0 END)`;
}

function timingSafeEqual(a, b) {
  const enc = new TextEncoder();
  const x = enc.encode(a);
  const y = enc.encode(b);
  if (x.length !== y.length) return false;
  return crypto.subtle.timingSafeEqual(x, y);
}

export async function summary(env, hours) {
  const since = Math.floor(Date.now() / 1000) - hours * 3600;
  const levels = await env.DB.prepare(
    `SELECT max_level AS level, COUNT(*) AS n FROM clients WHERE last_seen >= ?1 GROUP BY max_level`,
  ).bind(since).all();
  const top = await env.DB.prepare(
    `SELECT ip, sites, points, max_level, category, frameworks, last_ua, country, asn, last_seen
       FROM clients WHERE last_seen >= ?1 AND max_level != 'none'
      ORDER BY ${rankSql("max_level")} DESC, points DESC LIMIT 20`,
  ).bind(since).all();
  const rules = await env.DB.prepare(
    `SELECT value AS rule, COUNT(*) AS n FROM events, json_each(events.scored)
      WHERE ts >= ?1 GROUP BY value ORDER BY n DESC LIMIT 20`,
  ).bind(since).all();
  const sites = await env.DB.prepare(
    `SELECT site, COUNT(DISTINCT ip) AS clients, COUNT(*) AS events FROM events WHERE ts >= ?1 GROUP BY site`,
  ).bind(since).all();
  const byLevel = Object.fromEntries(levels.results.map((r) => [r.level, r.n]));
  return {
    hours,
    levels: { block: byLevel.block ?? 0, suspect: byLevel.suspect ?? 0, watch: byLevel.watch ?? 0 },
    top: top.results.map((r) => ({ ...r, frameworks: JSON.parse(r.frameworks ?? "[]") })),
    rules: rules.results,
    sites: sites.results,
  };
}

export default AgentMirageCore;
