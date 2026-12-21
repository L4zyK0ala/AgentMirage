// Port of agentmirage/engine.py. Both engines run agentmirage/rules/test_vectors.yaml; keep them
// in step (change one, change the other, run `make test`).

import { ipAllowed, parseCidrs } from "./ip.js";

export const ASSET_RE = /\.(css|js|mjs|png|jpe?g|gif|svg|webp|avif|ico|woff2?|ttf|otf|eot|mp4|webm|mp3|pdf)$/i;

const UA_FAMILY_RULES = [
  ["scanner", /sqlmap|nikto|nmap|gobuster|fuzz faster|nuclei|masscan|zgrab|wpscan|feroxbuster|wfuzz|hexstrike|cyberstrike|\bdirb\b|skipfish|w3af|arachni|wapiti|commix|xsstrike|dalfox|joomscan|droopescan|nessus/i],
  ["headless", /headlesschrome|phantomjs|puppeteer|playwright/i],
  ["aws", /aws-sdk|boto3|botocore|aws-cli/i],
  ["curl", /^curl\//i],
  ["wget", /^wget\//i],
  ["python", /python-requests|python-urllib|python-httpx|aiohttp|^python\//i],
  ["go", /go-http-client|^go-resty/i],
  ["node", /node-fetch|axios\/|undici|^node\/|^node\.js/i],
  ["java", /^java\/|apache-httpclient|okhttp/i],
  ["ruby", /^ruby|faraday/i],
  ["php", /guzzlehttp|^php/i],
  ["bot", /bot\b|crawler|spider|slurp|bingpreview|facebookexternalhit/i],
  ["browser", /^mozilla\/5\.0 .*(chrome|firefox|safari|edg)\//i],
];

export function uaFamily(ua) {
  if (!ua || !ua.trim()) return "empty";
  for (const [fam, rx] of UA_FAMILY_RULES) if (rx.test(ua)) return fam;
  return "other";
}

const PCT_RE = /(?:%[0-9a-fA-F]{2})+/g;
const PCT_TEST = /%[0-9a-fA-F]{2}/;
const utf8 = new TextDecoder("utf-8", { fatal: false });

function pctDecodeOnce(s) {
  return s.replace(PCT_RE, (m) => {
    const bytes = new Uint8Array(m.length / 3);
    for (let i = 0; i < bytes.length; i++) bytes[i] = parseInt(m.slice(i * 3 + 1, i * 3 + 3), 16);
    return utf8.decode(bytes);
  });
}

/** Decode percent-escapes, twice at most (catches double encoding). */
export function pctDecode(s) {
  const once = pctDecodeOnce(s);
  return PCT_TEST.test(once) ? pctDecodeOnce(once) : once;
}

/**
 * @typedef {{method?: string, path?: string, query?: string, userAgent?: string,
 *            headerNames?: string[], body?: string}} Req
 */

export function features(req, limits) {
  const path = (req.path ?? "/").slice(0, limits.path);
  const query = (req.query ?? "").slice(0, limits.query);
  let params = pctDecode(path) + "?" + pctDecode(query.replaceAll("+", " "));
  if (req.body) params += "\n" + pctDecode(req.body.slice(0, limits.body).replaceAll("+", " "));
  return {
    user_agent: (req.userAgent ?? "").slice(0, limits.user_agent),
    path,
    query,
    params,
    header_names: (req.headerNames ?? []).map((h) => h.toLowerCase()).sort().join("\n"),
  };
}

export class Rules {
  constructor(data, disabled = []) {
    const off = new Set(disabled);
    this.data = data;
    this.limits = data.limits;
    this.scoring = data.scoring;
    this.hostile = new Set(data.hostile_rules ?? []);
    this.blockOnly = new Set(data.block_rules ?? []);
    this.strict = new Set(data.strict_rules ?? []);
    this.shared = data.shared_addresses;
    this.sharedNets = parseCidrs(this.shared.networks.map((n) => n.cidr).join(","));
    this.categories = data.categories;
    this.signatures = [];
    for (const sig of data.signatures) {
      if (off.has(sig.id)) continue;
      const matcher = sig.op === "regex"
        ? new RegExp(sig.value, sig.ci ? "i" : "")
        : (sig.ci ? sig.value.toLowerCase() : sig.value);
      this.signatures.push([sig, matcher]);
    }
    this.behaviors = data.behaviors.filter((b) => !off.has(b.id));
    const ft = data.framework_traffic ?? {};
    this.fwHeaders = new Set(ft.header_names ?? []);
    this.fwParams = new Set(ft.query_params ?? []);
    this.fwPrefixes = ft.path_prefixes ?? [];
    this.maxWindow = Math.max(60, ...this.behaviors.map((b) => b.params.window_seconds));
    this.index = new Map();
    for (const r of data.signatures) this.index.set(r.id, r);
    for (const b of this.behaviors) this.index.set(b.id, b);
    for (const name of ["html_comment_trap", "robots_trap", "honeytoken"]) {
      this.index.set(`deception.${name}`, { ...data.deception[name], id: `deception.${name}` });
    }
  }

  /** Many unrelated clients send from this address. */
  isShared(ip) {
    return ipAllowed(ip, this.sharedNets);
  }

  /** Block mode verdict for one request from a shared address, from its own hits only. */
  refuseAlone(hits) {
    const ids = [...new Set(hits)];
    return ids.some((id) => this.shared.refuse_rules.includes(id))
      || ids.reduce((sum, id) => sum + (this.index.get(id)?.score ?? 0), 0) >= this.shared.refuse_at;
  }

  isHostile(hits) {
    return hits.some((h) => this.hostile.has(h));
  }

  isBotBlocked(hits) {
    return hits.some((h) => this.blockOnly.has(h));
  }

  isStrict(hits) {
    return hits.some((h) => this.strict.has(h));
  }

  /** A request the browser or the site's framework made on its own (prefetch, data fetch). */
  isFramework(req) {
    const path = req.path ?? "/";
    if (this.fwPrefixes.some((p) => path.startsWith(p))) return true;
    if ((req.headerNames ?? []).some((h) => this.fwHeaders.has(h.toLowerCase()))) return true;
    if (this.fwParams.size && req.query) {
      for (const part of req.query.split("&")) if (this.fwParams.has(part.split("=", 1)[0])) return true;
    }
    return false;
  }

  /** @param {Req} req @returns {{hits: string[], marks: string[]}} */
  match(req) {
    const f = features(req, this.limits);
    const hits = [];
    const marks = [];
    const family = uaFamily(req.userAgent ?? "");
    let names = null;
    for (const [sig, m] of this.signatures) {
      if (sig.ua_families && sig.ua_families.length && !sig.ua_families.includes(family)) continue;
      let text = f[sig.field];
      let ok;
      if (sig.op === "missing_header") {
        // Only when the header names are known (a log line or a bare test request has none).
        if (names === null) names = new Set(f.header_names.split("\n").filter((h) => h));
        ok = names.size > 0 && !names.has(m);
      } else if (sig.op === "regex") {
        ok = m.test(text);
      } else {
        if (sig.ci) text = text.toLowerCase();
        ok = (sig.op === "contains" && text.includes(m))
          || (sig.op === "equals" && text === m)
          || (sig.op === "prefix" && text.startsWith(m));
      }
      if (ok) {
        hits.push(sig.id);
        for (const mark of sig.marks ?? []) if (!marks.includes(mark)) marks.push(mark);
      }
    }
    return { hits, marks };
  }
}

const famMatch = (want, fam) => (want === "headless_or_browser" ? fam === "headless" || fam === "browser" : fam === want);

/** Does behaviour rule `b` fire on the window ending at events[events.length-1]? */
export function evalBehavior(b, events) {
  const p = b.params;
  const cur = events[events.length - 1];
  let w = events.filter((e) => e.t >= cur.t - p.window_seconds);
  if (p.ignore_framework_traffic) w = w.filter((e) => !(e.nav && e.status < 400));

  switch (b.kind) {
    case "ua_family_mix":
      return w.length >= p.min_requests && new Set(w.map((e) => e.family)).size >= p.min_families;

    case "status_ratio": {
      if (w.length < p.min_requests) return false;
      const bad = w.filter((e) => p.statuses.includes(e.status)).length;
      return bad / w.length >= p.min_ratio;
    }

    case "distinct_paths":
      return new Set(w.map((e) => e.path)).size >= p.min_distinct;

    case "mark_then_distinct_paths": {
      const i = w.findIndex((e) => e.marks.includes(p.mark));
      if (i < 0) return false;
      return new Set(w.slice(i + 1).map((e) => e.path)).size >= p.min_distinct_after;
    }

    case "errors_then_ok": {
      if (!(cur.status >= 200 && cur.status < 300)) return false;
      const errs = w.slice(0, -1).filter((e) => e.path === cur.path && e.status >= 400 && e.status < 500).length;
      return errs >= p.min_errors;
    }

    case "ua_family_count":
      return w.filter((e) => e.family === p.family).length >= p.min_requests;

    case "distinct_categories_hits": {
      const ids = new Set();
      for (const e of w) for (const h of e.hits) if (h.startsWith(p.prefix)) ids.add(h);
      return ids.size >= p.min_distinct;
    }

    case "paired_request": {
      if (!famMatch(p.second_family, cur.family) || p.exclude_paths.includes(cur.path)) return false;
      return w.slice(0, -1).some((e) => famMatch(p.first_family, e.family) && (!p.same_path || e.path === cur.path));
    }

    case "burst_pause": {
      const bursts = []; // [start, end, count]
      for (const e of w) {
        if (ASSET_RE.test(e.path)) continue;
        const last = bursts[bursts.length - 1];
        if (last && e.t - last[1] <= p.burst_gap_seconds) {
          last[1] = e.t;
          last[2] += 1;
        } else {
          bursts.push([e.t, e.t, 1]);
        }
      }
      const big = bursts.filter((x) => x[2] >= p.min_burst_requests);
      let cycles = 0;
      for (let i = 0; i + 1 < big.length; i++) {
        const pause = big[i + 1][0] - big[i][1];
        if (pause >= p.min_pause_seconds && pause <= p.max_pause_seconds) cycles++;
      }
      return cycles >= p.min_cycles;
    }

    default:
      throw new Error(`unknown behaviour kind ${b.kind}`);
  }
}

export function levelFor(rules, points) {
  const lv = rules.scoring.levels;
  for (const name of ["block", "suspect", "watch"]) if (points >= lv[name]) return name;
  return "none";
}

/**
 * Per-client sliding window plus decaying score. Serialisable with toJSON /
 * IpState.fromJSON so a Durable Object can persist it.
 */
export class IpState {
  static MAX_EVENTS = 2000;

  constructor() {
    this.events = [];
    this.points = 0;
    this.lastT = null;
    this.lastScored = {};
    this.categoryRank = null;
    this.frameworks = [];
    this.blockedUntil = 0;
  }

  /**
   * @param {Rules} rules
   * @param {{t: number, path: string, status: number, family: string, hits: string[], marks: string[]}} ev
   */
  observe(rules, ev, extraHits = [], shared = false) {
    const sc = rules.scoring;
    if (this.lastT !== null && ev.t > this.lastT) {
      this.points *= 0.5 ** ((ev.t - this.lastT) / sc.half_life_seconds);
    }
    this.lastT = this.lastT === null ? ev.t : Math.max(this.lastT, ev.t);
    if (shared) { // nothing is kept from earlier requests except the 10-minute dedupe of records
      this.points = 0;
      this.blockedUntil = 0;
      this.categoryRank = null;
      this.frameworks = [];
      this.events = [];
    }

    ev = { ...ev, hits: [...new Set([...ev.hits, ...extraHits])] };
    this.events.push(ev);
    let drop = 0;
    while (drop < this.events.length
      && (this.events[drop].t < ev.t - rules.maxWindow || this.events.length - drop > IpState.MAX_EVENTS)) drop++;
    if (drop) this.events.splice(0, drop);

    const hits = [...ev.hits];
    if (!shared) for (const b of rules.behaviors) if (evalBehavior(b, this.events)) hits.push(b.id);

    const scored = [];
    for (const rid of hits) {
      const rule = rules.index.get(rid);
      if (!rule) continue;
      const prev = this.lastScored[rid];
      const fresh = prev === undefined || ev.t - prev >= sc.dedupe_seconds;
      if (fresh || shared) this.points = Math.min(this.points + rule.score, 1000);
      if (fresh) {
        this.lastScored[rid] = ev.t;
        scored.push(rid);
      }
      const rank = rules.categories.indexOf(rule.category);
      if (this.categoryRank === null || rank < this.categoryRank) this.categoryRank = rank;
      if (rule.framework && !this.frameworks.includes(rule.framework)) {
        this.frameworks.push(rule.framework);
        this.frameworks.sort();
      }
    }

    const level = levelFor(rules, this.points);
    if (level === "block" && !shared) this.blockedUntil = Math.max(this.blockedUntil, ev.t + sc.block_seconds);
    return {
      points: Math.round(this.points * 100) / 100,
      level,
      category: this.categoryRank === null ? null : rules.categories[this.categoryRank],
      frameworks: [...this.frameworks],
      hits,
      scored,
    };
  }

  /** Block mode verdict: inside a block window, or at block level right now. */
  isBlocked(rules, t) {
    return t < this.blockedUntil || levelFor(rules, this.pointsAt(rules, t)) === "block";
  }

  /** Current points after decay, without recording an event. */
  pointsAt(rules, t) {
    if (this.lastT === null || t <= this.lastT) return this.points;
    return this.points * 0.5 ** ((t - this.lastT) / rules.scoring.half_life_seconds);
  }

  toJSON() {
    return {
      events: this.events, points: this.points, lastT: this.lastT, lastScored: this.lastScored,
      categoryRank: this.categoryRank, frameworks: this.frameworks, blockedUntil: this.blockedUntil,
    };
  }

  static fromJSON(o) {
    const s = new IpState();
    if (o) Object.assign(s, o);
    return s;
  }
}
