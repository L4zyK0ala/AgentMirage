"""Offline scoring of existing access logs: the zero-risk way to try AgentMirage.

    python -m agentmirage replay /var/log/nginx/access.log*        # .gz is fine
    python -m agentmirage replay --format json --ip-from x_forwarded_for --trusted 10.0.0.0/8 app.jsonl
    python -m agentmirage replay export.csv                         # a CSV export of Kibana Discover, or any CSV with a header row

Nothing is installed in front of anything; the same engine and rules as the live
sensor run over the log, and a report says which clients would have reached
which level. Request bodies are not in access logs, so body-only rules (the
CyberStrikeAI web-shell probe, for one) cannot fire here.
"""

from __future__ import annotations

import csv
import datetime as dt
import gzip
import json
import re
from collections import Counter, OrderedDict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Iterator, TextIO

from . import catalog, pace
from .engine import Event, IpState, Request, Rules, _is_asset, ua_family
from .i18n import t
from .netutil import _nets, resolve_client_ip
from .store import Store

# nginx / Apache "combined", optionally followed by more quoted fields (e.g. "$http_x_forwarded_for").
COMBINED = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[(?P<time>[^\]]+)\] "(?P<req>(?:[^"\\]|\\.)*)" (?P<status>\d{3}) \S+'
    r'(?: "(?P<ref>(?:[^"\\]|\\.)*)" "(?P<ua>(?:[^"\\]|\\.)*)")?(?P<rest>.*)$'
)
QUOTED = re.compile(r'"((?:[^"\\]|\\.)*)"')
JSON_KEYS = {
    "ip": ("remote_addr", "client_ip", "clientip", "ip", "src_ip", "remote_ip", "source.ip", "client.ip"),
    "time": ("time_iso8601", "time_local", "timestamp", "@timestamp", "time", "ts", "msec"),
    "method": ("request_method", "method", "http.request.method", "http_method"),
    "uri": ("request_uri", "uri", "path", "url", "url.path", "url.original"),
    "query": ("args", "query_string", "query"),
    "request": ("request",),
    "status": ("status", "status_code", "http_status", "http.response.status_code"),
    "ua": ("http_user_agent", "user_agent", "ua", "useragent", "user_agent.original"),
    "xff": ("http_x_forwarded_for", "x_forwarded_for", "xff"),
    "real_ip": ("http_x_real_ip", "x_real_ip"),
    "host": ("host", "http_host", "server_name", "url.domain"),
}
MAX_CLIENTS = 200_000


@dataclass
class Line:
    ip: str
    t: float
    method: str
    path: str
    query: str
    status: int
    ua: str
    host: str = ""


@dataclass
class Report:
    lines: int = 0
    parsed: int = 0
    skipped: int = 0
    first_t: float | None = None
    last_t: float | None = None
    clients: dict[str, dict[str, Any]] = field(default_factory=dict)
    rules: Counter = field(default_factory=Counter)
    paces: list[dict[str, Any]] = field(default_factory=list)       # pace.py: collectors that keep one pace


def _first(d: dict[str, Any], keys: Iterable[str]) -> Any:
    for k in keys:
        if k in d and d[k] not in (None, "", "-"):
            return d[k]
    return None


def _parse_time(v: Any) -> float | None:
    if v is None:
        return None
    if isinstance(v, (int, float)):
        return float(v) / (1000 if v > 1e11 else 1)
    s = str(v).strip()
    try:
        return float(s) / (1000 if float(s) > 1e11 else 1)
    except ValueError:
        pass
    for fmt in ("%d/%b/%Y:%H:%M:%S %z", "%b %d, %Y @ %H:%M:%S.%f"):     # the second one: Kibana, in the viewer's time zone
        try:
            return dt.datetime.strptime(s, fmt).timestamp()
        except ValueError:
            pass
    try:
        d = dt.datetime.fromisoformat(s.replace("Z", "+00:00"))
        return (d if d.tzinfo else d.replace(tzinfo=dt.timezone.utc)).timestamp()
    except ValueError:
        return None


def _split_request(req: str) -> tuple[str, str, str] | None:
    parts = req.split(" ")
    if len(parts) < 2 or not parts[1].startswith(("/", "http")):
        return None
    target = parts[1]
    if target.startswith("http"):
        target = "/" + target.split("/", 3)[3] if target.count("/") >= 3 else "/"
    path, _, query = target.partition("?")
    return parts[0][:10], path or "/", query


def parse_combined(raw: str, ip_from: str, trusted) -> Line | None:
    m = COMBINED.match(raw)
    if not m:
        return None
    ts = _parse_time(m["time"])
    req = _split_request(m["req"])
    if ts is None or req is None:
        return None
    ip = m["ip"]
    if ip_from == "x_forwarded_for":
        extra = QUOTED.findall(m["rest"] or "")
        xff = extra[-1] if extra else None
        ip = resolve_client_ip(ip, "x-forwarded-for", xff, trusted)
    method, path, query = req
    return Line(ip=ip, t=ts, method=method, path=path, query=query, status=int(m["status"]),
                ua=(m["ua"] or "").replace('\\"', '"'))


def parse_json(raw: str, ip_from: str, trusted) -> Line | None:
    try:
        d = json.loads(raw)
    except ValueError:
        return None
    if not isinstance(d, dict):
        return None
    ip = _first(d, JSON_KEYS["ip"])
    ts = _parse_time(_first(d, JSON_KEYS["time"]))
    if not ip or ts is None:
        return None
    if ip_from == "x_forwarded_for":
        ip = resolve_client_ip(str(ip), "x-forwarded-for", _first(d, JSON_KEYS["xff"]), trusted)
    elif ip_from == "x_real_ip":
        ip = resolve_client_ip(str(ip), "x-real-ip", _first(d, JSON_KEYS["real_ip"]), trusted)
    method = _first(d, JSON_KEYS["method"])
    uri = _first(d, JSON_KEYS["uri"])
    query = _first(d, JSON_KEYS["query"]) or ""
    if not (method and uri):
        req = _split_request(str(_first(d, JSON_KEYS["request"]) or ""))
        if req is None:
            return None
        method, uri, query = req
    path, _, q2 = str(uri).partition("?")
    try:
        status = int(_first(d, JSON_KEYS["status"]) or 0)
    except ValueError:
        status = 0
    return Line(ip=str(ip), t=ts, method=str(method)[:10], path=path or "/", query=str(query or q2),
                status=status, ua=str(_first(d, JSON_KEYS["ua"]) or ""), host=str(_first(d, JSON_KEYS["host"]) or ""))


def _bare_ip(v: Any) -> str:
    """The first address of ``203.0.113.7:53932, 10.0.0.1``, without its port."""
    s = str(v or "").split(",")[0].strip()
    if s.startswith("["):
        return s[1:].split("]")[0]
    return s.split(":")[0] if s.count(":") == 1 else s


def read_csv(path: Path, ip_from: str, trusted, report: Report) -> list[Line]:
    """Rows of a CSV export, oldest first (Kibana writes the newest first). A log without the method is accepted: an empty
    204 is then taken for a browser's preflight question, everything else for a GET."""
    csv.field_size_limit(1 << 24)
    out = []
    with _open(path) as fh:
        for row in csv.DictReader(fh):
            report.lines += 1
            d = {k: v for k, v in row.items() if k and isinstance(v, str)}
            chain = ", ".join(_bare_ip(p) for p in str(_first(d, JSON_KEYS["xff"]) or "").split(",") if p.strip())
            d.update({k: chain for k in JSON_KEYS["xff"] if k in d})
            if not _first(d, JSON_KEYS["ip"]):              # only the forwarded chain was logged
                d["ip"] = chain.split(", ")[-1] if ip_from == "x_forwarded_for" else _bare_ip(chain)
            if not _first(d, JSON_KEYS["method"]) and _first(d, JSON_KEYS["uri"]):
                d["method"] = "OPTIONS" if str(_first(d, JSON_KEYS["status"])) == "204" else "GET"
            line = parse_json(json.dumps(d), ip_from, trusted)
            if line is None:
                report.skipped += 1
            else:
                report.parsed += 1
                out.append(line)
    return sorted(out, key=lambda x: x.t)


def _open(path: Path) -> TextIO:
    if path.suffix == ".gz":
        return gzip.open(path, "rt", encoding="utf-8", errors="replace")
    return path.open(encoding="utf-8", errors="replace")


def read_lines(paths: list[Path], fmt: str, ip_from: str, trusted_cidrs: list[str],
               report: Report) -> Iterator[Line]:
    trusted = _nets(trusted_cidrs)
    for p in paths:
        if fmt == "csv" or fmt == "auto" and p.name.removesuffix(".gz").endswith(".csv"):
            yield from read_csv(p, ip_from, trusted, report)
            continue
        with _open(p) as fh:
            for raw in fh:
                raw = raw.rstrip("\n")
                if not raw:
                    continue
                report.lines += 1
                use = fmt if fmt != "auto" else ("json" if raw.lstrip().startswith("{") else "combined")
                line = (parse_json if use == "json" else parse_combined)(raw, ip_from, trusted)
                if line is None:
                    report.skipped += 1
                    continue
                report.parsed += 1
                yield line


def replay(paths: list[Path], *, fmt: str = "auto", ip_from: str = "remote_addr", trusted: list[str] | None = None,
           site: str = "replay", disable: list[str] | None = None, db: str | None = None) -> Report:
    rules = Rules(catalog.compiled(catalog.load()), disable or [])
    store = Store(db) if db else None
    report = Report()
    states: OrderedDict[str, IpState] = OrderedDict()
    pending_commits = 0
    paces, look = pace.PaceTracker(), 0.0
    for ln in read_lines(paths, fmt, ip_from, trusted or [], report):
        report.first_t = ln.t if report.first_t is None else min(report.first_t, ln.t)
        report.last_t = ln.t if report.last_t is None else max(report.last_t, ln.t)
        if ua_family(ln.ua) == "browser" and ln.method not in ("OPTIONS", "HEAD") and not _is_asset(ln.path):
            if ln.t >= look:                     # as often as the live sensor looks
                paces.evaluate(ln.t)
                look = ln.t + 30
            paces.record(ln.host or site, ln.path, pace.signature("", ln.ua), ln.ip, ln.ua, ln.t)
        st = states.get(ln.ip)
        if st is None:
            st = states[ln.ip] = IpState()
            if len(states) > MAX_CLIENTS:
                states.popitem(last=False)
        else:
            states.move_to_end(ln.ip)
        req = Request(method=ln.method, path=ln.path, query=ln.query, user_agent=ln.ua)
        hits, marks = rules.match(req)
        fam = ua_family(ln.ua)
        # Logs carry no request headers, so only ?_rsc= and /_next/ mark framework traffic here.
        res = st.observe(rules, Event(t=ln.t, path=ln.path[:512], status=ln.status, family=fam,
                                      hits=hits, marks=marks, nav=rules.is_framework(req)),
                         shared=rules.shared_name(ln.ip) is not None)
        if not res["scored"]:
            continue
        report.rules.update(res["scored"])
        c = report.clients.setdefault(ln.ip, {
            "ip": ln.ip, "first": ln.t, "max_level": "none", "max_points": 0.0, "rules": Counter(),
            "ua": ln.ua, "frameworks": set(), "category": None, "requests": 0})
        c["last"] = ln.t
        c["requests"] += 1
        c["rules"].update(res["scored"])
        c["frameworks"].update(res["frameworks"])
        c["category"] = res["category"]
        if res["points"] > c["max_points"]:
            c["max_points"] = res["points"]
            c["ua"] = ln.ua
        rank = {"none": 0, "watch": 1, "suspect": 2, "block": 3}
        if rank[res["level"]] > rank[c["max_level"]]:
            c["max_level"] = res["level"]
        if store:
            store.record({"site": ln.host or site, "ip": ln.ip, "t": ln.t, "method": ln.method, "path": ln.path,
                          "status": ln.status, "ua": ln.ua, "family": fam}, res, commit=False)
            pending_commits += 1
            if pending_commits >= 500:
                store.db.commit()
                pending_commits = 0
    if store:
        if pending_commits:
            store.db.commit()
        store.close()
    found: dict[tuple[str, str, str], dict[str, Any]] = {}
    for (_, *key), r in paces.take().items():
        cur = found.setdefault(tuple(key), {"site": key[0], "endpoint": key[1], **r, "ips": 0, "calls": 0, "marked": 0})
        cur.update(last=r["last"], sure=r["sure"], **{k: cur[k] + r[k] for k in ("ips", "calls", "marked")})
    report.paces = sorted(found.values(), key=lambda c: -c["calls"])
    return report


def _ts(v: float | None) -> str:
    return dt.datetime.fromtimestamp(v).strftime("%Y-%m-%d %H:%M") if v else "-"


def format_report(r: Report, top: int = 20) -> str:
    levels = Counter(c["max_level"] for c in r.clients.values())
    fw = Counter(f for c in r.clients.values() for f in c["frameworks"])
    out = [
        t("AgentMirage · log replay", "AgentMirage · log incelemesi"),
        t(f"lines: {r.lines}  parsed: {r.parsed}  skipped: {r.skipped}",
          f"satır: {r.lines}  okunan: {r.parsed}  atlanan: {r.skipped}"),
        t(f"time range: {_ts(r.first_t)} → {_ts(r.last_t)}", f"zaman aralığı: {_ts(r.first_t)} → {_ts(r.last_t)}"),
        "",
        t(f"clients that would be blocked: {levels['block']}   suspect: {levels['suspect']}   watched: {levels['watch']}",
          f"engellenecek istemci: {levels['block']}   şüpheli: {levels['suspect']}   izlenen: {levels['watch']}"),
    ]
    if fw:
        out.append(t("AI framework markers: ", "YZ çerçevesi işaretleri: ") + ", ".join(f"{k} ({v} IP)" for k, v in fw.most_common()))
    else:
        out.append(t("AI framework markers: none", "YZ çerçevesi işareti: yok"))
    ranked = sorted(r.clients.values(), key=lambda c: ({"block": 3, "suspect": 2, "watch": 1}.get(c["max_level"], 0),
                                                       c["max_points"]), reverse=True)
    ranked = [c for c in ranked if c["max_level"] != "none"][:top]
    if ranked:
        out += ["", t("Top clients", "En riskli istemciler"), "-" * 78]
        for c in ranked:
            rules = ", ".join(k for k, _ in c["rules"].most_common(4))
            fws = f" [{','.join(sorted(c['frameworks']))}]" if c["frameworks"] else ""
            out.append(f"{c['max_level']:<7} {round(c['max_points']):>4}p  {c['ip']:<39} {c['category'] or '-'}{fws}")
            out.append(f"        {_ts(c['first'])} → {_ts(c['last'])}  {rules}")
            out.append(f"        UA: {c['ua'][:110]}")
    if r.paces:
        out += ["", t("Collectors that keep one pace (rule client.same_pace)", "Aynı tempoda sorgulayan toplayıcılar (client.same_pace kuralı)"), "-" * 78]
        for c in r.paces:
            share = round(100 * c["marked"] / c["calls"])
            out += [f"{c['site']} {c['endpoint']}",
                    t(f"        {c['ips']} addresses, {c['calls']} calls, one every {c['pace']:.0f} s per address (other visitors: {c['others']:.0f} s)",
                      f"        {c['ips']} adres, {c['calls']} sorgu, adres başına {c['pace']:.0f} sn arayla (diğer ziyaretçiler: {c['others']:.0f} sn)"),
                    t(f"        the campaign defence would refuse {c['marked']} of them ({share}%)",
                      f"        kampanya savunması bunların {c['marked']} tanesini reddederdi (%{share})"),
                    f"        UA: {c['ua'][:110]}"]
            if not c["sure"]:
                out.insert(-1, t("        needs your word: other groups keep the pace too, so this may be a page that refreshes itself",
                                 "        onayınızı ister: başka gruplar da aynı tempoda, yani kendini yenileyen bir sayfa olabilir"))
    if r.rules:
        out += ["", t("Rules that scored", "Puan veren kurallar"), "-" * 78]
        out += [f"{n:>7}  {rid}" for rid, n in r.rules.most_common(15)]
    if r.parsed and not ranked and not r.paces:
        out += ["", t("Nothing reached the watch level in this log.", "Bu logda izleme düzeyine ulaşan istemci yok.")]
    if r.lines and r.parsed == 0:
        out += ["", t("No line could be read: check --format (combined, json or csv).",
                      "Hiçbir satır okunamadı: --format değerini kontrol edin (combined, json ya da csv).")]
    return "\n".join(out)


def report_json(r: Report) -> dict[str, Any]:
    return {
        "lines": r.lines, "parsed": r.parsed, "skipped": r.skipped, "first": r.first_t, "last": r.last_t,
        "rules": dict(r.rules), "paces": r.paces,
        "clients": [
            {**c, "rules": dict(c["rules"]), "frameworks": sorted(c["frameworks"])}
            for c in r.clients.values() if c["max_level"] != "none"
        ],
    }
