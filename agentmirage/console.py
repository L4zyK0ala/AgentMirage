"""SOC console page for the admin container (server-rendered, no JavaScript).

Everything shown here can come from an attacker (IP strings, User-Agents, paths),
so every value goes through `_e`. The page runs under a CSP with no script at all;
hover details use SVG <title> and the native `title` attribute.
"""

from __future__ import annotations

import datetime as dt
import html
import json
from typing import Any

from . import DEFAULT_TZ, local_tz, tz_label
from .i18n import lang, t

TRT = DEFAULT_TZ

# Severity is state, so it uses the reserved status palette, always with a glyph and a word.
_SEV = {
    "block":   ("▲", "--sev-critical", ("CRITICAL", "KRİTİK"), ("block", "engel")),
    "suspect": ("◆", "--sev-serious", ("HIGH", "YÜKSEK"), ("suspect", "şüpheli")),
    "watch":   ("●", "--sev-warning", ("MEDIUM", "ORTA"), ("watch", "izleniyor")),
    "none":    ("○", "--sev-low", ("LOW", "DÜŞÜK"), ("low", "düşük")),
}


class _Sev(dict):
    def get(self, level, default=None):  # type: ignore[override]
        g, var, label, short = _SEV.get(level, _SEV["none"])
        return {"glyph": g, "var": var, "label": t(*label), "short": t(*short)}

    def __getitem__(self, level):
        return self.get(level)


SEVERITY = _Sev()
_CAT = {
    "ai_framework": ("AI attack framework", "YZ saldırı çerçevesi"),
    "ai_agent": ("AI agent behaviour", "YZ ajanı davranışı"),
    "attacker": ("Attack payload", "Saldırı yükü"),
    "scanner": ("Scanner / probe", "Tarayıcı / sonda"),
    "recon": ("Reconnaissance", "Keşif"),
    "bot": ("Declared bot", "Kendini bot diye tanıtan"),
    "uninspected": ("Body not inspected", "Gövde incelenemedi"),
}


def cat_label(c: str | None) -> str:
    return t(*_CAT[c]) if c in _CAT else (c or "—")


# The frameworks this project watches, in a fixed order; Cairn has no marker by design.
def watchlist() -> list[tuple[str, str, str]]:
    return [
        ("artex", "ARTEX", t("norma/spa-api-recon UA, fork markers", "norma/spa-api-recon UA, fork işaretleri")),
        ("cairn", "Cairn", t("no marker · behaviour and traps only", "imza yok · yalnız davranış ve tuzaklar")),
        ("pentagi", "PentAGI", t("HeadlessChrome double fetch, PentAGI/ UA", "HeadlessChrome çift istek, PentAGI/ UA")),
        ("hexstrike", "HexStrike AI", t("HexStrike-* UA, XSS marker", "HexStrike-* UA, XSS işaretçisi")),
        ("cyberstrikeai", "CyberStrikeAI", t("WebShell UA, :OSPROBE_ command", "WebShell UA, :OSPROBE_ komutu")),
    ]


def ranges() -> tuple[tuple[int, str], ...]:
    return ((1, t("1 h", "1 sa")), (24, t("24 h", "24 sa")), (168, t("7 days", "7 gün")), (720, t("30 days", "30 gün")))

CSS = """
:root{color-scheme:dark;
/* Obsidian Dark Cyber-SOC Command Center palette */
--bg:#0a0c10;--panel:#11141b;--panel-2:#161b24;--line:#1f2533;--line-2:#2c3548;
--side:#0d1017;--side-2:#131823;--side-line:#1c2230;--side-text:#9aa4b2;--side-muted:#647082;--side-bright:#f3f5f8;
--text:#f1f5f9;--text-2:#cbd5e1;--muted:#7b8799;
--accent:#3b82f6;--accent-2:#60a5fa;--accent-dim:rgba(59,130,246,.16);
--bar:#3b82f6;--sev-critical:#ef4444;--sev-serious:#f97316;--sev-warning:#eab308;--sev-good:#22c55e;--sev-low:#64748b;
--shadow:0 1px 2px rgba(0,0,0,.35),0 8px 24px rgba(0,0,0,.28);
--shadow-lg:0 16px 40px rgba(0,0,0,.55);
--radius:12px;
--mono:ui-monospace,"JetBrains Mono","SF Mono",Menlo,Consolas,monospace;
--sans:"Inter",system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
*{box-sizing:border-box}
html{background:var(--bg);-webkit-font-smoothing:antialiased}
body{margin:0;color:var(--text);font:13.5px/1.5 var(--sans);
background:radial-gradient(ellipse 80% 45% at 50% -10%,rgba(37,99,235,.09),transparent 70%),var(--bg);min-height:100vh}
a{color:inherit}
.wrap{max-width:1480px;margin:0 auto;padding:0 24px 40px}
.mono{font-family:var(--mono)}
.num{font-family:var(--mono);font-variant-numeric:tabular-nums}

/* top bar (standalone console) */
.top{display:flex;align-items:center;gap:20px;padding:16px 0;border-bottom:1px solid var(--line);flex-wrap:wrap}
.brand{display:flex;align-items:center;gap:12px;margin-right:auto}
.brand svg{flex:none;filter:drop-shadow(0 0 10px rgba(56,189,248,.28))}
.brand b{font:700 15px/1.1 var(--mono);letter-spacing:.12em;color:var(--side-bright)}
.brand b .m{display:inline;color:var(--accent-2);font-size:inherit;letter-spacing:inherit;text-transform:none;margin:0}
.brand span{display:block;color:var(--muted);font:600 9.5px/1.2 var(--mono);letter-spacing:.13em;text-transform:uppercase;margin-top:4px}
.meta{display:flex;gap:18px;align-items:center;color:var(--text-2);font-size:12px;flex-wrap:wrap}
.meta .k{color:var(--muted);text-transform:uppercase;letter-spacing:.08em;font-size:10px;display:block}
.pill{display:inline-flex;align-items:center;gap:8px;padding:7px 13px;border:1px solid var(--line-2);border-radius:999px;
font:600 11px/1 var(--mono);letter-spacing:.08em;background:var(--panel);color:var(--text);box-shadow:var(--shadow);transition:border-color .15s,box-shadow .15s}
.pill:hover{border-color:var(--accent);box-shadow:0 0 0 3px rgba(59,130,246,.16)}
.dot{width:8px;height:8px;border-radius:50%;flex:none;background:var(--c)}
.pulse{box-shadow:0 0 0 0 var(--c);animation:pulse 2s infinite}
@keyframes pulse{0%{box-shadow:0 0 0 0 color-mix(in srgb,var(--c) 65%,transparent)}70%{box-shadow:0 0 0 7px transparent}100%{box-shadow:0 0 0 0 transparent}}
@media (prefers-reduced-motion:reduce){.pulse{animation:none}}
.tabs{display:inline-flex;background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:3px;gap:2px}
.tabs a{padding:5px 11px;border-radius:6px;text-decoration:none;color:var(--muted);font:600 11.5px/1 var(--mono);transition:background .15s,color .15s}
.tabs a[aria-current]{background:var(--accent);color:#fff;box-shadow:0 0 12px rgba(59,130,246,.35)}
.tabs a:hover:not([aria-current]){background:var(--panel-2);color:var(--text)}

/* posture */
.posture{display:grid;grid-template-columns:auto 1fr auto;gap:22px;align-items:center;margin:0 0 18px;padding:15px 20px;
border:1px solid color-mix(in srgb,var(--c) 32%,var(--line));border-left:3px solid var(--c);border-radius:var(--radius);box-shadow:var(--shadow);
background:linear-gradient(95deg,color-mix(in srgb,var(--c) 12%,var(--panel)),var(--panel) 52%)}
.posture .lvl{font:700 19px/1 var(--mono);letter-spacing:.12em;display:flex;align-items:center;gap:11px;color:var(--text)}
.posture .lvl .dot{width:10px;height:10px}
.posture .k{color:var(--muted);font:600 10px/1 var(--mono);letter-spacing:.14em;text-transform:uppercase;margin-bottom:6px}
.posture p{margin:0;color:var(--text-2);font-size:13px}
.posture p b{color:var(--text);font-weight:600}
.scale{display:flex;gap:4px}
.scale i{width:24px;height:7px;border-radius:3px;background:var(--line-2)}
.scale i.on{background:var(--c);box-shadow:0 0 8px color-mix(in srgb,var(--c) 55%,transparent)}

/* kpis — subtle Obsidian bottom ambient glow like modern cyber-SOC consoles */
.kpis{display:grid;grid-template-columns:repeat(6,1fr);gap:12px;margin-bottom:18px}
.kpi{background:radial-gradient(ellipse 85% 65% at 50% 115%,color-mix(in srgb,var(--c,var(--accent)) 18%,transparent),transparent 70%),var(--panel);
border:1px solid var(--line);border-top:2px solid color-mix(in srgb,var(--c,var(--accent)) 75%,var(--line));border-radius:var(--radius);
padding:14px 16px;position:relative;overflow:hidden;box-shadow:var(--shadow);transition:border-color .15s,transform .15s}
.kpi:hover{transform:translateY(-1px);border-color:var(--line-2)}
.kpi .k{display:flex;align-items:center;gap:7px;color:var(--muted);font:600 10px/1.2 var(--mono);letter-spacing:.1em;text-transform:uppercase}
.kpi .v{font:700 28px/1.15 var(--mono);letter-spacing:-.02em;margin-top:9px;font-variant-numeric:tabular-nums;color:var(--text)}
.kpi .s{color:var(--muted);font-size:11.5px;margin-top:3px}

/* panels */
.grid{display:grid;grid-template-columns:repeat(12,1fr);gap:14px;margin-bottom:14px}
.panel{background:var(--panel);border:1px solid var(--line);border-radius:var(--radius);min-width:0;box-shadow:var(--shadow);overflow:hidden}
.panel>h2{margin:0;padding:13px 16px;border-bottom:1px solid var(--line);display:flex;align-items:center;gap:10px;
background:#131720;font:600 11px/1 var(--mono);letter-spacing:.12em;text-transform:uppercase;color:var(--text-2)}
.panel>h2 small{margin-left:auto;color:var(--muted);letter-spacing:.02em;text-transform:none;font:500 11.5px/1 var(--sans)}
.panel>h2::before{content:"";width:7px;height:7px;background:var(--accent);border-radius:2px;box-shadow:0 0 8px rgba(59,130,246,.55)}
.body{padding:14px 16px}
.c8{grid-column:span 8}.c4{grid-column:span 4}.c12{grid-column:span 12}.c6{grid-column:span 6}.c7{grid-column:span 7}.c5{grid-column:span 5}
.empty{color:var(--muted);padding:20px 16px;font-size:12.5px;display:flex;gap:10px;align-items:center}
.empty::before{content:"";width:8px;height:8px;border-radius:50%;background:var(--sev-good);box-shadow:0 0 8px rgba(34,197,94,.5)}

/* legend + chart */
.legend{display:flex;gap:16px;flex-wrap:wrap;margin-bottom:10px;color:var(--text-2);font-size:12px}
.legend span{display:inline-flex;align-items:center;gap:6px}
.legend i{width:10px;height:10px;border-radius:3px;background:var(--c)}
svg text{fill:var(--muted);font:10px var(--mono)}
.chart .grid-l{stroke:var(--line);stroke-width:1}
.chart .hit{fill:transparent}
.chart .hit:hover{fill:rgba(255,255,255,.04)}

/* watchlist */
.wl{list-style:none;margin:0;padding:0}
.wl li{display:grid;grid-template-columns:auto 1fr auto;gap:10px;align-items:center;padding:11px 16px;border-bottom:1px solid var(--line)}
.wl li:last-child{border-bottom:0}
.wl b{font:600 13px/1.2 var(--mono);color:var(--text)}
.wl small{display:block;color:var(--muted);font-size:11.5px;margin-top:2px}
.wl .st{font:600 11px/1 var(--mono);letter-spacing:.06em;text-align:right;color:var(--text-2)}
.wl .st em{display:block;font-style:normal;color:var(--muted);font-weight:400;margin-top:4px;letter-spacing:0}

/* tables */
.scroll{overflow-x:auto}
.scroll.box{max-height:440px;overflow:auto;border-top:1px solid var(--line);scrollbar-width:thin;scrollbar-color:var(--line-2) transparent}
.scroll.box thead th{position:sticky;top:0;background:#151a24;z-index:1;box-shadow:inset 0 -1px 0 var(--line)}
table{width:100%;border-collapse:collapse}
th{text-align:left;color:var(--muted);font:600 10px/1 var(--mono);letter-spacing:.1em;text-transform:uppercase;
padding:10px 12px;border-bottom:1px solid var(--line);background:#141923;white-space:nowrap}
td{padding:9px 12px;border-bottom:1px solid var(--line);vertical-align:middle}
tr:last-child td{border-bottom:0}
tbody tr:hover td{background:rgba(255,255,255,.028)}
.sev{display:inline-flex;align-items:center;gap:6px;font:600 10.5px/1 var(--mono);letter-spacing:.06em;white-space:nowrap;
padding:4px 8px;border-radius:6px;background:color-mix(in srgb,var(--c) 16%,transparent);border:1px solid color-mix(in srgb,var(--c) 40%,transparent);color:color-mix(in srgb,var(--c) 82%,#fff)}
.sev .g{color:var(--c);font-size:9.5px}
.ua,.path{font-family:var(--mono);font-size:11.5px;color:var(--text-2);word-break:break-all}
.ua{max-width:360px;display:-webkit-box;-webkit-line-clamp:2;-webkit-box-orient:vertical;overflow:hidden}
.score{display:flex;align-items:center;gap:8px;min-width:120px}
.score .tr{flex:1;height:6px;background:var(--line-2);border-radius:999px;overflow:hidden}
.score .tr i{display:block;height:100%;background:var(--c);border-radius:999px}
.tags{display:flex;flex-wrap:wrap;gap:4px}
.tag{font:500 11px/1 var(--mono);padding:3px 7px;border-radius:5px;background:var(--panel-2);border:1px solid var(--line-2);
color:var(--text-2);white-space:nowrap;text-decoration:none;transition:border-color .15s,color .15s}
a.tag:hover{border-color:var(--accent);color:var(--accent-2);background:var(--accent-dim)}
.tag.fw{border-color:color-mix(in srgb,var(--sev-critical) 50%,transparent);background:color-mix(in srgb,var(--sev-critical) 14%,transparent);color:#fca5a5;font-weight:600}
.muted{color:var(--muted)}

/* bars list */
.bars{list-style:none;margin:0;padding:8px 0}
.bars li{display:grid;grid-template-columns:minmax(0,1fr) 46px;gap:4px 12px;padding:6px 16px}
.bars .l{font-size:12px;color:var(--text-2);overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.bars .n{grid-row:span 2;align-self:center;text-align:right;font:600 12.5px var(--mono);color:var(--text)}
.bars .t{height:6px;background:var(--line);border-radius:999px;overflow:hidden}
.bars .t i{display:block;height:100%;background:linear-gradient(90deg,var(--accent),var(--accent-2));border-radius:999px}

/* feed */
.feed td{font-size:12.5px}
.feed .time{font-family:var(--mono);color:var(--muted);white-space:nowrap;font-size:11.5px}
.code{display:inline-block;font:700 10.5px/1 var(--mono);padding:2px 6px;border-radius:4px;
background:var(--panel-2);border:1px solid var(--line-2);color:var(--accent-2);margin-right:5px}

footer{color:var(--muted);font-size:11.5px;padding-top:12px;border-top:1px solid var(--line);margin-top:8px;display:flex;gap:18px;flex-wrap:wrap}

@media (max-width:1200px){.kpis{grid-template-columns:repeat(3,1fr)}.c8,.c4,.c6,.c7,.c5{grid-column:span 12}}
@media (max-width:640px){.kpis{grid-template-columns:repeat(2,1fr)}.posture{grid-template-columns:1fr}.wrap{padding:0 12px 30px}}
"""

LOGO = """<svg width="36" height="36" viewBox="0 0 36 36" aria-hidden="true">
<defs>
  <linearGradient id="am-g" x1="0" y1="0" x2="1" y2="1">
    <stop offset="0%" stop-color="#38bdf8"/>
    <stop offset="100%" stop-color="#2563eb"/>
  </linearGradient>
</defs>
<path d="M18 2.5 L31 7.2 V17.2 C31 24.8 25.4 30.8 18 33.5 C10.6 30.8 5 24.8 5 17.2 V7.2 Z"
      fill="url(#am-g)" fill-opacity=".14" stroke="url(#am-g)" stroke-width="1.8" stroke-linejoin="round"/>
<path d="M11.5 17.5 A6.5 6.5 0 0 1 24.5 17.5" fill="none" stroke="#38bdf8" stroke-width="1.8" stroke-linecap="round"/>
<line x1="8.5" y1="18.2" x2="27.5" y2="18.2" stroke="#38bdf8" stroke-width="1.4" stroke-linecap="round"/>
<path d="M10.5 22 q2.5 -1.4 5 0 t5 0 t5 0" fill="none" stroke="#38bdf8" stroke-width="1.3" stroke-linecap="round" opacity=".75"/>
<path d="M13 25.5 q2.5 -1.2 5 0 t5 0" fill="none" stroke="#38bdf8" stroke-width="1.15" stroke-linecap="round" opacity=".45"/>
<circle cx="18" cy="12.5" r="2.1" fill="#f43f5e"/>
</svg>"""


def _e(v: Any) -> str:
    return html.escape("" if v is None else str(v))


def _t(ts: int | float | None, fmt: str = "%d.%m %H:%M") -> str:
    if not ts:
        return "—"
    return dt.datetime.fromtimestamp(ts, local_tz()).strftime(fmt)


def _ago(ts: int | float | None, now: float) -> str:
    if not ts:
        return t("none yet", "henüz yok")
    s = int(now - ts)
    if s < 60:
        return t(f"{s} s ago", f"{s} sn önce")
    if s < 3600:
        return t(f"{s // 60} min ago", f"{s // 60} dk önce")
    if s < 86400:
        return t(f"{s // 3600} h ago", f"{s // 3600} sa önce")
    return t(f"{s // 86400} d ago", f"{s // 86400} gün önce")


def _legend(level: str) -> str:
    return {"block": t("Critical", "Kritik"), "suspect": t("High", "Yüksek"),
            "watch": t("Medium", "Orta"), "none": t("Low", "Düşük")}[level]


def sev_chip(level: str) -> str:
    s = SEVERITY.get(level, SEVERITY["none"])
    return (f'<span class="sev" style="--c:var({s["var"]})"><span class="g" aria-hidden="true">{s["glyph"]}</span>'
            f'{s["label"]}</span>')


def _panel(title: str, inner: str, cls: str, note: str = "") -> str:
    small = f"<small>{_e(note)}</small>" if note else ""
    return f'<section class="panel {cls}"><h2>{_e(title)}{small}</h2>{inner}</section>'


def _empty(text: str) -> str:
    return f'<div class="empty">{_e(text)}</div>'


# ------------------------------------------------------------------ pieces
def _timeline(soc: dict[str, Any]) -> str:
    buckets = soc["timeline"]
    order = ["block", "suspect", "watch", "none"]
    if not any(b.get(k) for b in buckets for k in order):
        return _empty(t("No scored events in this range. The sensor is listening.",
                        "Bu aralıkta puanlanan olay yok. Sensör dinlemede."))
    W, H, L, B, T = 760, 190, 34, 22, 8          # width, height, left axis, bottom axis, top pad
    n = len(buckets)
    slot = (W - L) / n
    bw = max(3.0, min(22.0, slot - 4))
    peak = max(sum(b.get(k, 0) for k in order) for b in buckets)
    step = max(1, -(-peak // 3))                  # 3 gridlines, integer steps
    top = step * 3
    ph = H - B - T
    out = [f'<svg class="chart" viewBox="0 0 {W} {H}" width="100%" role="img" '
           f'aria-label="{_e(t("Scored events over time, stacked by severity", "Zaman içinde puanlanan olaylar, önem düzeyine göre yığılmış"))}">']
    for i in range(4):
        y = T + ph - ph * i / 3
        out.append(f'<line class="grid-l" x1="{L}" x2="{W}" y1="{y:.1f}" y2="{y:.1f}"/>'
                   f'<text x="{L - 6}" y="{y + 3:.1f}" text-anchor="end">{step * i}</text>')
    size = soc["bucket_seconds"]
    fmt = "%H:%M" if size * n <= 36 * 3600 else "%d.%m"    # a week of 6-hour slots is labelled by day
    label_every = max(1, n // 6)
    for i, b in enumerate(buckets):
        x = L + slot * i + (slot - bw) / 2
        y = T + ph
        tip = [f"{_t(b['start'], '%d.%m %H:%M')} – {_t(b['start'] + size, '%H:%M')}"]
        segs = [(k, b.get(k, 0)) for k in order if b.get(k, 0)]
        for j, (k, v) in enumerate(segs):
            h = ph * v / top
            y -= h
            gap = 2 if j else 0                    # 2px surface gap between stacked fills
            col = f"var({SEVERITY[k]['var']})"
            if j == len(segs) - 1:                 # rounded data end on the top segment only
                r = min(3.0, bw / 2, max(h - gap, 0))
                hh = max(h - gap, 0.5)
                out.append(f'<path d="M{x:.1f},{y + hh:.1f} V{y + r:.1f} Q{x:.1f},{y:.1f} {x + r:.1f},{y:.1f} '
                           f'H{x + bw - r:.1f} Q{x + bw:.1f},{y:.1f} {x + bw:.1f},{y + r:.1f} V{y + hh:.1f} Z" '
                           f'fill="{col}"/>')
            else:
                out.append(f'<rect x="{x:.1f}" y="{y:.1f}" width="{bw:.1f}" height="{max(h - gap, 0.5):.1f}" fill="{col}"/>')
            tip.append(f"{SEVERITY[k]['label'].lower()}: {v}")
        if len(tip) == 1:
            tip.append(t("no events", "olay yok"))
        out.append(f'<rect class="hit" x="{L + slot * i:.1f}" y="{T}" width="{slot:.1f}" height="{ph}">'
                   f'<title>{_e(" · ".join(tip))}</title></rect>')
        if i % label_every == 0:
            out.append(f'<text x="{x + bw / 2:.1f}" y="{H - 6}" text-anchor="middle">{_t(b["start"], fmt)}</text>')
    out.append("</svg>")
    legend = "".join(
        f'<span><i style="--c:var({SEVERITY[k]["var"]})"></i>{_legend(k)}</span>' for k in order)
    return f'<div class="body"><div class="legend">{legend}</div>{"".join(out)}</div>'


def _watchlist(soc: dict[str, Any], now: float) -> str:
    rows = []
    for key, name, hint in watchlist():
        hit = soc["frameworks"].get(key)
        if hit:
            st = (f'<div class="st">{hit["ips"]} {t("IP DETECTED", "IP TESPİT")}'
                  f'<em>{t("last", "son")}: {_e(_ago(hit["last_seen"], now))}</em></div>')
            dot = '<span class="dot pulse" style="--c:var(--sev-critical)"></span>'
        else:
            st = f'<div class="st muted">{t("CLEAR", "TEMİZ")}<em>{t("no trace in this range", "bu aralıkta iz yok")}</em></div>'
            dot = '<span class="dot" style="--c:var(--line-2)"></span>'
        rows.append(f"<li>{dot}<div><b>{_e(name)}</b><small>{_e(hint)}</small></div>{st}</li>")
    return f'<ul class="wl">{"".join(rows)}</ul>'


def _actors(s: dict[str, Any], now: float) -> str:
    if not s["top"]:
        return _empty(t("No watched or suspect clients.", "İzlenen ya da şüpheli istemci yok."))
    rows = []
    for c in s["top"][:25]:
        sev = SEVERITY.get(c["max_level"], SEVERITY["none"])
        pct = min(100, c["points"] / 2)
        fws = "".join(f'<span class="tag fw">{_e(f)}</span>' for f in c["frameworks"])
        sites = "".join(f'<span class="tag">{_e(x)}</span>' for x in (c["sites"] or "").split(",") if x)
        rows.append(
            f"<tr><td>{sev_chip(c['max_level'])}</td>"
            f"<td class='mono'>{_e(c['ip'])}<div class='muted' style='font-size:11px'>{_e(c['country'] or '')}</div></td>"
            f"<td>{_e(cat_label(c['category']))}<div class='tags' style='margin-top:4px'>{fws}</div></td>"
            f"<td><div class='score' title='{round(c['points'])} {t('points', 'puan')}'><div class='tr'><i style='width:{pct:.0f}%;--c:var({sev['var']})'></i></div>"
            f"<span class='num'>{round(c['points'])}</span></div></td>"
            f"<td><div class='tags'>{sites}</div></td>"
            f"<td class='num muted' title='{_e(_t(c['last_seen'], '%d.%m.%Y %H:%M:%S'))}'>{_e(_ago(c['last_seen'], now))}</td>"
            f"<td><div class='ua' title='{_e(c['last_ua'])}'>{_e(c['last_ua'] or t('(empty)', '(boş)'))}</div></td></tr>")
    heads = [t("Severity", "Önem"), t("Source IP", "Kaynak IP"), t("Class", "Sınıf"), t("Risk score", "Risk puanı"),
             t("Target", "Hedef"), t("Last seen", "Son görülme"), "User-Agent"]
    return ("<div class='scroll'><table><thead><tr>" + "".join(f"<th>{h}</th>" for h in heads) +
            f"</tr></thead><tbody>{''.join(rows)}</tbody></table></div>")


def _bars(items: list[tuple[str, int]], empty: str, mono: bool = False) -> str:
    if not items:
        return _empty(empty)
    peak = max(n for _, n in items) or 1
    cls = " mono" if mono else ""
    return '<ul class="bars">' + "".join(
        f'<li><span class="l{cls}" title="{_e(label)}">{_e(label)}</span><span class="n">{n}</span>'
        f'<span class="t"><i style="width:{100 * n / peak:.0f}%"></i></span></li>' for label, n in items) + "</ul>"


def _feed(s: dict[str, Any]) -> str:
    if not s["recent"]:
        return _empty(t("No scored requests yet.", "Henüz puanlanan istek yok."))
    rows = []
    for r in s["recent"][:40]:
        rules = "".join(f'<span class="tag">{_e(x)}</span>' for x in json.loads(r["scored"]))
        rows.append(
            f"<tr><td class='time' title='{_e(_t(r['ts'], '%d.%m.%Y %H:%M:%S'))}'>{_e(_t(r['ts'], '%H:%M:%S'))}</td>"
            f"<td>{sev_chip(r['level'])}</td><td class='mono'>{_e(r['ip'])}</td><td style='white-space:nowrap'>{_e(r['site'])}</td>"
            f"<td><div class='path'><span class='code'>{_e(r['method'])}</span> {_e(r['path'])}</div></td>"
            f"<td class='code'>{_e(r['status'])}</td><td><div class='tags'>{rules}</div></td></tr>")
    heads = [t("Time", "Saat"), t("Severity", "Önem"), t("Source", "Kaynak"), "Site", t("Request", "İstek"),
             t("Status", "Yanıt"), t("Rules triggered", "Tetiklenen kurallar")]
    return ("<div class='scroll'><table class='feed'><thead><tr>" + "".join(f"<th>{h}</th>" for h in heads) +
            f"</tr></thead><tbody>{''.join(rows)}</tbody></table></div>")


def _posture(s: dict[str, Any], soc: dict[str, Any]) -> str:
    level = soc["posture_1h"] or "none"
    sev = SEVERITY.get(level, SEVERITY["none"])
    rank = {"none": 0, "watch": 1, "suspect": 2, "block": 3}[level]
    if level == "none":
        title, var = "NORMAL", "--sev-good"
        text = t("No client crossed the watch level in the last hour. Sensors are listening.",
                 "Son 1 saatte izleme eşiğini aşan istemci yok. Sensörler dinlemede.")
    else:
        title, var = sev["label"], sev["var"]
        lead = soc.get("posture_lead")
        who = ""
        if lead:
            fw = f" · <b>{_e(', '.join(lead['frameworks']))}</b>" if lead["frameworks"] else ""
            who = (f" {t('Top', 'En yüksek')}: <b class='mono'>{_e(lead['ip'])}</b> "
                   f"({_e(cat_label(lead['category']))}{fw}) → {_e(lead['sites'])}.")
        text = t(f"A client reached <b>{sev['short']}</b> in the last hour.{who}",
                 f"Son 1 saatte <b>{sev['short']}</b> düzeyine çıkan istemci var.{who}")
    scale = "".join(f'<i class="{"on" if i <= rank else ""}"></i>' for i in range(4))
    return (f'<section class="posture" style="--c:var({var})"><div><div class="k">{t("Threat posture · last hour", "Tehdit durumu · son 1 saat")}</div>'
            f'<div class="lvl"><span class="dot pulse"></span>{title}</div></div>'
            f'<p>{text}</p><div class="scale" style="--c:var({var})" aria-hidden="true">{scale}</div></section>')


def _kpis(s: dict[str, Any], soc: dict[str, Any]) -> str:
    lv = s["levels"]
    fw_ips = sum(v["ips"] for v in soc["frameworks"].values())
    tiles = [
        (t("CRITICAL IPs", "KRİTİK IP"), lv["block"], t("block level (≥100 pts)", "engel düzeyi (≥100 puan)"), "--sev-critical"),
        (t("HIGH IPs", "YÜKSEK IP"), lv["suspect"], t("suspect (≥60 pts)", "şüpheli (≥60 puan)"), "--sev-serious"),
        (t("MEDIUM IPs", "ORTA IP"), lv["watch"], t("watched (≥25 pts)", "izleniyor (≥25 puan)"), "--sev-warning"),
        (t("AI FRAMEWORK", "YZ ÇERÇEVESİ"), fw_ips, t("IPs with a marker", "işareti görülen IP"), "--sev-critical"),
        (t("SCORED EVENTS", "PUANLANAN OLAY"), soc["events"], t("requests that hit a rule", "kural tetikleyen istek"), "--accent"),
        (t("UNIQUE SOURCES", "TEKİL KAYNAK"), soc["ips"], t("distinct IP addresses", "farklı IP adresi"), "--accent"),
    ]
    return '<div class="kpis">' + "".join(
        f'<div class="kpi" style="--c:var({c})"><div class="k"><span class="dot" style="--c:var({c})"></span>{_e(k)}</div>'
        f'<div class="v">{v}</div><div class="s">{_e(sub)}</div></div>' for k, v, sub, c in tiles) + "</div>"


# ------------------------------------------------------------------ page
def render(s: dict[str, Any], soc: dict[str, Any], *, mode: str, sites: list[str], now: float) -> str:
    hours = s["hours"]
    tabs = "".join(
        f'<a href="?hours={h}"{" aria-current=page" if h == hours else ""}>{lab}</a>' for h, lab in ranges())
    blocking = mode == "block"
    mode_pill = (f'<span class="pill"><span class="dot pulse" style="--c:var({"--sev-good" if blocking else "--sev-warning"})"></span>'
                 f'{t("BLOCKING ON", "ENGELLEME AKTİF") if blocking else t("OBSERVE MODE", "İZLEME MODU")}</span>')
    fresh = soc["last_event"] and now - soc["last_event"] < 3600
    range_name = dict(ranges()).get(hours, f"{hours} h")

    rules = [(r["rule"], r["n"]) for r in s["rules"][:12]]
    cats = [(cat_label(c["category"]), c["n"]) for c in soc["categories"]]
    countries = [(c["country"], c["n"]) for c in soc["countries"]]
    rule_note = t("12 most frequent", "en sık tetiklenen 12 kural")
    L = lang()

    return f"""<!doctype html><html lang="{L}"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><meta http-equiv="refresh" content="30">
<title>AgentMirage · SOC</title><style>{CSS}</style></head><body><div class="wrap">
<header class="top">
  <div class="brand">{LOGO}<div><b>AGENT<span class="m">MIRAGE</span></b><span>{t("Security Operations Center", "Güvenlik Operasyon Merkezi")}</span></div></div>
  <div class="meta">
    {mode_pill}
    <div><span class="k">{t("Sensor", "Sensör")}</span><span class="dot" style="--c:var({'--sev-good' if fresh else '--sev-low'});display:inline-block;margin-right:6px"></span>{t("last event", "son olay")} {_e(_ago(soc['last_event'], now))}</div>
    <div><span class="k">{t("Scope", "Kapsam")}</span><span class="mono">{_e(' · '.join(sites) or '—')}</span></div>
    <div><span class="k">{t(f"Time ({tz_label()})", f"Saat ({tz_label() if tz_label() != 'UTC+3' else 'TRT'})")}</span><span class="num">{_t(now, '%d.%m.%Y %H:%M')}</span></div>
    <nav class="tabs" aria-label="{t("Time range", "Zaman aralığı")}">{tabs}</nav>
  </div>
</header>
{_posture(s, soc)}
{_kpis(s, soc)}
<div class="grid">
  {_panel(t("Event timeline", "Olay zaman çizelgesi"), _timeline(soc), "c8", t(f"last {range_name} · by severity", f"son {range_name} · önem düzeyine göre"))}
  {_panel(t("AI framework watchlist", "YZ çerçevesi izleme listesi"), _watchlist(soc, now), "c4", range_name)}
</div>
<div class="grid">
  {_panel(t("Threat actors", "Tehdit aktörleri"), _actors(s, now), "c8", t("by risk score, top 25", "risk puanına göre, en fazla 25"))}
  <div class="c4" style="display:grid;gap:14px;align-content:start">
    {_panel(t("Threat classes", "Tehdit sınıfları"), _bars(cats, t("No classified clients.", "Sınıflandırılmış istemci yok.")), "", t("clients", "istemci sayısı"))}
    {_panel(t("Source countries", "Kaynak ülkeler"), _bars(countries, t("No country data.", "Ülke bilgisi yok."), mono=True), "", t("watched and above", "izlenen ve üstü"))}
  </div>
</div>
<div class="grid">
  {_panel(t("Live event feed", "Canlı olay akışı"), _feed(s), "c8", t("last 40 scored requests", "son 40 puanlanan istek"))}
  {_panel(t("Detection rules", "Tespit kuralları"), _bars(rules, t("No rule triggered.", "Tetiklenen kural yok."), mono=True), "c4", rule_note)}
</div>
<footer><span>{t("Only requests that scored are stored · query strings never · 30-day retention", "Yalnız puan alan istekler kaydedilir · sorgu dizgesi saklanmaz · 30 gün saklama")}</span>
<span>{t("Refreshes every 30 s", "Sayfa 30 sn'de bir yenilenir")}</span><span>{t(f"Daily digest 09:00 {tz_label()}", f"Günlük özet 09:00 {tz_label() if tz_label() != 'UTC+3' else 'TRT'}")}</span></footer>
</div></body></html>"""
