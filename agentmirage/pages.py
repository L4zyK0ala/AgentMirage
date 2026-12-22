"""Console pages (server-rendered, no JavaScript): a sidebar shell, the overview with the world map, events,
one client, rules, bots and settings. Changes go through small POST forms (admin.py checks where they come from).

Every value that may come from a visitor (IP, User-Agent, path, country) goes through ``_e``; links build their
query with ``urlencode``.
"""

from __future__ import annotations

import json
import math
import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any
from urllib.parse import urlencode

from .console import (
    CSS,
    LOGO,
    SEVERITY,
    _actors,
    _ago,
    _bars,
    _e,
    _empty,
    _panel,
    _posture,
    _t,
    _timeline,
    _watchlist,
    cat_label,
    ranges,
    sev_chip,
)
from . import env, store, tz_label
from .i18n import lang, t

WORLD = Path(__file__).parent / "data" / "world.json"
LEVELS = ("block", "suspect", "watch", "none")
BLOCK_FOR = ((1, ("1 hour", "1 saat")), (24, ("1 day", "1 gün")), (168, ("7 days", "7 gün")),
             (720, ("30 days", "30 gün")), (0, ("for good", "süresiz")))


@dataclass
class Ctx:
    """What every page needs: where it is, the form token, the mode the proxy applies, the time."""
    path: str
    query: dict[str, str]
    token: str
    mode: str
    now: float
    hours: int = 24
    flash: str = ""
    sensor_last: float | None = None

    def here(self, **change: Any) -> str:
        q = {k: v for k, v in {**self.query, **{k: str(v) for k, v in change.items()}}.items() if v not in ("", None)}
        return self.path + ("?" + urlencode(q) if q else "")


def link_ip(ip: str) -> str:
    return f'<a class="ipl mono" href="/client?{urlencode({"ip": ip})}">{_e(ip)}</a>'


def form(ctx: Ctx, do: str, label: str, *, fields: dict[str, Any] | None = None, cls: str = "btn",
         title: str = "", extra: str = "") -> str:
    """One action button (a POST form). ``extra`` is inner HTML placed before the button (inputs, selects)."""
    hidden = {"do": do, "token": ctx.token, "back": ctx.here(), **(fields or {})}
    inputs = "".join(f'<input type="hidden" name="{_e(k)}" value="{_e(v)}">' for k, v in hidden.items())
    tip = f' title="{_e(title)}"' if title else ""
    return (f'<form method="post" action="/action" class="act">{inputs}{extra}'
            f'<button class="{cls}" type="submit"{tip}>{_e(label)}</button></form>')


def choice(ctx: Ctx, do: str, current: str, fields: dict[str, Any], options: list[tuple[str, str]]) -> str:
    """A segmented control with any number of states: (value, label) pairs."""
    return '<div class="segs">' + "".join(
        f'<span class="seg on" aria-current="true">{_e(label)}</span>' if value == current
        else form(ctx, do, label, fields={**fields, "value": value}, cls="seg") for value, label in options) + "</div>"


def toggle(ctx: Ctx, do: str, on: bool, fields: dict[str, Any], on_label: str, off_label: str) -> str:
    """A two-state switch drawn as a segmented control; the inactive half submits the change."""
    def half(value: bool, label: str) -> str:
        if value == on:
            return f'<span class="seg on" aria-current="true">{_e(label)}</span>'
        return form(ctx, do, label, fields={**fields, "value": "on" if value else "off"}, cls="seg")
    return f'<div class="segs">{half(True, on_label)}{half(False, off_label)}</div>'


# --------------------------------------------------------------------------------------------------- shell

ICONS = {
    "overview": '<path d="M3 13h8V3H3zM13 21h8V11h-8zM3 21h8v-6H3zM13 9h8V3h-8z"/>',
    "events": '<path d="M4 6h16M4 12h16M4 18h10"/>',
    "clients": '<circle cx="12" cy="8" r="4"/><path d="M4 21c0-4 4-6 8-6s8 2 8 6"/>',
    "rules": '<path d="M9 11l3 3 8-8"/><path d="M20 12v7a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h9"/>',
    "bots": '<rect x="4" y="8" width="16" height="12" rx="2"/><path d="M12 4v4M9 13h.01M15 13h.01M9 17h6"/>',
    "proposals": '<path d="M12 3v3M5.6 5.6l2.1 2.1M3 12h3M18.4 5.6l-2.1 2.1M21 12h-3"/><path d="M9 18h6M10 21h4"/><path d="M12 8a5 5 0 0 0-3 9h6a5 5 0 0 0-3-9z"/>',
    "game": '<path d="M4 4h6v6H4zM10 10h6v6h-6zM4 16h6v4H4zM16 4h4v6h-4z"/>',
    "kb": '<path d="M4 19.5A2.5 2.5 0 0 1 6.5 17H20"/><path d="M6.5 2H20v20H6.5A2.5 2.5 0 0 1 4 19.5v-15A2.5 2.5 0 0 1 6.5 2z"/><path d="M9 7h7M9 11h7M9 15h4"/>',
    "settings": '<circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.7 1.7 0 0 0 .3 1.8l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.7 1.7 0 0 0-1.8-.3 1.7 1.7 0 0 0-1 1.5V21a2 2 0 1 1-4 0v-.1a1.7 1.7 0 0 0-1.1-1.5 1.7 1.7 0 0 0-1.8.3l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1a1.7 1.7 0 0 0 .3-1.8 1.7 1.7 0 0 0-1.5-1H3a2 2 0 1 1 0-4h.1a1.7 1.7 0 0 0 1.5-1.1 1.7 1.7 0 0 0-.3-1.8l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1a1.7 1.7 0 0 0 1.8.3H9a1.7 1.7 0 0 0 1-1.5V3a2 2 0 1 1 4 0v.1a1.7 1.7 0 0 0 1 1.5 1.7 1.7 0 0 0 1.8-.3l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1a1.7 1.7 0 0 0-.3 1.8V9a1.7 1.7 0 0 0 1.5 1H21a2 2 0 1 1 0 4h-.1a1.7 1.7 0 0 0-1.5 1z"/>',
}


def nav_groups() -> list[tuple[str, list[tuple[str, str, str]]]]:
    return [
        (t("Monitor", "İzleme"), [
            ("overview", "/", t("Overview", "Genel bakış")),
            ("events", "/events", t("Events & logs", "Olaylar ve loglar")),
            ("clients", "/clients", t("Clients", "İstemciler")),
        ]),
        (t("WAF & Deception", "WAF ve Tuzak"), [
            ("rules", "/rules", t("Rules", "Kurallar")),
            ("bots", "/bots", t("Bots & crawlers", "Botlar ve tarayıcılar")),
            ("proposals", "/proposals", t("Proposals", "Öneriler")),
            ("game", "/game", t("Game trap", "Oyun tuzağı")),
        ]),
        (t("System", "Sistem"), [
            ("kb", "/kb", t("Knowledge base", "Bilgi bankası")),
            ("settings", "/settings", t("Settings & SIEM", "Ayarlar ve SIEM")),
        ]),
    ]


def nav() -> list[tuple[str, str, str]]:
    return [item for _, items in nav_groups() for item in items]


SHELL_CSS = """
.app{display:grid;grid-template-columns:252px minmax(0,1fr);min-height:100vh}
.side{background:linear-gradient(180deg,var(--side),#0f172a);border-right:1px solid var(--side-line);padding:20px 14px;
position:sticky;top:0;height:100vh;display:flex;flex-direction:column;gap:18px;overflow-y:auto;color:var(--side-text)}
.side .brand{margin:0 4px 4px;padding-bottom:16px;border-bottom:1px solid var(--side-line)}
.side .brand b{color:var(--side-bright)}
.side .brand span{color:var(--side-muted)}
.side nav{display:flex;flex-direction:column;gap:14px}
.nav-grp{display:flex;flex-direction:column;gap:2px}
.nav-lbl{font:600 10px/1 var(--mono);letter-spacing:.14em;text-transform:uppercase;color:var(--side-muted);padding:0 12px 6px}
.side nav a{display:flex;align-items:center;gap:11px;padding:9px 12px;border-radius:8px;color:var(--side-text);
text-decoration:none;font:500 13px/1.2 var(--sans);transition:background .15s,color .15s}
.side nav a:hover{background:rgba(255,255,255,.06);color:var(--side-bright)}
.side nav a[aria-current]{background:rgba(56,189,248,.14);color:var(--side-bright);box-shadow:inset 3px 0 0 var(--accent-2);font-weight:600}
.side nav svg{width:17px;height:17px;flex:none;stroke:currentColor;fill:none;stroke-width:1.7;stroke-linecap:round;stroke-linejoin:round;opacity:.85}
.side nav a[aria-current] svg{color:var(--accent-2);opacity:1}
.side .foot{margin-top:auto;background:var(--side-2);border:1px solid var(--side-line);border-radius:8px;
color:var(--side-muted);font-size:11px;padding:10px 12px;line-height:1.65}
.side .foot .num{color:var(--side-text)}
.main{min-width:0;padding:0 28px 40px}
.head{display:flex;align-items:center;gap:14px 18px;padding:18px 0;border-bottom:1px solid var(--line);flex-wrap:wrap;margin-bottom:20px}
.head h1{margin:0 auto 0 0;font:700 20px/1.2 var(--sans);letter-spacing:-.01em;color:var(--text)}
.head h1 small{display:block;color:var(--muted);font:400 12.5px/1.4 var(--sans);margin-top:3px}
.mode{position:relative}
.mode summary{list-style:none;cursor:pointer}
.mode summary::-webkit-details-marker{display:none}
.mode .drop{position:absolute;right:0;top:calc(100% + 8px);z-index:5;width:340px;background:var(--panel);border:1px solid var(--line);
border-radius:var(--radius);padding:16px;box-shadow:var(--shadow-lg)}
.mode .drop p{margin:0 0 12px;color:var(--text-2);font-size:12.5px}
.btn,.seg{font:600 12px/1 var(--sans);border-radius:7px;padding:8px 13px;border:1px solid var(--line-2);background:var(--panel-2);
color:var(--text);cursor:pointer;white-space:nowrap;transition:border-color .15s,background .15s,color .15s;text-decoration:none;display:inline-flex;align-items:center;gap:6px}
.btn:hover,.seg:hover{border-color:var(--accent);color:var(--accent-2);background:#1c2333}
.btn.primary{background:var(--accent);border-color:var(--accent);color:#fff;box-shadow:0 0 12px rgba(59,130,246,.28)}
.btn.primary:hover{background:#2563eb;border-color:#2563eb;color:#fff}
.btn.danger{border-color:color-mix(in srgb,var(--sev-critical) 55%,transparent);background:color-mix(in srgb,var(--sev-critical) 14%,var(--panel));color:#fca5a5}
.btn.danger:hover{background:var(--sev-critical);border-color:var(--sev-critical);color:#fff}
.btn.small{padding:5px 10px;font-size:11.5px}
.act{display:inline-flex;gap:6px;align-items:center;margin:0}
.segs{display:inline-flex;border:1px solid var(--line-2);border-radius:7px;overflow:hidden;background:#0d1017}
.segs .act{display:flex}
.seg{border:0;border-radius:0;background:transparent;color:var(--muted);padding:7px 11px}
.res{display:inline-flex;align-items:center;gap:5px;font:700 11px/1 var(--sans);padding:5px 9px;border-radius:6px;white-space:nowrap;
border:1px solid var(--line-2);background:var(--panel-2);color:var(--text-2)}
.res.refused{background:color-mix(in srgb,var(--sev-critical) 18%,transparent);border-color:color-mix(in srgb,var(--sev-critical) 45%,transparent);color:#fca5a5}
.res.trap{border-color:color-mix(in srgb,var(--accent) 45%,transparent);background:var(--accent-dim);color:var(--accent-2)}
.seg.on{background:var(--accent-dim);color:var(--accent-2);display:inline-flex;align-items:center}
.segs.warn .seg.on{background:color-mix(in srgb,var(--sev-critical) 20%,transparent);color:#fca5a5}
input[type=text],input[type=search],input[type=number],select{font:12.5px var(--mono);background:#0d1017;color:var(--text);
border:1px solid var(--line-2);border-radius:7px;padding:7px 10px;transition:border-color .15s,box-shadow .15s}
input[type=text]:focus,input[type=search]:focus,input[type=number]:focus,select:focus,.btn:focus-visible,.seg:focus-visible,a:focus-visible{
outline:none;border-color:var(--accent);box-shadow:0 0 0 3px rgba(59,130,246,.22)}
.flash{margin:0 0 16px;padding:11px 15px;border-radius:var(--radius);border:1px solid color-mix(in srgb,var(--sev-good) 45%,transparent);
background:color-mix(in srgb,var(--sev-good) 12%,var(--panel));font-size:13px;color:#bbf7d0}
.flash.err{border-color:color-mix(in srgb,var(--sev-critical) 50%,transparent);background:color-mix(in srgb,var(--sev-critical) 14%,var(--panel));color:#fecaca}
.ipl{color:var(--accent-2);text-decoration:none;font-weight:500}
.ipl:hover{text-decoration:underline}
.kv{display:grid;grid-template-columns:160px 1fr;gap:8px 16px;font-size:13px}
.kv dt{color:var(--muted)}
.kv dd{margin:0;min-width:0;word-break:break-word}
/* Log explorer search & quick filters */
.searchbar{display:flex;gap:8px;flex-wrap:wrap;align-items:center;padding:14px 16px 10px;background:#131720;border-bottom:1px solid var(--line)}
.searchbar .q{flex:1 1 280px;font:13px var(--sans);padding:8px 12px;background:#0b0e14}
.filters{display:flex;gap:8px;flex-wrap:wrap;align-items:center;padding:10px 16px 12px;border-bottom:1px solid var(--line);background:var(--panel)}
.qchips{display:flex;gap:6px;flex-wrap:wrap;align-items:center;padding:9px 16px;border-bottom:1px solid var(--line);background:var(--panel);font-size:11.5px}
.qchip{display:inline-flex;align-items:center;gap:5px;padding:4px 10px;border-radius:999px;border:1px solid var(--line-2);
background:var(--panel-2);color:var(--text-2);text-decoration:none;font:500 11.5px/1.2 var(--sans);transition:all .15s}
.qchip:hover{border-color:var(--accent);color:var(--accent-2);background:var(--accent-dim)}
.qchip.on{background:var(--accent);border-color:var(--accent);color:#fff}
.qchips .spacer{margin-left:auto;display:flex;gap:6px}
.pager{display:flex;gap:10px;align-items:center;justify-content:flex-end;padding:11px 16px;color:var(--muted);font-size:12px;border-top:1px solid var(--line);background:#131720}
.pager a{color:var(--accent-2);text-decoration:none;font-weight:600}
.pager a:hover{text-decoration:underline}
.feed .path{max-width:520px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;word-break:normal}
.rowact{display:flex;gap:6px;flex-wrap:wrap;align-items:center}
.grid.top{align-items:start}
input[type=text],input[type=search]{max-width:100%;min-width:0}
.act{flex-wrap:wrap}
.chip{display:inline-flex;align-items:center;gap:6px;font:600 11px/1 var(--mono);padding:4px 9px;border-radius:6px;
background:var(--panel-2);border:1px solid var(--line-2);color:var(--text-2);white-space:nowrap}
.chip.on{border-color:color-mix(in srgb,var(--sev-good) 45%,transparent);background:color-mix(in srgb,var(--sev-good) 14%,transparent);color:#86efac}
.chip.off{border-color:color-mix(in srgb,var(--sev-critical) 45%,transparent);background:color-mix(in srgb,var(--sev-critical) 14%,transparent);color:#fca5a5}
.note{color:var(--muted);font-size:12px;margin:0;padding:12px 16px}
.stack{display:grid;gap:14px;align-content:start}
.form-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:10px;align-items:end}
.field label{display:block;font:600 10.5px/1 var(--mono);letter-spacing:.08em;text-transform:uppercase;color:var(--muted);margin-bottom:5px}
.field input,.field select{width:100%}
/* Threat detection zero-JS collapsible alert cards (Obsidian SOC sidebar) */
.td-list{display:flex;flex-direction:column;gap:8px;padding:12px}
.td-item{background:var(--panel-2);border:1px solid var(--line);border-radius:9px;overflow:hidden;transition:border-color .15s}
.td-item[open]{border-color:var(--line-2);background:#181e2a}
.td-item summary{list-style:none;cursor:pointer;padding:11px 13px;display:flex;align-items:center;gap:10px}
.td-item summary::-webkit-details-marker{display:none}
.td-item summary .td-t{font:600 12.5px/1.25 var(--sans);color:var(--text);flex:1;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.td-item summary .td-sub{display:block;font:400 11px/1.3 var(--mono);color:var(--muted);margin-top:2px}
.td-item summary::after{content:"›";color:var(--muted);font:700 16px/1 var(--sans);transition:transform .15s}
.td-item[open] summary::after{transform:rotate(90deg);color:var(--accent-2)}
.td-det{padding:0 13px 12px;border-top:1px solid var(--line);padding-top:10px;font-size:12px;color:var(--text-2);display:grid;gap:6px}
.td-det .td-meta{display:flex;justify-content:space-between;gap:8px;font-family:var(--mono);font-size:11.5px}
.td-det .btn{justify-content:center;width:100%;margin-top:4px}
/* world map + live attack arcs (dark obsidian dotted cyber map, pure CSS/SVG, zero JS) */
.map{padding:12px 16px 14px}
.map svg{display:block;width:100%;height:auto;background:#0b0e14;border:1px solid var(--line);border-radius:9px}
.map path.land{stroke:#1d2433;stroke-width:.6;fill:var(--f,#1b2230);transition:fill .15s}
.map path.land:hover{stroke:#60a5fa;stroke-width:1}
.map .arc-bg{fill:none;stroke-width:1.4;opacity:.26}
.map .arc{fill:none;stroke-width:2.1;stroke-linecap:round;stroke-dasharray:7 14;animation:arcflow 2.3s linear infinite}
@keyframes arcflow{from{stroke-dashoffset:42}to{stroke-dashoffset:0}}
.map .beacon-ring{fill:none;stroke-width:1.6;opacity:.85;transform-box:fill-box;transform-origin:center;animation:beacon 2.2s ease-out infinite}
@keyframes beacon{0%{transform:scale(.6);opacity:.95}100%{transform:scale(2.5);opacity:0}}
.map .hub-ring{fill:none;stroke:#38bdf8;stroke-width:1.8;transform-box:fill-box;transform-origin:center;animation:beacon 2.6s ease-out infinite}
@media (prefers-reduced-motion:reduce){.map .arc,.map .beacon-ring,.map .hub-ring{animation:none}}
.map .lg{display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-top:10px;color:var(--muted);font-size:11px}
.map .lg i{display:inline-block;width:22px;height:9px;border-radius:3px;background:var(--f)}
.tbl-countries td{padding:7px 12px}
/* Balanced panel heights & internal scrollboxes on Overview */
.scroll.box.sm{max-height:175px}
.scroll.box.md{max-height:365px}
.panel.stretch{display:flex;flex-direction:column}
.panel.stretch>.body{flex:1;display:flex;flex-direction:column;justify-content:center}
.grid.eq{align-items:stretch}
.grid.eq>.stack{display:flex;flex-direction:column;gap:14px}
.grid.eq>.stack>.panel:last-child{flex:1}
/* Knowledge base */
.kb-list{display:grid;gap:16px}
.kb-body{display:grid;grid-template-columns:minmax(0,1.25fr) minmax(300px,.95fr);gap:20px;padding:16px;align-items:start}
.kb-sum{margin:0 0 10px;color:var(--text-2);font-size:13.5px}
.kb-steps{margin:0 0 12px;padding-left:20px;color:var(--text);font-size:13px;display:grid;gap:6px}
.kb-code{margin:0;padding:11px 13px;border-radius:8px;background:#0f172a;color:#e2e8f0;font:12px/1.55 var(--mono);overflow-x:auto;border:1px solid #1e293b}
.kb-svg{display:block;width:100%;height:auto;border-radius:8px;box-shadow:var(--shadow)}
.kb-badge{display:inline-flex;align-items:center;padding:3px 8px;border-radius:999px;font:700 10px/1 var(--mono);letter-spacing:.08em}
.kb-badge.ok{background:color-mix(in srgb,var(--sev-good) 14%,var(--panel));color:var(--sev-good);border:1px solid color-mix(in srgb,var(--sev-good) 40%,transparent)}
.kb-badge.info{background:var(--accent-dim);color:var(--accent);border:1px solid color-mix(in srgb,var(--accent) 40%,transparent)}
.kb-badge.warn{background:color-mix(in srgb,var(--sev-warning) 14%,var(--panel));color:var(--sev-warning);border:1px solid color-mix(in srgb,var(--sev-warning) 40%,transparent)}
.kb-badge.crit{background:color-mix(in srgb,var(--sev-critical) 12%,var(--panel));color:var(--sev-critical);border:1px solid color-mix(in srgb,var(--sev-critical) 40%,transparent)}
@media (max-width:1000px){.kb-body{grid-template-columns:1fr}}
@media (max-width:1000px){.app{grid-template-columns:1fr}.side{position:static;height:auto;padding:14px}
.side .brand{padding-bottom:10px;margin-bottom:0}.side nav{flex-direction:row;overflow-x:auto;gap:6px}
.nav-grp{flex-direction:row;align-items:center}.nav-lbl{display:none}
.side .foot{display:none}.main{padding:0 16px 32px}.kv{grid-template-columns:1fr}}
"""


def shell(ctx: Ctx, active: str, title: str, subtitle: str, body: str, *, ranges_on: bool = True,
          refresh: int = 0) -> str:
    groups_html = []
    for grp_label, items in nav_groups():
        links = "".join(
            f'<a href="{href}"{" aria-current=page" if key == active else ""}>'
            f'<svg viewBox="0 0 24 24" aria-hidden="true">{ICONS[key]}</svg>{_e(label)}</a>'
            for key, href, label in items)
        groups_html.append(f'<div class="nav-grp"><div class="nav-lbl">{_e(grp_label)}</div>{links}</div>')
    nav_html = "".join(groups_html)
    tabs = ""
    if ranges_on:
        tabs = '<nav class="tabs" aria-label="{}">{}</nav>'.format(
            t("Time range", "Zaman aralığı"),
            "".join(f'<a href="{_e(ctx.here(hours=h, page=""))}"{" aria-current=page" if h == ctx.hours else ""}>{lab}</a>'
                    for h, lab in ranges()))
    flash = ""
    if ctx.flash:
        err = ctx.flash.startswith("!")
        flash = f'<div class="flash{" err" if err else ""}" role="status">{_e(ctx.flash.lstrip("!"))}</div>'
    fresh = ctx.sensor_last and ctx.now - ctx.sensor_last < 3600
    sensor = (f'<span class="dot" style="--c:var({"--sev-good" if fresh else "--sev-low"});display:inline-block;'
              f'margin-right:6px"></span>{t("last event", "son olay")} {_e(_ago(ctx.sensor_last, ctx.now))}')
    meta = f'<meta http-equiv="refresh" content="{int(refresh)}">' if refresh else ""
    return f"""<!doctype html><html lang="{lang()}"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">{meta}
<title>{_e(title)} · AgentMirage</title><style>{CSS}{SHELL_CSS}</style></head><body><div class="app">
<aside class="side">
  <div class="brand">{LOGO}<div><b>AGENT<span class="m">MIRAGE</span></b><span>{t("AI Web Application Firewall", "YZ Web Uygulama Güvenlik Duvarı")}</span></div></div>
  <nav aria-label="{t("Console", "Konsol")}">{nav_html}</nav>
  <div class="foot">{sensor}<br>{t(f"Time ({tz_label()})", f"Saat ({tz_label() if tz_label() != 'UTC+3' else 'TRT'})")}: <span class="num">{_t(ctx.now, '%d.%m %H:%M')}</span></div>
</aside>
<main class="main">
<header class="head"><h1>{_e(title)}<small>{_e(subtitle)}</small></h1>{mode_box(ctx)}{tabs}</header>
{flash}{body}
<footer><span>{t("Only requests that scored are stored · query strings never · 30-day retention", "Yalnız puan alan istekler kaydedilir · sorgu dizgesi saklanmaz · 30 gün saklama")}</span>
<span>{t("Changes apply within 15 s, nothing restarts", "Değişiklikler 15 sn içinde uygulanır, hiçbir şey yeniden başlamaz")}</span></footer>
</main></div></body></html>"""


def mode_box(ctx: Ctx) -> str:
    blocking = ctx.mode == "block"
    pill = (f'<span class="pill"><span class="dot pulse" style="--c:var({"--sev-good" if blocking else "--sev-warning"})"></span>'
            f'{t("BLOCKING ON", "ENGELLEME AKTİF") if blocking else t("OBSERVE MODE", "İZLEME MODU")} ▾</span>')
    if blocking:
        text = t("Observe mode scores and records every request but refuses none. Clients at the block level get "
                 "through again.", "İzleme modunda istekler puanlanır ve kaydedilir ama hiçbiri reddedilmez. Engel "
                 "düzeyindeki istemciler yeniden geçer.")
        button = form(ctx, "mode", t("Switch to observe mode", "İzleme moduna geç"), fields={"value": "observe"})
    else:
        text = t("Block mode answers 403 to a client from the moment it reaches 100 points, for 24 hours; on a site "
                 "with the bot policy, to every declared bot. Hand-blocked addresses are refused in both modes.",
                 "Engelleme modunda 100 puana ulaşan istemciye 24 saat boyunca 403 döner. Bot politikası açık sitede "
                 "kendini bot diye tanıtan her istemci reddedilir. Elle engellenen adresler iki modda da reddedilir.")
        button = form(ctx, "mode", t("Switch to block mode", "Engelleme moduna geç"), fields={"value": "block"},
                      cls="btn danger")
    return f'<details class="mode"><summary>{pill}</summary><div class="drop"><p>{text}</p>{button}</div></details>'


# --------------------------------------------------------------------------------------------------- map

@lru_cache(maxsize=1)
def world() -> dict[str, Any]:
    return json.loads(WORLD.read_text(encoding="utf-8"))


# Dark-mode electric sapphire scale for scored countries on the obsidian cyber map.
MAP_STEPS = ("#172e4f", "#1d4ed8", "#2563eb", "#3b82f6", "#60a5fa")
MAP_BINS = (1, 3, 6, 11, 26)          # lower bounds: 1–2, 3–5, 6–10, 11–25, 26+
_PAIR_RE = re.compile(r"(-?\d+(?:\.\d+)?),(-?\d+(?:\.\d+)?)")
# Coordinates on the 1000x430 Natural Earth projection for small countries omitted from 110m polygons.
SMALL_COORDS: dict[str, tuple[float, float]] = {
    "SG": (788.0, 272.0), "HK": (815.0, 204.0), "MO": (813.0, 205.0),
    "BH": (630.0, 193.0), "MT": (535.0, 152.0), "MC": (515.0, 129.0),
}


@lru_cache(maxsize=1)
def _centroids() -> dict[str, tuple[float, float]]:
    """Mainland centroid (x, y) per ISO country code from world.json's largest polygon."""
    out = dict(SMALL_COORDS)
    for c in world()["countries"]:
        parts = [p for p in c["d"].split("M") if p.strip()]
        best_pts: list[tuple[float, float]] = []
        for part in parts:
            pts = [(float(x), float(y)) for x, y in _PAIR_RE.findall(part)]
            if len(pts) > len(best_pts):
                best_pts = pts
        if best_pts:
            xs = [p[0] for p in best_pts]
            ys = [p[1] for p in best_pts]
            out[c["c"]] = ((min(xs) + max(xs)) / 2, (min(ys) + max(ys)) / 2)
    return out


def map_fill(n: int) -> str | None:
    if n <= 0:
        return None
    step = max(i for i, lo in enumerate(MAP_BINS) if n >= lo)
    return MAP_STEPS[step]


def world_map(rows: list[dict[str, Any]], recent: list[dict[str, Any]] | None = None,
              now: float | None = None) -> str:
    w = world()
    by = {r["country"]: r for r in rows}
    tr = lang() == "tr"
    paths = []
    for c in w["countries"]:
        r = by.get(c["c"])
        n = r["clients"] if r else 0
        fill = map_fill(n)
        name = c["tr"] if tr else c["n"]
        tip = name + (t(f" · {n} clients · {r['events']} events", f" · {n} istemci · {r['events']} olay") if r else
                      t(" · none", " · yok"))
        style = f' style="--f:{fill}"' if fill else ""
        paths.append(f'<path class="land" d="{c["d"]}"{style}><title>{_e(tip)}</title></path>')

    # Live animated attack arcs from recent attacking countries to the shield location (pure SVG/CSS).
    pts = _centroids()
    home_code = (env("MAP_HOME", "TR") or "TR").upper()
    hx, hy = pts.get(home_code, (585.0, 145.0))
    sev_color = {"block": "#dc2626", "suspect": "#ea580c", "watch": "#d97706", "none": "#0284c7"}
    live_by_cc: dict[str, dict[str, Any]] = {}
    for ev in recent or []:
        cc = (ev.get("country") or "").upper()
        if not cc or cc not in pts or cc in live_by_cc:
            continue
        live_by_cc[cc] = ev
        if len(live_by_cc) >= 12:
            break

    overlays: list[str] = []
    for i, (cc, ev) in enumerate(live_by_cc.items()):
        ox, oy = pts[cc]
        col = sev_color.get(ev.get("level") or "none", "#dc2626")
        tip = f"{ev.get('ip', '')} ({cc}) → {ev.get('site', '')} · {ev.get('level', '')}"
        if cc != home_code:
            mx = (ox + hx) / 2
            dist = math.hypot(hx - ox, hy - oy)
            my = min(oy, hy) - min(95.0, max(24.0, dist * 0.24))
            d_arc = f"M{ox:.1f},{oy:.1f} Q{mx:.1f},{my:.1f} {hx:.1f},{hy:.1f}"
            delay = f"{(i * 0.22):.2f}s"
            overlays.append(
                f'<path class="arc-bg" d="{d_arc}" stroke="{col}"/>'
                f'<path class="arc" d="{d_arc}" stroke="{col}" style="animation-delay:{delay}"><title>{_e(tip)}</title></path>'
            )
        overlays.append(
            f'<circle class="beacon-ring" cx="{ox:.1f}" cy="{oy:.1f}" r="5.5" stroke="{col}" style="animation-delay:{(i * 0.25):.2f}s"/>'
            f'<circle cx="{ox:.1f}" cy="{oy:.1f}" r="3.4" fill="{col}" stroke="#fff" stroke-width="1"><title>{_e(tip)}</title></circle>'
        )
    if live_by_cc:
        overlays.append(
            f'<circle class="hub-ring" cx="{hx:.1f}" cy="{hy:.1f}" r="7"/>'
            f'<circle cx="{hx:.1f}" cy="{hy:.1f}" r="4.5" fill="#0284c7" stroke="#fff" stroke-width="1.4">'
            f'<title>{_e(t(f"AgentMirage Shield ({home_code})", f"AgentMirage Kalkanı ({home_code})"))}</title></circle>'
        )

    labels = ["1–2", "3–5", "6–10", "11–25", "26+"]
    legend = "".join(f'<span><i style="--f:{col}"></i> {lab}</span>' for col, lab in zip(MAP_STEPS, labels))
    live_note = (
        f'<span class="chip on" style="margin-left:auto;font-size:10px;padding:3px 8px">'
        f'<span class="dot pulse" style="--c:var(--sev-critical);width:6px;height:6px"></span>'
        f'{_e(t(f"{len(live_by_cc)} live attack vectors → {home_code}", f"{len(live_by_cc)} canlı saldırı hattı → {home_code}"))}</span>'
        if live_by_cc else ""
    )
    unmapped = [r for r in rows if r["country"] not in {c["c"] for c in w["countries"]}]
    extra = ""
    if unmapped:
        extra = " · " + t("not on the map: ", "haritada yok: ") + ", ".join(
            f'{_e(r["country"])} ({r["clients"]})' for r in unmapped[:6])
    return (f'<div class="map"><svg viewBox="0 0 {w["width"]:g} {w["height"]:g}" role="img" '
            f'aria-label="{_e(t("Clients by country", "Ülkelere göre istemciler"))}">'
            f'<defs><pattern id="am-dots" width="6" height="6" patternUnits="userSpaceOnUse">'
            f'<circle cx="2" cy="2" r="1.15" fill="rgba(148,163,184,0.16)"/></pattern></defs>'
            f'<rect width="100%" height="100%" fill="url(#am-dots)"/>'
            f'{"".join(paths)}<g class="live-arcs">{"".join(overlays)}</g></svg>'
            f'<div class="lg">{t("Clients:", "İstemci:")} {legend}<span>{extra}</span>{live_note}</div></div>')


# Too small for the 110m map, but common in traffic: named in the table all the same.
SMALL_COUNTRIES = {
    "SG": ("Singapore", "Singapur"), "HK": ("Hong Kong", "Hong Kong"), "MO": ("Macau", "Makao"),
    "BH": ("Bahrain", "Bahreyn"), "MT": ("Malta", "Malta"),
    "MC": ("Monaco", "Monako"), "LI": ("Liechtenstein", "Lihtenştayn"), "AD": ("Andorra", "Andorra"),
    "SM": ("San Marino", "San Marino"), "MV": ("Maldives", "Maldivler"), "MU": ("Mauritius", "Mauritius"),
    "SC": ("Seychelles", "Seyşeller"), "GI": ("Gibraltar", "Cebelitarık"), "IM": ("Isle of Man", "Man Adası"),
    "JE": ("Jersey", "Jersey"), "GG": ("Guernsey", "Guernsey"), "BB": ("Barbados", "Barbados"),
}


def country_table(rows: list[dict[str, Any]], limit: int = 10) -> str:
    if not rows:
        return _empty(t("No country data.", "Ülke bilgisi yok."))
    names = {c["c"]: (c["tr"] if lang() == "tr" else c["n"]) for c in world()["countries"]}
    names.update({c: (tr if lang() == "tr" else en) for c, (en, tr) in SMALL_COUNTRIES.items()})

    def cell(code: str) -> str:
        link = f'<a class="ipl" href="/events?{urlencode({"country": code})}">'
        if code in names:
            return f'{link}{_e(names[code])}</a> <span class="muted mono">{_e(code)}</span>'
        return f'{link}<span class="mono">{_e(code)}</span></a>'      # unknown name: the code once, not twice
    body = "".join(
        f'<tr><td>{cell(r["country"])}</td><td class="num">{r["clients"]}</td>'
        f'<td class="num">{r["events"]}</td><td class="num">{r["refused"] or 0}</td></tr>' for r in rows[:limit])
    heads = [t("Country", "Ülke"), t("Clients", "İstemci"), t("Events", "Olay"), t("Refused", "Reddedilen")]
    return ("<div class='scroll'><table class='tbl-countries'><thead><tr>" + "".join(f"<th>{h}</th>" for h in heads)
            + f"</tr></thead><tbody>{body}</tbody></table></div>")


# --------------------------------------------------------------------------------------------------- pages

def kpis(s: dict[str, Any], soc: dict[str, Any], ref: dict[str, int], manual: int) -> str:
    lv = s["levels"]
    tiles = [
        (t("Block level", "Engel düzeyi"), lv["block"], t("clients ≥100 pts", "≥100 puanlı istemci"), "--sev-critical"),
        (t("Suspect", "Şüpheli"), lv["suspect"], t("clients ≥60 pts", "≥60 puanlı istemci"), "--sev-serious"),
        (t("Refused", "Reddedilen"), ref["requests"], t(f"requests from {ref['ips']} clients", f"istek, {ref['ips']} istemciden"), "--sev-critical"),
        (t("Declared bots", "Kendini bot diye tanıtan"), ref["bots"], t("clients", "istemci"), "--sev-warning"),
        (t("Scored events", "Puanlanan olay"), soc["events"], t("requests that hit a rule", "kural tetikleyen istek"), "--accent"),
        (t("Hand-blocked", "Elle engellenen"), manual, t("addresses now", "şu anki adres"), "--accent"),
    ]
    return '<div class="kpis">' + "".join(
        f'<div class="kpi" style="--c:var({c})"><div class="k"><span class="dot" style="--c:var({c})"></span>{_e(k)}</div>'
        f'<div class="v">{v}</div><div class="s">{_e(sub)}</div></div>' for k, v, sub, c in tiles) + "</div>"


def result_name(result: str) -> str:
    return {"refused": t("Blocked", "Engellendi"), "passed": t("Passed", "Geçti"), "trap": t("Trapped", "Tuzağa düştü")}[result]


def result_chip(r: dict[str, Any]) -> str:
    """Blocked, passed or trapped in words, with what the client got underneath."""
    res, status = store.outcome(r), r["status"] or 0
    if res == "refused":
        got = t("access denied", "erişim reddedildi")
    elif res == "trap":
        got = t("fake answer", "sahte yanıt")
    elif status == 404:
        got = t("no such page", "sayfa yok")
    elif status == 429:
        got = t("rate limited", "hız sınırı")
    elif status >= 500:
        got = t("site error", "site hatası")
    elif 300 <= status < 400:
        got = t("redirect", "yönlendirme")
    elif status >= 400:
        got = t("rejected by the site", "site kabul etmedi")
    else:
        got = t("answered", "yanıt verildi")
    glyph = {"refused": "✕", "passed": "→", "trap": "◎"}[res]
    return (f"<span class='res {res}'><span aria-hidden='true'>{glyph}</span>{_e(result_name(res))}</span>"
            f"<div class='muted' style='font-size:11px;margin-top:3px;white-space:nowrap'>{_e(status)} · {_e(got)}</div>")


def feed(ctx: Ctx, rows: list[dict[str, Any]], limit: int = 40) -> str:
    if not rows:
        return _empty(t("No scored requests in this range.", "Bu aralıkta puanlanan istek yok."))
    out = []
    for r in rows[:limit]:
        rules = "".join(f'<a class="tag" href="/events?{urlencode({"rule": x})}">{_e(x)}</a>'
                        for x in json.loads(r.get("scored") or "[]"))
        out.append(
            f"<tr><td class='time' title='{_e(_t(r['ts'], '%d.%m.%Y %H:%M:%S'))}'>{_e(_t(r['ts'], '%d.%m %H:%M:%S'))}</td>"
            f"<td>{result_chip(r)}</td><td>{sev_chip(r['level'])}</td><td>{link_ip(r['ip'])}"
            f"<div class='muted mono' style='font-size:11px'>{_e(r.get('country') or '')}</div></td>"
            f"<td style='white-space:nowrap'>{_e(r['site'])}</td>"
            f"<td><div class='path' title='{_e(r['path'])}'><span class='code'>{_e(r['method'])}</span> {_e(r['path'])}</div>"
            f"<div class='ua muted' style='max-width:520px;-webkit-line-clamp:1' title='{_e(r.get('ua'))}'>{_e(r.get('ua') or '')}</div></td>"
            f"<td><div class='tags'>{rules}</div></td></tr>")
    heads = [t("Time", "Zaman"), t("Result", "Sonuç"), t("Severity", "Önem"), t("Source", "Kaynak"), "Site",
             t("Request", "İstek"), t("Rules", "Kurallar")]
    return ("<div class='scroll'><table class='feed'><thead><tr>" + "".join(f"<th>{h}</th>" for h in heads) +
            f"</tr></thead><tbody>{''.join(out)}</tbody></table></div>")


def threat_detections(ctx: Ctx, recent: list[dict[str, Any]], limit: int = 6) -> str:
    """Zero-JS collapsible Threat Detection alert cards (first item expanded by default)."""
    if not recent:
        return _empty(t("No active detections in this range.", "Bu aralıkta etkin tehdit tespiti yok."))
    cards = []
    for idx, r in enumerate(recent[:limit]):
        rules = json.loads(r.get("scored") or "[]")
        primary = rules[0] if rules else (r.get("category") or "event")
        sev = SEVERITY.get(r["level"], SEVERITY["none"])
        is_open = " open" if idx == 0 else ""
        cards.append(
            f'<details class="td-item"{is_open}>'
            f'<summary><span class="dot" style="--c:var({sev["var"]})"></span>'
            f'<span class="td-t">{_e(primary)}<span class="td-sub">{_e(_ago(r["ts"], ctx.now))} · {_e(r["ip"])}</span></span>'
            f'</summary>'
            f'<div class="td-det">'
            f'<div class="td-meta"><span class="muted">{t("Target", "Hedef")}</span><span>{_e(r["site"])}</span></div>'
            f'<div class="td-meta"><span class="muted">{t("Path", "Yol")}</span><span style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap;max-width:190px">{_e(r["method"])} {_e(r["path"])}</span></div>'
            f'<div class="td-meta"><span class="muted">{t("Severity", "Önem")}</span><span>{sev_chip(r["level"])}</span></div>'
            f'<a class="btn small" href="/client?{urlencode({"ip": r["ip"]})}">{t("More details →", "Ayrıntılar →")}</a>'
            f'</div></details>'
        )
    return f'<div class="scroll box md" style="border-top:0"><div class="td-list">{"".join(cards)}</div></div>'


def overview(ctx: Ctx, s: dict[str, Any], soc: dict[str, Any], countries: list[dict[str, Any]],
             ref: dict[str, int], manual: int) -> str:
    rng = dict(ranges()).get(ctx.hours, f"{ctx.hours} h")
    rules = [(r["rule"], r["n"]) for r in s["rules"][:10]]
    cats = [(cat_label(c["category"]), c["n"]) for c in soc["categories"]]
    ct_box = country_table(countries).replace("<div class='scroll'>", "<div class='scroll box md'>", 1)
    actors_box = actors(ctx, s).replace("<div class='scroll'>", "<div class='scroll box md'>", 1)
    rules_box = f"<div class='scroll box sm'>{_bars(rules, t('No rule triggered.', 'Tetiklenen kural yok.'), mono=True)}</div>"
    cats_box = f"<div class='scroll box sm'>{_bars(cats, t('No classified clients.', 'Sınıflandırılmış istemci yok.'))}</div>"
    body = f"""{_posture(s, soc)}
{kpis(s, soc, ref, manual)}
<div class="grid eq">
  {_panel(t("Live attack map", "Canlı saldırı haritası"), world_map(countries, s["recent"], ctx.now), "c8 stretch", t(f"live vectors & scored origins · {rng}", f"canlı saldırı hatları ve kaynaklar · {rng}"))}
  {_panel(t("Threat detection", "Tehdit tespiti"), threat_detections(ctx, s["recent"]), "c4", t("live alerts", "canlı uyarılar"))}
</div>
<div class="grid eq">
  {_panel(t("Event timeline", "Olay zaman çizelgesi"), _timeline(soc), "c8 stretch", t("by severity", "önem düzeyine göre"))}
  {_panel(t("Top countries", "En çok gelen ülkeler"), ct_box, "c4", rng)}
</div>
<div class="grid eq">
  {_panel(t("Riskiest clients", "En riskli istemciler"), actors_box, "c8", t("by score, top 15", "puana göre, ilk 15"))}
  <div class="c4 stack">
    {_panel(t("Threat classes", "Tehdit sınıfları"), cats_box, "", t("clients", "istemci"))}
    {_panel(t("Top rules", "En sık kurallar"), rules_box, "", "")}
  </div>
</div>
<div class="grid eq">
  {_panel(t("Latest events", "Son olaylar"), feed(ctx, s["recent"], 12).replace("<div class='scroll'>", "<div class='scroll box md'>", 1) +
    f'<div class="pager"><a href="/events?{urlencode({"hours": ctx.hours})}">{t("All events →", "Tüm olaylar →")}</a></div>', "c8", "")}
  {_panel(t("AI framework watchlist", "YZ çerçevesi izleme listesi"), _watchlist(soc, ctx.now), "c4", rng)}
</div>"""
    return shell(ctx, "overview", t("Overview", "Genel bakış"),
                 t("What reached the sites and what the shield did", "Sitelere ne geldi, kalkan ne yaptı"),
                 body, refresh=30)


def actors(ctx: Ctx, s: dict[str, Any], limit: int = 15) -> str:
    html = _actors({**s, "top": s["top"][:limit]}, ctx.now)
    for c in s["top"][:limit]:   # make the IP cells links (the values are escaped the same way in both)
        cell = f"<td class='mono'>{_e(c['ip'])}"
        html = html.replace(cell, f"<td>{link_ip(c['ip'])}", 1)
    return html


def events_page(ctx: Ctx, rows: list[dict[str, Any]], total: int, filters: dict[str, str], sites: list[str],
                page: int, per_page: int) -> str:
    def sel(name: str, options: list[tuple[str, str]], label: str) -> str:
        opts = "".join(f'<option value="{_e(v)}"{" selected" if filters.get(name) == v else ""}>{_e(lab)}</option>'
                       for v, lab in [("", label), *options])
        return f'<select name="{name}" aria-label="{_e(label)}">{opts}</select>'
    keep = f'<input type="hidden" name="hours" value="{ctx.hours}">'
    export_q = urlencode({k: v for k, v in {**filters, "hours": str(ctx.hours)}.items() if v})

    # Quick-filter presets for 1-click WAF triage
    presets = [
        (t("Blocked (403)", "Engellendi (403)"), {"result": "refused"}, filters.get("result") == "refused"),
        (t("Trapped", "Tuzağa düşen"), {"result": "trap"}, filters.get("result") == "trap"),
        (t("Critical", "Kritik"), {"level": "block"}, filters.get("level") == "block"),
        ("POST", {"method": "POST"}, filters.get("method", "").upper() == "POST"),
        (t("4xx errors", "4xx hataları"), {"status": "4xx"}, filters.get("status", "").lower() == "4xx"),
        (t("Feed markers", "Kaynak işaretleri"), {"rule": "feed.*"}, filters.get("rule") == "feed.*"),
    ]
    qchips = (
        '<div class="qchips"><span class="muted" style="font-weight:600">' + t("Quick filters:", "Hızlı süzgeç:") + '</span>'
        + "".join(
            f'<a class="qchip{" on" if active else ""}" href="/events?{urlencode({"hours": ctx.hours, **({} if active else params)})}">{_e(lbl)}</a>'
            for lbl, params, active in presets)
        + f'<span class="spacer">'
        + f'<a class="btn small" href="/events/export.csv?{export_q}">↓ CSV</a>'
        + f'<a class="btn small" href="/events/export.jsonl?{export_q}">↓ JSONL</a>'
        + '</span></div>'
    )

    search_form = (
        f'<form method="get" action="/events">{keep}'
        + '<div class="searchbar">'
        + f'<input class="q" type="search" name="q" value="{_e(filters.get("q", ""))}" '
        + f'placeholder="{_e(t("Search path, User-Agent, IP, rule, or site…", "Yol, User-Agent, IP, kural veya site ara…"))}">'
        + f'<button class="btn primary" type="submit">{t("Search", "Ara")}</button>'
        + f'<a class="btn" href="/events?hours={ctx.hours}">{t("Reset", "Sıfırla")}</a>'
        + '</div>'
        + '<div class="filters">'
        + sel("result", [(x, result_name(x)) for x in store.OUTCOMES], t("All results", "Tüm sonuçlar"))
        + sel("site", [(x, x) for x in sites], t("All sites", "Tüm siteler"))
        + sel("level", [(lv, SEVERITY[lv]["label"]) for lv in LEVELS], t("All severities", "Tüm önem düzeyleri"))
        + sel("method", [(m, m) for m in ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD")], t("Method", "Metot"))
        + sel("status", [("403", "403"), ("404", "404"), ("429", "429"), ("2xx", "2xx"), ("4xx", "4xx"), ("5xx", "5xx")], t("Status", "Durum"))
        + f'<input type="text" name="ip" value="{_e(filters.get("ip", ""))}" placeholder="IP" size="15">'
        + f'<input type="text" name="rule" value="{_e(filters.get("rule", ""))}" placeholder="{_e(t("rule id", "kural kimliği"))}" size="18">'
        + f'<input type="text" name="country" value="{_e(filters.get("country", ""))}" placeholder="{_e(t("country", "ülke"))}" size="8">'
        + '</div></form>'
    )
    note = ('<p class="note">' + t(
        "Blocked: AgentMirage refused the request (403). Passed: the site answered it. Trapped: a deception trap answered. "
        "Same rule is logged once per IP every 10 min; repeats are counted in daily summaries.",
        "Engellendi: AgentMirage isteği reddetti (403). Geçti: isteği site yanıtladı. Tuzağa düştü: yanıtı tuzak verdi. "
        "Aynı kural IP başına 10 dakikada bir yazılır; tekrarlar günlük özette sayılır.") + "</p>")
    pages = max(1, math.ceil(total / per_page))
    prev = f'<a href="{_e(ctx.here(page=page - 1))}">← {t("newer", "daha yeni")}</a>' if page > 1 else ""
    nxt = f'<a href="{_e(ctx.here(page=page + 1))}">{t("older", "daha eski")} →</a>' if page < pages else ""
    pager = f'<div class="pager">{prev}<span>{t(f"page {page} of {pages} · {total} events", f"sayfa {page}/{pages} · {total} olay")}</span>{nxt}</div>'
    body = f'<div class="grid">{_panel(t("WAF event log", "WAF olay günlüğü"), search_form + qchips + note + feed(ctx, rows, per_page) + pager, "c12", t(f"{total} matching", f"{total} eşleşme"))}</div>'
    return shell(ctx, "events", t("Events & logs", "Olaylar ve loglar"),
                 t("Search, filter, and export scored WAF requests", "Puanlanan WAF isteklerini arayın, süzün ve dışa aktarın"), body)


def clients_page(ctx: Ctx, s: dict[str, Any], subnets: list[dict[str, Any]] | None = None,
                 fingerprints: list[dict[str, Any]] | None = None) -> str:
    extra = ""
    if subnets or fingerprints:
        sub_html = _empty(t("No coordinated /24 or /48 subnet bursts in this range.", "Bu aralıkta koordineli /24 veya /48 alt ağ saldırısı yok."))
        if subnets:
            srows = "".join(
                f"<tr><td class='mono'><b>{_e(c['subnet'])}</b></td><td class='num'>{c['count']}</td>"
                f"<td class='num'>{c['blocked']}</td><td>{_e(', '.join(c['countries']) or '—')}</td>"
                f"<td class='muted' style='font-size:12px'>{_e(', '.join(c['categories']) or '—')}</td></tr>"
                for c in subnets[:10])
            sub_html = (f"<div class='scroll'><table><thead><tr><th>{t('Subnet', 'Alt ağ')}</th>"
                        f"<th>{t('IPs', 'IP')}</th><th>{t('Blocked', 'Engelli')}</th><th>{t('Countries', 'Ülkeler')}</th>"
                        f"<th>{t('Classes', 'Sınıflar')}</th></tr></thead><tbody>{srows}</tbody></table></div>")
        fp_html = _empty(t("No rotating-IP header fingerprint clusters detected.", "Dönen IP'li başlık parmak izi kümesi görülmedi."))
        if fingerprints:
            frows = "".join(
                f"<tr><td class='mono' style='font-size:11.5px'><b>{_e(f['hfp'])}</b>"
                f"<div class='ua muted' style='max-width:300px;-webkit-line-clamp:1'>{_e(f.get('sample_ua') or '')}</div></td>"
                f"<td class='num'>{f['ips']}</td><td class='num'>{f['events']}</td><td class='num'>{f['refused'] or 0}</td></tr>"
                for f in fingerprints[:10])
            fp_html = (f"<div class='scroll'><table><thead><tr><th>{t('Fingerprint', 'Parmak izi')}</th><th>{t('Distinct IPs', 'Farklı IP')}</th>"
                       f"<th>{t('Events', 'Olay')}</th><th>{t('Refused', '403')}</th></tr></thead><tbody>{frows}</tbody></table></div>")
        extra = (f'<div class="grid">'
                 f'{_panel(t("Coordinated subnet campaigns", "Koordineli alt ağ kampanyaları"), sub_html, "c6", t("≥3 suspect/blocked IPs", "≥3 şüpheli/engelli IP"))}'
                 f'{_panel(t("Header fingerprint clusters", "Başlık parmak izi kümeleri"), fp_html, "c6", t("shared HTTP fingerprint", "ortak HTTP parmak izi"))}'
                 f'</div>')
    body = f'{extra}<div class="grid">{_panel(t("Clients above the watch level", "İzleme düzeyinin üstündeki istemciler"), actors(ctx, s, 50), "c12", t("top 50 by score", "puana göre ilk 50"))}</div>'
    return shell(ctx, "clients", t("Clients", "İstemciler"),
                 t("Open one to see its requests and act on it", "İsteklerini görmek ve işlem yapmak için birini açın"), body)


def client_page(ctx: Ctx, ip: str, c: dict[str, Any] | None, state: dict[str, Any]) -> str:
    acts = []
    if state.get("crawler"):
        acts.append(f'<span class="chip on">{_e(t("verified crawler: ", "doğrulanmış tarayıcı: ") + state["crawler"])}</span>'
                    f'<span class="muted" style="font-size:12px">{t("its requests are not scored any more", "istekleri artık puanlanmıyor")}</span>')
    if state["allowed"]:
        acts.append(f'<span class="chip on">{t("on the allow list", "izin listesinde")}</span>')
        if state["allowed_here"]:
            acts.append(form(ctx, "allow_remove", t("Remove from allow list", "İzin listesinden çıkar"),
                             fields={"value": ip}, cls="btn small"))
    else:
        acts.append(form(ctx, "allow_add", t("Allow (never score)", "İzin ver (hiç puanlama)"),
                         fields={"value": ip}, cls="btn small"))
    if state["blocked_until"]:
        until = (t("for good", "süresiz") if state["blocked_until"] > ctx.now + 3e8
                 else _t(state["blocked_until"], "%d.%m.%Y %H:%M"))
        acts.append(f'<span class="chip off">{t("hand-blocked until", "elle engelli:")} {_e(until)}</span>')
        acts.append(form(ctx, "unblock", t("Lift the block", "Engeli kaldır"), fields={"value": ip}, cls="btn small"))
    else:
        opts = "".join(f'<option value="{h}">{_e(t(*lab))}</option>' for h, lab in BLOCK_FOR)
        acts.append(form(ctx, "block", t("Block", "Engelle"), fields={"value": ip}, cls="btn small danger",
                         extra=f'<select name="hours" aria-label="{_e(t("for how long", "ne kadar süre"))}">{opts}</select>'))
    acts.append(form(ctx, "clear", t("Reset score", "Puanı sıfırla"), fields={"value": ip}, cls="btn small",
                     title=t("Points and the 24 h block window start from zero; later requests count again.",
                             "Puan ve 24 saatlik engel penceresi sıfırlanır, sonraki istekler yeniden sayılır.")))
    actions = f'<div class="body rowact">{"".join(acts)}</div>'
    if state.get("shared"):
        actions = ('<p class="note">' + t(
            f"Shared address ({_e(state['shared'])}): many unrelated clients arrive from it. Points do not add up here; "
            "in block mode each request is refused or passed on its own. Blocking it by hand locks all of them out.",
            f"Ortak adres ({_e(state['shared'])}): birbiriyle ilgisiz birçok istemci buradan gelir. Burada puan birikmez; "
            "engelleme modunda her istek tek başına reddedilir ya da geçer. Elle engellersen hepsini kapatırsın.")
            + "</p>") + actions
    if c is None:
        info = _empty(t("No scored request from this address in the last 30 days.",
                        "Bu adresten son 30 günde puan alan istek yok."))
        body = f'<div class="grid">{_panel(t("Actions", "İşlemler"), actions, "c12", "")}{_panel(t("Record", "Kayıt"), info, "c12", "")}</div>'
    else:
        dl = [(t("Level", "Düzey"), sev_chip(c["max_level"])), (t("Score", "Puan"), f'<span class="num">{round(c["points"])}</span>'),
              (t("Result", "Sonuç"), _e(" · ".join(f"{result_name(k)}: {n}" for k in store.OUTCOMES
                                                  if (n := sum(store.outcome(e) == k for e in c["events"]))) or "—")),
              (t("Class", "Sınıf"), _e(cat_label(c["category"]))),
              (t("Country", "Ülke"), _e(c.get("country") or "—")), (t("Sites", "Siteler"), _e(c["sites"])),
              (t("First seen", "İlk görülme"), _e(_t(c["first_seen"], "%d.%m.%Y %H:%M"))),
              (t("Last seen", "Son görülme"), _e(_t(c["last_seen"], "%d.%m.%Y %H:%M"))),
              ("User-Agent", f'<span class="ua" style="max-width:none">{_e(c.get("last_ua") or "")}</span>')]
        if c["frameworks"]:
            dl.insert(4, (t("Frameworks", "Çerçeveler"), "".join(f'<span class="tag fw">{_e(f)}</span>' for f in c["frameworks"])))
        kv = '<dl class="kv body">' + "".join(f"<dt>{k}</dt><dd>{v}</dd>" for k, v in dl) + "</dl>"
        rules = _bars([(r["rule"], r["n"]) for r in c["rules"]], t("No rule.", "Kural yok."), mono=True)
        rows = [dict(e, ip=ip, country=c.get("country")) for e in c["events"]]
        body = f"""<div class="grid">{_panel(t("Client", "İstemci"), kv, "c8", "")}
<div class="c4 stack">{_panel(t("Actions", "İşlemler"), actions, "", "")}{_panel(t("Rules it triggered", "Tetiklediği kurallar"), rules, "", "")}</div></div>
<div class="grid">{_panel(t("Its requests", "İstekleri"), feed(ctx, rows, 200), "c12", t("last 200", "son 200"))}</div>"""
    return shell(ctx, "clients", ip, t("One client", "Tek istemci"), body, ranges_on=False)


def rules_page(ctx: Ctx, rules: list[dict[str, Any]], sites: dict[str, dict[str, Any]], hits: dict[tuple[str, str], int]) -> str:
    names = list(sites)
    heads = ([t("Rule", "Kural"), t("Class", "Sınıf"), t("Points", "Puan")]
             + [f"{_e(n)}" for n in names])
    rows = []
    for r in rules:
        cells = []
        for n in names:
            on = r["id"] not in sites[n]["disable"]
            count = hits.get((n, r["id"]), 0)
            cells.append(f"<td><div class='rowact'>{toggle(ctx, 'rule', on, {'site': n, 'rule': r['id']}, t('on', 'açık'), t('off', 'kapalı'))}"
                         f"<span class='muted num' title='{_e(t('matches in range', 'aralıktaki eşleşme'))}'>{count}</span></div></td>")
        note = r.get("note") or ""
        rows.append(f"<tr><td><span class='mono'>{_e(r['id'])}</span><div class='muted' style='font-size:11px;max-width:520px'>{_e(note)}</div></td>"
                    f"<td>{_e(cat_label(r['category']))}</td><td class='num'>{r['score']}</td>{''.join(cells)}</tr>")
    table = ("<div class='scroll'><table><thead><tr>" + "".join(f"<th>{h}</th>" for h in heads) +
             f"</tr></thead><tbody>{''.join(rows)}</tbody></table></div>")
    note = ('<p class="note">' + t("A rule turned off for a site neither scores nor shows there. The count is how often "
                                   "it matched in the chosen range.",
                                   "Bir sitede kapatılan kural orada puan vermez ve görünmez. Sayı, seçili aralıkta kaç "
                                   "kez eşleştiği.") + "</p>")
    body = f'<div class="grid">{_panel(t("Detection rules", "Tespit kuralları"), note + table, "c12", t(f"{len(rules)} rules", f"{len(rules)} kural"))}</div>'
    return shell(ctx, "rules", t("Rules", "Kurallar"), t("Turn rules on or off per site", "Kuralları site başına aç ya da kapat"), body)


def _kind_label(kind: str) -> str:
    return {"browser": t("browser (or posing as one)", "tarayıcı (ya da öyle görünen)"), "empty": t("no User-Agent", "User-Agent yok"),
            "crawler": t("verified crawler", "doğrulanmış arama tarayıcısı"), "preview": t("link preview", "bağlantı önizlemesi"),
            "bot": t("other declared bot", "kendini bot diye tanıtan"), "scanner": t("attack tool", "saldırı aracı"),
            "headless": t("headless browser", "başsız tarayıcı"), "other": t("other", "diğer")}.get(kind, kind)


def _traffic(rows: list[dict[str, Any]]) -> str:
    if not rows:
        return _empty(t("Nothing counted yet; the first numbers come within a minute of the first request.",
                        "Henüz sayım yok; ilk sayılar ilk istekten sonra bir dakika içinde gelir."))
    def n(v: int) -> str:
        return f"<td class='num'>{f'{v:,}'.replace(',', '.') if lang() == 'tr' else f'{v:,}'}</td>"
    cols = ("requests", "refused", "limited", "c1", "c100", "c1000", "c10000")
    heads = ["Site", t("Client", "İstemci"), t("Requests", "İstek"), t("Refused", "Reddedilen"), t("Rate limited", "Hız sınırına takılan"),
             t("Clients", "İstemci/gün"), "≥ 100", "≥ 1.000" if lang() == "tr" else "≥ 1,000", "≥ 10.000" if lang() == "tr" else "≥ 10,000"]
    body = "".join(f"<tr><td class='mono'>{_e(r['site'])}</td><td>{_e(_kind_label(r['kind']))}</td>"
                   + "".join(n(r[c]) for c in cols) + "</tr>" for r in rows)
    since = min(r["since"] for r in rows)
    since = f"{since[8:]}.{since[5:7]}.{since[:4]}"
    note = t(f"Every request since {since}, also those that scored nothing. The last four columns add up each day's "
             "clients: all, and those that made at least that many requests in one day. Addresses are not kept.",
             f"{since} tarihinden beri, puan almayanlar dahil bütün istekler. Son dört sütun her günün istemcilerini toplar: hepsi ve bir günde en az o "
             "kadar istek yapanlar. IP adresleri saklanmaz; kendi ağınız sayılmaz.")
    return (f"<p class='note'>{note}</p><div class='scroll'><table><thead><tr>"
            + "".join(f"<th>{h}</th>" for h in heads) + f"</tr></thead><tbody>{body}</tbody></table></div>")


def bots_page(ctx: Ctx, sites: dict[str, dict[str, Any]], crawlers: list[dict[str, Any]], previews: bool,
              crawl_file: dict[str, Any], traffic: list[dict[str, Any]]) -> str:
    policies = [("block", t("refuse all bots", "tüm botları reddet")),
                ("hostile", t("refuse hostile only", "yalnız kötü niyetlileri reddet")),
                ("allow", t("allow bots", "botlara izin ver"))]
    names = dict(policies)
    site_rows = "".join(
        f"<tr><td class='mono'>{_e(n)}<div class='muted' style='font-size:11px'>{_e(', '.join(v['hosts']))}</div></td>"
        f"<td>{choice(ctx, 'site_bots', v['bots'], {'site': n}, policies)}</td>"
        f"<td class='muted'>{_e(t('config: ', 'yapılandırma: ') + names[v['base_bots']])}</td></tr>" for n, v in sites.items())
    site_tbl = ("<p class='note'>" + t("On a site that refuses bots, every client whose User-Agent says it is automated is "
                                       "refused in block mode, except the crawlers and previews below, and so is every request for .env, .git or an admin panel. Use "
                                       "“hostile only” for an API, whose real clients are programs too: curl, Python and "
                                       "an empty User-Agent pass; attack tools, copies of a crawler and requests for "
                                       ".env, .git or admin panels do not.",
                                       "Botları reddeden bir sitede, User-Agent'ı otomatik olduğunu söyleyen her istemci "
                                       "engelleme modunda reddedilir. Aşağıdaki tarayıcılar ve önizlemeler hariç. .env, .git ya da yönetim paneli arayan her istek de reddedilir. API "
                                       "için “yalnız kötü niyetlileri reddet”i seçin, onun gerçek istemcileri de program: "
                                       "curl, Python ve boş User-Agent geçer; saldırı araçları, sahte arama motorları ve "
                                       ".env, .git ya da yönetim paneli arayanlar geçmez.") + "</p>"
                f"<div class='scroll'><table><thead><tr><th>Site</th><th>{t('Bot policy', 'Bot politikası')}</th><th></th></tr></thead><tbody>{site_rows}</tbody></table></div>")
    ranges_ = crawl_file.get("ranges") or {}
    checked = crawl_file.get("ranges_checked") or {}
    rdns = crawl_file.get("rdns") or {}
    crow = []
    for c in crawlers:
        count = len(ranges_.get(c["name"], []))
        confirmed = sum(1 for v in rdns.values() if v.get("crawler") == c["name"])
        how = []
        if c["ranges"]:
            how.append(t(f"{count} published ranges", f"{count} yayımlanmış aralık")
                       + (f" · {_e(_ago(checked.get(c['name']), ctx.now))}" if checked.get(c["name"]) else
                          " · " + t("not fetched yet", "henüz indirilmedi")))
        if c["rdns"]:
            how.append(t(f"reverse DNS ({', '.join(c['rdns'])}): {confirmed} confirmed",
                         f"ters DNS ({', '.join(c['rdns'])}): {confirmed} doğrulanmış"))
        crow.append(f"<tr><td><b>{_e(c['name'])}</b><div class='muted mono' style='font-size:11px;max-width:460px;word-break:break-all'>{_e(c['user_agent'])}</div></td>"
                    f"<td class='muted' style='font-size:12px'>{'<br>'.join(_e(h) for h in how)}</td>"
                    f"<td>{toggle(ctx, 'crawler', c['on'], {'name': c['name']}, t('passes', 'geçer'), t('refused', 'reddedilir'))}</td></tr>")
    crawl_tbl = ("<p class='note'>" + t("A crawler passes only from its operator's own addresses and is never scored, on any "
                                        "site. A copy of its User-Agent from elsewhere is a declared bot.",
                                        "Bir tarayıcı yalnızca kendi şirketinin adreslerinden geçer ve hiçbir sitede "
                                        "puanlanmaz. User-Agent'ını başka yerden kopyalayan sıradan bot sayılır.") + "</p>"
                 f"<div class='scroll'><table><thead><tr><th>{t('Crawler', 'Tarayıcı')}</th><th>{t('Verified by', 'Doğrulama')}</th><th></th></tr></thead><tbody>{''.join(crow)}</tbody></table></div>")
    prev = (f"<div class='body rowact' style='align-items:center'>{toggle(ctx, 'previews', previews, {}, t('pass', 'geçer'), t('refused', 'reddedilir'))}"
            f"<span class='muted' style='font-size:12px'>{t('Telegram, WhatsApp, Slack, Discord, X, Facebook, LinkedIn, Mastodon… fetch the one page someone shared.', 'Telegram, WhatsApp, Slack, Discord, X, Facebook, LinkedIn, Mastodon… yalnızca paylaşılan sayfayı çeker.')}</span></div>")
    updated = crawl_file.get("updated")
    body = f"""<div class="grid">{_panel(t("Sites", "Siteler"), site_tbl, "c12", "")}</div>
<div class="grid">{_panel(t("Verified crawlers", "Doğrulanmış tarayıcılar"), crawl_tbl, "c8", t("list updated ", "liste güncellendi: ") + _ago(updated, ctx.now))}
{_panel(t("Link previews", "Bağlantı önizlemeleri"), prev, "c4", "")}</div>
<div class="grid">{_panel(t("Traffic by kind of client", "İstemci türüne göre trafik"), _traffic(traffic), "c12", t("last 14 days", "son 14 gün"))}</div>"""
    return shell(ctx, "bots", t("Bots & crawlers", "Botlar ve tarayıcılar"),
                 t("Who may crawl the sites", "Siteleri kimler tarayabilir"), body, ranges_on=False)


def settings_page(ctx: Ctx, eff: dict[str, Any], blocks: dict[str, float], history: list[dict[str, Any]],
                  telegram: bool = False, telegram_last: float | None = None,
                  community_submit_url: str = "") -> str:
    mode_txt = (t("Block: clients at 100 points and declared bots (where the policy is on) get 403.",
                  "Engelleme: 100 puana ulaşan istemciler ve (politikanın açık olduğu yerde) botlar 403 alır.")
                if eff["mode"] == "block" else
                t("Observe: everything is scored and recorded, nothing is refused (except hand-blocked addresses).",
                  "İzleme: her şey puanlanır ve kaydedilir, hiçbir şey reddedilmez (elle engellenenler hariç)."))
    mode = (f"<div class='body rowact' style='align-items:center'>"
            f"<div class='segs{' warn' if eff['mode'] == 'block' else ''}'>"
            + ("".join(
                f'<span class="seg on">{_e(lab)}</span>' if eff["mode"] == val else
                form(ctx, "mode", lab, fields={"value": val}, cls="seg")
                for val, lab in (("observe", t("Observe", "İzleme")), ("block", t("Block", "Engelleme")))))
            + f"</div><span class='muted' style='font-size:12px'>{_e(mode_txt)} "
            + _e(t(f"(config: {eff['base_mode']})", f"(yapılandırma: {eff['base_mode']})")) + "</span></div>")
    base_rows = "".join(f"<tr><td class='mono'>{_e(n)}</td><td class='muted'>{t('config file', 'yapılandırma dosyası')}</td><td></td></tr>"
                        for n in eff["allow_base"])
    extra_rows = "".join(
        f"<tr><td class='mono'>{_e(n)}</td><td class='muted'>{t('added here', 'buradan eklendi')}</td>"
        f"<td>{form(ctx, 'allow_remove', t('Remove', 'Çıkar'), fields={'value': n}, cls='btn small')}</td></tr>"
        for n in eff["allow_extra"])
    add = form(ctx, "allow_add", t("Add", "Ekle"), cls="btn primary",
               extra=f'<input type="text" name="value" placeholder="203.0.113.7 {t("or", "ya da")} 203.0.113.0/24" size="30" required>')
    allow = (f"<p class='note'>{t('These addresses are never scored or refused, on any site.', 'Bu adresler hiçbir sitede puanlanmaz ve reddedilmez.')}</p>"
             f"<div class='scroll'><table><tbody>{base_rows}{extra_rows}</tbody></table></div><div class='body'>{add}</div>")
    live = sorted(((ip, u) for ip, u in blocks.items() if u > ctx.now), key=lambda x: x[1])
    brow = "".join(
        f"<tr><td>{link_ip(ip)}</td><td class='muted'>{_e(t('for good', 'süresiz') if u > ctx.now + 3e8 else _t(u, '%d.%m.%Y %H:%M'))}</td>"
        f"<td>{form(ctx, 'unblock', t('Lift', 'Kaldır'), fields={'value': ip}, cls='btn small')}</td></tr>" for ip, u in live)
    opts = "".join(f'<option value="{h}">{_e(t(*lab))}</option>' for h, lab in BLOCK_FOR)
    addb = form(ctx, "block", t("Block", "Engelle"), cls="btn danger",
                extra=f'<input type="text" name="value" placeholder="IP" size="22" required><select name="hours">{opts}</select>')
    blocked = (f"<p class='note'>{t('Refused in both modes until the time shown.', 'Gösterilen zamana kadar iki modda da reddedilir.')}</p>"
               + (f"<div class='scroll'><table><tbody>{brow}</tbody></table></div>" if brow else
                  _empty(t("No address is blocked by hand.", "Elle engellenen adres yok.")))
               + f"<div class='body'>{addb}</div>")
    hrows = "".join(
        f"<tr><td class='time'>{_e(_t(h['t'], '%d.%m.%Y %H:%M:%S'))}</td><td class='mono'>{_e(h['action'])}</td>"
        f"<td>{_e(h['detail'])}</td><td class='mono muted'>{_e(h['who'])}</td></tr>" for h in history[:50])
    hist = (f"<div class='scroll'><table class='feed'><thead><tr><th>{t('Time', 'Zaman')}</th><th>{t('Change', 'Değişiklik')}</th>"
            f"<th>{t('Detail', 'Ayrıntı')}</th><th>{t('From', 'Kaynak')}</th></tr></thead><tbody>{hrows}</tbody></table></div>"
            if hrows else _empty(t("Nothing changed from the console yet.", "Konsoldan henüz bir şey değiştirilmedi.")))
    if telegram:
        tg = (f"<div class='body rowact'><span class='chip on'>{t('connected', 'bağlı')}</span>"
              f"{form(ctx, 'telegram_now', t('Send yesterday’s summary now', 'Dünün özetini şimdi gönder'), cls='btn small')}"
              f"<span class='muted' style='font-size:12px'>{_e(t('last daily message: ', 'son günlük mesaj: ') + _ago(telegram_last, ctx.now))}</span></div>")
    else:
        tg = ("<div class='body rowact'><span class='chip off'>" + t("not set up", "ayarlı değil") + "</span><span class='muted' style='font-size:12px'>"
              + t("Fill TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID in the deployment's .env and restart.",
                  "Kurulumun .env dosyasında TELEGRAM_BOT_TOKEN ve TELEGRAM_CHAT_ID alanlarını doldurup yeniden başlatın.") + "</span></div>")
    tg += "<p class='note'>" + t("Every day at 09:00: what was refused the day before. And one message when an agent starts "
                                 "playing the game trap, at most one per IP and five in 24 h.",
                                 "Her gün 09:00'da bir önceki günün engellenenleri. Ayrıca bir ajan oyun tuzağında oynamaya "
                                 "başlayınca bir mesaj; 24 saatte IP başına en fazla bir, toplam en fazla beş.") + "</p>"

    # -- Syslog / SIEM export panel
    sl = eff.get("syslog") or {"host": "", "port": 514, "proto": "udp", "fmt": "cef", "min_level": "none"}
    sl_on = bool(eff.get("syslog_enabled"))
    sl_chip = (f"<span class='chip on'>{t('active', 'etkin')} · {_e(sl['fmt'].upper())} · {_e(sl['proto'].upper())}</span>"
               if sl_on else f"<span class='chip off'>{t('disabled', 'kapalı')}</span>")
    proto_opts = "".join(f"<option value='{p}'{' selected' if sl['proto'] == p else ''}>{p.upper()}</option>"
                         for p in ("udp", "tcp"))
    fmt_opts = "".join(f"<option value='{f}'{' selected' if sl['fmt'] == f else ''}>{_e(lab)}</option>"
                       for f, lab in (("cef", "CEF (SIEM)"), ("rfc5424", "RFC 5424"), ("json", "JSON")))
    lv_opts = "".join(f"<option value='{lv}'{' selected' if sl['min_level'] == lv else ''}>{_e(lab)}</option>"
                      for lv, lab in (("none", t("All scored", "Tüm puanlananlar")), ("watch", t("Watch+", "İzleme+")),
                                      ("suspect", t("Suspect+", "Şüpheli+")), ("block", t("Block only", "Yalnız Engel"))))
    sl_hidden = "".join(f'<input type="hidden" name="{k}" value="{_e(v)}">'
                        for k, v in (("do", "syslog"), ("token", ctx.token), ("back", ctx.here())))
    sl_form = (
        f"<div class='body rowact' style='justify-content:space-between'>{sl_chip}"
        + (f"<div class='rowact'>{form(ctx, 'syslog_test', t('Send test event', 'Test olayı gönder'), cls='btn small')}"
           f"{form(ctx, 'syslog', t('Disable', 'Kapat'), fields={'value': 'off'}, cls='btn small danger')}</div>" if sl_on else "")
        + "</div>"
        + f"<form method='post' action='/action' class='body'>{sl_hidden}<div class='form-grid'>"
        + f"<div class='field'><label>{t('Syslog host / IP', 'Syslog sunucusu / IP')}</label>"
        + f"<input type='text' name='host' value='{_e(sl['host'])}' placeholder='10.0.0.50 or siem.local'></div>"
        + f"<div class='field'><label>Port</label><input type='number' name='port' min='1' max='65535' value='{_e(sl['port'])}'></div>"
        + f"<div class='field'><label>{t('Protocol', 'Protokol')}</label><select name='proto'>{proto_opts}</select></div>"
        + f"<div class='field'><label>{t('Format', 'Biçim')}</label><select name='fmt'>{fmt_opts}</select></div>"
        + f"<div class='field'><label>{t('Min severity', 'En düşük önem')}</label><select name='min_level'>{lv_opts}</select></div>"
        + f"<div class='field'><button class='btn primary' type='submit'>{t('Save Syslog', 'Syslog Kaydet')}</button></div>"
        + "</div></form>"
        + "<p class='note'>" + t(
            "Streams every scored WAF event in real time to Splunk, Wazuh, Graylog, QRadar, ELK, or rsyslog. "
            "CEF is recommended for SIEM parsers; JSON works best for Logstash/Vector/Fluent Bit.",
            "Puanlanan her WAF olayını gerçek zamanlı olarak Splunk, Wazuh, Graylog, QRadar, ELK veya rsyslog'a aktarır. "
            "SIEM ayrıştırıcıları için CEF; Logstash/Vector/Fluent Bit için JSON önerilir.") + "</p>"
    )

    # -- Outbound Webhook panel (push-based active blocking)
    wh = eff.get("webhook") or {"url": "", "has_secret": False}
    wh_on = bool(eff.get("webhook_enabled"))
    wh_chip = (f"<span class='chip on'>{t('active', 'etkin')}"
               + (f" · HMAC" if wh.get("has_secret") else "") + "</span>"
               if wh_on else f"<span class='chip off'>{t('disabled', 'kapalı')}</span>")
    wh_hidden = "".join(f'<input type="hidden" name="{k}" value="{_e(v)}">'
                        for k, v in (("do", "webhook"), ("token", ctx.token), ("back", ctx.here())))
    wh_form = (
        f"<div class='body rowact' style='justify-content:space-between'>{wh_chip}"
        + (f"<div class='rowact'>{form(ctx, 'webhook_test', t('Send test webhook', 'Test webhook gönder'), cls='btn small')}"
           f"{form(ctx, 'webhook', t('Disable', 'Kapat'), fields={'value': 'off'}, cls='btn small danger')}</div>" if wh_on else "")
        + "</div>"
        + f"<form method='post' action='/action' class='body'>{wh_hidden}<div class='form-grid'>"
        + f"<div class='field' style='grid-column:span 2'><label>{t('Webhook URL', 'Webhook adresi')}</label>"
        + f"<input type='text' name='url' value='{_e(wh['url'])}' placeholder='https://soar.example/hooks/agentmirage'></div>"
        + f"<div class='field'><label>{t('HMAC secret (optional)', 'HMAC anahtarı (isteğe bağlı)')}</label>"
        + f"<input type='text' name='secret' value='' placeholder='{_e(t('kept if left empty', 'boş bırakılırsa korunur') if wh.get('has_secret') else t('signing secret', 'imza anahtarı'))}'></div>"
        + f"<div class='field'><button class='btn primary' type='submit'>{t('Save Webhook', 'Webhook Kaydet')}</button></div>"
        + "</div></form>"
        + "<p class='note'>" + t(
            "Pushes a signed JSON POST (X-AgentMirage-Signature: sha256=...) immediately on ip.blocked and ip.unblocked "
            "for instant Cloudflare, AWS WAF, firewall API, or SOAR (n8n / Shuffle) automation.",
            "Bir IP engellendiğinde (ip.blocked) veya engeli kalktığında (ip.unblocked) imzalı JSON POST gönderir "
            "(X-AgentMirage-Signature: sha256=...). Cloudflare, AWS WAF, firewall API veya SOAR (n8n / Shuffle) için.") + "</p>"
    )

    # -- Deception 2.0 (API Tarpit) & MirageNet Community Intel toggles
    adv = (
        f"<div class='body rowact' style='justify-content:space-between'>"
        f"<div><b>{t('Infinite API Tarpit (Deception 2.0)', 'Sonsuz API Tuzağı (Aldatma 2.0)')}</b>"
        f"<div class='muted' style='font-size:12px'>{t('Deterministic fake OpenAPI & endless pagination at /api-docs/<hmac>/ to drain autonomous agent budgets.', 'Otonom ajanların token bütçesini tüketmek için /api-docs/<hmac>/ altında sonsuz sahte OpenAPI ve sayfalama sunar.')}</div></div>"
        f"{toggle(ctx, 'tarpit', bool(eff.get('tarpit')), {}, t('on', 'açık'), t('off', 'kapalı'))}</div>"
        f"<div class='body rowact' style='justify-content:space-between;border-top:1px solid var(--line)'>"
        f"<div><b>{t('MirageNet community feed (opt-in)', 'MirageNet topluluk akışı (isteğe bağlı)')}</b>"
        f"<div class='muted' style='font-size:12px'>{t('Publish anonymized markers & fingerprint clusters at /feed/community.json (never IPs, sites, or paths) or share directly to the central GitHub feed.', '/feed/community.json altında anonim işaretler ve parmak izi kümelerini yayınlar (asla IP, site veya yol içermez) ya da doğrudan merkezi GitHub akışına katkı gönderir.')}</div></div>"
        f"<div class='rowact'>{toggle(ctx, 'community_share', bool(eff.get('community_share')), {}, t('on', 'açık'), t('off', 'kapalı'))}"
        + (f"<a class='btn small' href='/feed/community.json'>{t('Preview JSON', 'JSON Önizle')}</a>" if eff.get("community_share") else "")
        + (f"<a class='btn small primary' href='{_e(community_submit_url)}' target='_blank' rel='noreferrer noopener'>{t('Share to GitHub ↗', 'GitHub’a Gönder ↗')}</a>" if community_submit_url else "")
        + "</div></div>"
        f"<div class='body rowact' style='justify-content:space-between;border-top:1px solid var(--line)'>"
        f"<div><b>{t('Prometheus /metrics & Grafana', 'Prometheus /metrics ve Grafana')}</b>"
        f"<div class='muted' style='font-size:12px'>{t('Scrape /metrics directly (optional AGENTMIRAGE_METRICS_TOKEN); import contrib/grafana/agentmirage-dashboard.json.', '/metrics ucunu Prometheus ile doğrudan çekin (isteğe bağlı AGENTMIRAGE_METRICS_TOKEN); contrib/grafana/agentmirage-dashboard.json panosunu içe aktarın.')}</div></div>"
        f"<a class='btn small' href='/metrics'>{t('View /metrics', '/metrics Gör')}</a></div>"
    )

    body = f"""<div class="grid">{_panel(t("Mode", "Mod"), mode, "c6", "")}{_panel("Telegram", tg, "c6", "")}</div>
<div class="grid">{_panel(t("Deception 2.0, MirageNet & Observability", "Aldatma 2.0, MirageNet ve Gözlemlenebilirlik"), adv, "c12", "")}</div>
<div class="grid">{_panel(t("Syslog / SIEM export", "Syslog / SIEM dışa aktarımı"), sl_form, "c12", t("UDP/TCP · CEF / RFC 5424 / JSON", "UDP/TCP · CEF / RFC 5424 / JSON"))}</div>
<div class="grid">{_panel(t("Active response webhook", "Anlık engelleme webhook'u"), wh_form, "c12", t("HTTP POST · HMAC-SHA256", "HTTP POST · HMAC-SHA256"))}</div>
<div class="grid">{_panel(t("Allow list", "İzin listesi"), allow, "c6", "")}{_panel(t("Blocked by hand", "Elle engellenenler"), blocked, "c6", "")}</div>
<div class="grid">{_panel(t("Change history", "Değişiklik geçmişi"), hist, "c12", t("last 50", "son 50"))}</div>"""
    return shell(ctx, "settings", t("Settings & SIEM", "Ayarlar ve SIEM"),
                 t("Applied by the proxy within 15 s; the config file stays the starting point",
                   "Proxy 15 sn içinde uygular; yapılandırma dosyası başlangıç noktası olarak kalır"), body, ranges_on=False)


def _out_link(url: str, text: str) -> str:
    """A link to a source outside the console (https only); anything else is plain text."""
    if not str(url).startswith("https://"):
        return _e(text)
    return f'<a href="{_e(url)}" rel="noreferrer noopener" target="_blank">{_e(text)}</a>'


def _box(table: str) -> str:
    """A table in its own scroll box: the page stays short, the header stays visible."""
    return f"<div class='scroll box'>{table}</div>"


def proposals_page(ctx: Ctx, data: dict[str, Any], seen: dict[str, int], impact: dict[str, Any],
                   running: bool) -> str:
    props = data.get("proposals") or []
    pending = [p for p in props if p["status"] == "pending"]
    active = sorted((p for p in props if p["status"] == "approved"),
                    key=lambda p: (-impact["per"].get(p["id"], {}).get("n", 0), p["framework"], p["value"].lower()))
    filtered = sorted((p for p in props if p["status"] == "filtered"), key=lambda p: -p["first_seen"])
    cands = [c for c in data.get("candidates") or [] if c["status"] == "new"]
    watched = data.get("watched") or []
    high = sum(1 for p in pending if p["confidence"] == "high")
    rng = dict(ranges()).get(ctx.hours, f"{ctx.hours} h")
    caught_link = f"/events?{urlencode({'rule': 'feed.*', 'hours': ctx.hours})}"

    # -- summary tiles
    tiles = [
        (t("Waiting", "Karar bekleyen"), len(pending),
         t(f"{high} high, {len(pending) - high} medium", f"{high} yüksek, {len(pending) - high} orta güvenli"), "--sev-warning"),
        (t("Approved markers", "Onaylanan işaret"), len(active), t("applied by the proxy", "proxy uyguluyor"), "--accent"),
        (t("Caught requests", "Yakalanan istek"), impact["requests"], t(f"recorded · {rng}", f"kayıtlı · {rng}"), "--sev-critical"),
        (t("Refused", "Reddedilen"), impact["refused"],
         t(f"requests from {impact['ips']} IPs", f"istek, {impact['ips']} IP'den"), "--sev-critical"),
        (t("Watched sources", "İzlenen kaynak"), len(data.get("repos") or {}),
         t(f"last scan {_ago(data.get('last_run'), ctx.now)}", f"son tarama {_ago(data.get('last_run'), ctx.now)}"), "--accent"),
        (t("New candidates", "Yeni çatı adayı"), len(cands), t("GitHub repositories", "GitHub deposu"), "--sev-low"),
    ]
    kpi = '<div class="kpis">' + "".join(
        f'<div class="kpi" style="--c:var({c})"><div class="k"><span class="dot" style="--c:var({c})"></span>{_e(k)}</div>'
        f'<div class="v">{v}</div><div class="s">{_e(sub)}</div></div>' for k, v, sub, c in tiles) + "</div>"

    # -- feed watcher bar
    run_btn = (f"<span class='muted'>{t('A scan is running…', 'Tarama sürüyor…')}</span>" if running else
               form(ctx, "feed_run", t("Scan now", "Şimdi tara"), cls="btn small"))
    errs = "".join(f"<li class='mono' style='font-size:12px'>{_e(e)}</li>" for e in data.get("errors") or [])
    status = (f"<div class='body rowact' style='align-items:center'>{run_btn}<span class='muted' style='font-size:12px'>"
              + _e(t(f"last scan {_ago(data.get('last_run'), ctx.now)} · {data.get('last_new', 0)} new findings · "
                     f"{len(data.get('repos') or {})} repositories watched · runs about once a day",
                     f"son tarama {_ago(data.get('last_run'), ctx.now)} · {data.get('last_new', 0)} yeni bulgu · "
                     f"{len(data.get('repos') or {})} depo izleniyor · günde yaklaşık bir kez çalışır"))
              + "</span></div>"
              + (f"<div class='body'><b>{t('Sources that failed last time:', 'Son taramada okunamayan kaynaklar:')}</b><ul>{errs}</ul></div>" if errs else "")
              + "<details><summary class='body muted' style='font-size:12px'>" + t("How this page works", "Bu sayfa nasıl çalışır?")
              + "</summary><p class='note'>" + t(
                  "Markers come from published indicator lists and from the lines new commits add to framework "
                  "repositories. They are matched with fixed patterns; nothing is applied until you approve it here. "
                  "“Block” gives a request carrying the marker 100 points, so block mode refuses it at once; "
                  "“Suspect” 60 and “Watch” 25 only add to the client's score. "
                  "“Seen” counts clients in the recorded (scored) requests of the last 30 days whose User-Agent "
                  "contains the marker: ordinary visitors are not recorded, so 0 does not prove it is harmless.",
                  "İşaretler yayımlanmış gösterge listelerinden ve çatı depolarına gelen yeni commit'lerin eklediği "
                  "satırlardan gelir. Sabit kalıplarla okunur; burada onaylamadan hiçbiri uygulanmaz. "
                  "“Engelle”, işareti taşıyan isteğe 100 puan verir; engelleme modunda istek hemen reddedilir. "
                  "“Şüpheli” 60, “İzle” 25 puan verir ve yalnızca istemcinin puanına eklenir. "
                  "“Görülen”, son 30 günün kayıtlı (puan alan) isteklerinde User-Agent'ı bu işareti içeren istemci "
                  "sayısıdır. Sıradan ziyaretçiler kaydedilmediği için 0, zararsız olduğunu kanıtlamaz.") + "</p></details>")

    # -- what the approved markers caught
    if impact["recent"]:
        caught = (feed(ctx, impact["recent"], limit=100).replace("<div class='scroll'>", "<div class='scroll box'>", 1)
                  + f"<div class='body' style='font-size:12px'><a href='{_e(caught_link)}'>"
                  + t("All of them on the Events page →", "Hepsini Olaylar sayfasında gör →") + "</a></div>")
    else:
        caught = _empty(t(f"No request carried an approved marker in the last {rng}. When one does, the request, "
                          "the IP and the answer it got (403 = refused) appear here.",
                          f"Son {rng} içinde onaylanan işaretlerden birini taşıyan istek gelmedi. Gelirse istek, "
                          "IP ve verilen yanıt (403 = reddedildi) burada görünür."))

    # -- waiting for a decision
    def src(p: dict[str, Any]) -> str:
        return _out_link(p.get("url", ""), p.get("source") or "?")

    def raw(p: dict[str, Any]) -> str:
        if p.get("raw") and p["raw"] != p["value"]:
            return f"<div class='muted mono' style='font-size:11px;word-break:break-all'>{_e(t('from: ', 'kaynak metni: ') + p['raw'])}</div>"
        return ""

    def approve(p: dict[str, Any]) -> str:
        return "".join(form(ctx, "feed_approve", lab, fields={"id": p["id"], "value": sc}, cls=f"btn small{cls}",
                            title=tip)
                       for sc, lab, cls, tip in (
                           (100, t("Block", "Engelle"), " danger", t("100 points: refused in block mode", "100 puan: engelleme modunda reddedilir")),
                           (60, t("Suspect", "Şüpheli"), "", t("60 points", "60 puan")),
                           (25, t("Watch", "İzle"), "", t("25 points", "25 puan"))))

    prow = "".join(
        f"<tr><td class='mono' style='word-break:break-all;max-width:420px'><b>{_e(p['value'])}</b>{raw(p)}</td>"
        f"<td>{_e(p['framework'])}</td><td style='font-size:12px'>{src(p)}</td><td>{_e(p['confidence'])}</td>"
        f"<td class='num'>{seen.get(p['id'], 0)}</td>"
        f"<td><div class='rowact'>{approve(p)}{form(ctx, 'feed_reject', t('Reject', 'Reddet'), fields={'id': p['id']}, cls='btn small')}</div></td></tr>"
        for p in sorted(pending, key=lambda p: (p["confidence"] != "high", p["framework"], p["value"].lower())))
    bulk = (f"<div class='body rowact' style='align-items:center'>"
            + form(ctx, "feed_approve_high", t(f"Approve all {high} high-confidence markers (Block)",
                                                f"Yüksek güvenli {high} işaretin hepsini onayla (Engelle)"), cls="btn small danger")
            + f"<span class='muted' style='font-size:12px'>{t('Medium ones stay here for one by one.', 'Orta güvenliler tek tek karar için burada kalır.')}</span></div>"
            if high else "")
    ptbl = bulk + (_box(f"<table><thead><tr><th>{t('User-Agent contains', 'User-Agent şunu içerir')}</th>"
                        f"<th>{t('Framework', 'Çatı')}</th><th>{t('Source', 'Kaynak')}</th><th>{t('Confidence', 'Güven')}</th>"
                        f"<th>{t('Seen', 'Görülen')}</th><th></th></tr></thead><tbody>{prow}</tbody></table>")
                   if prow else _empty(t("Nothing waits for a decision.", "Karar bekleyen öneri yok.")))

    # -- approved markers and what each caught
    def caught_cell(p: dict[str, Any]) -> str:
        c = impact["per"].get(p["id"])
        if not c:
            return "<td class='num muted'>0</td><td class='num muted'>0</td><td class='muted'>—</td>"
        link = f"/events?{urlencode({'rule': p['id'], 'hours': ctx.hours})}"
        return (f"<td class='num'><a href='{_e(link)}'><b>{c['n']}</b></a></td><td class='num'>{c['ips']}</td>"
                f"<td class='muted' style='white-space:nowrap'>{_e(_ago(c['last'], ctx.now))}</td>")

    arow = "".join(
        f"<tr><td class='mono' style='word-break:break-all'>{_e(p['value'])}</td><td>{_e(p['framework'])}</td>"
        f"<td class='num'>{_e(p.get('score'))}</td>{caught_cell(p)}"
        f"<td>{form(ctx, 'feed_remove', t('Remove', 'Kaldır'), fields={'id': p['id']}, cls='btn small')}</td></tr>"
        for p in active)
    atbl = (_box(f"<table><thead><tr><th>{t('Marker', 'İşaret')}</th><th>{t('Framework', 'Çatı')}</th>"
                 f"<th>{t('Points', 'Puan')}</th><th>{t('Caught', 'Yakalanan')}</th><th>IP</th>"
                 f"<th>{t('Last', 'Son')}</th><th></th></tr></thead><tbody>{arow}</tbody></table>") if arow else
            _empty(t("No marker approved here yet.", "Buradan henüz işaret onaylanmadı.")))

    # -- new framework candidates
    crow = "".join(
        f"<tr><td>{_out_link('https://github.com/' + c['repo'], c['repo'])}"
        f"<div class='muted' style='font-size:11px;max-width:460px'>{_e(c.get('description'))}</div></td>"
        f"<td class='num'>{_e(c.get('stars'))}</td><td class='muted'>{_e(c.get('pushed'))}</td>"
        f"<td><div class='rowact'>{form(ctx, 'feed_watch', t('Watch repo', 'Depoyu izle'), fields={'id': c['repo']}, cls='btn small primary', title=t('Read its new commits from the next scan on', 'Bir sonraki taramadan itibaren yeni commitlerini oku'))}"
        f"{form(ctx, 'feed_ignore', t('Ignore', 'Yok say'), fields={'id': c['repo']}, cls='btn small')}</div></td></tr>"
        for c in sorted(cands, key=lambda c: -int(c.get("stars") or 0)))
    ctbl = ("<p class='note'>" + t("GitHub repositories that look like new AI attack frameworks and are not watched "
                                   "yet. “Watch repo” adds the repository to the daily scan, so markers its new "
                                   "commits add come to this page as proposals. Nothing is blocked by it.",
                                   "Yeni bir yapay zekâ saldırı çatısına benzeyen ve henüz izlenmeyen GitHub depoları. "
                                   "“Depoyu izle” depoyu günlük taramaya ekler; yeni commit'lerinin eklediği işaretler "
                                   "bu sayfaya öneri olarak gelir. Bu düğme hiçbir şeyi engellemez.") + "</p>"
            + (_box(f"<table><thead><tr><th>{t('Repository', 'Depo')}</th><th>★</th>"
                    f"<th>{t('Last push', 'Son push')}</th><th></th></tr></thead><tbody>{crow}</tbody></table>")
               if crow else _empty(t("No new candidate.", "Yeni aday yok.")))
            + (f"<div class='body'><div class='muted' style='font-size:11px;margin-bottom:6px'>"
               f"{t('Watched from here:', 'Buradan izlemeye alınanlar:')}</div><div class='tags'>"
               + "".join(f"<span class='tag'>{_e(w['repo'])}</span>" for w in watched) + "</div></div>" if watched else ""))

    # -- filtered
    frow = "".join(
        f"<tr><td class='mono' style='word-break:break-all;max-width:420px'>{_e(p['value'])}</td><td>{_e(p['framework'])}</td>"
        f"<td class='muted' style='font-size:12px'>{_e(p.get('reason'))}</td></tr>" for p in filtered[:200])
    ftbl = (f"<details><summary class='body'>{t(f'Show {len(filtered)} filtered findings', f'Elenen {len(filtered)} bulguyu göster')}</summary>"
            f"<p class='note'>{t('Too generic to be a safe marker; these can not be approved.', 'Güvenli bir işaret olamayacak kadar genel; onaylanamazlar.')}</p>"
            + _box(f"<table><tbody>{frow}</tbody></table>") + "</details>" if frow else
            _empty(t("Nothing filtered.", "Elenen yok.")))

    body = f"""{kpi}
<div class="grid">{_panel(t("Requests caught by approved markers", "Onaylanan işaretlerin yakaladığı istekler"), caught, "c12", t(f"newest first · {rng}", f"en yenisi üstte · {rng}"))}</div>
<div class="grid">{_panel(t("Waiting for a decision", "Karar bekleyenler"), ptbl, "c12", str(len(pending)))}</div>
<div class="grid">{_panel(t("Approved markers", "Onaylanan işaretler"), atbl, "c7", t(f"caught in {rng}", f"yakalanan: {rng}"))}{_panel(t("New framework candidates", "Yeni çatı adayları"), ctbl, "c5", str(len(cands)))}</div>
<div class="grid">{_panel(t("Feed watcher", "Kaynak izleyici"), status, "c6", "")}{_panel(t("Filtered out", "Elenenler"), ftbl, "c6", "")}</div>"""
    return shell(ctx, "proposals", t("Proposals", "Öneriler"),
                 t("New AI attack framework markers from published sources; nothing applies until approved",
                   "Yayımlanmış kaynaklardan yeni yapay zekâ saldırı çatısı işaretleri; onaylanmadan uygulanmaz"),
                 body)
