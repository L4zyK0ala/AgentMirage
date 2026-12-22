"""Shared pieces of the console pages (server-rendered, no JavaScript); pages.py puts them together.

Everything shown here can come from an attacker (IP strings, User-Agents, paths),
so every value goes through `_e`. The pages run under a CSP with no script at all;
hover details use SVG <title> and the native `title` attribute.
"""

from __future__ import annotations

import datetime as dt
import html
from typing import Any
from urllib.parse import urlencode

from . import DEFAULT_TZ, local_tz
from .i18n import t

TRT = DEFAULT_TZ

# Severity is state, so it uses the reserved status palette, always with a word.
_SEV = {
    "block":   ("--sev-critical", ("Critical", "Kritik"), ("block", "engel")),
    "suspect": ("--sev-serious", ("High", "Yüksek"), ("suspect", "şüpheli")),
    "watch":   ("--sev-warning", ("Medium", "Orta"), ("watch", "izleniyor")),
    "none":    ("--sev-low", ("Low", "Düşük"), ("low", "düşük")),
}


class _Sev(dict):
    def get(self, level, default=None):  # type: ignore[override]
        var, label, short = _SEV.get(level, _SEV["none"])
        return {"var": var, "label": t(*label), "short": t(*short)}

    def __getitem__(self, level):
        return self.get(level)


SEVERITY = _Sev()
_CAT = {
    "ai_framework": ("AI attack framework", "YZ saldırı çerçevesi"),
    "ai_agent": ("AI agent behaviour", "YZ ajanı davranışı"),
    "attacker": ("Attack attempt", "Saldırı girişimi"),
    "scanner": ("Automated scanning", "Otomatik tarama"),
    "recon": ("Reconnaissance", "Keşif"),
    "fake_browser": ("Fake browser", "Sahte tarayıcı"),
    "bot": ("Declared bot", "Bot"),
    "uninspected": ("Body not inspected", "Gövde incelenemedi"),
}


def cat_label(c: str | None) -> str:
    return t(*_CAT[c]) if c in _CAT else (c or "—")


# The frameworks this project watches, in a fixed order; Cairn has no marker by design.
def watchlist() -> list[tuple[str, str, str]]:
    return [
        ("artex", "ARTEX", t("norma/spa-api-recon UA, fork markers", "norma/spa-api-recon UA, fork işaretleri")),
        ("cairn", "Cairn", t("no marker · behaviour and traps only", "işaret yok · yalnız davranış ve tuzaklar")),
        ("pentagi", "PentAGI", t("HeadlessChrome double fetch, PentAGI/ UA", "HeadlessChrome çift istek, PentAGI/ UA")),
        ("hexstrike", "HexStrike AI", t("HexStrike-* UA, XSS marker", "HexStrike-* UA, XSS işareti")),
        ("cyberstrikeai", "CyberStrikeAI", t("WebShell UA, :OSPROBE_ command", "WebShell UA, :OSPROBE_ komutu")),
    ]


def ranges() -> tuple[tuple[int, str], ...]:
    return ((1, t("1 h", "1 sa")), (24, t("24 h", "24 sa")), (168, t("7 days", "7 gün")), (720, t("30 days", "30 gün")))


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


def sev_chip(level: str) -> str:
    s = SEVERITY.get(level, SEVERITY["none"])
    return f'<span class="sev{" none" if level not in _SEV or level == "none" else ""}" style="--c:var({s["var"]})">{s["label"]}</span>'


def _panel(title: str, inner: str, cls: str, note: str = "", action: str = "") -> str:
    """One panel. ``note`` is plain text, ``action`` ready-made HTML (a link or a button) for the heading."""
    small = f"<small>{_e(note)}</small>" if note else ""
    return f'<section class="panel {cls}"><h2>{_e(title)}{small}{action}</h2>{inner}</section>'


def _empty(text: str) -> str:
    return f'<div class="empty">{_e(text)}</div>'


def kpi_strip(tiles: list[tuple[str, Any, str, str]]) -> str:
    """The figures at the top of a page: (label, value, explanation, link or "")."""
    out = []
    for k, v, sub, href in tiles:
        tag, attr = ("a", f' href="{_e(href)}"') if href else ("div", "")
        long = " long" if len(str(v)) > 8 else ""
        out.append(f'<{tag} class="kpi"{attr}><div class="k">{_e(k)}</div><div class="v{long}">{_e(v)}</div>'
                   f'<div class="s">{_e(sub)}</div></{tag}>')
    return f'<div class="kpis">{"".join(out)}</div>'


# ------------------------------------------------------------------ pieces
def _timeline(soc: dict[str, Any]) -> str:
    buckets = soc["timeline"]
    order = ["block", "suspect", "watch", "none"]
    if not any(b.get(k) for b in buckets for k in order):
        return _empty(t("No scored events in this range. The sensor is listening.",
                        "Bu aralıkta puanlanan olay yok. Sensör dinlemede."))
    W, H, L, B, T = 760, 250, 30, 24, 8          # width, height, left axis, bottom axis, top pad
    n = len(buckets)
    slot = (W - L - 12) / n                      # room on the right for the last label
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
            gap = 1.5 if j else 0                  # surface gap between stacked fills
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
            out.append(f'<text x="{x + bw / 2:.1f}" y="{H - 5}" text-anchor="middle">{_t(b["start"], fmt)}</text>')
    out.append("</svg>")
    legend = "".join(
        f'<span><i style="--c:var({SEVERITY[k]["var"]})"></i>{SEVERITY[k]["label"]}</span>' for k in order)
    return f'<div class="body"><div class="legend">{legend}</div>{"".join(out)}</div>'


def _watchlist(soc: dict[str, Any], now: float) -> str:
    rows = []
    for key, name, hint in watchlist():
        hit = soc["frameworks"].get(key)
        if hit:
            st = (f'<div style="text-align:right"><span class="chip off">{t("Seen", "Görüldü")} · {hit["ips"]} IP</span>'
                  f'<div class="sub">{_e(_ago(hit["last_seen"], now))}</div></div>')
        else:
            st = f'<span class="muted small">{t("Not seen", "Görülmedi")}</span>'
        rows.append(f'<li><div><b>{_e(name)}</b><div class="sub">{_e(hint)}</div></div>{st}</li>')
    return f'<ul class="wl">{"".join(rows)}</ul>'


def _actors(s: dict[str, Any], now: float, ua: bool = True) -> str:
    if not s["top"]:
        return _empty(t("No watched or suspect clients.", "İzlenen ya da şüpheli istemci yok."))
    rows = []
    for c in s["top"][:25]:
        sev = SEVERITY.get(c["max_level"], SEVERITY["none"])
        pct = min(100, c["points"] / 2)
        fws = "".join(f'<span class="tag fw">{_e(f)}</span>' for f in c["frameworks"])
        fws = f'<div class="tags" style="margin-top:4px">{fws}</div>' if fws else ""
        sites = "".join(f'<span class="tag">{_e(x)}</span>' for x in (c["sites"] or "").split(",") if x)
        rows.append(
            f"<tr><td>{sev_chip(c['max_level'])}</td>"
            f"<td class='mono'>{_e(c['ip'])}<div class='sub'>{_e(c['country'] or '')}</div></td>"
            f"<td>{_e(cat_label(c['category']))}{fws}</td>"
            f"<td><div class='score' title='{round(c['points'])} {t('points', 'puan')}'><div class='tr'><i style='width:{pct:.0f}%;--c:var({sev['var']})'></i></div>"
            f"<span class='num'>{round(c['points'])}</span></div></td>"
            f"<td><div class='tags'>{sites}</div></td>"
            f"<td class='num muted nowrap' title='{_e(_t(c['last_seen'], '%d.%m.%Y %H:%M:%S'))}'>{_e(_ago(c['last_seen'], now))}</td>"
            + (f"<td><div class='ua' title='{_e(c['last_ua'])}'>{_e(c['last_ua'] or t('(empty)', '(boş)'))}</div></td>" if ua else "") + "</tr>")
    heads = [t("Severity", "Önem"), t("Source IP", "Kaynak IP"), t("Class", "Sınıf"), t("Risk score", "Risk puanı"),
             t("Target", "Hedef"), t("Last seen", "Son görülme"), *(["User-Agent"] if ua else [])]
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


def _posture(s: dict[str, Any], soc: dict[str, Any]) -> str:
    """One line above the figures: the worst level of the last hour and who reached it."""
    level = soc["posture_1h"] or "none"
    if level == "none":
        badge = f'<span class="chip on">{t("Quiet", "Sakin")}</span>'
        text = t("No client reached the watch level in the last hour.", "Son 1 saatte izleme düzeyine ulaşan istemci yok.")
    else:
        badge = sev_chip(level)
        short = SEVERITY[level]["short"]
        lead = soc.get("posture_lead")
        who = ""
        if lead:
            fw = f", <b>{_e(', '.join(lead['frameworks']))}</b>" if lead["frameworks"] else ""
            who = (f' {t("Highest", "En yüksek")}: <a class="ipl mono" href="/client?{_e(urlencode({"ip": lead["ip"]}))}">{_e(lead["ip"])}</a> '
                   f"({_e(cat_label(lead['category']))}{fw}) → {_e(lead['sites'])}")
        text = t(f"A client reached the <b>{short}</b> level in the last hour.{who}",
                 f"Son 1 saatte <b>{short}</b> düzeyine çıkan istemci var.{who}")
    return f'<section class="posture" aria-label="{t("Last hour", "Son 1 saat")}">{badge}<p>{text}</p></section>'
