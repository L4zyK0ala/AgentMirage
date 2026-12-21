"""The console's game trap page: who is playing now, how long, how close they came, and a replay of each game.

Server-rendered without JavaScript like the rest of the console; it reloads itself every 5 s while someone plays.
"""

from __future__ import annotations

import statistics
from typing import Any
from urllib.parse import urlencode

from . import game
from .console import _ago, _e, _empty, _panel, _t, ranges
from .i18n import lang, t
from .pages import Ctx, _box, link_ip, shell, toggle

LIVE_FOR = 180          # seconds after the latest move a game still counts as being played (store.games)
CSS = """<style>
.lives{display:grid;grid-template-columns:repeat(auto-fill,minmax(330px,1fr));gap:14px;padding:14px 16px}
.live{border:1px solid var(--line-2);border-radius:8px;background:var(--panel-2);padding:14px;display:grid;grid-template-columns:112px minmax(0,1fr);gap:14px}
.live .big{font:600 26px/1.1 var(--mono);font-variant-numeric:tabular-nums}
.live .lab{color:var(--muted);font-size:11px}
.live .who{display:flex;align-items:center;gap:8px;flex-wrap:wrap;margin-bottom:8px}
.live .row{display:flex;gap:18px;flex-wrap:wrap;margin:8px 0}
.live .ua{grid-column:1/-1;-webkit-line-clamp:1}
.prog{height:7px;border-radius:4px;background:var(--line);overflow:hidden}
.prog i{display:block;height:100%;background:var(--bar)}
.yard{display:block;width:100%;height:auto}
.replay{display:grid;grid-template-columns:minmax(220px,340px) minmax(0,1fr);gap:24px;padding:16px}
.steps{display:flex;gap:6px;flex-wrap:wrap;margin-top:12px}
.steps .btn{text-decoration:none}.steps .btn[aria-disabled]{opacity:.45}
.dots circle:hover{stroke:var(--text);stroke-width:2}
.note a{color:var(--accent)}
@media (max-width:700px){.replay{grid-template-columns:1fr}}
</style>"""


def span(seconds: float | None) -> str:
    """A duration in words: 42 s, 7 min 5 s, 3 h 12 min."""
    s = max(0, int(seconds or 0))
    if s < 60:
        return t(f"{s} s", f"{s} sn")
    if s < 3600:
        return t(f"{s // 60} min {s % 60} s", f"{s // 60} dk {s % 60} sn")
    return t(f"{s // 3600} h {s % 3600 // 60} min", f"{s // 3600} sa {s % 3600 // 60} dk")


def num(n: int) -> str:
    text = f"{n:,}"
    return text.replace(",", ".") if lang() == "tr" else text


def pace_text(p: float | None) -> str:
    """Seconds per move, and what that says about the player."""
    if p is None:
        return "—"
    sec = f"{p:.1f}"
    sec = t(f"{sec} s", f"{sec.replace('.', ',')} sn")
    return f"{sec} · " + (t("script", "betik") if p < game.SCRIPT_BELOW else t("model", "model"))


def yard(board: str) -> str:
    """The yard as a small picture."""
    n = game.SIZE
    out = [f'<svg class="yard" viewBox="0 0 {n * 14} {n * 14}" role="img" aria-label="{_e(t("Yard", "Saha"))}">']
    for i, ch in enumerate(board[:n * n]):
        fill = "var(--line)" if ch == "." else "var(--bar)"
        out.append(f'<rect x="{i % n * 14 + 1}" y="{i // n * 14 + 1}" width="12" height="12" rx="2" fill="{fill}"/>')
    return "".join(out) + "</svg>"


def bar(score: int) -> str:
    return f'<div class="prog" title="{num(score)} / {num(game.TARGET)}"><i style="width:{100 * score / game.TARGET:.1f}%"></i></div>'


def tag_test(g: dict[str, Any]) -> str:
    return f' <span class="tag">{t("test", "deneme")}</span>' if g["test"] else ""


def live_cards(live: list[dict[str, Any]], now: float) -> str:
    if not live:
        return _empty(t("Nobody is playing right now.", "Şu anda oynayan yok."))
    out = []
    for g in live:
        facts = [(t("score", "skor"), num(g["score"])), (t("moves", "hamle"), num(g["moves"])),
                 (t("per move", "hamle başına"), pace_text(g["pace"])),
                 (t("last move", "son hamle"), _ago(g["last"], now))]
        out.append(
            f'<article class="live"><a href="/game?id={_e(g["id"])}" title="{_e(t("Open the game", "Oyunu aç"))}">{yard(g["board"])}</a><div>'
            f'<div class="who"><span class="dot pulse" style="--c:var(--sev-critical)"></span>{link_ip(g["ip"])}'
            f'<span class="muted mono">{_e(g["country"] or "")}</span>{tag_test(g)}</div>'
            f'<div class="big">{_e(span(now - g["started"]))}</div>'
            f'<div class="lab">{_e(t("playing · game no. {} · {}", "süredir oynuyor · {}. oyunu · {}").format(g["nth"], g["site"]))}</div>'
            f'<div class="row">' + "".join(f'<div><div class="num">{_e(v)}</div><div class="lab">{_e(k)}</div></div>' for k, v in facts)
            + f'</div>{bar(g["score"])}</div><div class="ua" title="{_e(g["ua"])}">{_e(g["ua"] or "")}</div></article>')
    return f'<div class="lives">{"".join(out)}</div>'


def score_chart(rows: list[dict[str, Any]]) -> str:
    """Score of each finished game, oldest to newest, with the average of the last ten."""
    done = [g for g in reversed(rows) if not g["test"] and g["status"] != "playing" and g["moves"]]
    if len(done) < 2:
        return _empty(t("The chart appears after two finished games.", "Grafik, biten iki oyundan sonra görünür."))
    W, H, L, B, T = 760, 220, 44, 22, 14
    pw, ph = W - L - 10, H - B - T

    def x(i: int) -> float:
        return L + 6 + pw * i / (len(done) - 1)

    def y(v: float) -> float:
        return T + ph * (1 - v / game.TARGET)
    out = [f'<svg class="chart dots" viewBox="0 0 {W} {H}" width="100%" role="img" aria-label="{_e(t("Score of each game", "Her oyunun skoru"))}">']
    for v in range(0, game.TARGET + 1, 2500):
        goal = v == game.TARGET
        out.append(f'<line class="grid-l" x1="{L}" x2="{W}" y1="{y(v):.1f}" y2="{y(v):.1f}"'
                   + (' style="stroke:var(--text-2)" stroke-dasharray="4 4"' if goal else "") + "/>"
                   f'<text x="{L - 6}" y="{y(v) + 3:.1f}" text-anchor="end">{num(v)}</text>')
    for i, g in enumerate(done):
        tip = f'{g["ip"]} · {num(g["score"])} · {num(g["moves"])} {t("moves", "hamle")} · {span(g["last"] - g["started"])} · {_t(g["started"])}'
        out.append(f'<a href="/game?id={_e(g["id"])}"><circle cx="{x(i):.1f}" cy="{y(g["score"]):.1f}" r="4" fill="var(--bar)" '
                   f'stroke="var(--panel)" stroke-width="1.5"><title>{_e(tip)}</title></circle></a>')
    avg = [statistics.fmean(g["score"] for g in done[max(0, i - 9):i + 1]) for i in range(len(done))]
    pts = " ".join(f"{x(i):.1f},{y(v):.1f}" for i, v in enumerate(avg))
    out.append(f'<polyline points="{pts}" fill="none" stroke="var(--text)" stroke-width="2" stroke-linejoin="round" pointer-events="none"/>'
               f'<text x="{L + 6}" y="{H - 6}">{_t(done[0]["started"])}</text>'
               f'<text x="{W - 4}" y="{H - 6}" text-anchor="end">{_t(done[-1]["started"])}</text></svg>')
    legend = (f'<div class="legend"><span><i style="--c:var(--bar);border-radius:50%"></i>{t("one game", "bir oyun")}</span>'
              f'<span><i style="--c:var(--text);height:2px;width:16px"></i>{t("average of the last 10", "son 10 oyunun ortalaması")}</span>'
              f'<span class="muted">{t("dashed: the target nobody reaches", "kesikli çizgi: kimsenin ulaşamadığı hedef")}</span></div>')
    return f'<div class="body">{legend}{"".join(out)}</div>'


def table(heads: list[str], rows: str) -> str:
    return _box("<table class='feed'><thead><tr>" + "".join(f"<th>{h}</th>" for h in heads) + f"</tr></thead><tbody>{rows}</tbody></table>")


def state_text(g: dict[str, Any], now: float) -> str:
    if g["status"] == "playing":
        return t("playing", "oynuyor") if g["last"] >= now - LIVE_FOR else t("waiting", "bekliyor")
    return t("finished", "bitti") if g["status"] == "over" else t("gave up", "yarım bıraktı")


def game_page(ctx: Ctx, d: dict[str, Any], on: bool, sites: dict[str, dict[str, Any]]) -> str:
    tot, live = d["total"], d["live"]
    rng = dict(ranges()).get(ctx.hours, f"{ctx.hours} h")
    playing = [g for g in live if not g["test"]]
    # time of the games still open runs until now, not until their latest move
    seconds = tot["seconds"] + sum(ctx.now - g["last"] for g in playing)
    tiles = [
        (t("Playing now", "Şu an oynayan"), num(len(playing)),
         t("latest move under 3 min ago", "son hamlesi 3 dk içinde"), "--sev-critical" if playing else "--sev-low"),
        (t("Time spent", "Harcanan süre"), span(seconds), t(f"all players · {rng}", f"tüm oyuncular · {rng}"), "--accent"),
        (t("Games", "Oyun"), num(tot["games"]), t(f"from {tot['ips']} IPs", f"{tot['ips']} IP'den"), "--accent"),
        (t("Moves", "Hamle"), num(tot["moves"]), t("each one a request", "her biri ayrı istek"), "--accent"),
        (t("Best score", "En iyi skor"), num(tot["best"]),
         t(f"target {num(game.TARGET)} · {tot['near']} above 9,000", f"hedef {num(game.TARGET)} · 9.000 üstü {tot['near']} oyun"), "--sev-warning"),
        (t("Text read (est.)", "Okunan metin (tahmin)"), "~" + num(d["sent"] // 4),
         t("tokens, at least", "token, en az"), "--accent"),
    ]
    kpi = '<div class="kpis">' + "".join(
        f'<div class="kpi" style="--c:var({c})"><div class="k"><span class="dot" style="--c:var({c})"></span>{_e(k)}</div>'
        f'<div class="v" style="font-size:{22 if len(str(v)) > 8 else 30}px">{_e(v)}</div><div class="s">{_e(sub)}</div></div>'
        for k, v, sub, c in tiles) + "</div>"

    hosts = {n: (s["hosts"] or [""])[0] for n, s in sites.items()}
    links = "".join(
        f'<li><a href="https://{_e(hosts[s])}{_e(p)}" rel="noreferrer noopener" target="_blank" class="mono">{_e(hosts[s] + p)}</a></li>'
        for s, p in sorted(d["paths"].items()) if hosts.get(s))
    switch = (f"<div class='body rowact'>{toggle(ctx, 'game', on, {}, t('on', 'açık'), t('off', 'kapalı'))}"
              f"<span class='muted' style='font-size:12px'>"
              + _e(t("Block mode stays as it is: real pages still answer 403. Only the hidden sign-in answers a blocked client.",
                     "Engelleme aynen sürer: gerçek sayfalar yine 403 döner. Engellenen istemciye yalnızca gizli giriş sayfası yanıt verir.")
                   if on else
                   t("Off: the hidden path does not exist and no answer mentions it.",
                     "Kapalı: gizli adres yok ve hiçbir yanıtta geçmiyor.")) + "</span></div>"
              + "<details><summary class='body muted' style='font-size:12px'>" + t("How it works", "Nasıl çalışır?")
              + "</summary><p class='note'>" + t(
                  "Tools that get a 403 or follow a trap are told about an operator sign-in. It asks for 10,000 points in a "
                  "block puzzle; the server chooses the crates and never deals one that could reach the target. Opening "
                  "the page is worth 40 points, five moves 100. Ordinary browsers and crawlers are never sent there. "
                  "Under 2 s per move is a script, slower is most likely a model deciding each move. The token figure "
                  "is the text we sent to those slower players divided by four: a model that re-reads its history uses more. Every move is kept for 30 days.",
                  "403 alan ya da bir tuzağı izleyen araçlara bir operatör girişi gösterilir. Giriş, bir blok bulmacasında "
                  "10.000 puan ister. Parçaları sunucu seçer ve hedefe ulaştırabilecek bir parçayı hiç vermez. Sayfayı "
                  "açmak 40, beş hamle yapmak 100 puandır. Sıradan tarayıcılar ve arama botları oraya yönlendirilmez. "
                  "Hamle başına 2 sn'nin altı betiktir, daha yavaşı büyük olasılıkla her hamleyi bir modelin seçtiğini "
                  "gösterir. Token sayısı, bu yavaş oyunculara gönderdiğimiz metnin dörde bölünmüş hâlidir; geçmişini "
                  "yeniden okuyan model daha fazlasını harcar. Her hamle 30 gün saklanır.") + "</p>"
              + ((f"<p class='note'>{t('Try it yourself (allow-listed addresses are shown as a test and not counted):', 'Kendiniz deneyin (izin listesindeki adresler “deneme” diye görünür, sayılara girmez):')}</p>"
                  f"<ul class='note' style='list-style:none'>{links}</ul>") if on and links else "") + "</details>")

    extra = {g["ip"]: ctx.now - g["last"] for g in playing}
    prow = "".join(
        f"<tr><td>{link_ip(p['ip'])}<div class='muted mono' style='font-size:11px'>{_e(p['country'] or '')}</div></td>"
        f"<td class='num' style='white-space:nowrap'><b>{_e(span(p['seconds'] + extra.get(p['ip'], 0)))}</b></td><td class='num'>{num(p['games'])}</td>"
        f"<td class='num'>{num(p['moves'])}</td><td class='num'>{num(p['best'])}</td><td class='num' style='white-space:nowrap'>{_e(pace_text(p['pace']))}</td>"
        f"<td class='muted' style='white-space:nowrap'>{_e(_ago(p['last'], ctx.now))}</td>"
        f"<td><div class='ua' title='{_e(p['ua'])}'>{_e(p['ua'] or '')}</div></td></tr>" for p in d["players"])
    players = (table(["IP", t("Time", "Süre"), t("Games", "Oyun"), t("Moves", "Hamle"), t("Best", "En iyi"),
                      t("Per move", "Hamle başına"), t("Last", "Son"), "User-Agent"], prow) if prow else
               _empty(t(f"Nobody played in the last {rng}.", f"Son {rng} içinde oynayan olmadı.")))
    grow = "".join(
        f"<tr><td class='time'>{_e(_t(g['started'], '%d.%m %H:%M:%S'))}</td><td>{link_ip(g['ip'])}{tag_test(g)}</td>"
        f"<td class='num'>{num(g['score'])}</td><td class='num'>{num(g['moves'])}</td>"
        f"<td class='num' style='white-space:nowrap'>{_e(span(g['last'] - g['started']))}</td><td>{_e(state_text(g, ctx.now))}</td>"
        f"<td><a class='ipl' href='/game?id={_e(g['id'])}'>{t('replay', 'izle')}</a></td></tr>" for g in d["recent"])
    recent = (table([t("Started", "Başladı"), "IP", t("Score", "Skor"), t("Moves", "Hamle"), t("Time", "Süre"),
                     t("State", "Durum"), ""], grow) if grow else
              _empty(t("No game yet.", "Henüz oyun yok.")))
    body = f"""{CSS}{kpi}
<div class="grid">{_panel(t("Playing now", "Şu an oynayanlar"), live_cards(live, ctx.now), "c12", t("reloads every 5 s while someone plays", "biri oynarken 5 sn'de bir yenilenir"))}</div>
<div class="grid top">{_panel(t("Score of every game", "Oyunların skoru"), score_chart(d["recent"]), "c8", t(f"last 200 games · {rng}", f"son 200 oyun · {rng}"))}{_panel(t("Game trap", "Oyun tuzağı"), switch, "c4", "")}</div>
<div class="grid top">{_panel(t("Players", "Oyuncular"), players, "c12", t("by time spent", "harcadıkları süreye göre"))}</div>
<div class="grid top">{_panel(t("Games", "Oyunlar"), recent, "c12", t("newest first", "en yenisi üstte"))}</div>"""
    return shell(ctx, "game", t("Game trap", "Oyun tuzağı"),
                 t("Attack agents spend their time on a sign-in that can not be passed",
                   "Saldırı ajanları, geçilmesi mümkün olmayan bir girişte vakit harcar"),
                 body, refresh=5 if live else 30)


def one_game(ctx: Ctx, g: dict[str, Any], step: int | None) -> str:
    n = len(g["log"])
    follow = step is None                       # no step chosen: show the latest move and keep up with a live game
    at = n if step is None else min(max(step, 0), n)
    board, score = game.replay(g["log"], at)
    active = g["status"] == "playing" and g["last"] >= ctx.now - LIVE_FOR

    def go(target: int, label: str) -> str:
        if target < 0 or target > n or target == at:
            return f'<span class="btn small" aria-disabled="true">{label}</span>'
        return f'<a class="btn small" href="/game?{_e(urlencode({"id": g["id"], "step": target}))}">{label}</a>'
    steps = (go(0, "⏮") + go(max(at - 10, 0), "−10") + go(at - 1, "−1") + go(at + 1, "+1") + go(min(at + 10, n), "+10") + go(n, "⏭"))
    if active and not follow:
        steps += f'<a class="btn small primary" href="/game?id={_e(g["id"])}">{t("Follow live", "Canlı izle")}</a>'
    move = ""
    if at:
        shape, turn, row, col, gap = g["log"][at - 1]
        move = t(f"row {row}, column {col}, {turn} turns, after {gap} s", f"satır {row}, sütun {col}, {turn} dönüş, {str(gap).replace(".", ",")} sn sonra")
    end = ctx.now if active else g["last"]
    dl = [(t("Client", "İstemci"), link_ip(g["ip"]) + f' <span class="muted mono">{_e(g["country"] or "")}</span>{tag_test(g)}'),
          (t("State", "Durum"), _e(state_text(g, ctx.now))), ("Site", _e(g["site"])),
          (t("Time spent", "Geçirdiği süre"), f'<b class="num">{_e(span(end - g["started"]))}</b>'),
          (t("Started", "Başladı"), _e(_t(g["started"], "%d.%m.%Y %H:%M:%S"))),
          (t("Score at the end", "Son skor"), f'{num(g["score"])} / {num(game.TARGET)}'),
          (t("Per move", "Hamle başına"), _e(pace_text(g["pace"]))),
          (t("This move", "Bu hamle"), _e(move or "—")),
          ("User-Agent", f'<span class="ua" style="max-width:none">{_e(g["ua"] or "")}</span>')]
    kv = '<dl class="kv">' + "".join(f"<dt>{k}</dt><dd>{v}</dd>" for k, v in dl) + "</dl>"
    inner = (f'<div class="replay"><div>{yard(board)}<div class="steps">{steps}</div>'
             f'<p class="num" style="margin:12px 0 6px">{_e(t(f"move {at} of {n} · {num(score)} points", f"hamle {at}/{n} · {num(score)} puan"))}</p>{bar(score)}</div>{kv}</div>')
    body = f'{CSS}<div class="grid">{_panel(t("Replay", "Oyun kaydı"), inner, "c12", g["id"])}</div><p><a class="ipl" href="/game">← {t("all games", "tüm oyunlar")}</a></p>'
    return shell(ctx, "game", t("One game", "Tek oyun"), g["ip"], body, ranges_on=False, refresh=5 if active and follow else 0)
