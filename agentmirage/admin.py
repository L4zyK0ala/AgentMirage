"""AgentMirage admin: the console on the LAN, the notifications and the management report.

Runs in its own container, apart from the internet-facing proxy: it is the only
part with a way out (notifications, crawler ranges, the feed watcher) and the only part
bound to a LAN address. It opens the database read-only and writes files next to it:
``crawlers.json``, the verified crawler addresses the proxy reads (bots.py),
``settings.json`` (console changes), ``feeds.json`` (feed proposals, feeds.py), ``channels.json`` and ``alerts.json``
(notifications, alerts.py), ``accounts.json`` and ``access.sqlite3`` (sign-in and access log, gate.py) and ``days.json`` (one line of figures per day for the management report, report.py).
"""

from __future__ import annotations

import asyncio
import base64
import csv
import datetime as dt
import io
import ipaddress
import json
import logging
import os
import re
import hmac
import secrets
import ssl
import time
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlencode

from aiohttp import web

from . import access, alerts, alerts_page, blocklist, bots, campaign_page, campaigns, catalog, community, env, feeds, game_page, gate, kb_page, metrics, notify, pace, pages, refusal, report, settings, store, syslog_out, users_page, webhook
from . import local_tz
from .engine import Rules
from .i18n import t
from .store import connect, soc, summary
from .traffic import unit

log = logging.getLogger("agentmirage.admin")
DB_PATH = web.AppKey("db_path", str)
MODE = web.AppKey("mode", str)
NOTIFY = web.AppKey("notify", asyncio.Task)
CRAWLERS = web.AppKey("crawlers", asyncio.Task)
FEEDS = web.AppKey("feeds", asyncio.Task)
FEED_RUN = web.AppKey("feed_run", dict)
HOSTS = web.AppKey("hosts", set)
GATE = web.AppKey("gate", gate.Gate)
PAGE_HEADERS = {
    "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; "
                               "form-action 'self'; frame-ancestors 'none'",
    # same-origin, not no-referrer: under no-referrer browsers send "Origin: null" with every form POST
    # (Fetch spec), and same_origin() would refuse every change made from the console.
    "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff", "Referrer-Policy": "same-origin",
    "X-Frame-Options": "DENY"}
CRAWLER_EVERY = 600  # seconds: reverse DNS for new claimants; the published ranges once a day
NOTIFY_EVERY = 60    # seconds between looks at what is due for the channels (notify.py, alerts.py)


async def _notify_loop(app: web.Application, now_state: Callable[[], tuple[str, settings.Settings]], retention: int) -> None:
    """Keep the figures of each finished day for the report, and send what is due."""
    data, kept = Path(app[DB_PATH]).parent, None

    async def step(what: str, fn: Callable[[], Any]) -> None:
        try:
            await fn()
        except Exception:
            log.exception("%s failed", what)

    async def keep() -> None:
        nonlocal kept
        local = dt.datetime.fromtimestamp(time.time(), local_tz())
        if kept == local.date() or (local.hour == 0 and local.minute < 5):     # the proxy writes its last counters first
            return
        db = connect(app[DB_PATH], readonly=True)
        try:
            report.keep_days(db, data / report.FILE_NAME, local.date(), retention)
        finally:
            db.close()
        kept = local.date()

    async def telegram() -> None:
        own = alerts.get(alerts.load(data / alerts.FILE_NAME), "telegram")
        if alerts.usable(own):
            await notify.tick(app[DB_PATH], now_state()[0], time.time(), events=own["events"])

    async def channels() -> None:
        mode, st = now_state()
        await alerts.tick(app[DB_PATH], mode, time.time(), st)
    while True:
        await step("daily figures", keep)
        await asyncio.sleep(NOTIFY_EVERY)
        await asyncio.gather(step("Telegram", telegram), step("notifications", channels))


async def _crawler_loop(app: web.Application) -> None:
    db_path = app[DB_PATH]
    path = Path(db_path).parent / bots.FILE_NAME
    policy = bots.Policy.load()
    loop = asyncio.get_running_loop()
    while True:
        try:
            await loop.run_in_executor(None, lambda: bots.refresh(path, policy, db_path))
        except Exception:
            log.exception("crawler list refresh failed")
        await asyncio.sleep(CRAWLER_EVERY)


async def feed_run(app: web.Application, sigs: Callable[[], list[dict[str, Any]]]) -> None:
    """One feed watcher pass in a worker thread; at most one at a time."""
    state = app[FEED_RUN]
    if state.get("running"):
        return
    state["running"] = True
    try:
        path = Path(app[DB_PATH]).parent / feeds.FILE_NAME
        await asyncio.get_running_loop().run_in_executor(None, lambda: feeds.run(path, sigs()))
    except Exception:
        log.exception("feed run failed")
    finally:
        state["running"] = False


async def _feeds_loop(app: web.Application, sigs: Callable[[], list[dict[str, Any]]]) -> None:
    await asyncio.sleep(120)          # let a fresh start settle first
    path = Path(app[DB_PATH]).parent / feeds.FILE_NAME
    while True:
        if feeds.due(path):
            await feed_run(app, sigs)
        await asyncio.sleep(3600)


def read_config(config_path: str | None) -> dict[str, Any]:
    """The proxy's YAML config, when the admin container can read it."""
    if not config_path or not os.path.exists(config_path):
        return {}
    import yaml
    with open(config_path, encoding="utf-8") as fh:
        return yaml.safe_load(fh) or {}


def site_names(config_path: str | None) -> list[str]:
    """Site names from the proxy's config, when the admin container can read it."""
    return list(read_config(config_path).get("sites") or {})


def host_ok(host: str, extra: set[str]) -> bool:
    """The Host header names this console: an IP literal, localhost, or a name in AGENTMIRAGE_CONSOLE_HOSTS.
    A page on another domain that re-points its DNS at this address (DNS rebinding) sends its own name: refused."""
    if host.startswith("["):
        name = host[1:host.find("]")] if "]" in host else host
    elif host.count(":") == 1:
        name = host.split(":", 1)[0]
    else:
        name = host
    name = name.lower()
    if name in extra or name == "localhost":
        return True
    try:
        ipaddress.ip_address(name)
        return True
    except ValueError:
        return False


def same_origin(request: web.Request) -> bool:
    """A change must come from this console's own page: same Origin, and not a cross-site fetch."""
    origin = request.headers.get("Origin")
    if origin is None or origin not in (f"http://{request.host}", f"https://{request.host}"):
        return False
    return request.headers.get("Sec-Fetch-Site", "same-origin") == "same-origin"


def make_app(db_path: str, mode: str, config_path: str | None = None, background: bool = True) -> web.Application:
    app = web.Application(middlewares=[_guard])
    app[DB_PATH] = db_path
    app[MODE] = mode
    app[FEED_RUN] = {"running": False}
    data_dir = Path(db_path).parent
    settings_path = data_dir / settings.FILE_NAME
    crawlers_path = data_dir / bots.FILE_NAME
    feeds_path = data_dir / feeds.FILE_NAME
    settings_lock = asyncio.Lock()

    def known_sigs() -> list[dict[str, Any]]:
        """The catalog's signatures and the markers approved so far: a finding either covers is not proposed."""
        return [*compiled["signatures"], *settings.valid_signatures(settings.Settings.load(settings_path).signatures)]
    token = secrets.token_urlsafe(24)          # per process: a form from before a restart asks to reload
    compiled = catalog.compiled(catalog.load())
    rule_list = sorted([*compiled["signatures"], *compiled["behaviors"], bots.RULE, campaigns.RULE, pace.RULE],
                       key=lambda r: (r["category"], r["id"]))
    rule_ids = {r["id"] for r in rule_list}
    engine_rules = Rules(compiled)
    policy = bots.Policy.load()
    app[HOSTS] = {h.strip().lower() for h in env("CONSOLE_HOSTS", "").split(",") if h.strip()}
    admin_token = env("ADMIN_TOKEN") or ""
    door = app[GATE] = gate.Gate(data_dir, admin_token, lambda: syslog_out.SyslogConfig.from_dict(state()[2]["syslog"]),
                                 lambda request: _auth_ok(request, admin_token), same_origin, PAGE_HEADERS)

    def hours_of(request: web.Request) -> int:
        try:
            return min(max(int(request.query.get("hours", "24")), 1), 24 * 30)
        except ValueError:
            return 24

    def state() -> tuple[dict[str, Any], settings.Settings, dict[str, Any]]:
        config = read_config(config_path)
        st = settings.Settings.load(settings_path)
        return config, st, settings.effective(mode, config, st)

    def db_read(fn):
        db = connect(db_path, readonly=True)
        try:
            return fn(db)
        finally:
            db.close()

    def ctx_for(request: web.Request, eff: dict[str, Any]) -> pages.Ctx:
        last = db_read(lambda db: db.execute("SELECT MAX(ts) AS t FROM events").fetchone()["t"])
        query = {k: v for k, v in request.query.items() if k not in ("msg", "auto")}
        return pages.Ctx(path=request.path, query=query, token=token, mode=eff["mode"], now=time.time(),
                         hours=hours_of(request), flash=request.query.get("msg", "")[:300], sensor_last=last, who=request.get(gate.WHO))

    def html(text: str) -> web.Response:
        return web.Response(text=text, content_type="text/html", headers=PAGE_HEADERS)

    async def overview(request: web.Request) -> web.Response:
        _, st, eff = state()
        ctx = ctx_for(request, eff)
        h = ctx.hours

        def read(db):
            now = time.time()
            camps = campaigns.scraping_campaigns(db, h, now)
            pairs = [(c["site"], c["hfp"]) for c in camps]
            ref = store.refused(db, h, now) | {"in_campaigns": store.blocked_members(db, pairs, h, now)}
            return summary(db, h, pairs), soc(db, h, now), store.countries(db, h, now), ref, camps, store.paces(db, h, now)
        s, so, countries, ref, camps, paces = db_read(read)
        manual = sum(1 for u in st.blocks.values() if u > ctx.now)
        return html(pages.overview(ctx, s, so, countries, ref, manual, camps, paces))

    async def events(request: web.Request) -> web.Response:
        config, _, eff = state()
        ctx = ctx_for(request, eff)
        q = request.query
        filters = {k: q.get(k, "")[:120] for k in ("q", "result", "site", "level", "ip", "rule", "country", "method", "status", "hfp")}
        try:
            page = max(1, int(q.get("page", "1")))
        except ValueError:
            page = 1
        per = 100
        rows, total = db_read(lambda db: store.events(db, ctx.hours, limit=per, offset=(page - 1) * per, **filters))
        return html(pages.events_page(ctx, rows, total, filters, list(eff["sites"]), page, per))

    async def events_export(request: web.Request) -> web.Response:
        fmt = request.match_info["fmt"]
        if fmt not in ("csv", "jsonl"):
            raise web.HTTPNotFound()
        q = request.query
        filters = {k: q.get(k, "")[:120] for k in ("q", "result", "site", "level", "ip", "rule", "country", "method", "status", "hfp")}
        rows, _ = db_read(lambda db: store.events(db, hours_of(request), limit=5000, offset=0, **filters))
        if fmt == "jsonl":
            lines = [json.dumps({**r, "outcome": store.outcome(r),
                                 "hits": json.loads(r.get("hits") or "[]"),
                                 "scored": json.loads(r.get("scored") or "[]")}, ensure_ascii=False)
                     for r in rows]
            return web.Response(
                text="\n".join(lines) + ("\n" if lines else ""),
                content_type="application/x-ndjson",
                headers={"Content-Disposition": 'attachment; filename="agentmirage-events.jsonl"',
                         "Cache-Control": "no-store"},
            )
        buf = io.StringIO()
        cols = ("ts", "outcome", "level", "points", "ip", "country", "site", "method", "path", "status", "category", "scored", "ua")
        w = csv.writer(buf)
        w.writerow(cols)

        def safe_csv(v: Any) -> str:
            s = "" if v is None else str(v)
            return "'" + s if s[:1] in ("=", "+", "-", "@", "\t", "\r") else s

        for r in rows:
            scored = ",".join(json.loads(r.get("scored") or "[]"))
            vals = [r["ts"], store.outcome(r), r["level"], r["points"], r["ip"], r.get("country") or "",
                    r.get("site") or "", r.get("method") or "", r.get("path") or "", r.get("status") or "",
                    r.get("category") or "", scored, r.get("ua") or ""]
            w.writerow([safe_csv(v) for v in vals])
        return web.Response(
            text=buf.getvalue(),
            content_type="text/csv",
            headers={"Content-Disposition": 'attachment; filename="agentmirage-events.csv"',
                     "Cache-Control": "no-store"},
        )

    async def clients(request: web.Request) -> web.Response:
        _, _, eff = state()
        ctx = ctx_for(request, eff)

        def read(db):
            return (summary(db, ctx.hours), campaigns.subnet_campaigns(db, ctx.hours, now=ctx.now),
                    campaigns.fingerprint_clusters(db, ctx.hours, now=ctx.now))
        s, subs, fps = db_read(read)
        return html(pages.clients_page(ctx, s, subs, fps))

    async def campaigns_view(request: web.Request) -> web.Response:
        _, st, eff = state()
        ctx = ctx_for(request, eff)
        site, fp = request.query.get("site", "")[:100], request.query.get("fp", "")[:80]
        if site and fp:
            c = db_read(lambda db: campaigns.one_campaign(db, site, fp, ctx.hours, ctx.now))
            if c is None:
                raise web.HTTPFound("/campaigns?" + urlencode({"hours": ctx.hours}))
            return html(campaign_page.campaign_page(ctx, c, eff["campaign_defence"]))
        camps, loads, paces = db_read(lambda db: (campaigns.scraping_campaigns(db, ctx.hours, ctx.now), store.pages(db, now=ctx.now),
                                                  store.paces(db, ctx.hours, ctx.now)))
        return html(campaign_page.campaigns_page(ctx, camps, loads, paces, eff["campaign_defence"], settings.pace_words(st, ctx.now)))

    async def visitors(request: web.Request) -> web.Response:
        _, st, eff = state()
        ctx = ctx_for(request, eff)
        typed = request.query.get("code", "").strip()[:40]
        code = refusal.normal_code(typed) or ""

        def read(db):
            return (store.refusal(db, code) if code else None), store.refusals(db, ctx.hours, ctx.now)
        found, (rows, totals) = db_read(read)
        return html(campaign_page.visitors_page(ctx, code, typed, found, rows, totals, st.passes, unit, engine_rules.shared_name))

    async def client(request: web.Request) -> web.Response:
        _, st, eff = state()
        ctx = ctx_for(request, eff)
        ip = request.query.get("ip", "").strip()
        try:
            ip = str(ipaddress.ip_address(ip))
        except ValueError:
            raise web.HTTPFound("/clients") from None
        addr = ipaddress.ip_address(ip)
        nets = [*eff["allow_base"], *eff["allow_extra"]]
        allowed = any(addr in ipaddress.ip_network(n, strict=False) for n in nets if _valid_net(n))
        info = {"shared": engine_rules.shared_name(ip), "allowed": allowed, "allowed_here": ip in eff["allow_extra"],
                "blocked_until": st.blocks.get(ip, 0) if st.blocks.get(ip, 0) > ctx.now else 0,
                "passes_until": st.passes.get(unit(ip), 0) if st.passes.get(unit(ip), 0) > ctx.now else 0}
        record = db_read(lambda db: store.client(db, ip))
        if record and record.get("last_ua"):
            kind, name = bots.classify(record["last_ua"], ip, policy, bots.Verified(crawlers_path, check_every=0))
            passes_ = kind == "crawler" or (kind == "ai" and any(c.name == name and c.passes for c in policy.ai))
            info["crawler"] = name if passes_ else None
        return html(pages.client_page(ctx, ip, record, info))

    async def rules_view(request: web.Request) -> web.Response:
        _, _, eff = state()
        ctx = ctx_for(request, eff)
        hits = db_read(lambda db: store.rule_hits(db, ctx.hours))
        return html(pages.rules_page(ctx, rule_list, eff["sites"], hits))

    async def bots_view(request: web.Request) -> web.Response:
        _, st, eff = state()
        ctx = ctx_for(request, eff)
        try:
            crawl = json.loads(crawlers_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            crawl = {}
        off = set(st.crawlers_off)
        cl = [{"name": c.name, "user_agent": c.user_agent.pattern, "ranges": c.ranges, "rdns": c.rdns,
               "on": c.name not in off} for c in policy.crawlers]
        ai = [{"name": c.name, "operator": c.operator, "purpose": c.purpose, "checked": bool(c.ranges), "about": c.about}
              for c in policy.ai]
        return html(pages.bots_page(ctx, eff["sites"], cl, st.previews, crawl, db_read(store.traffic), ai))

    async def proposals_view(request: web.Request) -> web.Response:
        _, _, eff = state()
        ctx = ctx_for(request, eff)
        data = feeds.load(feeds_path)
        wanted = {p["id"]: p["value"] for p in data["proposals"] if p["status"] in ("pending", "approved")}

        def read(db):
            return store.ua_seen(db, wanted, ctx.now - 30 * 86400), store.feed_impact(db, ctx.hours, ctx.now)
        seen, impact = db_read(read)
        return html(pages.proposals_page(ctx, data, seen, impact, app[FEED_RUN]["running"]))

    async def game_view(request: web.Request) -> web.Response:
        _, st, eff = state()
        ctx = ctx_for(request, eff)
        gid = request.query.get("id", "")[:40]
        if gid:
            g = db_read(lambda db: store.game(db, gid))
            if g is None:
                raise web.HTTPFound("/game")
            try:
                step = int(request.query["step"])
            except (KeyError, ValueError):
                step = None
            return html(game_page.one_game(ctx, g, step))
        data = db_read(lambda db: store.games(db, ctx.hours, ctx.now))
        return html(game_page.game_page(ctx, data, st.game is True, eff["sites"]))

    async def kb_view(request: web.Request) -> web.Response:
        _, _, eff = state()
        ctx = ctx_for(request, eff)
        scheme = "https" if request.headers.get("X-Forwarded-Proto", "").lower() == "https" else request.scheme
        base = f"{scheme}://{request.host}" if request.host else "http://127.0.0.1:8140"
        return html(kb_page.kb_page(ctx, base, request.query.get("guide", "")[:20]))

    async def settings_view(request: web.Request) -> web.Response:
        _, st, eff = state()
        ctx = ctx_for(request, eff)
        bundle = db_read(lambda db: community.export_bundle(db, st))
        submit_url = community.github_issue_url(bundle)
        return html(pages.settings_page(ctx, eff, st.blocks, st.history, community_submit_url=submit_url))

    channels_path, alerts_path = data_dir / alerts.FILE_NAME, data_dir / alerts.STATE_NAME

    def chosen(request: web.Request) -> tuple[str, dict[str, Any], str]:
        """The period of the report page: its name, the report, and an error text."""
        _, st, eff = state()
        now = time.time()
        today = dt.datetime.fromtimestamp(now, local_tz()).date()
        name, error = request.query.get("range", "7d")[:20], ""
        try:
            first, last = report.period(name, today, request.query.get("from", "")[:10], request.query.get("to", "")[:10])
        except ValueError as exc:
            error, name = str(exc), "7d"
            first, last = report.period(name, today)
        title = alerts.load(channels_path)["report"]["name"]
        return name, db_read(lambda db: report.build(db, data_dir / report.FILE_NAME, first, last, now, mode=eff["mode"], name=title,
                                                     waiting=alerts.waiting(db, data_dir, st, now), defence=eff["campaign_defence"])), error

    async def report_view(request: web.Request) -> web.Response:
        name, d, error = chosen(request)
        ctx = ctx_for(request, state()[2])
        if error:
            ctx.flash = "!" + error
        return html(alerts_page.report_page(ctx, name, d, alerts.load(channels_path)))

    async def report_file(request: web.Request) -> web.Response:
        _, d, _ = chosen(request)
        r = html(report.document(d))
        if request.match_info["how"] == "download":
            r.headers["Content-Disposition"] = f'attachment; filename="{report.file_name(d)}"'
        return r

    async def notifications_view(request: web.Request) -> web.Response:
        ctx = ctx_for(request, state()[2])
        cfg = alerts.load(channels_path)
        edit = alerts.get(cfg, request.query.get("edit", "")[:40])
        new = request.query.get("new", "")
        return html(alerts_page.notifications_page(ctx, cfg, alerts.load_state(alerts_path), edit, new if new in alerts.KINDS else "",
                                                   notify.load(data_dir / notify.FILE_NAME)))

    async def alert_action(do: str, form: Any, st: settings.Settings, eff: dict[str, Any], who: str) -> str:
        """The forms of the Notifications page. Returns the message to show, "!" first when something went wrong."""
        cfg, now = alerts.load(channels_path), time.time()
        if do == "channel_test":
            c = alerts.get(cfg, str(form.get("id", "")))
            if c is None:
                return "!" + t("Unknown channel.", "Bilinmeyen kanal.")
            ok, detail = await alerts.send(c, cfg["mail"], alerts.test_message())
            alerts.note(alerts_path, c, "test", ok, detail, now)
            return ("" if ok else "!") + f"{c['name']}: " + (t("test message sent", "deneme mesajı gönderildi") if ok else t("not sent", "gönderilemedi")) + f" ({detail})."
        if do == "report_now":
            to = [c for c in cfg["channels"] if alerts.usable(c) and "report" in c["events"]]
            if not to:
                return "!" + t("No channel gets the report. Tick “Management report” in a channel first.",
                               "Raporu alan kanal yok. Önce bir kanalda “Yönetici raporu”nu işaretleyin.")
            today = dt.datetime.fromtimestamp(now, local_tz()).date()
            first, last = report.period("week", today)
            m = db_read(lambda db: alerts.report_message(report.build(
                db, data_dir / report.FILE_NAME, first, last, now, mode=eff["mode"], name=cfg["report"]["name"],
                waiting=alerts.waiting(db, data_dir, st, now), defence=eff["campaign_defence"])))
            got = await asyncio.gather(*(alerts.send(c, cfg["mail"], m) for c in to))
            for c, (ok, detail) in zip(to, got, strict=True):
                alerts.note(alerts_path, c, "report", ok, detail, now)
            bad = [f"{c['name']} ({detail})" for c, (ok, detail) in zip(to, got, strict=True) if not ok]
            return "!" + t("Not sent: ", "Gönderilemedi: ") + ", ".join(bad) if bad else t("Last week's report was sent.", "Geçen haftanın raporu gönderildi.")
        try:
            msg, cid = alerts.apply(do, form, cfg, st, who, now)
        except ValueError as exc:
            return "!" + str(exc)
        alerts.save(channels_path, cfg)
        st.save(settings_path)
        if cid:
            alerts.forget(alerts_path, cid)
        return msg

    async def action(request: web.Request) -> web.Response:
        form = await request.post()
        back = str(form.get("back", "/"))
        if not back.startswith("/") or back.startswith("//") or "\\" in back:
            back = "/"
        if not same_origin(request) or not secrets.compare_digest(str(form.get("token", "")), token):
            raise web.HTTPForbidden(text="This change did not come from the console page. Reload it and try again.\n")
        user, ip = request.get(gate.WHO), request.remote or "?"
        who = f"{user.name} ({ip})" if user else ip
        if str(form.get("do", "")) in ("directory_test", "access_test", "session_end"):
            raise await door.action(request, str(form["do"]), form, state()[1], back)
        if str(form.get("do", "")) in ("channel_test", "report_now"):      # these wait for another server, so not under the lock
            _, st, eff = state()
            msg = await alert_action(str(form["do"]), form, st, eff, who)
            raise web.HTTPSeeOther(back + ("&" if "?" in back else "?") + urlencode({"msg": msg}))
        async with settings_lock:
            config, st, eff = state()
            do = str(form.get("do", ""))
            if do in gate.OWN_ACTIONS:
                r = await door.action(request, do, form, st, back)
                st.save(settings_path)
                raise r
            if do == "feed_run":
                started = not app[FEED_RUN]["running"]
                if started:
                    asyncio.get_running_loop().create_task(feed_run(app, known_sigs))
                msg = t("Scan started; reload the page in a minute.", "Tarama başladı; bir dakika sonra sayfayı yenileyin.") \
                    if started else t("A scan is already running.", "Zaten bir tarama sürüyor.")
                raise web.HTTPSeeOther(back + ("&" if "?" in back else "?") + urlencode({"msg": msg}))
            if do in ("channel_save", "channel_switch", "channel_delete", "mail_server", "report_plan"):
                msg = await alert_action(do, form, st, eff, who)
                if do == "channel_save" and not msg.startswith("!"):
                    back = "/notifications"                    # done: close the form
                raise web.HTTPSeeOther(back + ("&" if "?" in back else "?") + urlencode({"msg": msg}))
            if do == "syslog_test":
                cfg = syslog_out.SyslogConfig.from_dict(eff["syslog"])
                ok, detail = await asyncio.get_running_loop().run_in_executor(
                    None, lambda: syslog_out.SyslogSender().send_test(cfg))
                msg = detail if ok else "!" + detail
                raise web.HTTPSeeOther(back + ("&" if "?" in back else "?") + urlencode({"msg": msg}))
            if do == "webhook_test":
                wcfg = webhook.WebhookConfig.from_dict(eff["webhook_cfg"])
                ok, detail = await asyncio.get_running_loop().run_in_executor(
                    None, lambda: webhook.WebhookSender.send_test(wcfg))
                msg = detail if ok else "!" + detail
                raise web.HTTPSeeOther(back + ("&" if "?" in back else "?") + urlencode({"msg": msg}))
            try:
                if do.startswith("feed_"):
                    msg = feeds.decide(feeds_path, st, do, form, who)
                else:
                    msg = apply_action(do, form, st, eff, config, who, rule_ids, {c.name for c in policy.crawlers})
            except ValueError as exc:
                msg = "!" + str(exc)
            else:
                st.save(settings_path)
                wcfg = webhook.WebhookConfig.from_dict(eff["webhook_cfg"])
                if wcfg.enabled and do in ("block", "unblock", "pass"):
                    ip_val = str(form.get("value", "")).strip()
                    ev_name = "ip.blocked" if do == "block" else "ip.unblocked"
                    extra = {"until": int(st.blocks.get(ip_val, 0)), "category": "manual", "source": "console"} if do == "block" else {"source": "console"}
                    body = webhook.build_payload(ev_name, ip=ip_val, **extra)
                    asyncio.get_running_loop().run_in_executor(None, lambda: webhook.post_once(wcfg, ev_name, body))
        sep = "&" if "?" in back else "?"
        raise web.HTTPSeeOther(back + sep + urlencode({"msg": msg}))

    async def users_view(request: web.Request) -> web.Response:
        ctx, d = ctx_for(request, state()[2]), door.store.load()
        return html(users_page.users_page(ctx, d, door.sessions.list(d, ctx.now), door.tested.get(ctx.who.name if ctx.who else ""), door._plain(request)))

    def access_rows(request: web.Request, limit: int, offset: int = 0) -> tuple[list[dict[str, Any]], int]:
        q = request.query
        return door.log.find(time.time() - hours_of(request) * 3600, user=q.get("user", "")[:80], kind=q.get("kind", "")[:20], q=q.get("q", "")[:120],
                             failed=q.get("ok") == "0", limit=limit, offset=offset)

    async def access_view(request: web.Request) -> web.Response:
        eff = state()[2]
        ctx, target = ctx_for(request, eff), syslog_out.SyslogConfig.from_dict(eff["syslog"])
        try:
            page = min(max(1, int(request.query.get("page", "1"))), 10**6)
        except ValueError:
            page = 1
        rows, total = access_rows(request, 100, (page - 1) * 100)
        return html(users_page.access_page(ctx, rows, total, page, 100, door.log.users(ctx.now - ctx.hours * 3600), door.store.load(),
                                           f"{target.host}:{target.port}" if target.enabled else ""))

    async def access_export(request: web.Request) -> web.Response:
        rows, fmt = access_rows(request, 50_000)[0], request.match_info["fmt"]
        body = access.as_jsonl(rows) if fmt == "jsonl" else access.as_csv(rows)
        return web.Response(text=body, content_type="application/x-ndjson" if fmt == "jsonl" else "text/csv",
                            headers={"Content-Disposition": f'attachment; filename="agentmirage-access.{fmt}"', "Cache-Control": "no-store"})

    async def account_view(request: web.Request) -> web.Response:
        return await door.account_view(request, ctx_for(request, state()[2]))

    async def api(request: web.Request) -> web.Response:
        return web.json_response(db_read(lambda db: summary(db, hours_of(request))), headers={"Cache-Control": "no-store"})

    feed_token = env("FEED_TOKEN")
    metrics_token = env("METRICS_TOKEN")

    async def prom_metrics(request: web.Request) -> web.Response:
        """Prometheus /metrics exposition endpoint."""
        if metrics_token:
            given = request.headers.get("Authorization", "").removeprefix("Bearer ").strip() or request.query.get("token", "")
            if not hmac.compare_digest(given.encode(), metrics_token.encode()):
                return web.Response(status=401, text="token required\n", headers={"WWW-Authenticate": "Bearer"})
        _, st, eff = state()
        now = time.time()
        manual = sum(1 for u in st.blocks.values() if u > now)
        text = db_read(lambda db: metrics.render(db, mode=eff["mode"], manual_blocks=manual, now=now))
        return web.Response(text=text, content_type="text/plain",
                            headers={"Cache-Control": "no-store"})

    async def community_feed(request: web.Request) -> web.Response:
        """Opt-in MirageNet anonymized community threat intelligence bundle (no IPs, no sites, no paths)."""
        _, st, _ = state()
        if not st.community_share:
            raise web.HTTPNotFound(text="Community intelligence sharing is disabled (enable in Settings & SIEM).\n")
        if feed_token:
            given = request.headers.get("Authorization", "").removeprefix("Bearer ").strip() or request.query.get("token", "")
            if not hmac.compare_digest(given.encode(), feed_token.encode()):
                return web.Response(status=401, text="token required\n", headers={"WWW-Authenticate": "Bearer"})
        doc = db_read(lambda db: community.export_bundle(db, st))
        return web.json_response(doc, headers={"Cache-Control": "no-store"})

    async def feed(request: web.Request) -> web.Response:
        """The blocked addresses (blocklist.py) for a load balancer, WAF or firewall to pull.

        Supports ``/feed/blocked.{fmt}``, ``/feed/blocked-v4.{fmt}`` and ``/feed/blocked-v6.{fmt}``,
        optional ``?category=ai_framework,attacker``, ``?source=score|console``, ``?family=4|6``,
        and ``ETag`` / ``If-None-Match`` (304 Not Modified) for low-overhead polling.
        """
        fmt = request.match_info["fmt"]
        if fmt not in blocklist.FORMATS:
            raise web.HTTPNotFound()
        if feed_token:
            given = request.headers.get("Authorization", "").removeprefix("Bearer ").strip() or request.query.get("token", "")
            if not hmac.compare_digest(given.encode(), feed_token.encode()):
                return web.Response(status=401, text="token required\n", headers={"WWW-Authenticate": "Bearer"})
        fam_s = request.match_info.get("fam") or request.query.get("family", "")
        family = int(fam_s) if fam_s in ("4", "6") else None
        cats = [c for c in request.query.get("category", "").split(",") if c.strip()] or None
        source = request.query.get("source", "").strip()
        if source not in ("", "score", "console"):
            source = ""
        doc = blocklist.load(data_dir / blocklist.FILE_NAME)
        body = blocklist.render(doc, fmt, time.time(), family=family, categories=cats, source=source)
        etag = blocklist.etag_for(body)
        if request.headers.get("If-None-Match") == etag:
            return web.Response(status=304, headers={"ETag": etag, "Cache-Control": "no-cache"})
        ctype = "application/json" if fmt == "json" else "text/plain"
        return web.Response(text=body, content_type=ctype,
                            headers={"ETag": etag, "Cache-Control": "no-cache"})

    async def healthz(_: web.Request) -> web.Response:
        return web.Response(text="ok\n")

    async def close_log(_: web.Application) -> None:
        door.log.close()
        door.sender.close()
    app.on_cleanup.append(close_log)

    async def on_startup(app: web.Application) -> None:
        def now_state() -> tuple[str, settings.Settings]:
            _, st, eff = state()
            return eff["mode"], st
        retention = read_config(config_path).get("retention_days")
        app[NOTIFY] = asyncio.create_task(_notify_loop(app, now_state, retention if isinstance(retention, int) else 30))
        app[CRAWLERS] = asyncio.create_task(_crawler_loop(app))
        app[FEEDS] = asyncio.create_task(_feeds_loop(app, known_sigs))

    async def on_cleanup(app: web.Application) -> None:
        app[NOTIFY].cancel()
        app[CRAWLERS].cancel()
        app[FEEDS].cancel()

    if background:   # the notifications and the crawler list; tests run without them
        app.on_startup.append(on_startup)
        app.on_cleanup.append(on_cleanup)
    for path, handler in (("/", overview), ("/events", events), ("/clients", clients), ("/client", client),
                          ("/campaigns", campaigns_view), ("/visitors", visitors),
                          ("/rules", rules_view), ("/bots", bots_view), ("/proposals", proposals_view),
                          ("/game", game_view), ("/kb", kb_view), ("/report", report_view), ("/notifications", notifications_view), ("/settings", settings_view),
                          ("/users", users_view), ("/access-log", access_view), ("/login", door.login_view), ("/account", account_view)):
        app.router.add_get(path, handler)
    app.router.add_post("/action", action)
    app.router.add_post("/login", door.login_post)
    app.router.add_post("/logout", door.logout)
    app.router.add_post("/account", door.account_post)
    app.router.add_get("/access-log/export.{fmt:csv|jsonl}", access_export)
    app.router.add_get("/events/export.{fmt}", events_export)
    app.router.add_get("/report/{how:print|download}", report_file)
    app.router.add_get("/api/summary", api)
    app.router.add_get("/feed/community.json", community_feed)
    app.router.add_get("/feed/blocked.{fmt}", feed)
    app.router.add_get("/feed/blocked-v{fam:4|6}.{fmt}", feed)
    app.router.add_get("/metrics", prom_metrics)
    app.router.add_get("/healthz", healthz)
    return app


def _valid_net(text: str) -> bool:
    try:
        ipaddress.ip_network(text, strict=False)
        return True
    except ValueError:
        return False


def _auth_ok(request: web.Request, expected: str) -> bool:
    """Check optional AGENTMIRAGE_ADMIN_TOKEN via Bearer or HTTP Basic Auth (password or username)."""
    auth = request.headers.get("Authorization", "")
    if auth.startswith("Bearer "):
        return hmac.compare_digest(auth[7:].strip().encode(), expected.encode())
    if auth.startswith("Basic "):
        try:
            raw = base64.b64decode(auth[6:].strip(), validate=True).decode("utf-8", "replace")
        except (ValueError, UnicodeDecodeError):
            return False
        user, _, pw = raw.partition(":")
        return hmac.compare_digest(pw.encode(), expected.encode()) or hmac.compare_digest(user.encode(), expected.encode())
    return False


@web.middleware
async def _guard(request: web.Request, handler):
    if request.path != "/healthz" and not host_ok(request.host or "", request.app[HOSTS]):
        return web.Response(status=421, text="Unknown host for this console.\n")
    return await request.app[GATE].guard(request, handler)


def apply_action(do: str, form, st: settings.Settings, eff: dict[str, Any], config: dict[str, Any], who: str,
                 rule_ids: set[str], crawler_names: set[str], now: float | None = None) -> str:
    """Change ``st`` for one console action and note it; returns the message shown. ValueError: nothing changed."""
    now = time.time() if now is None else now
    value = str(form.get("value", "")).strip()[:100]

    def site_name() -> str:
        name = str(form.get("site", ""))
        if name not in eff["sites"]:
            raise ValueError(t("Unknown site.", "Bilinmeyen site."))
        return name

    def address() -> str:
        try:
            return str(ipaddress.ip_address(value))
        except ValueError:
            raise ValueError(t("Not an IP address.", "Bu bir IP adresi değil.")) from None

    if do == "mode":
        if value not in ("observe", "block"):
            raise ValueError(t("Unknown mode.", "Bilinmeyen mod."))
        st.mode = value
        st.note("mode", value, who, now)
        return t(f"Mode: {value}.", "Mod: " + ("engelleme" if value == "block" else "izleme") + ".")
    if do == "allow_add":
        try:
            net = settings.network(value)
        except ValueError:
            raise ValueError(t("Not an address or network.", "Adres ya da ağ değil.")) from None
        if net in st.allow_ips or net in eff["allow_base"]:
            raise ValueError(t("Already on the allow list.", "Zaten izin listesinde."))
        st.allow_ips.append(net)
        st.note("allow_add", net, who, now)
        return t(f"{net} is never scored now.", f"{net} artık hiç puanlanmaz.")
    if do == "allow_remove":
        if value not in st.allow_ips:
            raise ValueError(t("Only addresses added here can be removed here.", "Yalnızca buradan eklenen adresler buradan çıkarılabilir."))
        st.allow_ips.remove(value)
        st.note("allow_remove", value, who, now)
        return t(f"{value} removed from the allow list.", f"{value} izin listesinden çıkarıldı.")
    if do == "block":
        ip = address()
        try:
            hours = int(str(form.get("hours", "24")))
        except ValueError:
            hours = 24
        if hours not in (0, 1, 24, 168, 720):
            raise ValueError(t("Unknown duration.", "Bilinmeyen süre."))
        until = now + (hours * 3600 if hours else 100 * 365 * 86400)
        st.blocks[ip] = until
        st.note("block", f"{ip} {hours or '∞'} h", who, now)
        return t(f"{ip} is refused now.", f"{ip} artık reddediliyor.")
    if do == "pass":
        ip = address()
        st.passes = {k: v for k, v in st.passes.items() if v > now}
        st.passes[unit(ip)] = now + campaign_page.PASS_HOURS * 3600
        st.blocks.pop(ip, None)
        st.clears = {k: v for k, v in st.clears.items() if v > now - 3 * 86400}
        st.clears[ip] = now
        st.note("pass", ip, who, now)
        return t(f"{ip} is let through for 30 days.", f"{ip} 30 gün boyunca geçebilir.")
    if do == "pass_remove":
        ip = address()
        if st.passes.pop(unit(ip), None) is None:
            raise ValueError(t("That address was not let through by hand.", "Bu adrese elle izin verilmemişti."))
        st.note("pass_remove", ip, who, now)
        return t(f"Permission for {ip} removed.", f"{ip} için geçiş izni kaldırıldı.")
    if do == "campaign_defence":
        if value not in ("on", "off"):
            raise ValueError(t("Unknown value.", "Bilinmeyen değer."))
        st.campaign_defence = value == "on"
        st.note("campaign_defence", value, who, now)
        return (t("Campaign requests are refused in block mode.", "Kampanya istekleri engelleme modunda reddediliyor.") if st.campaign_defence
                else t("Campaign requests are only marked.", "Kampanya istekleri yalnız işaretleniyor."))
    if do == "pace":
        name, where, ua_id = site_name(), str(form.get("endpoint", "")), str(form.get("ua", ""))
        if not (where.startswith("/") and len(where) <= 200 and re.fullmatch(r"[0-9a-f]{12}", ua_id)) or value not in (*settings.PACE_WORDS, "undo"):
            raise ValueError(t("Unknown value.", "Bilinmeyen değer."))
        key = settings.pace_key(name, where, ua_id)
        st.paces = {k: v for k, v in st.paces.items() if v.get("until", 0) > now}
        if value == "undo":
            st.paces.pop(key, None)
        elif key not in st.paces and len(st.paces) >= 500:
            raise ValueError(t("Too many decisions are stored.", "Çok fazla karar kayıtlı."))
        else:
            st.paces[key] = {"says": value, "until": now + campaign_page.PASS_HOURS * 3600}
        st.note("pace", f"{name}{where}: {value}", who, now)
        return {"refuse": t("Confirmed for 30 days. It is refused while the campaign defence is on.", "30 gün için onaylandı. Kampanya savunması açıkken reddedilir."),
                "ignore": t("Ignored for 30 days.", "30 gün boyunca yok sayılacak."), "undo": t("Decision removed.", "Karar kaldırıldı.")}[value]
    if do == "site_ai":
        name, purpose = site_name(), str(form.get("purpose", ""))
        if purpose not in bots.PURPOSES or value not in bots.AI_CHOICES:
            raise ValueError(t("Unknown AI bot policy.", "Bilinmeyen YZ botu politikası."))
        st.site(name).setdefault("ai", {})[purpose] = value
        st.note("site_ai", f"{name}: {purpose} {value}", who, now)
        what = pages.purpose_name(purpose)
        return {"pass": t(f"{name}: {what} bots pass.", f"{name}: {what} botları geçer."),
                "refuse": t(f"{name}: {what} bots are blocked.", f"{name}: {what} botları engellenir."),
                "default": t(f"{name}: {what} bots follow the bot policy.", f"{name}: {what} botları bot politikasına uyar.")}[value]
    if do == "unblock":
        ip = address()
        if st.blocks.pop(ip, None) is None:
            raise ValueError(t("That address was not blocked by hand.", "Bu adres elle engellenmemişti."))
        st.note("unblock", ip, who, now)
        return t(f"Block on {ip} lifted.", f"{ip} engeli kaldırıldı.")
    if do == "clear":
        ip = address()
        st.clears = {k: v for k, v in st.clears.items() if v > now - 3 * 86400}
        st.clears[ip] = now
        st.note("clear", ip, who, now)
        return t(f"Score of {ip} reset.", f"{ip} puanı sıfırlandı.")
    if do == "site_bots":
        name = site_name()
        val = {"on": "block", "off": "allow"}.get(value, value)
        if val not in bots.POLICIES:
            raise ValueError(t("Unknown bot policy.", "Bilinmeyen bot politikası."))
        st.site(name)["bots"] = val
        st.note("site_bots", f"{name}: {val}", who, now)
        return {"block": t(f"{name}: bots refused.", f"{name}: botlar reddediliyor."),
                "hostile": t(f"{name}: only hostile bots refused.", f"{name}: yalnız kötü niyetli botlar reddediliyor."),
                "allow": t(f"{name}: bots allowed.", f"{name}: botlar serbest.")}[val]
    if do == "rule":
        name, rid = site_name(), str(form.get("rule", ""))
        if rid not in rule_ids:
            raise ValueError(t("Unknown rule.", "Bilinmeyen kural."))
        off = set(eff["sites"][name]["disable"])
        off.discard(rid) if value == "on" else off.add(rid)
        st.site(name)["disable"] = sorted(off)
        st.note("rule", f"{name}: {rid} {value}", who, now)
        return t(f"{rid} is {value} on {name}.", f"{rid}, {name} için {'açık' if value == 'on' else 'kapalı'}.")
    if do == "crawler":
        name = str(form.get("name", ""))
        if name not in crawler_names:
            raise ValueError(t("Unknown crawler.", "Bilinmeyen bot."))
        off = set(st.crawlers_off)
        off.discard(name) if value == "on" else off.add(name)
        st.crawlers_off = sorted(off)
        st.note("crawler", f"{name} {value}", who, now)
        return t(f"Crawler {name}: {'passes' if value == 'on' else 'refused'}.",
                 f"{name} botu: {'geçer' if value == 'on' else 'engellenir'}.")
    if do == "previews":
        st.previews = value == "on"
        st.note("previews", value, who, now)
        return t(f"Link previews: {'pass' if st.previews else 'refused'}.",
                 f"Bağlantı önizlemeleri: {'geçer' if st.previews else 'reddedilir'}.")
    if do == "game":
        if value not in ("on", "off"):
            raise ValueError(t("Unknown value.", "Bilinmeyen değer."))
        st.game = value == "on"
        st.note("game", value, who, now)
        return t(f"Game trap: {value}. The proxy applies it within 15 s.",
                 f"Oyun tuzağı {'açıldı' if st.game else 'kapatıldı'}. Proxy 15 sn içinde uygular.")
    if do == "tarpit":
        if value not in ("on", "off"):
            raise ValueError(t("Unknown value.", "Bilinmeyen değer."))
        st.tarpit = value == "on"
        st.note("tarpit", value, who, now)
        return t(f"Endless API trap: {value}. The proxy applies it within 15 s.",
                 f"Sonsuz API tuzağı {'açıldı' if st.tarpit else 'kapatıldı'}. Proxy 15 sn içinde uygular.")
    if do == "community_share":
        if value not in ("on", "off"):
            raise ValueError(t("Unknown value.", "Bilinmeyen değer."))
        st.community_share = value == "on"
        st.note("community_share", value, who, now)
        return t(f"MirageNet community feed (/feed/community.json): {value}.",
                 f"MirageNet topluluk akışı (/feed/community.json): {'açıldı' if st.community_share else 'kapatıldı'}.")
    if do == "syslog":
        host = str(form.get("host", "")).strip()[:255]
        if not host or value == "off":
            st.syslog = {"host": ""}
            st.note("syslog", "off", who, now)
            return t("Syslog export disabled.", "Syslog dışa aktarımı kapatıldı.")
        try:
            port = int(str(form.get("port", "514")).strip())
        except ValueError as exc:
            raise ValueError(t("Port must be a number between 1 and 65535.", "Port 1 ile 65535 arasında bir sayı olmalı.")) from exc
        if not (1 <= port <= 65535):
            raise ValueError(t("Port must be between 1 and 65535.", "Port 1 ile 65535 arasında olmalı."))
        proto = str(form.get("proto", "udp")).lower()
        fmt = str(form.get("fmt", "cef")).lower()
        min_level = str(form.get("min_level", "none")).lower()
        if proto not in syslog_out.PROTOS:
            raise ValueError(t("Protocol must be udp or tcp.", "Protokol udp veya tcp olmalı."))
        if fmt not in syslog_out.FORMATS:
            raise ValueError(t("Format must be cef, rfc5424 or json.", "Biçim cef, rfc5424 veya json olmalı."))
        if min_level not in syslog_out.MIN_LEVELS:
            raise ValueError(t("Unknown minimum severity.", "Bilinmeyen en düşük önem düzeyi."))
        cfg = syslog_out.SyslogConfig(host=host, port=port, proto=proto, fmt=fmt, min_level=min_level)
        st.syslog = cfg.to_dict()
        st.note("syslog", f"{proto}://{host}:{port} ({fmt}, {min_level}+)", who, now)
        return t(f"Syslog export saved ({fmt.upper()} over {proto.upper()} to {host}:{port}). Applies within 15 s.",
                 f"Syslog dışa aktarımı kaydedildi ({host}:{port}, {proto.upper()}/{fmt.upper()}). 15 sn içinde uygulanır.")
    if do == "webhook":
        url = str(form.get("url", "")).strip()[:512]
        if not url or value == "off":
            st.webhook = {"url": "", "secret": ""}
            st.note("webhook", "off", who, now)
            return t("Webhook disabled.", "Webhook kapatıldı.")
        if not url.startswith(("http://", "https://")):
            raise ValueError(t("Webhook URL must start with http:// or https://.",
                               "Webhook adresi http:// veya https:// ile başlamalı."))
        secret = str(form.get("secret", "")).strip()[:256]
        if not secret and st.webhook.get("url") == url:
            secret = str(st.webhook.get("secret") or "")
        st.webhook = {"url": url, "secret": secret}
        st.note("webhook", url, who, now)
        return t("Webhook saved. Applies within 15 s.", "Webhook kaydedildi. 15 sn içinde uygulanır.")
    raise ValueError(t("Unknown action.", "Bilinmeyen işlem."))


def main(db_path: str, host: str, port: int, mode: str, config_path: str | None = None) -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    # Wait for the proxy to create the database on first start.
    for _ in range(60):
        if os.path.exists(db_path):
            break
        time.sleep(1)
    cert, key = env("TLS_CERT"), env("TLS_KEY")
    tls = None
    if cert:
        tls = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
        tls.load_cert_chain(cert, key or None)
    web.run_app(make_app(db_path, mode, config_path), host=host, port=port, access_log=None, ssl_context=tls)
