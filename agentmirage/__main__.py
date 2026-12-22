"""AgentMirage command line.

    agentmirage setup                 interactive setup wizard (scenarios)
    agentmirage replay LOG...         score existing access logs offline
    agentmirage export FORMAT         rules for ModSecurity/Coraza (OWASP CRS), nginx, HAProxy, other WAFs
    agentmirage serve / admin         the sensor (proxy, and verdict port for forward-auth) and its console
    agentmirage users                 the console's local accounts, for when nobody can sign in
    agentmirage match / check / compile / digest   development and maintenance
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from . import __version__, env


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="agentmirage", description="AgentMirage: detect and block AI-driven attack tooling.")
    ap.add_argument("--version", action="version", version=f"agentmirage {__version__}")
    ap.add_argument("--lang", choices=["tr", "en"], help="interface language (default: from LANG)")
    sub = ap.add_subparsers(dest="cmd", required=True)

    st = sub.add_parser("setup", help="interactive setup wizard")
    st.add_argument("--out", default="deploy", help="folder for the generated files (default: deploy)")
    st.add_argument("--scenario", choices=["tunnel", "reverse-proxy", "forward-auth", "workers", "replay", "waf-export"])
    st.add_argument("--answers", help="answers file (YAML) instead of questions")
    st.add_argument("--save-answers", help="also write the answers to this file")
    st.add_argument("--force", action="store_true", help="overwrite existing files")

    rp = sub.add_parser("replay", help="score existing access logs offline")
    rp.add_argument("logs", nargs="+", type=Path)
    rp.add_argument("--format", choices=["auto", "combined", "json", "csv"], default="auto")
    rp.add_argument("--ip-from", choices=["remote_addr", "x_forwarded_for", "x_real_ip"], default="remote_addr")
    rp.add_argument("--trusted", default="", help="comma-separated proxy CIDRs to skip in X-Forwarded-For")
    rp.add_argument("--disable", default="", help="comma-separated rule ids to skip")
    rp.add_argument("--db", help="also store scored events in this SQLite file (open it with `agentmirage admin --db`)")
    rp.add_argument("--json", action="store_true", help="machine-readable output")
    rp.add_argument("--top", type=int, default=20)

    ex = sub.add_parser("export", help="write rules for other tools")
    ex.add_argument("format", choices=["modsecurity", "nginx-map", "haproxy", "regex", "owasp"])
    ex.add_argument("--min-confidence", choices=["high", "medium", "low"], default="high")
    ex.add_argument("--category", action="append", help="limit to a category (repeatable)")
    ex.add_argument("--action", choices=["pass", "deny", "crs"], default="pass",
                    help="ModSecurity only; crs = add to the OWASP CRS anomaly score (install as a CRS plugin)")

    sv = sub.add_parser("serve", help="run the reverse-proxy sensor")
    sv.add_argument("--config", default="/etc/agentmirage/agentmirage.yaml")
    sv.add_argument("--host", default="0.0.0.0")
    sv.add_argument("--port", type=int, default=8080)
    sv.add_argument("--verdict-port", type=int, default=int(env("VERDICT_PORT", "0") or 0),
                    help="also answer forward-auth questions (nginx auth_request, Traefik, Caddy) on this port; 0 = off")
    ad = sub.add_parser("admin", help="run the console and send the notifications")
    ad.add_argument("--db", default="/data/agentmirage.sqlite3")
    ad.add_argument("--host", default="0.0.0.0")
    ad.add_argument("--port", type=int, default=8140)
    ad.add_argument("--config", default="/etc/agentmirage/agentmirage.yaml", help="sensor config, read for the site list")
    us = sub.add_parser("users", help="the console's local accounts: list them, set a password, or switch sign-in off")
    us.add_argument("do", choices=["list", "passwd", "login-off"])
    us.add_argument("name", nargs="?", default="", help="for passwd; an unknown name becomes a new administrator")
    us.add_argument("--db", default="/data/agentmirage.sqlite3", help="accounts.json is next to it")
    sub.add_parser("health", help="exit 0 when the sensor or the console on this machine answers (the container's health check)")
    dg = sub.add_parser("digest", help="print the daily message without sending it")
    dg.add_argument("--db", default="/data/agentmirage.sqlite3")
    dg.add_argument("--today", action="store_true", help="today so far instead of yesterday")
    cr = sub.add_parser("crawlers", help="refresh the verified crawler list now (the admin container does it on its own)")
    cr.add_argument("--db", default="/data/agentmirage.sqlite3", help="crawlers.json is written next to it")
    cr.add_argument("--check", nargs=2, metavar=("UA", "IP"), help="only say how one client would be treated")
    m = sub.add_parser("match", help="show which rules one request matches")
    m.add_argument("--ua", default="")
    m.add_argument("--path", default="/")
    m.add_argument("--query", default="")
    m.add_argument("--body", default="")
    sub.add_parser("compile", help="validate the catalog and write edge/src/generated/*.json")
    sub.add_parser("check", help="validate, run vectors, and fail if generated files are stale")
    args = ap.parse_args(argv)

    from .i18n import set_lang
    set_lang(args.lang)

    if args.cmd == "setup":
        from .wizard import main as wizard
        return wizard(args.out, args.answers, args.save_answers, args.force, args.scenario, args.lang)
    if args.cmd == "replay":
        from .replay import format_report, replay, report_json
        split = lambda v: [x.strip() for x in v.split(",") if x.strip()]  # noqa: E731
        missing = [p for p in args.logs if not p.exists()]
        if missing:
            print(f"not found: {', '.join(map(str, missing))}", file=sys.stderr)
            return 2
        rep = replay(args.logs, fmt=args.format, ip_from=args.ip_from, trusted=split(args.trusted),
                     disable=split(args.disable), db=args.db)
        print(json.dumps(report_json(rep), indent=2, default=str) if args.json else format_report(rep, args.top))
        return 0
    if args.cmd == "export":
        from . import export
        sigs = export.select(args.min_confidence, args.category)
        if args.format == "owasp":       # every rule, whatever --min-confidence says
            body = export.owasp_markdown()
        else:
            body = export.modsecurity(sigs, action=args.action) if args.format == "modsecurity" else export.FORMATS[args.format](sigs)
        sys.stdout.write(body)
        return 0
    if args.cmd == "serve":
        from .proxy import main as serve
        serve(args.config, args.host, args.port, args.verdict_port)
        return 0
    if args.cmd == "admin":
        from .admin import main as admin
        admin(args.db, args.host, args.port, env("MODE", "observe"), args.config)
        return 0
    if args.cmd == "users":
        import getpass

        from . import accounts
        ask = getpass.getpass if sys.stdin.isatty() else lambda _: sys.stdin.readline().rstrip("\n")
        return accounts.command(args.db, args.do, args.name, ask)
    if args.cmd == "health":
        import http.client
        import ssl
        import urllib.request
        own = ssl._create_unverified_context()      # our own certificate, on the loopback address
        for port in [env("HEALTH_PORT")] if env("HEALTH_PORT") else ["8080", "8140"]:
            for scheme in ("http", "https"):
                try:
                    if urllib.request.urlopen(f"{scheme}://127.0.0.1:{port}/healthz", timeout=2, context=own).status == 200:  # noqa: S310
                        return 0
                except (OSError, http.client.HTTPException):
                    continue
        return 1
    if args.cmd == "crawlers":
        from . import bots
        policy, path = bots.Policy.load(), Path(args.db).parent / bots.FILE_NAME
        if args.check:
            kind, name = bots.classify(args.check[0], args.check[1], policy, bots.Verified(path, check_every=0))
            bot = policy.claimed(args.check[0])
            print(json.dumps({"kind": kind, "crawler": name} | ({"purpose": bot.purpose} if bot and bot.purpose else {})))
            return 0
        data = bots.refresh(path, policy, args.db if Path(args.db).exists() else None, force=True)
        for name, nets in sorted(data["ranges"].items()):
            print(f"{name}: {len(nets)} ranges")
        print(f"reverse DNS: {len(data['rdns'])} confirmed, {len(data['rdns_failed'])} failed lately -> {path}")
        return 0
    if args.cmd == "digest":
        import datetime as dt
        import time
        from . import notify
        from .store import connect
        day = notify.yesterday(time.time()) + dt.timedelta(days=1 if args.today else 0)
        print(notify.daily_text(connect(args.db, readonly=True), day, env("MODE", "observe")))
        return 0

    from . import catalog
    from .engine import Request, Rules, ua_family
    from .vectors import check as check_vectors
    cat = catalog.load()
    rules = Rules(catalog.compiled(cat))
    if args.cmd == "compile":
        vec = catalog.load_vectors()
        for p in catalog.write_generated(cat, vec):
            print(f"wrote {p.relative_to(catalog.ROOT)}")
        return 0
    if args.cmd == "check":
        vec = catalog.load_vectors()
        failures = check_vectors(rules, vec)
        for f in failures:
            print(f"FAIL {f}")
        if not catalog.GENERATED_DIR.parent.is_dir():
            print("generated files: not checked (installed without the source tree)")
        elif not catalog.generated_is_current(cat, vec):
            print("FAIL generated files are stale: run `python -m agentmirage compile`")
            failures.append("stale")
        n = len(vec["vectors"])
        print(f"{n - len([f for f in failures if f != 'stale'])}/{n} vectors pass")
        return 1 if failures else 0
    hits, marks = rules.match(Request(path=args.path, query=args.query, user_agent=args.ua, body=args.body))
    print(json.dumps({"family": ua_family(args.ua), "hits": hits, "marks": marks}, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
