"""`agentmirage setup`: pick a scenario, answer a few questions, get ready-to-run files.

Scenarios
  tunnel          Docker, next to a tunnel/connector container (Cloudflare Tunnel,
                  ngrok, Tailscale Funnel...) that already reaches your apps
  reverse-proxy   Docker, behind your own nginx / Caddy / HAProxy / load balancer
  forward-auth    Docker, asked by nginx auth_request / Traefik / Caddy; traffic stays where it is
  workers         Cloudflare Workers sensor (no server of your own)
  replay          analyse existing access logs only; nothing is installed
  waf-export      write rules for ModSecurity/Coraza, nginx/OpenResty, other WAFs

The interactive part only collects answers; `build()` turns answers into files,
so the same answers file (`--answers`) gives the same output without questions.
Existing files are never overwritten without --force.
"""

from __future__ import annotations

import ipaddress
import json
import os
import secrets
import stat
import sys
from pathlib import Path
from typing import Any, Callable

import yaml

from . import __version__, catalog, env
from .i18n import lang, set_lang, t
from .netutil import CLIENT_IP_HEADERS

SCENARIOS = ["tunnel", "reverse-proxy", "forward-auth", "workers", "replay", "waf-export"]
FRONTS = ["nginx", "traefik", "caddy"]
VERDICT_PORT = 8081
DEFAULT_IMAGE = "agentmirage:" + __version__                         # built from this source tree
PUBLISHED_IMAGE = "ghcr.io/l4zyk0ala/agentmirage:v" + __version__     # the release workflow's image


# ------------------------------------------------------------------ prompting
class Asker:
    def __init__(self, inp: Callable[[str], str] = input, out: Callable[[str], None] = print):
        self.inp, self.out = inp, out

    def say(self, text: str = "") -> None:
        self.out(text)

    def ask(self, q: str, default: str | None = None, check: Callable[[str], str | None] | None = None) -> str:
        while True:
            suffix = f" [{default}]" if default not in (None, "") else ""
            raw = self.inp(f"? {q}{suffix}: ").strip()
            val = raw or (default or "")
            err = check(val) if check else (None if val else t("an answer is needed", "bir cevap gerekiyor"))
            if not err:
                return val
            self.say(f"  ! {err}")

    def choose(self, q: str, options: list[tuple[str, str]], default: str) -> str:
        self.say(f"? {q}")
        for i, (key, desc) in enumerate(options, 1):
            mark = "*" if key == default else " "
            self.say(f"  {mark}{i}) {key:<14} {desc}")
        keys = [k for k, _ in options]

        def ok(v: str) -> str | None:
            return None if v in keys or (v.isdigit() and 1 <= int(v) <= len(keys)) else t("pick a number", "bir numara seçin")
        v = self.ask(t("choice", "seçim"), str(keys.index(default) + 1), ok)
        return keys[int(v) - 1] if v.isdigit() else v

    def yes(self, q: str, default: bool = True) -> bool:
        d = "E/h" if lang() == "tr" else "Y/n"
        d = d if default else ("e/H" if lang() == "tr" else "y/N")
        v = self.inp(f"? {q} [{d}]: ").strip().lower()
        if not v:
            return default
        return v[0] in ("y", "e")


# ------------------------------------------------------------------ validators
def _cidrs(v: str) -> str | None:
    if not v.strip():
        return None
    for part in v.split(","):
        try:
            ipaddress.ip_network(part.strip(), strict=False)
        except ValueError:
            return t(f"not an address or CIDR: {part.strip()}", f"adres ya da CIDR değil: {part.strip()}")
    return None


def _bind(v: str) -> str | None:
    host, _, port = v.rpartition(":")
    try:
        ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return t("use ADDRESS:PORT, e.g. 127.0.0.1:8140", "ADRES:PORT yazın, ör. 127.0.0.1:8140")
    return None if port.isdigit() and 0 < int(port) < 65536 else t("bad port", "geçersiz port")


def _url(v: str) -> str | None:
    return None if v.startswith(("http://", "https://")) else t("must start with http:// or https://", "http:// ya da https:// ile başlamalı")


def _split(v: str) -> list[str]:
    return [x.strip() for x in v.split(",") if x.strip()]


# ------------------------------------------------------------------ interactive
def collect(a: Asker, scenario: str | None = None) -> dict[str, Any]:
    a.say(t("AgentMirage setup", "AgentMirage kurulum sihirbazı"))
    a.say(t("Answers can be saved and replayed with --answers. Ctrl+C quits without writing anything.",
            "Cevaplar kaydedilip --answers ile yeniden kullanılabilir. Ctrl+C hiçbir şey yazmadan çıkar."))
    a.say()
    ans: dict[str, Any] = {"lang": lang()}
    ans["scenario"] = scenario or a.choose(t("Where will AgentMirage run?", "AgentMirage nerede çalışacak?"), [
        ("tunnel", t("Docker, beside a tunnel container (Cloudflare Tunnel...)", "Docker, bir tünel konteynerinin yanında (Cloudflare Tunnel...)")),
        ("reverse-proxy", t("Docker, behind your nginx / Caddy / HAProxy / LB", "Docker, kendi nginx / Caddy / HAProxy / LB'nizin arkasında")),
        ("forward-auth", t("Docker, asked by your nginx / Traefik / Caddy (traffic stays where it is)",
                           "Docker, nginx / Traefik / Caddy'niz sorar (trafik yerinde kalır)")),
        ("workers", t("Cloudflare Workers, no server needed", "Cloudflare Workers, sunucu gerekmez")),
        ("replay", t("Only analyse existing access logs (zero risk)", "Yalnızca mevcut erişim loglarını incele (risk yok)")),
        ("waf-export", t("Export rules for ModSecurity / nginx / another WAF", "ModSecurity / nginx / başka bir WAF için kural üret")),
    ], "replay")
    s = ans["scenario"]
    if s == "replay":
        return _collect_replay(a, ans)
    if s == "waf-export":
        return _collect_export(a, ans)
    ans["sites"] = _collect_sites(a, docker=s not in ("workers", "forward-auth"))
    if s == "workers":
        return ans
    ans["mode"] = a.choose(t("Start in which mode?", "Hangi modda başlasın?"), [
        ("observe", t("record and score only (recommended for the first week)", "yalnız kaydet ve puanla (ilk hafta için önerilir)")),
        ("block", t("refuse clients that reach the block level", "engel düzeyine ulaşanı reddet")),
    ], "observe")
    if s == "tunnel":
        a.say(t("The tunnel container must share a Docker network with AgentMirage.",
                "Tünel konteyneri AgentMirage ile aynı Docker ağında olmalı."))
        ans["network"] = a.ask(t("Docker network the tunnel container is on", "Tünel konteynerinin bağlı olduğu Docker ağı"), "tunnel")
        ans["trusted"] = _split(a.ask(t("Address of the tunnel container (or its network's CIDR)",
                                        "Tünel konteynerinin adresi (ya da ağının CIDR'ı)"), None, _cidrs))
        ans["client_ip_header"] = a.choose(t("Which header carries the visitor's IP?", "Ziyaretçi IP'si hangi başlıkta geliyor?"), [
            ("cf-connecting-ip", "Cloudflare Tunnel"), ("x-forwarded-for", t("most other tunnels", "diğer tünellerin çoğu"))],
            "cf-connecting-ip")
        ans["proxy_ip"] = a.ask(t("Fixed address for AgentMirage on that network (empty = automatic)",
                                  "AgentMirage'un o ağdaki sabit adresi (boş = otomatik)"), "-",
                                lambda v: None if v == "-" else _cidrs(v))
        ans["alias"] = a.ask(t("Name the tunnel will use to reach AgentMirage", "Tünelin AgentMirage'a ulaşacağı ad"), "agentmirage")
    elif s == "forward-auth":
        ans["front"] = a.choose(t("Which proxy will ask AgentMirage?", "AgentMirage'a hangi proxy soracak?"), [
            ("nginx", "nginx / OpenResty (auth_request)"), ("traefik", "Traefik (ForwardAuth)"),
            ("caddy", "Caddy (forward_auth)")], "nginx")
        net = a.ask(t("Docker network your proxy container is on (- if the proxy runs on the host)",
                      "Proxy konteynerinizin bağlı olduğu Docker ağı (proxy makinenin kendisindeyse -)"), "-")
        if net != "-":
            ans["network"] = net
        else:
            ans["listen"] = a.ask(t("Where should the verdict port listen?", "Karar portu hangi adreste dinlesin?"),
                                  f"127.0.0.1:{VERDICT_PORT}", _bind)
        ans["client_ip_header"] = a.choose(t("Which header carries the visitor's IP?", "Ziyaretçi IP'si hangi başlıkta geliyor?"), [
            ("x-forwarded-for", t("set by the proxy (the usual case)", "proxy'nin eklediği (olağan durum)")),
            ("cf-connecting-ip", t("Cloudflare in front of the proxy", "proxy'nin önünde Cloudflare var")),
            ("x-real-ip", "nginx real_ip / OpenResty"),
        ], "x-forwarded-for")
        ans["trusted"] = _split(a.ask(t("Addresses your proxy asks from (CIDR, comma-separated)",
                                        "Proxy'nizin istek göndereceği adresler (CIDR, virgülle)"),
                                      "172.16.0.0/12,127.0.0.1/32", _cidrs))
    else:
        ans["listen"] = a.ask(t("Where should AgentMirage listen for your proxy?", "AgentMirage, proxy'nizden gelen istekleri hangi adreste dinlesin?"),
                              "127.0.0.1:8080", _bind)
        ans["client_ip_header"] = a.choose(t("Which header does your proxy put the visitor's IP in?",
                                             "Proxy'niz ziyaretçi IP'sini hangi başlığa koyuyor?"), [
            ("x-forwarded-for", "nginx proxy_add_x_forwarded_for, HAProxy, ALB, FortiWeb"),
            ("x-real-ip", "nginx real_ip / OpenResty"),
            ("cf-connecting-ip", "Cloudflare"),
        ], "x-forwarded-for")
        ans["trusted"] = _split(a.ask(t("Addresses of your proxies / load balancers (CIDR, comma-separated)",
                                        "Proxy / yük dengeleyici adresleriniz (CIDR, virgülle)"),
                                      "172.16.0.0/12,127.0.0.1/32", _cidrs))
    allow = a.ask(t("Addresses never scored (office, VPN, monitoring), comma-separated, - for none",
                    "Hiç puanlanmayacak adresler (ofis, VPN, izleme), virgülle, yoksa -"), "-",
                  lambda v: None if v == "-" else _cidrs(v))
    ans["allow"] = [] if allow == "-" else _split(allow)
    if not (catalog.ROOT / "Dockerfile").exists():
        ans["image"] = a.ask(t("Container image to run (from the project's releases)",
                               "Çalıştırılacak konteyner imajı (projenin sürümlerinden)"), env("IMAGE", PUBLISHED_IMAGE))
    ans["admin_bind"] = a.ask(t("Console address (keep it off the internet)", "Konsolun adresi (internete açmayın)"),
                              "127.0.0.1:8140", _bind)
    ans["telegram"] = a.yes(t("Send a daily digest to Telegram?", "Günlük özet Telegram'a gitsin mi?"), False)
    return ans


def _collect_sites(a: Asker, docker: bool) -> list[dict[str, Any]]:
    sites = []
    a.say(t("Sites to protect. One at a time; leave the name empty when done.",
            "Korunacak siteler. Tek tek girin; bitince adı boş bırakın."))
    while True:
        name = a.inp(f"? {t('Site name (e.g. example.com)', 'Site adı (ör. example.com)')}: ").strip()
        if not name:
            if sites:
                return sites
            a.say("  ! " + t("at least one site", "en az bir site gerekli"))
            continue
        hosts = _split(a.ask(t("Hostnames (comma-separated)", "Alan adları (virgülle)"), f"{name},www.{name}"))
        site: dict[str, Any] = {"name": name, "hosts": hosts}
        if docker:
            kind = a.choose(t("What serves it?", "Siteyi ne sunuyor?"), [
                ("upstream", t("an app/server AgentMirage forwards to", "AgentMirage'un ileteceği bir uygulama/sunucu")),
                ("static", t("a folder of built files (static site)", "derlenmiş dosyalar klasörü (statik site)")),
            ], "upstream")
            if kind == "upstream":
                site["upstream"] = a.ask(t("Upstream URL", "Hedef adres"), "http://app:3000", _url)
                site["inject_comment"] = a.yes(t("Is it an HTML site (plant the trap comment)?",
                                                 "HTML sitesi mi (tuzak yorumu eklensin)?"), True)
            else:
                site["static"] = a.ask(t("Folder on this host with the built site", "Bu makinede derlenmiş sitenin klasörü"), None,
                                       lambda v: None if Path(v).expanduser().is_dir() else t("folder not found", "klasör bulunamadı"))
        sites.append(site)


def _collect_replay(a: Asker, ans: dict[str, Any]) -> dict[str, Any]:
    ans["logs"] = _split(a.ask(t("Log files (comma-separated, .gz is fine)", "Log dosyaları (virgülle, .gz olabilir)"),
                               "/var/log/nginx/access.log",
                               lambda v: next((t(f"not found: {p}", f"bulunamadı: {p}") for p in _split(v)
                                               if not Path(p).expanduser().exists()), None)))
    ans["format"] = a.choose(t("Log format", "Log biçimi"), [
        ("auto", t("detect per line", "satır satır algıla")),
        ("combined", "nginx / Apache combined"),
        ("json", t("one JSON object per line", "satır başına bir JSON nesnesi")),
    ], "auto")
    ans["ip_from"] = a.choose(t("Where is the visitor's IP in the log?", "Logda ziyaretçi IP'si nerede?"), [
        ("remote_addr", t("first field (no load balancer in front)", "ilk alan (önde yük dengeleyici yok)")),
        ("x_forwarded_for", t("X-Forwarded-For (last quoted field / JSON key)", "X-Forwarded-For (son tırnaklı alan / JSON anahtarı)")),
        ("x_real_ip", "X-Real-IP (JSON)"),
    ], "remote_addr")
    if ans["ip_from"] != "remote_addr":
        ans["trusted"] = _split(a.ask(t("Your proxies / load balancers (CIDR)", "Proxy / yük dengeleyicileriniz (CIDR)"),
                                      "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16", _cidrs))
    ans["db"] = a.yes(t("Also save results so the console can show them?",
                        "Sonuçlar konsolda görülebilsin diye kaydedilsin mi?"), True)
    return ans


def _collect_export(a: Asker, ans: dict[str, Any]) -> dict[str, Any]:
    ans["formats"] = []
    for key, desc in (("modsecurity", "ModSecurity v2/v3, Coraza (OWASP CRS)"),
                      ("nginx-map", "nginx / OpenResty map"),
                      ("regex", t("tab-separated list for FortiWeb, F5, cloud WAFs", "FortiWeb, F5, bulut WAF'ları için sekmeli liste"))):
        if a.yes(f"{key}: {desc}?", True):
            ans["formats"].append(key)
    ans["min_confidence"] = a.choose(t("Lowest confidence to include", "Dahil edilecek en düşük güven düzeyi"), [
        ("high", t("framework markers only, near-zero false positives", "yalnız çerçeve işaretleri, yanlış alarm neredeyse yok")),
        ("medium", t("adds scanners and payload patterns", "tarama araçları ve saldırı kalıpları da")),
        ("low", t("everything (noisy)", "hepsi (gürültülü)")),
    ], "high")
    ans["action"] = a.choose(t("ModSecurity action", "ModSecurity eylemi"), [
        ("pass", t("log only", "yalnız kaydet")), ("deny", t("refuse with 403", "403 ile reddet"))], "pass")
    return ans


# ------------------------------------------------------------------ build
def _site_config(s: dict[str, Any], static_mount: str | None) -> dict[str, Any]:
    out: dict[str, Any] = {"hosts": s["hosts"]}
    if s.get("upstream"):
        out["upstream"] = s["upstream"]
        if not s.get("inject_comment", True):
            out["inject_comment"] = False
    elif static_mount:
        out["static"] = static_mount
    out["disable"] = []
    return out


def _mount_name(name: str) -> str:
    return "".join(c if c.isalnum() or c in ".-" else "-" for c in name)


def build(ans: dict[str, Any], out: Path, repo: Path) -> dict[Path, str]:
    """Answers -> {path: content}. Pure: writes nothing."""
    s = ans["scenario"]
    if s not in SCENARIOS:
        raise ValueError(f"unknown scenario {s!r}")
    if s == "replay":
        return {out / "replay.sh": _replay_script(ans)}
    if s == "waf-export":
        from . import export
        sigs = export.select(ans.get("min_confidence", "high"))
        files = {}
        for f in ans.get("formats") or ["modsecurity", "nginx-map", "regex"]:
            name = {"modsecurity": "agentmirage-modsecurity.conf", "nginx-map": "agentmirage-ua.map", "regex": "agentmirage-signatures.tsv"}[f]
            body = export.modsecurity(sigs, action=ans.get("action", "pass")) if f == "modsecurity" else export.FORMATS[f](sigs)
            files[out / "export" / name] = body
        files[out / "NEXT-STEPS.md"] = _steps_export(ans)
        return files
    if s == "workers":
        return _build_workers(ans, out, repo)
    return _build_docker(ans, out, repo)


def _build_docker(ans: dict[str, Any], out: Path, repo: Path) -> dict[Path, str]:
    s = ans["scenario"]
    header = ans.get("client_ip_header", "cf-connecting-ip")
    if header not in CLIENT_IP_HEADERS:
        raise ValueError(f"bad client_ip_header {header!r}")
    volumes_static = []
    sites_cfg = {}
    for site in ans["sites"]:
        mount = None
        if site.get("static"):
            mount = f"/srv/sites/{_mount_name(site['name'])}"
            volumes_static.append(f"{Path(site['static']).expanduser().resolve()}:{mount}:ro")
        sites_cfg[site["name"]] = _site_config(site, mount)
    cfg = {
        "mode": ans.get("mode", "observe"),
        "client_ip": {"header": header, "trusted_proxies": ans.get("trusted") or []},
        "allow_ips": ans.get("allow") or [],
        "retention_days": int(ans.get("retention_days", 30)),
        "sites": sites_cfg,
    }
    agentmirage_yaml = (
        "# AgentMirage sensor configuration, written by `agentmirage setup`.\n"
        "# mode: observe records and scores; block refuses clients at the block level.\n"
        "# AGENTMIRAGE_MODE in .env overrides `mode`.\n"
        + yaml.safe_dump(cfg, sort_keys=False, allow_unicode=True)
    )
    from_source = (repo / "Dockerfile").exists()
    image = ans.get("image") or env("IMAGE") or (DEFAULT_IMAGE if from_source else PUBLISHED_IMAGE)
    # Relative when the output sits inside the repository (portable), absolute otherwise.
    rel_repo = os.path.relpath(repo, out) if out.is_relative_to(repo) else str(repo)
    proxy: dict[str, Any] = {
        "<<": "*hardening",
        **({"build": {"context": rel_repo, "dockerfile": "Dockerfile"}} if from_source else {}),
        "image": image,
        "command": ["python", "-m", "agentmirage", "serve", "--config", "/etc/agentmirage/agentmirage.yaml", "--port", "8080",
                    *(["--verdict-port", str(VERDICT_PORT)] if s == "forward-auth" else [])],
        "environment": {
            "AGENTMIRAGE_TRAP_SEED": "${AGENTMIRAGE_TRAP_SEED:?set AGENTMIRAGE_TRAP_SEED in .env}",
            "AGENTMIRAGE_MODE": "${AGENTMIRAGE_MODE:-observe}",
            "AGENTMIRAGE_DB": "/data/agentmirage.sqlite3",
        },
        "volumes": ["./agentmirage.yaml:/etc/agentmirage/agentmirage.yaml:ro", *volumes_static, "agentmiragedata:/data"],
        "tmpfs": ["/tmp"],
        "healthcheck": {
            "test": ["CMD", "python", "-c", "import urllib.request; urllib.request.urlopen("
                     f"'http://127.0.0.1:{VERDICT_PORT if s == 'forward-auth' else 8080}/healthz', timeout=3)"],
            "interval": "30s", "timeout": "5s", "retries": 3},
        "deploy": {"resources": {"limits": {"cpus": "1", "memory": "384m"}}},
    }
    networks: dict[str, Any] = {"adminnet": {}}
    if s == "tunnel":
        net: dict[str, Any] = {"aliases": [ans.get("alias") or "agentmirage"]}
        if ans.get("proxy_ip") and ans["proxy_ip"] != "-":
            net["ipv4_address"] = ans["proxy_ip"].split("/")[0]
        proxy["networks"] = {"tunnel": net}
        networks["tunnel"] = {"external": True, "name": ans["network"]}
    elif s == "forward-auth" and ans.get("network"):
        proxy["networks"] = {"front": {"aliases": ["agentmirage"]}}
        networks["front"] = {"external": True, "name": ans["network"]}
    elif s == "forward-auth":
        proxy["networks"] = ["proxynet"]
        proxy["ports"] = [_port(ans["listen"], VERDICT_PORT)]
        networks["proxynet"] = {}
    else:
        proxy["networks"] = ["proxynet"]
        proxy["ports"] = [_port(ans["listen"], 8080)]
        networks["proxynet"] = {}
    admin = {
        "<<": "*hardening",
        "image": image,
        "command": ["python", "-m", "agentmirage", "admin", "--db", "/data/agentmirage.sqlite3", "--port", "8140"],
        "environment": {"AGENTMIRAGE_MODE": "${AGENTMIRAGE_MODE:-observe}", "AGENTMIRAGE_LANG": ans.get("lang", "en"),
                        "TELEGRAM_BOT_TOKEN": "${TELEGRAM_BOT_TOKEN:-}", "TELEGRAM_CHAT_ID": "${TELEGRAM_CHAT_ID:-}",
                        "AGENTMIRAGE_SMTP_PASSWORD": "${AGENTMIRAGE_SMTP_PASSWORD:-}",
                        "AGENTMIRAGE_LDAP_PASSWORD": "${AGENTMIRAGE_LDAP_PASSWORD:-}", "AGENTMIRAGE_TACACS_SECRET": "${AGENTMIRAGE_TACACS_SECRET:-}",
                        "AGENTMIRAGE_CONSOLE_URL": f"http://{ans.get('admin_bind', '127.0.0.1:8140')}"},
        "volumes": ["agentmiragedata:/data", "./agentmirage.yaml:/etc/agentmirage/agentmirage.yaml:ro"],
        "tmpfs": ["/tmp"],
        "ports": [_port(ans.get("admin_bind", "127.0.0.1:8140"), 8140)],
        "networks": ["adminnet"],
        "depends_on": ["proxy"],
        "deploy": {"resources": {"limits": {"cpus": "0.5", "memory": "128m"}}},
    }
    compose = {"name": ans.get("project", "agentmirage"), "services": {"proxy": proxy, "admin": admin},
               "networks": networks, "volumes": {"agentmiragedata": {}}}
    body = yaml.safe_dump(compose, sort_keys=False, allow_unicode=True, width=120)
    body = body.replace("'<<': '*hardening'", "<<: *hardening")
    compose_text = (
        "# Written by `agentmirage setup`. Start with:\n"
        "#   docker compose -f docker-compose.yml --env-file .env up -d --build\n"
        "x-hardening: &hardening\n"
        "  read_only: true\n  cap_drop: [ALL]\n  security_opt: [\"no-new-privileges:true\"]\n"
        "  restart: unless-stopped\n  logging: {driver: json-file, options: {max-size: \"10m\", max-file: \"3\"}}\n"
        + body
    )
    env_text = (
        "# Secrets for AgentMirage. Keep this file private (chmod 600) and out of git.\n"
        f"AGENTMIRAGE_TRAP_SEED={secrets.token_hex(24)}\n"
        f"AGENTMIRAGE_MODE={ans.get('mode', 'observe')}\n"
        "TELEGRAM_BOT_TOKEN=\nTELEGRAM_CHAT_ID=\n"
        "# Password of the mail server for notifications; everything else about them is set on the console's Notifications page.\n"
        "AGENTMIRAGE_SMTP_PASSWORD=\n"
        "# For signing in to the console with LDAP or TACACS+ (console, Users page); you can also enter them there.\n"
        "AGENTMIRAGE_LDAP_PASSWORD=\nAGENTMIRAGE_TACACS_SECRET=\n"
    )
    files = {out / "agentmirage.yaml": agentmirage_yaml, out / "docker-compose.yml": compose_text, out / ".env": env_text,
             out / "NEXT-STEPS.md": _steps_docker(ans)}
    if s == "reverse-proxy":
        files[out / "nginx-agentmirage.conf"] = _nginx_snippet(ans)
    if s == "forward-auth":
        name, body = _verdict_snippet(ans)
        files[out / name] = body
    return files


def verdict_address(ans: dict[str, Any]) -> str:
    """host:port the asking proxy uses for the verdict port."""
    if ans.get("network"):
        return f"agentmirage:{VERDICT_PORT}"
    host, _, port = ans["listen"].rpartition(":")
    return f"{'127.0.0.1' if host in ('0.0.0.0', '') else host}:{port}"


def _verdict_snippet(ans: dict[str, Any]) -> tuple[str, str]:
    front = ans.get("front", "nginx")
    if front not in FRONTS:
        raise ValueError(f"unknown front proxy {front!r}")
    addr = verdict_address(ans)
    if front == "nginx":
        return "nginx-agentmirage-verdict.conf", f"""# AgentMirage verdict for nginx (auth_request). Most nginx packages include the module;
# check with: nginx -V 2>&1 | grep -o with-http_auth_request_module
#
# 1. Put this location into each server {{}} block of the protected sites.
location = /_agentmirage_verdict {{
    internal;
    proxy_pass http://{addr}/verdict;
    proxy_pass_request_body off;
    proxy_set_header Content-Length "";
    proxy_set_header X-Forwarded-Method $request_method;
    proxy_set_header X-Forwarded-Uri $request_uri;
    proxy_set_header X-Forwarded-Host $host;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_connect_timeout 1s;
    proxy_read_timeout 1s;
    # AgentMirage does not answer: let the request pass. Without these lines nginx would answer 500.
    proxy_intercept_errors on;
    error_page 500 502 503 504 =204 @agentmirage_down;
}}
location @agentmirage_down {{ internal; return 204; }}

# 2. Add this line to the locations to judge (in location / it covers the whole site):
#
#     auth_request /_agentmirage_verdict;
#
# AgentMirage answers 500 on purpose when nginx's address is not in client_ip.trusted_proxies. With the lines above such
# requests pass too, so check once that the console shows your own visit.
"""
    if front == "traefik":
        return "traefik-agentmirage.yml", f"""# AgentMirage verdict for Traefik (ForwardAuth), for the file provider.
# Attach the middleware to the routers of the protected sites:
#   file provider:  middlewares: [agentmirage]
#   Docker labels:  traefik.http.routers.<router>.middlewares=agentmirage@file
http:
  middlewares:
    agentmirage:
      forwardAuth:
        address: "http://{addr}/verdict"
"""
    return "Caddyfile-agentmirage", f"""# AgentMirage verdict for Caddy (forward_auth). Put this snippet at the top of your Caddyfile
# and import it in each protected site, before reverse_proxy / file_server:
#
#   example.com {{
#       import agentmirage
#       reverse_proxy app:3000
#   }}
(agentmirage) {{
    forward_auth {addr} {{
        uri /verdict
    }}
}}
"""


def _port(bind: str, container: int) -> str:
    host, _, port = bind.rpartition(":")
    return f"{host}:{port}:{container}"


def _build_workers(ans: dict[str, Any], out: Path, repo: Path) -> dict[Path, str]:
    if not (repo / "edge" / "src" / "core.js").exists():
        raise ValueError(t("the workers scenario deploys the JavaScript in edge/: run it from a clone of the repository",
                           "workers senaryosu edge/ içindeki JavaScript'i yükler: deponun bir kopyasından çalıştırın"))
    src = os.path.relpath(repo / "edge" / "src", out / "workers")
    mig = os.path.relpath(repo / "edge" / "migrations", out / "workers")
    files: dict[Path, str] = {}
    core = {
        "name": "agentmirage-core", "main": f"{src}/core.js", "compatibility_date": "2026-11-01", "workers_dev": False,
        "durable_objects": {"bindings": [{"name": "TRACKER", "class_name": "IpTracker"}]},
        "migrations": [{"tag": "v1", "new_sqlite_classes": ["IpTracker"]}],
        "d1_databases": [{"binding": "DB", "database_name": "agentmirage",
                          "database_id": "REPLACE-WITH-ID-FROM-wrangler-d1-create", "migrations_dir": mig}],
        "triggers": {"crons": ["0 6 * * *"]},
        "vars": {"AGENTMIRAGE_MODE": "observe", "AGENTMIRAGE_RETENTION_DAYS": "30"},
    }
    files[out / "workers" / "wrangler.core.json"] = json.dumps(core, indent=2) + "\n"
    for site in ans["sites"]:
        slug = _mount_name(site["name"]).replace(".", "-")
        gw = {
            "name": f"agentmirage-gw-{slug}", "main": f"{src}/gateway.js", "compatibility_date": "2026-11-01",
            "workers_dev": False,
            "routes": [{"pattern": f"{h}/*", "zone_name": _zone(h)} for h in site["hosts"]],
            "services": [{"binding": "AGENTMIRAGE", "service": "agentmirage-core", "entrypoint": "AgentMirageCore"}],
            "vars": {"AGENTMIRAGE_SITE": site["name"], "AGENTMIRAGE_MODE": "observe", "AGENTMIRAGE_ALLOW_IPS": "", "AGENTMIRAGE_DISABLE": ""},
        }
        files[out / "workers" / f"wrangler.{slug}.json"] = json.dumps(gw, indent=2) + "\n"
    files[out / "NEXT-STEPS.md"] = _steps_workers(ans)
    return files


def _zone(host: str) -> str:
    parts = host.split(".")
    if len(parts) > 2 and len(parts[-1]) == 2 and parts[-2] in ("com", "org", "net", "gov", "edu", "co", "gen", "web", "av", "bel"):
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def _replay_script(ans: dict[str, Any]) -> str:
    args = ["python3", "-m", "agentmirage", "replay", "--format", ans.get("format", "auto"), "--ip-from", ans.get("ip_from", "remote_addr")]
    if ans.get("trusted"):
        args += ["--trusted", ",".join(ans["trusted"])]
    if ans.get("db"):
        args += ["--db", "agentmirage-replay.sqlite3"]
    args += [str(Path(p).expanduser()) for p in ans["logs"]]
    quoted = " ".join(_sh(a) for a in args)
    tail = ""
    if ans.get("db"):
        tail = ("\n# " + t("Open the console on the results (choose the 30-day range for older logs):",
                           "Sonuçları konsolda açmak için (eski loglar için 30 gün aralığını seçin):")
                + "\n# python3 -m agentmirage admin --db agentmirage-replay.sqlite3 --host 127.0.0.1 --port 8140\n")
    return "#!/bin/sh\n# " + t("Written by `agentmirage setup` (replay).", "`agentmirage setup` tarafından yazıldı (replay).") + "\nset -e\n" + quoted + "\n" + tail


def _sh(s: str) -> str:
    return s if all(c.isalnum() or c in "-_./,:=" for c in s) else "'" + s.replace("'", "'\\''") + "'"


def _nginx_snippet(ans: dict[str, Any]) -> str:
    host, _, port = ans["listen"].rpartition(":")
    return f"""# Send traffic through AgentMirage: in each server {{}} block of the protected sites,
# replace your current proxy_pass with the one below (AgentMirage forwards to the
# upstream configured for that hostname in agentmirage.yaml).
location / {{
    proxy_pass http://{host}:{port};
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_http_version 1.1;
    proxy_set_header Connection "";
    proxy_read_timeout 120s;
}}
"""


# ------------------------------------------------------------------ next steps (bilingual)
def _steps_docker(ans: dict[str, Any]) -> str:
    s = ans["scenario"]
    admin = ans.get("admin_bind", "127.0.0.1:8140")
    hosts = ", ".join(h for site in ans["sites"] for h in site["hosts"])
    lines = [t("# AgentMirage: next steps", "# AgentMirage: sonraki adımlar"), ""]
    lines += [t("1. Build and start:", "1. Derleyip başlatın:"), "", "```bash",
              "docker compose -f docker-compose.yml --env-file .env up -d --build",
              "docker compose -f docker-compose.yml --env-file .env ps", "```", "",
              t(f"   The console answers on http://{admin}. Keep it off the internet.",
                f"   Konsol http://{admin} adresinde. İnternete açmayın."), ""]
    if s == "forward-auth":
        name, _ = _verdict_snippet(ans)
        lines += [t(f"2. Add `{name}` to your {ans.get('front', 'nginx')} configuration for {hosts} and reload it. "
                    "Your proxy keeps carrying the traffic; it asks AgentMirage first and gets 200 (pass) or 403.",
                    f"2. `{name}` dosyasını {hosts} için {ans.get('front', 'nginx')} ayarlarınıza ekleyip yeniden yükleyin. "
                    "Trafiği proxy'niz taşımaya devam eder; önce AgentMirage'a sorar, 200 (geç) ya da 403 alır."), "",
                  t("3. Check it: a request with User-Agent `sqlmap/1.8` must show up in the console. "
                    "Verdict mode has no traps and cannot see response codes; see docs/INTEGRATION.md.",
                    "3. Deneyin: User-Agent'ı `sqlmap/1.8` olan bir istek konsolda görünmeli. "
                    "Karar modunda tuzak yoktur ve yanıt kodları görülmez; bkz. docs/INTEGRATION.md."), "",
                  t("4. Watch the console for a week in observe mode. Then set AGENTMIRAGE_MODE=block in .env and run step 1 again.",
                    "4. Bir hafta izleme modunda konsolu takip edin. Sonra .env içinde AGENTMIRAGE_MODE=block yapıp 1. adımı tekrarlayın."), "",
                  t("Rollback: remove the auth line / middleware / import and reload the proxy.",
                    "Geri alma: auth satırını / middleware'i / import'u kaldırıp proxy'yi yeniden yükleyin."), ""]
        if ans.get("telegram"):
            lines += [t("Telegram: fill TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID in .env (digest at 09:00 UTC+3).",
                        "Telegram: .env içinde TELEGRAM_BOT_TOKEN ve TELEGRAM_CHAT_ID doldurun (özet 09:00 TRT)."), ""]
        return "\n".join(lines)
    if s == "tunnel":
        alias = ans.get("alias") or "agentmirage"
        lines += [t(f"2. In your tunnel's settings, point {hosts} at `http://{alias}:8080` instead of the apps.",
                    f"2. Tünel ayarlarında {hosts} hedefini uygulamalar yerine `http://{alias}:8080` yapın."), ""]
    else:
        lines += [t("2. Put `nginx-agentmirage.conf` into the server blocks of the protected sites and reload nginx.",
                    "2. `nginx-agentmirage.conf` içeriğini korunan sitelerin server bloklarına koyup nginx'i yeniden yükleyin."), ""]
    lines += [t("3. Your apps now see AgentMirage as the client. Tell them to trust AgentMirage for the visitor IP "
                "(X-Forwarded-For / X-Real-IP / CF-Connecting-IP are all set), or rate limits will treat every visitor as one.",
                "3. Uygulamalarınız artık istemci olarak AgentMirage'u görür. Ziyaretçi IP'si için AgentMirage'a güvenmelerini sağlayın "
                "(X-Forwarded-For / X-Real-IP / CF-Connecting-IP üçü de dolduruluyor); yoksa hız sınırları tüm ziyaretçileri tek kişi sayar."), "",
              t("4. Watch the console for a week in observe mode. Then set AGENTMIRAGE_MODE=block in .env and run step 1 again.",
                "4. Bir hafta izleme modunda konsolu takip edin. Sonra .env içinde AGENTMIRAGE_MODE=block yapıp 1. adımı tekrarlayın."), "",
              t("Rollback: point the tunnel / proxy back at the apps; `docker compose down` keeps the data volume.",
                "Geri alma: tüneli / proxy'yi yeniden uygulamalara yönlendirin; `docker compose down` veri hacmini korur."), ""]
    if ans.get("telegram"):
        lines += [t("Telegram: fill TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID in .env (digest at 09:00 UTC+3).",
                    "Telegram: .env içinde TELEGRAM_BOT_TOKEN ve TELEGRAM_CHAT_ID doldurun (özet 09:00 TRT)."), ""]
    return "\n".join(lines)


def _steps_workers(ans: dict[str, Any]) -> str:
    return "\n".join([
        t("# AgentMirage on Cloudflare Workers: next steps", "# Cloudflare Workers üzerinde AgentMirage: sonraki adımlar"), "",
        "```bash", "cd edge && npm install", "npx wrangler login",
        "npx wrangler d1 create agentmirage      # " + t("copy the id into workers/wrangler.core.json", "id'yi workers/wrangler.core.json içine yazın"),
        "npx wrangler d1 migrations apply agentmirage --remote -c ../deploy/workers/wrangler.core.json",
        "npx wrangler secret put AGENTMIRAGE_API_TOKEN -c ../deploy/workers/wrangler.core.json",
        "npx wrangler deploy -c ../deploy/workers/wrangler.core.json",
        "# " + t("then, for each site:", "sonra her site için:"),
        "npx wrangler secret put AGENTMIRAGE_TRAP_SEED -c ../deploy/workers/wrangler.<site>.json",
        "npx wrangler deploy -c ../deploy/workers/wrangler.<site>.json", "```", "",
        t("Paths assume the default output folder `deploy/`. Every request now runs a Worker and a Durable Object: "
          "the free plan allows 100,000 requests a day.",
          "Yollar varsayılan çıktı klasörü `deploy/` içindir. Artık her istek bir Worker ve bir Durable Object çalıştırır: "
          "ücretsiz plan günde 100.000 isteğe izin verir."), "",
    ])


def _steps_export(ans: dict[str, Any]) -> str:
    return "\n".join([
        t("# AgentMirage rule export", "# AgentMirage kural dışa aktarımı"), "",
        t("- `agentmirage-modsecurity.conf`: `Include` it after the CRS setup. Rule ids 9420000+.",
          "- `agentmirage-modsecurity.conf`: CRS kurulumundan sonra `Include` edin. Kural numaraları 9420000+."),
        t("- `agentmirage-ua.map`: `include` it in nginx's http {} block; log `$agentmirage_ua` first, refuse later.",
          "- `agentmirage-ua.map`: nginx http {} bloğunda `include` edin; önce `$agentmirage_ua` değerini loglayın, sonra reddedin."),
        t("- `agentmirage-signatures.tsv`: field + PCRE per line, for custom signatures in FortiWeb, F5 or a cloud WAF.",
          "- `agentmirage-signatures.tsv`: her satırda alan + PCRE; FortiWeb, F5 ya da bulut WAF özel imzaları için."), "",
        t("These are per-request markers only. Behaviour rules and traps need the AgentMirage sensor or `agentmirage replay`.",
          "Bunlar yalnızca istek başına işaretlerdir. Davranış kuralları ve tuzaklar için AgentMirage sensörü ya da `agentmirage replay` gerekir."), "",
    ])


# ------------------------------------------------------------------ write
def write(files: dict[Path, str], force: bool) -> list[Path]:
    clash = [p for p in files if p.exists()]
    if clash and not force:
        raise FileExistsError(clash)
    written = []
    for p, body in files.items():
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(body, encoding="utf-8")
        if p.name == ".env":
            p.chmod(stat.S_IRUSR | stat.S_IWUSR)
        if p.suffix == ".sh":
            p.chmod(0o755)
        written.append(p)
    return written


def main(argv_out: str, answers_path: str | None, save_answers: str | None, force: bool,
         scenario: str | None, language: str | None, run_replay: bool | None = None) -> int:
    set_lang(language)
    out = Path(argv_out).expanduser().resolve()
    repo = catalog.ROOT
    try:
        if answers_path:
            ans = yaml.safe_load(Path(answers_path).read_text(encoding="utf-8"))
            if ans.get("lang"):
                set_lang(ans["lang"])
        else:
            ans = collect(Asker(), scenario)
    except (KeyboardInterrupt, EOFError):
        print("\n" + t("Stopped; nothing was written.", "Durduruldu; hiçbir şey yazılmadı."))
        return 130
    try:
        files = build(ans, out, repo)
    except (ValueError, KeyError) as exc:
        print(t(f"Cannot write the files: {exc}", f"Dosyalar yazılamadı: {exc}"))
        return 2
    try:
        written = write(files, force)
    except FileExistsError as exc:
        print(t("These files already exist (use --out for another folder, or --force):",
                "Bu dosyalar zaten var (başka klasör için --out, üzerine yazmak için --force):"))
        for p in exc.args[0]:
            print(f"  {p}")
        return 1
    if save_answers:
        Path(save_answers).write_text(yaml.safe_dump(ans, sort_keys=False, allow_unicode=True), encoding="utf-8")
    print()
    print(t("Written:", "Yazılan dosyalar:"))
    for p in written:
        print(f"  {p}")
    steps = out / "NEXT-STEPS.md"
    if steps in files:
        print()
        print(files[steps])
    if ans["scenario"] == "replay":
        go = run_replay if run_replay is not None else (sys.stdin.isatty() and Asker().yes(t("Run it now?", "Şimdi çalıştırılsın mı?"), True))
        if go:
            from .replay import format_report, replay
            rep = replay([Path(p).expanduser() for p in ans["logs"]], fmt=ans.get("format", "auto"),
                         ip_from=ans.get("ip_from", "remote_addr"), trusted=ans.get("trusted"),
                         db=str(out / "agentmirage-replay.sqlite3") if ans.get("db") else None)
            print()
            print(format_report(rep))
    return 0
