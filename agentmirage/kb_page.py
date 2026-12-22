"""The Knowledge Base (/kb) in three categories: installation (kb_install.py), integration (one guide per product, here) and usage
(kb_usage.py, one guide per console page).

Laid out like documentation: the categories on the left with the current one open, the article on the right; /kb itself is the
index. No JavaScript; addresses in the values and commands are already those of this console, and a click selects the whole
value to copy.
"""

from __future__ import annotations

from typing import Any
from urllib.parse import urlencode

from . import kb_install, kb_usage
from .console import _e
from .i18n import t
from .pages import Ctx, shell


def _flow_svg() -> str:
    """Where AgentMirage sits: behind the WAF, in front of the sites, reporting back to both."""
    def box(x: int, y: int, title: str, sub: str, cls: str = "") -> str:
        return (f'<g class="{cls}"><rect x="{x}" y="{y}" width="156" height="56" rx="6"/>'
                f'<text x="{x + 78}" y="{y + 24}">{_e(title)}</text><text class="s" x="{x + 78}" y="{y + 42}">{_e(sub)}</text></g>')

    def arrow(d: str, head: str, cls: str = "") -> str:
        return f'<path class="{cls}" d="{d}"/><path d="{head}"/>'
    label = t("Visitors pass your WAF, then AgentMirage, then reach your site. AgentMirage sends the blocklist back to "
              "the WAF and events to the SIEM.",
              "Ziyaretçiler önce WAF'ınızdan, sonra AgentMirage'dan geçip sitenize ulaşır. AgentMirage engel listesini "
              "WAF'a, olayları SIEM'e gönderir.")
    return (f'<svg class="flow" viewBox="0 0 860 200" role="img" aria-label="{_e(label)}">'
            + box(1, 8, t("Visitors", "Ziyaretçiler"), t("people, bots, agents", "insan, bot, ajan"))
            + box(235, 8, t("Your WAF or CDN", "WAF'ınız ya da CDN'iniz"), t("known attacks", "bilinen saldırılar"))
            + box(469, 8, "AgentMirage", t("AI agents, traps", "YZ ajanları, tuzaklar"), "us")
            + box(703, 8, t("Your site", "Siteniz"), t("app or API", "uygulama ya da API"))
            + box(469, 140, "SIEM / SOAR", t("optional", "isteğe bağlı"))
            + arrow("M157 36H229", "M223 31l6 5-6 5") + arrow("M391 36H463", "M457 31l6 5-6 5") + arrow("M625 36H697", "M691 31l6 5-6 5")
            + arrow("M508 64V104H313V70", "M308 76l5-6 5 6", "opt") + arrow("M570 64V134", "M565 128l5 6 5-6", "opt")
            + f'<text class="s" x="410" y="122">{t("blocklist", "engel listesi")}</text>'
            + f'<text class="s" x="604" y="104">{t("events", "olaylar")}</text></svg>')


# -------------------------------------------------------------------------------------- ways to connect

def _groups() -> list[tuple[str, str]]:
    return [("firewall", t("Firewalls", "Güvenlik duvarları")), ("waf", t("Cloud WAFs", "Bulut WAF'ları")),
            ("lb", t("Load balancers and Kubernetes", "Yük dengeleyici ve Kubernetes")), ("siem", t("SIEM and SOAR", "SIEM ve SOAR"))]


def _methods() -> dict[str, tuple[str, str]]:
    return {
        "pull": (t("Blocklist feed", "Engel listesi"),
                 t("The device downloads the list of blocked addresses every few minutes and refuses them itself.",
                   "Cihaz, engellenen adreslerin listesini birkaç dakikada bir indirir ve onları kendisi reddeder.")),
        "sync": (t("Sync script", "Eşitleme betiği"),
                 t("A script from contrib/bouncers copies the same list into a product that cannot download it.",
                   "contrib/bouncers altındaki bir betik, aynı listeyi kendisi indiremeyen ürüne kopyalar.")),
        "inline": (t("Verdict for each request", "Her istek için karar"),
                   t("The load balancer asks AgentMirage before it passes a request on.",
                     "Yük dengeleyici, isteği iletmeden önce AgentMirage'a sorar.")),
        "push": (t("Syslog and webhook", "Syslog ve webhook"),
                 t("AgentMirage sends events, and a signed message at each block, as they happen.",
                   "AgentMirage olayları ve her engelde imzalı bir mesajı anında gönderir.")),
    }


# -------------------------------------------------------------------------------------- guides

def _guides(base: str) -> list[dict[str, Any]]:
    feed_v4 = f"{base}/feed/blocked-v4.txt?token=YOUR_TOKEN"
    feed_v6 = f"{base}/feed/blocked-v6.txt?token=YOUR_TOKEN"
    feed_ng = f"{base}/feed/blocked.nginx"
    return [
        {
            "id": "fortigate", "cat": "firewall", "how": "pull",
            "title": "FortiGate",
            "summary": t("FortiGate reads the blocklist as an external threat feed and drops those addresses at the perimeter.",
                         "FortiGate engel listesini dış tehdit kaynağı olarak okur ve bu adresleri ağın girişinde keser."),
            "where": "Security Fabric › External Connectors › IP Address",
            "fields": [("Name", "AgentMirage-Blocked-v4"), ("URI", feed_v4), 
                 ("Refresh Rate", "5 minutes"), ("Policy action", "DENY")],
            "steps": [
                t("Set AGENTMIRAGE_FEED_TOKEN in the environment of the admin container.",
                  "Admin konteynerinin ortamında AGENTMIRAGE_FEED_TOKEN değişkenini tanımlayın."),
                t("In FortiGate: Security Fabric → External Connectors → Create New → Threat Feeds → IP Address.",
                  "FortiGate arayüzünde: Security Fabric → External Connectors → Create New → Threat Feeds → IP Address."),
                t("Paste the IPv4 feed URL (add &category=ai_framework,attacker to block only high-confidence attacks).",
                  "IPv4 liste adresini yapıştırın (yalnızca güven düzeyi yüksek saldırıları engellemek için &category=ai_framework,attacker ekleyin)."),
                t("Set Refresh Rate to 5 minutes and attach the feed as Source in a DENY policy at the top of the list.",
                  "Yenileme süresini 5 dakika yapın ve en üst sıradaki DENY Firewall Policy kuralında Source olarak seçin."),
            ],
            "code": f"# Test feed reachability from FortiGate / jump host:\ncurl -i \"{feed_v4}\"\n# IPv6 (optional separate connector):\ncurl -i \"{feed_v6}\"",
        },
        {
            "id": "paloalto", "cat": "firewall", "how": "pull",
            "title": "Palo Alto",
            "summary": t("PAN-OS reads the blocklist as an External Dynamic List (EDL) and refreshes it every five minutes.",
                         "PAN-OS engel listesini External Dynamic List (EDL) olarak okur ve beş dakikada bir yeniler."),
            "where": "Objects › External Dynamic Lists › Add",
            "fields": [("Name", "EDL-AgentMirage-v4"), ("Type", "IP List"), ("Source", feed_v4),
                 ("Check for Updates", "Every Five Minutes"), ("Policy action", "Drop")],
            "steps": [
                t("Go to Objects → External Dynamic Lists → Add and set Type to IP List.",
                  "Objects → External Dynamic Lists → Add yoluna gidin ve Type alanını IP List seçin."),
                t("Enter the /feed/blocked-v4.txt URL and set Check for Updates to Every Five Minutes.",
                  "/feed/blocked-v4.txt adresini girin ve güncelleme sıklığını Every Five Minutes yapın."),
                t("Create a top Security Policy rule with Source Address = EDL-AgentMirage-v4, Action = Drop, then Commit.",
                  "En üste Source Address = EDL-AgentMirage-v4, Action = Drop olan bir Security Policy kuralı ekleyip Commit edin."),
            ],
            "code": f"# PAN-OS EDL URL (supports ETag / 304 Not Modified):\n{feed_v4}",
        },
        {
            "id": "pfsense", "cat": "firewall", "how": "pull",
            "title": t("pfSense and OPNsense", "pfSense ve OPNsense"),
            "summary": t("A URL Table (IPs) alias downloads the blocklist; one rule on the WAN interface refuses it.",
                         "URL Table (IPs) takma adı engel listesini indirir, WAN arayüzündeki tek kural bu adresleri reddeder."),
            "where": "Firewall › Aliases › Add",
            "fields": [("Name", "AgentMirage_Blocked"), ("Type", "URL Table (IPs)"), ("Content URL", feed_v4),
                 ("Refresh Frequency", "0.05"), ("WAN rule", "Block, Source = AgentMirage_Blocked")],
            "steps": [
                t("Open Firewall → Aliases → Add, choose Type = URL Table (IPs).",
                  "Firewall → Aliases → Add bölümünü açın ve Type = URL Table (IPs) seçin."),
                t("Paste the IPv4 feed URL (create a second alias for /feed/blocked-v6.txt if using IPv6).",
                  "IPv4 liste adresini yapıştırın (IPv6 kullanıyorsanız /feed/blocked-v6.txt için ikinci bir takma ad oluşturun)."),
                t("Add a WAN / Floating Block rule with Source = AgentMirage_Blocked above your web allow rules.",
                  "Web izin kurallarınızın üstüne Source = AgentMirage_Blocked olan bir WAN / Floating Block kuralı ekleyin."),
            ],
            "code": f"# Feed URL for pfSense / OPNsense URL Table Alias:\n{feed_v4}",
        },
        {
            "id": "cloudflare", "cat": "waf", "how": "sync",
            "title": "Cloudflare WAF",
            "summary": t("A small script copies the blocklist into a Cloudflare IP list; one custom rule refuses it at the edge, before your origin.",
                         "Küçük bir betik engel listesini Cloudflare IP listesine kopyalar; tek bir özel kural bu adresleri sunucunuza ulaşmadan reddeder."),
            "where": "Security › WAF › Custom rules › Create",
            "fields": [("Rule name", "Block AgentMirage IPs"), ("Field", "IP Source Address"),
                 ("Operator", "is in list"), ("Value", "$agentmirage_blocked"), ("Action", "Block")],
            "steps": [
                t("In Cloudflare: Manage Account → Configurations → Lists → Create IP list named agentmirage_blocked.",
                  "Cloudflare'de: Manage Account → Configurations → Lists → agentmirage_blocked adında bir IP listesi oluşturun."),
                t("Schedule contrib/bouncers/cloudflare-sync.py every 1–5 minutes (zero dependencies, stdlib only).",
                  "contrib/bouncers/cloudflare-sync.py betiğini 1–5 dakikada bir çalışacak şekilde cron'a ekleyin (harici paket gerekmez)."),
                t("Create one WAF Custom Rule: (ip.src in $agentmirage_blocked) → Block.",
                  "Tek bir WAF Custom Rule ekleyin: (ip.src in $agentmirage_blocked) → Block."),
            ],
            "code": (f"AGENTMIRAGE_URL={base} AGENTMIRAGE_FEED_TOKEN=YOUR_TOKEN \\\n"
                     "CF_ACCOUNT_ID=... CF_LIST_ID=... CF_API_TOKEN=... \\\n"
                     "python3 contrib/bouncers/cloudflare-sync.py"),
        },
        {
            "id": "awswaf", "cat": "waf", "how": "sync",
            "title": "AWS WAF",
            "summary": t("A small script keeps two AWS WAFv2 IP sets, one for IPv4 and one for IPv6, equal to the blocklist.",
                         "Küçük bir betik, biri IPv4 biri IPv6 için iki AWS WAFv2 IP kümesini engel listesiyle aynı tutar."),
            "where": "WAF & Shield › Web ACLs › Add rule",
            "fields": [("Rule name", "AgentMirage-Block"), ("IP set (v4)", "agentmirage-v4"),
                 ("IP set (v6)", "agentmirage-v6"), ("Scope", "REGIONAL (ALB) or CLOUDFRONT"), ("Action", "Block")],
            "steps": [
                t("Create agentmirage-v4 (IPv4) and agentmirage-v6 (IPv6) IPSets in AWS WAFv2 and attach a Block rule.",
                  "AWS WAFv2'de agentmirage-v4 (IPv4) ve agentmirage-v6 (IPv6) IPSet'lerini oluşturup Block kuralına bağlayın."),
                t("Run contrib/bouncers/aws-waf-sync.py via cron/EventBridge every 2 minutes.",
                  "contrib/bouncers/aws-waf-sync.py betiğini cron veya EventBridge ile 2 dakikada bir çalıştırın."),
            ],
            "code": (f"AGENTMIRAGE_URL={base} AGENTMIRAGE_FEED_TOKEN=YOUR_TOKEN \\\n"
                     "AWS_WAF_SCOPE=REGIONAL AWS_IPSET_V4_NAME=agentmirage-v4 AWS_IPSET_V4_ID=... \\\n"
                     "python3 contrib/bouncers/aws-waf-sync.py"),
        },
        {
            "id": "haproxy", "cat": "lb", "how": "sync",
            "title": "HAProxy",
            "summary": t("A script updates the blocklist ACL in memory every minute through the runtime API, without a reload.",
                         "Bir betik, runtime API üzerinden bellekteki ACL listesini her dakika günceller; yeniden yükleme gerekmez."),
            "where": "/etc/haproxy/haproxy.cfg",
            "fields": [("Admin Socket", "/run/haproxy/admin.sock"), ("Blocklist ACL", "src -f agentmirage-blocked.lst"),
                 ("UA ACL", "req.hdr(user-agent) -f ua.lst"), ("Action", "http-request deny 403")],
            "steps": [
                t("Export static User-Agent signatures once with agentmirage export haproxy.",
                  "Statik User-Agent imzalarını bir kez agentmirage export haproxy ile dışa aktarın."),
                t("Add stats socket level admin and the two ACL lines to haproxy.cfg.",
                  "haproxy.cfg dosyasına stats socket level admin ve iki ACL satırını ekleyin."),
                t("Schedule contrib/bouncers/haproxy-sync.sh every minute via cron.",
                  "contrib/bouncers/haproxy-sync.sh betiğini cron ile her dakika çalıştırın."),
            ],
            "code": (f"agentmirage export haproxy > /etc/haproxy/agentmirage-ua.lst\n"
                     f"AGENTMIRAGE_URL={base} AGENTMIRAGE_FEED_TOKEN=YOUR_TOKEN \\\n"
                     "  bash contrib/bouncers/haproxy-sync.sh"),
        },
        {
            "id": "nginx", "cat": "lb", "how": "inline",
            "title": "nginx, Kubernetes, Envoy",
            "summary": t("nginx can include the blocklist as a geo file. Kubernetes Ingress and Envoy can ask AgentMirage about every request instead.",
                         "nginx engel listesini geo dosyası olarak ekleyebilir. Kubernetes Ingress ve Envoy ise her isteği AgentMirage'a sorabilir."),
            "where": t("nginx.conf, Ingress annotations or an Envoy filter", "nginx.conf, Ingress ek açıklamaları ya da Envoy filtresi"),
            "fields": [("Verdict URL", "http://agentmirage:8081/verdict"), ("K8s Annotation", "nginx.ingress.kubernetes.io/auth-url"),
                 ("Envoy Filter", "envoy.filters.http.ext_authz"), ("Failure Mode", "failure_mode_allow: true"),
                 ("Geo Feed", feed_ng)],
            "steps": [
                t("For nginx geo blocking: pull /feed/blocked.nginx (ETag-cached) and include it in a geo {} block.",
                  "nginx geo engelleme için: /feed/blocked.nginx çıktısını çekip geo {} bloğuna dahil edin."),
                t("For Kubernetes NGINX Ingress: apply contrib/k8s/nginx-ingress.yaml pointing at --verdict-port 8081.",
                  "Kubernetes NGINX Ingress için: --verdict-port 8081'i gösteren contrib/k8s/nginx-ingress.yaml şablonunu uygulayın."),
                t("For Envoy / Istio: attach contrib/k8s/envoy-ext-authz.yaml with failure_mode_allow: true.",
                  "Envoy / Istio için: failure_mode_allow: true ayarlı contrib/k8s/envoy-ext-authz.yaml filtresini bağlayın."),
            ],
            "code": (f"curl -fsS -H \"Authorization: Bearer YOUR_TOKEN\" \\\n"
                     f"  \"{feed_ng}\" -o /etc/nginx/agentmirage-blocked.conf\n"
                     "nginx -t && nginx -s reload\n"
                     "# K8s / Envoy manifests: contrib/k8s/nginx-ingress.yaml & envoy-ext-authz.yaml"),
        },
        {
            "id": "nftables", "cat": "firewall", "how": "sync",
            "title": "Linux (nftables)",
            "summary": t("A script loads the blocklist into two nftables sets, so the kernel drops the packets before any service sees them.",
                         "Bir betik engel listesini iki nftables kümesine yükler; paketleri hiçbir servise ulaşmadan çekirdek düşürür."),
            "where": "table inet agentmirage",
            "fields": [("IPv4 Set", "@blocked_v4"), ("IPv6 Set", "@blocked_v6"),
                 ("Action", "ip saddr @blocked_v4 drop"),
                 ("Schedule", "cron or a systemd timer, every 1–2 minutes")],
            "steps": [
                t("Run contrib/bouncers/nftables-sync.sh as root (idempotently creates table inet agentmirage).",
                  "contrib/bouncers/nftables-sync.sh betiğini root olarak çalıştırın (inet agentmirage tablosunu otomatik kurar)."),
                t("Add a 1–2 minute cron job; it uses ETag so nftables is only touched when the blocklist changes.",
                  "1–2 dakikalık bir cron görevi ekleyin; ETag kullandığı için yalnızca liste değiştiğinde nftables güncellenir."),
            ],
            "code": (f"AGENTMIRAGE_URL={base} AGENTMIRAGE_FEED_TOKEN=YOUR_TOKEN \\\n"
                     "  sudo bash contrib/bouncers/nftables-sync.sh"),
        },
        {
            "id": "siem", "cat": "siem", "how": "push",
            "title": "Wazuh, Splunk, Graylog, SOAR",
            "summary": t("Scored events go to your SIEM over syslog as they happen; a signed webhook tells your SOAR about each block.",
                         "Puan alan olaylar anında syslog ile SIEM'e gider; imzalı webhook her engeli SOAR aracınıza bildirir."),
            "where": t("AgentMirage › Settings & SIEM", "AgentMirage › Ayarlar ve SIEM"),
            "fields": [("Syslog Format", "CEF (Wazuh/Splunk) or JSON (ELK)"), ("Transport", "UDP 514 or TCP 1514"),
                 ("Wazuh Rules", "100910 (block), 100912 (AI framework)"), ("Webhook Event", "ip.blocked, ip.unblocked"),
                 ("Signature", "X-AgentMirage-Signature: sha256=...")],
            "steps": [
                t("Configure Syslog in Settings & SIEM → Syslog / SIEM export and verify with Send test event.",
                  "Ayarlar ve SIEM → Syslog / SIEM dışa aktarımı bölümünden hedefi kaydedip Test olayı gönder ile doğrulayın."),
                t("For Wazuh: copy contrib/wazuh/agentmirage_decoders.xml and agentmirage_rules.xml and restart wazuh-manager.",
                  "Wazuh için: contrib/wazuh/agentmirage_decoders.xml ve agentmirage_rules.xml dosyalarını kopyalayıp wazuh-manager'ı yeniden başlatın."),
                t("For n8n / Shuffle / custom APIs: configure Active response webhook and verify X-AgentMirage-Signature.",
                  "n8n / Shuffle / özel API'ler için: Engel bildirimi webhook'unu açın ve X-AgentMirage-Signature başlığını doğrulayın."),
            ],
            "code": ("# Wazuh setup:\nsudo cp contrib/wazuh/agentmirage_decoders.xml /var/ossec/etc/decoders/\n"
                     "sudo cp contrib/wazuh/agentmirage_rules.xml    /var/ossec/etc/rules/\n"
                     "sudo systemctl restart wazuh-manager"),
        },
    ]


def _link(guide_id: str = "") -> str:
    return "/kb" + ("?" + urlencode({"guide": guide_id}) if guide_id else "")


Item = tuple[str, str]                             # guide id, title


def _categories(guides: list[dict[str, Any]]) -> list[tuple[str, str, list[tuple[str, list[Item]]]]]:
    """(title, one sentence, [(subheading, pages)]) for installation, integration and usage."""
    products = [(label, [(g["id"], g["title"]) for g in guides if g["cat"] == cat]) for cat, label in _groups()]
    return [
        (t("Installation", "Kurulum"), t("Choose the way that fits you and go from a test to blocking.", "Size uygun yolu seçin, denemeden engellemeye geçin."),
         [("", kb_install.nav())]),
        (t("Integration", "Entegrasyon"), t("Pass on what was found: to your firewall, WAF, load balancer or SIEM.",
                                            "Bulunanları güvenlik duvarınıza, WAF'ınıza, yük dengeleyicinize ya da SIEM'inize aktarın."),
         [("", [("connect", t("How it connects", "Nasıl bağlanır?"))]), *products]),
        (t("Usage", "Kullanım"), t("What each page of this console is for, section by section.", "Bu konsolun her sayfası ne işe yarar, bölüm bölüm."),
         [("", kb_usage.entries())]),
    ]


def _nav(cats: list[tuple[str, str, list[tuple[str, list[Item]]]]], current: str) -> str:
    def item(guide_id: str, label: str) -> str:
        return f'<a href="{_e(_link(guide_id))}"{" aria-current=page" if guide_id == current else ""}>{_e(label)}</a>'
    blocks = [f'<div>{item("", t("Contents", "İçindekiler"))}</div>']
    for title, _, groups in cats:
        inside = any(guide_id == current for _, items in groups for guide_id, _ in items)
        blocks.append(f'<details name="kb"{" open" if inside else ""}><summary>{_e(title)}</summary>'
                      + "".join((f"<h3>{_e(sub)}</h3>" if sub else "") + "".join(item(*i) for i in items) for sub, items in groups) + "</details>")
    return f'<nav class="kb-nav" aria-label="{t("Guides", "Rehberler")}">{"".join(blocks)}</nav>'


def _home(cats: list[tuple[str, str, list[tuple[str, list[Item]]]]]) -> str:
    columns = "".join(
        f"<section><h3>{_e(title)}</h3><p>{_e(text)}</p>"
        + "".join((f"<h4>{_e(sub)}</h4>" if sub else "") + "<ul>" + "".join(f'<li><a class="ipl" href="{_e(_link(i))}">{_e(name)}</a></li>' for i, name in items) + "</ul>"
                  for sub, items in groups) + "</section>" for title, text, groups in cats)
    return f"""<h2>{t("Where AgentMirage sits", "AgentMirage nerede durur?")}</h2>
<p class="lead">{_e(t("AgentMirage works next to the security products you already have; it does not replace them. Your WAF keeps "
    "stopping known attacks. AgentMirage looks for automated AI agents, sends them into traps and tells the others what it found.",
    "AgentMirage zaten kullandığınız güvenlik ürünlerinin yanında çalışır, onların yerine geçmez. Bilinen saldırıları WAF'ınız "
    "durdurmaya devam eder. AgentMirage otomatik YZ ajanlarını arar, tuzağa çeker ve bulduklarını diğerlerine bildirir."))}</p>
{_flow_svg()}
<div class="kb-index">{columns}</div>"""


def _intro(guides: list[dict[str, Any]], base: str) -> str:
    methods = "".join(
        f'<tr><td>{_e(name)}</td><td class="muted">{_e(text)}</td><td>'
        + ", ".join(f'<a class="ipl" href="{_e(_link(g["id"]))}">{_e(g["title"])}</a>' for g in guides if g["how"] == how)
        + "</td></tr>" for how, (name, text) in _methods().items())
    feeds = "".join(f"<tr><td>{_e(name)}</td><td><code>{_e(base + path)}</code></td></tr>" for name, path in (
        (t("IPv4, one per line", "IPv4, satır başına bir adres"), "/feed/blocked-v4.txt"),
        (t("IPv6, one per line", "IPv6, satır başına bir adres"), "/feed/blocked-v6.txt"),
        (t("nginx geo file", "nginx geo dosyası"), "/feed/blocked.nginx"),
        (t("JSON with expiry and reason", "Süre ve nedenle birlikte JSON"), "/feed/blocked.json")))
    return f"""<p class="crumb">{t("Integration", "Entegrasyon")}</p>
<h2>{t("How AgentMirage connects", "AgentMirage nasıl bağlanır?")}</h2>
<p class="lead">{_e(t("AgentMirage can pass on what it finds to the products you already run, so they refuse the same addresses.",
    "AgentMirage bulduklarını kullandığınız ürünlere aktarabilir; onlar da aynı adresleri reddeder."))}</p>
<h3>{t("Four ways to connect", "Dört bağlantı yolu")}</h3>
<div class="scroll" style="border:0"><table><thead><tr><th>{t("Way", "Yol")}</th><th>{t("What happens", "Ne olur?")}</th><th>{t("Guides", "Rehberler")}</th></tr></thead><tbody>{methods}</tbody></table></div>
<h3>{t("Feed addresses of this console", "Bu konsolun liste adresleri")}</h3>
<p>{_e(t("Only the addresses blocked right now are listed, and the lists are empty in observe mode. If AGENTMIRAGE_FEED_TOKEN is set, "
    "add ?token=… or send it as a Bearer token.",
    "Listelerde yalnız şu anda engelli adresler bulunur; izleme modunda listeler boştur. AGENTMIRAGE_FEED_TOKEN tanımlıysa "
    "adrese ?token=… ekleyin ya da Bearer başlığıyla gönderin."))}</p>
<div class="scroll" style="border:0"><table><tbody>{feeds}</tbody></table></div>
<div class="pn"><span></span><span><a href="{_e(_link(guides[0]["id"]))}">{_e(guides[0]["title"])}</a></span></div>"""


def _guide(g: dict[str, Any], guides: list[dict[str, Any]]) -> str:
    name, text = _methods()[g["how"]]
    fields = "".join(f"<tr><td>{_e(k)}</td><td><code>{_e(v)}</code></td></tr>" for k, v in g["fields"])
    steps = "".join(f"<li><span>{_e(s)}</span></li>" for s in g["steps"])
    at = guides.index(g)
    before = f'<a href="{_e(_link(guides[at - 1]["id"]))}">{_e(guides[at - 1]["title"])}</a>' if at else (
        f'<a href="{_e(_link("connect"))}">{t("How it connects", "Nasıl bağlanır?")}</a>')
    after = f'<a href="{_e(_link(guides[at + 1]["id"]))}">{_e(guides[at + 1]["title"])}</a>' if at + 1 < len(guides) else ""
    settings = (f'<p><a class="btn" href="/settings">{t("Open the syslog and webhook settings", "Syslog ve webhook ayarlarını aç")}</a></p>'
                if g["how"] == "push" else "")
    return f"""<p class="crumb">{t("Integration", "Entegrasyon")} › {_e(dict(_groups())[g["cat"]])}</p>
<h2>{_e(g["title"])}</h2>
<p class="lead">{_e(g["summary"])}</p>
<p class="small muted">{_e(name)}: {_e(text)}</p>
<h3>{t("Steps", "Adımlar")}</h3>
<ol class="steps-l">{steps}</ol>{settings}
<h3>{t("Values", "Değerler")}</h3>
<p class="small muted">{_e(g["where"])}</p>
<div class="scroll" style="border:0"><table><tbody>{fields}</tbody></table></div>
<h3>{t("Commands", "Komutlar")}</h3>
<pre>{_e(g["code"])}</pre>
<p class="small muted" style="margin-top:8px">{t("A click selects a whole value or command. Replace YOUR_TOKEN with your feed token.",
    "Bir tıklama değerin ya da komutun tamamını seçer. YOUR_TOKEN yerine kendi liste anahtarınızı yazın.")}</p>
<div class="pn"><span>{before}</span><span>{after}</span></div>"""


def kb_page(ctx: Ctx, base_url: str, guide: str = "") -> str:
    order = [cat for cat, _ in _groups()]
    guides = sorted(_guides(base_url), key=lambda g: order.index(g["cat"]))       # as listed on the left
    cats = _categories(guides)
    chosen = next((g for g in guides if g["id"] == guide), None)
    doc = kb_install.page(guide, _link) or kb_usage.page(guide, _link) or (_guide(chosen, guides) if chosen else _intro(guides, base_url) if guide == "connect" else "")
    body = f'<div class="kb">{_nav(cats, guide if doc else "")}<article class="doc">{doc or _home(cats)}</article></div>'
    return shell(ctx, "kb", t("Knowledge base", "Bilgi bankası"),
                 t("Install AgentMirage, connect it to what you run, and use this console",
                   "AgentMirage'ı kurun, kullandığınız ürünlere bağlayın, bu konsolu kullanın"),
                 body, ranges_on=False)
