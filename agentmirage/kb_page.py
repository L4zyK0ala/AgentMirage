"""In-console Knowledge Base (/kb): step-by-step integration playbooks with visual SVG mockups.

Zero JavaScript, strict CSP compatible: every visual screen preview and architecture diagram is
inline SVG, and every command/URL is pre-filled with the console's current address so operators
can copy and paste directly.
"""

from __future__ import annotations

from typing import Any

from .console import _e
from .i18n import t
from .pages import Ctx, shell


# -------------------------------------------------------------------------------------- SVG visual mockups

def _arch_svg() -> str:
    """High-level integration architecture diagram (Inline Verdict, Pull Feed, Push Webhook, Syslog)."""
    return """<svg class="kb-svg" viewBox="0 0 820 195" role="img" aria-label="AgentMirage integration architecture">
<rect x="0" y="0" width="820" height="195" rx="8" fill="#0f172a"/>
<!-- Center hub -->
<rect x="295" y="42" width="230" height="110" rx="10" fill="#131c31" stroke="#38bdf8" stroke-width="1.6"/>
<text x="410" y="72" text-anchor="middle" fill="#f8fafc" font-size="13" font-weight="700" font-family="monospace">AGENTMIRAGE</text>
<text x="410" y="92" text-anchor="middle" fill="#38bdf8" font-size="10" font-family="monospace">WAF · Deception · Scoring</text>
<rect x="315" y="106" width="90" height="24" rx="5" fill="#1e293b" stroke="#334155"/>
<text x="360" y="122" text-anchor="middle" fill="#cbd5e1" font-size="9.5" font-family="monospace">Proxy :8080</text>
<rect x="415" y="106" width="90" height="24" rx="5" fill="#1e293b" stroke="#334155"/>
<text x="460" y="122" text-anchor="middle" fill="#cbd5e1" font-size="9.5" font-family="monospace">Admin :8140</text>

<!-- Left: Inline Verdict -->
<rect x="22" y="24" width="205" height="62" rx="8" fill="#1e293b" stroke="#475569"/>
<text x="36" y="46" fill="#38bdf8" font-size="9.5" font-weight="700" font-family="monospace">INLINE VERDICT (:8081)</text>
<text x="36" y="64" fill="#e2e8f0" font-size="10.5" font-family="sans-serif">nginx · Caddy · Traefik · K8s · Envoy</text>
<line x1="227" y1="55" x2="295" y2="75" stroke="#38bdf8" stroke-width="1.6" stroke-dasharray="4 3"/>

<!-- Left bottom: Pull Feeds -->
<rect x="22" y="108" width="205" height="62" rx="8" fill="#1e293b" stroke="#475569"/>
<text x="36" y="130" fill="#22c55e" font-size="9.5" font-weight="700" font-family="monospace">PULL BLOCKLIST (/feed/*)</text>
<text x="36" y="148" fill="#e2e8f0" font-size="10.5" font-family="sans-serif">FortiGate · Palo Alto · pfSense · nft</text>
<line x1="227" y1="139" x2="295" y2="118" stroke="#22c55e" stroke-width="1.6"/>

<!-- Right top: Push Webhook -->
<rect x="593" y="24" width="205" height="62" rx="8" fill="#1e293b" stroke="#475569"/>
<text x="607" y="46" fill="#f59e0b" font-size="9.5" font-weight="700" font-family="monospace">PUSH WEBHOOK (HMAC)</text>
<text x="607" y="64" fill="#e2e8f0" font-size="10.5" font-family="sans-serif">Cloudflare · AWS WAF · n8n · SOAR</text>
<line x1="525" y1="75" x2="593" y2="55" stroke="#f59e0b" stroke-width="1.6"/>

<!-- Right bottom: Syslog SIEM -->
<rect x="593" y="108" width="205" height="62" rx="8" fill="#1e293b" stroke="#475569"/>
<text x="607" y="130" fill="#f43f5e" font-size="9.5" font-weight="700" font-family="monospace">SYSLOG / CEF / JSON</text>
<text x="607" y="148" fill="#e2e8f0" font-size="10.5" font-family="sans-serif">Wazuh · Splunk · Graylog · QRadar</text>
<line x1="525" y1="118" x2="593" y2="139" stroke="#f43f5e" stroke-width="1.6"/>
</svg>"""


def _mockup(title: str, breadcrumb: str, rows: list[tuple[str, str]], accent: str = "#3b82f6",
            action_label: str = "OK / Apply") -> str:
    """Crisp dark-obsidian SVG UI screen preview showing which fields to fill in a 3rd-party console."""
    y = 66
    fields = []
    for k, v in rows:
        fields.append(
            f'<text x="18" y="{y + 13}" fill="#7b8799" font-size="9.5" font-family="sans-serif">{_e(k)}</text>'
            f'<rect x="148" y="{y}" width="254" height="20" rx="4" fill="#0d1017" stroke="#2c3548"/>'
            f'<text x="156" y="{y + 13}" fill="#e2e8f0" font-size="9.5" font-family="monospace">{_e(v[:36])}</text>'
        )
        y += 27
    h = y + 34
    return (
        f'<svg class="kb-svg" viewBox="0 0 420 {h}" role="img" aria-label="{_e(title)}">'
        f'<rect x="0" y="0" width="420" height="{h}" rx="8" fill="#11141b" stroke="#2c3548"/>'
        f'<rect x="0" y="0" width="420" height="30" rx="8" fill="#0a0c10"/>'
        f'<rect x="0" y="22" width="420" height="8" fill="#0a0c10"/>'
        f'<circle cx="14" cy="15" r="3.5" fill="#ef4444"/><circle cx="26" cy="15" r="3.5" fill="#f59e0b"/><circle cx="38" cy="15" r="3.5" fill="#22c55e"/>'
        f'<text x="52" y="18.5" fill="#f1f5f9" font-size="10" font-weight="600" font-family="sans-serif">{_e(title)}</text>'
        f'<rect x="0" y="30" width="420" height="24" fill="#161b24"/>'
        f'<text x="16" y="45" fill="#9aa4b2" font-size="9" font-family="monospace">{_e(breadcrumb)}</text>'
        f'{"".join(fields)}'
        f'<rect x="318" y="{y + 4}" width="84" height="22" rx="5" fill="{accent}"/>'
        f'<text x="360" y="{y + 18}" text-anchor="middle" fill="#ffffff" font-size="9.5" font-weight="600" font-family="sans-serif">{_e(action_label)}</text>'
        f'</svg>'
    )


# -------------------------------------------------------------------------------------- Playbook entries

def _guides(base: str) -> list[dict[str, Any]]:
    feed_v4 = f"{base}/feed/blocked-v4.txt?token=YOUR_TOKEN"
    feed_v6 = f"{base}/feed/blocked-v6.txt?token=YOUR_TOKEN"
    feed_ng = f"{base}/feed/blocked.nginx"
    return [
        {
            "id": "fortigate", "cat": "firewall", "badge": "PULL FEED", "badge_cls": "ok",
            "title": "FortiGate (External Threat Feed)",
            "summary": t("Automatically block AgentMirage attackers at the FortiGate perimeter policy.",
                         "AgentMirage'ın engellediği saldırganları FortiGate çevre kuralında otomatik kesin."),
            "mockup": _mockup(
                "FortiGate · Threat Feeds", "Security Fabric › External Connectors › IP Address",
                [("Name", "AgentMirage-Blocked-v4"), ("URI", feed_v4), ("HTTP Auth", "Token in URL / Header"),
                 ("Refresh Rate", "5 minutes"), ("Action in Policy", "DENY (Top priority)")],
                accent="#dc2626", action_label="Save & Apply",
            ),
            "steps": [
                t("Set AGENTMIRAGE_FEED_TOKEN in your admin container environment.",
                  "Admin konteyner ortamında AGENTMIRAGE_FEED_TOKEN değişkenini tanımlayın."),
                t("In FortiGate: Security Fabric → External Connectors → Create New → Threat Feeds → IP Address.",
                  "FortiGate arayüzünde: Security Fabric → External Connectors → Create New → Threat Feeds → IP Address."),
                t("Paste the IPv4 feed URL (add &category=ai_framework,attacker to block only high-confidence attacks).",
                  "IPv4 besleme adresini yapıştırın (yalnızca yüksek güvenli saldırılar için &category=ai_framework,attacker ekleyin)."),
                t("Set Refresh Rate to 5 minutes and attach the feed as Source in a top-priority DENY Firewall Policy.",
                  "Yenileme süresini 5 dakika yapın ve en üst sıradaki DENY Firewall Policy kuralında Source olarak seçin."),
            ],
            "code": f"# Test feed reachability from FortiGate / jump host:\ncurl -i \"{feed_v4}\"\n# IPv6 (optional separate connector):\ncurl -i \"{feed_v6}\"",
        },
        {
            "id": "paloalto", "cat": "firewall", "badge": "PULL FEED", "badge_cls": "ok",
            "title": "Palo Alto NGFW (External Dynamic List — EDL)",
            "summary": t("Consume live IPv4/IPv6 blocklists in PAN-OS Security Policies with 5-minute refresh.",
                         "PAN-OS Güvenlik Kurallarında 5 dakikalık yenileme ile canlı IPv4/IPv6 engelli listesi kullanın."),
            "mockup": _mockup(
                "PAN-OS · External Dynamic List", "Objects › External Dynamic Lists › Add",
                [("Name", "EDL-AgentMirage-v4"), ("Type", "IP List"), ("Source", feed_v4),
                 ("Check for Updates", "Every Five Minutes"), ("Security Policy", "Source=EDL → Drop")],
                accent="#ea580c", action_label="Commit",
            ),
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
            "id": "pfsense", "cat": "firewall", "badge": "PULL FEED", "badge_cls": "ok",
            "title": "pfSense / OPNsense (URL Table Alias)",
            "summary": t("Block attackers at the WAN interface using a native URL Table (IPs) alias.",
                         "Yerleşik URL Table (IPs) takma adıyla saldırganları doğrudan WAN arayüzünde engelleyin."),
            "mockup": _mockup(
                "OPNsense / pfSense · Aliases", "Firewall › Aliases › Add",
                [("Name", "AgentMirage_Blocked"), ("Type", "URL Table (IPs)"), ("Content URL", feed_v4),
                 ("Refresh Frequency", "0.05 days (72 min)"), ("WAN Rule", "Block · Source=Alias")],
                accent="#0284c7", action_label="Apply",
            ),
            "steps": [
                t("Open Firewall → Aliases → Add, choose Type = URL Table (IPs).",
                  "Firewall → Aliases → Add bölümünü açın ve Type = URL Table (IPs) seçin."),
                t("Paste the IPv4 feed URL (create a second alias for /feed/blocked-v6.txt if using IPv6).",
                  "IPv4 besleme adresini yapıştırın (IPv6 kullanıyorsanız /feed/blocked-v6.txt için ikinci bir alias oluşturun)."),
                t("Add a WAN / Floating Block rule with Source = AgentMirage_Blocked above your web allow rules.",
                  "Web izin kurallarınızın üstüne Source = AgentMirage_Blocked olan bir WAN / Floating Block kuralı ekleyin."),
            ],
            "code": f"# Feed URL for pfSense / OPNsense URL Table Alias:\n{feed_v4}",
        },
        {
            "id": "cloudflare", "cat": "waf", "badge": "SYNC + WEBHOOK", "badge_cls": "warn",
            "title": "Cloudflare WAF (Custom IP List)",
            "summary": t("Drop blocked IPs at Cloudflare's edge before traffic ever reaches your origin.",
                         "Engellenen IP'leri trafik sunucunuza bile ulaşmadan Cloudflare kenar ağında (edge) düşürün."),
            "mockup": _mockup(
                "Cloudflare · WAF Custom Rule", "Security › WAF › Custom rules › Create",
                [("Rule name", "Block AgentMirage IPs"), ("Field", "IP Source Address"),
                 ("Operator", "is in list"), ("Value", "$agentmirage_blocked"), ("Action", "Block")],
                accent="#f59e0b", action_label="Deploy",
            ),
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
            "id": "awswaf", "cat": "waf", "badge": "SYNC SCRIPT", "badge_cls": "warn",
            "title": "AWS WAFv2 (ALB / CloudFront IPSet)",
            "summary": t("Keep AWS WAFv2 IPv4 and IPv6 IPSets synchronized with AgentMirage blocks.",
                         "AWS WAFv2 IPv4 ve IPv6 IPSet listelerini AgentMirage engelleriyle senkronize tutun."),
            "mockup": _mockup(
                "AWS WAF · Web ACL Rule", "WAF & Shield › Web ACLs › Add rule",
                [("Rule name", "AgentMirage-Block"), ("IP set (v4)", "agentmirage-v4"),
                 ("IP set (v6)", "agentmirage-v6"), ("Scope", "REGIONAL / CLOUDFRONT"), ("Action", "Block")],
                accent="#d97706", action_label="Save Rule",
            ),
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
            "id": "haproxy", "cat": "lb", "badge": "ZERO RELOAD", "badge_cls": "info",
            "title": "HAProxy (Runtime API + UA Signatures)",
            "summary": t("Update HAProxy's in-memory blocklist ACL every minute without reloading connections.",
                         "Bağlantıları koparmadan (reload olmadan) HAProxy bellek içi ACL listesini her dakika güncelleyin."),
            "mockup": _mockup(
                "HAProxy · Frontend ACL", "/etc/haproxy/haproxy.cfg + Runtime Socket",
                [("Admin Socket", "/run/haproxy/admin.sock"), ("Blocklist ACL", "src -f agentmirage-blocked.lst"),
                 ("UA ACL", "req.hdr(user-agent) -f ua.lst"), ("Sync Method", "prepare / add / commit acl"),
                 ("Action", "http-request deny 403")],
                accent="#0284c7", action_label="Zero-Reload",
            ),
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
            "id": "nginx", "cat": "lb", "badge": "INLINE + GEO", "badge_cls": "info",
            "title": "nginx / OpenResty / Kubernetes & Envoy",
            "summary": t("Use /feed/blocked.nginx geo include, or inline --verdict-port for K8s Ingress & Envoy ext_authz.",
                         "/feed/blocked.nginx geo dosyası veya K8s Ingress / Envoy ext_authz için satır içi --verdict-port kullanın."),
            "mockup": _mockup(
                "nginx / K8s Ingress / Envoy", "Inline Verdict (:8081) or Geo Blocklist",
                [("Verdict URL", "http://agentmirage:8081/verdict"), ("K8s Annotation", "nginx.ingress.../auth-url"),
                 ("Envoy Filter", "envoy.filters.http.ext_authz"), ("Failure Mode", "failure_mode_allow: true"),
                 ("Geo Feed", feed_ng)],
                accent="#16a34a", action_label="Apply YAML",
            ),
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
            "id": "nftables", "cat": "firewall", "badge": "KERNEL DROP", "badge_cls": "ok",
            "title": "Linux Host Firewall (nftables L3/L4)",
            "summary": t("Drop blocked IPv4/IPv6 addresses in the Linux kernel before packets reach nginx or Python.",
                         "Engellenen IPv4/IPv6 adreslerini paketler nginx veya Python'a ulaşmadan Linux çekirdeğinde düşürün."),
            "mockup": _mockup(
                "Linux nftables · inet agentmirage", "Kernel Netfilter › input hook (priority -10)",
                [("IPv4 Set", "@blocked_v4 (flags interval)"), ("IPv6 Set", "@blocked_v6 (flags interval)"),
                 ("Feed Cache", "ETag / 304 Not Modified"), ("Action", "ip saddr @blocked_v4 drop"),
                 ("Schedule", "cron / systemd timer (1–2 min)")],
                accent="#0f172a", action_label="Active",
            ),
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
            "id": "siem", "cat": "siem", "badge": "SYSLOG + WEBHOOK", "badge_cls": "crit",
            "title": "Wazuh / Splunk / Graylog / SOAR (Syslog & Webhook)",
            "summary": t("Stream CEF/RFC 5424/JSON over Syslog for SIEM correlation and HMAC webhooks for instant SOAR actions.",
                         "SIEM korelasyonu için CEF/RFC 5424/JSON Syslog akışı ve anlık SOAR aksiyonları için HMAC webhook kullanın."),
            "mockup": _mockup(
                "Settings & SIEM · Real-Time Export", "AgentMirage › Settings & SIEM",
                [("Syslog Format", "CEF (Wazuh/Splunk) or JSON (ELK)"), ("Transport", "UDP 514 or TCP 1514"),
                 ("Wazuh Rules", "100910 (Block) · 100912 (AI FW)"), ("Webhook Event", "ip.blocked / ip.unblocked"),
                 ("Signature", "X-AgentMirage-Signature: sha256=...")],
                accent="#dc2626", action_label="Send Test",
            ),
            "steps": [
                t("Configure Syslog in Settings & SIEM → Syslog / SIEM export and verify with Send test event.",
                  "Ayarlar ve SIEM → Syslog / SIEM dışa aktarımı bölümünden hedefi kaydedip Test olayı gönder ile doğrulayın."),
                t("For Wazuh: copy contrib/wazuh/agentmirage_decoders.xml and agentmirage_rules.xml and restart wazuh-manager.",
                  "Wazuh için: contrib/wazuh/agentmirage_decoders.xml ve agentmirage_rules.xml dosyalarını kopyalayıp wazuh-manager'ı yeniden başlatın."),
                t("For n8n / Shuffle / custom APIs: configure Active response webhook and verify X-AgentMirage-Signature.",
                  "n8n / Shuffle / özel API'ler için: Anlık engelleme webhook'unu açın ve X-AgentMirage-Signature başlığını doğrulayın."),
            ],
            "code": ("# Wazuh setup:\nsudo cp contrib/wazuh/agentmirage_decoders.xml /var/ossec/etc/decoders/\n"
                     "sudo cp contrib/wazuh/agentmirage_rules.xml    /var/ossec/etc/rules/\n"
                     "sudo systemctl restart wazuh-manager"),
        },
    ]


def kb_page(ctx: Ctx, base_url: str, cat: str = "") -> str:
    cats = [
        ("", t("All integrations", "Tüm entegrasyonlar")),
        ("firewall", t("Firewalls", "Güvenlik duvarları")),
        ("waf", t("Cloud WAFs", "Bulut WAF'ları")),
        ("lb", t("Load balancers & K8s", "Yük dengeleyici ve K8s")),
        ("siem", t("SIEM & SOAR", "SIEM ve SOAR")),
    ]
    tabs = (
        '<div class="qchips" style="border-radius:10px;border:1px solid var(--line);margin-bottom:16px">'
        + '<span class="muted" style="font-weight:600">' + t("Category:", "Kategori:") + '</span>'
        + "".join(
            f'<a class="qchip{" on" if cat == k else ""}" href="/kb{"?cat=" + k if k else ""}">{_e(lbl)}</a>'
            for k, lbl in cats)
        + f'<span class="spacer"><a class="btn small" href="/settings">{t("Configure Syslog & Webhook →", "Syslog ve Webhook Ayarları →")}</a></span>'
        + '</div>'
    )

    guides = [g for g in _guides(base_url) if not cat or g["cat"] == cat]
    cards = []
    for g in guides:
        steps_html = "".join(f"<li>{_e(s)}</li>" for s in g["steps"])
        cards.append(
            f'<article class="panel kb-card" id="{_e(g["id"])}">'
            f'<h2>{_e(g["title"])}<small><span class="kb-badge {g["badge_cls"]}">{_e(g["badge"])}</span></small></h2>'
            f'<div class="kb-body">'
            f'<div class="kb-left">'
            f'<p class="kb-sum">{_e(g["summary"])}</p>'
            f'<ol class="kb-steps">{steps_html}</ol>'
            f'<pre class="kb-code"><code>{_e(g["code"])}</code></pre>'
            f'</div>'
            f'<div class="kb-right">{g["mockup"]}</div>'
            f'</div></article>'
        )

    arch = (
        f'<div class="grid"><section class="panel c12"><h2>'
        f'{t("How AgentMirage connects to your stack", "AgentMirage altyapınıza nasıl bağlanır?")}'
        f'<small>{t("4 integration patterns · zero external dependencies", "4 entegrasyon modeli · harici bağımlılık yok")}</small>'
        f'</h2><div class="body">{_arch_svg()}</div></section></div>'
    )
    body = f'{arch}{tabs}<div class="kb-list">{"".join(cards)}</div>'
    return shell(ctx, "kb", t("Knowledge base", "Bilgi bankası"),
                 t("Step-by-step firewall, load balancer, cloud WAF, and SIEM integration playbooks",
                   "Güvenlik duvarı, yük dengeleyici, bulut WAF ve SIEM için adım adım entegrasyon rehberi"),
                 body, ranges_on=False)
