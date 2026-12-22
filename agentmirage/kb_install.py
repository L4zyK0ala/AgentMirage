"""The Knowledge Base's "Installation" chapter: which way to connect fits, one page with a drawing per way, and the road
from a first look at old logs to blocking. Drawn as plain SVG; no JavaScript."""

from __future__ import annotations

from typing import Any

from .console import _e
from .i18n import t

W, H = 150, 54            # one box
Box = tuple[float, float, str, str, str]          # column, row, title, line below, class


def _drawing(label: str, boxes: list[Box], lines: list[tuple[float, float, float, float, str, str]], cols: float = 4, rows: float = 2) -> str:
    """Boxes on a grid, joined by arrows: (from column, from row, to column, to row, text, class)."""
    gx, gy = (860 - W - 2) / (cols - 1), 116

    def at(c: float, r: float) -> tuple[float, float]:
        return 1 + c * gx, 8 + r * gy
    out = []
    for c1, r1, c2, r2, text, cls in lines:
        (x1, y1), (x2, y2) = at(c1, r1), at(c2, r2)
        if r1 == r2:
            a, b, y = (x1 + W + 4, x2 - 6, y1 + H / 2) if x2 > x1 else (x1 - 4, x2 + W + 6, y1 + H / 2)
            d = 6 if b > a else -6
            out.append(f'<path class="{cls}" d="M{a:.0f} {y:.0f}H{b:.0f}"/><path d="M{b - d:.0f} {y - 5:.0f}l{d} 5{-d} 5"/>')
            if text:
                out.append(f'<text class="s" x="{(a + b) / 2:.0f}" y="{y - 9:.0f}">{_e(text)}</text>')
        else:
            down = y2 > y1
            x = x1 + W / 2 + (-22 if down else 22)
            a, b = (y1 + H + 4, y2 - 6) if down else (y1 - 4, y2 + H + 6)
            d = 6 if down else -6
            out.append(f'<path class="{cls}" d="M{x:.0f} {a:.0f}V{b:.0f}"/><path d="M{x - 5:.0f} {b - d:.0f}l5 {d} 5 {-d}"/>')
            if text:
                out.append(f'<text class="s {"end" if down else "start"}" x="{x + (-9 if down else 9):.0f}" y="{(a + b) / 2 + 4:.0f}">{_e(text)}</text>')
    for c, r, title, sub, cls in boxes:
        x, y = at(c, r)
        out.append(f'<g class="{cls}"><rect x="{x:.0f}" y="{y:.0f}" width="{W}" height="{H}" rx="6"/>'
                   f'<text x="{x + W / 2:.0f}" y="{y + 23:.0f}">{_e(title)}</text><text class="s" x="{x + W / 2:.0f}" y="{y + 41:.0f}">{_e(sub)}</text></g>')
    return (f'<div class="scroll" style="border:0"><svg class="flow wide" viewBox="0 0 860 {16 + H + (rows - 1) * gy:.0f}" role="img" '
            f'aria-label="{_e(label)}">{"".join(out)}</svg></div>')


def ways() -> list[dict[str, Any]]:
    visitors = (t("Visitors", "Ziyaretçiler"), t("people and bots", "insanlar ve botlar"))
    site = (t("Your site", "Siteniz"), t("app or API", "uygulama ya da API"))
    lb = (t("Load balancer", "Yük dengeleyici"), "nginx, F5, HAProxy, ALB")
    return [
        {
            "id": "install-logs", "title": t("Read the logs only", "Yalnız logları incele"),
            "short": t("Nothing changes in your traffic. You learn what is already coming.",
                       "Trafiğinizde hiçbir şey değişmez. Bugün neyin geldiğini görürsünüz."),
            "fits": t("You want proof before you install anything.", "Bir şey kurmadan önce sonuç görmek istiyorsunuz."),
            "effort": t("minutes", "birkaç dakika"),
            "summary": t("AgentMirage reads access logs you already have and reports what it would have blocked. It does not touch the traffic and "
                         "needs no server: a laptop with Python is enough.",
                         "AgentMirage elinizdeki erişim loglarını okur ve neyi engelleyeceğini raporlar. Trafiğe dokunmaz, sunucu istemez; "
                         "Python kurulu bir bilgisayar yeter."),
            "drawing": lambda: _drawing(
                t("Traffic is unchanged; AgentMirage reads the load balancer's log and writes a report.",
                  "Trafik değişmez; AgentMirage yük dengeleyicinin logunu okuyup rapor yazar."),
                [(0, 0, *visitors, ""), (1, 0, *lb, ""), (2, 0, *site, ""),
                 (1, 1, t("Access log", "Erişim logu"), "nginx, JSON, CSV", ""), (2, 1, "AgentMirage", "replay", "us"),
                 (3, 1, t("Report", "Rapor"), t("who, what, how much", "kim, ne, ne kadar"), "")],
                [(0, 0, 1, 0, "", ""), (1, 0, 2, 0, "", ""), (1, 0, 1, 1, "", "opt"), (1, 1, 2, 1, "", ""), (2, 1, 3, 1, "", "")]),
            "steps": [
                t("Install the package on any computer with Python 3.11 or later.", "Paketi Python 3.11 ya da üstü olan bir bilgisayara kurun."),
                t("Copy a few days of access logs there. nginx and Apache \"combined\", JSON lines and CSV exports (Kibana Discover) are read, also as .gz.",
                  "Birkaç günlük erişim logunu oraya kopyalayın. nginx ve Apache \"combined\", JSON satırları ve CSV dışa aktarımı (Kibana Discover) okunur; .gz de olur."),
                t("Behind another proxy, add --ip-from x_forwarded_for and its network with --trusted. Otherwise every visitor has the proxy's address.",
                  "Arkada başka bir proxy varsa --ip-from x_forwarded_for ve --trusted ile onun ağını ekleyin. Yoksa bütün ziyaretçiler proxy'nin adresiyle görünür."),
                t("Read the report. With --db you can open the result in this console.", "Raporu okuyun. --db eklerseniz sonucu bu konsolda da açabilirsiniz."),
            ],
            "code": ("pip install agentmirage\n"
                     "agentmirage replay access.log*\n"
                     "agentmirage replay --ip-from x_forwarded_for --trusted 10.0.0.0/8 lb-access.log\n"
                     "agentmirage replay kibana-export.csv --db replay.sqlite3\n"
                     "agentmirage admin --db replay.sqlite3 --host 127.0.0.1"),
            "outage": t("Nothing: it is not in the path.", "Hiçbir şey; trafiğin yolunda değildir."),
            "can": ("yes", "yes", "yes", "no", "no"),
        },
        {
            "id": "install-verdict", "title": t("Your load balancer asks", "Yük dengeleyici sorsun"),
            "short": t("Traffic keeps its path. The load balancer asks before it passes a request on.",
                       "Trafik yolunu değiştirmez. Yük dengeleyici, isteği iletmeden önce sorar."),
            "fits": t("You run nginx, OpenResty, Traefik, Caddy, Envoy or a Kubernetes Ingress.",
                      "nginx, OpenResty, Traefik, Caddy, Envoy ya da Kubernetes Ingress kullanıyorsunuz."),
            "effort": t("one container, a few lines", "bir konteyner, birkaç satır ayar"),
            "summary": t("The load balancer sends AgentMirage the headers of each request and gets 200 (pass) or 403 (refuse). The request itself never goes "
                         "through AgentMirage, so certificates, routing and the site stay as they are.",
                         "Yük dengeleyici her isteğin başlıklarını AgentMirage'a gönderir, karşılığında 200 (geçsin) ya da 403 (reddet) alır. İsteğin kendisi "
                         "AgentMirage'dan geçmez; sertifika, yönlendirme ve site olduğu gibi kalır."),
            "drawing": lambda: _drawing(
                t("The load balancer asks AgentMirage about each request and passes it to the site only after a 200.",
                  "Yük dengeleyici her isteği AgentMirage'a sorar, 200 alırsa siteye iletir."),
                [(0, 0, *visitors, ""), (1.5, 0, lb[0], "nginx, Traefik, Envoy", ""), (3, 0, *site, ""), (1.5, 1, "AgentMirage", t("port 8081", "8081 portu"), "us"),
                 (3, 1, t("Console", "Konsol"), t("internal network only", "yalnız iç ağ"), "")],
                [(0, 0, 1.5, 0, "", ""), (1.5, 0, 3, 0, t("after a 200", "200 aldıysa"), ""), (1.5, 0, 1.5, 1, t("may it pass?", "geçsin mi?"), ""),
                 (1.5, 1, 1.5, 0, t("200 or 403", "200 ya da 403"), ""), (1.5, 1, 3, 1, "", "opt")]),
            "steps": [
                t("Create the files with the setup wizard: a compose file, the settings and the lines for your load balancer.",
                  "Dosyaları kurulum sihirbazıyla üretin: compose dosyası, ayarlar ve yük dengeleyicinize eklenecek satırlar."),
                t("Start the container in observe mode. Everything is recorded and nothing is refused.",
                  "Konteyneri izleme modunda başlatın. Her şey kaydedilir, hiçbir şey reddedilmez."),
                t("List the load balancer's address under trusted_proxies. A question from any other address gets 500 on purpose.",
                  "Yük dengeleyicinin adresini trusted_proxies altına yazın. Başka bir adresten gelen soruya bilerek 500 döner."),
                t("Add the lines below to one site first. They let requests pass when AgentMirage does not answer.",
                  "Aşağıdaki satırları önce tek bir siteye ekleyin. AgentMirage cevap vermezse istekler geçmeye devam eder."),
            ],
            "code": ("pip install agentmirage\n"
                     "agentmirage setup --scenario forward-auth --out agentmirage-deploy\n\n"
                     "# nginx or OpenResty, in the server {} block of the site\n"
                     "location = /_agentmirage_verdict {\n"
                     "    internal;\n"
                     "    proxy_pass http://AGENTMIRAGE_ADDRESS:8081/verdict;\n"
                     "    proxy_pass_request_body off;\n"
                     "    proxy_set_header Content-Length \"\";\n"
                     "    proxy_set_header X-Forwarded-Method $request_method;\n"
                     "    proxy_set_header X-Forwarded-Uri $request_uri;\n"
                     "    proxy_set_header X-Forwarded-Host $host;\n"
                     "    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n"
                     "    proxy_connect_timeout 1s;\n"
                     "    proxy_read_timeout 1s;\n"
                     "    proxy_intercept_errors on;                              # AgentMirage down: let it pass\n"
                     "    error_page 500 502 503 504 =204 @agentmirage_down;\n"
                     "}\n"
                     "location @agentmirage_down { internal; return 204; }\n\n"
                     "location / {\n"
                     "    auth_request /_agentmirage_verdict;\n"
                     "    # your existing proxy_pass stays here\n"
                     "}"),
            "outage": t("With the lines below, requests pass without a check after at most two seconds.",
                        "Aşağıdaki satırlarla istekler en çok iki saniye sonra denetimsiz geçer."),
            "can": ("yes", "part", "yes", "no", "yes"),
        },
        {
            "id": "install-proxy", "title": t("Between load balancer and site", "Yük dengeleyici ile site arasına"),
            "short": t("Requests pass through AgentMirage. This is the way that shows and catches the most.",
                       "İstekler AgentMirage'dan geçer. En çok şeyi gören ve yakalayan yol budur."),
            "fits": t("You want the traps and the page check too, or your load balancer cannot ask (F5, ALB, HAProxy).",
                      "Tuzakları ve sayfa ölçümünü de istiyorsunuz ya da yük dengeleyiciniz soru soramıyor (F5, ALB, HAProxy)."),
            "effort": t("one container, a new target", "bir konteyner, yeni hedef adresi"),
            "summary": t("AgentMirage stands between the load balancer and the site. It sees requests and answers, so all rules work, and it can plant the traps.",
                         "AgentMirage yük dengeleyici ile site arasında durur. İstekleri de cevapları da gördüğü için bütün kurallar çalışır ve tuzakları yerleştirebilir."),
            "drawing": lambda: _drawing(
                t("Requests go from the load balancer through AgentMirage to the site; the load balancer goes directly to the site when AgentMirage is down.",
                  "İstekler yük dengeleyiciden AgentMirage üzerinden siteye gider; AgentMirage durursa yük dengeleyici doğrudan siteye gider."),
                [(0, 0, *visitors, ""), (1, 0, *lb, ""), (2, 0, "AgentMirage", t("port 8080", "8080 portu"), "us"), (3, 0, *site, ""),
                 (2, 1, t("Console", "Konsol"), t("internal network only", "yalnız iç ağ"), ""), (3, 1, "SIEM", t("optional", "isteğe bağlı"), "")],
                [(0, 0, 1, 0, "", ""), (1, 0, 2, 0, "", ""), (2, 0, 3, 0, "", ""), (2, 0, 2, 1, "", "opt"), (2, 1, 3, 1, t("events", "olaylar"), "opt")]),
            "steps": [
                t("Create the files with the setup wizard and name the site's internal address as upstream.",
                  "Dosyaları kurulum sihirbazıyla üretin, upstream olarak sitenin iç adresini yazın."),
                t("Start the container in observe mode and open the site once directly through port 8080.",
                  "Konteyneri izleme modunda başlatın ve siteyi bir kez doğrudan 8080 portundan açın."),
                t("In the load balancer, point one site to AgentMirage and keep the site itself as the backup target. Use /healthz as the health check.",
                  "Yük dengeleyicide tek bir siteyi AgentMirage'a yönlendirin, sitenin kendisini yedek hedef olarak bırakın. Sağlık denetimi için /healthz adresini kullanın."),
                t("Check on the Events page that visitors appear with their own addresses, not the load balancer's.",
                  "Olaylar sayfasında ziyaretçilerin yük dengeleyicinin değil kendi adresleriyle göründüğünü doğrulayın."),
            ],
            "code": ("pip install agentmirage\n"
                     "agentmirage setup --scenario reverse-proxy --out agentmirage-deploy\n\n"
                     "# agentmirage.yaml\n"
                     "mode: observe\n"
                     "client_ip:\n"
                     "  header: x-forwarded-for\n"
                     "  trusted_proxies: [LOAD_BALANCER_ADDRESS/32]\n"
                     "sites:\n"
                     "  shop:\n"
                     "    hosts: [shop.example]\n"
                     "    upstream: http://APP_ADDRESS:3000\n\n"
                     "# nginx as the load balancer: AgentMirage first, the site when it is down\n"
                     "upstream shop {\n"
                     "    server AGENTMIRAGE_ADDRESS:8080 max_fails=2 fail_timeout=5s;\n"
                     "    server APP_ADDRESS:3000 backup;\n"
                     "}"),
            "outage": t("The load balancer's health check sends traffic directly to the site, if you set the site as the backup.",
                        "Siteyi yedek hedef yaptıysanız yük dengeleyici trafiği doğrudan siteye gönderir."),
            "can": ("yes", "yes", "yes", "yes", "yes"),
        },
        {
            "id": "install-tunnel", "title": "Cloudflare Tunnel",
            "short": t("The connector sends requests to AgentMirage instead of the site. No port is opened.",
                       "Bağlayıcı, istekleri site yerine AgentMirage'a gönderir. Dışarıya port açılmaz."),
            "fits": t("Your site is published with cloudflared or a similar connector.", "Siteniz cloudflared ya da benzer bir bağlayıcıyla yayında."),
            "effort": t("one container, one address", "bir konteyner, bir adres"),
            "summary": t("The same as the proxy, behind a tunnel: Cloudflare's own protection stays in front, and AgentMirage sees what it lets through.",
                         "Proxy yolunun tünelli hâli: Cloudflare'ın kendi koruması önde kalır, AgentMirage onun geçirdiklerini görür."),
            "drawing": lambda: _drawing(
                t("Visitors reach Cloudflare; the tunnel connector sends the requests to AgentMirage, which passes them to the site.",
                  "Ziyaretçiler Cloudflare'a ulaşır; tünel bağlayıcısı istekleri AgentMirage'a, o da siteye iletir."),
                [(0, 0, "Cloudflare", t("your visitors arrive here", "ziyaretçiler buraya gelir"), ""), (1, 0, "cloudflared", t("tunnel connector", "tünel bağlayıcısı"), ""),
                 (2, 0, "AgentMirage", t("port 8080", "8080 portu"), "us"), (3, 0, *site, "")],
                [(0, 0, 1, 0, t("tunnel", "tünel"), ""), (1, 0, 2, 0, "", ""), (2, 0, 3, 0, "", "")], rows=1),
            "steps": [
                t("Create the files with the setup wizard; it asks for the connector's Docker network.",
                  "Dosyaları kurulum sihirbazıyla üretin; bağlayıcının Docker ağını sorar."),
                t("Start the container in observe mode on that network.", "Konteyneri o ağda, izleme modunda başlatın."),
                t("In the tunnel's public hostname, change the service from the site's address to http://agentmirage:8080.",
                  "Tünelin public hostname ayarında service adresini sitenin adresinden http://agentmirage:8080 olarak değiştirin."),
                t("To go back, enter the old address again.", "Geri dönmek için eski adresi yeniden yazın."),
            ],
            "code": ("pip install agentmirage\n"
                     "agentmirage setup --scenario tunnel --out agentmirage-deploy\n\n"
                     "# agentmirage.yaml\n"
                     "client_ip:\n"
                     "  header: cf-connecting-ip\n"
                     "  trusted_proxies: [CONNECTOR_ADDRESS/32]\n\n"
                     "# cloudflared config.yml, if the tunnel is not managed in the dashboard\n"
                     "ingress:\n"
                     "  - hostname: shop.example\n"
                     "    service: http://agentmirage:8080\n"
                     "  - service: http_status:404"),
            "outage": t("The site is unreachable until the container is back, or until you enter the old address again.",
                        "Konteyner dönene ya da siz eski adresi yazana kadar siteye ulaşılamaz."),
            "can": ("yes", "yes", "yes", "yes", "yes"),
        },
    ]


def nav() -> list[tuple[str, str]]:
    return [("install", t("Which way fits you?", "Hangi yol size uygun?")), *((w["id"], w["title"]) for w in ways()),
            ("install-rollout", t("From test to blocking", "Denemeden engellemeye"))]


def _choose(link) -> str:
    cards = "".join(
        f'<a class="way" href="{_e(link(w["id"]))}"><h4>{_e(w["title"])}</h4>{w["drawing"]()}<p>{_e(w["short"])}</p>'
        f'<dl><dt>{t("Choose it if", "Ne zaman?")}</dt><dd>{_e(w["fits"])}</dd><dt>{t("Work", "İş")}</dt><dd>{_e(w["effort"])}</dd></dl></a>' for w in ways())
    words = {"yes": f'<span class="ok">{t("yes", "var")}</span>', "part": t("partly", "kısmen"), "no": f'<span class="muted">{t("no", "yok")}</span>'}
    heads = [t("Known tools and attacks", "Bilinen araç ve saldırılar"), t("Behaviour", "Davranış"),
             t("Collectors at one pace", "Aynı tempodaki toplayıcı"), t("Traps, page check", "Tuzak, sayfa ölçümü"), t("Blocking", "Engelleme")]
    table = ("<div class='scroll' style='border:0'><table><thead><tr><th></th>" + "".join(f"<th>{_e(h)}</th>" for h in heads) + "</tr></thead><tbody>"
             + "".join(f"<tr><td>{_e(w['title'])}</td>" + "".join(f"<td>{words[c]}</td>" for c in w["can"]) + "</tr>" for w in ways()) + "</tbody></table></div>")
    needs = "".join(f"<tr><td>{_e(a)}</td><td>{_e(b)}</td></tr>" for a, b in (
        (t("Server", "Sunucu"), t("one container, or Python 3.11+; SQLite, no other database", "bir konteyner ya da Python 3.11+; SQLite, başka veritabanı istemez")),
        (t("Ports", "Portlar"), t("8080 proxy, 8081 questions of the load balancer, 8140 console (never on the internet)",
                                  "8080 proxy, 8081 yük dengeleyicinin soruları, 8140 konsol (internete açılmaz)")),
        (t("Stored", "Saklanan"), t("address, User-Agent and path of requests that scored; no query string, no body; 30 days (retention_days)",
                                    "puan alan isteklerin adresi, User-Agent'ı ve yolu; sorgu dizgesi ve gövde saklanmaz; 30 gün (retention_days)")),
        (t("Sent out", "Dışarı giden"), t("nothing, unless you switch on notifications, syslog, the webhook or community reports; bot address and marker lists are downloaded",
                                          "siz bildirimleri, syslog'u, webhook'u ya da topluluk raporunu açmadıkça hiçbir şey; bot adresi ve imza listeleri indirilir"))))
    return (f'<h2>{t("Which way fits you?", "Hangi yol size uygun?")}</h2>'
            f'<p class="lead">{_e(t("There are four ways to install AgentMirage. All start in observe mode, in which nothing is refused, and all can be undone with one change.", "AgentMirage dört yolla kurulabilir. Hepsi hiçbir şeyin reddedilmediği izleme modunda başlar ve tek değişiklikle geri alınır."))}</p>'
            f'<div class="ways">{cards}</div>'
            f'<h3>{t("What each way can do", "Hangi yol neyi yapabilir?")}</h3>{table}'
            f'<h3>{t("What it needs", "Ne gerekir?")}</h3><div class="scroll" style="border:0"><table><tbody>{needs}</tbody></table></div>')


def _rollout() -> str:
    stages = [
        (t("Look at old logs", "Eski loglara bakın"), t("one day", "bir gün"),
         t("Run agentmirage replay over a week of logs.", "Bir haftalık logu agentmirage replay ile inceleyin."),
         t("You know what comes and which site to start with.", "Neyin geldiğini ve hangi siteyle başlayacağınızı biliyorsunuz.")),
        (t("Observe one site", "Tek siteyi izleyin"), t("one to two weeks", "bir iki hafta"),
         t("Connect one site in observe mode. Add your office, monitoring and partner addresses to the allow list.",
           "Tek bir siteyi izleme modunda bağlayın. Ofis, izleme sistemi ve iş ortağı adreslerini izin listesine ekleyin."),
         t("No customer or partner among the clients at the block level.", "Engel düzeyindeki istemciler arasında müşteri ya da iş ortağı yok.")),
        (t("Block on that site", "O sitede engelleyin"), t("one to two weeks", "bir iki hafta"),
         t("Switch to block mode. Set contact, so a wrongly blocked visitor can send you the reference code.",
           "Engelleme moduna geçin. contact ayarını yazın; yanlış engellenen ziyaretçi size başvuru kodunu iletebilsin."),
         t("Blocked visitors shows no real mistakes.", "Engellenen ziyaretçiler sayfasında gerçek bir yanlış görünmüyor.")),
        (t("Widen", "Genişletin"), t("site by site", "site site"),
         t("Add the other sites, send the blocklist to your firewall and the events to your SIEM. Switch the campaign defence on last.",
           "Diğer siteleri ekleyin, engel listesini güvenlik duvarınıza, olayları SIEM'inize gönderin. Kampanya savunmasını en son açın."),
         t("You check the console weekly.", "Konsola haftada bir bakmanız yeterli.")),
    ]
    items = "".join(f'<li><div class="when">{_e(when)}</div><h4>{_e(name)}</h4><p>{_e(do)}</p><p class="gate"><b>{t("Go on when", "Devam ölçütü")}:</b> {_e(done)}</p></li>'
                    for name, when, do, done in stages)
    back = "".join(f"<tr><td>{_e(a)}</td><td>{_e(b)}</td></tr>" for a, b in (
        (t("A visitor is blocked by mistake", "Bir ziyaretçi yanlış engellendi"), t("Blocked visitors: find the code, let the address through", "Engellenen ziyaretçiler: kodu bulun, adrese izin verin")),
        (t("One rule fits badly", "Bir kural sitenize uymuyor"), t("Rules: turn it off for that site", "Kurallar: o site için kapatın")),
        (t("Stop refusing at once", "Engellemeyi hemen durdurun"), t("the mode button at the top: observe; it applies within 15 seconds", "üstteki mod düğmesi: izleme; 15 saniye içinde uygulanır")),
        (t("Take it out", "Tamamen çıkarın"), t("remove the lines in the load balancer or enter the old target address", "yük dengeleyicideki satırları silin ya da eski hedef adresini yazın"))))
    return (f'<h2>{t("From test to blocking", "Denemeden engellemeye")}</h2>'
            f'<p class="lead">{_e(t("Go one step further only when the last one is clean. The times are a suggestion for a company with a few sites.", "Bir adım temiz bitmeden sonrakine geçmeyin. Süreler, birkaç sitesi olan bir kurum için öneridir."))}</p>'
            f'<ol class="road">{items}</ol><h3>{t("The ways back", "Geri dönüş yolları")}</h3>'
            f'<div class="scroll" style="border:0"><table><tbody>{back}</tbody></table></div>')


def page(page_id: str, link) -> str | None:
    """The article for one page of the chapter, or None when ``page_id`` is not one."""
    order = nav()
    ids = [i for i, _ in order]
    if page_id not in ids:
        return None
    at = ids.index(page_id)
    if page_id == "install":
        doc = _choose(link)
    elif page_id == "install-rollout":
        doc = _rollout()
    else:
        w = next(w for w in ways() if w["id"] == page_id)
        doc = (f'<h2>{_e(w["title"])}</h2><p class="lead">{_e(w["summary"])}</p>{w["drawing"]()}'
               f'<h3>{t("Steps", "Adımlar")}</h3><ol class="steps-l">{"".join(f"<li><span>{_e(s)}</span></li>" for s in w["steps"])}</ol>'
               f'<h3>{t("If AgentMirage stops", "AgentMirage durursa")}</h3><p>{_e(w["outage"])}</p>'
               f'<h3>{t("Commands and settings", "Komutlar ve ayarlar")}</h3><pre>{_e(w["code"])}</pre>'
               f'<p class="small muted" style="margin-top:8px">{t("Replace the names in capitals with your own addresses.", "Büyük harfli adların yerine kendi adreslerinizi yazın.")}</p>')
    before = f'<a href="{_e(link(ids[at - 1]))}">{_e(order[at - 1][1])}</a>' if at else ""
    after = f'<a href="{_e(link(ids[at + 1]))}">{_e(order[at + 1][1])}</a>' if at + 1 < len(ids) else ""
    return f'<p class="crumb">{t("Installation", "Kurulum")}</p>{doc}<div class="pn"><span>{before}</span><span>{after}</span></div>'
