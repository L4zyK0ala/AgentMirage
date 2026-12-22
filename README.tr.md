# AgentMirage

**Web servislerinize gelen yapay zekâ destekli saldırı araçlarını tespit eder; ayarlandıktan sonra engeller.**

[English](README.md)

2026'da **ARTEX, Cairn, PentAGI, HexStrike AI ve CyberStrikeAI** gibi açık kaynak ajan
çerçeveleri araştırma ortamından çıkıp gerçek saldırılarda görülmeye başladı. Tarama araçlarını
zincirliyor, kendi istismar kodlarını yazıyor ve makine hızında ilerliyorlar. AgentMirage hem bir
farkındalık projesi hem de pratik bir sensör: bu araçların kapınızı çalıp çalmadığını gösterir
ve onları durdurmanın bir yolunu verir.

> Durum: 0.6.1, aktif geliştirme. Birkaç küçük sitenin önünde canlıda çalışıyor. Kural kataloğu
> sık değişecek.

> **Nasıl yapıldı.** Kodun, kuralların ve belgelerin çoğunu, projenin sahibinin yönlendirmesiyle
> bir yapay zekâ kodlama asistanı (Anthropic'in Claude'u) yazdı. Neyin yapılacağına proje sahibi
> karar verdi; sistemi canlıda o çalıştırıyor ve sonuçları o kontrol ediyor. Her kural kamuya açık
> bir kaynak gösterir ve iki motorda da ortak test vektörlerini geçmek zorundadır. Yine de kataloğu
> bir başlangıç noktası sayın: engellemeden önce kendi loglarınızda (`replay`) ve izleme modunda
> deneyin.

![AgentMirage konsolu: bir haftalık trafik, ülkelere göre engellenen istemciler, olay zaman çizelgesi ve tetiklenen kurallar](docs/img/overview.png)

<details>
<summary>Diğer ekran görüntüleri: olay arama, istemciler ve parmak izi kümeleri, oyun tuzağı, ayarlar ve SIEM, bilgi bankası, tek istemci</summary>

**Olaylar ve log arama.** Yol, User-Agent, IP, kural ve site üzerinde tam metin arama, hızlı filtreler, metot/durum filtreleri ve tek tıkla CSV/JSONL dışa aktarımı.

![Arama çubuğu, hızlı filtreler, CSV/JSONL dışa aktarımı ve engellenen istekleri gösteren olay kayıtları](docs/img/events.png)

**İstemciler, `/24` saldırıları ve ortak parmak izleri.** IP değiştirip aynı HTTP başlık parmak izini kullanan botnet'ler ve koordineli alt ağ saldırıları, riskli istemcilerin üstünde gruplanır.

![Koordineli alt ağ saldırılarını, ortak parmak izlerini ve en riskli istemcileri gösteren İstemciler sayfası](docs/img/clients.png)

**Veri toplama kampanyaları.** Yüzlerce adresin arkasındaki tek toplayıcı tek satırda; yanında sayfayı tarayıcı gibi yükleyen istemci sayısı.

![İki veri toplama kampanyasını, site başına sayfa ölçümünü ve kampanya savunması anahtarını gösteren Kampanyalar sayfası](docs/img/campaigns.png)

**Oyun tuzağı.** Engellenen araçlar, hedefine ulaşılamayan sahte bir operatör girişine yönlendirilir. Konsol
şu an kimin oynadığını, ne kadar süredir oynadığını ve hamleleri bir betiğin mi yoksa bir modelin mi
seçtiğini gösterir.

![Oyun tuzağı sayfası: canlı oynayan bir ajan ve hafta boyunca dört oyuncu](docs/img/game.png)

**Yönetici raporu.** Bir dönemin sade anlatımı, grafikleri ve önceki döneme göre değişimi; IP adresi içermez. Yazdırılır, tek HTML dosyası olarak indirilir ya da her hafta veya ay gönderilir.

![Yedi günlük yönetici raporu: yazılı özet, özet sayılar, gün gün grafik ve saldırı türleri](docs/img/report.png)

**Bildirimler.** Saldırılar, veri toplayıcılar ve karar bekleyen bulgular; e-posta, Microsoft Teams, Slack, webhook ya da Telegram ile.

![Dört kanalı, posta sunucusunu, zamanlanmış raporu ve son gönderimleri gösteren Bildirimler sayfası](docs/img/notifications.png)

**Kullanıcılar ve erişim günlüğü.** Yerel, LDAP ve TACACS+ girişi, sekme bazında yetki grupları ve konsolda kimin ne yaptığının kaydı.

![Yetki grupları: konsolun her sekmesi için gizli, görür ya da yönetir seçimi](docs/img/users.png)

![Girişleri, değişiklikleri ve reddedilen denemeleri gösteren erişim günlüğü, süzgeçler ve SIEM ayarı](docs/img/access-log.png)

**Ayarlar ve SIEM.** Mod, sonsuz API tuzağı, MirageNet topluluk akışı, Prometheus `/metrics`, Syslog/SIEM (CEF/RFC 5424/JSON) ve HMAC imzalı engel bildirimi webhook'u.

![Syslog dışa aktarımı, engel bildirimi webhook'u, API tuzağı ve MirageNet ayarlarını gösteren Ayarlar ve SIEM sayfası](docs/img/settings.png)

**Bilgi bankası (`/kb`).** Üç kategori. *Kurulum*: size uygun yol ve denemeden engellemeye geçiş. *Kullanım*: konsolun her sayfası, bölüm bölüm. *Entegrasyon*: FortiGate, Palo Alto, pfSense/OPNsense, Cloudflare, AWS WAF, HAProxy, nginx/K8s/Envoy, `nftables` ve Wazuh için ayrı ayrı rehberler: adımlar, girilecek değerler ve konsolunuzun adresiyle hazır komutlar.

![Kurulum bölümü: AgentMirage'ı kurmanın dört yolu, her birinin çizimi ve neyi yapabildiği](docs/img/install.png)

![Bilgi bankası: AgentMirage'ın WAF'ın yanındaki yeri; kurulum, entegrasyon ve kullanım rehberleri](docs/img/kb.png)

**Tek istemci.** Bir HexStrike ajanı: ilk isteğinde reddedildi, sonra oyun tuzağına düştü.

![Tek istemci: önce engellenen, sonra oyun tuzağında oynayan bir yapay zekâ saldırı çerçevesi](docs/img/client.png)

Ekran görüntüleri, gerçek sensörün puanladığı sentetik trafikten oluşan bir demo veritabanından alındı
(`tools/demo.py`); adresler belgeler için ayrılmış aralıklardan. Arayüz İngilizce; konsol Türkçe de
çalışır (`AGENTMIRAGE_LANG=tr`).
</details>

## Ne yapar

Her istek üç katmandan puan alır. Puanlar istemci IP'si başına toplanır ve 6 saatte yarıya
iner. 25 puanda istemci *izlenir*, 60'ta *şüpheli*, 100'de *engel* düzeyindedir. Engelleme
modunda engel 24 saat sürer.

| Katman | Örnekler |
|---|---|
| **İmzalar** | çerçevelerin User-Agent'ları ve yük işaretleri (HexStrike, CyberStrikeAI, ARTEX sürümleri), kullandıkları tarama araçları (sqlmap, nmap NSE, ffuf, nuclei...), SQLi / XSS / SSTI / SSRF / dışarı geri arama yükleri, `.env` ve `.git` denemeleri ve isteğe bağlı **LLM / MCP uç koruması** (`ai_endpoints`: bilinen İngilizce prompt injection kalıpları, kabuk veya dizin aşma yükü taşıyan MCP araç çağrıları, OWASP LLM10 token DoS; sezgisel bir ilk katman, uygulamadaki araç yetkilendirmesinin yerini tutmaz; okunamayan gövdeler `llm.uninspected_body` ile işaretlenir) |
| **Davranış** | bir IP'den bir dakikada 3+ istemci türü, "istek patlaması, düşünme molası" ritmi, art arda 404, API tanımını çekip ardından yol taraması, 200 alana kadar yeniden deneme, tek oturumda birden çok saldırı türü, **HTTP başlık parmak izi** (dönen proxy botnet'leri için) ve **çapraz-IP kampanya korelasyonu** (`/24` alt ağ kümeleri ve honeytoken zincirleri) |
| **Aldatma** | yalnızca HTML yorumuna gizlenmiş bir yol, yalnızca `robots.txt`'te geçen bir yol, tüm sitelerde tanınan sahte anahtarlı `/.env`, isteğe bağlı **sonsuz sahte OpenAPI / API tuzağı** (`/api-docs/<hmac>/`) ve isteğe bağlı **oyun tuzağı**: kimsenin ulaşamayacağı bir skor isteyen sahte operatör girişi |

Neden yalnızca isimleri engellemiyoruz? Çünkü isimler sadece varsayılan kurulumları
yakalar. PentAGI'nin User-Agent'ı hedefe hiç ulaşmaz, Cairn'in hiç işareti yoktur (Kali
içinde Claude Code / Codex sürer), ARTEX çatallanıp yeniden adlandırılır. Gerisini davranış ve
aldatma katmanları yakalar.

**Yapamadıkları:** IP değiştiren, insan gibi yavaş ilerleyen ve tuzaklardan kaçınan dikkatli
bir operatör IP bazlı görünümü atlatabilir. AgentMirage otomatik saldırının maliyetini artırır;
tam bir WAF değildir. WAF'ınızı, yamalarınızı ve kimlik doğrulamanızı koruyun.

## Bir dakikada başlayın: mevcut loglarınıza bakın

Hiçbir şeyin önüne kurulum yapılmaz. Aynı motor erişim loglarınızın üzerinden geçer:

```bash
pipx install agentmirage                                    # ya da: pip install agentmirage
agentmirage replay /var/log/nginx/access.log*                # combined ya da JSON satırları, .gz olur
agentmirage replay --ip-from x_forwarded_for --trusted 10.0.0.0/8 lb-access.log   # yük dengeleyici arkasında
agentmirage replay kibana-export.csv                         # Kibana Discover'ın CSV dışa aktarımı
```

İzlenecek, şüpheli sayılacak ya da engellenecek istemcileri, görülen YZ çerçevesi
işaretlerini ve tetiklenen kuralları görürsünüz. `--db replay.sqlite3` eklerseniz sonuçları
`agentmirage admin --db replay.sqlite3 --host 127.0.0.1` ile konsolda açabilirsiniz.

## Önce konsolu görün

Site ya da Docker gerekmez: gerçek sensörün puanladığı bir haftalık sentetik trafik üretin ve konsolu onunla
açın.

```bash
git clone https://github.com/L4zyK0ala/AgentMirage && cd AgentMirage
pip install -r requirements.txt
python tools/demo.py build && python tools/demo.py serve      # sonra http://127.0.0.1:8140 adresini açın
```

## Kurulum sihirbazı

```bash
agentmirage setup            # sistem diliniz Türkçeyse Türkçe sorar; --lang tr|en ile seçebilirsiniz
```

| Senaryo | Kimin için | Ne üretir |
|---|---|---|
| `tunnel` | Cloudflare Tunnel ya da başka bir bağlantı konteynerinin arkasındaki uygulamalar | tünelin ağına katılan Docker Compose, sensör ayarı, sırlar, adımlar |
| `reverse-proxy` | önünde kendi nginx / Caddy / HAProxy / yük dengeleyiciniz olanlar | yerel portta Docker Compose, nginx parçası, güvenilir proxy zinciri |
| `forward-auth` | trafiği nginx, Traefik ya da Caddy taşır, AgentMirage'a yalnızca sorar | karar portlu Docker Compose, `auth_request` / ForwardAuth / `forward_auth` parçası |
| `workers` | zaten Cloudflare'de olan, kendi sunucusu olmayan siteler | merkez Worker ve site başına bir ağ geçidi için Wrangler ayarları |
| `replay` | denemek, denetim, büyük altyapılar | loglarınızı inceleyen bir betik, isteğe bağlı konsol veritabanı |
| `waf-export` | zaten ModSecurity/Coraza, nginx/OpenResty, FortiWeb, F5... kullananlar | ModSecurity kuralları, nginx `map`, özel WAF imzaları için regex listesi |

Dosyalar `deploy/` klasörüne yazılır (git dışı); `--force` olmadan hiçbir şeyin üzerine
yazılmaz. `--answers dosya.yaml` kayıtlı cevaplarla soru sormadan üretir (`--save-answers`
kaydeder).

## Mevcut altyapınıza bağlamak

Uygulamanızın önüne bir durak daha eklemek istemiyor musunuz? **Karar modunda** nginx
(`auth_request`), Traefik (ForwardAuth) ya da Caddy (`forward_auth`) her isteği AgentMirage'a sorar
ve 200 ya da 403 alır; trafiği yine sizin proxy'niz taşır. Caddy için:

```caddyfile
shop.example {
    forward_auth 127.0.0.1:8081 {
        uri /verdict
    }
    reverse_proxy app:3000
}
```

Tuzak yoktur ve yanıt kodlarını göremez, bu yüzden ters proxy'den daha azını yakalar. Artıları ve
eksileri, nginx ve Traefik örnekleri, Workers ve WAF dışa aktarımı
[docs/INTEGRATION.md](docs/INTEGRATION.md) dosyasında (İngilizce).

## Büyük altyapılar

Bir internet servis sağlayıcısı, barındırma şirketi ya da çok sunuculu bir yapı için önerilen sıra:

1. Yük dengeleyicilerin bir haftalık logu üzerinde **`agentmirage replay`**. Risk yok; ortada önlem
   alınacak bir şey olup olmadığını gösterir.
2. **`agentmirage export`**: güven düzeyi yüksek imzaları zaten kullandığınız WAF'a, önce yalnızca kayıt
   modunda (`--action pass`) ekleyin.
3. Mevcut proxy zincirinin arkasında izleme modunda **sensör** (`reverse-proxy` senaryosu,
   `client_ip.header: x-forwarded-for`, yük dengeleyicileriniz `trusted_proxies` olarak).

Çok sunuculu yapılarda `AGENTMIRAGE_REDIS_URL` (ör. `redis://:sifre@redis:6379/0`) tanımlayarak
yerleşik (harici paket gerektirmeyen) RESP2 istemcisiyle tüm proxy düğümleri arasında IP puanlarını
ve engel pencerelerini gerçek zamanlı paylaşabilirsiniz. Yazmalar arka planda yapılır; Redis
erişilemezse düğüm yerel bellekle çalışır ve 30 sn sonra yeniden dener, istekler yavaşlamaz.

### Boyutlandırma

Bir sensör süreci bir işlemci çekirdeği kullanır. Aşağıdaki değerler [`tools/bench.py`](tools/bench.py) ile, 2017 model bir masaüstü
işlemcinin (Intel i5-7600T) tek çekirdeğinde ölçüldü: 12 KB'lık sayfalar, 50.000 ziyaretçi adresi, %1 tarayıcı araç.

| Mod | Süreç başına en yüksek | İstek başına işlemci süresi | 700 istek/sn'de eklenen bekleme (ortanca / %99) | Planlama değeri |
|---|---|---|---|---|
| Karar modu (proxy'niz sorar) | 1.700 istek/sn | 0,6 ms | 1,7 / 4,9 ms | 1.000 istek/sn |
| Ters proxy (trafiği taşır) | 980 istek/sn | 1,0 ms | 2,2 / 6,3 ms, arkadaki sunucu dahil | 600 istek/sn |

Bir site için karşılığı, en yoğun an ortalamanın 2,5 katı kabul edilerek:

| Ortalama yük | Günlük istek | Sensör, karar modu | Sensör, ters proxy | Karar modu için sunucu | 30 günlük disk |
|---|---|---|---|---|---|
| 20 istek/sn | 1,7 milyon | 1 | 1 | 1 vCPU, 1 GB RAM | 5 GB |
| 100 istek/sn | 8,6 milyon | 1 | 1 | 2 vCPU, 2 GB RAM | 10 GB |
| 300 istek/sn | 26 milyon | 1 | 2 | 2 vCPU, 2 GB RAM | 20 GB |
| 1.000 istek/sn | 86 milyon | 3 | 5 | 4 vCPU, 4 GB RAM | 50 GB |

Konsol da bu sunucuda çalışır. Her sensöre 1 GB'a kadar bellek ayırın: 50.000 ziyaretçiye kadar son istekler, günün sayaçları ve
kampanya denetimi için son bir saat bellekte tutulur. Diske yalnızca bir kurala uyan istekler yazılır, her biri yaklaşık 1 KB; disk
sütunu tüm isteklerin %1'ini varsayar.

* **Megabit değil, istek sayın.** Belirleyici olan istek hızıdır; karar modunda sayfalar sensörden hiç geçmez.
* **Durağan dosyaları dışarıda bırakın.** Karar modunda görsel, betik ve stil dosyaları için soru sormayın (nginx'te ilgili `location`
  içinde `auth_request off;`). Birçok sitede yük yarıya iner.
* **Birden çok sensör:** Her ziyaretçiyi hep aynı sensöre gönderin (nginx: istemci adresi üzerinden `hash` ve `consistent`) ya da
  puanları `AGENTMIRAGE_REDIS_URL` ile paylaştırın. Her sensörün kendi veritabanı vardır, bir konsol tek veritabanını gösterir; hepsini
  SIEM'inizde birleştirin.
* **Yoğun istek saldırılarına karşı kalkan değildir.** On dakikada binlerce istek gönderen bir adres, istek başına birkaç kat işlemci
  süresi harcatır (böyle dört adresle yapılan denemede 3 ms). Yük dengeleyicinizin ya da WAF'ınızın hız sınırı önde kalsın.
* Kampanya denetimi 30 saniyede bir sensörü kısa süre bekletir: sensör başına 300 istek/sn'de yaklaşık 0,3 sn, 800 istek/sn'de 0,8 sn.
* **Loglar:** `agentmirage replay` saniyede yaklaşık 4.000 satır okur; bir milyon satır dört dakika kadar sürer.

Donanım değişir, kendinizinkini ölçün: `python tools/bench.py`. Kendi yükünüzdeki cevap süreleri için: `python tools/bench.py --rate 300`.

## Ortak adresler

Başkalarının Cloudflare Workers'ından gelen isteklerin hepsi tek bir adresten görünür. AgentMirage bu
adreste puan biriktirmez ve adresi toptan engellemez; engelleme modunda kötü istekleri tek tek reddeder
(`agentmirage/rules/catalog.yaml` içinde `shared_addresses`).

## Botlar

Bir site, User-Agent'ında bot ya da program olduğunu yazan her istemciyi reddedebilir (ayarda sitenin altında
`bots: block`): "…bot/2.1", "python-requests", "curl/8", boş User-Agent. Arama botları
yalnızca kendi şirketlerinin adreslerinden geçer. Google, Bing, Apple ve DuckDuckGo
adreslerini yayımlıyor, Yandex ters DNS ile doğrulanıyor. Bu listeyi yönetim konteyneri
tutar (veritabanının yanında `crawlers.json`), proxy'nin internete çıkması gerekmez. Bağlantı
önizlemeleri (Telegram, WhatsApp, Slack, …) yalnızca User-Agent ile geçer. Doğrulanmış bir
bot hiçbir sitede puanlanmaz. User-Agent'ını başka bir adresten kullanan ise sıradan bir
bot sayılır. Liste: `agentmirage/rules/bots.yaml`. Reddedilen botun adresi
yalnızca o sitede 24 saat kapanır. `.env`, `.git` ya da yönetim paneli isteği de User-Agent ne olursa
olsun orada ilk istekte reddedilir. Site gerçekten WordPress ya da benzeri bir panel çalıştırıyorsa o
sitede `probe.admin_panels` kuralını kapatın.

**Yapay zekâ şirketlerinin botları**, sayfayı ne için topladıklarına göre ayrılır (şirketlerin kendi beyanıyla):
model eğitimi, YZ araması ya da bir kullanıcının istediği sayfa. Her site her amacı ayrı ayrı geçirebilir ya da
engelleyebilir; Botlar sayfasından ya da yapılandırmadan. Seçim yapılmazsa bot politikasına uyarlar (OpenAI'ın
botları OpenAI'ın adreslerinden geçer).

```yaml
sites:
  example.org:
    bots: block
    ai_bots: {training: refuse, search: pass, user: pass}
```

Bu şirketlerin çoğu botlarının adreslerini yayımlar; adı başka bir adresten kullanan reddedilir. Meta ve Keenable
yayımlamaz, botları yalnız adıyla geçirilebilir ve davranışları puanlanmaya devam eder. Engellenen YZ botu
`robots.txt` dosyasını yine okuyabilir.

Bir API'nin gerçek istemcileri de programdır, orada `bots: hostile` kullanın. curl, Python ve boş
User-Agent geçer; saldırı araçları (sqlmap, Nuclei, ffuf, ...), doğrulanmış bir botu taklit edenler ve `.env`,
`.git` ya da yönetim paneli isteyenler ilk istekte reddedilir. Sorgudaki SQL ya da XSS yalnızca puan
alır, çünkü bir itibar API'sine zararlı adresleri dürüst istemciler de sorar. Sıradan bir istemci gibi
görünen bot tanınmaz. Bu yüzden Botlar sayfası, adres saklamadan, bütün istekleri istemci türüne göre
sayar; birinin veriyi kopyalayıp kopyalamadığı oradan görülür.

Tek bir istemciyi denemek için: `agentmirage crawlers --check "<User-Agent>" <IP>`.

## Yanlış engellemeler ve veri toplama kampanyaları

**Engellenen ziyaretçi bir başvuru kodu görür.** Sitenin altına `contact:` yazarsanız kodun yanında e-posta adresiniz ya
da bir sayfa da görünür. Kodu konsolun Engellenen ziyaretçiler sayfasına yazın; neyin neden reddedildiğini görür, adrese
tek tıkla izin verirsiniz.

**Sayfa ölçümü**, gerçek tarayıcıyı onu taklit eden programdan ayırır. Her HTML sayfası bir `Link` başlığında küçük bir
görselin adını verir; tarayıcı onu indirir, betik genellikle indirmez. Konsol kaç istemcinin indirdiğini gösterir ve
engellendiği hâlde indirenleri olası yanlış diye listeler. Content-Security-Policy sitenin kendi görsellerine izin
vermelidir (`img-src 'self'`). Bir betiğin yönettiği gerçek tarayıcı bu ölçümü geçer. Kapatmak için: `page_check: false`.

**Veri toplama kampanyası**, yüzlerce adresin arkasındaki tek toplayıcıdır; her adres bir iki sayfa ister. Adresleri
engellemek pek işe yaramaz, çünkü çoğu bir daha gelmez. Kampanyalar sayfası bunu tek satırda gösterir. Kampanya savunması
açılırsa (varsayılanı kapalı) engelleme modu bu istekleri davranışlarından tanıyıp reddeder; bir sayfayı tarayıcı gibi
yüklemiş ziyaretçi bu yüzden hiç reddedilmez. Önce birkaç gün "yalnız işaretle"de bırakıp olası yanlışlara bakın.

**Aynı tempoda sorgulayan toplayıcı**, sitenizin tek bir adresini (genellikle bir API) yüzlerce ev bağlantısı üzerinden
ve gerçek bir tarayıcıyla sorgular. Başlıklar ve IP'ler bir şey ele vermez, ama her adres hep aynı saniye aralığıyla
yeniden sorar. AgentMirage bunu oranın diğer ziyaretçileriyle karşılaştırır (`client.same_pace` kuralı) ve kampanya savunması
açıksa böyle bir adresi ikinci sorgusundan itibaren reddeder. Aynı tempoyu birden çok tarayıcı tutuyorsa bu, sitenizin kendini
yenileyen bir sayfası da olabilir; o bulgu sizin onayınızı bekler. Kural edge sürümünde (Cloudflare Workers) yok ve
birden çok proxy gördüklerini birbiriyle paylaşmaz. `agentmirage replay` bunları eski loglarda da bulur.

## Konsol

`agentmirage admin` konsolu sunar. Konsolda şunlar var:
- puan alan istemcilerin nereden geldiğini noktalı dünya haritasında gösteren bir genel bakış (her nokta bir istemci),
- tam metin arama, hızlı filtreler ve **CSV / JSONL dışa aktarımı** sunan olay kayıtları,
- her istemci için ayrı bir sayfa,
- kurallar, botlar, öneriler, oyun tuzağı, kurulum, entegrasyon ve kullanım rehberli **Bilgi bankası (`/kb`)** ve ayarlar.

Konsoldan, yeniden başlatma gerekmeden şunlar değiştirilebilir:
- engelleme ya da izleme modu,
- izin listesi,
- bir adresi elle engellemek ya da puanını sıfırlamak,
- kuralları site başına kapatmak,
- site başına bot politikası ve hangi doğrulanmış botların geçeceği,
- **gerçek zamanlı Syslog / SIEM dışa aktarımı**.

Değişiklikler veritabanının yanındaki `settings.json` dosyasına yazılır ve proxy bunları 15 saniye içinde uygular. Her değişiklik, zamanı ve geldiği adresle birlikte geçmişte tutulur. Yapılandırma dosyası başlangıç noktası olarak kalır.

Konsolu yalnızca özel bir adrese (ev ağı ya da VPN) bağlayın; bu adrese başkaları da ulaşabiliyorsa girişi açın ([Kullanıcılar ve erişim günlüğü](#kullanıcılar-ve-erişim-günlüğü)). Konsol değişikliği yalnızca kendi sayfasından kabul eder: aynı Origin başlığı ve süreç başına bir form anahtarı gerekir. Host olarak da yalnızca bir IP adresine ya da `localhost`'a cevap verir; alan adıyla ulaşıyorsanız `AGENTMIRAGE_CONSOLE_HOSTS` değişkenine yazın. Saat dilimi varsayılan olarak `UTC+3`'tür ve `AGENTMIRAGE_TZ` (ör. `UTC`, `Europe/Istanbul`) ile değiştirilebilir.

Konsolda JavaScript yok, CSP katı ve kaydedilen her değer kaçışlanıyor.

### Kullanıcılar ve erişim günlüğü

Konsol ilk kurulumda giriş sormaz. **Kullanıcı yönetimi** sayfasında ilk yöneticiyi oluşturduğunuz andan itibaren kullanıcı adı ve parola ister.

* **Giriş yöntemleri:** yerel hesaplar, **LDAP** (Active Directory, OpenLDAP, FreeIPA; sertifikası doğrulanan LDAPS ya da STARTTLS, şifresiz bağlantı yok) ve **TACACS+**. Yerel hesaplar her zaman çalışır; dizin sunucusunun yanıt vermediği gün için bir tane bulundurun.
* **Yetki grupları** her sekmeyi *gizli*, *görür* ya da *yönetir* olarak ayarlar. Gizli sekme menüde görünmez, adresi yazılsa da açılmaz; yalnız gören kişiye çalışan düğme çıkmaz. LDAP grupları ve `priv-lvl=15` gibi TACACS+ öznitelikleri yetki gruplarına eşlenir; hiçbirine uymayan giremez. *Girişi dene* bölümü dizinin ne yanıt verdiğini gösterir.
* **Erişim günlüğü:** girişler, açılan sayfalar, indirmeler, değişiklikler ve reddedilen denemeler; kullanıcı ve adresiyle, 90 günden iki yıla kadar. Süzebilir, CSV ya da JSONL olarak indirebilir, Ayarlar sayfasındaki syslog hedefi üzerinden SIEM'e gönderebilirsiniz.
* **Giremiyor musunuz?** Sunucuda `agentmirage users passwd AD` parola belirler (bilinmeyen ad yönetici olarak eklenir), `agentmirage users login-off` girişi kaldırır. Docker'da: `docker compose exec admin python -m agentmirage users passwd AD`.

Parolalar ağdan okunabilir biçimde geçmemeli: `AGENTMIRAGE_TLS_CERT` ve `AGENTMIRAGE_TLS_KEY` ile (konteyner içindeki yollar, konteyner kullanıcısı okuyabilmeli) konsola sertifika verin ya da konsolu HTTPS arkasına alın; ters proxy arkasında günlükte proxy'nin adresi görünür. Kullanıcılar, gruplar ve dizin ayarları veritabanının yanındaki `accounts.json` dosyasındadır; dosyayı yalnız sahibi okuyabilir, parolalar scrypt özeti olarak durur. `AGENTMIRAGE_LDAP_PASSWORD` ve `AGENTMIRAGE_TACACS_SECRET` kullanırsanız bu iki sır dosyaya yazılmaz. TACACS+ parolayı yalnız zayıf bir yöntemle (MD5) korur; yönetim ağında kullanın. SAML, OpenID Connect, RADIUS ve ikinci doğrulama adımı yoktur.

`AGENTMIRAGE_ADMIN_TOKEN` çalışmayı sürdürür: hesap yokken bütün konsolu korur (HTTP Basic Auth ya da Bearer), hesaplar varken betiklerin tam yetkili giriş yoludur. `/healthz`, `/metrics` ve `/feed/` giriş sormaz; son ikisinin kendi token'ı vardır.

### Bildirimler ve yönetici raporu

Kanallar **Bildirimler** sayfasından eklenir: **e-posta** (SMTP), **Microsoft Teams** (Workflows webhook'u), **Slack** (incoming webhook), kendi **webhook**'unuz (JSON, HMAC imzalı) ve **Telegram** (ortam değişkenleri `TELEGRAM_BOT_TOKEN` ve `TELEGRAM_CHAT_ID`). Her kanal kendi mesajlarını seçer: saldırılar (hepsi ya da yalnız YZ araçları ve sızma denemeleri), veri toplama, karar bekleyen bulgular, oyun tuzağı, 09.00'daki günlük özet ve yönetici raporu.

Saldırılar gruplanır: bin adresten gelen dalga tek mesajdır, sonraki mesaj 15 dakika, bir saat ya da dört saat bekler. Mesajlarda istemci adresleri bulunabilir ve bunlar mesajla birlikte ağınızdan çıkar; istemiyorsanız kanalda kısaltılmış adresi seçin. Posta parolası ve webhook adresleri veritabanının yanındaki `channels.json` dosyasında durur; dosyayı yalnız sahibi okuyabilir ve bu değerler konsolda bir daha gösterilmez. `AGENTMIRAGE_SMTP_PASSWORD` kullanırsanız parola dosyaya hiç yazılmaz. Mesajlarda konsol bağlantısı için `AGENTMIRAGE_CONSOLE_URL` ayarlayın.

**Yönetici raporu** sayfası, bir yıla kadar tam günlerden oluşan her dönemi kapsar. Her günün sayıları adres içermeden `days.json` dosyasında 400 gün saklanır; bu yüzden raporlar 30 günlük istek kayıtlarından daha geriye gidebilir. Geçmiş, güncelleme anında veritabanında duran günlerle başlar.

Haritadaki ülke sınırları Natural Earth'ten (public domain, `tools/build_worldmap.py`).

## SIEM, Syslog ve güvenlik duvarı listeleri

* **Gerçek zamanlı Syslog dışa aktarımı:** puan alan her olayı **UDP** veya **TCP** üzerinden
  **CEF**, **RFC 5424** ya da **JSON** biçiminde Splunk, Wazuh, Graylog, QRadar, ELK veya rsyslog'a
  aktarır. Doğrudan **Ayarlar ve SIEM** sayfasından (*Test olayı gönder* düğmesiyle birlikte), YAML
  (`syslog:`) üzerinden ya da `AGENTMIRAGE_SYSLOG_HOST`, `AGENTMIRAGE_SYSLOG_PORT`,
  `AGENTMIRAGE_SYSLOG_PROTO`, `AGENTMIRAGE_SYSLOG_FORMAT` ve `AGENTMIRAGE_SYSLOG_MIN_LEVEL` ortam
  değişkenleriyle yapılandırılabilir.
* **Konsolun kendi erişim günlüğü** isterseniz aynı hedefe gider: yalnız girişler ve değişiklikler ya da
  hepsi (**Erişim günlüğü → SIEM ve saklama**). CEF kayıtlarında ürün adı `AgentMirage Console`, olay
  kimlikleri `console.login` gibidir.
* **Engellenen IP listeleri:** konsol, tüm sitelerde engellenen adresleri `/feed/blocked.txt` (ayrı
  IPv4/IPv6 için `/feed/blocked-v4.txt`, `/feed/blocked-v6.txt`, `?category=` filtresi ve
  `ETag`/`304` desteğiyle) FortiGate, Palo Alto EDL, pfSense/OPNsense, `nftables` ve HAProxy için;
  `/feed/blocked.nginx` (`geo` dosyası) ve `/feed/blocked.json` (AWS WAF / Cloudflare betikleri)
  uç noktalarından sunar; isteğe bağlı olarak `AGENTMIRAGE_FEED_TOKEN` ile korunabilir.
* **Engel bildirimi webhook'u:** **Ayarlar ve SIEM** sayfasından yapılandırılarak `ip.blocked` /
  `ip.unblocked` olaylarında HMAC-SHA256 imzalı anlık JSON `POST` gönderir (Cloudflare, AWS WAF,
  güvenlik duvarı API'si, n8n / Shuffle SOAR).
* **Ürün bazlı adım adım entegrasyon rehberi ve betikler:** FortiGate, Palo Alto, pfSense/OPNsense,
  Cloudflare, AWS WAF, HAProxy, nginx, Kubernetes NGINX Ingress / Envoy, `nftables` ve Wazuh için
  [docs/INTEGRATION.md](docs/INTEGRATION.md#step-by-step-product-playbooks) ve [`contrib/`](contrib/) klasörüne bakın.
* **Prometheus `/metrics` ve Grafana:** admin sunucusundaki `/metrics` ucu (isteğe bağlı
  `AGENTMIRAGE_METRICS_TOKEN`) reddedilen istekleri, kural eşleşmelerini, aktif engelleri ve oyun
  tuzağı / API tuzağında harcanan tahmini token & süreyi sunar; hazır Grafana panosu:
  [`contrib/grafana/agentmirage-dashboard.json`](contrib/grafana/agentmirage-dashboard.json).
* **MirageNet (GitHub tabanlı topluluk istihbaratı):** her AgentMirage kurulumu `feeds.yaml`
  üzerinden [`community/feed.json`](community/feed.json) dosyasını otomatik takip eder ve onaylı
  topluluk işaretlerini **Öneriler** sayfasında görür. Kendi anonim bulgularınızı (asla IP, site
  veya yol olmadan) paylaşmak için **Ayarlar ve SIEM** altındaki **GitHub'a gönder** düğmesine
  tıklamanız yeterli; bakım ekibi `approved-intel` etiketini eklediğinde GitHub Actions bunu
  otomatik olarak `community/feed.json` dosyasına birleştirir.
* **OWASP kapsamı:** kuralların OWASP Top 10:2025, API Security Top 10:2023 ve Automated Threats
  (OAT) eşleştirmesi için [docs/OWASP.md](docs/OWASP.md) dosyasına bakın.

## Yeni çerçeveleri takip etmek

Her ay yeni yapay zekâ saldırı çerçeveleri çıkıyor, mevcutlar da işaretlerini değiştiriyor. Yönetim konteyneri günde yaklaşık bir kez bir kaynak izleyici çalıştırır (`agentmirage/feeds.py`; kaynaklar `agentmirage/rules/feeds.yaml` dosyasında):
- **Gösterge listeleri:** yayımlanmış User-Agent listeleri, örneğin [ThreatDefence/agentic-attack-detections](https://github.com/ThreatDefence/agentic-attack-detections).
- **Çerçeve depoları:** ilk tarama her deponun son commit'ini not eder. Sonraki taramalar yalnız yeni commit'lerin kod dosyalarına eklediği satırlarda User-Agent dizgesi arar.
- **Yeni çerçeveler:** GitHub aramaları, belirli bir yıldız sayısını geçen ve henüz izlenmeyen depoları listeler. "Depoyu izle" bir depoyu yukarıdaki listeye ekler.

Her şey metin olarak okunur ve sabit kalıplarla eşleştirilir. Hiçbir model okumaz, hiçbir şey çalıştırılmaz. Hiçbiri kendiliğinden uygulanmaz da: her bulgu konsolun **Öneriler** sayfasında bir öneri olur. Güvenli bir işaret olamayacak kadar genel bulgular gerekçesiyle elenir ve onaylanamaz:
- çok kısa ya da ayırt edici bir kelimesi yok,
- yalnız tarayıcı ya da kütüphane kelimelerinden oluşuyor,
- sıradan bir User-Agent'ın parçası,
- katalogda zaten var,
- kaynak, güven düzeyini düşük veriyor,
- Claude-User ya da codex_cli_rs gibi gerçek bir asistanın adını taşıyor (o ürünün kullanıcılarını engellerdi).

Bir öneri onaylanınca `settings.json` dosyasına 100, 60 ya da 25 puanlık bir "içerir" işareti eklenir. Proxy bunu 15 saniye içinde uygular, "Kaldır" geri alır. "Görülen" sütunu eşleşen istemcileri kayıtlı isteklerde sayar, ama yalnız puan alan istekler kaydedilir. Orada 0 görmek, işaretin zararsız olduğunu kanıtlamaz.

Onaylanan işaretler `settings.json` içinde durur ve yalnız yerel proxy'ye ulaşır. Birini kalıcı yapmak ve edge sensörüne de vermek için `catalog.yaml` dosyasına ekleyin.

Öneri bekliyorsa günlük özete bir satır eklenir. İzleyici bir taramada yaklaşık 20 GitHub API çağrısı yapar, bu kimlik doğrulamasız sınırın içinde kalır. Yönetim ortamında `GITHUB_TOKEN` tanımlıysa onu kullanır.

## Gizlilik

IP adresi kişisel veridir (KVKK, GDPR). AgentMirage yalnızca puan kazandıran istekleri saklar:
IP, yol (sorgu dizgesi asla), durum kodu, User-Agent, ülke, kural kimlikleri ve puan. Saklama
süresi varsayılan 30 gün (`retention_days`); IP başına durum iki sessiz günden sonra silinir.
Sıradan ziyaretçiler hiç kayıt bırakmaz.

## Geliştirme

```bash
make venv && make test          # katalog kontrolü, Python testleri, JS testleri
python -m agentmirage match --ua 'HexStrike-HTTP-Framework/1.0' --path /login
```

- `agentmirage/rules/catalog.yaml` tek doğruluk kaynağıdır; her kural herkese açık kaynağını
  belirtir. Düzenledikten sonra `make compile` çalıştırın.
- `agentmirage/rules/test_vectors.yaml` ortak test senaryolarını tutar. Python motoru ve
  JavaScript sürümü (`edge/src/engine.js`) hepsini geçmek zorundadır.
- Yeni işaretler, herkese açık kaynaklarıyla birlikte pull request olarak memnuniyetle kabul edilir.

Mimari için [docs/DESIGN.md](docs/DESIGN.md), güvenlik açığı bildirimi için
[SECURITY.md](SECURITY.md).

## Lisans

Apache-2.0. [LICENSE](LICENSE) ve [NOTICE](NOTICE) dosyalarına bakın.
