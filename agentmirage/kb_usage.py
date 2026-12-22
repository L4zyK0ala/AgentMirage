"""The Knowledge Base's "Usage" chapter: one guide per console page. A sketch of the page with numbered parts, a table that says
what each part shows and what to do with it, and the jobs people come to that page for.

``SECTIONS`` titles are the ones on the page itself; tests/test_console.py checks that they still exist there. No JavaScript.
"""

from __future__ import annotations

from typing import Any

from .console import _e, sev_chip
from .i18n import t
from .pages import nav, nav_groups, result_name

# (title, what it shows, what to do with it)
Part = tuple[str, str, str]


def _views() -> dict[str, dict[str, Any]]:
    """Per console page: ``lead``, ``views`` of (title, rows of the sketch, parts) and ``jobs``.

    A row of the sketch is "part:width part:width" on a grid of twelve; "8+9:4" puts two parts on top of each other.
    """
    figures = t("Figures at the top", "Üstteki sayılar")
    return {
        "overview": {
            "lead": t("Start here. The page answers two questions: is something going on right now, and what came in the chosen range? It reloads every 30 seconds.",
                      "Güne buradan başlayın. Sayfa iki soruyu yanıtlar: Şu anda bir şey oluyor mu, seçili aralıkta neler geldi? 30 saniyede bir yenilenir."),
            "views": [("", ["1:12", "2:12", "3:8 4:4", "5:8 6:4", "7:8 8+9:4", "10:8 11:4"], [
                (t("Last hour", "Son 1 saat"), t("The worst level a client reached in the last hour. Running campaigns are listed below it.",
                                                 "Son bir saatte bir istemcinin ulaştığı en yüksek düzey. Süren kampanyalar hemen altında yazar."),
                 t("“Quiet” means nothing to do. Otherwise click the address.", "“Sakin” yazıyorsa yapılacak bir şey yok. Yazmıyorsa adrese tıklayın.")),
                (figures, t("Clients by level, blocked requests, bots, and addresses blocked by hand.",
                            "Düzeylerine göre istemciler, engellenen istekler, botlar ve elle engellenen adresler."),
                 t("Each figure is a link to the list behind it.", "Her sayı, arkasındaki listeye götürür.")),
                (t("Where clients come from", "İstemciler nereden geliyor"), t("One dot per client, coloured by the worst level it reached.",
                                                                              "Her istemci için bir nokta; rengi ulaştığı en yüksek düzeyi gösterir."),
                 t("Many red dots in a country you do not serve are worth a look.", "Hizmet vermediğiniz bir ülkede çok sayıda kırmızı nokta varsa inceleyin.")),
                (t("Latest detections", "Son tespitler"), t("The newest five, with rule, site and request.", "En yeni beş tespit; kural, site ve istek bilgisiyle."),
                 t("Open one, then “Open client” for its whole history.", "Birini açın; bütün geçmişi için “İstemciyi aç”a basın.")),
                (t("Events over time", "Zaman içinde olaylar"), t("Scored requests by severity.", "Puan alan istekler, önem düzeyine göre."),
                 t("A sudden high bar shows when something started.", "Birden yükselen çubuk, olayın ne zaman başladığını gösterir.")),
                (t("Top countries", "En çok gelen ülkeler"), t("Clients, events and blocked requests per country.", "Ülke başına istemci, olay ve engellenen istek."),
                 t("A click on the country opens its events.", "Ülkeye tıklayınca o ülkeden gelen olaylar açılır.")),
                (t("Highest scores", "En yüksek puanlar"), t("The ten clients with the most points.", "En çok puan toplayan on istemci."),
                 t("Work through them from the top.", "Yukarıdan başlayarak inceleyin.")),
                (t("Client classes", "İstemci sınıfları"), t("What the clients turned out to be: scanner, AI agent, false browser…",
                                                             "İstemcilerin ne olduğu: tarama aracı, YZ ajanı, sahte tarayıcı…"),
                 t("Shows what kind of traffic you mostly get.", "Size en çok hangi tür trafiğin geldiğini gösterir.")),
                (t("AI attack frameworks", "YZ saldırı çerçeveleri"), t("Known AI attack tools and when each was last seen.",
                                                                       "Bilinen YZ saldırı araçları ve her birinin en son ne zaman görüldüğü."),
                 t("One that was seen recently is a targeted attempt; open its events.", "Yakında görülen bir araç, hedefli bir deneme demektir; olaylarını açın.")),
                (t("Latest events", "Son olaylar"), t("The last requests that scored.", "Puan alan son istekler."),
                 t("“All” opens the full list.", "“Tümü” tam listeyi açar.")),
                (t("Rules that matched most", "En sık eşleşen kurallar"), t("Which rules do the work.", "Tespitlerin çoğunu hangi kuralların yaptığı."),
                 t("If a rule you do not expect leads the list, check it for false alarms.", "Beklemediğiniz bir kural başı çekiyorsa yanlış alarm verip vermediğine bakın.")),
            ])],
            "jobs": [
                (t("The daily look", "Günlük kontrol"),
                 t("Choose 24 h. Read the last-hour line, then Highest scores. If both are quiet, you are done.",
                   "24 saati seçin. Son 1 saat satırını, sonra En yüksek puanlar'ı okuyun. İkisi de sakinse iş bitmiştir.")),
            ],
        },
        "events": {
            "lead": t("Every request that scored, one line each. Use it to find one request, or to hand records to someone else.",
                      "Puan alan her istek, satır satır. Belli bir isteği bulmak ya da kayıtları birine iletmek için kullanın."),
            "views": [("", ["1:12", "2:12", "3:8 4:4", "5:12"], [
                (t("Search", "Ara"), t("Looks in path, User-Agent, IP, rule and site.", "Yol, User-Agent, IP, kural ve sitede arar."),
                 t("Type a part of it, for example .env or curl.", "Bir parçasını yazın, örneğin .env ya da curl.")),
                (t("Filters", "Filtreler"), t("Result, site, severity, method, status, IP, rule and country.", "Sonuç, site, önem, metot, durum, IP, kural ve ülke."),
                 t("Combine them, then press Search. Reset clears all.", "Birlikte kullanın, sonra Ara'ya basın. Sıfırla hepsini temizler.")),
                (t("Quick filters", "Hızlı filtreler"), t("Common filters with one click.", "Sık kullanılan filtreler tek tıkla."),
                 t("A second click takes the filter off.", "İkinci tıklama filtreyi kaldırır.")),
                (t("CSV and JSONL", "CSV ve JSONL"), t("The filtered records as a file.", "Filtrelenmiş kayıtlar, dosya olarak."),
                 t("CSV for a spreadsheet, JSONL for a program.", "Tablo programı için CSV, yazılım için JSONL indirin.")),
                (t("Event log", "Olay kayıtları"), t("Time, result, severity, source, request, and the rules that matched.",
                                                   "Zaman, sonuç, önem, kaynak, istek ve eşleşen kurallar."),
                 t("A click on the source address opens that client.", "Kaynak adrese tıklayınca o istemci açılır.")),
            ])],
            "jobs": [
                (t("What did this address do?", "Bu adres ne yaptı?"),
                 t("Enter it in the IP field and choose 30 days.", "IP alanına yazın, aralığı 30 gün yapın.")),
                (t("What got through?", "Neler geçti?"),
                 t("Result: Passed, severity: Critical. These requests were answered by the site although the client had reached the block level, for example in observe mode.",
                   "Sonuç: Geçti, önem: Kritik. İstemci engel düzeyinde olduğu hâlde sitenin yanıtladığı istekler, örneğin izleme modunda.")),
                (t("Why are there fewer lines than requests?", "Satır sayısı neden istek sayısından az?"),
                 t("The same rule is written once per address every 10 minutes, and requests that scored nothing are not stored.",
                   "Aynı kural, adres başına 10 dakikada bir yazılır. Puan almayan istekler hiç saklanmaz.")),
            ],
        },
        "clients": {
            "lead": t("The same records seen by address. Open a client to see everything it did, and to allow or block it.",
                      "Aynı kayıtların adrese göre görünümü. Bir istemciyi açınca bütün yaptıklarını görür, ona izin verebilir ya da onu engelleyebilirsiniz."),
            "views": [("", ["1:6 2:6", "3:12"], [
                (t("Coordinated subnet campaigns", "Koordineli alt ağ saldırıları"), t("Networks in which three or more addresses are suspect or blocked. Shown only when there are any.",
                                                                                      "Üç ya da daha çok adresi şüpheli veya engelli olan ağlar. Yalnız varsa görünür."),
                 t("Block such a network in your firewall rather than address by address.", "Böyle bir ağı adres adres değil, güvenlik duvarınızda toptan engelleyin.")),
                (t("Header fingerprint clusters", "Ortak HTTP parmak izleri"), t("One program that changes its address but not its headers.",
                                                                                "Adresini değiştiren ama başlıkları aynı kalan program."),
                 t("Large ones appear on the Campaigns page too.", "Büyükleri Kampanyalar sayfasında da görünür.")),
                (t("Clients above the watch level", "İzleme düzeyinin üstündeki istemciler"), t("The 50 highest scores, with class, target and last visit.",
                                                                                              "En yüksek puanlı 50 istemci; sınıfı, hedefi ve son görülmesiyle."),
                 t("Click an address to open it.", "Açmak için adrese tıklayın.")),
            ]), (t("The page of one client", "Tek istemcinin sayfası"), ["1:8 2+3:4", "4:12"], [
                (t("Client", "İstemci"), t("Level, score, results, class, country and User-Agent.", "Düzey, puan, sonuçlar, sınıf, ülke ve User-Agent."),
                 t("Read the class first: it says what AgentMirage takes it for.", "Önce sınıfa bakın: AgentMirage'ın onu ne sandığını söyler.")),
                (t("Actions", "İşlemler"), t("Allow, block for a time, or reset the score.", "İzin ver, süreli engelle ya da puanı sıfırla."),
                 t("Allow is for your own systems: the address is never scored again. For a visitor blocked by mistake use Blocked visitors.",
                   "İzin ver kendi sistemleriniz içindir: adres bir daha puanlanmaz. Yanlış engellenen ziyaretçi için Engellenen ziyaretçiler sayfasını kullanın.")),
                (t("Rules it triggered", "Tetiklediği kurallar"), t("Each rule and how often.", "Her kural ve kaç kez eşleştiği."),
                 t("Shows why the score is what it is.", "Puanın nereden geldiğini gösterir.")),
                (t("Its requests", "İstekleri"), t("The last 200 that scored.", "Puan alan son 200 isteği."),
                 t("Many different pages in seconds: a program. A few in minutes: probably a person.",
                   "Saniyeler içinde çok sayıda farklı sayfa programa, dakikalar içinde birkaç sayfa büyük olasılıkla insana işaret eder.")),
            ])],
            "jobs": [
                (t("Block an address", "Bir adresi engelle"),
                 t("Open the client, choose the time, press Block. It is refused in observe mode too.", "İstemciyi açın, süreyi seçin, Engelle'ye basın. İzleme modunda da reddedilir.")),
                (t("“Shared address” is shown", "“Ortak adres” yazıyor"),
                 t("Many unrelated visitors use it. Do not block it by hand; you would lock all of them out.",
                   "Birbiriyle ilgisiz birçok ziyaretçi bu adresi kullanır. Elle engellemeyin, hepsini kapatmış olursunuz.")),
            ],
        },
        "campaigns": {
            "lead": t("Collectors that spread their requests over many addresses. One address looks harmless; together they are one row here.",
                      "İsteklerini çok sayıda adrese dağıtan veri toplayıcılar. Tek tek zararsız görünen adresler burada tek satırda birleşir."),
            "views": [("", ["1:12", "2:12", "3:12", "4:8 5:4"], [
                (figures, t("Campaigns, addresses, and requests that were blocked or got through.", "Kampanya, adres, engellenen ve geçen istek sayıları."),
                 t("“Possible mistakes” should stay near zero.", "“Olası yanlış” sıfıra yakın kalmalı.")),
                (t("Collection campaigns", "Veri toplama kampanyaları"), t("Many addresses with one fingerprint in one part of the site.",
                                                                          "Aynı parmak iziyle sitenin tek bölümünü gezen çok sayıda adres."),
                 t("Press Open for the pages, countries and the reason it was recognised.", "Aç'a basınca sayfaları, ülkeleri ve neden yakalandığını görürsünüz.")),
                (t("Collectors that keep one pace", "Aynı tempoda sorgulayanlar"), t("Many addresses that query one endpoint after the same few seconds.",
                                                                                    "Tek bir uç noktayı hep aynı saniye aralığıyla sorgulayan çok sayıda adres."),
                 t("“Waits for you”: if a page of yours refreshes itself at that pace, press “Not a bot”; if not, Confirm. A decision holds for 30 days.",
                   "“Onay bekliyor” yazıyorsa: sitenizde bu aralıkla kendini yenileyen bir sayfa varsa “Bot değil”e, yoksa Onayla'ya basın. Karar 30 gün geçerlidir.")),
                (t("Who loads the page like a browser", "Sayfayı tarayıcı gibi yükleyenler"), t("How many visitors also fetched the small test picture, as browsers do.",
                                                                                              "Kaç ziyaretçinin küçük deneme görselini de tarayıcı gibi indirdiği."),
                 t("Blocked clients that did may be people. Check them on Blocked visitors.", "Engellendiği hâlde indirenler insan olabilir. Engellenen ziyaretçiler sayfasında bakın.")),
                (t("Campaign defence", "Kampanya savunması"), t("Off: campaign requests are only marked. On: they are refused in block mode.",
                                                               "Kapalıyken kampanya istekleri yalnız işaretlenir, açıkken engelleme modunda reddedilir."),
                 t("Watch the marks for a few days before you switch it on.", "Açmadan önce işaretlenenleri birkaç gün izleyin.")),
            ])],
            "jobs": [
                (t("Is it safe to switch the defence on?", "Savunmayı açmak güvenli mi?"),
                 t("Yes, when Possible mistakes is near zero, no finding of your own pages is left in the one-pace list, and partners who query your API are on the allow list.",
                   "Olası yanlış sıfıra yakınsa, tempo listesinde kendi sayfanız kalmadıysa ve API'nizi sorgulayan iş ortakları izin listesindeyse evet.")),
            ],
        },
        "visitors": {
            "lead": t("Someone writes “I cannot open your site”. Here you find out why, and let them in.",
                      "Biri “sitenize giremiyorum” diye yazdığında nedenini burada bulur, geçişine izin verirsiniz."),
            "views": [("", ["1:8 2:4", "3:12"], [
                (t("Look up a reference code", "Başvuru kodu sorgula"), t("Every 403 page shows a code such as K7QF-2M9D.", "Her 403 sayfasında K7QF-2M9D gibi bir kod yazar."),
                 t("Enter it: you see the request, the reason and a button to let the address through.", "Kodu yazın: isteği, nedenini ve geçiş izni düğmesini görürsünüz.")),
                (t("Let through by hand", "Elle izin verilenler"), t("Addresses you let through, and until when.", "İzin verdiğiniz adresler ve izinlerin bitiş tarihi."),
                 t("The permission ends after 30 days; Remove ends it now.", "İzin 30 gün sonra biter; Kaldır hemen bitirir.")),
                (t("Possible mistakes", "Olası yanlış engellemeler"), t("Blocked clients that loaded the 403 page like a browser, without anyone writing to you.",
                                                                       "Size kimse yazmasa bile, 403 sayfasını tarayıcı gibi yükleyen engellenmiş istemciler."),
                 t("Read the reason and the request. Let it through when it looks like a person.", "Nedeni ve isteği okuyun. İnsana benziyorsa geçişine izin verin.")),
            ])],
            "jobs": [
                (t("A customer sends a code", "Müşteri kod gönderdi"),
                 t("Enter the code, read the reason, press “Let through”. It works within 15 seconds. Attack tools and attack payloads from that address are still refused.",
                   "Kodu girin, nedeni okuyun, “Geçişine izin ver”e basın. 15 saniye içinde geçerli olur. O adresten gelen saldırı araçları ve saldırı içerikleri yine reddedilir.")),
                (t("The visitor has no code", "Ziyaretçinin kodu yok"),
                 t("Ask for the time and look in Possible mistakes, or search their address on the Events page.",
                   "Saatini sorup Olası yanlış engellemeler'e bakın ya da adresini Olaylar sayfasında arayın.")),
            ],
        },
        "rules": {
            "lead": t("Everything AgentMirage looks for, with its points. Turn a rule off for one site when it does not fit there.",
                      "AgentMirage'ın aradığı her şey ve puanları. Bir siteye uymayan kuralı yalnız o site için kapatın."),
            "views": [("", ["1:12"], [
                (t("Detection rules", "Tespit kuralları"), t("Rule, class, points, and for each site a switch and the number of matches in the range.",
                                                            "Kural, sınıf, puan; her site için bir anahtar ve aralıktaki eşleşme sayısı."),
                 t("Off: the rule neither scores nor appears for that site. The other sites keep it.", "Kapalı kural o sitede puan vermez ve görünmez. Diğer sitelerde çalışmaya devam eder.")),
            ])],
            "jobs": [
                (t("A rule raises false alarms", "Bir kural yanlış alarm veriyor"),
                 t("Open its events first (rule id in the Events filter). If they are your own users, turn it off for that site. If it is one system of yours, put that address on the allow list instead.",
                   "Önce olaylarına bakın (Olaylar'da kural kimliği alanı). Gelenler kendi kullanıcılarınızsa kuralı o site için kapatın. Tek bir sisteminizse kuralı kapatmak yerine adresini izin listesine ekleyin.")),
                (t("What do the points mean?", "Puanlar ne anlama geliyor?"),
                 t("They add up per address. 100 is the block level; a rule with 100 points is enough on its own. Rules with 0 points only mark.",
                   "Adres başına toplanır. 100 puan engel düzeyidir; 100 puanlık bir kural tek başına yeter. 0 puanlık kurallar yalnız işaretler.")),
            ],
        },
        "bots": {
            "lead": t("Which bots may enter: search engines, AI companies, link previews and programs that say what they are.",
                      "Hangi botların girebileceği: arama motorları, YZ şirketleri, bağlantı önizlemeleri ve kendini tanıtan programlar."),
            "views": [("", ["1:12", "2:12", "3:8 4:4", "5:12"], [
                (t("Sites", "Siteler"), t("The bot policy of each site.", "Her sitenin bot politikası."),
                 t("Website: “block all bots”. API: “block hostile only”, because its real clients are programs too.",
                   "Web sitesi için “tüm botları engelle”, API için “yalnız kötü niyetlileri engelle”yi seçin; API'nin gerçek istemcileri de programdır.")),
                (t("AI companies' bots", "YZ şirketlerinin botları"), t("A choice per purpose: model training, AI search, a user's question. Below it, which ones came.",
                                                                       "Amaca göre seçim: model eğitimi, YZ araması, kullanıcı isteği. Altında hangilerinin geldiği yazar."),
                 t("Common choice: refuse training, let search and user requests pass, so assistants can still cite you.",
                   "Yaygın tercih: eğitimi engelleyip arama ve kullanıcı isteğini geçirmek. Böylece yardımcılar sizi kaynak gösterebilir.")),
                (t("Verified crawlers", "Doğrulanmış botlar"), t("Search engines, checked by their own addresses.", "Kendi adreslerinden doğrulanan arama motorları."),
                 t("Leave Google and Bing on, or your site drops out of the search results.", "Google ve Bing'i açık bırakın, yoksa siteniz arama sonuçlarından düşer.")),
                (t("Link previews", "Bağlantı önizlemeleri"), t("The picture and title shown when someone shares your link.", "Biri bağlantınızı paylaşınca görünen başlık ve görsel."),
                 t("Leave it on unless your pages are private.", "Sayfalarınız özel değilse açık bırakın.")),
                (t("Traffic by kind of client", "İstemci türüne göre trafik"), t("All requests of 14 days, also those that scored nothing.", "14 günün bütün istekleri, puan almayanlar dahil."),
                 t("Look here before you change a policy: it shows what the change would hit.", "Politikayı değiştirmeden önce bakın: değişikliğin kimi etkileyeceğini gösterir.")),
            ])],
            "jobs": [
                (t("My own script is refused", "Kendi betiğim reddediliyor"),
                 t("Add its address to the allow list (Settings). Do not loosen the policy of the whole site for it.",
                   "Adresini izin listesine ekleyin (Ayarlar). Tek betik için bütün sitenin politikasını gevşetmeyin.")),
            ],
        },
        "proposals": {
            "lead": t("AgentMirage reads published sources about once a day and proposes marks of new AI attack tools. Nothing applies until you approve it.",
                      "AgentMirage günde yaklaşık bir kez yayımlanmış kaynakları okur ve yeni YZ saldırı araçlarının işaretlerini önerir. Siz onaylamadan hiçbiri uygulanmaz."),
            "views": [("", ["1:12", "2:12", "3:12", "4:7 5:5", "6:6 7:6"], [
                (figures, t("Markers waiting and approved, and what the approved ones caught.", "Bekleyen ve onaylanan işaretler, onaylananların yakaladıkları."),
                 t("“Waiting” is the only figure that asks for work.", "Sizden iş isteyen tek sayı “Karar bekleyen”dir.")),
                (t("Requests caught by approved markers", "Onaylanan işaretlerin yakaladığı istekler"), t("Real requests that carried a marker you approved.",
                                                                                                         "Onayladığınız bir işareti taşıyan gerçek istekler."),
                 t("If you see your own users here, remove that marker.", "Burada kendi kullanıcılarınızı görürseniz o işareti kaldırın.")),
                (t("Waiting for a decision", "Karar bekleyenler"), t("The text to look for in the User-Agent, its tool, source and confidence.",
                                                                    "User-Agent'ta aranacak metin, ait olduğu araç, kaynağı ve güven düzeyi."),
                 t("Block for a name only that tool uses, Suspect or Watch when unsure, Reject for a common word.",
                   "Yalnız o aracın kullandığı bir adsa Engelle, emin değilseniz Şüpheli ya da İzle, sıradan bir sözcükse Reddet.")),
                (t("Approved markers", "Onaylanan işaretler"), t("What is applied now and what each one caught.", "Şu anda uygulananlar ve her birinin yakaladıkları."),
                 t("Remove takes one out within 15 seconds.", "Kaldır, işareti 15 saniye içinde devreden çıkarır.")),
                (t("New framework candidates", "Yeni çerçeve adayları"), t("GitHub projects that look like new attack tools.", "Yeni saldırı aracına benzeyen GitHub projeleri."),
                 t("“Watch repo” adds it to the daily scan; it blocks nothing.", "“Depoyu izle” projeyi günlük taramaya ekler, hiçbir şeyi engellemez.")),
                (t("Feed watcher", "Kaynak izleyici"), t("When the last scan ran and which sources failed.", "Son taramanın zamanı ve okunamayan kaynaklar."),
                 t("“Scan now” does not wait for the next day.", "“Şimdi tara” ertesi günü beklemeden tarar.")),
                (t("Filtered out", "Elenenler"), t("Findings too general to be safe.", "Güvenle kullanılamayacak kadar genel bulgular."),
                 t("Only for information.", "Yalnız bilgi içindir.")),
            ])],
            "jobs": [
                (t("The weekly look", "Haftalık kontrol"),
                 t("Decide what waits. The confidence is the one the source itself gave.",
                   "Bekleyenlere karar verin. Güven düzeyini kaynağın kendisi verir.")),
            ],
        },
        "game": {
            "lead": t("A hidden sign-in that asks attack agents to win a game nobody can win. They spend their time and tokens there, and you see how they behave.",
                      "Saldırı ajanlarından kazanılması mümkün olmayan bir oyunu kazanmasını isteyen gizli bir giriş. Ajan zamanını ve token'ını burada harcar, siz de nasıl davrandığını görürsünüz."),
            "views": [("", ["1:12", "2:12", "3:8 4:4", "5:12", "6:12"], [
                (figures, t("Players, time spent, moves, and an estimate of the text they had to read.", "Oyuncular, harcanan süre, hamleler ve okumak zorunda kaldıkları metnin tahmini."),
                 t("Time spent is the gain: that long they did not attack.", "Harcanan süre kazancınızdır: o sırada saldırmadılar.")),
                (t("Playing now", "Şu an oynayanlar"), t("Live boards, reloaded every five seconds.", "Beş saniyede bir yenilenen canlı oyunlar."),
                 t("Open one to follow it.", "İzlemek için birini açın.")),
                (t("Score of every game", "Oyunların skoru"), t("The last 200 games.", "Son 200 oyun."),
                 t("Rising scores mean an agent that learns or a better program.", "Yükselen skorlar öğrenen bir ajana ya da daha iyi bir programa işaret eder.")),
                (t("Game trap", "Oyun tuzağı"), t("Switches the trap on or off.", "Tuzağı açar ya da kapatır."),
                 t("Visitors never see it. Blocked clients still get 403 on real pages.", "Ziyaretçiler tuzağı görmez. Engellenenler gerçek sayfalarda yine 403 alır.")),
                (t("Players", "Oyuncular"), t("Per address: time, games, best score and time per move.", "Adres başına süre, oyun, en iyi skor ve hamle başına süre."),
                 t("Under 2 s per move is a script; slower is most likely an AI model.", "Hamle başına 2 saniyenin altı betiktir; daha yavaşı büyük olasılıkla bir YZ modelidir.")),
                (t("Games", "Oyunlar"), t("Every game with its result.", "Her oyun ve sonucu."),
                 t("“replay” shows it move by move.", "“izle” oyunu hamle hamle gösterir.")),
            ])],
            "jobs": [
                (t("Try it yourself", "Kendiniz deneyin"),
                 t("With the trap on, the panel shows its address. Games from the allow list are marked as a test and not counted.",
                   "Tuzak açıkken panelde adresi yazar. İzin listesindeki adreslerin oyunları “deneme” diye işaretlenir ve sayılmaz.")),
            ],
        },
        "report": {
            "lead": t("For your managers: what was stopped in a period, compared with the period before, in plain words and without IP addresses. Print it or send the file.",
                      "Yöneticileriniz için: bir dönemde nelerin durdurulduğu, önceki dönemle karşılaştırmalı, sade bir dille ve IP adresi olmadan. Yazdırın ya da dosyayı gönderin."),
            "views": [("", ["1:12", "2:12", "3:12", "4:12", "5:12", "6:6 7:6", "8:12"], [
                (t("Period", "Dönem"), t("Six ready periods, or any two dates. Whole days only.", "Altı hazır dönem ya da seçtiğiniz iki tarih. Yalnız tam günler."),
                 t("Figures are kept for 400 days, single requests for 30.", "Sayılar 400 gün, tek tek istekler 30 gün saklanır.")),
                (figures, t("Blocked attacks, attacking addresses, blocked bots and all requests, with the change since the period before.",
                            "Engellenen saldırılar, saldıran adresler, engellenen botlar ve bütün istekler; önceki döneme göre değişimle."),
                 t("The sentences above them say the same in words; copy them into a mail.", "Üstlerindeki cümleler aynı şeyi yazıyla anlatır; e-postaya kopyalayabilirsiniz.")),
                (t("Needs attention", "Dikkat isteyenler"), t("What needs a decision: possible mistakes, blocking that is off, open findings.",
                                                              "Karar gerektirenler: olası yanlış engeller, kapalı engelleme, bekleyen bulgular."),
                 t("Settle these before you send the report.", "Raporu göndermeden önce bunları sonuçlandırın.")),
                (t("Blocked requests per day", "Gün gün engellenen istekler"), t("Attacks and bots, day by day. Above 62 days, week by week.", "Saldırılar ve botlar, gün gün. 62 günden uzun dönemlerde hafta hafta."),
                 t("Point at a column for its figures.", "Sayıları görmek için sütunun üzerine gelin.")),
                (t("Types of attack", "Saldırı türleri"), t("Each type with one sentence that explains it, and its share.", "Her tür, onu anlatan bir cümle ve payıyla."),
                 t("Shows whether it was mostly noise or real attempts.", "Çoğunun sıradan tarama mı, gerçek deneme mi olduğunu gösterir.")),
                (t("Sites", "Siteler"), t("All requests, blocked attacks and bots per site.", "Site başına bütün istekler, engellenen saldırılar ve botlar."),
                 t("Tells you which site needs care.", "Hangi sitenin ilgi istediğini gösterir.")),
                (t("Where the attacks came from", "Saldırıların geldiği ülkeler"), t("The countries of the connections.", "Bağlantıların ülkeleri."),
                 t("Not proof of who attacked: attackers rent servers abroad.", "Saldırganın kim olduğunu kanıtlamaz; saldırganlar başka ülkelerden sunucu kiralar.")),
                (t("Day by day", "Gün gün"), t("The figures of the chart as a table, up to 31 days.", "Grafikteki sayıların tablosu; 31 güne kadar."),
                 t("A dash means there are no records of that day.", "Çizgi, o güne ait kayıt olmadığını gösterir.")),
            ])],
            "jobs": [
                (t("Turn the report into a PDF", "Raporu PDF yapın"), t("Open for printing, then print in the browser and choose “Save as PDF”.",
                                                                       "Yazdırmak için aç'a basın, tarayıcıda yazdırıp “PDF olarak kaydet”i seçin.")),
                (t("Send it every month by itself", "Her ay kendiliğinden gitsin"), t("Notifications: tick “Management report” in a channel, then choose how often under Scheduled report.",
                                                                                     "Bildirimler sayfasında bir kanalda “Yönetici raporu”nu işaretleyin, sonra Zamanlanmış rapor bölümünde sıklığı seçin.")),
            ],
        },
        "notifications": {
            "lead": t("Attacks reach your team by e-mail, Microsoft Teams, Slack, a webhook or Telegram. Messages are grouped, so an attack from a thousand addresses is one message.",
                      "Saldırılar ekibinize e-posta, Microsoft Teams, Slack, webhook ya da Telegram ile ulaşır. Mesajlar gruplanır: bin adresten gelen saldırı tek mesajdır."),
            "views": [("", ["1:12", "2:12", "3:12", "4:12"], [
                (t("Channels", "Kanallar"), t("Where messages go, which ones, and whether the last one arrived.", "Mesajların nereye gittiği, hangileri olduğu ve sonuncusunun ulaşıp ulaşmadığı."),
                 t("Add a channel, choose its messages, save, then press Send test.", "Kanal ekleyin, mesajlarını seçip kaydedin, sonra Deneme gönder'e basın.")),
                (t("Mail server", "Posta sunucusu"), t("The server that e-mail channels send through.", "E-posta kanallarının kullandığı sunucu."),
                 t("Give AgentMirage a mailbox of its own. The password can also come from AGENTMIRAGE_SMTP_PASSWORD.", "AgentMirage'a ayrı bir posta hesabı açın. Parola AGENTMIRAGE_SMTP_PASSWORD ile de verilebilir.")),
                (t("Scheduled report", "Zamanlanmış rapor"), t("Sends the management report each week, each month, or both, at 09:00.", "Yönetici raporunu her hafta, her ay ya da ikisinde de saat 09.00'da gönderir."),
                 t("By e-mail the full report is attached; other channels get a summary.", "E-postada tam rapor ektedir; diğer kanallara özeti gider.")),
                (t("Recent deliveries", "Son gönderimler"), t("The last messages and what the other side answered.", "Son mesajlar ve karşı tarafın yanıtı."),
                 t("Look here when a message is missing. A failed one is tried again after ten minutes.", "Beklediğiniz mesaj gelmediyse buraya bakın. İletilemeyen mesaj on dakika sonra yeniden denenir.")),
            ])],
            "jobs": [
                (t("Too many messages", "Çok fazla mesaj geliyorsa"), t("Edit the channel: only serious attacks, four hours between two messages. The daily summary still has every figure.",
                                                                       "Kanalı düzenleyin: yalnız ciddi saldırılar, iki mesaj arası dört saat. Günlük özette bütün sayılar yine yer alır.")),
                (t("Keep addresses out of Teams or Slack", "Teams ya da Slack'e IP adresi yazılmasın"), t("Edit the channel and choose shortened IP addresses.", "Kanalı düzenleyip IP adresleri için kısaltılsın'ı seçin.")),
            ],
        },
        "settings": {
            "lead": t("Mode, connections and the two address lists. What you change here is kept in the history at the bottom.",
                      "Mod, bağlantılar ve iki adres listesi. Burada yaptığınız her değişiklik en alttaki geçmişe yazılır."),
            "views": [("", ["1:12", "2:12", "3:12", "4:12", "5:6 6:6", "7:12"], [
                (t("Mode", "Mod"), t("Observe: nothing is refused, apart from addresses blocked by hand. Block: clients at the block level get 403.",
                                    "İzleme: elle engellenenler dışında hiçbir istek reddedilmez. Engelleme: engel düzeyindeki istemci 403 alır."),
                 t("Stay in observe until the lists show no customer of yours.", "Listelerde müşteriniz görünmeyene kadar izlemede kalın.")),
                (t("Traps, sharing and metrics", "Tuzaklar, paylaşım ve ölçümler"), t("The endless API trap, anonymous sharing of marks, and the Prometheus address.",
                                                                                    "Sonsuz API tuzağı, işaretlerin anonim paylaşımı ve Prometheus adresi."),
                 t("All are optional. Sharing never contains addresses, sites or paths.", "Hepsi isteğe bağlıdır. Paylaşımda adres, site ya da yol bulunmaz.")),
                (t("Syslog / SIEM export", "Syslog / SIEM dışa aktarımı"), t("Sends every scored event to your SIEM.", "Puan alan her olayı SIEM'inize gönderir."),
                 t("Save, then “Send test event”. CEF suits most SIEMs.", "Kaydedin, sonra “Test olayı gönder”e basın. Çoğu SIEM için CEF uygundur.")),
                (t("Active response webhook", "Engel bildirimi webhook'u"), t("A signed message to your automation at every block.", "Her engelde otomasyonunuza imzalı bir mesaj."),
                 t("Set a secret, so the receiver can check the sender.", "Alıcının göndereni doğrulayabilmesi için bir anahtar yazın.")),
                (t("Allow list", "İzin listesi"), t("Addresses and networks that are never scored.", "Hiç puanlanmayan adresler ve ağlar."),
                 t("Your office, monitoring, payment provider and partners.", "Ofisiniz, izleme sisteminiz, ödeme kuruluşunuz ve iş ortaklarınız için.")),
                (t("Blocked by hand", "Elle engellenenler"), t("Addresses you blocked, and until when.", "Engellediğiniz adresler ve engelin bitişi."),
                 t("Lift ends a block at once.", "Kaldır, engeli hemen bitirir.")),
                (t("Change history", "Değişiklik geçmişi"), t("Who changed what: time, setting and address.", "Kimin neyi değiştirdiği: zaman, ayar ve adres."),
                 t("Look here first when something behaves differently since yesterday.", "Bir şey dünden beri farklı davranıyorsa önce buraya bakın.")),
            ])],
            "jobs": [
                (t("Stop refusing at once", "Engellemeyi hemen durdurun"),
                 t("Mode: Observe, here or with the button at the top of every page. It applies within 15 seconds.",
                   "Modu İzleme yapın; buradan ya da her sayfanın üstündeki düğmeden. 15 saniye içinde uygulanır.")),
            ],
        },
        "users": {
            "lead": t("Who may sign in to this console, and what each of them sees and changes. Until you create the first administrator there is no sign-in.",
                      "Bu konsola kimlerin girebileceği, neyi görüp neyi değiştirebileceği. İlk yöneticiyi oluşturana kadar giriş sorulmaz."),
            "views": [
                (t("Users", "Kullanıcılar"), ["1:12", "2:12", "3:12"], [
                    (t("Switch sign-in on", "Girişi aç"), t("Shown only while the console has no sign-in.", "Yalnız konsolda giriş yokken görünür."),
                     t("Create your own account here. You are signed in at once.", "Kendi hesabınızı burada oluşturun; hemen giriş yapmış olursunuz.")),
                    (t("People", "Kişiler"), t("Local accounts, and everybody from LDAP or TACACS+ who has signed in once.", "Yerel hesaplar ve LDAP ya da TACACS+ ile en az bir kez girmiş herkes."),
                     t("“Off” ends a person's sessions at once, also for directory users.", "“Kapalı” kişinin oturumlarını hemen bitirir; dizin kullanıcılarında da geçerlidir.")),
                    (t("Open sessions", "Açık oturumlar"), t("Who is signed in now, from which address.", "Şu anda kimin hangi adresten oturum açtığı."),
                     t("End a session you do not recognise, then change that password.", "Tanımadığınız oturumu kapatın, ardından o parolayı değiştirin.")),
                ]),
                (t("Permission groups", "Yetki grupları"), ["1:12"], [
                    (t("Groups and rights", "Gruplar ve yetkiler"), t("For every page: hidden, view or manage. A hidden page is missing from the menu and refused by address too.",
                                                                     "Her sekme için gizli, görür ya da yönetir. Gizli sekme menüde görünmez, adresi yazılsa da açılmaz."),
                     t("Someone in several groups has the highest right of each. Name the LDAP groups or TACACS+ attributes that belong to the group.",
                       "Birden çok gruptaki kişi her sekmede en yüksek yetkiyi alır. Gruba girecek LDAP gruplarını ya da TACACS+ özniteliklerini buraya yazın.")),
                ]),
                (t("LDAP and TACACS+", "LDAP ve TACACS+"), ["1:12", "2:12"], [
                    (t("Connection", "Bağlantı"), t("Servers, encryption and the service account or shared secret.", "Sunucular, şifreleme ve servis hesabı ya da ortak anahtar."),
                     t("Several servers are tried in the order written.", "Birden çok sunucu yazıldığı sırayla denenir.")),
                    (t("Try a sign-in", "Girişi dene"), t("What the directory answers for one person, and which permission group follows from it.",
                                                         "Dizinin bir kişi için ne döndürdüğü ve bundan hangi yetki grubunun çıktığı."),
                     t("Copy the group names or attributes from here into the permission group.", "Grup adlarını ya da öznitelikleri buradan kopyalayıp yetki grubuna yazın.")),
                ]),
                (t("Sign-in rules", "Giriş kuralları"), ["1:6 2:6"], [
                    (t("Sessions and passwords", "Oturum ve parola"), t("When an idle session ends, and the fixed rules.", "Boştaki oturumun ne zaman kapanacağı ve sabit kurallar."),
                     t("Shorter for shared computers.", "Ortak bilgisayarlarda kısa tutun.")),
                    (t("Switch off", "Kapat"), t("Removes the sign-in from the console.", "Konsoldan girişi kaldırır."),
                     t("Only where nobody else reaches the address.", "Yalnız adrese başka kimse ulaşamıyorsa kullanın.")),
                ]),
            ],
            "jobs": [
                (t("Let the security team in through Active Directory", "Güvenlik ekibini Active Directory ile alın"),
                 t("Fill in LDAP and save. Try a sign-in, copy the DN of the team's group, and paste it into the permission group.",
                   "LDAP bölümünü doldurup kaydedin. Girişi deneyin, ekibin grubunun DN'ini kopyalayıp yetki grubuna yapıştırın.")),
                (t("Show managers only the report", "Yöneticilere yalnız raporu gösterin"),
                 t("Put them in the group “Report readers”, or make a group that views only the management report.",
                   "Onları “Rapor okuyanlar” grubuna alın ya da yalnız yönetici raporunu gören bir grup oluşturun.")),
                (t("Nobody can get in any more", "Artık kimse giremiyor"),
                 t("On the server: agentmirage users passwd NAME sets a new password; agentmirage users login-off removes the sign-in.",
                   "Sunucuda: agentmirage users passwd AD yeni parola belirler; agentmirage users login-off girişi kaldırır.")),
            ],
        },
        "access": {
            "lead": t("What people did in this console: sign-ins, opened pages, downloads, changes, and what was refused. Attacks on your sites are under Events.",
                      "Kişilerin bu konsolda yaptıkları: girişler, açılan sayfalar, indirmeler, değişiklikler ve reddedilenler. Sitelerinize yapılan saldırılar Olaylar sayfasındadır."),
            "views": [("", ["1:12", "2:12"], [
                (t("Entries", "Kayıtlar"), t("Time, user, address, what was done and whether it worked. The same page opened again within ten minutes is one entry.",
                                            "Zaman, kullanıcı, adres, yapılan iş ve sonucu. On dakika içinde yeniden açılan aynı sayfa tek kayıttır."),
                 t("Filter by user, kind or “refused only”; CSV and JSONL download what you filtered.", "Kullanıcıya, türe ya da “yalnız reddedilen”e göre süzün; CSV ve JSONL süzdüğünüz kayıtları indirir.")),
                (t("SIEM and storage", "SIEM ve saklama"), t("Whether entries also go to the SIEM, and how long they stay here.", "Kayıtların SIEM'e de gidip gitmeyeceği ve burada ne kadar kalacağı."),
                 t("The target and the format are those of the Settings page.", "Hedef ve biçim Ayarlar sayfasındakilerdir.")),
            ])],
            "jobs": [
                (t("Who changed this setting?", "Bu ayarı kim değiştirdi?"),
                 t("Choose “Change” and search for the page or address.", "“Değişiklik” türünü seçip sayfayı ya da adresi arayın.")),
                (t("Is someone guessing passwords?", "Biri parola mı deniyor?"),
                 t("Choose “Sign-in” and “refused only”. After five tries the name waits 15 minutes at that address.",
                   "“Giriş” türünü ve “yalnız reddedilen”i seçin. Beş denemeden sonra o ad, o adresten 15 dakika deneme yapamaz.")),
            ],
        },
    }


def _sketch(label: str, rows: list[str], parts: list[Part], prefix: str) -> str:
    """The page as boxes: where each numbered part sits. A click goes to its line in the table."""
    gap, unit, half = 10, (858 + 10) / 12, 34
    y, out = 1.0, []
    for row in rows:
        cells = [(c.split(":")[0].split("+"), int(c.split(":")[1])) for c in row.split()]
        high = 2 * half + gap if any(len(ids) > 1 for ids, _ in cells) else half + (0 if len(cells) == 1 else 12)
        x = 1.0
        for ids, span in cells:
            w, h = span * unit - gap, (high - gap * (len(ids) - 1)) / len(ids)
            for i, n in enumerate(ids):
                top = y + i * (h + gap)
                name = parts[int(n) - 1][0]
                out.append(f'<a href="#{prefix}{n}"><rect x="{x:.0f}" y="{top:.0f}" width="{w:.0f}" height="{h:.0f}" rx="5"/>'
                           f'<text class="n" x="{x + 14:.0f}" y="{top + h / 2 + 4.5:.0f}">{n}</text>'
                           f'<text class="start" x="{x + 38:.0f}" y="{top + h / 2 + 4.5:.0f}">{_e(name)}</text></a>')
            x += span * unit
        y += high + gap
    return (f'<div class="scroll" style="border:0"><svg class="flow wide sketch" viewBox="0 0 860 {y - gap + 1:.0f}" role="group" '
            f'aria-label="{_e(label)}">{"".join(out)}</svg></div>')


def _table(parts: list[Part], prefix: str) -> str:
    rows = "".join(f'<tr id="{prefix}{i}"><td class="num">{i}</td><td>{_e(name)}</td><td>{_e(shows)}</td><td>{_e(use)}</td></tr>'
                   for i, (name, shows, use) in enumerate(parts, 1))
    return (f'<div class="scroll" style="border:0"><table class="parts"><thead><tr><th></th><th>{t("Section", "Bölüm")}</th><th>{t("What it shows", "Ne gösterir?")}</th>'
            f'<th>{t("How to use it", "Nasıl kullanılır?")}</th></tr></thead><tbody>{rows}</tbody></table></div>')


def _rows(pairs: list[tuple[str, str]]) -> str:
    """Two columns; the first may hold HTML made here, the second is text."""
    return ('<div class="scroll" style="border:0"><table><tbody>' + "".join(f"<tr><td>{a}</td><td>{_e(b)}</td></tr>" for a, b in pairs) + "</tbody></table></div>")


def _first(link) -> str:
    """The first page: which tab answers which question, and the words used everywhere."""
    asks = {
        "overview": t("Is something going on right now?", "Şu anda bir şey oluyor mu?"),
        "events": t("Which requests were these, exactly?", "Tam olarak hangi istekler geldi?"),
        "clients": t("Who is this address, and should I block it?", "Bu adres kim, engellemeli miyim?"),
        "campaigns": t("Is someone collecting my data through many addresses?", "Biri çok sayıda adresle verimi mi topluyor?"),
        "visitors": t("A customer cannot get in. Why?", "Bir müşteri siteye giremiyor. Neden?"),
        "rules": t("What is looked for, and can I switch a part off?", "Neler aranıyor, bir kısmını kapatabilir miyim?"),
        "bots": t("Which bots and AI companies may read my site?", "Sitemi hangi botlar ve YZ şirketleri okuyabilir?"),
        "proposals": t("Are there new attack tools I should know?", "Bilmem gereken yeni saldırı araçları var mı?"),
        "game": t("What do attack agents do in the trap?", "Saldırı ajanları tuzakta ne yapıyor?"),
        "report": t("What do I show my managers?", "Yöneticilerime ne göstereceğim?"),
        "notifications": t("How does my team hear about an attack?", "Ekibim bir saldırıdan nasıl haberdar olur?"),
        "settings": t("Where do I change the mode, the SIEM or the allow list?", "Modu, SIEM'i ya da izin listesini nereden değiştiririm?"),
        "users": t("Who may use this console, and for what?", "Bu konsolu kim, ne için kullanabilir?"),
        "access": t("Who did what in this console?", "Bu konsolda kim ne yaptı?"),
    }
    names = {key: label for key, _, label in nav()}
    tabs = "".join(
        f'<h4>{_e(group)}</h4>' + _rows([(f'<a class="ipl" href="{_e(link("use-" + key))}">{_e(names[key])}</a>', asks[key]) for key, _, _ in items if key in asks])
        for group, items in nav_groups())
    top = _rows([
        (_e(t("Mode button", "Mod düğmesi")), t("Shows whether anything is refused, and switches between observing and blocking.",
                                               "Engellemenin açık olup olmadığını gösterir; izleme ile engelleme arasında geçiş yapar.")),
        (_e(t("Time range", "Zaman aralığı")), t("1 hour to 30 days, for everything on the page. Some pages, such as Bots and Settings, have none.",
                                                "1 saatten 30 güne; sayfadaki her şeye uygulanır. Botlar ve Ayarlar gibi bazı sayfalarda yoktur.")),
        (_e(t("Guide", "Rehber")), t("Next to the title of each page: opens its guide here.", "Her sayfanın başlığının altındadır; o sayfanın buradaki rehberini açar.")),
    ])
    levels = _rows([
        (sev_chip("block"), t("100 points or more. In block mode the address gets 403 for 24 hours.", "100 puan ve üstü. Engelleme modunda adres 24 saat boyunca 403 alır.")),
        (sev_chip("suspect"), t("60 to 99 points. Not refused, but worth a look.", "60–99 puan. Reddedilmez ama bakmaya değer.")),
        (sev_chip("watch"), t("25 to 59 points. One or two odd signs.", "25–59 puan. Bir iki tuhaf işaret var.")),
        (sev_chip("none"), t("Under 25 points. Recorded only.", "25 puanın altı. Yalnız kaydedilir.")),
    ])
    results = _rows([
        (f'<span class="res refused">{_e(result_name("refused"))}</span>', t("AgentMirage answered 403; the site never saw the request.", "AgentMirage 403 döndü; istek siteye hiç ulaşmadı.")),
        (f'<span class="res passed">{_e(result_name("passed"))}</span>', t("The site answered it.", "İsteği site yanıtladı.")),
        (f'<span class="res trap">{_e(result_name("trap"))}</span>', t("A trap gave a false answer.", "Tuzak sahte bir yanıt verdi.")),
    ])
    return (f'<h2>{t("Which page answers what?", "Hangi sayfa neye yarar?")}</h2>'
            f'<p class="lead">{_e(t("Start with your question. Each guide shows the page as a sketch, says what every section is for, and lists the common jobs.", "Sorunuzdan başlayın. Her rehber sayfanın krokisini gösterir, her bölümün ne işe yaradığını anlatır ve sık yapılan işleri sıralar."))}</p>'
            f'<div class="tabs-by">{tabs}</div>'
            f'<h3>{t("At the top of every page", "Her sayfanın üstünde")}</h3>{top}'
            f'<h3>{t("Severity", "Önem düzeyi")}</h3><p>{_e(t("Each rule gives points and they add up per address. Without new hits they halve every six hours.", "Her kural puan verir, puanlar adres başına toplanır. Yeni eşleşme olmazsa 6 saatte bir yarıya iner."))}</p>{levels}'
            f'<h3>{t("Result of a request", "İsteğin sonucu")}</h3>{results}')


def entries() -> list[tuple[str, str]]:
    """The pages of the chapter as listed on the left; each carries the name of its console page."""
    return [("use", t("Which page answers what?", "Hangi sayfa neye yarar?")), *((f"use-{key}", label) for key, _, label in nav() if key != "kb")]


def page(page_id: str, link) -> str | None:
    """The article for one page of the chapter, or None when ``page_id`` is not one."""
    order = entries()
    ids = [i for i, _ in order]
    if page_id not in ids:
        return None
    at = ids.index(page_id)
    if page_id == "use":
        doc = _first(link)
    else:
        key = page_id.removeprefix("use-")
        href, name = next((h, label) for k, h, label in nav() if k == key)
        v = _views()[key]
        views = "".join((f"<h3>{_e(title)}</h3>" if title else "") + _sketch(title or name, rows, parts, f"p{n}-") + _table(parts, f"p{n}-")
                        for n, (title, rows, parts) in enumerate(v["views"], 1))
        jobs = "".join(f"<dt>{_e(q)}</dt><dd>{_e(a)}</dd>" for q, a in v["jobs"])
        doc = (f'<h2>{_e(name)}</h2><p class="lead">{_e(v["lead"])}</p><p><a class="btn" href="{_e(href)}">{t("Open this page", "Bu sayfayı aç")}</a></p>'
               f'{views}<h3>{t("Common jobs", "Sık yapılan işler")}</h3><dl class="jobs">{jobs}</dl>')
    before = f'<a href="{_e(link(ids[at - 1]))}">{_e(order[at - 1][1])}</a>' if at else ""
    after = f'<a href="{_e(link(ids[at + 1]))}">{_e(order[at + 1][1])}</a>' if at + 1 < len(ids) else ""
    return f'<p class="crumb">{t("Usage", "Kullanım")}</p>{doc}<div class="pn"><span>{before}</span><span>{after}</span></div>'
