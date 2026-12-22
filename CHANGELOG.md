# Changelog

## 0.6.1 (2026-12-22)

- **Faster.** The class of a User-Agent is remembered instead of worked out several times per request. In the load test the sensor takes
  about 45% more requests as a reverse proxy and 75% more in verdict mode; `agentmirage replay` is about twice as fast.
- **Less memory on busy sites.** The requests of visitors who went quiet are dropped after ten minutes. Before, 50,000 visitors with
  30 requests each could hold about 600 MB. Scores and blocks are kept as before.
- New `tools/bench.py` measures how many requests per second a machine takes, and the README has a sizing table.

## 0.6.0 (2026-12-22)

- **Users.** The console can ask for a user name and password: local accounts, LDAP (Active Directory, OpenLDAP) and TACACS+. It stays
  open, as before, until you create the first administrator on the new Users page.
- **Permission groups** decide for every page whether it is hidden, can be viewed or can be managed. LDAP groups and TACACS+
  attributes are mapped to them.
- **Access log.** Sign-ins, opened pages, downloads, changes and refused attempts, with user and address. Filter, download as CSV or
  JSONL, or send it to the SIEM over the syslog target you have already set. The change history now names the user, too.
- `agentmirage users` lists accounts, sets a password or switches sign-in off, for when nobody can get in.
- The console can serve HTTPS itself: `AGENTMIRAGE_TLS_CERT` and `AGENTMIRAGE_TLS_KEY`. Also new: `AGENTMIRAGE_LDAP_PASSWORD` and
  `AGENTMIRAGE_TACACS_SECRET`. New dependency: `ldap3`.

## 0.5.0 (2026-12-22)

- **Management report.** A new page sums up any period of whole days in plain words: blocked attacks and bots, the change since the
  period before, types, sites, countries, times of day, organised data collection, and what needs a decision. No IP addresses.
  Print it, download it as one HTML file, or have it sent every week or month. The figures of each day are now kept for 400 days.
- **Notifications.** A new page sends attacks, data collection, findings that wait for a decision, the daily summary and the report by
  e-mail, Microsoft Teams, Slack, a signed webhook or Telegram. Each channel chooses its messages, how often attacks are
  reported, and whether IP addresses are shortened. Attacks are grouped into one message per wave.
- Telegram moved from the Settings page to the Notifications page. It works as before; its messages can now be chosen there too.
- New environment variable `AGENTMIRAGE_SMTP_PASSWORD`.

## 0.4.1 (2026-12-22)

- **Collectors that keep one pace** are now found when their headers differ, for example by a cookie that is set after the first call:
  calls are grouped by User-Agent as well as by User-Agent plus header fingerprint. In 0.4.0 a collector split into two
  signatures hid itself.
- When several browsers keep the same pace, it can be a collector with several User-Agents or a page that refreshes itself in
  some browsers. The Campaigns page shows such a finding as "waits for you"; nothing is refused until you confirm it. "Not a
  bot" ignores any finding for 30 days.
- **Knowledge base in three categories:** installation, integration and usage. The new usage guides explain every page of the
  console: a sketch with numbered sections, what each one shows, how to use it, and the common jobs. Each page links to its
  own guide next to the title.
- Fixed: the Clients page showed 25 clients under the heading "top 50".

## 0.4.0 (2026-12-22)

- **Collectors that keep one pace.** The new rule `client.same_pace` finds a collector that queries one endpoint, usually an API,
  from many home connections with a real browser. Its headers and addresses look right; the time between two calls does
  not: the same few seconds from every address, while the endpoint's other visitors ask once or whenever they are ready.
  A page that polls by itself is not mistaken for one, because then every visitor keeps the pace. The rule adds no points; the
  campaign defence (off by default) refuses such an address from its second call on. New panel on the Campaigns page.
- `agentmirage replay` finds the same in old logs and reads CSV files, such as an export of Kibana Discover.
- **Installation chapter in the Knowledge Base:** the four ways to install AgentMirage with a drawing each, what each can do, what
  happens when AgentMirage stops, and the steps from a first look at old logs to blocking.
- The nginx lines of the setup wizard now let requests pass when AgentMirage does not answer; before, nginx answered 500.

## 0.3.0 (2026-12-22)

- **Campaigns.** Many addresses that share one HTTP fingerprint and collect one part of a site page by page are now one
  row, on a new Campaigns page and on top of the overview, with its own page (hours, countries, networks, pages). The
  overview's lists leave a campaign's requests out, so it no longer hides everything else; the figures still count them.
- **Campaign defence, off by default.** The new rule `client.campaign` recognises a campaign by how it behaves, also after
  the collector completes its headers. It adds no points and only marks requests until the defence is switched on. A
  client that loaded a page like a browser is never taken for part of one.
- **Page check** (`page_check`, on by default). Every HTML page names a 42-byte picture in a `Link` header. Browsers fetch
  it, programs usually do not. The Campaigns page counts both, for clients that got in and for blocked ones. No script,
  no cookie, the page is not changed, no address is written. It needs a trap seed, a site served through the proxy and a
  Content-Security-Policy that lets the site load its own images.
- **AI bots by purpose.** 21 bots of nine companies are known by name and purpose: model training, AI search, a page a
  person asked for. Each site can pass or block each purpose, on the Bots page or with `ai_bots` in the config. Names are
  checked against the addresses the company publishes, where it does. Nothing changes until you choose; the switch for
  the crawler `openai` is replaced by these choices, and switching it off earlier still holds.
- **Reference code on the 403 page.** A blocked browser now gets a short page, in Turkish or English, with a code; other
  clients get the same text as before plus the code. The new Blocked visitors page finds the code, says why the request
  was refused, and lets the address through for 30 days with one click. Attack tools and attack attempts from it are
  still refused. Blocked clients that loaded the page like a browser are listed first, as possible mistakes. `contact`
  puts an e-mail address or a page on the 403 page.
- The highest scores of the overview list clients of the last 24 hours first.
- The daily message names collection campaigns.

## 0.2.5 (2026-12-22)

- Overview: opening one of the latest detections closes the one that was open, so the page keeps its layout.

## 0.2.4 (2026-12-22)

- **New class `fake_browser` ("Fake browser", "Sahte tarayıcı").** Scripts that send a browser's User-Agent, alone or
  from rotating addresses, used to be listed as scanners; most of them only collect pages. `scanner` now means a
  scanning tool or a hunt for `.env`, `.git` and admin panels. Scores and blocking are unchanged. Clients already
  recorded are moved on the first start. **If a firewall reads a feed with `?category=scanner`, make it
  `?category=scanner,fake_browser`** to keep getting these addresses.
- **One word for one thing, in English and Turkish.** Classes: "Scanner / probe" is now "Automated scanning" and
  "Attack payload" is "Attack attempt" (it also covers password spraying). A refused request is "Blocked" everywhere, as
  in the Result column. The Turkish texts no longer mix çatı/çerçeve, panel/ekran/konsol or süzgeç/filtre, and use
  "tarayıcı" only for a browser: a crawler is a "doğrulanmış bot", a scanner "tarama aracı".
- The change history on the Settings page names each change in words instead of an internal id.
- A test now catches f-strings that only Python 3.12 and later accept, so the console keeps starting on 3.11.

## 0.2.3 (2026-12-22)

- **The console no longer calls itself a web application firewall.** AgentMirage is a helper next to your WAF;
  the tagline, page titles, metrics help and READMEs now say so.
- **Calmer console design on every page** (`agentmirage/theme.py`): neutral surfaces, one accent colour, sentence
  case, one row of figures, no glows, gradients or animations. No script and no web font, as before.
- **Dot map.** One dot is one client, coloured by the worst level it reached. It replaces the country shading and
  the animated arcs, which drew every recent event as a live attack; `AGENTMIRAGE_MAP_HOME` is gone with them.
- **Knowledge base rewritten as documentation:** an introduction with a diagram of where AgentMirage sits, and one
  page per product (`/kb?guide=fortigate`) with steps, the values to enter and commands. The drawn vendor screens
  (whose labels ran out of their boxes) and the `?cat=` filter are gone.
- Fixed: the overview listed trapped requests as "Passed"; the game trap page drew stray lines between panels;
  the API trap description lost its path.
- Fixed: the console did not start on Python 3.11 (a quote style only 3.12 accepts in `game_page.py`).

## 0.2.2 (2026-12-22)

- **Gzip request bodies reach the upstream intact.** aiohttp decodes gzip, deflate, br and zstd
  request bodies before AgentMirage reads them, but the `Content-Encoding` header was still forwarded,
  so the upstream tried to decode plain bytes and failed (every compressed POST since 0.1.0). The
  header is now dropped for those encodings; other encodings pass through untouched.
- **AI endpoint bodies: no silent gaps.** On `ai_endpoints`, the first `limits.body` bytes of a body
  larger than the limit are now inspected (the full body is still streamed upstream). A body the
  guard could not read (an encoding the server does not decode, multipart or binary, cut at the
  limit) gets the 0-point `llm.uninspected_body` notice and a log line with the reason, so it shows
  in the console instead of looking clean.
- **LLM guard scope stated plainly.** The module and READMEs no longer claim "zero false positives";
  they say what the heuristics cover (well-known English injection phrases, dangerous MCP
  `tools/call` payloads) and what they do not (paraphrased, multilingual, encoded, indirect injection).
- **`llm.token_dos` counts per site and address**, so a client busy on one site's AI endpoint is not
  throttled on another's.
- **The header fingerprint is no longer called JA4H.** JA4H is FoxIO's (FoxIO License 1.1, patent
  pending) and our fingerprint is not compatible with it. Code, console, docs and MirageNet now say
  "header fingerprint": `fingerprint.header_fingerprint()`, `FingerprintTracker`, the `events.hfp`
  column (renamed from `ja4h` in place on start), and `fingerprint_clusters` / `fingerprint` in
  community bundles (the old `ja4h_botnets` / `ja4h` keys are still accepted on merge).

## 0.2.1 (2026-12-22)

- **Redis and syslog no longer block the proxy.** Both used blocking sockets on the event loop: an
  unreachable Redis host stalled every request for up to 2 s (4 s for a TCP syslog collector).
  Redis writes (`save_later`) and every syslog send now run on background threads; Redis reads use a
  250 ms timeout; after any failure both answer locally / drop for 30 s instead of retrying per request.
- **`client.distributed_fingerprint` only forms clusters from strong hits.** Every python-requests,
  curl or Go client shares one JA4H fingerprint, so five honest API users whose queries merely looked
  odd could each get 70 points. Only hits of 20+ points that are not low confidence count now; payload
  rules count only at high confidence and never on a site's `payload_exempt` paths; `bot.declared`
  never counts (`fingerprint.correlates`).
- Test: the MirageNet merge test no longer reads the live `community/feed.json`, which grows with every
  merged submission.
- 0.2.0 on PyPI and the `0.2.0` image were built from different commits (the tag was moved after the
  PyPI upload); 0.2.1 republishes both from one commit.

## 0.2.0 (2026-12-21)

- **JA4H HTTP fingerprinting & Cross-IP campaigns** (`agentmirage/fingerprint.py`, `agentmirage/campaigns.py`):
  computes proxy-stripped JA4H fingerprints, flags rotating-IP botnets (`client.distributed_fingerprint`),
  tracks cross-IP honeytoken reuse chains, and highlights `/24` (`/48`) subnet campaigns & JA4H clusters
  on `/clients`.
- **Deception 2.0 — Infinite fake OpenAPI / API tarpit** (`agentmirage/tarpit.py`): opt-in deterministic
  OpenAPI 3.1 + endless `next_cursor` pagination under `/api-docs/<hmac>/` (`deception.api_tarpit`).
- **AI Application Layer Guard** (`agentmirage/llm_guard.py`): per-site `ai_endpoints` protection against
  prompt injection (`llm.prompt_injection`), MCP tool abuse (`llm.mcp_abuse`), and Model DoS (`llm.token_dos`).
- **MirageNet opt-in community threat intelligence** (`agentmirage/community.py`): anonymized
  `/feed/community.json` export (no IPs, sites, or paths) and `AGENTMIRAGE_COMMUNITY_FEED` ingestion.
- **Enterprise scale & observability** (`agentmirage/redis_state.py`, `agentmirage/metrics.py`): zero-dependency
  Redis/Valkey RESP2 shared IP state (`AGENTMIRAGE_REDIS_URL`), Prometheus `/metrics` endpoint
  (optional `AGENTMIRAGE_METRICS_TOKEN`), and ready-to-import Grafana dashboard (`contrib/grafana/agentmirage-dashboard.json`).
- Modern WAF console redesign with a new shield+mirage SVG logo, categorized dark-slate sidebar,
  full-text log search (`q`), method/status filters, quick-filter chips, and CSV/JSONL export
  (`/events/export.csv`, `/events/export.jsonl`).
- Real-time Syslog / SIEM export (`agentmirage/syslog_out.py`: CEF, RFC 5424 and JSON over UDP/TCP)
  and HMAC-SHA256 signed active-response webhooks (`agentmirage/webhook.py`: `ip.blocked` / `ip.unblocked`),
  both configurable live from **Settings & SIEM** with built-in test buttons.
- In-console **Knowledge base (`/kb`)** with SVG UI mockups, architecture diagram, and pre-filled
  step-by-step playbooks; companion scripts and manifests under `contrib/` (Wazuh decoders/rules,
  `nftables`, HAProxy Runtime API, Cloudflare IP List, AWS WAFv2 IPSet, Kubernetes NGINX Ingress & Envoy).
- Blocklist feed enhancements: IPv4/IPv6-only endpoints (`/feed/blocked-v4.*`, `/feed/blocked-v6.*`),
  `?category=` and `?source=` filters, and `ETag` / `304 Not Modified` support.
- Proxy & edge hardening: chunked (`Transfer-Encoding: chunked`) POST/PUT/PATCH body inspection in both
  engines, WebSocket pass-through, streaming static files (`web.FileResponse`), conditional
  `Accept-Encoding: identity`, single-transaction SQLite writes (`record_and_save`), batched `replay --db`
  commits, counter recovery on transient DB write errors, `store.close()` on cleanup, strengthened ReDoS
  validator, configurable timezone (`AGENTMIRAGE_TZ`), optional console auth (`AGENTMIRAGE_ADMIN_TOKEN`),
  and Docker `HEALTHCHECK`.
- Edge sensor parity: cross-site honeytokens (`AGENTMIRAGE_SITES`), `AGENTMIRAGE_BOTS`, and
  `AGENTMIRAGE_PAYLOADS=refuse` with `AGENTMIRAGE_PAYLOAD_EXEMPT`.
- Detection, from the 2026-12-21 staging test and an OWASP review: `scanner.legacy_browser_ua` (dirb, w3af),
  `client.spoofed_browser` (a browser User-Agent without Accept-Language, refused on `bots: block` sites),
  more scanner names, payload rules for NoSQL injection, XXE, CRLF, PHP wrappers, prototype pollution,
  deserialization and the Next.js middleware bypass (CVE-2025-29927), `probe.exploit_paths`,
  `api.oversized_page`, `behavior.auth_failure_spray`; `.env` and `.git` probes match in any folder.
- New op `missing_header` and per-signature `ua_families` in the catalog (both engines).
- Site option `payloads: refuse` with `payload_exempt` paths: attack payloads refused at the first request.
- Every rule maps to OWASP Top 10:2025, API Security Top 10:2023 and OAT (`owasp`), shown in docs/OWASP.md
  (`agentmirage export owasp`) and in exported rules.
- Blocklist feed for load balancers, firewalls and cloud WAFs (`/feed/blocked.txt|.nginx|.json` on the console).
- `export modsecurity --action crs` (OWASP CRS anomaly scoring plugin), `export haproxy`; Envoy/Istio and HAProxy
  in INTEGRATION.md.
- Screenshots in the README, taken from a demo database (`tools/demo.py`, `make demo`, `make screenshots`):
  a week of synthetic traffic scored by the real sensor, so the console can be tried without a site.
- Console: the 7-day event timeline is labelled by date instead of repeating the same hour; small countries
  that are not on the map (Singapore, Hong Kong...) are named in the country table; the game trap's tables
  no longer wrap durations.

## 0.1.0 (2026-12-21)

First public release.

- Reverse-proxy sensor with signatures, behaviour rules and deception traps (HTML comment,
  robots.txt, decoy `.env` with honeytoken, optional game trap); observe and block modes.
- Verdict port for nginx `auth_request`, Traefik ForwardAuth and Caddy `forward_auth`.
- Cloudflare Workers port of the same engine, kept in step by shared test vectors.
- Log replay, rule export for ModSecurity/Coraza, nginx and other WAFs, setup wizard.
- SOC console, daily Telegram digest, bot policies (`allow`, `hostile`, `block`), shared-address
  handling, privacy-preserving traffic counts.
