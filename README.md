# AgentMirage

**Detect, and once tuned block, AI-driven attack tooling in front of your web services.**

[Türkçe](README.tr.md)

In 2026 open-source agent frameworks such as **ARTEX, Cairn, PentAGI, HexStrike AI and
CyberStrikeAI** moved from research into real intrusions. They chain scanners, write
their own exploits and keep going at machine speed. AgentMirage is an awareness project and a
practical sensor: it shows you whether they are already knocking, and gives you a way to
stop them.

> Status: 0.6.1, active development. Runs in production in front of a few small sites. Expect the
> rule catalog to change often.

> **How this was built.** Most of the code, rules and documentation were written by an AI
> coding assistant (Anthropic's Claude) working under the maintainer's direction. The maintainer
> chose what to build, runs it in production and checks the results. Every rule cites a public
> source and must pass the shared test vectors in both engines, but treat the catalog as a
> starting point: run it over your own logs (`replay`) and in observe mode before you block.

![The AgentMirage console: a week of traffic, a dot map of clients by severity, the latest detections and events over time](docs/img/overview.png)

<details>
<summary>More screenshots: events & search, clients & fingerprint campaigns, game trap, settings & SIEM, knowledge base, one client</summary>

**Events & log search.** Full-text search across path, User-Agent, IP, rule and site, quick-filter presets, method/status filters, and one-click CSV/JSONL export.

![Event log with search bar, quick filters, CSV/JSONL export and the result of each request](docs/img/events.png)

**Clients, `/24` campaigns & fingerprint clusters.** Rotating-IP botnets sharing one HTTP header fingerprint and coordinated subnet bursts grouped above the risk-scored client list.

![Clients page showing coordinated subnet campaigns, rotating-IP fingerprint clusters, and riskiest clients](docs/img/clients.png)

**Collection campaigns.** One collector behind hundreds of addresses, shown as one, and how many clients load a page like a browser.

![Campaigns page with two collection campaigns, the page check per site and the campaign defence switch](docs/img/campaigns.png)

**Game trap.** Blocked tools are sent to a fake operator sign-in whose target cannot be reached. The
console shows who is playing right now, for how long, and whether a script or a model picks the moves.

![Game trap page with one agent playing live and four players over the week](docs/img/game.png)

**Management report.** A period in plain words with charts and the change since the period before, free of IP addresses; print it, download it as one HTML file, or have it sent each week or month.

![Management report for seven days: a summary in words, key figures, a chart per day and the types of attack](docs/img/report.png)

**Notifications.** Attacks, collectors and findings that wait for a decision, by e-mail, Microsoft Teams, Slack, webhook or Telegram.

![Notifications page with four channels, the mail server, the scheduled report and the recent deliveries](docs/img/notifications.png)

**Users and access log.** Local, LDAP and TACACS+ sign-in, permission groups per page, and a log of who did what in the console.

![Permission groups: for every page of the console a choice of hidden, view or manage](docs/img/users.png)

![Access log with sign-ins, changes and refused attempts, filters and the SIEM setting](docs/img/access-log.png)

**Settings & SIEM.** Live toggles for mode, the endless API trap, MirageNet community intel, Prometheus `/metrics`, Syslog/SIEM (CEF/RFC 5424/JSON), and HMAC-signed webhooks.

![Settings and SIEM page with Syslog export, active response webhook, endless API trap, and MirageNet controls](docs/img/settings.png)

**Knowledge base (`/kb`).** Three categories. *Installation*: which way fits you, and the road from a test to blocking. *Usage*: every console page explained section by section. *Integration*: one guide per product, with steps, the values to enter and commands that already carry your console's address: FortiGate, Palo Alto, pfSense/OPNsense, Cloudflare, AWS WAF, HAProxy, nginx/K8s/Envoy, `nftables`, and Wazuh.

![Installation chapter: four ways to install AgentMirage, each with a drawing, and what each can do](docs/img/install.png)

![Knowledge base: where AgentMirage sits next to a WAF, and the guides for installation, integration and usage](docs/img/kb.png)

**One client.** A HexStrike agent: refused at the first request, then trapped by the game.

![One client: an AI attack framework that was blocked and then played the game trap](docs/img/client.png)

The screenshots come from a demo database of synthetic traffic, scored by the real sensor
(`tools/demo.py`); the addresses are from documentation ranges.
</details>

## What it does

Every request gets points from three layers; points add up per client IP and halve every
6 hours. At 25 the client is *watched*, at 60 *suspect*, at 100 *blocked* (block mode
keeps it blocked for 24 h).

| Layer | Examples |
|---|---|
| **Signatures** | framework User-Agents and payload markers (HexStrike, CyberStrikeAI, ARTEX forks), the scanners they drive (sqlmap, nmap NSE, ffuf, nuclei...), SQLi / XSS / SSTI / SSRF / out-of-band callback payloads, `.env` and `.git` probes, plus optional **LLM / MCP endpoint guard** (`ai_endpoints`: well-known English prompt-injection phrases, MCP tool calls carrying shell or traversal payloads, OWASP LLM10 token DoS; a heuristic first line, not a substitute for tool authorisation in the app — bodies it could not read are marked `llm.uninspected_body`) |
| **Behaviour** | 3+ client types from one IP within a minute, burst-then-pause rhythm (the model thinking), 404 sprays, API spec fetch followed by a path spray, retry-until-200, several attack classes in one session, **HTTP header fingerprinting** (catches rotating-IP botnets sharing one HTTP stack) and **cross-IP campaign correlation** (`/24` subnet bursts & honeytoken chains) |
| **Deception** | a path planted only in an HTML comment, a path listed only in `robots.txt`, a decoy `/.env` with a honeytoken recognised across all sites, an optional **endless API trap**: a fake OpenAPI document (`/api-docs/<hmac>/`) with endless pagination, and an optional **game trap**: a fake operator sign-in that asks for a score nobody can reach |

Why not just block names? Because names only catch default installs. PentAGI's UA never
reaches targets, Cairn has no marker at all (it drives Claude Code / Codex inside Kali), ARTEX
is forked and renamed. The behaviour and deception layers are what catch the rest.

**What it cannot do:** a careful operator who rotates IPs, paces like a human and avoids the
traps will get past a per-IP view. AgentMirage raises the cost of automated attacks; it is not a
complete WAF. Keep your WAF, patches and authentication.

## Start in one minute: look at your existing logs

No installation in front of anything. The same engine runs over your access logs:

```bash
pipx install agentmirage                                    # or: pip install agentmirage
agentmirage replay /var/log/nginx/access.log*                # combined or JSON lines, .gz ok
agentmirage replay --ip-from x_forwarded_for --trusted 10.0.0.0/8 lb-access.log   # behind a load balancer
agentmirage replay kibana-export.csv                         # a CSV export of Kibana Discover
```

You get the clients that would have been watched, suspected or blocked, the AI framework
markers seen, and the rules that fired. Add `--db replay.sqlite3` and open the results in the
console with `agentmirage admin --db replay.sqlite3 --host 127.0.0.1`.

## See the console first

No site and no Docker needed: build a week of synthetic traffic (scored by the real sensor) and open the
console on it.

```bash
git clone https://github.com/L4zyK0ala/AgentMirage && cd AgentMirage
pip install -r requirements.txt
python tools/demo.py build && python tools/demo.py serve      # then open http://127.0.0.1:8140
```

## Setup wizard

```bash
agentmirage setup            # asks in Turkish if your locale is Turkish; --lang en|tr to choose
```

| Scenario | For | What you get |
|---|---|---|
| `tunnel` | apps behind Cloudflare Tunnel or another connector container | Docker Compose joining the tunnel's network, sensor config, secrets, steps |
| `reverse-proxy` | your own nginx / Caddy / HAProxy / load balancer in front | Docker Compose on a local port, nginx snippet, trusted proxy chain |
| `forward-auth` | nginx, Traefik or Caddy keeps the traffic and only asks AgentMirage | Docker Compose with a verdict port, an `auth_request` / ForwardAuth / `forward_auth` snippet |
| `workers` | sites already on Cloudflare, no server of your own | Wrangler configs for the central Worker and one gateway per site |
| `replay` | trying it out, audits, large estates | a script that analyses your logs, optional console database |
| `waf-export` | you already run ModSecurity/Coraza, nginx/OpenResty, FortiWeb, F5... | ModSecurity rules, an nginx `map`, a regex list for custom WAF signatures |

Files go to `deploy/` (git-ignored); nothing is overwritten without `--force`. `--answers
file.yaml` replays a saved set of answers without questions (`--save-answers` writes one).

## Plugging it into what you already run

Do not want another hop in front of your app? **Verdict mode** lets nginx (`auth_request`),
Traefik (ForwardAuth) or Caddy (`forward_auth`) ask AgentMirage about each request and get 200 or
403 back; your proxy keeps the traffic. For Caddy:

```caddyfile
shop.example {
    forward_auth 127.0.0.1:8081 {
        uri /verdict
    }
    reverse_proxy app:3000
}
```

It has no traps and cannot see response codes, so it catches less than the reverse proxy. The
trade-offs, the nginx and Traefik versions, Workers and WAF export are in
[docs/INTEGRATION.md](docs/INTEGRATION.md).

## Larger infrastructures

A sensible order for an ISP, a hosting company or any multi-node setup:

1. **`agentmirage replay`** over a week of logs from the load balancers. Zero risk; shows whether there
   is anything to act on.
2. **`agentmirage export`**: put the high-confidence signatures into the WAF you already run, in log-only
   mode first (`--action pass`).
3. The **sensor** in observe mode behind the existing proxy chain (`reverse-proxy` scenario,
   `client_ip.header: x-forwarded-for` with your balancers as `trusted_proxies`).

For multi-node setups, set `AGENTMIRAGE_REDIS_URL` (e.g. `redis://:pass@redis:6379/0`) to share
per-IP scores and block windows across proxy instances via the built-in zero-dependency RESP2
client. Writes go through a background thread; if Redis is unreachable the node answers from
local memory and retries after 30 s, so an outage never slows requests down.

### Sizing

One sensor process uses one processor core. Measured with [`tools/bench.py`](tools/bench.py) on one core of a 2017 desktop processor
(Intel i5-7600T), 12 KB pages, 50,000 visitor addresses, 1% scanners:

| Mode | Maximum per process | Processor time per request | Added wait at 700 req/s (median / 99%) | Plan with |
|---|---|---|---|---|
| Verdict (your proxy asks) | 1,700 req/s | 0.6 ms | 1.7 / 4.9 ms | 1,000 req/s |
| Reverse proxy (carries the traffic) | 980 req/s | 1.0 ms | 2.2 / 6.3 ms, upstream included | 600 req/s |

What that means for a site, planned for a peak of 2.5 times the average:

| Average load | Requests per day | Sensors, verdict | Sensors, reverse proxy | Server for verdict mode | Disk for 30 days |
|---|---|---|---|---|---|
| 20 req/s | 1.7 million | 1 | 1 | 1 vCPU, 1 GB RAM | 5 GB |
| 100 req/s | 8.6 million | 1 | 1 | 2 vCPU, 2 GB RAM | 10 GB |
| 300 req/s | 26 million | 1 | 2 | 2 vCPU, 2 GB RAM | 20 GB |
| 1,000 req/s | 86 million | 3 | 5 | 4 vCPU, 4 GB RAM | 50 GB |

The server also runs the console. Give each sensor up to 1 GB of RAM: it holds the recent requests of up to 50,000 visitors, the
counters of the day and the last hour for the campaign checks. Only requests that match a rule are written to disk, about
1 KB each; the disk column assumes 1% of all requests.

* **Count requests, not megabits.** The request rate decides; in verdict mode the pages do not pass through the sensor at all.
* **Leave out static files.** In verdict mode, do not ask for images, scripts and style sheets (`auth_request off;` in their nginx
  `location`). On many sites that halves the load.
* **Several sensors:** send each visitor to the same one (nginx: `hash` on the client address with `consistent`), or share the scores through
  `AGENTMIRAGE_REDIS_URL`. Each sensor has its own database, and a console shows one database; bring them together in your SIEM.
* **Not a shield against floods.** An address that sends thousands of requests in ten minutes costs several times the processor time
  per request (3 ms in a test with four such addresses). Keep the rate limit of your load balancer or WAF in front.
* Every 30 seconds the campaign checks hold the sensor up for a moment: about 0.3 s at 300 req/s, 0.8 s at 800 req/s per sensor.
* **Logs:** `agentmirage replay` reads about 4,000 lines per second, so a million lines take about four minutes.

Hardware differs, so measure yours: `python tools/bench.py`, or `python tools/bench.py --rate 300` for the answer times at your own load.

## Shared addresses

Requests from other people's Cloudflare Workers all arrive from one address. AgentMirage does not add
up points for it or block it as a whole; in block mode it refuses the bad requests one by one
(`shared_addresses` in `agentmirage/rules/catalog.yaml`).

## Bots

A site can refuse every client that says it is automated (`bots: block` under the site in the
config): "…bot/2.1", "python-requests", "curl/8", an empty User-Agent. Search crawlers
pass only from their operator's own addresses: Google, Bing, Apple and DuckDuckGo publish
theirs, Yandex is checked by reverse DNS. The admin container keeps that list (`crawlers.json`
next to the database); the proxy needs no internet access. Link previews (Telegram, WhatsApp,
Slack, …) pass on the User-Agent alone. A verified crawler is never scored, on any site; a copy of
its User-Agent from another address is a declared bot. The list is `agentmirage/rules/bots.yaml`.
The address of a refused bot is closed for 24 hours on that site only. A request for `.env`, `.git`
or an admin panel is refused there too, at the first request and whatever the User-Agent; if the site
does run WordPress or another such panel, turn `probe.admin_panels` off for it.

**AI companies' bots** are sorted by what they collect a page for, as each company states it: model
training, AI search, or a page a person asked for. Each site can pass or block each purpose, on the Bots
page or in the config; without a choice they follow the bot policy (OpenAI's pass, from OpenAI's addresses).

```yaml
sites:
  example.org:
    bots: block
    ai_bots: {training: refuse, search: pass, user: pass}
```

Most of these companies publish their bots' addresses, and a copy of the name from elsewhere is refused. Meta and
Keenable do not, so their bots can only be let in by name; they stay scored by what they do. A blocked AI
bot can still read `robots.txt`.

An API's real clients are programs too, so use `bots: hostile` there. curl, Python and an empty
User-Agent pass; attack tools (sqlmap, Nuclei, ffuf, ...), copies of a crawler's User-Agent and
requests for `.env`, `.git` or an admin panel are refused at the first request. SQL or XSS in a
query is only scored: a reputation API is asked about hostile URLs by honest clients. A bot that
looks like an ordinary client is not recognised. The Bots page therefore counts all requests per
kind of client, without keeping addresses, so you can see whether someone copies the data.

Check one client: `agentmirage crawlers --check "<User-Agent>" <IP>`.

## Wrong blocks and collection campaigns

**A blocked visitor sees a reference code.** Set `contact:` under a site to show an e-mail address or a page
next to it. Enter the code on the console's Blocked visitors page to see what was refused and why, and let the
address through with one click.

**The page check** tells browsers from programs that copy one. Every HTML page names a tiny picture in a
`Link` header; browsers fetch it, scripts usually do not. The console shows how many clients did, and lists blocked
ones that did as possible mistakes. It needs a Content-Security-Policy that allows the site's own images
(`img-src 'self'`), and a real browser driven by a script passes it. Turn it off with `page_check: false`.

**A collection campaign** is one collector behind hundreds of addresses, each asking for a page or two. Blocking the
addresses helps little, because most never come back. The Campaigns page shows it as one row. With the campaign defence
switched on (it is off by default), block mode refuses its requests by behaviour; a visitor who loaded a page like a
browser is never refused by it. Leave it on "only mark" for a few days and look at the possible mistakes first.

**A collector that keeps one pace** queries one address of your site, usually an API, through hundreds of home
connections and with a real browser. Headers and addresses give nothing away, but every address asks again after
the same few seconds. AgentMirage compares that with the endpoint's other visitors (rule `client.same_pace`) and, with the
campaign defence on, refuses such an address from its second call on. When several browsers keep the pace it may also be a
page of yours that refreshes itself, so that finding waits for your confirmation. The rule is not in the edge sensor
(Cloudflare Workers), and several proxies do not share what they saw. `agentmirage replay` finds them in old logs too.

## The console

`agentmirage admin` serves the console: an overview with a dot map of where scored clients
come from (one dot per client), a searchable event log with quick filters and one-click **CSV / JSONL export**, one page
per client, rules, bots, proposals, the game trap, an in-console **Knowledge base (`/kb`)** with
installation, integration and usage guides, and settings. It is also where you change things
without a restart: block or observe mode, the allow list, blocking an address by hand or resetting
its score, turning rules off per site, the bot policy per site, which crawlers pass, and **real-time
Syslog / SIEM export**. Changes go to `settings.json` next to the database, the proxy applies them
within 15 seconds, and each one is kept in a history with the time and the address it came from.
The config file stays the starting point.

Bind the console to a private address (home LAN or VPN), and switch sign-in on where others can
reach that address ([Users and the access log](#users-and-the-access-log)). It
accepts a change only from its own page (same Origin, a per-process form token) and answers only to
an IP address or `localhost` as Host, so a web page you visit cannot change settings or read the
console through DNS rebinding. If you reach it by a name, list it in `AGENTMIRAGE_CONSOLE_HOSTS`.
No JavaScript, strict CSP, every logged value escaped. Set `AGENTMIRAGE_TZ` (IANA name such as
`UTC` or `Europe/Berlin`, or `UTC±HH`, default `UTC+3`) to control the console clock and daily
rollover.

### Users and the access log

Out of the box the console has no sign-in. Create the first administrator on the **Users** page and
it asks for a user name and password from then on.

* **Ways to sign in:** local accounts, **LDAP** (Active Directory, OpenLDAP, FreeIPA; LDAPS or
  STARTTLS with a checked certificate, never in the clear) and **TACACS+**. Local accounts always
  work, so keep one for the day the directory is down.
* **Permission groups** set every page to *hidden*, *view* or *manage*. A hidden page is missing
  from the menu and refused by address; whoever only views gets no working buttons. LDAP groups and
  TACACS+ attributes such as `priv-lvl=15` are mapped to permission groups; somebody who matches
  none does not get in. *Try a sign-in* shows what the directory answers.
* **Access log:** sign-ins, opened pages, downloads, changes and refused attempts, with user and
  address, for 90 days to two years. Filter it, download it as CSV or JSONL, and send it to the
  SIEM over the syslog target of the Settings page.
* **Locked out?** On the server, `agentmirage users passwd NAME` sets a password (an unknown name
  becomes an administrator) and `agentmirage users login-off` removes the sign-in. In Docker:
  `docker compose exec admin python -m agentmirage users passwd NAME`.

Passwords should not cross the network readable: give the console a certificate with
`AGENTMIRAGE_TLS_CERT` and `AGENTMIRAGE_TLS_KEY` (paths inside the container, readable by its user),
or put it behind HTTPS; behind a reverse proxy the log shows the proxy's address. Users, groups and
directory settings are in `accounts.json` next to the database, readable by its owner only, with
passwords as scrypt hashes. `AGENTMIRAGE_LDAP_PASSWORD` and `AGENTMIRAGE_TACACS_SECRET` keep those
two secrets out of the file. TACACS+ itself protects passwords only weakly (MD5); use it on a
management network. SAML, OpenID Connect, RADIUS and a second factor are not built in.

`AGENTMIRAGE_ADMIN_TOKEN` still works: without accounts it protects the whole console (HTTP Basic
Auth or Bearer), and with accounts it is the way in for scripts, with every right. `/healthz`,
`/metrics` and `/feed/` never ask for a sign-in; the last two have tokens of their own.

### Notifications and the management report

On the **Notifications** page you add channels: **e-mail** (SMTP), **Microsoft Teams** (a Workflows
webhook), **Slack** (an incoming webhook), a **webhook** of your own (JSON, HMAC-signed) and
**Telegram** (`TELEGRAM_BOT_TOKEN` and `TELEGRAM_CHAT_ID` in the environment). Each channel chooses
its messages: attacks (all, or only AI tools and break-in attempts), data collection, findings that
wait for a decision, the game trap, the daily summary at 09:00 and the management report.

Attacks are grouped, so a wave from a thousand addresses is one message; the next one waits 15
minutes, an hour or four hours. Messages can contain client addresses, which leave your network with
them; choose shortened addresses per channel if they should not. Mail passwords and webhook
addresses are kept in `channels.json` next to the database, readable by its owner only, and never
shown again; `AGENTMIRAGE_SMTP_PASSWORD` keeps the mail password out of that file. Set
`AGENTMIRAGE_CONSOLE_URL` to get links to the console.

The **Management report** page covers any period of whole days up to a year. The figures of each day
are kept for 400 days in `days.json`, without addresses, so reports reach further back than the 30
days of recorded requests. History starts with the days that are still in the database when you
update.

The map uses country outlines from Natural Earth (public domain; `tools/build_worldmap.py`).

## SIEM, Syslog and firewall feeds

* **Real-time Syslog export:** stream every scored event over **UDP** or **TCP** in **CEF**,
  **RFC 5424** or **JSON** format to Splunk, Wazuh, Graylog, QRadar, ELK or rsyslog. Configure it
  live from **Settings & SIEM** (including a *Send test event* button), in YAML (`syslog:`), or via
  `AGENTMIRAGE_SYSLOG_HOST`, `AGENTMIRAGE_SYSLOG_PORT`, `AGENTMIRAGE_SYSLOG_PROTO`,
  `AGENTMIRAGE_SYSLOG_FORMAT` and `AGENTMIRAGE_SYSLOG_MIN_LEVEL`.
* **The console's own access log** goes to the same target if you want it: sign-ins and changes, or
  everything (**Access log → SIEM and storage**). CEF entries carry the product name
  `AgentMirage Console` and event ids such as `console.login`.
* **Blocked IP feeds:** the console serves active global blocks at `/feed/blocked.txt` (and
  IPv4/IPv6-only `/feed/blocked-v4.txt`, `/feed/blocked-v6.txt`, with `?category=` filtering and
  `ETag`/`304` support) for FortiGate, Palo Alto EDL, pfSense/OPNsense, `nftables` and HAProxy,
  `/feed/blocked.nginx` for nginx `geo`, and `/feed/blocked.json` for AWS WAF / Cloudflare scripts;
  optionally protected with `AGENTMIRAGE_FEED_TOKEN`.
* **Active response webhook:** pushes an immediate HMAC-SHA256 signed JSON `POST` (`ip.blocked` /
  `ip.unblocked`) from **Settings & SIEM** for instant Cloudflare, AWS WAF, firewall API or SOAR
  (n8n / Shuffle) automation.
* **Step-by-step product playbooks & scripts:** see [docs/INTEGRATION.md](docs/INTEGRATION.md#step-by-step-product-playbooks)
  and [`contrib/`](contrib/) for FortiGate, Palo Alto, pfSense/OPNsense, Cloudflare, AWS WAF,
  HAProxy, nginx, Kubernetes NGINX Ingress / Envoy, `nftables` and Wazuh.
* **Prometheus `/metrics` & Grafana:** scrape `/metrics` on the admin server (optionally protected
  with `AGENTMIRAGE_METRICS_TOKEN`) for refusal rates, rule hits, active blocks, and estimated AI
  tokens/seconds wasted in the game trap and the endless API trap; import
  [`contrib/grafana/agentmirage-dashboard.json`](contrib/grafana/agentmirage-dashboard.json).
* **MirageNet (GitHub-hosted community intel):** every AgentMirage instance automatically follows
  [`community/feed.json`](community/feed.json) via `feeds.yaml` so vetted community markers appear
  on the **Proposals** page. To contribute your anonymized findings (never IPs, sites or paths),
  click **Share on GitHub** under **Settings & SIEM** — maintainers add `approved-intel` and
  GitHub Actions merges it automatically.
* **OWASP coverage:** see [docs/OWASP.md](docs/OWASP.md) for the rule mapping to OWASP Top 10:2025,
  API Security Top 10:2023 and Automated Threats (OAT).

## Keeping up with new frameworks

New AI attack frameworks appear every month, and the existing ones change their markers. The
admin container runs a feed watcher about once a day (`agentmirage/feeds.py`, sources in
`agentmirage/rules/feeds.yaml`):

* **Indicator lists.** Published User-Agent lists, such as the one in
  [ThreatDefence/agentic-attack-detections](https://github.com/ThreatDefence/agentic-attack-detections).
* **Framework repositories.** The first run notes each repository's newest commit; later runs
  read only the lines new commits add to code files, looking for User-Agent strings.
* **New frameworks.** GitHub searches list repositories above a star count that nobody watches
  yet. "Watch repo" adds one to the repositories above.

Everything is read as text and matched with fixed patterns. No model reads it and nothing from it
runs. Nothing is applied on its own either: each finding is a proposal on the console's
**Proposals** page. Findings too generic to be a safe marker are filtered out with the reason,
and these cannot be approved:

* too short or without a distinctive word,
* only browser or library words,
* part of an ordinary User-Agent,
* already covered by the catalog,
* rated low confidence by the source,
* naming a real assistant such as Claude-User or codex_cli_rs (it would refuse that product's
  users).

Approving a proposal adds a contains-marker to `settings.json`, at 100, 60 or 25 points. The proxy
applies it within 15 seconds, and "Remove" takes it back out. "Seen" counts matching clients in
the recorded requests, but only scored requests are recorded. A 0 there does not prove a marker is
harmless.

Approved markers live in `settings.json` and reach only the local proxy. To keep one for good and
give it to the edge sensor, add it to `catalog.yaml`.

The daily digest adds one line when proposals wait. The watcher uses about 20 GitHub API calls a
run, which is within the unauthenticated limit; `GITHUB_TOKEN` in the admin environment is used if
set.

## Privacy

IP addresses are personal data (GDPR, KVKK). AgentMirage stores only requests that added points:
IP, path (never the query string), status, User-Agent, country, rule ids and score. Retention
is 30 days by default (`retention_days`), per-IP state is dropped after two quiet days. Plain
visitors leave no record.

## Development

```bash
make venv && make test          # catalog check, Python tests, JS tests
python -m agentmirage match --ua 'HexStrike-HTTP-Framework/1.0' --path /login
```

- `agentmirage/rules/catalog.yaml` is the single source of truth; every rule cites public sources.
  After editing it run `make compile`.
- `agentmirage/rules/test_vectors.yaml` holds shared vectors. The Python engine and the JavaScript
  port (`edge/src/engine.js`) must both pass every one.
- New indicators are welcome as pull requests with their public source; see
  [CONTRIBUTING.md](CONTRIBUTING.md).

See [docs/DESIGN.md](docs/DESIGN.md) for the architecture and [SECURITY.md](SECURITY.md)
for reporting vulnerabilities.

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
