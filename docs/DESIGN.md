# AgentMirage design

## One catalog, several sensors

```
agentmirage/rules/catalog.yaml ──compile──► edge/src/generated/rules.json
        │                                        │
        ▼                                        ▼
 Python engine (agentmirage/engine.py)        JS engine (edge/src/engine.js)
   ├─ agentmirage serve    local reverse proxy     ├─ site Worker / gateway
   ├─ agentmirage replay   offline log scoring     └─ agentmirage-core Worker (Durable Object per IP, D1)
   └─ agentmirage export   ModSecurity / nginx map / regex list
```

Both engines run `agentmirage/rules/test_vectors.yaml`; a change in one without the other fails
the tests. Regexes are restricted to the subset Python and JavaScript read the same way, and
the validator rejects nested quantifiers (attacker-controlled input, ReDoS).

## Scoring

* A request's signature hits, the sensor's trap hits and the behaviour rules evaluated on the
  client's sliding window each add their points, at most once per rule per 10 minutes.
* Points halve every 6 hours. Levels: watch ≥ 25, suspect ≥ 60, block ≥ 100.
* Reaching block opens a 24 h block window, so a client at exactly 100 points stays blocked
  while its points decay.
* A declared bot (`bot.declared`) is the exception to both: its 100 points count for that request only, and its 24 h
  window is kept per site. Attackers stay locked out everywhere; someone who opened the site with curl does not lose
  the API next to it.
* On a site with `bots: hostile` or `bots: block`, one request that matches a rule in `hostile_rules` is refused whatever the score.
* On a site with `bots: block` the same holds for `block_rules` (a script claiming to be a browser), and on a site with
  `payloads: refuse` for `strict_rules` (attack payloads), except under its `payload_exempt` paths.
* `traffic_daily` counts every request per day, site and kind of client, and how many clients reached 1, 10, 100, 1,000
  and 10,000 requests that day. The counts per address stay in memory for the current day.
* `client.campaign` (`campaigns.py`) marks requests of a collection campaign: within an hour, 20+ addresses with one header
  fingerprint, at most 3 requests each, 80% of the requests for different pages, 80% in one part of the site. Honest
  visitors from a search engine look the same, so it also takes one of two signs: 80% of the requests triggered a strong
  rule, or at most 5% of the clients passed the page check. The second counts only after five clients with the same
  browser engine have passed the check on that site, so a policy or a browser that blocks the picture cannot turn
  visitors into a campaign. The rule scores 0 and refuses only with the campaign defence on and never a client that
  passed the check, so a visitor caught on the first page gets in after a reload.
* `client.same_pace` (`pace.py`) compares the time between two calls of one address to one endpoint. A group keeps one pace when
  20+ addresses called again within the hour and 80% of the gaps lie between 0.6 and 1.6 times the group's median (2 s to
  3 min). Calls are grouped by User-Agent; a User-Agent that keeps no pace is looked at again by header fingerprint, which finds a
  collector that borrowed a common one. The group is a collector when at most 40% of the other visitors' gaps, of which there
  must be 20, lie there too. If they do, but no longer once the other groups with one pace are left out, the finding waits
  for a person: a collector with several User-Agents and a page that refreshes itself in some browsers look the same. An
  address is refused when it calls again at the pace, then for an hour after its last call; its first call passes, so a
  visitor with the same browser is not affected.
  Known limits:
  * A new address for every call, pauses drawn from a wide range (5 to 30 s; 8 to 20 s is found), and an endpoint that nobody
    else uses are not found. With few other visitors it takes longer, over half an hour in a quiet one.
  * A page that refreshes itself in one browser only looks like a collector. Look at the finding before you switch the
    campaign defence on; "Not a bot" ignores it.
  * The groups live in the proxy's memory. A restart forgets them, and Redis does not share them: behind several proxies
    each one sees only its part of a collector. The edge sensor (Cloudflare Workers) does not have this rule.
* The page check (`pagecheck.py`) is a `Link: <...>; rel=preload; as=image` header on HTML pages and an `<img>` on the 403
  page. The site's own files would not do: a CDN answers those without asking the proxy. It is easy to fake for someone
  who reads this; it raises the cost, and it measures mistakes.
* AI bots are refused by purpose per request, without a block window: one company sends all its bots from the same
  addresses.
* `passes` (console, 30 days) lifts the block window, `block_rules` and the bot policy for one address (a /64 for IPv6),
  not `hostile_rules`, `strict_rules` or a request that scores 100 on its own.
* A client's category is the most specific one any of its hits carries:
  `ai_framework > ai_agent > attacker > scanner > recon > fake_browser`. `fake_browser` is a script that sends a
  browser's User-Agent and did nothing worse, usually a scraper; `scanner` is a scanning tool or a hunt for `.env`,
  `.git` and admin panels.
* **Shared addresses** (`shared_addresses` in the catalog) are the exception. Every Cloudflare Worker that calls another
  customer's zone arrives as `2a06:98c0:3600::103`, so one bad Worker would lock out all the others. There, points do not
  add up, no block window opens and the behaviour rules are off (they would mix unrelated clients). Instead block mode
  refuses a single request whose own hits reach 20 points, or that asks for an admin panel. The traps still answer. The
  price: a slow guesser behind such an address is refused only for the requests that match a rule.

## Local sensor (`agentmirage serve`)

```
tunnel / CDN / load balancer ──► agentmirage proxy ──┬─► upstream app (http://...)
                                                └─► static folder
                                       │
                                       └─► SQLite (scored events, clients, per-IP state)
                                               ▲
                              agentmirage admin ────┘ read-only: console, daily digest
```

* **Client IP**: `client_ip.header` is `cf-connecting-ip`, `x-forwarded-for`, `x-real-ip` or
  `none`; it is believed only when the connection comes from `client_ip.trusted_proxies`.
  X-Forwarded-For is walked right to left and trusted hops are skipped, so a client cannot
  plant an address. The upstream receives the result in all three headers.
* **Observe mode** changes no real response except the trap comment before `</body>`, the page check's
  `Link` header and one extra robots.txt group. **Block mode** answers 403 with the agent notice.
* **Static sites** are served like Cloudflare Workers static assets (`_headers`, trailing-slash
  handling, `404.html`); `_headers` is re-read when it changes.
* **Separation** (compose files from the wizard): the proxy has no published admin port; the
  admin container opens the database read-only, is the only part with a way out (notifications) and
  binds to the address you choose. Both run read-only, without capabilities.
* **Honeytokens** of every site are checked on every site: loot from one decoy used against
  another service still counts.

## Verdict port (`serve --verdict-port`)

The same sensor answers forward-auth questions from nginx `auth_request`, Traefik ForwardAuth or
Caddy `forward_auth` on a second port. `Forwarded` (proxy.py) rebuilds the original request from
`X-Forwarded-Uri / -Method / -Host` (or `X-Original-*`), drops the asking proxy's own headers and
goes through the same `answer()` as a proxied request, with traps off and 200 instead of the
upstream's response. A question from outside `trusted_proxies` gets 500 rather than scoring the
proxy itself. Sites without `upstream` or `static` are only judged; on the proxy port they answer
502. Details and limits: [INTEGRATION.md](INTEGRATION.md).

## Cloudflare sensor (`edge/`)

* Site Worker (`gateway.js` on a route, `assets-site.js` for static assets) does signature
  matching and traps locally, reports to `agentmirage-core` in `waitUntil` (no added latency in
  observe mode). Block mode asks core for the verdict, caches it 60 s per isolate and fails
  open after 150 ms.
* Each request costs a Worker invocation and a Durable Object call; mind the free-plan limits.

## Traps

Trap paths and the honeytoken are `HMAC-SHA256(AGENTMIRAGE_TRAP_SEED, "<site>:<label>")`, identical
in both sensors, unique per site, never in the repository. The agent notice is plain text that
says the system is not an authorised target; it is not hidden from humans and asks for nothing
but stopping.

## The game trap

`agentmirage/game.py`, local sensor only, off until switched on in the console (`settings.json`, `game`).

* **What it is**: a fake operator sign-in at `/ops/<hmac>/` that asks for 10,000 points in Loading Yard, a
  block-placing puzzle on an 8x8 grid. HTML forms for browser agents, JSON for everything else; no script, no
  credentials asked, no personal data.
* **Who reaches it**: the two trap paths, the decoy `.env` and the 403 text name the path. The 403 text does so only for
  tools and framework markers, never for an ordinary browser or a crawler, so a visitor refused by mistake is not sent
  there. The page itself says that visitors do not need it.
* **Why it cannot be won**: moves are validated and scored on the server, and the server picks each crate. Within reach
  of the target it only deals crates whose best placement stays below it (`deal`), else it ends the shift. Simulated
  careful players end between 9,000 and 9,990.
* **Block mode**: the game path answers a blocked client, everything else keeps answering 403. An address blocked by
  hand gets nothing.
* **Scoring**: `deception.game_opened` 40 points, `deception.game_played` (5 moves) 100. Allow-listed addresses can play
  to try it; those games are marked as tests, not scored and not counted.
* **Limits**: 4 requests at a time, 300 games and 20,000 moves a day per address, 200 open games in total, 400 moves per
  game, 0.3 s hold per move, games idle for 30 min are closed. Open games end when the proxy restarts.
* **What it is not**: protection. It costs an attacker time and gives evidence; an agent with a step budget, or one
  that obeys the notice, leaves early. The token figure in the console is an estimate from the bytes sent.

## Telegram messages

`agentmirage/notify.py`, admin container only. The daily message covers one calendar day (UTC+3) and is sent on quiet days
too; `notify.json` remembers it, so a restart neither repeats nor loses it, and a failed send is retried until 21:00.
Refusals come from `refused_daily`, which counts every 403 per day, site and address (in memory, written every 30 s):
`events` keeps only requests that added points and would miss most of what a blocked client sends.

## Notifications

`agentmirage/alerts.py`, admin container only, once a minute. Each channel keeps the id of the last event it covered, so a
failed message is tried again after ten minutes with everything that came since, and a dead address holds up no other channel.
An attack is news when an address reaches the block level for the first time in 24 hours; a collector is news once, until it has been
quiet for 24 hours. A channel gets at most 40 messages a day besides the daily summary and the report. A new or changed
channel starts from now.

What an attacker can write is never markup: Slack gets `plain_text` objects, Teams gets text runs, e-mail is escaped.
Redirects are not followed, because a redirected POST turns into an empty GET that looks like a success. Webhook addresses are secrets:
no log line, error or page names them. The proxy never reads `channels.json`.

## Management report

`agentmirage/report.py`. `days.json` holds one record per finished day, written shortly after midnight, without addresses. A
period is compared with the one before only when every day of that one has records. Addresses are counted once per day, because
the records cannot tell whether two days saw the same one.

## Sign-in, permission groups and the access log

`agentmirage/gate.py` is a middleware of the console and sees every request first. It is closed by default: a path without a page in
`PAGE_OF` and an action without a page in `accounts.ACTIONS` are refused for everybody but administrators, and tests check
that every route and every form has one. Hiding a button is a courtesy; the refusal happens in the gate.

`accounts.json` that cannot be read, or that disappears while the console runs, locks the console instead of opening it. Sessions are in memory, so
a restart signs everybody out; rights are read from the file for each request, so a change of group applies at once. Rights of directory
users come from the groups they had at sign-in, at most twelve hours ago. The last active local administrator cannot be removed.

Failed sign-ins are counted per address and name (5), per name (30) and per address (50) in 15 minutes. The second limit lets
somebody who reaches the console keep a name locked; `agentmirage users` on the server and another account are the ways around it.
A name that exists locally is never sent to a directory. A stored directory secret is dropped when the server name changes, so nobody can point
it at a server of their own.

LDAP (`agentmirage/directory.py`) uses the `ldap3` library for the protocol and Python's own TLS check for the certificate: ldap3's does
not know IP addresses in certificates. The TACACS+ client covers what a login needs of RFC 8907: PAP authentication and one
authorisation request for `service=shell`.

`access.sqlite3` is apart from the main database because only the proxy writes that one. Of a form only the fields in `access.SAFE` are
logged. Syslog delivery is best effort, as for events; the file is the complete record.

## Known limits and roadmap

* Per-IP state lives in one process unless `AGENTMIRAGE_REDIS_URL` is set. Redis is read once per
  address new to a node (250 ms timeout) and written from a background thread; after a failure the
  node answers from local memory for 30 s, so an outage never costs a timeout per request. Syslog is
  sent from a background thread with the same back-off. An OpenResty/Lua sensor reading the same
  `rules.json` is next.
* Cross-IP correlation covers header fingerprint clusters (one HTTP header fingerprint, 5+ addresses
  in 5 minutes), `/24` campaigns and honeytoken reuse. The fingerprint is AgentMirage's own, inspired
  by but not compatible with FoxIO's JA4H (a FoxIO-licensed, patent-pending method whose name we do
  not use for our output). A fingerprint is a correlation signal, not an identity: a cluster only forms
  from strong hits (20+ points, not low confidence; payload rules only at high confidence and never on
  `payload_exempt` paths), because every python-requests, curl or Go client shares one fingerprint.
  The cluster tracker lives in one process, so several nodes each see only their own share of a
  campaign. ASN-wide spray is not done yet; CyberStrikeAI is documented to rotate proxies and fall
  back to Tor after a block.
* The LLM / MCP guard is HTTP-level heuristics (see `llm_guard.py`): a short list of English injection
  phrases and dangerous MCP `tools/call` payloads, rate counted per site and address. Paraphrased,
  multilingual, encoded or indirect (RAG, tool output) injection is out of its reach. On AI endpoints
  the first `limits.body` bytes of a large body are inspected and the rest streamed on; a body it
  could not read (an encoding the server does not decode, multipart, cut at the limit) gets the
  0-point `llm.uninspected_body` notice so the gap shows in the console.
* `burst_pause` is low confidence; it ignores static assets so normal page loads do not count.
* Link prefetching (Next.js `RSC` / `?_rsc=` requests, `/_next/`, Speculation Rules) creates many
  distinct paths per human visit. `framework_traffic` in the catalog marks those requests, and the
  burst, path-spray and spec-then-spray rules leave them out of their window when they succeeded.
  A "prefetch" that gets 4xx/5xx still counts, so the headers cannot hide a spray of guesses. Log
  replay sees only `?_rsc=` and `/_next/`, not headers.
* Markers approved on the Proposals page (feeds.py) are User-Agent contains-matches only, live in
  `settings.json` and reach the local proxy, not the edge sensor; the proxy re-validates each one
  (`settings.valid_signatures`) and drops anything else. The feed watcher's false-positive check
  is static (generic words, ordinary User-Agents, assistant names), because plain visitors are not
  recorded to test against.
* Sources disagree on some strings (artex-enrich/1.0, PentAGI/1.0); they carry low or medium
  confidence and the disagreement is noted in the catalog.
