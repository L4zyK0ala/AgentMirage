# Integrating AgentMirage

AgentMirage can sit in your traffic, be asked about it, run at the edge, or only read logs.
Pick the lightest way that gives you what you need; `agentmirage setup` writes the files for
each of them.

| Way | Your traffic | Signatures | Behaviour rules | Traps (comment, robots, decoy `.env`, game) | Effort |
|---|---|---|---|---|---|
| **Log replay** (`replay`) | untouched | yes | yes | no | a command |
| **Rule export** (`waf-export`) | your WAF judges it | yes, high confidence | no | no | a file include |
| **Verdict** (`forward-auth`) | stays on your proxy | yes (no request body) | partly (no response codes) | no | a few config lines |
| **Reverse proxy** (`reverse-proxy`, `tunnel`) | passes through AgentMirage | yes | yes | yes | a hop in front of the app |
| **Cloudflare Workers** (`workers`) | passes through a Worker | yes | yes | yes | Wrangler deploys |
| **Blocklist feed** (`/feed/blocked.txt`) | your load balancer, WAF or firewall refuses | as a result | as a result | as a result | a URL to pull |

The console's Knowledge Base (`/kb?guide=install`) shows the same choice with drawings, and the steps from a first test to
blocking. A common path: replay a week of logs, then run verdict or the reverse proxy in observe mode for
a week, then switch to block mode.

## Verdict mode: nginx, Traefik, Caddy

Your proxy keeps carrying the traffic. Before each request it asks AgentMirage "may this pass?"
and gets **200** (pass) or **403** (refuse, with the notice to automated agents as the body).
Every answer carries `X-AgentMirage-Verdict: pass | refuse | unknown-host`.

Start the sensor with a verdict port:

```bash
agentmirage serve --config agentmirage.yaml --verdict-port 8081    # or AGENTMIRAGE_VERDICT_PORT=8081
```

Sites that are only judged need no `upstream`:

```yaml
mode: observe
client_ip:
  header: x-forwarded-for            # what the asking proxy sends; cf-connecting-ip behind Cloudflare
  trusted_proxies: [172.16.0.0/12, 127.0.0.1/32]   # the addresses your proxy asks from
sites:
  shop:
    hosts: [shop.example, www.shop.example]
    bots: hostile                     # optional: allow | hostile | block
```

The question is read from the headers the proxy adds: `X-Forwarded-Uri` (or `X-Original-URI`),
`X-Forwarded-Method` (or `X-Original-Method`) and `X-Forwarded-Host` (or the `Host` header). The
visitor's address comes from `client_ip`, exactly as for the reverse proxy.

**Two safety rules are built in.** A question from an address that is not in
`client_ip.trusted_proxies` gets **500**, not a verdict: otherwise AgentMirage would score your
proxy instead of the visitor and, in block mode, refuse everybody. A question about a host that
is not in the config gets **200** with `unknown-host`, and one warning in the log.

### nginx (auth_request)

```nginx
# in each server {} block of the protected sites
location = /_agentmirage_verdict {
    internal;
    proxy_pass http://127.0.0.1:8081/verdict;
    proxy_pass_request_body off;
    proxy_set_header Content-Length "";
    proxy_set_header X-Forwarded-Method $request_method;
    proxy_set_header X-Forwarded-Uri $request_uri;
    proxy_set_header X-Forwarded-Host $host;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_connect_timeout 1s;
    proxy_read_timeout 1s;
    proxy_intercept_errors on;                              # AgentMirage does not answer: let it pass
    error_page 500 502 503 504 =204 @agentmirage_down;
}
location @agentmirage_down { internal; return 204; }

location / {
    auth_request /_agentmirage_verdict;
    # ... your existing proxy_pass / root ...
}
```

nginx needs `ngx_http_auth_request_module` (`nginx -V 2>&1 | grep -o with-http_auth_request_module`);
most distribution packages include it. nginx shows its own 403 page, not AgentMirage's notice. If
AgentMirage does not answer, requests pass unchecked after at most two seconds. Leave out `error_page`, and nginx answers
500 instead. The same lines also hide a missing `trusted_proxies` entry, so check once that the console shows your own visit.

### Traefik (ForwardAuth)

```yaml
# dynamic configuration (file provider)
http:
  middlewares:
    agentmirage:
      forwardAuth:
        address: "http://agentmirage:8081/verdict"
```

Attach it to the routers of the protected sites: `middlewares: [agentmirage]` in the file
provider, or the label `traefik.http.routers.<router>.middlewares=agentmirage@file`. Traefik
sends the `X-Forwarded-*` headers itself and shows AgentMirage's 403 body to the client. Put the
AgentMirage container on Traefik's Docker network (the wizard asks for its name) and list that
network's range in `trusted_proxies`.

### Caddy (forward_auth)

```caddyfile
(agentmirage) {
    forward_auth 127.0.0.1:8081 {
        uri /verdict
    }
}

shop.example {
    import agentmirage
    reverse_proxy app:3000
}
```

Caddy sends `X-Forwarded-Method`, `X-Forwarded-Uri` and `X-Forwarded-Host`, and copies the 403
body to the client.

### What verdict mode cannot see

* **No traps.** Nothing plants the trap comment or the robots.txt path, and the decoy `.env` is not
  served. Use the reverse proxy if you want deception.
* **No response codes.** The question is asked before your app answers, so the rules that wait
  for 404s (path spray) or a 200 after failures (retry until success) stay quiet. The console
  shows such requests with status 200, meaning "passed".
* **No request body** with nginx and Caddy (recent Traefik versions send it with `forwardBody: true`). Payload
  markers in the query string are still matched.

Signatures, the other behaviour rules, the per-IP score and block window, bot policies, the
console's allow and block lists, honeytokens and the daily digest all work as with the proxy.

### Envoy, Envoy Gateway, Istio (ext_authz)

Envoy's HTTP `ext_authz` filter asks the verdict port the same question. Send every client header and name the
original request in the headers AgentMirage reads:

```yaml
- name: envoy.filters.http.ext_authz
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthz
    transport_api_version: V3
    failure_mode_allow: true            # AgentMirage down: traffic passes
    http_service:
      server_uri: {uri: "agentmirage:8141", cluster: agentmirage, timeout: 0.25s}
      authorization_request:
        allowed_headers:
          patterns: [{safe_regex: {regex: ".*"}}]
        headers_to_add:
          - {key: X-Forwarded-Uri, value: "%REQ(:PATH)%"}
          - {key: X-Forwarded-Host, value: "%REQ(:AUTHORITY)%"}
          - {key: X-Forwarded-Method, value: "%REQ(:METHOD)%"}
```

Use `client_ip.header: x-forwarded-for` with Envoy's address in `trusted_proxies`. Istio and Envoy Gateway configure
the same filter through their own `envoyExtAuthzHttp` provider and `SecurityPolicy` resources.

### HAProxy

HAProxy has no built-in forward auth. Use the `haproxy-auth-request` Lua script (set `X-Original-URI` with
`http-request set-header X-Original-URI %[url]` first), or let HAProxy enforce the blocklist feed and the
User-Agent markers without asking per request (below).

## Blocklist feed: load balancers, firewalls, cloud WAFs

Behaviour rules and traps need per-client state, so they do not export as signatures; their verdict does. The proxy
writes the addresses it blocks everywhere to `blocklist.json` every 30 s, and the console serves them:

* `/feed/blocked.txt` (or `/feed/blocked-v4.txt` and `/feed/blocked-v6.txt` for devices that separate IPv4/IPv6):
  one address per line (FortiGate external threat feed, Palo Alto EDL, pfSense/OPNsense URL table alias, `nftables`,
  `ipset`, HAProxy `acl blocked src -f /etc/haproxy/agentmirage-blocked.lst`)
* `/feed/blocked.nginx` (also `-v4.nginx` / `-v6.nginx`): `geo $agentmirage_blocked { default 0; include agentmirage-blocked.conf; }`
* `/feed/blocked.json` (also `-v4.json` / `-v6.json`): expiry, category and frameworks, for scripts filling AWS WAF
  IP sets or Cloudflare IP lists

Optional query parameters: `?category=ai_framework,attacker` (enforce only specific threat classes at the firewall;
the classes are `ai_framework`, `ai_agent`, `attacker`, `scanner`, `recon`, `fake_browser`, `manual`)
and `?source=score|console`. Every feed response sets an `ETag` and honors `If-None-Match` (`304 Not Modified`) so
frequent polling causes zero unnecessary reloads.

Allowed and shared addresses and per-site bot locks are never listed; in observe mode the text formats are empty.
Set `AGENTMIRAGE_FEED_TOKEN` to require `Authorization: Bearer <token>` (or `?token=`). The console stays on a
private address.

## Reverse proxy and tunnel

AgentMirage forwards to your app or serves a static folder, and adds the traps. Run
`agentmirage setup` and pick `reverse-proxy` (nginx, Caddy, HAProxy or a load balancer in front)
or `tunnel` (Cloudflare Tunnel or another connector container). Tell your app to trust
AgentMirage for the visitor address: it sets `X-Forwarded-For`, `X-Real-IP` and
`CF-Connecting-IP`.

## Cloudflare Workers

`edge/` holds the same engine in JavaScript. A gateway Worker per site matches signatures and
serves the traps; a central Worker with a Durable Object keeps the per-IP state. For your own
Worker or a Pages project, wrap the handler:

```js
import { withAgentMirage } from "./agentmirage/sensor.js";
export default { fetch: withAgentMirage((request, env, ctx) => fetch(request)) };
```

See `edge/examples/pages-middleware.js` and the `workers` scenario of the wizard.

## Rules for another WAF

```bash
agentmirage export modsecurity --min-confidence high --action pass > agentmirage.conf
agentmirage export nginx-map > agentmirage-ua.map
agentmirage export regex > agentmirage-signatures.tsv     # FortiWeb, F5, cloud WAF custom signatures
agentmirage export haproxy > /etc/haproxy/agentmirage-ua.lst
agentmirage export modsecurity --min-confidence medium --action crs > plugins/agentmirage-before.conf
```

These are per-request markers only. Start with `--action pass` (log only). With the OWASP Core Rule Set, `--action
crs` adds each marker's points to CRS's inbound anomaly score (100 points = critical, 40 = error, 20 = warning)
instead of deciding alone; install it as a CRS v4 plugin. Every rule carries `OWASP/...` tags; see OWASP.md.

## Logs only

```bash
agentmirage replay /var/log/nginx/access.log*
agentmirage replay --ip-from x_forwarded_for --trusted 10.0.0.0/8 lb-access.log
agentmirage replay kibana-export.csv          # a CSV export of Kibana Discover, or any CSV with a header row
```

A CSV without the request method is accepted; an empty `204` is then taken for a browser's preflight question.

Add `--db replay.sqlite3` and open the result in the console with
`agentmirage admin --db replay.sqlite3 --host 127.0.0.1`.

---

## Step-by-step product playbooks

Below are ready-to-follow setups for common firewalls, load balancers, cloud WAFs, Kubernetes, and SIEM/SOAR tools.
Companion scripts and manifests live under [`contrib/`](../contrib/).

### 1. FortiGate (External Threat Feed / Fabric Connector)

1. Set `AGENTMIRAGE_FEED_TOKEN=<strong-secret>` in your AgentMirage admin environment.
2. In FortiGate UI: **Security Fabric → External Connectors → Create New → Threat Feeds → IP Address**.
3. Set **URI of external resource** to:
   * `http://<admin-ip>:8140/feed/blocked-v4.txt?token=<strong-secret>` (add `&category=ai_framework,attacker` if you only want high-confidence attacks at the perimeter).
4. Set **Refresh Rate** to `5` minutes (minimum supported).
5. In **Policy & Objects → Firewall Policy**, create a top-priority **Deny** policy with **Source** = your new Threat Feed object and **Log Violation Traffic** enabled.

### 2. Palo Alto Networks NGFW (External Dynamic List — EDL)

1. In PAN-OS: **Objects → External Dynamic Lists → Add**.
2. Set **Type** = `IP List`, **Source** = `http://<admin-ip>:8140/feed/blocked-v4.txt?token=<strong-secret>`, **Check for Updates** = `Every Five Minutes`.
3. (Optional) Add a second EDL for `/feed/blocked-v6.txt` if you serve IPv6.
4. In **Policies → Security**, add a top rule with **Source Address** = your EDL, **Action** = `Drop`, and **Commit**.

### 3. pfSense / OPNsense (URL Table Alias)

1. **pfSense:** **Firewall → Aliases → URLs → Add** → Type = `URL Table (IPs)` → URL = `http://<admin-ip>:8140/feed/blocked-v4.txt?token=<strong-secret>` (refresh frequency: 1 day or cron `update_tables.sh`).
   **OPNsense:** **Firewall → Aliases → +** → Type = `URL Table (IPs)` → Refresh Frequency = `0.05` days (~72 min) or cron.
2. Add a floating or WAN **Block** rule with **Source** = the new alias above your web allow rules.

### 4. Cloudflare WAF (Custom IP List — Edge Blocking)

1. In Cloudflare Dashboard: **Manage Account → Configurations → Lists → Create new list** (Content type: `IP`, name: `agentmirage_blocked`). Note your **Account ID** and **List ID**.
2. Create an API Token with **Account → Account Filter Lists → Edit** permission.
3. Run [`contrib/bouncers/cloudflare-sync.py`](../contrib/bouncers/cloudflare-sync.py) every 1–5 minutes via cron or systemd timer:
   ```bash
   AGENTMIRAGE_URL=http://127.0.0.1:8140 AGENTMIRAGE_FEED_TOKEN=<secret> \
   CF_ACCOUNT_ID=<account-id> CF_LIST_ID=<list-id> CF_API_TOKEN=<cf-token> \
   python3 contrib/bouncers/cloudflare-sync.py
   ```
4. In **Security → WAF → Custom rules**, create a rule: `(ip.src in $agentmirage_blocked)` → **Block**.

### 5. AWS WAFv2 (ALB / CloudFront IPSet)

1. In AWS WAFv2, create two IPSets: `agentmirage-v4` (IPv4) and `agentmirage-v6` (IPv6) in scope `REGIONAL` (for ALB) or `CLOUDFRONT`.
2. Attach a top-priority **Block** rule matching either IPSet to your Web ACL.
3. Schedule [`contrib/bouncers/aws-waf-sync.py`](../contrib/bouncers/aws-waf-sync.py) every 2 minutes:
   ```bash
   AGENTMIRAGE_URL=http://127.0.0.1:8140 AGENTMIRAGE_FEED_TOKEN=<secret> \
   AWS_WAF_SCOPE=REGIONAL AWS_IPSET_V4_NAME=agentmirage-v4 AWS_IPSET_V4_ID=<id4> \
   AWS_IPSET_V6_NAME=agentmirage-v6 AWS_IPSET_V6_ID=<id6> \
   python3 contrib/bouncers/aws-waf-sync.py
   ```

### 6. HAProxy (Zero-Reload Runtime API + Signature ACL)

1. Export static User-Agent signatures once:
   ```bash
   agentmirage export haproxy > /etc/haproxy/agentmirage-ua.lst
   ```
2. Enable the admin socket and blocklist ACL in `haproxy.cfg`:
   ```haproxy
   global
       stats socket /run/haproxy/admin.sock mode 660 level admin

   frontend https_in
       acl agentmirage_blocked src -f /etc/haproxy/agentmirage-blocked.lst
       acl agentmirage_ua      req.hdr(user-agent) -m reg -i -f /etc/haproxy/agentmirage-ua.lst
       http-request deny deny_status 403 if agentmirage_blocked or agentmirage_ua
   ```
3. Run [`contrib/bouncers/haproxy-sync.sh`](../contrib/bouncers/haproxy-sync.sh) every minute via cron to update the in-memory ACL with zero reload.

### 7. nginx / OpenResty (`geo` Blocklist + `map`)

1. Pull the nginx `geo` include periodically (uses `ETag` so nginx only reloads on actual changes):
   ```bash
   curl -fsS -H "Authorization: Bearer <secret>" http://127.0.0.1:8140/feed/blocked.nginx -o /etc/nginx/agentmirage-blocked.conf
   nginx -t && nginx -s reload
   ```
2. Include it in `http {}` and enforce in `server {}`:
   ```nginx
   geo $agentmirage_blocked {
       default 0;
       include /etc/nginx/agentmirage-blocked.conf;
   }
   server {
       if ($agentmirage_blocked) { return 403; }
   }
   ```

### 8. Kubernetes (NGINX Ingress & Envoy / Istio)

* **NGINX Ingress Controller:** run AgentMirage with `--verdict-port 8081` (trusting your ingress pod CIDR in `client_ip.trusted_proxies`) and apply the annotations in [`contrib/k8s/nginx-ingress.yaml`](../contrib/k8s/nginx-ingress.yaml).
* **Envoy / Istio:** configure an `envoy.filters.http.ext_authz` HTTP filter with `failure_mode_allow: true` pointing at `http://agentmirage.security.svc.cluster.local:8081/verdict` using [`contrib/k8s/envoy-ext-authz.yaml`](../contrib/k8s/envoy-ext-authz.yaml).

### 9. Linux Host Firewall (`nftables` L3/L4 Drop)

Drop blocked IPs in kernel space before packets even reach nginx/proxy:

```bash
AGENTMIRAGE_URL=http://127.0.0.1:8140 AGENTMIRAGE_FEED_TOKEN=<secret> \
  sudo bash contrib/bouncers/nftables-sync.sh
```

Add it to `/etc/cron.d/agentmirage-nft` every 1–2 minutes; it uses `ETag` (`304 Not Modified`) and separates IPv4/IPv6 sets automatically.

### 10. Wazuh / Splunk / Graylog / QRadar (Syslog CEF/JSON + Active Response)

1. In the AgentMirage console, open **Settings & SIEM → Syslog / SIEM export**, enter your SIEM host/port, choose **CEF** (Wazuh, Splunk, QRadar, ArcSight) or **JSON** (ELK, Graylog, Vector), click **Save Syslog**, and verify with **Send test event**.
2. For **Wazuh**, copy [`contrib/wazuh/agentmirage_decoders.xml`](../contrib/wazuh/agentmirage_decoders.xml) to `/var/ossec/etc/decoders/` and [`contrib/wazuh/agentmirage_rules.xml`](../contrib/wazuh/agentmirage_rules.xml) to `/var/ossec/etc/rules/`, then restart `wazuh-manager`. Attach Wazuh Active Response (`firewall-drop`) to rule IDs `100910` and `100912`.

### 11. Instant Push Webhook (n8n, Shuffle SOAR, Custom Firewall APIs)

This webhook sends one message per blocked address, for programs. For grouped messages to people (e-mail, Teams, Slack, ticket systems) use the
**Notifications** page; its own webhook sends `{"event": "alert.attack", "title", "text", "link", "data"}` with the same signature header.

1. Open **Settings & SIEM → Active response webhook**, set your receiver URL and an optional **HMAC secret**, click **Save Webhook**, and click **Send test webhook**.
2. AgentMirage sends an immediate HTTP `POST` on `ip.blocked` (once per block window) and `ip.unblocked`:
   ```json
   {"event":"ip.blocked","version":"0.1.0","ts":"2026-12-21T20:00:00Z","ip":"203.0.113.42","until":1797970000,"site":"shop.example","category":"ai_framework","frameworks":["hexstrike"],"rules":["hexstrike.http_ua"],"points":100,"source":"score"}
   ```
3. Verify the `X-AgentMirage-Signature: sha256=<hex>` header by computing `HMAC-SHA256(secret, raw_request_body)` before executing any firewall or cloud WAF API call.
