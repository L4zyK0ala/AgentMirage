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

A common path: replay a week of logs, then run verdict or the reverse proxy in observe mode for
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
    proxy_connect_timeout 2s;
    proxy_read_timeout 5s;
}

location / {
    auth_request /_agentmirage_verdict;
    # ... your existing proxy_pass / root ...
}
```

nginx needs `ngx_http_auth_request_module` (`nginx -V 2>&1 | grep -o with-http_auth_request_module`);
most distribution packages include it. nginx shows its own 403 page, not AgentMirage's notice. If
AgentMirage does not answer, nginx answers 500, so keep the container running (`restart:
unless-stopped`, the healthcheck in the generated compose file).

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

* `/feed/blocked.txt`: one address per line (FortiGate external threat feed, Palo Alto EDL, pfSense/OPNsense URL
  table alias, `ipset`, HAProxy `acl blocked src -f /etc/haproxy/agentmirage-blocked.lst`)
* `/feed/blocked.nginx`: `geo $agentmirage_blocked { default 0; include agentmirage-blocked.conf; }`
* `/feed/blocked.json`: expiry, category and frameworks, for a script that fills an AWS WAF IP set or a
  Cloudflare IP list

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
```

Add `--db replay.sqlite3` and open the result in the console with
`agentmirage admin --db replay.sqlite3 --host 127.0.0.1`.
