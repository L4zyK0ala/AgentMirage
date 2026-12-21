# Changelog

## Unreleased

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
