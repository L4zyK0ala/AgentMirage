# Changelog

## Unreleased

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
