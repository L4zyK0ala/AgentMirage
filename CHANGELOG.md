# Changelog

## Unreleased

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
