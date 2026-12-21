# Changelog

## 0.1.0 (unreleased)

First public release.

- Reverse-proxy sensor with signatures, behaviour rules and deception traps (HTML comment,
  robots.txt, decoy `.env` with honeytoken, optional game trap); observe and block modes.
- Verdict port for nginx `auth_request`, Traefik ForwardAuth and Caddy `forward_auth`.
- Cloudflare Workers port of the same engine, kept in step by shared test vectors.
- Log replay, rule export for ModSecurity/Coraza, nginx and other WAFs, setup wizard.
- SOC console, daily Telegram digest, bot policies (`allow`, `hostile`, `block`), shared-address
  handling, privacy-preserving traffic counts.
