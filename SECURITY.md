# Security policy

## Reporting a vulnerability

Please **do not open a public issue**. Use GitHub's private vulnerability reporting
("Report a vulnerability" on the Security tab). Reports are acknowledged within
3 working days and a disclosure date is agreed with you.

Especially in scope:

- a request that makes the sensor crash, hang or use unbounded memory (it sits in
  front of real sites)
- a way to make the sensor believe a forged client IP (`client_ip` handling)
- HTML or script injection in the SOC console or the digest through logged values
  (IP, User-Agent, path)
- a regex in the catalog with catastrophic backtracking
- reading files outside a static site's folder
- recovering trap paths or honeytokens without `AGENTMIRAGE_TRAP_SEED`

New evasion techniques for AI attack tooling are welcome as ordinary issues or pull
requests against `agentmirage/rules/catalog.yaml`, with the public source they come from.

## Supported versions

Only `main` receives fixes until the first stable release.
