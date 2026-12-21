# Contributing

Thank you for helping. AgentMirage sits in front of real sites, so the bar is "does not break a
site and does not block honest clients" before "catches more".

## Set up

```bash
make venv && make test      # catalog check, Python tests, JavaScript tests
```

Python 3.11+ and Node 22 are needed. `make test` must pass before a pull request.

## Proposing a detection rule

Open a **Rule proposal** issue or send a pull request against `agentmirage/rules/catalog.yaml`.

1. **Cite a public source** for every marker: a write-up, the tool's own source code or
   documentation. Rules from private incidents, paid feeds or other projects' rule files cannot be
   accepted (licensing, and nobody else could check them).
2. **Add test vectors** to `agentmirage/rules/test_vectors.yaml`: one request the rule must match and,
   when the marker is short or common, one it must not.
3. **Use the shared regex subset.** The same catalog runs in Python and in the Cloudflare Workers
   port, so no lookbehind, named groups, inline flags, backreferences or nested quantifiers.
   `make compile` rejects them.
4. **Say how sure you are.** `confidence` and `score` should match how unique the marker is. A
   marker that a real assistant or browser also sends (for example a product's own user agent)
   stays below the block level.
5. Run `make compile` and commit the regenerated `edge/src/generated/*.json`.

## Reporting a false positive

Open a **False positive** issue with the rule id, the request (path and User-Agent; remove anything
personal) and what the client really was. Removing a bad rule quickly matters more than catching
one more scanner.

## Code changes

- Keep `agentmirage/engine.py` and `edge/src/engine.js` in step: a change to one needs the same
  change in the other, and both run the shared vectors.
- Nothing logged from a request (IP, path, User-Agent) may reach HTML unescaped.
- Do not add your own hosts, addresses, tokens or seeds; `deploy/` and `.env` files are ignored
  for that reason.

## AI-assisted contributions

Welcome, as long as you have run the tests, read the change yourself and can explain it. Please say
in the pull request that an assistant helped; this project was largely written that way too.

## Security issues

Not in public issues: see [SECURITY.md](SECURITY.md).
