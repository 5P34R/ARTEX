---
name: dalfox
description: "Use Dalfox CLI or its native MCP for authorized XSS parameter discovery and validation with browser UA, bounded workers/rate/payloads, safe callbacks, and manual browser confirmation. Invoke for reflected, DOM, or controlled stored-XSS testing."
mcps: dalfox
---

# Dalfox XSS testing

The installed Dalfox includes a native stdio MCP. Load this skill to unlock `mcp__dalfox__*`; inspect each schema before calling. Dalfox MCP ignores config files, so every `preflight_dalfox` and `scan_with_dalfox` call must explicitly set `user_agent` to the task browser default, `proxy` to ARTEX's local proxy, and the applicable limits: `workers=2`, `rate_limit=5`, `timeout=10`, `scan_timeout=120`, `max_payloads_per_param=20`, and `waf_bypass="off"`. Use `pentest-mcp` for other scanners and `web-client-security` for browser confirmation.

## Safe mode

- Use only authorized URLs and operator-controlled callback domains. No public blind-XSS mesh unless explicitly approved.
- Start with `--only-discovery` or `--dry-run` to learn parameters and estimated request count.
- Set `--user-agent` to the task browser default and bound `--workers`, `--max-concurrent-targets`, `--rate-limit`, `--delay`, `--timeout`, and `--scan-timeout`.
- Cap payloads with `--max-payloads-per-param`; avoid `--deep-scan`, remote payloads/wordlists, WAF-bypass mutations, and stored mode until separately justified.
- Use `--waf-bypass off` for a baseline. Evasion changes request volume and semantics and requires explicit approval.

## CLI progression

```sh
dalfox scan <authorized-url> --dry-run \
  --user-agent '<task-browser-ua>' --format json --output evidence/dalfox-dry.json

dalfox scan <authorized-url> \
  --user-agent '<task-browser-ua>' \
  --workers 2 --max-concurrent-targets 1 --rate-limit 5 \
  --timeout 10 --scan-timeout 120 --retries 0 \
  --max-payloads-per-param 20 --waf-bypass off \
  --format json --output evidence/dalfox.json
```

Use `-p` to restrict parameters and `--skip-mining` when the parameter set is known. Use `--only-discovery` when no payload injection is intended. Do not include real session cookies or authorization headers in output artifacts.

## Confirmation

- Review PoC type, parameter, encoding, reflection context, and response. A reflection or AST result alone is not confirmed XSS.
- Reproduce in the browser MCP with an inert marker in an operator-owned profile.
- Stored mode (`--sxss`) writes persistent content and requires explicit approval plus a private test object and cleanup plan.
- Blind XSS requires an operator-controlled callback and a minimal payload; stop after the first confirmed callback.
- Hand off to `web-client-security` for source/sink, CSP, victim role, and impact analysis.
