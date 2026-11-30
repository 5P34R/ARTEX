---
name: sqlmap
description: "Use SQLMap for authorized bounded SQL injection validation with risk/level/technique limits, browser UA, no data enumeration, no OS access, and manual confirmation of injection behavior."
---

# SQLMap injection validation

Use `pentest-mcp` `sqlmap_check` for a bounded boolean-based check. SQLMap has dangerous enumeration, file, shell, and OS features; they are outside this skill unless a separate written procedure explicitly authorizes the exact action and impact.

## Default limits

- Start with `--level=1 --risk=1 --technique=B --threads=1`.
- Set `--user-agent` to the task browser default and bound `--timeout`, `--retries`, and `--time-limit`.
- Use only the supplied test URL and parameters. No crawling, Google dorks, bulk files, second-order URLs, or forms until separately scoped.
- Never use `--dump`, `--dbs`, `--tables`, `--columns`, `--passwords`, `--sql-shell`, file read/write, UDF, registry, OS command, `--os-shell`, or `--os-pwn` for routine validation.
- Do not increase time-based delay or technique set without an approved latency and request budget.

## Recipe

```sh
sqlmap -u '<authorized-url>?id=1' \
  --batch --level=1 --risk=1 --technique=B --threads=1 \
  --timeout=10 --retries=0 --time-limit=120 \
  --user-agent='<task-browser-ua>' \
  --flush-session --no-logging --disable-coloring -v 0
```

Use `-p id` to limit a known parameter. `--smart` can reduce unnecessary tests after reviewing behavior. Keep session/output directories inside the run directory when using the CLI directly and never reuse another task's session state.

## Confirmation and escalation

- Preserve baseline and variant behavior. SQLMap's detection is evidence to review, not a reason to enumerate the database.
- Confirm the smallest injection primitive manually with a non-destructive boolean condition or harmless arithmetic.
- Error messages and WAF blocks alone do not confirm injection.
- Time-based confirmation requires repeated measurements within the approved delay budget and a latency baseline.
- Stop immediately after injection is confirmed if the next step would read data, alter state, execute code, or create high impact; request approval with the minimal evidence.

Report parameter, technique, required role, exact safe proof, database family only if actually established, and remediation through parameterized queries and least-privilege database access.
