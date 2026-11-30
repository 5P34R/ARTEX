---
name: subfinder
description: "Use Subfinder for authorized passive subdomain enumeration with source attribution, result caps, DNS validation, and strict separation between discovered leads and assets approved for active testing."
---

# Subfinder passive discovery

Use Subfinder for passive public-source enumeration. For recursive correlation and ingestion use `bbot-recon`; for organizational attribution use `osint`.

## Recipe

```sh
subfinder -d <authorized-domain> -silent -duc \
  -t 2 -timeout 10 -max-time 2 -rl 5 -mr 100 \
  -o evidence/subfinder.txt
```

For source attribution, replace `-silent` with normal output or use `-oJ` and `-cs` for JSONL with sources. Use `-ls` to inspect available sources before naming one. Do not add API keys or provider configuration during a task unless the operator supplies them through the approved secret channel.

## Scope and validation

- Passive enumeration queries third-party sources; it does not prove current DNS resolution or authorization.
- Normalize and deduplicate results. Discard wildcard pseudo-hosts as concrete assets and preserve them only as observations.
- Validate selected hosts through authorized DNS resolution and Httpx separately, recording timestamp and answers.
- Keep new domains and unrelated suffixes as `needs_scope_confirmation`; never feed them automatically into active scans.
- `-nW` adds active DNS resolution and is no longer passive-only. Use it only when active collection is allowed.

## Handoff

Retain raw output, normalized hostnames, source names, and failed-source limitations. Use `record_fact` for third-party discoveries and `insert_assets` only for in-scope hosts. Zero results from selected sources are not evidence that subdomains do not exist.
