---
name: nuclei
description: "Use ProjectDiscovery Nuclei for authorized template-based web/network vulnerability detection with safe template selection, pinned local templates, rate limits, browser UA, and independent verification of every match."
---

# Nuclei vulnerability scanning

Use `pentest-mcp` `nuclei_scan` for bounded general scanning. Use the CLI for explicitly selected templates or filters that require more control. The image pins Nuclei and `/opt/nuclei-templates`; do not update them during an engagement.

## Preflight

- Confirm authorization, template impact, target count, and request budget.
- Keep update checks off with `-duc`; use the installed template set and record its version.
- Disable interactsh with `-ni` unless the operator explicitly provides and authorizes an OAST destination.
- Exclude DoS, fuzz, intrusive, brute-force, code, file, headless, and JavaScript families unless separately approved.
- Set `User-Agent` to the task's browser-like default with `-H` and cap `-rl`, `-c`, `-bs`, and `-pc`.

## Recipes

Conservative broad check:

```sh
nuclei -u <authorized-url> -duc -ni -no-stdin \
  -H 'User-Agent: <task-browser-ua>' \
  -severity info,low,medium,high,critical \
  -etags dos,fuzz,intrusive,bruteforce \
  -ept code,file,headless,javascript \
  -rl 10 -c 2 -bs 2 -pc 2 -retries 0 -max-time 2m \
  -fhr -maxr 3 -jsonl -or -o evidence/nuclei.jsonl
```

Targeted validation:

```sh
nuclei -u <authorized-url> -t <reviewed-local-template-id-or-path> \
  -duc -ni -no-stdin -H 'User-Agent: <task-browser-ua>' \
  -rl 5 -c 1 -bs 1 -retries 0 -jsonl -or -o evidence/nuclei-targeted.jsonl
```

Read a local template before selecting it. Never generate or download templates during a live run without `third-party-code-review`. Avoid `-debug`, `-include-rr`, and response storage unless the evidence requirement justifies the sensitive data.

## Verification

- Nuclei matches are leads. Reproduce the relevant request manually with the smallest safe proof.
- Distinguish version/banner detection, reflected markers, behavior changes, and actual exploit impact.
- A zero-match scan covers only the selected templates, targets, and time window; never report it as a clean security assessment.
- Stop after sensitive data, high-impact access, internal network reachability, or service degradation.
