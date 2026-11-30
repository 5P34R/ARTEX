---
name: ffuf
description: "Use FFUF for authorized bounded web content, path, parameter, and virtual-host discovery with reviewed wordlists, exact FUZZ placement, response calibration, rate limits, and browser UA."
---

# FFUF web discovery

Use `pentest-mcp` `ffuf_discover` for quick/common content checks. Use the CLI for a specific reviewed wordlist, parameter position, matcher, or calibration requirement.

## Boundaries

- Confirm every URL, Host header, and redirect target is authorized. FUZZ can change the effective target; do not fuzz arbitrary subdomains or third-party hosts.
- Use a reviewed local wordlist appropriate to the technology and rate budget. Downloaded lists require `third-party-code-review`.
- Keep threads and `-rate` low. Do not use recursion, huge lists, automatic calibration across sensitive endpoints, or fuzzing authentication forms without explicit approval.
- Set `User-Agent` with `-H` and preserve baseline/error-page responses for comparison.

## Recipes

Content discovery:

```sh
ffuf -w <reviewed-wordlist> -u <authorized-url>/FUZZ \
  -H 'User-Agent: <task-browser-ua>' \
  -rate 5 -t 2 -timeout 10 -maxtime 120 -noninteractive -s \
  -mc 200,204,301,302,307,401,403,405
```

Query parameter discovery:

```sh
ffuf -w <reviewed-parameter-list>:PARAM \
  -u '<authorized-url>?PARAM=1' \
  -H 'User-Agent: <task-browser-ua>' \
  -rate 5 -t 2 -ac -mc all
```

Virtual-host discovery is allowed only for explicitly authorized host candidates and an approved IP. Use `-H 'Host: FUZZ'` with a reviewed list; do not treat a wildcard DNS name as proof of an application.

## Validation

- A 200 response is not automatically interesting. Compare status, size, words, lines, redirect, and content against random nonexistent baselines.
- Use `-ac` only after confirming calibration cannot hit a state-changing or expensive endpoint.
- Follow redirects manually and only when the destination is authorized.
- Preserve the exact candidate request and response for relevant results, then hand off to `web-app-pentest` or `api-security` for validation.
