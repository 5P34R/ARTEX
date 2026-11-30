---
name: katana
description: "Use ProjectDiscovery Katana for authorized exact-host web crawling, endpoint/form discovery, JavaScript-aware mapping, and structured URL evidence with bounded depth, pages, rate, and browser UA."
---

# Katana web crawling

Use `pentest-mcp` `katana_crawl` for bounded standard crawling. Katana maps routes; discovered parameters and endpoints still need manual authorization and vulnerability testing.

## Default recipe

```sh
katana -u <authorized-url> -duc \
  -d 1 -c 2 -p 1 -rl 5 -timeout 10 -retry 0 \
  -H 'User-Agent: <task-browser-ua>' \
  -mdp 100 -ct 2m -fx -jsonl -silent -fs fqdn \
  -o evidence/katana.jsonl
```

`-fs fqdn` constrains crawling to the exact host. Keep it unless the engagement explicitly authorizes related hosts; never use `-ns` to disable scope for convenience.

## Coverage choices

- Increase `-d` gradually to 2 or 3 after reviewing request count and scope.
- Add `-jc` for JavaScript link extraction. Use `-jsl` only for a justified deep JavaScript pass because it is memory intensive.
- Add `-kf robotstxt,sitemapxml` for known files when depth is at least 3.
- Add `-xhr -hl` only when headless XHR capture is necessary and the browser impact is authorized. Prefer the browser MCP for interactive login or complex workflows.
- Use `-cs`/`-cos` only with reviewed scope patterns; never write a pattern broader than the task scope.
- Do not enable automatic login, form filling, secret extraction/validation, or CAPTCHA solving without explicit approval.

## Evidence and handoff

Record crawl depth, page cap, elapsed time, and any truncation. Preserve JSONL forms and URLs, normalize duplicates, and classify each route by required role and object boundary. Hand off to `web-app-pentest`, `api-security`, `graphql-security`, or `websocket-security` as appropriate. A crawl completed without findings is route evidence, not security evidence.
