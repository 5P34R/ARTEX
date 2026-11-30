---
name: httpx
description: "Use ProjectDiscovery Httpx for authorized HTTP/HTTPS probing, status and redirect mapping, technology fingerprinting, TLS/DNS enrichment, port discovery, and structured web asset output with browser UA and bounded rates."
---

# Httpx web probing

Use `pentest-mcp` `httpx_probe` for standard probes. Httpx identifies live HTTP behavior; it does not prove vulnerability or asset ownership.

## Default recipe

```sh
httpx -u <authorized-host-or-url> -duc -random-agent=false \
  -H 'User-Agent: <task-browser-ua>' \
  -title -td -sc -cl -location -ip -cname \
  -json -silent -rl 10 -t 2 -timeout 10 -retries 0 \
  -maxhr 5 -fhr -maxr 3 -o evidence/httpx.jsonl
```

For multiple authorized targets, write the exact list in the run directory and use `-l`. Never put unreviewed third-party results into the target list.

## Options by question

- Ports: `-p 80,443,8080,8443` only when those services are authorized.
- Content type/server/response time: add `-ct -server -rt` when useful for fingerprint confidence.
- WebSocket: add `-ws`; hand off to `websocket-security` for actual message testing.
- TLS: add `-tls-grab` for certificate evidence; use `-tls-probe` only when derived names remain in scope.
- Screenshots: use the browser MCP instead unless a batch screenshot is specifically needed.

Keep `-fr` off by default; use `-fhr` and a small `-maxr` to avoid leaving the authorized host. Do not use `-unsafe`, arbitrary methods/bodies, custom fingerprints, or dashboard/cloud upload for routine probing.

## Evidence and handoff

- Preserve JSONL and distinguish timeout, connection failure, filtered response, and no HTTP service.
- A CDN or cloud IP identifies hosting, not authorization or legal ownership.
- Technologies and titles are fingerprints with confidence limits, not findings.
- Register confirmed web assets and use `web-app-pentest`, `api-security`, or `nuclei` for the next appropriate stage.
