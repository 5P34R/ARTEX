---
name: http-protocol-cache
description: "Invoke for authorized advanced HTTP-layer testing: request smuggling and desynchronization, HTTP/2 downgrade differences, Host/forwarded-header trust, web cache poisoning and deception, response queue behavior, and proxy/backend parser discrepancies using self-contained non-victim probes."
---

# HTTP protocol, proxy, and cache security

Use this skill when the target has a CDN, reverse proxy, load balancer, HTTP/2 front end, or caching layer. These tests can affect other users by design; ordinary automated scanning is not sufficient authorization.

## Mandatory containment

- Prefer a staging environment or isolated lab with the same proxy chain.
- Use unique cache busters and private test objects on every cache probe.
- Never poison shared pages, capture another user's response, or deliberately occupy backend connections.
- Do not run response-queue poisoning, pause-based desync, or cross-user request smuggling against production without a separately approved, contained procedure.
- Stop at unexpected cross-user content, service degradation, or a high-impact primitive and wait for the operator.

## Topology and baseline

Record the observed protocol via ALPN, proxy/CDN headers, redirect behavior, cache status/age, host handling, and normal response distribution. Distinguish front-end behavior from origin behavior using authorized observations. Do not assume an HTTP/2 front end means the backend also uses HTTP/2.

## Request desynchronization

1. Learn where each hop derives message length and how it handles `Content-Length`, `Transfer-Encoding`, duplicate headers, and malformed input.
2. Begin with self-contained, non-blocking probes addressed to a unique test resource. The response must affect only the tester's own connection and contain no victim traffic.
3. Compare HTTP/1.1 and HTTP/2 behavior and document any downgrade inference as a hypothesis until observed evidence supports it.
4. Test normalization differences in pseudo-headers, header names/values, paths, and line endings only inside the approved containment plan.
5. A timeout, connection reset, or smuggled-looking reflection is not proof. Confirm deterministic parser disagreement and a security consequence without involving another user.

If the only available proof requires response queue poisoning or victim interaction, report a contained lead and stop for approval.

## Host and forwarded-header trust

- Test `Host`, `:authority`, `Forwarded`, and `X-Forwarded-*` variants with an operator-controlled domain and unique markers.
- Observe generated links, redirects, reset flows, cache keys, access decisions, and internal routing. Do not send real reset links or access internal virtual hosts without authorization.
- Confirm whether the front end overwrites, appends, or passes these values and which component trusts them.

## Web cache poisoning and deception

1. Identify keyed and unkeyed inputs using unique cache-busted URLs and harmless response markers.
2. Determine whether the variant response is actually cached and whether it remains isolated to the unique key.
3. Show a concrete harmful effect only in a private test response. Never place active content in a shared cache entry.
4. For cache deception, use an operator-created private object and test whether a public/shared cache stores its content. Retrieve only the tester's own cached object.
5. Record cache-control headers, status codes, key composition, TTL, and purge/cleanup evidence.

## Reporting

Include the complete relevant proxy chain, protocol versions, exact normalized request characteristics, cache key or connection containment, observed response, and affected security boundary. Separate reproducible vulnerabilities from parser quirks without impact.

References: [PortSwigger advanced request smuggling](https://portswigger.net/web-security/request-smuggling/advanced) and [PortSwigger web cache poisoning](https://portswigger.net/web-security/web-cache-poisoning).
