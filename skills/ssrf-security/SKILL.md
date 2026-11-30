---
name: ssrf-security
description: "Invoke for authorized server-side request forgery testing of URL fetchers, webhooks, importers, renderers, remote media, and service callbacks. Uses operator-controlled callbacks, parser/DNS/redirect analysis, and explicit network boundaries without cloud metadata access or internal scanning."
---

# Server-side request forgery testing

Use this skill whenever user input can cause the application to initiate a network or local resource request. SSRF is a capability boundary, not just a reflected URL.

## Hard boundaries

- Use an operator-controlled callback service with a unique, non-sensitive token per attempt.
- Do not access cloud metadata, localhost administration, private network services, unrelated tenants, or third-party control planes without explicit authorization for that exact destination.
- Do not scan internal ports, read local files, use non-HTTP schemes against internal services, or exfiltrate response data.
- A callback establishes server-side network behavior. It does not by itself prove access to sensitive internal resources.
- Stop after privileged network reachability, credential/data exposure, or other critical/high-impact evidence.

## Surface inventory

Map URL-taking parameters and indirect sources: webhooks, callback URLs, avatar/image imports, RSS and document imports, PDF/rendering services, link previews, remote templates, SSO metadata, package imports, and server-side monitoring. Record whether the request is synchronous, queued, retried, signed, or triggered by a later worker.

## Controlled testing workflow

1. **Baseline:** submit a valid operator-controlled URL and capture the callback's method, path, headers, source network, timing, redirects, and user agent. Redact sensitive headers before storage.
2. **Response channel:** determine whether the attacker receives response status, body, timing, or only a blind callback. Do not label blind SSRF as data exfiltration.
3. **Parser canonicalization:** compare how validation and the actual client interpret scheme, authority, userinfo, host, port, path, fragments, encodings, and unusual separators. Reject parser disagreement rather than treating it as proof of internal access.
4. **Redirect policy:** redirect from the operator-controlled endpoint to another operator-controlled endpoint first. Record whether validation is reapplied after every redirect and retry.
5. **DNS behavior:** with an operator-controlled DNS zone, observe resolution and connection-time behavior. Test rebinding only in an approved lab or against destinations owned by the operator.
6. **Address policy:** assess IPv4/IPv6 normalization, mapped addresses, NAT64 behavior, and special-use ranges through code/configuration review or an isolated harness before any live probe.
7. **Protocol and method policy:** identify allowed schemes, ports, methods, headers, and body behavior using only controlled destinations.

## Webhooks and asynchronous fetches

- Record signature verification, replay handling, destination changes, retries, timeouts, and failure queues.
- Check whether a different user or tenant can trigger, modify, or read another test object's callback.
- Keep callback payloads inert and avoid logging authorization headers or callback secrets in the report.
- Account for delayed requests after the intent ends; keep evidence collection bounded and clean up registered webhooks.

## Confirmation and reporting

Classify the result precisely:

- server-side request to a controlled external endpoint;
- validated restriction bypass to another controlled endpoint;
- blind versus response-reading behavior;
- explicitly authorized internal boundary demonstration;
- unverified lead without demonstrated network behavior.

Include the original feature request, destination value, callback evidence, parser/redirect/DNS stage, attacker preconditions, and demonstrated impact. Recommend destination allowlists where feasible, connection-time address enforcement, safe parsing, redirect/retry validation, restricted schemes, and network egress controls.

Reference: [OWASP SSRF Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html).
