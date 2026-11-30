---
name: web-client-security
description: "Invoke for authorized browser and client-side web security testing: reflected/stored/DOM XSS, CSP and HTML injection, CSRF, CORS, clickjacking, postMessage, prototype pollution, browser storage, and client-side trust boundaries with non-destructive proof."
---

# Browser and client-side web security

Use this skill with `playwright-cli` for observed browser behavior. Separate server input handling from the browser source-to-sink path and demonstrate impact without attacking real users.

## Rules

- Use test accounts, an operator-owned browser profile, and an operator-controlled callback origin.
- Use inert markers instead of credential theft, session exfiltration, persistent beacons, or actions against other users.
- Do not store a persistent XSS payload in a shared production view. Prefer a private test object and clean it after confirmation.
- Missing headers or CSP directives are hardening observations until a concrete attack path is demonstrated.

## XSS and DOM analysis

1. Identify source: URL, form/API field, stored object, WebSocket, postMessage, local storage, or server-rendered content.
2. Identify the exact output context: HTML text, element attribute, JavaScript string, URL, CSS, DOM HTML, script URL, or browser API.
3. Use a unique inert marker to observe encoding and DOM transformations before choosing a context-specific execution check.
4. Record the browser-observed sink and affected page/role. Server reflection without a dangerous browser context is not XSS.
5. Evaluate CSP and Trusted Types as mitigations actually enforced by the browser, not as textual headers alone.

For stored content, test private ownership, sharing, export, admin review, and notification paths only with test accounts. Stop after proving execution in another role's browser; do not act as that role.

## CSRF and cross-origin behavior

- Inventory state-changing operations and whether they use cookies or ambient browser authority.
- Check anti-CSRF token presence, validation, binding, replay, SameSite behavior, content-type constraints, and Origin/Referer validation as applicable.
- Test simple cross-origin requests with a harmless test-object action. Reading a response and causing a state change are separate impacts.
- For CORS, record exact origin reflection, credential handling, preflight behavior, exposed headers, and whether sensitive data is actually returned. Wildcard or reflected ACAO alone is not enough.
- Review WebSocket handshakes through `websocket-security`, since cookies may be sent during upgrade.

## Clickjacking and postMessage

- Check frame-ancestors and legacy frame protections in the actual browser, then show a meaningful sensitive action that remains frameable.
- Inventory message listeners and senders. Verify origin, source window, schema, and authorization before processing.
- Use an operator-controlled test origin and inert message. No real token or user-data capture.

## Prototype pollution and client trust

- Test URL, JSON, and postMessage sources that reach recursive merge or property-assignment logic.
- Confirm prototype modification with a unique non-executable property in an isolated browser context.
- Identify a usable gadget and sink before reporting exploitable prototype pollution; pollution without a security-relevant gadget is a lead.
- Review sensitive values in localStorage, sessionStorage, IndexedDB, service-worker caches, and global JavaScript state. Their presence alone is not a vulnerability without an attacker path.

## Reporting

Provide source, transformation, sink/gadget, browser and version, victim role, test payload, observed effect, and cleanup status. Recommend context-specific encoding, safe DOM APIs, strict origin checks, capability minimization, and appropriate browser controls.

References: [OWASP WSTG client-side testing](https://owasp.org/www-project-web-security-testing-guide/stable/4-Web_Application_Security_Testing/11-Client-side_Testing/) and [PortSwigger prototype pollution](https://portswigger.net/web-security/prototype-pollution).
