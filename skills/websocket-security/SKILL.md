---
name: websocket-security
description: "Invoke for authorized WebSocket and real-time channel testing: upgrade authentication, Origin validation and CSWSH, long-lived session expiry/logout, per-message authorization, injection, replay, subprotocols, compression, tunneling, and monitoring without connection or message flooding."
---

# WebSocket and real-time channel security

Use this skill for native WebSockets and frameworks layered over them. Also consider Socket.IO, STOMP, SSE, and GraphQL subscriptions, while preserving their protocol differences.

## Boundaries

- Use WSS, test identities, test channels/objects, and an operator-controlled origin.
- Do not exhaust connections, flood messages, send oversized frames, or test decompression behavior against production. Review those controls through configuration or an isolated lab.
- Do not put tokens in URLs during testing or retain complete sensitive message logs.
- Stop after cross-user/tenant access, unauthorized actions, or critical/high-impact behavior.

## Handshake and origin review

1. Capture the upgrade request: scheme, path, cookies, tokens, `Origin`, subprotocols, extensions, and proxy behavior.
2. Test anonymous and unauthenticated connections and whether protected data is sent before authentication completes.
3. Test Origin validation with an operator-controlled origin. Browser JavaScript cannot arbitrarily override the Origin header; use a browser-driven test for CSWSH rather than a forged header alone.
4. Verify an allowlist performs exact origin comparison and that authentication is still required after origin acceptance.
5. Review anti-CSRF tokens where used, SameSite behavior, and whether a cross-site connection can perform a harmless test-channel action.

A successful cross-origin handshake is a lead; demonstrate authenticated channel use to confirm CSWSH.

## Long-lived session lifecycle

- Test logout, session expiry, password/role change, token revocation, and idle timeout while a test connection remains open.
- Check token refresh and whether old connections retain prior authorization.
- Verify heartbeat/timeout handling through normal small messages, not resource exhaustion.
- For token-based browser clients, prefer controlled first-message authentication over query tokens and verify unauthenticated connections cannot receive protected data.

## Message-level security

- Inventory message types, destinations, object IDs, commands, binary formats, and subprotocol handlers.
- Check authorization for every action and destination, not just connection establishment. Use two accounts and two test channels/tenants where available.
- Test subscription filters, channel renaming, private-channel membership, object transfer, and revoked access.
- Use `web-injection` for message fields reaching interpreters and `web-client-security` for messages rendered by browsers. A frame can carry the same injection classes as HTTP input.
- Test schema/type confusion, unknown actions, duplicate messages, replay, and stale authorization with harmless test messages.
- Check whether server timestamps, nonces, idempotency keys, or transaction state prevent replay where the business action requires it.

## Infrastructure and observability

- Review compression negotiation, proxy upgrade handling, service tunneling, frame limits, backpressure, and connection quotas through configuration or isolated tests.
- If TCP/service tunneling exists, verify independent authentication and destination authorization rather than relying on the web session.
- Confirm connection, authentication, authorization, validation, and abnormal-disconnect events are logged without full tokens or sensitive message bodies.

## Reporting

Include handshake and message evidence, protocol/framework, identity and channel, origin/source context, expected policy, observed behavior, and session timing. Distinguish missing Origin validation from confirmed CSWSH and handshake access from message-level impact.

Reference: [OWASP WebSocket Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/WebSocket_Security_Cheat_Sheet.html) and [RFC 6455](https://www.rfc-editor.org/rfc/rfc6455).
