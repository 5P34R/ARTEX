---
name: web-auth-session
description: "Invoke for authorized deep testing of web authentication, account recovery, MFA, session lifecycle, JWT, OAuth/OIDC, SAML, SSO, and alternative login channels. Uses operator-controlled identities and controlled flow replay without credential spraying or real account takeover."
---

# Web authentication, federation, and session security

Use this skill when identity behavior deserves more depth than the general `web-app-pentest` workflow. Map each login channel independently, including browser, mobile, API, legacy, and SSO paths.

## Safety and evidence

- Use only supplied or operator-created accounts, including a second account for confusion and binding tests.
- Never spray production passwords, replay intercepted codes, or use tokens belonging to another user.
- Record the complete flow with tokens and secrets redacted: endpoints, parameters, state transitions, cookies, assertions, and server responses.
- Stop after unauthorized account or tenant access and wait for approval. Do not explore the compromised account.

## Account and authentication workflows

- Compare registration, login, logout, password reset, email/phone change, MFA enrollment/recovery, and remember-me across all channels.
- Check account enumeration using normalized response meaning, not a single timing measurement. Repeat enough benign measurements to identify noise.
- Test default or weak credentials only when the exact account and candidate set are authorized and lockout-safe.
- Review recovery-token entropy, expiry, single use, binding to the initiating account, and invalidation after use or a newer reset.
- Test MFA step skipping, remembered-device scope, recovery-code replay, and session elevation after password or factor changes using test identities.
- Check whether alternative channels enforce equivalent authentication, throttling, recovery, and session policy.

## Session lifecycle

- Record cookie attributes and token storage before and after login, privilege change, logout, timeout, and password reset.
- Test session fixation with two test accounts, rotation after authentication, replay after logout, absolute/idle timeout, and concurrent-session behavior.
- Verify server-side invalidation rather than relying on the browser deleting a cookie.
- For SSO, test both application logout and identity-provider logout, including whether existing sessions and long-lived channels remain active.
- Treat JWT signature verification, issuer, audience, expiry, not-before, subject, key selection, and algorithm handling as server-side requirements. A decodable JWT is not a vulnerability.

## OAuth 2.0 and OpenID Connect

1. Identify `client_id`, `redirect_uri`, grant/response type, scopes, state, nonce, PKCE, and response mode. Read the provider's published discovery metadata when authorized.
2. Test exact callback matching and the binding of state/nonce to the initiating browser session and identity.
3. Check that the code exchange repeats the same client, redirect URI, scope, and code challenge; do not redeem another principal's code.
4. Check token audience, issuer, signature, expiry, scope, and the binding between access token, ID token, userinfo, and local account.
5. Review implicit and legacy flows for token exposure in URLs, browser history, referrers, logs, postMessage, and client-side storage.
6. Account-linking tests use two operator-controlled identities and stop once incorrect binding is demonstrated.

## SAML and SSO

- Map SP, IdP, ACS, metadata, RelayState, NameID, signatures, encryption, and intended audience.
- Test XML signature wrapping or assertion modification only with synthetic assertions for a test identity in an authorized environment.
- Verify response/assertion signature coverage, issuer, audience, recipient, destination, conditions, expiry, and replay protection.
- Do not assume a signed element protects unsigned elements that the application actually consumes.

## Reporting

Name the identity channel, attacker preconditions, affected test account boundary, exact flow transition, and security impact. Include redacted requests and proof of invalidation or improper acceptance. Configuration observations without a working identity bypass remain hardening notes.

References: [OWASP WSTG authentication and session testing](https://owasp.org/www-project-web-security-testing-guide/stable/4-Web_Application_Security_Testing/04-Authentication_Testing/) and [PortSwigger OAuth authentication](https://portswigger.net/web-security/oauth).
