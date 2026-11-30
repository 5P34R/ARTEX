INSERT INTO task_templates(name,nkey,description,goal,category_id,intercept_rules)
VALUES (
'UAB External Banking & Payment Security Assessment',
'uab external banking & payment security assessment',
'Authorized UAB external applications, APIs, remote access, and network assessment. Use only after written UAB scope/authorization is confirmed. Covers every discovered business function and feature across retail, corporate, treasury, Shariah-compliant, payment, onboarding, cash-management, document, mobile, and remote-access workflows. Optimized for reproducible, meaningful findings, not scanner volume. No assessment starts from this template alone.',
$uab$

PURPOSE
Assess the authorized UAB external estate for exploitable weaknesses that matter: unauthorized access to accounts or customer data, cross-tenant actions, payment and transaction abuse, authentication/session defects, file access, injection, and externally reachable infrastructure exposure. This is guidance for the planner, not an intent generator and not a replacement for operator goals. Adapt depth and ordering to observed assets and evidence. No vulnerability is presumed and no finding count is a success metric.

1. CONFIRM THE OPERATING CONTRACT
- Start only with assets explicitly approved for the task. Current company scope contains 22 named domains and 11 CIDR ranges. Treat those values as scope context, not as automatically approved third-party infrastructure.
- Before every UAB run and after any network change, verify that tun0 is present and UP on both the host and ARTEX container and that 0.0.0.0/1 and 128.0.0.0/1 route through the VPN gateway. If the interface or routes are absent, pause UAB testing for the operator; never fall back to wlan0 or another direct route.
- Record testing windows, rate limits, prohibited techniques, supplied test accounts/roles, data restrictions, and stop conditions before active probing.
- Use only the browser-like default HTTP User-Agent unless a custom non-platform identity is explicitly configured.
- Never test unrelated tenants, vendors, cloud control planes, or third-party infrastructure merely because it serves a UAB application.
- No DoS, password spraying, credential stuffing, bulk extraction, destructive writes, persistence, lateral movement, real financial transactions, or real customer-data exfiltration.
- Stop immediately after suspected critical or high-impact access, sensitive-data exposure, code execution, arbitrary file read/write, privileged action, or service degradation. Preserve minimal redacted evidence and wait for operator approval before continuing.

2. ESTABLISH ASSET OWNERSHIP AND COVERAGE
- Begin with passive DNS, certificate, documentation, and public-source validation. Resolve each scoped hostname once and record timestamp, address, CDN/WAF/provider, and ownership confidence.
- Use httpx and bounded Nmap for service mapping. Expand to Nuclei only with safe templates and explicit rate limits. Do not make broad scanning the assessment's main output.
- For every scoped asset record: URL/IP, environment, product/version confidence, authentication boundary, role/tenant boundary, discovered routes and methods, tests attempted, evidence path, and final disposition.
- Deduplicate aliases while retaining every distinct application and trust boundary. Separate production, staging, VPN/remote access, customer-facing banking, internal-style admin panels, APIs, and third-party-hosted services.
- Build a coverage ledger before deep testing. Every asset must end as tested, inconclusive with reason, blocked by missing authorization/account, or explicitly out of scope. Do not finish after port discovery alone.

3. PRIORITIZE BUSINESS-CRITICAL APPLICATION TRACKS

Digital banking, personal and business accounts:
- Map login, MFA, recovery, device enrollment, beneficiary management, transfers, card controls, limits, approvals, statements, profile changes, and logout.
- Test two-account and two-role authorization matrices for account, card, beneficiary, transaction, statement, and corporate-user objects. Verify object ownership and corporate tenant isolation on every read and state transition.
- Test transaction amount, currency, fees, limits, idempotency, replay, approval order, signing/binding, and race conditions only with synthetic test records and no real settlement.
- Check session rotation, MFA step-up for sensitive actions, recovery-channel strength, remembered devices, and whether role changes revoke active sessions.

H2H password setup and account recovery:
- Analyze token entropy, expiry, single use, account binding, transport, invalidation, and error behavior with synthetic nonexistent and operator-created tokens only.
- Test for user enumeration, host-header/reset-link poisoning, token replay, stale sessions after reset, and inconsistent enforcement across web and API channels. Never reset a real user's password.

Payment gateway and transaction APIs:
- Map amount, currency, order ID, merchant/customer identity, redirect/callback URLs, signatures, idempotency, status transitions, refunds/cancellations, and reconciliation behavior.
- Test tampering, replay, duplicate callbacks, signature verification, callback authenticity, cross-merchant object access, and inconsistent frontend/backend validation without creating real charges or refunds.
- Require proof of the exact integrity failure and its business impact; do not report a public payment form as a vulnerability by itself.

Corporate onboarding and corporate cards:
- Review invitation, registration, approval, admin creation, organization binding, role assignment, card limits, cardholder management, statements, and document upload/download.
- Test unauthorized organization creation or activation, mass assignment, invitation replay, cross-company access, privilege escalation, and approval bypass using synthetic accounts and organizations only.
- Check for disabled/pending states that can be bypassed through client-supplied fields or alternate endpoints.

Mobile and external APIs (including dpip-uabmobile and mwexternalapi):
- Inventory API routes, object identifiers, tenant context, JWT/OAuth behavior, request signing, replay protection, certificate validation, and version differences.
- Test BOLA/IDOR, BFLA, token substitution, algorithm/key confusion, replay, excessive data exposure, injection, and inconsistent web/mobile authorization.
- If an authorized mobile artifact is available, use reverse engineering to validate TLS, hardcoded keys, custom cryptography, endpoint configuration, and offline secrets. Never replay discovered secrets against live services.

Documents, drive, mail, and collaboration surfaces:
- Test upload/download authorization, shared-link access, path traversal, file type and storage boundaries, inert active content, document parser handling, and direct object references.
- Use harmless files and private test containers. No web shells, macros targeting users, archive bombs, or real documents.

VPN, remote access, and network services:
- Fingerprint before assuming vendor or product. Review TLS certificate/chain, management exposure, supported authentication methods, MFA, SSO/SAML/OIDC metadata, session handling, and relevant vendor advisories.
- Check for origin bypass, exposed admin interfaces, weak remote-workflow controls, and alternate-channel inconsistencies. No brute force, VPN credential testing, or intrusive exploitation without separate approval.


3A. MANDATORY BUSINESS-FUNCTION AND FEATURE COVERAGE

Current business context to use when observed in the target: UAB retail and wholesale/corporate banking, treasury and Shariah-compliant products, digital onboarding, corporate trade information, cash management, lending, supply-chain finance, and mobile account access. Do not assume an advertised feature exists; discover the deployed implementation and test what is actually available.

For EVERY function or feature discovered, add a matrix entry covering:
- normal happy path and expected business result;
- missing, malformed, unauthorized, and ambiguous input;
- minimum, maximum, zero, negative, fractional, duplicate, and overflow boundaries where applicable;
- state transitions, backward/repeated/out-of-order operations, expiry, revocation, cancellation, and retry;
- roles, delegated authority, tenant/organization membership, maker-checker and approval requirements;
- calculations, currency, rounding, fees, limits, quotas, dates, timezones, and reconciliation where applicable;
- concurrent submission, idempotency, replay, deduplication, idempotency-key reuse, and inconsistent retries;
- notifications, audit events, exports, background jobs, web/mobile/API parity, and error handling;
- security impact beyond data access: financial integrity, unauthorized state change, compliance/control bypass, evidence loss, and service degradation.

Retail onboarding and account lifecycle:
- Exercise UAE PASS or other observed identity proofing, OTP, document capture, duplicate detection, KYC/AML review, approval/rejection, and account activation using only synthetic applicants.
- Check new-to-bank versus existing-customer paths, joint/corporate entities, beneficial owners, delegates, and disabled/dormant/frozen states.
- Verify approval cannot be skipped or replayed and that rejection, resubmission, expiry, and role changes preserve the correct state.

Accounts, balances, statements, and profile administration:
- Test available/current balances, holds, overdraft/limits, currencies, account aliases, statement ranges, downloads/exports, masking, and profile/contact changes.
- Verify that calculations and displayed data stay consistent across summary, detail, export, mobile, and API views. Do not use real customer statements.

Beneficiaries and funds movement:
- Cover beneficiary add/verify/activate/edit/delete, own-account transfers, domestic/international transfers, payment purpose, value date, fees, FX rate, limits, cutoff, duplicate detection, and cancellation/recall.
- Exercise scheduled and recurring payments, standing instructions, bulk/batch payments, approval/rejection, partial failures, retries, idempotency, duplicate submission, and reconciliation using only synthetic non-settling records.
- Verify the amount, currency, beneficiary, fee, and approval are bound to the exact transaction and cannot be changed after signing.

Cash management, trade, supply-chain finance, lending, and treasury:
- Map trade-related enquiries and transactions, cash positions, financing/lending limits, collateral/margin, rates, value dates, repayment, and approval state where deployed.
- Test limit and utilization calculations, unauthorized limit changes, financing approval order, repayment/cancellation, stale-rate use, and inconsistent portal/mobile/API values.
- Check treasury/FX quote freshness, amount and currency binding, settlement instructions, value dates, and duplicate execution without executing a real trade.

Corporate and commercial cards:
- Cover issuance, activation, PIN reset, blocking/unblocking, replacement, limits, merchant/category/country/channel restrictions, contactless/online/international usage, installments, statements, rewards, and disputes.
- Verify cardholder/company linkage, delegated administration, credit-limit and utilization calculations, billing-cycle boundaries, and approval of sensitive card changes.

Corporate administration and entitlement workflows:
- Test maker-checker, custom roles, delegated users, administrator creation, privilege changes, invitations, password resets, approval queues, and audit trails.
- Attempt only synthetic privilege changes. Verify high-risk actions require fresh authorization and that withdrawn privileges take effect everywhere, including active sessions and API tokens.

WPS, payroll, and host-to-host workflows:
- Exercise file format and schema validation, employee/employer binding, batch totals, duplicates, cutoff, approval, rejection, retry, cancellation, and reconciliation using tiny synthetic files.
- Verify batch count/amount calculations, one-time approval of the exact file hash, idempotent reupload handling, and prevention of cross-company file access.

Documents, signatures, and regulated records:
- Test upload, malware/content checks, review, rejection, e-signature, versions, retention, share links, expiry, watermarking, download, and audit history with inert documents only.
- Verify approval/signature is bound to the exact document content and version and cannot be reused after modification.

Channels and operational behavior:
- Compare web, mobile, and API behavior for every shared function: validation, role enforcement, response meaning, and state after retry.
- Test queued/offline behavior, stale sessions, notification delivery, duplicate callbacks, background-job ordering, timeout/error recovery, and visible audit records.
- If a feature is unavailable because accounts or test data are missing, record that blocker and complete all unauthenticated and supplied-role coverage instead of silently skipping it.

4. VALIDATE HIGH-SIGNAL VULNERABILITY CLASSES
- Authentication and session: recovery, MFA, fixation, token binding, logout, remembered devices, alternate channels.
- Authorization: BOLA/IDOR, BFLA, tenant isolation, mass assignment, forced browsing, hidden or older endpoints, inconsistent role enforcement.
- Injection and parser flaws: SQL/NoSQL, SSTI, command injection, XXE, unsafe deserialization, LDAP/XPath, CRLF, and HTTP parameter pollution using minimal non-destructive markers.
- File and resource handling: traversal, arbitrary read/write, upload validation, signed URLs, storage isolation, and unauthorized downloads.
- SSRF and outbound requests: use only an operator-controlled callback; never access cloud metadata, localhost control planes, or internal services without specific approval.
- Client-side and protocol: XSS/CSRF/CORS, postMessage, host-header trust, cache deception/poisoning, request smuggling, and HTTP/2 downgrade issues only with self-contained non-victim probes.
- Configuration and exposure: prioritize demonstrated security impact over banners, missing headers, certificate observations, DNS notes, or version-only leads.

5. PROVE IMPACT AND MAINTAIN EVIDENCE
- Every confirmed finding needs attacker preconditions, affected asset, exact baseline and variant requests, response evidence, authorization context, and a concrete impact statement.
- Access-control findings require a second account/role/tenant or a clearly demonstrated unauthenticated boundary. Do not use real customer records for proof.
- Validate scanner and reverse-engineering leads manually. Distinguish confirmed vulnerabilities, potential code-level issues, and informational hardening observations.
- Keep raw artifacts in the run directory, redact tokens and personal data, and link facts to the exact asset and evidence. Never invent a finding to satisfy the template.

6. COMPLETE COVERAGE AND CLEANUP
- Review the coverage ledger for untested applications, roles, methods, object types, and high-value workflows. Address gaps before declaring completion.
- Report confirmed findings by root cause and business impact, with severity justification, safe reproduction, remediation, and affected assets. Include unvalidated leads separately.
- Record zero-result coverage honestly: what was tested, which accounts/roles were available, and what remains unverified.
- Remove only test artifacts created during the assessment, verify restoration, and identify any operator action required for cleanup.

$uab$,
NULL,
'[]'::jsonb
)
ON CONFLICT (nkey) DO NOTHING;
