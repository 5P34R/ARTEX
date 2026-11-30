---
name: web-authorization-logic
description: "Invoke for authorized deep testing of web access control and business logic: object/function/tenant authorization, privilege manipulation, workflow state machines, price and entitlement abuse, replay, and tightly bounded race-condition validation with test accounts and objects."
---

# Web authorization and business-logic testing

Use this skill for multi-role applications, tenant boundaries, and workflows where a technically valid request can produce an unauthorized business result. Coordinate with `api-security` so the same operation is not tested twice.

## Test contract

- List every supplied role, account, tenant, object type, and state transition. Use only test accounts and test records.
- Build the expected policy with the operator when it is ambiguous. Do not invent intended authorization from field names alone.
- No real payments, inventory changes, invitations, approvals, or customer data. Use a sandbox or synthetic object.
- Stop once unauthorized access or high-impact state change is demonstrated; do not enumerate real objects or widen access.

## Role, object, and tenant matrix

Maintain `authorization-matrix.json` with each operation, expected actors, actual result, baseline request, variant request, and evidence. Include anonymous, each role, a second same-role account, and a second tenant where supplied.

Test:

- direct identifiers in paths, queries, bodies, headers, GraphQL nodes, exports, and asynchronous jobs;
- function-level access through forced browsing, method changes, alternate routes, older versions, and batch endpoints;
- tenant identifiers supplied by the client or inherited from a session, API token, invitation, or hostname;
- read versus write versus share/export permission, including child objects and derived reports;
- server-side enforcement when the UI hides a button or the client omits a field;
- mass assignment of role, owner, tenant, approval, price, or entitlement fields.

A different status code is not proof. Confirm the response content or state change with a controlled cross-account comparison.

## Workflow state-machine testing

1. Draw the intended sequence and invariants: draft, approved, paid, refunded, revoked, expired, and similar states.
2. Attempt only authorized test-object transitions: skipped steps, repeated steps, out-of-order calls, stale-page replay, and direct calls to later handlers.
3. Check whether authorization is re-evaluated at the final sensitive operation or only at workflow entry.
4. Test whether revoked invitations, expired links, changed roles, and transferred objects remain usable.
5. Compare browser, API, import/export, and background-job paths for inconsistent policy enforcement.

## Economic and entitlement logic

- Test quantity, currency, unit price, discount, tax, credit, refund, and entitlement calculations with synthetic transactions.
- Look for client-trusted totals, negative or excessive values, rounding disagreement, coupon stacking, and server/client calculation differences within agreed bounds.
- Verify that approval, signing, or payment proof is bound to the exact object, amount, account, and current state.
- Do not complete a real financial transaction to prove the flaw; a validated server response or sandbox ledger is sufficient.

## Replay and race conditions

- First establish that a nonce, idempotency key, transaction identifier, or state check should make the operation single-use.
- Use the minimum concurrent requests needed, normally two, against a dedicated test object.
- Measure final state and every response. A duplicate response without duplicate effect is not a confirmed race.
- Stop immediately after the invariant breaks; never turn the check into load testing.

## Reporting

State the expected policy, actual actor and victim/test boundary, concrete unauthorized result, affected operations, and safe reproduction. Distinguish a missing control from ambiguous product behavior and document any operator clarification.

References: [OWASP WSTG privilege-escalation testing](https://owasp.org/www-project-web-security-testing-guide/stable/4-Web_Application_Security_Testing/05-Authorization_Testing/03-Testing_for_Privilege_Escalation) and [PortSwigger Web Security Academy](https://portswigger.net/web-security).
