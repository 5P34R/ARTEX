---
name: red-team-campaign
description: "Invoke to plan or execute an authorized objective-driven red-team or adversary-emulation engagement: rules of engagement, threat and ATT&CK mapping, attack-path hypotheses, controlled initial access and post-access validation, deconfliction, detection measurement, stop conditions, and cleanup."
---

# Objective-driven red-team campaign

Use this skill for an authorized campaign that measures whether an attacker can achieve a defined business objective and whether defenders detect the path. It coordinates the specialized OSINT, infrastructure, web, API, reverse-engineering, and EDR skills rather than replacing their technical detail.

## 1. Establish the operation contract

Before action, record in `campaign/roe.json`:

- business objectives and success criteria, expressed as controlled demonstrations rather than data theft;
- authorized legal entities, environments, identities, networks, applications, and explicit exclusions;
- permitted techniques, testing windows, source infrastructure, request/rate limits, and maximum impact;
- named operator, technical emergency contact, defender awareness, and deconfliction channel;
- forbidden actions and explicit approval gates;
- evidence handling, retention, reporting, cleanup, and restoration requirements.

Corporate ownership or a brand relationship does not establish scope. Absence of a rule is not permission. If the objective cannot be tested safely, define a tabletop or lab alternative and stop the live path.

## 2. Model the adversary and objective

Record the threat profile, initial capabilities, relevant MITRE ATT&CK tactics/techniques, and the shortest plausible paths to the objective. For every path maintain:

| Field | Purpose |
|---|---|
| hypothesis | The attack assumption being tested |
| preconditions | Access, identity, exposure, or behavior required |
| authorized actions | Exact techniques currently permitted |
| observation | What actually happened, with timestamp and evidence |
| detection | Expected and observed telemetry/response |
| next gate | Safe next step or approval needed |

Prefer evidence-producing steps that also answer a defensive question. Avoid technique tourism unrelated to the objective.

## 3. Execute in bounded stages

### Reconnaissance and exposure

Use `osint`, `bbot-recon`, and `external-infrastructure-pentest` to establish sourced leads and authorized attack surface. Do not convert third-party relationships or provider assets into targets.

### Initial access validation

Use `web-app-pentest` and `api-security` for application paths. Use only supplied test identities and explicitly permitted social-engineering or credential exercises. A single controlled proof of access is sufficient; do not expand because access succeeded.

### Post-access objective demonstration

This stage requires explicit authorization for the exact objective and environment. Unless the operation contract says otherwise, do not establish persistence, dump credentials, disable defenses, move laterally, escalate across tenants, modify production records, or exfiltrate real data.

Prefer a pre-created canary, synthetic record, test host, or operator-owned account as the objective marker. Demonstrate the minimum capability and stop. Do not chain into a more impactful action merely because it is technically reachable.

### Detection and response measurement

For each action record start/end time, source identity, target, technique ID, artifacts created, expected telemetry, actual alert/log evidence supplied by the defender, response time, and visibility gaps. Never disable or delete logs to make the path succeed.

## 4. Deconfliction and stop conditions

Pause the affected path and notify the operator when:

- scope ownership or authorization becomes uncertain;
- behavior differs materially from the baseline or threatens availability/integrity;
- real credentials, personal data, customer data, or sensitive records appear;
- critical or high-impact access is suspected or achieved;
- an unrelated incident or defender response makes continued activity ambiguous;
- a third party, unrelated tenant, or unapproved network becomes involved.

Do not retry, automate around, or broaden the action while paused. Preserve only minimal redacted evidence needed for review.

## 5. Cleanup and closure

Maintain `campaign/artifacts.jsonl` from the first action with every account, file, token, rule, scheduled task, application object, network change, and test record created. Remove only artifacts created by the campaign, verify restoration against the baseline, and obtain operator acknowledgement for anything that cannot be removed safely.

The final report should contain:

- executive objective outcome and business impact;
- the confirmed attack path, including failed and detected steps;
- ATT&CK mapping and detection timeline;
- evidence-backed findings with minimal reproduction steps;
- scope and coverage limitations;
- prioritized preventative and detective improvements;
- cleanup/restoration status and retained-evidence inventory.

## Completion check

- Every executed action is traceable to the operation contract and an objective.
- Every access transition has a controlled demonstration and an explicit stop decision.
- Detection claims cite actual telemetry or are marked unobserved.
- No real data exfiltration, unapproved persistence, destructive action, or out-of-scope expansion occurred.
- Campaign artifacts are cleaned up or explicitly acknowledged by the operator.
