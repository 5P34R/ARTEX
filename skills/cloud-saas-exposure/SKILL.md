---
name: cloud-saas-exposure
description: "Invoke for authorized external review of cloud and SaaS exposure: DNS-to-provider attribution, public storage and CDN origins, tenant and application configuration, OAuth/OIDC entry points, dangling cloud resources, public artifacts, and safe validation without modifying provider control planes."
---

# External cloud and SaaS exposure review

Use this skill when an authorized footprint includes cloud-hosted or SaaS-backed applications. It is an external security review, not permission to administer the provider.

## Scope and attribution

- Record the authoritative DNS chain, provider, tenant identifier, canonical endpoint, and observed timestamp for each asset.
- Distinguish organization-owned content from provider-owned IPs, domains, certificates, and control planes. Provider infrastructure is never a target merely because it serves the organization.
- Cloud account numbers, subscription IDs, tenant IDs, and bucket names are identifiers, not proof of authorization.
- Associated companies, acquired companies, and SaaS tenants require explicit scope before active testing.

## Review workflow

### 1. Public cloud resources

- Review object-storage websites, public files intentionally linked by the application, CDN origins, serverless endpoints, container registries, and public development artifacts.
- Test anonymous access with one read-only request to a known public or operator-created object. Do not enumerate buckets, list sensitive keys, upload files, overwrite objects, or change policies.
- For suspected dangling DNS or unclaimed resources, document the DNS and provider error. Do not register, claim, or attach the resource without explicit approval.
- Check whether bypassing a CDN reaches an origin only when both host and origin are authorized. Do not scan provider address ranges to discover origins.

### 2. SaaS application boundaries

- Map the canonical tenant URL, login flow, custom domain, redirect chain, public portals, exposed APIs, and environment labels such as development or staging.
- Verify host-header and tenant routing with harmless requests; a shared SaaS error page is not a vulnerability.
- Review public OAuth/OIDC metadata, client IDs, redirect URIs, scopes, PKCE use, and state handling only for the authorized application client. Do not initiate account takeover or use another user's authorization code.
- Use only supplied test identities. Cross-tenant proof requires two operator-controlled tenants; otherwise report the configuration lead without accessing data.

### 3. Exposure and configuration evidence

- Review public CI artifacts, deployment manifests, JavaScript configuration, mobile configuration, public package registries, and documentation for environment and tenant exposure.
- Mask tokens and credentials at collection time. Never replay them to establish validity.
- Evaluate public management interfaces and debug endpoints by their demonstrated capability, not their title.
- Check TLS and security headers at the application layer while recording which controls are inherited from the provider.

### 4. Controlled confirmation

For a candidate exposure, answer:

1. What resource is organization-controlled and in scope?
2. What can an unauthenticated or low-privilege actor actually do?
3. What is the minimum evidence that proves the boundary without reading real data or changing state?
4. Does the next step touch a provider control plane, another tenant, or a high-impact action requiring approval?

If the safe proof is unavailable, leave the candidate unconfirmed and explain the limitation. Scanner output and public bucket names are not findings by themselves.

## Reporting

Include the provider and tenant attribution, affected URL or resource identifier, authorization context, exact safe probe, minimal response evidence, business impact, and provider-specific remediation. Distinguish misconfiguration, public-by-design content, stale attribution, and unverified takeover leads.

Stop after any sensitive-data exposure, privileged control-plane access, cross-tenant access, or other critical/high-impact result. Preserve redacted evidence and wait for the operator.

## Completion check

- Every active request has an authorized application or resource target.
- No provider control-plane changes, object writes, resource claims, or credential replay occurred.
- Cross-tenant claims use operator-controlled tenants or remain unconfirmed.
- The report separates organization responsibility from provider-owned infrastructure.
