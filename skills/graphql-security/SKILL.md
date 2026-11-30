---
name: graphql-security
description: "Invoke for authorized GraphQL-specific security testing: schema and resolver mapping, node/edge/field authorization, mutations, global object IDs, aliases and batching, query depth/cost controls, persisted queries, introspection, error disclosure, and subscriptions without resource exhaustion."
---

# GraphQL security testing

Use this skill instead of repeating the general GraphQL section in `api-security`. Map the operation and resolver boundary before testing payloads.

## Boundaries

- Use supplied test identities, objects, and tenants. Do not enumerate real objects through global IDs or batching.
- Introspection, GraphiQL, field suggestions, and detailed errors are configuration observations, not vulnerabilities without sensitive impact.
- Deep nesting, circular fragments, large aliases, batching, and high-cost queries can degrade service. Use only tiny structural probes and do not attempt availability testing without a separately approved budget.
- Stop after unauthorized object, field, mutation, tenant, or subscription access and preserve minimal evidence.

## Schema and transport mapping

- Identify HTTP methods, content types, GET versus POST behavior, batching, multipart uploads, subscriptions, persisted queries, and alternate endpoints.
- Record schema sources actually available: introspection, documentation, client queries, field suggestions, or source handoff. Do not claim schema coverage when only suggestions were available.
- Inventory Query, Mutation, Subscription, interfaces/unions, global `node`/`nodes` lookups, pagination, custom scalars, directives, and cost/depth controls.
- Note authentication at the transport and at each resolver; a successful connection does not imply operation authorization.

## Authorization at every graph layer

Use two accounts and, when available, two operator-controlled tenants to test:

- root operations and their resolver-level role checks;
- parent nodes, child nodes, edges, and individual fields independently;
- alternate paths to the same object through nested relationships, interfaces, unions, search, and global IDs;
- mutations, approval fields, ownership/role assignment, and batch/bulk operations;
- field-level sensitive data omitted by the UI but returned by the schema;
- subscriptions after role change, object transfer, logout, or session expiry.

Record the operation name, variables, identity, object owner, expected policy, response path, and exact unauthorized data or state transition. Do not report a visible ID as IDOR without the controlled cross-account result.

## Query structure and abuse controls

- Compare equivalent operations using aliases, fragments, batching, and alternate content types to find inconsistent validation or authorization.
- Check whether rate limiting counts HTTP requests, operations, resolved objects, or actual query cost. Use a minimal two-operation probe only.
- Review depth, amount, pagination, complexity, timeout, and resolver limits through configuration or bounded behavior. Do not send intentionally expensive production queries.
- Test persisted-query allowlisting and whether arbitrary operations bypass it, using harmless known fields.
- Review custom scalar validation and resolver inputs for injection, SSRF, file access, and unsafe downstream calls; hand off to the relevant specialist skill.

## Errors and information exposure

- Check stack traces, debug extensions, internal service names, resolver paths, and exception details for concrete sensitive content.
- Treat schema visibility as a risk in context: public APIs may intentionally expose introspection. Do not assign severity based only on its presence.
- Ensure errors do not reveal other objects' field values or authorization decisions.

## Reporting

Include the graph path and resolver boundary, attacker/test identity, minimal query and variables, expected versus actual policy, and exact response path. Separate authorization findings, resource-control weaknesses, information exposure, and intentional public schema configuration.

Reference: [OWASP GraphQL Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html) and [OWASP WSTG GraphQL testing](https://owasp.org/www-project-web-security-testing-guide/stable/4-Web_Application_Security_Testing/12-API_Testing/01-Testing_GraphQL).
