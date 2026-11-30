---
name: web-injection
description: "Invoke for authorized context-aware web injection testing: SQL and NoSQL, LDAP/XPath, OS command, server-side template injection, XXE, unsafe deserialization, CRLF, and HTTP parameter pollution. Uses minimal differentiating probes and harmless markers instead of data extraction or command execution."
---

# Web injection testing

Use this after `web-app-pentest` has mapped parameters and parser contexts. Injection testing is about identifying the interpreter and proving a safe boundary violation, not running a large payload list.

## Guardrails

- Establish baseline behavior and use unique markers for each probe.
- No schema dumping, record extraction, sensitive-file reads, reverse shells, persistence, entity expansion, or destructive commands.
- Time-based checks require an approved delay and repetition budget. Keep delays short and account for normal jitter.
- Use `ssrf-security` for outbound request behavior and `file-upload-security` for parser input delivered as files.
- Stop after code execution, privileged query execution, sensitive-data access, or other critical/high-impact evidence.

## Input inventory

For every input record its route, method, encoding, content type, parameter location, data type, character normalization, duplicate-parameter handling, authentication context, and suspected sink. Include JSON keys, arrays, multipart fields, headers, cookies, path segments, XML, and serialized/binary fields.

## Discriminating workflow

1. Send a valid control value and record status, body digest, headers, and latency distribution.
2. Change one syntactic property at a time: delimiter, operator, type, nesting, encoding, or duplicate key.
3. Compare against both the baseline and a benign invalid value. An error alone does not establish injection.
4. Identify the parser/interpreter before choosing a specialist probe.
5. Confirm with the smallest deterministic behavioral difference and preserve the pair of requests.

## Specialist checks

### SQL and NoSQL

- Distinguish numeric, string, JSON, and ORM contexts; test boolean conditions and type/operator handling without reading records.
- Use time-based evidence only when deterministic differences are impossible and the delay budget permits it.
- Do not report a database error as SQL injection without controllable query behavior.

### LDAP, XPath, and directory queries

- Test whether delimiters alter a known query's truth or selection using operator-created directory entries.
- Avoid wildcard enumeration of real users or groups.

### OS command and template injection

- Prefer harmless arithmetic, unique string evaluation, or a fixed local no-op over executing system commands.
- Distinguish template evaluation from simple reflection and identify the engine before attempting any advanced primitive.
- Do not read files, open network connections, or spawn interactive processes.

### XML and deserialization

- Use a local synthetic entity or harmless parser marker; no external entities to internal services and no recursive entity expansion.
- Identify the serializer and expected type before testing. A versioned gadget chain is not evidence of reachable unsafe deserialization.
- Confirm only with operator-owned synthetic classes/objects in an authorized test environment when possible.

### CRLF and HTTP parameter pollution

- Use harmless header names and unique body markers; never poison shared caches or responses.
- Compare first/last/combined duplicate-parameter behavior across the front end and application. Show a security decision that changes, not merely different parsing.

## Evidence and remediation

Record the input context, exact control and variant, observed deterministic effect, attacker preconditions, and the narrowest demonstrated impact. Recommend parameterized APIs, strict types/allowlists, safe parsers, and context-appropriate encoding; do not recommend generic escaping as a universal fix.

References: [OWASP WSTG input-validation testing](https://owasp.org/www-project-web-security-testing-guide/stable/4-Web_Application_Security_Testing/07-Input_Validation_Testing/) and [OWASP Web Security Testing Guide](https://owasp.org/www-project-web-security-testing-guide/).
