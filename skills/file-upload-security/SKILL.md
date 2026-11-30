---
name: file-upload-security
description: "Invoke for authorized file upload, import, document/media processing, and download security testing: extension/MIME/signature validation, filenames and paths, storage boundaries, active content, archives, parser isolation, authorization, and inert end-to-end proof."
---

# File upload, processing, and download security

Use this skill for avatars, documents, media, CSV/XML/JSON imports, archives, and other untrusted file workflows. Do not upload a web shell or active payload to production to prove a file-handling issue.

## Test setup

- Use a dedicated test account, private container/library, and inert files created for the test.
- Record accepted business formats, size/count limits, authorization, malware/content scanning, transformations, storage location, delivery origin, and cleanup method.
- No archive bombs, oversized floods, macros targeting real users, malware samples, or files containing real sensitive data.
- Stop if a file executes on a server, crosses a tenant boundary, overwrites another object, or creates high-impact access.

## Upload matrix

For each workflow create small, inert fixtures that vary one property at a time:

- allowed and disallowed extensions, case, multiple extensions, missing extension, and encoded names;
- declared MIME type versus actual signature and parser-recognized content;
- empty, truncated, malformed, polyglot, and valid files with inert extra content;
- long names, Unicode normalization, path separators, traversal segments, reserved names, leading dots/hyphens, and collision attempts against test objects;
- compressed files with ordinary nested content only; record compression ratio checks without attempting resource exhaustion.

A rejected request is one observation. Confirm whether rejection occurs before storage and before expensive parsing, and whether temporary artifacts remain.

## Storage and delivery boundary

- Determine whether the stored name is server-generated and whether the final path is constrained after decoding and normalization.
- Verify files are outside executable web roots or served through a non-executing handler with least-privilege permissions.
- Check the download origin, `Content-Type`, `Content-Disposition`, `X-Content-Type-Options`, cache policy, and authorization on every direct, signed, thumbnail, export, and transformed URL.
- For active formats such as HTML, SVG, PDF, and office documents, verify safe isolation or content processing. Do not execute active content in another user's browser.
- Test read, update, replace, delete, and share permissions using two test accounts and, where available, two test tenants.

## Parser and integration safety

- Identify image/document/video converters, archive extraction, antivirus/CDR, OCR, metadata readers, and asynchronous workers.
- Use harmless malformed fixtures to observe validation and error handling; do not deliberately exhaust CPU, memory, disk, or decompression limits.
- Check that temporary files and derivatives inherit the same access controls and cleanup as the original.
- Test CSRF and message authorization on upload/import initiation and completion callbacks.
- Do not send files to external scanning services unless the engagement permits that disclosure.

## Confirmation and reporting

A strong proof uses an inert file and shows a specific boundary violation: unauthorized download, overwrite of a test object, same-origin active content in an isolated browser, or unintended parser behavior. A successful upload alone is not a vulnerability.

Include the fixture SHA-256, construction details, upload and delivery requests, authorization context, observed transformation/storage behavior, cleanup status, and remediation covering validation, generated names, isolated storage, safe serving, limits, and parser sandboxing.

Reference: [OWASP File Upload Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html).
