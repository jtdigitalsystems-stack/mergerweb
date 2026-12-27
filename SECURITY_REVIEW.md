# Merger security review — hardened local build

## Scope
Review of the Flask backend and retained browser merger UI in this package. This is a code-level hardening pass, not a penetration test, formal OWASP ASVS assessment, or legal compliance determination.

## Controls added or tightened
- OAuth access and refresh tokens are encrypted with AES-256-GCM before server-side session storage. The 256-bit token-encryption key is separate from `FLASK_SECRET_KEY`.
- Session ID regeneration is attempted after successful OAuth authentication using Flask-Session's session interface.
- Production startup fails closed unless HTTPS cookies, Redis-backed sessions, Redis-backed rate limiting, explicit callback URLs, and the OAuth-backed application sign-in gate are configured.
- Production API routes require a connected Google or Microsoft identity. MFA is expected to be enforced by the identity provider's Conditional Access / MFA policy.
- Host allow-list configuration is enabled through Flask `TRUSTED_HOSTS`.
- SharePoint shared links are restricted to HTTPS and approved Microsoft domains.
- Per-session folder and file registries are bounded; expensive scans, conversions, downloads, and exports have route-specific limits in addition to the global limiter.
- XLSX ZIP/OOXML structure is checked for malformed archives, path traversal entries, encryption, excessive entry counts, large expanded size, and extreme compression ratios before parsing or conversion.
- Cloud PDF and image content receives basic file-signature validation.
- LibreOffice uses a unique temporary directory and per-job profile; output size and execution time remain bounded.
- Security headers include no-sniff, frame denial, COOP/CORP, referrer policy, permissions policy, no-store, CSP, and HSTS when the request is HTTPS.

## Verification performed
- `python -m py_compile app.py` — passed.
- HTML parser validation — passed.
- Extracted inline JavaScript checked with `node --check` — passed.
- Existing feature markers confirmed in the UI: PDF.js, pdf-lib, Sortable, page selection/reordering, annotations, signatures, and merge/export flow.
- Full Flask/OAuth/Google API/Microsoft Graph/LibreOffice integration tests were not run because the runtime dependencies and provider credentials are not installed in this validation environment.

## Remaining production blockers
These items prevent an honest 9/10 or ASVS Level 2 claim today:
1. OAuth scopes remain broad (`drive`, `Files.ReadWrite.All`, `Sites.ReadWrite.All`). Migrate to narrower Google Picker/`drive.file` and appropriately scoped Microsoft access where feasible.
2. Frontend dependencies still load from third-party CDNs; inline JavaScript and inline event handlers require `unsafe-inline` in the current CSP. Self-host reviewed, pinned assets and move to nonce-based CSP/event listeners.
3. LibreOffice is not sandboxed. Deploy conversion in a low-privilege isolated worker/container with CPU, memory, filesystem, and network egress restrictions.
4. No malware scanner is integrated. Add AV/content disarm scanning appropriate to the deployment.
5. Audit events are minimal application logs, not tamper-resistant centralized audit records with retention and alerting.
6. There is no full application RBAC / organization-role model. Production mode uses the connected cloud identity as the application sign-in; enforce MFA at the identity provider and add roles if organizational access tiers are needed.
7. Temporary conversion files are not application-encrypted. Use encrypted ephemeral storage with strict OS permissions and guaranteed cleanup.
8. No live OAuth flow, provider consent, token refresh, cloud upload, concurrency, load, SAST, DAST, or independent penetration tests were performed.
9. Validate tenant consent policy, account type support, redirect URI registration, Redis TLS/authentication, secret rotation, backup/restore, incident response, and deployment configuration before production.

## Assessment
The package has materially stronger controls than the prior local build, but it is **not certified or demonstrated as a 9/10 security implementation**. Do not use it for HIV records, other highly sensitive personal data, or production organizational workloads until the remaining blockers are addressed and independently tested.
