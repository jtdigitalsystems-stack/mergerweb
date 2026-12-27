<<<<<<< HEAD
# Merger — Flask multi-source edition
=======
# Merger Ni Boss Javs — Flask multi-source edition
>>>>>>> origin/main

## Included
- Mixed Google Drive, SharePoint/OneDrive shared-folder, and local file queue.
- PDF and PNG/JPEG input; Google Sheets and XLSX tabs; CSV/XLSX conversion through LibreOffice.
- Existing PDF.js preview, pdf-lib merge, page selection/reordering, annotations, signature images, and dark mode retained.
- Output choice: browser download, Google Drive, or SharePoint (cloud save to a folder scanned in the current session).

## Run locally
1. Python 3.11+ recommended.
2. Install LibreOffice (needed for XLSX/CSV conversion).
3. Create a virtual environment and install dependencies:

   ```bash
   python -m venv .venv
   # Windows: .venv\\Scripts\\activate
   # macOS/Linux: source .venv/bin/activate
   pip install -r requirements.txt
   ```

4. Copy `.env.example` to `.env` and configure environment variables. Do not commit `.env`.
5. Generate a strong `FLASK_SECRET_KEY` and configure Google/Microsoft OAuth applications.
<<<<<<< HEAD
6. Generate **two independent secrets** and place them in `.env`:

   ```bash
   python -c "import secrets; print(secrets.token_urlsafe(48))"  # FLASK_SECRET_KEY
   python -c "import secrets; print(secrets.token_hex(32))"      # TOKEN_ENCRYPTION_KEY
   ```

   `TOKEN_ENCRYPTION_KEY` must be exactly 64 hexadecimal characters. It encrypts OAuth access/refresh tokens with AES-256-GCM before they enter the server-side session store. Back it up securely: changing or losing it invalidates existing connected sessions.

7. For local development, register these exact redirect URIs in the provider consoles and keep the matching values in `.env`:
   - `http://localhost:5000/auth/google/callback`
   - `http://localhost:5000/auth/microsoft/callback`
   If you change the host or port, update both the provider console and `.env`. Do not mix `localhost` and `127.0.0.1`; the redirect URI must match exactly.
8. Run the WSGI server locally for development:
=======
6. Add these redirect URIs to the OAuth applications:
   - `https://YOUR-HOST/auth/google/callback`
   - `https://YOUR-HOST/auth/microsoft/callback`
7. Run the WSGI server behind an HTTPS reverse proxy (for example, Waitress on Windows or Gunicorn on Linux):
>>>>>>> origin/main

   ```bash
   waitress-serve --listen=127.0.0.1:5000 app:app
   ```

   For development only, `python app.py` runs on localhost.

## OAuth configuration
<<<<<<< HEAD
- The home page reports a provider as configured only when both its Client ID and Client Secret are present. After editing `.env`, fully restart Flask so it reloads the credentials.
- Google: create an OAuth Web application. The current implementation requests broad Drive access to read arbitrary user-selected existing folder links and write the merged PDF into them, plus read-only Sheets metadata. This is a significant grant. For production, migrate the workflow to Google Picker and `drive.file` where the product requirements permit; do not assume the current broad scope is least privilege.
- Microsoft: register a Web app in Microsoft Entra ID. Add the local callback above under the **Web** platform (not SPA). The implementation uses delegated Microsoft Graph permissions `User.Read`, `Files.ReadWrite.All`, and `Sites.ReadWrite.All`. These are broad delegated permissions. Use the narrowest permissions your tenant permits and assess `Sites.Selected`/narrower file access for production; user consent and tenant policies may still block access.

## Security controls added in this hardening pass
- OAuth access/refresh tokens are encrypted with AES-256-GCM before being stored in the server-side session. The encryption key is separate from Flask's signing key.
- Server-side session ID regeneration is attempted after successful OAuth authentication; verify this against the installed Flask-Session version during runtime testing.
- Production mode requires HTTPS cookies, Redis-backed sessions, Redis-backed rate limiting, explicit OAuth callback URLs, and `MERGER_AUTH_REQUIRED=true`.
- In production, a successful delegated Google or Microsoft sign-in is also required to use the application APIs. Enforce MFA using the organization's identity-provider Conditional Access policy; Merger does not implement its own MFA factor.
- Production host allow-list is configured with `TRUSTED_HOSTS`. Set it to the exact public hostnames.
- SharePoint sharing links must use HTTPS. Folder/file lists are bounded in the session, and expensive scan/convert/export endpoints have tighter rate limits.
- XLSX inputs are checked as ZIP-based OOXML files and rejected for suspicious paths, encryption, excessive entry counts, expanded size, or compression ratios before parsing/conversion.
- LibreOffice conversion uses a per-job temporary profile and temporary directory. Temporary spreadsheet contents are still not application-encrypted; use an encrypted, access-restricted temp volume and process isolation.
- Security headers include nosniff, frame restrictions, COOP/CORP, Referrer-Policy, Permissions-Policy, no-store, CSP, and HSTS on HTTPS.

## Production deployment gate — not yet ASVS L2 verified
- Set `APP_ENV=production`, `COOKIE_SECURE=true`, `MERGER_AUTH_REQUIRED=true`, `TRUSTED_HOSTS=your.exact.host`, and use HTTPS only.
- Configure Redis (`REDIS_URL`) for sessions and `RATELIMIT_STORAGE_URI=redis://...` for rate limiting. Use TLS and authentication for Redis, private networking, backups, and least-privilege Redis credentials.
- Set exact HTTPS `GOOGLE_REDIRECT_URI` / `MS_REDIRECT_URI` values and register those exact URLs with providers. Do not use localhost in production.
- MFA must be enforced by Google Workspace / Microsoft Entra Conditional Access. Confirm the identity-provider policy and test it; the app cannot prove MFA occurred from these code changes alone.
- OAuth scopes remain broad: Google `drive`, Microsoft `Files.ReadWrite.All`, and `Sites.ReadWrite.All`. Reduce these before production where feasible. These scopes are not least privilege.
- Add malware scanning, sandboxed conversion workers/containers, CPU/memory/time limits, egress restrictions, and an encrypted ephemeral volume for LibreOffice. A unique temp directory/profile is not a sandbox.
- Implement centralized tamper-resistant audit logging, retention, monitoring/alerting, and documented incident response. Current audit events are minimal and local to application logs.
- Add a formal app user/role model if the deployment needs roles, organization separation, or administrative controls. Current production gate uses cloud OAuth sign-in as the app sign-in, not a full RBAC system.
- Pin and self-host reviewed frontend dependencies and remove inline script allowances before production. Current UI still uses version-pinned CDN assets and inline JavaScript under a CSP that includes `unsafe-inline`.
- Run dependency scanning, SAST, DAST, OWASP ASVS Level 2 verification, and an independent penetration test. No compliance or 9/10 security claim is made by this package.
- Keep file size and count limits appropriate to available memory. The browser merger currently holds file bytes in memory.
=======
- Google: create an OAuth Web application. The current implementation requests Drive access to read the user-selected folder and write the merged PDF into it, plus read-only Sheets metadata. Google Drive's broad `drive` scope is required for the folder-link workflow and is a meaningful permission grant; review it before deployment. For a stricter deployment, replace raw folder links with Google Picker and `drive.file`.
- Microsoft: register a Web app in Microsoft Entra ID. The implementation uses delegated Microsoft Graph permissions `User.Read`, `Files.ReadWrite.All`, and `Sites.ReadWrite.All`, including SharePoint library access. Tenant admin consent may be required. Use the narrowest permissions your tenant permits.

## Production controls required before deployment
- Set `COOKIE_SECURE=true`, use HTTPS, set a strong secret, and configure Redis (`REDIS_URL`) for server-side sessions. Configure `RATELIMIT_STORAGE_URI` to use Redis as well when running multiple workers. If behind exactly one trusted reverse proxy that overwrites forwarded headers, set `BEHIND_PROXY=true`; otherwise leave it false. Do not use filesystem sessions on ephemeral/multi-instance production hosts.
- Configure OAuth consent, tenant policy, redirect URIs, and token revocation procedures.
- Restrict app access with an organization login / reverse-proxy access policy and enforce MFA through the identity provider. OAuth here authorizes each cloud provider; it is not a complete application user/role system or app-level MFA/role system.
- The app emits minimal audit events (folder scans and PDF exports) to the Flask application log without recording file names, URLs, IDs, tokens, or document contents. Configure protected, access-controlled log retention in production.
- The app does not implement application-level encryption for temporary LibreOffice files. Use an encrypted, access-restricted temporary volume and secure Redis at rest/in transit before processing sensitive records.
- Add malware scanning and a formal audit-log retention/monitoring process if the app is used for organizational or sensitive records.
- Keep file size and count limits appropriate to available memory. The browser merger currently holds file bytes in memory.
- Pin and self-host reviewed frontend dependencies for production; do not rely on unpinned CDN scripts for a security-sensitive deployment.
>>>>>>> origin/main

## Important limitations
- The supplied app's Google Apps Script backend is replaced; deploy this Flask app and serve `templates/index.html`.
- Cloud files are scanned at the top level of the supplied folder (no recursive subfolder traversal).
- Input files are limited to 25 MB each; the browser queue is limited to 100 MB total; merged output is limited to 100 MB by default.
- SharePoint folder sharing links must be accessible to the Microsoft account that authenticates in the app.
- CSV is converted as one printable document. XLSX tabs (including local XLSX files) are exported individually. Google Sheets tabs are exported individually.
- LibreOffice must be installed on the Flask host for XLSX/CSV conversion.
- The current PDF merge happens in the browser. For very large jobs, use a server-side streaming merge pipeline instead.
