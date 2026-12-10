# Merger Ni Boss Javs — Flask multi-source edition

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
6. Add these redirect URIs to the OAuth applications:
   - `https://YOUR-HOST/auth/google/callback`
   - `https://YOUR-HOST/auth/microsoft/callback`
7. Run the WSGI server behind an HTTPS reverse proxy (for example, Waitress on Windows or Gunicorn on Linux):

   ```bash
   waitress-serve --listen=127.0.0.1:5000 app:app
   ```

   For development only, `python app.py` runs on localhost.

## OAuth configuration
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

## Important limitations
- The supplied app's Google Apps Script backend is replaced; deploy this Flask app and serve `templates/index.html`.
- Cloud files are scanned at the top level of the supplied folder (no recursive subfolder traversal).
- Input files are limited to 25 MB each; the browser queue is limited to 100 MB total; merged output is limited to 100 MB by default.
- SharePoint folder sharing links must be accessible to the Microsoft account that authenticates in the app.
- CSV is converted as one printable document. XLSX tabs (including local XLSX files) are exported individually. Google Sheets tabs are exported individually.
- LibreOffice must be installed on the Flask host for XLSX/CSV conversion.
- The current PDF merge happens in the browser. For very large jobs, use a server-side streaming merge pipeline instead.
