"""Multi-source PDF merger: Flask + Google Drive + Microsoft Graph.

Cloud access is delegated to the signed-in user. File IDs are scoped to the
folder scan stored in the server-side session to reduce IDOR risk.
"""
from __future__ import annotations

import base64
import io
import json
import hashlib
import os
import re
import secrets
import subprocess
import tempfile
import time
import zipfile
from urllib.parse import urlparse
from datetime import timedelta
from pathlib import Path
from urllib.parse import quote

import requests
from dotenv import load_dotenv
from authlib.integrations.flask_client import OAuth
from flask import (Flask, abort, jsonify, make_response, redirect, render_template,
                   request, send_file, session, url_for)
from flask_session import Session
from flask_wtf.csrf import CSRFProtect, generate_csrf
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from google.oauth2.credentials import Credentials
from google.auth.transport.requests import Request as GoogleAuthRequest
from googleapiclient.discovery import build
from googleapiclient.http import MediaIoBaseUpload, MediaIoBaseDownload
from werkzeug.exceptions import RequestEntityTooLarge
from werkzeug.utils import secure_filename
from werkzeug.middleware.proxy_fix import ProxyFix
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

APP_DIR = Path(__file__).resolve().parent
load_dotenv(APP_DIR / ".env")
MAX_FILE_BYTES = int(os.getenv("MAX_FILE_BYTES", str(25 * 1024 * 1024)))
MAX_OUTPUT_BYTES = int(os.getenv("MAX_OUTPUT_BYTES", str(100 * 1024 * 1024)))
MAX_FILES_PER_SCAN = int(os.getenv("MAX_FILES_PER_SCAN", "150"))
SUPPORTED_MIMES = {
    "application/pdf", "image/png", "image/jpeg",
    "application/vnd.google-apps.spreadsheet",
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    "text/csv", "application/csv",
}
GOOGLE_SCOPES = [
    # Broad Drive scope is retained for compatibility with arbitrary existing
    # folder links. Production should migrate to Picker + drive.file where feasible.
    "https://www.googleapis.com/auth/drive",
    "https://www.googleapis.com/auth/spreadsheets.readonly",
]
GRAPH_BASE = "https://graph.microsoft.com/v1.0"

app = Flask(__name__)
APP_ENV = os.getenv("APP_ENV", "development").lower()
TOKEN_KEY_HEX = os.getenv("TOKEN_ENCRYPTION_KEY", "")
if len(TOKEN_KEY_HEX) != 64 or not re.fullmatch(r"[0-9a-fA-F]{64}", TOKEN_KEY_HEX):
    raise RuntimeError("Set TOKEN_ENCRYPTION_KEY to 64 hexadecimal characters (32 random bytes).")
TOKEN_CIPHER = AESGCM(bytes.fromhex(TOKEN_KEY_HEX))
app.config.update(
    SECRET_KEY=os.environ.get("FLASK_SECRET_KEY", ""),
    SESSION_TYPE="redis" if os.getenv("REDIS_URL") else "filesystem",
    SESSION_PERMANENT=True,
    SESSION_USE_SIGNER=True,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SECURE=os.getenv("COOKIE_SECURE", "true").lower() == "true",
    SESSION_COOKIE_SAMESITE="Lax",
    PERMANENT_SESSION_LIFETIME=timedelta(minutes=30),
    MAX_CONTENT_LENGTH=MAX_OUTPUT_BYTES + 2 * 1024 * 1024,
    SESSION_FILE_DIR=os.getenv("SESSION_FILE_DIR", str(APP_DIR / ".sessions")),
    SESSION_REFRESH_EACH_REQUEST=True,
    TRUSTED_HOSTS=[h.strip() for h in os.getenv("TRUSTED_HOSTS", "localhost,127.0.0.1").split(",") if h.strip()],
    MAX_FORM_MEMORY_SIZE=2 * 1024 * 1024,
    MAX_FORM_PARTS=20,
)
if (not app.config["SECRET_KEY"] or len(app.config["SECRET_KEY"]) < 32
        or app.config["SECRET_KEY"].startswith("REPLACE_WITH_")):
    raise RuntimeError("Set FLASK_SECRET_KEY to a unique random value of at least 32 characters.")
if APP_ENV == "production":
    if os.getenv("COOKIE_SECURE", "false").lower() != "true":
        raise RuntimeError("Production requires COOKIE_SECURE=true and HTTPS.")
    if not os.getenv("REDIS_URL") or not os.getenv("RATELIMIT_STORAGE_URI", "").startswith(("redis://", "rediss://")):
        raise RuntimeError("Production requires Redis-backed sessions and rate limiting.")
    if not os.getenv("GOOGLE_REDIRECT_URI") and os.getenv("GOOGLE_CLIENT_ID"):
        raise RuntimeError("Production requires an explicit GOOGLE_REDIRECT_URI.")
    if not os.getenv("MS_REDIRECT_URI") and os.getenv("MS_CLIENT_ID"):
        raise RuntimeError("Production requires an explicit MS_REDIRECT_URI.")
    if os.getenv("MERGER_AUTH_REQUIRED", "false").lower() != "true":
        raise RuntimeError("Production requires MERGER_AUTH_REQUIRED=true.")
if os.getenv("REDIS_URL"):
    from redis import Redis
    app.config["SESSION_REDIS"] = Redis.from_url(os.environ["REDIS_URL"])
if os.getenv("BEHIND_PROXY", "false").lower() == "true":
    # Enable only when exactly one trusted reverse proxy overwrites forwarded headers.
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)
Session(app)
csrf = CSRFProtect(app)
limiter = Limiter(get_remote_address, app=app, default_limits=["300 per hour"], storage_uri=os.getenv("RATELIMIT_STORAGE_URI", "memory://"))

# Authlib stores OAuth state in the server-side Flask session. Tokens are also
# server-side; do not move them into browser storage or signed client cookies.
oauth = OAuth(app)
if os.getenv("GOOGLE_CLIENT_ID") and os.getenv("GOOGLE_CLIENT_SECRET"):
    oauth.register(
        name="google", client_id=os.environ["GOOGLE_CLIENT_ID"],
        client_secret=os.environ["GOOGLE_CLIENT_SECRET"],
        server_metadata_url="https://accounts.google.com/.well-known/openid-configuration",
        client_kwargs={"scope": "openid email profile " + " ".join(GOOGLE_SCOPES)},
    )
if os.getenv("MS_CLIENT_ID") and os.getenv("MS_CLIENT_SECRET"):
    oauth.register(
        name="microsoft", client_id=os.environ["MS_CLIENT_ID"],
        client_secret=os.environ["MS_CLIENT_SECRET"],
        server_metadata_url="https://login.microsoftonline.com/" + os.getenv("MS_TENANT_ID", "common") + "/v2.0/.well-known/openid-configuration",
        # Microsoft /common metadata intentionally publishes a tenant-independent
        # issuer template. Authlib must be told to expect that exact template.
        issuer="https://login.microsoftonline.com/{tenantid}/v2.0",
        client_kwargs={"scope": "openid profile offline_access User.Read Files.ReadWrite"},
    )


def _encrypt_token(token: dict) -> str:
    nonce = os.urandom(12)
    plaintext = json.dumps(token, separators=(",", ":")).encode("utf-8")
    ciphertext = TOKEN_CIPHER.encrypt(nonce, plaintext, b"merger-oauth-token-v1")
    return base64.urlsafe_b64encode(nonce + ciphertext).decode("ascii")


def _decrypt_token(envelope: str) -> dict:
    try:
        raw = base64.urlsafe_b64decode(envelope.encode("ascii"))
        token = TOKEN_CIPHER.decrypt(raw[:12], raw[12:], b"merger-oauth-token-v1")
        value = json.loads(token.decode("utf-8"))
        if not isinstance(value, dict):
            raise ValueError("Invalid token payload")
        return value
    except Exception:
        # Fail closed: never continue with corrupted or undecryptable credentials.
        abort(401, description="Stored cloud credentials cannot be decrypted. Reconnect the account.")


def _token(provider: str) -> dict:
    envelope = session.get(provider + "_token_enc")
    if not envelope:
        abort(401, description=f"Connect {provider.title()} first.")
    return _decrypt_token(envelope)


def _store_token(provider: str, token: dict):
    # Rotate the server-side session identifier after successful OAuth authentication.
    try:
        app.session_interface.regenerate(session)
    except (AttributeError, RuntimeError):
        app.logger.warning("Session ID regeneration unavailable; verify Flask-Session version.")
    session[provider + "_token_enc"] = _encrypt_token(token)
    session.pop(provider + "_token", None)
    session.modified = True


def _audit(event: str, provider: str = "", **details):
    # Deliberately exclude filenames, folder IDs, file contents, OAuth tokens, and URLs.
    sid = getattr(session, "sid", "") or "anonymous"
    fingerprint = hashlib.sha256((sid + app.config["SECRET_KEY"]).encode()).hexdigest()[:16]
    record = {"event": event, "session": fingerprint, "provider": provider, **details}
    app.logger.info("AUDIT %s", json.dumps(record, separators=(",", ":"), sort_keys=True))


def _json_error(message: str, status: int = 400):
    return jsonify(success=False, error=message), status


def _require_csrf_header():
    # Flask-WTF validates X-CSRFToken for every state-changing fetch request.
    return None


def _google_credentials():
    token = _token("google") if session.get("google_token_enc") else None
    if not token:
        abort(401, description="Connect Google Drive first.")
    from datetime import datetime, timezone
    expiry = datetime.fromtimestamp(token["expires_at"], tz=timezone.utc).replace(tzinfo=None) if token.get("expires_at") else None
    credentials = Credentials(
        token=token.get("access_token"), refresh_token=token.get("refresh_token"),
        token_uri="https://oauth2.googleapis.com/token",
        client_id=os.environ.get("GOOGLE_CLIENT_ID"),
        client_secret=os.environ.get("GOOGLE_CLIENT_SECRET"),
        scopes=GOOGLE_SCOPES, expiry=expiry,
    )
    if credentials.expired and credentials.refresh_token:
        credentials.refresh(GoogleAuthRequest())
        token["access_token"] = credentials.token
        token["expires_at"] = int(credentials.expiry.replace(tzinfo=timezone.utc).timestamp()) if credentials.expiry else None
        _store_token("google", token)
    return credentials


def _google_service():
    return build("drive", "v3", credentials=_google_credentials(), cache_discovery=False)


def _graph_headers():
    token_data = _token("ms") if session.get("ms_token_enc") else {}
    token = token_data.get("access_token")
    if not token:
        abort(401, description="Connect Microsoft 365 first.")
    if token_data.get("expires_at", 0) < __import__("time").time() + 90 and token_data.get("refresh_token"):
        tenant = os.getenv("MS_TENANT_ID", "common")
        refreshed = requests.post(f"https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token", data={
            "client_id": os.environ["MS_CLIENT_ID"], "client_secret": os.environ["MS_CLIENT_SECRET"],
            "grant_type": "refresh_token", "refresh_token": token_data["refresh_token"],
            "scope": "openid profile offline_access User.Read Files.ReadWrite",
        }, timeout=30)
        if refreshed.status_code >= 400:
            session.pop("ms_token_enc", None)
            abort(401, description="Microsoft session expired. Reconnect Microsoft 365.")
        fresh = refreshed.json()
        token_data.update(fresh)
        token_data["expires_at"] = int(__import__("time").time()) + int(fresh.get("expires_in", 3600))
        _store_token("ms", token_data)
        token = token_data.get("access_token")
    return {"Authorization": "Bearer " + token}


def _graph(method: str, path: str, *, operation: str = "unspecified", **kwargs):
    headers = dict(kwargs.pop("headers", {}) or {})
    headers.update(_graph_headers())
    try:
        response = requests.request(method, GRAPH_BASE + path, headers=headers, timeout=45, **kwargs)
    except requests.RequestException as exc:
        # Never log the request URL: a /shares URL contains a bearer-like share token.
        app.logger.warning("Microsoft Graph transport error method=%s exception=%s", method, type(exc).__name__)
        abort(502, description="Could not reach Microsoft Graph. Please try again.")
    if response.status_code == 401:
        abort(401, description="Microsoft session expired. Reconnect Microsoft 365.")
    if response.status_code >= 400:
        # Record only non-secret diagnostics. Do not log response bodies, URLs, tokens,
        # sharing links, file names, or user identifiers.
        graph_code = "unknown"
        request_id = response.headers.get("request-id", "")[:80]
        try:
            payload = response.json()
            graph_code = str((payload.get("error") or {}).get("code") or "unknown")[:80]
        except (ValueError, AttributeError):
            pass
        app.logger.warning(
            "Microsoft Graph failure operation=%s method=%s status=%s code=%s request_id=%s",
            operation, method, response.status_code, graph_code, request_id
        )
        # Keep the public error generic; detailed provider diagnostics stay server-side.
        abort(502, description=f"Microsoft Graph request failed ({response.status_code}, {graph_code}).")
    return response


def _share_id_from_url(url: str) -> str:
    # Graph share IDs are u! + base64url(UTF-8 URL), without padding.
    if not isinstance(url, str) or len(url) > 4096:
        abort(400, description="Invalid SharePoint folder link.")
    parsed = urlparse(url)
    if parsed.scheme != "https" or not parsed.hostname:
        abort(400, description="Only HTTPS Microsoft sharing links are accepted.")
    allowed = {"sharepoint.com", "1drv.ms", "onedrive.live.com"}
    host = (parsed.hostname or "").lower()
    if not any(host == d or host.endswith("." + d) for d in allowed):
        abort(400, description="Only Microsoft SharePoint/OneDrive sharing links are accepted.")
    encoded = base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").rstrip("=")
    return "u!" + encoded


def _remember_folder(provider: str, folder: dict) -> str:
    key = secrets.token_urlsafe(18)
    folders = session.setdefault("allowed_folders", {})
    if len(folders) >= 20:
        # Bound session growth; retain the most recently added destinations.
        folders.pop(next(iter(folders)))
    folders[key] = {"provider": provider, **folder}
    session["allowed_folders"] = folders
    session.modified = True
    return key


def _remember_files(folder_key: str, provider: str, files: list[dict]):
    allowed = session.setdefault("allowed_files", {})
    if len(allowed) + len(files) > MAX_FILES_PER_SCAN * 5:
        abort(413, description="Too many files are loaded in this session. Disconnect or start a fresh session.")
    for f in files:
        remote_id = f["id"]
        client_id = provider + ":" + remote_id
        allowed[client_id] = {"folder_key": folder_key, "provider": provider, **f, "id": remote_id}
        f["id"] = client_id
    session["allowed_files"] = allowed
    session.modified = True


def _google_folder_id(url: str) -> str:
    from urllib.parse import urlparse
    if not isinstance(url, str) or len(url) > 4096:
        abort(400, description="Invalid Google Drive folder URL.")
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    if host not in {"drive.google.com", "docs.google.com", "www.google.com"} or parsed.scheme != "https":
        abort(400, description="Only HTTPS Google Drive/Sheets links are accepted.")
    match = re.search(r"[-\w]{20,}", url)
    if not match:
        abort(400, description="Invalid Google Drive folder URL.")
    return match.group(0)


def _list_google_folder(url: str):
    folder_id = _google_folder_id(url)
    service = _google_service()
    folder = service.files().get(fileId=folder_id, fields="id,name,mimeType,driveId", supportsAllDrives=True).execute()
    if folder.get("mimeType") != "application/vnd.google-apps.folder":
        abort(400, description="The Google Drive link is not a folder.")
    query = f"'{folder_id}' in parents and trashed=false"
    list_args = {"q": query, "pageSize": min(MAX_FILES_PER_SCAN, 1000), "orderBy": "name",
        "includeItemsFromAllDrives": True, "supportsAllDrives": True,
        "fields": "files(id,name,mimeType,size,createdTime,modifiedTime,webViewLink)"}
    if folder.get("driveId"):
        list_args.update({"corpora": "drive", "driveId": folder["driveId"]})
    result = service.files().list(**list_args).execute()
    files = []
    for f in result.get("files", []):
        if f.get("mimeType") not in SUPPORTED_MIMES:
            continue
        size = int(f.get("size") or 0)
        if size > MAX_FILE_BYTES:
            continue
        sheets = []
        if f["mimeType"] == "application/vnd.google-apps.spreadsheet":
            sheets = _google_sheet_tabs(f["id"])
        elif f["mimeType"] == "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet":
            try:
                raw = _download_google_bytes(f["id"])
                _validate_xlsx_container(raw)
                from openpyxl import load_workbook
                wb = load_workbook(io.BytesIO(raw), read_only=True, data_only=True)
                sheets = [{"id": i, "name": title} for i, title in enumerate(wb.sheetnames)]
            except Exception:
                sheets = []
        files.append({"id": f["id"], "name": f["name"], "mimeType": f["mimeType"],
            "size": size, "created": f.get("createdTime", ""), "sheets": sheets,
            "provider": "google", "isLocal": False})
    folder_key = _remember_folder("google", {"folder_id": folder_id, "name": folder.get("name")})
    _remember_files(folder_key, "google", files)
    return {"success": True, "provider": "google", "files": files, "folderId": folder_key, "folderName": folder.get("name")}


def _google_sheet_tabs(file_id: str):
    # Sheets API is accessed through the same delegated OAuth identity.
    from googleapiclient.discovery import build as gbuild
    sheets = gbuild("sheets", "v4", credentials=_google_credentials(), cache_discovery=False)
    data = sheets.spreadsheets().get(spreadsheetId=file_id, fields="sheets(properties(sheetId,title))").execute()
    return [{"id": s["properties"]["sheetId"], "name": s["properties"]["title"]} for s in data.get("sheets", [])]


def _list_sharepoint_folder(url: str):
    """Resolve a SharePoint sharing URL using the current staff member's own token.

    Anyone links are public to the link holder, but Microsoft Graph still requires an
    authenticated user context for SharePoint/OneDrive shared-item access. The staff
    member's own delegated token is used; no owner's token is shared or impersonated.
    """
    share_id = _share_id_from_url(url)
    encoded_share_id = quote(share_id, safe='')
    share_path = f"/shares/{encoded_share_id}"

    # Microsoft documents Prefer redemption on GET /shares/{shareIdOrEncodedSharingUrl}.
    # Redeem at the SharedDriveItem endpoint first, then follow its driveItem relation.
    # The previous implementation sent Prefer only to /driveItem, which is not the
    # documented redemption request and may leave an Anyone link unresolved.
    _graph("GET", share_path, operation="share_link_redemption", headers={
        "Prefer": "redeemSharingLinkIfNecessary"
    }, params={
        "$select": "id,name,owner,permission"
    })

    item = _graph("GET", share_path + "/driveItem", operation="share_link_resolution", params={
        "$select": "id,name,folder,parentReference,webUrl,size"
    }).json()
    if "folder" not in item:
        abort(400, description="The Microsoft link does not point to a folder.")

    folder_id = item.get("id")
    drive_id = (item.get("parentReference") or {}).get("driveId")
    if not folder_id:
        abort(502, description="Microsoft Graph did not return the shared folder identifier.")

    # Some shared-folder responses omit parentReference.driveId. In that case,
    # ask Graph for the shared DriveItem with its children expanded and recover the
    # library ID from the returned child metadata. This remains scoped to this share.
    expanded_children = None
    if not drive_id:
        expanded = _graph("GET", share_path + "/driveItem", operation="shared_folder_children_expansion", params={
            "$select": "id,name,folder,parentReference,webUrl,size",
            "$expand": "children"
        }).json()
        expanded_children = expanded.get("children") or []
        for child in expanded_children:
            drive_id = ((child.get("parentReference") or {}).get("driveId"))
            if drive_id:
                break

    if drive_id:
        children = _graph("GET", f"/drives/{quote(drive_id, safe='')}/items/{quote(folder_id, safe='')}/children",
            operation="shared_folder_children_listing", params={"$top": str(min(MAX_FILES_PER_SCAN, 200)), "$select": "id,name,file,folder,size,createdDateTime,webUrl,parentReference"}).json().get("value", [])
    elif expanded_children is not None:
        # A truly empty folder may not provide a child from which to infer driveId.
        # Treat it as an empty accessible folder rather than inventing a drive ID.
        children = expanded_children
    else:
        abort(502, description="Microsoft Graph did not return the document library identifier.")

    files = []
    for f in children:
        mime = (f.get("file") or {}).get("mimeType", "")
        if mime not in SUPPORTED_MIMES:
            continue
        size = int(f.get("size") or 0)
        if size > MAX_FILE_BYTES:
            continue
        file_drive_id = drive_id or ((f.get("parentReference") or {}).get("driveId"))
        if not file_drive_id:
            # Without a drive ID, downloads cannot be safely addressed through Graph.
            continue
        sheets = []
        if mime == "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet":
            try:
                raw = _download_graph_bytes(file_drive_id, f["id"])
                _validate_xlsx_container(raw)
                from openpyxl import load_workbook
                wb = load_workbook(io.BytesIO(raw), read_only=True, data_only=True)
                sheets = [{"id": i, "name": title} for i, title in enumerate(wb.sheetnames)]
            except Exception:
                sheets = []
        files.append({"id": f["id"], "name": f["name"], "mimeType": mime, "size": size,
            "created": f.get("createdDateTime", ""), "sheets": sheets, "provider": "sharepoint", "isLocal": False,
            "driveId": file_drive_id})
    folder_key = _remember_folder("sharepoint", {"folder_id": folder_id, "drive_id": drive_id or "", "name": item.get("name")})
    _remember_files(folder_key, "sharepoint", files)
    return {"success": True, "provider": "sharepoint", "files": files, "folderId": folder_key, "folderName": item.get("name")}


def _allowed_file(file_id: str):
    item = session.get("allowed_files", {}).get(file_id)
    if not item:
        abort(404, description="File is not part of a folder scanned in this session.")
    return item


def _download_google_bytes(file_id: str, max_bytes: int = MAX_FILE_BYTES) -> bytes:
    service = _google_service()
    media_request = service.files().get_media(fileId=file_id, supportsAllDrives=True)
    buffer = io.BytesIO()
    downloader = MediaIoBaseDownload(buffer, media_request, chunksize=1024 * 1024)
    done = False
    while not done:
        _, done = downloader.next_chunk()
        if buffer.tell() > max_bytes:
            abort(413, description="File exceeds the configured size limit.")
    return buffer.getvalue()


def _download_graph_bytes(drive_id: str, file_id: str, max_bytes: int = MAX_FILE_BYTES) -> bytes:
    response = _graph("GET", f"/drives/{quote(drive_id, safe='')}/items/{quote(file_id, safe='')}/content", stream=True)
    buffer = bytearray()
    for chunk in response.iter_content(chunk_size=1024 * 1024):
        if not chunk:
            continue
        if len(buffer) + len(chunk) > max_bytes:
            response.close()
            abort(413, description="File exceeds the configured size limit.")
        buffer.extend(chunk)
    response.close()
    return bytes(buffer)


def _validate_cloud_content(data: bytes, mime: str):
    """Check basic file signatures before serving or converting cloud content."""
    if mime == "application/pdf" and not data.startswith(b"%PDF-"):
        abort(400, description="The selected file does not contain a valid PDF signature.")
    if mime == "image/png" and not data.startswith(b"\x89PNG\r\n\x1a\n"):
        abort(400, description="The selected file does not contain a valid PNG image.")
    if mime == "image/jpeg" and not data.startswith(b"\xff\xd8\xff"):
        abort(400, description="The selected file does not contain a valid JPEG image.")
    if mime == "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet":
        _validate_xlsx_container(data)


def _download_cloud_file(item: dict) -> bytes:
    if item["provider"] == "google":
        f = _google_service().files().get(fileId=item["id"], fields="id,mimeType,size", supportsAllDrives=True).execute()
        if int(f.get("size") or 0) > MAX_FILE_BYTES:
            abort(413, description="File exceeds the configured size limit.")
        if f["mimeType"] == "application/vnd.google-apps.spreadsheet":
            abort(400, description="Google Sheets tabs must be exported individually.")
        data = _download_google_bytes(item["id"])
    else:
        data = _download_graph_bytes(item["driveId"], item["id"])
    _validate_cloud_content(data, item["mimeType"])
    return data


def _validate_xlsx_container(data: bytes):
    """Reject malformed/oversized OOXML ZIP containers before parser/converter use."""
    if not data.startswith(b"PK\x03\x04"):
        abort(400, description="The XLSX file is not a valid ZIP-based workbook.")
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            entries = archive.infolist()
            if len(entries) > 2000:
                abort(413, description="Spreadsheet contains too many internal files.")
            total_uncompressed = 0
            for entry in entries:
                name = entry.filename.replace("\\", "/")
                if name.startswith("/") or "../" in name or entry.flag_bits & 0x1:
                    abort(400, description="Spreadsheet contains unsafe archive entries.")
                total_uncompressed += entry.file_size
                if entry.file_size > 50 * 1024 * 1024:
                    abort(413, description="Spreadsheet contains an oversized internal file.")
                if entry.compress_size and entry.file_size / entry.compress_size > 100:
                    abort(413, description="Spreadsheet compression ratio exceeds the safety limit.")
            if total_uncompressed > 150 * 1024 * 1024:
                abort(413, description="Expanded spreadsheet exceeds the safety limit.")
            if "[Content_Types].xml" not in archive.namelist() or "xl/workbook.xml" not in archive.namelist():
                abort(400, description="The uploaded ZIP is not a valid XLSX workbook.")
    except zipfile.BadZipFile:
        abort(400, description="The XLSX archive is damaged or invalid.")


def _spreadsheet_to_pdf(data: bytes, filename: str, sheet_index: int | None = None) -> bytes:
    """Convert validated XLSX/CSV in a unique temporary profile; install LibreOffice on host."""
    if Path(filename).suffix.lower() == ".xlsx":
        _validate_xlsx_container(data)
    with tempfile.TemporaryDirectory(prefix="merger-") as tmp:
        src = Path(tmp) / secure_filename(filename)
        src.write_bytes(data)
        out_dir = Path(tmp) / "out"
        out_dir.mkdir()
        if sheet_index is not None and src.suffix.lower() == ".xlsx":
            # Make a temporary workbook containing only the requested tab.
            from openpyxl import load_workbook
            wb = load_workbook(src, read_only=False, data_only=True)
            if sheet_index < 0 or sheet_index >= len(wb.sheetnames):
                abort(400, description="Invalid spreadsheet tab.")
            selected = wb[wb.sheetnames[sheet_index]]
            for name in list(wb.sheetnames):
                if name != selected.title:
                    del wb[name]
            wb.active = 0
            one = Path(tmp) / "selected.xlsx"
            wb.save(one)
            src = one
        profile = Path(tmp) / "lo-profile"
        command = [os.getenv("LIBREOFFICE_BIN", "libreoffice"), "--headless", "-env:UserInstallation=" + profile.as_uri(), "--convert-to", "pdf", "--outdir", str(out_dir), str(src)]
        try:
            subprocess.run(command, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=90)
        except (FileNotFoundError, subprocess.CalledProcessError, subprocess.TimeoutExpired):
            abort(503, description="Spreadsheet conversion is unavailable. Install LibreOffice on the Flask host.")
        pdf_path = out_dir / (src.stem + ".pdf")
        if not pdf_path.exists():
            abort(502, description="Spreadsheet conversion did not produce a PDF.")
        result = pdf_path.read_bytes()
        if len(result) > MAX_FILE_BYTES:
            abort(413, description="Converted PDF exceeds the configured size limit.")
        return result


@app.after_request
def security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    response.headers["Cache-Control"] = "no-store"
    if request.is_secure:
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self' 'unsafe-inline' https://cdnjs.cloudflare.com https://unpkg.com; "
        "style-src 'self' 'unsafe-inline'; img-src 'self' data: blob: https://lh3.googleusercontent.com; "
        "connect-src 'self'; worker-src 'self' blob: https://cdnjs.cloudflare.com; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'"
    )
    return response


@app.before_request
def production_auth_gate():
    # In production, a successful delegated OAuth login is also the app login.
    # MFA must be enforced by the user's Google/Microsoft identity provider.
    if APP_ENV != "production":
        return None
    if request.endpoint in {"landing", "index", "google_start", "google_callback", "microsoft_start", "microsoft_callback", "static"}:
        return None
    if not (session.get("google_token_enc") or session.get("ms_token_enc")):
        if request.path.startswith("/api/"):
            return jsonify(success=False, error="Sign in with Google or Microsoft to use Merger."), 401
        return redirect(url_for("landing"))
    return None


@app.get("/")
def landing():
    """Public application launcher; individual tools enforce their own access."""
    return render_template("landing.html")


@app.get("/merger")
def index():
    """Existing PDF merger workspace; preserve its current template and behavior."""
    return render_template("index.html", csrf_token=generate_csrf(), google_ready=bool(os.getenv("GOOGLE_CLIENT_ID")), ms_ready=bool(os.getenv("MS_CLIENT_ID")),
        google_connected=bool(session.get("google_token_enc")), ms_connected=bool(session.get("ms_token_enc")))


@app.get("/esig")
def esign_home():
    """Temporary destination until the independent e-signature module is added."""
    return render_template("esig_placeholder.html")


@app.get("/auth/google/start")
def google_start():
    if not oauth.create_client("google"):
        abort(503, description="Google OAuth is not configured.")
    return oauth.google.authorize_redirect(os.getenv("GOOGLE_REDIRECT_URI") or url_for("google_callback", _external=True), access_type="offline", prompt="consent")


@app.get("/auth/google/callback")
def google_callback():
    token = oauth.google.authorize_access_token()
    previous = _token("google") if session.get("google_token_enc") else {}
    if not token.get("refresh_token") and previous.get("refresh_token"):
        token["refresh_token"] = previous["refresh_token"]
    if token.get("expires_in"):
        token["expires_at"] = int(__import__("time").time()) + int(token["expires_in"])
    _store_token("google", token)
    return redirect(url_for("index"))


@app.get("/auth/microsoft/start")
def microsoft_start():
    if not oauth.create_client("microsoft"):
        abort(503, description="Microsoft OAuth is not configured.")
    return oauth.microsoft.authorize_redirect(os.getenv("MS_REDIRECT_URI") or url_for("microsoft_callback", _external=True))


def _validate_microsoft_issuer(claims, issuer_value):
    """Validate Microsoft's tenant-independent issuer against the token tid."""
    if not isinstance(claims, dict) or not isinstance(issuer_value, str):
        return False
    tenant_id = claims.get("tid")
    if not isinstance(tenant_id, str) or not re.fullmatch(
        r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}",
        tenant_id,
    ):
        return False
    expected = f"https://login.microsoftonline.com/{tenant_id}/v2.0"
    return secrets.compare_digest(issuer_value, expected)


@app.get("/auth/microsoft/callback")
def microsoft_callback():
    # Authlib verifies the ID-token signature, expiry, nonce, and standard claims.
    # Microsoft /common uses a templated issuer, so validate the concrete issuer
    # against the signed tid claim rather than comparing it to the literal template.
    token = oauth.microsoft.authorize_access_token(
        claims_options={"iss": {"essential": True, "validate": _validate_microsoft_issuer}}
    )
    if token.get("expires_in"):
        token["expires_at"] = int(__import__("time").time()) + int(token["expires_in"])
    _store_token("ms", token)
    return redirect(url_for("index"))


@app.post("/auth/disconnect/<provider>")
def disconnect(provider):
    if provider == "google": session.pop("google_token_enc", None)
    elif provider == "microsoft": session.pop("ms_token_enc", None)
    else: abort(404)
    session.pop("allowed_files", None)
    session.pop("allowed_folders", None)
    return jsonify(success=True)


@app.post("/api/sources/scan")
@limiter.limit("20 per hour")
def scan_source():
    body = request.get_json(silent=True) or {}
    provider, url = body.get("provider"), (body.get("url") or "").strip()
    if provider == "google":
        result = _list_google_folder(url)
        _audit("folder_scan", provider, file_count=len(result["files"]))
        return jsonify(result)
    if provider == "sharepoint":
        result = _list_sharepoint_folder(url)
        _audit("folder_scan", provider, file_count=len(result["files"]))
        return jsonify(result)
    return _json_error("Unsupported source provider.")


@app.get("/api/files/<file_id>/content")
@limiter.limit("120 per hour")
def file_content(file_id):
    item = _allowed_file(file_id)
    mime = item["mimeType"]
    if mime == "application/vnd.google-apps.spreadsheet":
        abort(400, description="Use the spreadsheet tab export endpoint.")
    data = _download_cloud_file(item)
    if mime in ("application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", "text/csv", "application/csv"):
        data = _spreadsheet_to_pdf(data, item["name"])
        mime = "application/pdf"
    return send_file(io.BytesIO(data), mimetype=mime, as_attachment=False, download_name=item["name"])


@app.get("/api/files/<file_id>/sheets")
def spreadsheet_tabs(file_id):
    item = _allowed_file(file_id)
    if item["provider"] == "google" and item["mimeType"] == "application/vnd.google-apps.spreadsheet":
        return jsonify(success=True, sheets=_google_sheet_tabs(item["id"]))
    data = _download_cloud_file(item)
    _validate_xlsx_container(data)
    from openpyxl import load_workbook
    wb = load_workbook(io.BytesIO(data), read_only=True, data_only=True)
    return jsonify(success=True, sheets=[{"id": i, "name": name} for i, name in enumerate(wb.sheetnames)])


@app.get("/api/files/<file_id>/sheets/<int:sheet_id>/pdf")
@limiter.limit("60 per hour")
def spreadsheet_tab_pdf(file_id, sheet_id):
    item = _allowed_file(file_id)
    if item["provider"] == "google" and item["mimeType"] == "application/vnd.google-apps.spreadsheet":
        # Export the selected Google Sheets tab through Drive export endpoint.
        remote_id = item["id"]
        # Validate the requested tab ID before exporting it.
        tab = next((s for s in _google_sheet_tabs(remote_id) if int(s["id"]) == sheet_id), None)
        if not tab: abort(404)
        response = requests.get(f"https://docs.google.com/spreadsheets/d/{quote(remote_id, safe='')}/export",
            params={"format": "pdf", "gid": str(sheet_id), "portrait": "true", "size": "letter"},
            headers={"Authorization": "Bearer " + _google_credentials().token}, timeout=45)
        if response.status_code >= 400: abort(502, description="Google Sheets tab export failed.")
        if len(response.content) > MAX_FILE_BYTES: abort(413, description="Exported sheet exceeds the configured size limit.")
        if not response.content.startswith(b"%PDF-"): abort(502, description="Google Sheets did not return a valid PDF.")
        return send_file(io.BytesIO(response.content), mimetype="application/pdf", download_name="sheet.pdf")
    data = _download_cloud_file(item)
    return send_file(io.BytesIO(_spreadsheet_to_pdf(data, item["name"], sheet_id)), mimetype="application/pdf", download_name="sheet.pdf")


@app.post("/api/signatures")
@limiter.limit("20 per hour")
def signatures():
    body = request.get_json(silent=True) or {}
    folder_id = _google_folder_id(body.get("url") or "")
    service = _google_service()
    folder = service.files().get(fileId=folder_id, fields="id,mimeType", supportsAllDrives=True).execute()
    if folder.get("mimeType") != "application/vnd.google-apps.folder":
        return _json_error("The signature link is not a folder.")
    result = service.files().list(q=f"'{folder_id}' in parents and trashed=false",
        pageSize=30, supportsAllDrives=True, includeItemsFromAllDrives=True,
        fields="files(id,name,mimeType,size)").execute()
    images = []
    for item in result.get("files", []):
        if item.get("mimeType") not in {"image/png", "image/jpeg"} or int(item.get("size") or 0) > 2 * 1024 * 1024:
            continue
        raw = _download_google_bytes(item["id"], max_bytes=2 * 1024 * 1024)
        images.append({"name": item["name"], "src": "data:" + item["mimeType"] + ";base64," + base64.b64encode(raw).decode("ascii")})
        if len(images) >= 20: break
    return jsonify(success=True, images=images)


@app.post("/api/local/sheets")
@limiter.limit("30 per hour")
def local_spreadsheet_tabs():
    uploaded = request.files.get("file")
    if not uploaded:
        return _json_error("No spreadsheet was uploaded.")
    name = secure_filename(uploaded.filename or "spreadsheet.xlsx")
    if Path(name).suffix.lower() != ".xlsx":
        return _json_error("Only XLSX workbooks have selectable tabs.")
    data = uploaded.read(MAX_FILE_BYTES + 1)
    if len(data) > MAX_FILE_BYTES:
        return _json_error("Spreadsheet exceeds the configured size limit.", 413)
    _validate_xlsx_container(data)
    from openpyxl import load_workbook
    wb = load_workbook(io.BytesIO(data), read_only=True, data_only=True)
    return jsonify(success=True, sheets=[{"id": i, "name": title} for i, title in enumerate(wb.sheetnames)])


@app.post("/api/local/sheets/<int:sheet_id>/pdf")
@limiter.limit("30 per hour")
def local_spreadsheet_tab_pdf(sheet_id):
    uploaded = request.files.get("file")
    if not uploaded:
        return _json_error("No spreadsheet was uploaded.")
    name = secure_filename(uploaded.filename or "spreadsheet.xlsx")
    data = uploaded.read(MAX_FILE_BYTES + 1)
    if len(data) > MAX_FILE_BYTES:
        return _json_error("Spreadsheet exceeds the configured size limit.", 413)
    pdf_data = _spreadsheet_to_pdf(data, name, sheet_id)
    return send_file(io.BytesIO(pdf_data), mimetype="application/pdf", as_attachment=False, download_name="sheet.pdf")


@app.post("/api/local/convert")
@limiter.limit("20 per hour")
def convert_local_spreadsheet():
    uploaded = request.files.get("file")
    if not uploaded:
        return _json_error("No spreadsheet was uploaded.")
    name = secure_filename(uploaded.filename or "spreadsheet.xlsx")
    data = uploaded.read(MAX_FILE_BYTES + 1)
    if len(data) > MAX_FILE_BYTES:
        return _json_error("Spreadsheet exceeds the configured size limit.", 413)
    if Path(name).suffix.lower() not in {".xlsx", ".csv"}:
        return _json_error("Only XLSX and CSV files are supported.")
    pdf_data = _spreadsheet_to_pdf(data, name)
    return send_file(io.BytesIO(pdf_data), mimetype="application/pdf", as_attachment=False, download_name=Path(name).stem + ".pdf")


@app.post("/api/output")
@limiter.limit("20 per hour")
def save_output():
    provider = request.form.get("provider", "download")
    name = secure_filename(request.form.get("filename", "Merged_Output.pdf")) or "Merged_Output.pdf"
    if not name.lower().endswith(".pdf"): name += ".pdf"
    uploaded = request.files.get("file")
    if not uploaded: return _json_error("Merged PDF is missing.")
    data = uploaded.read(MAX_OUTPUT_BYTES + 1)
    if len(data) > MAX_OUTPUT_BYTES: return _json_error("Merged PDF exceeds the configured output size limit.", 413)
    if not data.startswith(b"%PDF-"): return _json_error("The output is not a valid PDF.")
    if provider == "download":
        _audit("pdf_export", provider, bytes=len(data))
        return send_file(io.BytesIO(data), mimetype="application/pdf", as_attachment=True, download_name=name)
    folder_key = request.form.get("folderId", "")
    folder = session.get("allowed_folders", {}).get(folder_key)
    if not folder: return _json_error("Choose a folder that was loaded in this session.", 400)
    subfolder = secure_filename(request.form.get("subfolder", "").strip())[:80]
    save_to_subfolder = request.form.get("saveOption") == "subfolder" and bool(subfolder)
    if provider == "google":
        if folder["provider"] != "google": return _json_error("Google Drive destination mismatch.")
        service = _google_service()
        parent_id = folder["folder_id"]
        if save_to_subfolder:
            q = f"'{parent_id}' in parents and name='{subfolder.replace(chr(39), chr(92)+chr(39))}' and mimeType='application/vnd.google-apps.folder' and trashed=false"
            existing = service.files().list(q=q, fields="files(id)", supportsAllDrives=True, includeItemsFromAllDrives=True).execute().get("files", [])
            if existing: parent_id = existing[0]["id"]
            else:
                created = service.files().create(body={"name": subfolder, "mimeType": "application/vnd.google-apps.folder", "parents": [parent_id]}, fields="id", supportsAllDrives=True).execute()
                parent_id = created["id"]
        created = service.files().create(body={"name": name, "mimeType": "application/pdf", "parents": [parent_id]},
            media_body=MediaIoBaseUpload(io.BytesIO(data), mimetype="application/pdf", resumable=True), fields="id,name,webViewLink", supportsAllDrives=True).execute()
        _audit("pdf_export", provider, bytes=len(data))
        return jsonify(success=True, fileName=created["name"], fileUrl=created.get("webViewLink", ""), provider="google")
    if provider == "sharepoint":
        if folder["provider"] != "sharepoint": return _json_error("SharePoint destination mismatch.")
        drive_id, parent_id = folder["drive_id"], folder["folder_id"]
        if save_to_subfolder:
            created_folder = _graph("POST", f"/drives/{quote(drive_id, safe='')}/items/{quote(parent_id, safe='')}/children",
                json={"name": subfolder, "folder": {}, "@microsoft.graph.conflictBehavior": "rename"}).json()
            parent_id = created_folder["id"]
        created = _graph("PUT", f"/drives/{quote(drive_id, safe='')}/items/{quote(parent_id, safe='')}:/{quote(name, safe='') }:/content",
            data=data, headers={"Content-Type": "application/pdf"}).json()
        _audit("pdf_export", provider, bytes=len(data))
        return jsonify(success=True, fileName=created.get("name", name), fileUrl=created.get("webUrl", ""), provider="sharepoint")
    return _json_error("Unsupported output destination.")


@app.errorhandler(400)
@app.errorhandler(401)
@app.errorhandler(403)
@app.errorhandler(404)
@app.errorhandler(413)
@app.errorhandler(429)
@app.errorhandler(500)
@app.errorhandler(502)
@app.errorhandler(503)
def handle_error(error):
    status = getattr(error, "code", 500)
    message = getattr(error, "description", "Request could not be completed.")
    if request.path.startswith("/api/"):
        return jsonify(success=False, error=message), status
    return make_response(message, status)


@app.errorhandler(RequestEntityTooLarge)
def too_large(_error):
    return jsonify(success=False, error="Request exceeds the configured size limit."), 413


if __name__ == "__main__":
    # Local development only. Use a production WSGI server behind HTTPS in deployment.
    app.run(host="127.0.0.1", port=int(os.getenv("PORT", "5000")), debug=False)
