from __future__ import annotations

import base64
import hashlib
import hmac
import io
import ipaddress
import mimetypes
import os
import re
import socket
import tempfile
import time
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any, Callable
from urllib.parse import quote, urljoin, urlparse

import httpx
from googleapiclient.discovery import build
from googleapiclient.errors import HttpError
from googleapiclient.http import MediaIoBaseDownload, MediaIoBaseUpload

from .auth import AccountManager

FOLDER_MIME = "application/vnd.google-apps.folder"
GOOGLE_DOC_MIME = "application/vnd.google-apps.document"
GOOGLE_SHEET_MIME = "application/vnd.google-apps.spreadsheet"
GOOGLE_SLIDES_MIME = "application/vnd.google-apps.presentation"

FILE_FIELDS = (
    "id, name, mimeType, size, quotaBytesUsed, md5Checksum, modifiedTime, "
    "createdTime, parents, trashed, webViewLink"
)

MAX_READ_FILE_BYTES = 25 * 1024 * 1024
MAX_INLINE_UPLOAD_BYTES = 40 * 1024 * 1024
MAX_SOURCE_URL_BYTES = 250 * 1024 * 1024
DOWNLOAD_URL_TTL_SECONDS = 900  # 15 minutes
DOWNLOAD_RETENTION_SECONDS = 3600  # 1 hour

WINDOWS_INVALID_CHARS = re.compile(r'[<>:"/\\|?*\x00-\x1f]')
WINDOWS_RESERVED_STEMS = {
    "CON",
    "PRN",
    "AUX",
    "NUL",
    *(f"COM{i}" for i in range(1, 10)),
    *(f"LPT{i}" for i in range(1, 10)),
}
DRIVE_ID_HEURISTIC = re.compile(r"^[A-Za-z0-9_-]{18,}$")

TYPE_QUERIES: dict[str, str] = {
    "folder": f"mimeType = '{FOLDER_MIME}'",
    "pdf": "mimeType = 'application/pdf'",
    "image": "mimeType contains 'image/'",
    "video": "mimeType contains 'video/'",
    "audio": "mimeType contains 'audio/'",
    "doc": (
        f"(mimeType = '{GOOGLE_DOC_MIME}' or "
        "mimeType = 'application/vnd.openxmlformats-officedocument.wordprocessingml.document' or "
        "mimeType = 'application/msword')"
    ),
    "sheet": (
        f"(mimeType = '{GOOGLE_SHEET_MIME}' or "
        "mimeType = 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet' or "
        "mimeType = 'text/csv')"
    ),
    "slides": (
        f"(mimeType = '{GOOGLE_SLIDES_MIME}' or "
        "mimeType = 'application/vnd.openxmlformats-officedocument.presentationml.presentation')"
    ),
    "archive": (
        "(mimeType = 'application/zip' or mimeType = 'application/x-rar-compressed' or "
        "mimeType = 'application/x-7z-compressed' or mimeType = 'application/gzip')"
    ),
}

EXPORT_FORMATS: dict[str, dict[str, tuple[str, str]]] = {
    GOOGLE_DOC_MIME: {
        "md": ("text/markdown", ".md"),
        "txt": ("text/plain", ".txt"),
        "pdf": ("application/pdf", ".pdf"),
        "docx": ("application/vnd.openxmlformats-officedocument.wordprocessingml.document", ".docx"),
    },
    GOOGLE_SHEET_MIME: {
        "csv": ("text/csv", ".csv"),
        "xlsx": ("application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", ".xlsx"),
        "pdf": ("application/pdf", ".pdf"),
    },
    GOOGLE_SLIDES_MIME: {
        "pdf": ("application/pdf", ".pdf"),
        "pptx": ("application/vnd.openxmlformats-officedocument.presentationml.presentation", ".pptx"),
        "txt": ("text/plain", ".txt"),
    },
}

ROUNDTRIP_GOOGLE_EXPORT: dict[str, str] = {
    GOOGLE_DOC_MIME: "docx",
    GOOGLE_SHEET_MIME: "xlsx",
    GOOGLE_SLIDES_MIME: "pptx",
}

GOOGLE_CONVERT_TARGETS: dict[str, str] = {
    ".doc": GOOGLE_DOC_MIME,
    ".docx": GOOGLE_DOC_MIME,
    ".md": GOOGLE_DOC_MIME,
    ".txt": GOOGLE_DOC_MIME,
    ".xls": GOOGLE_SHEET_MIME,
    ".xlsx": GOOGLE_SHEET_MIME,
    ".csv": GOOGLE_SHEET_MIME,
    ".ppt": GOOGLE_SLIDES_MIME,
    ".pptx": GOOGLE_SLIDES_MIME,
}

BINARY_NON_TEXT_PREFIXES = ("video/", "audio/", "image/")
BINARY_NON_TEXT_MIMES = {
    "application/zip",
    "application/x-rar-compressed",
    "application/x-7z-compressed",
    "application/gzip",
    "application/x-msdownload",
    "application/octet-stream",
}

COPY_NAME_PATTERN = re.compile(
    r"(^copy of\b|^c[oó]pia de\b|\(\d+\)(\.[a-z0-9]+)?$|\bcopia\b)",
    re.IGNORECASE,
)


class SSRFBlockedError(PermissionError):
    """Raised when a URL targets loopback, private, link-local, or internal hosts."""


def _assert_public_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address, label: str) -> None:
    if (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    ):
        raise SSRFBlockedError(f"SSRF blocked: '{label}' resolves to non-public IP {ip_obj}.")


def validate_public_http_url(url: str) -> str:
    if not url or not isinstance(url, str):
        raise ValueError("source_url must be a non-empty HTTP/HTTPS URL.")
    cleaned = url.strip()
    parsed = urlparse(cleaned)
    if parsed.scheme not in ("http", "https"):
        raise SSRFBlockedError(f"SSRF blocked: unsupported URL scheme '{parsed.scheme}'.")
    hostname = (parsed.hostname or "").strip().lower()
    if not hostname:
        raise ValueError("Invalid URL: missing hostname.")
    if (
        hostname in ("localhost", "0.0.0.0")
        or hostname.endswith((".local", ".internal", ".localhost", ".lan", ".swarm"))
        or ("." not in hostname and ":" not in hostname)
    ):
        raise SSRFBlockedError(f"SSRF blocked: internal hostname '{hostname}' is forbidden.")

    try:
        ip_obj = ipaddress.ip_address(hostname)
        _assert_public_ip(ip_obj, hostname)
        return cleaned
    except SSRFBlockedError:
        raise
    except ValueError:
        pass

    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    try:
        infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ValueError(f"DNS lookup failed for '{hostname}': {exc}") from exc
    if not infos:
        raise ValueError(f"No DNS records returned for '{hostname}'.")
    for _, _, _, _, sockaddr in infos:
        _assert_public_ip(ipaddress.ip_address(sockaddr[0]), hostname)
    return cleaned


def sign_download_token(
    signing_secret: str,
    account: str,
    filename: str,
    ttl_seconds: int = DOWNLOAD_URL_TTL_SECONDS,
) -> tuple[str, int]:
    expires = int(time.time()) + ttl_seconds
    msg = f"{expires}:{account}:{filename}".encode("utf-8")
    sig = hmac.new(signing_secret.encode("utf-8"), msg, hashlib.sha256).hexdigest()
    return f"{expires}.{sig}", expires


def verify_download_token(
    signing_secret: str,
    token: str,
    account: str,
    filename: str,
) -> bool:
    if not signing_secret or not token or "." not in token:
        return False
    exp_str, given_sig = token.split(".", 1)
    try:
        expires = int(exp_str)
    except ValueError:
        return False
    if expires <= int(time.time()):
        return False
    msg = f"{expires}:{account}:{filename}".encode("utf-8")
    expected_sig = hmac.new(signing_secret.encode("utf-8"), msg, hashlib.sha256).hexdigest()
    return hmac.compare_digest(given_sig, expected_sig)


def escape_q(value: str) -> str:
    return value.replace("\\", "\\\\").replace("'", "\\'")


def sanitize_windows_filename(name: str | None, fallback: str = "file") -> str:
    cleaned = WINDOWS_INVALID_CHARS.sub("_", (name or "").strip()).rstrip(". ")
    if not cleaned or cleaned in {".", ".."} or set(cleaned) == {"."}:
        return WINDOWS_INVALID_CHARS.sub("_", fallback).rstrip(". ") or "file"
    stem = Path(cleaned).stem
    suffix = Path(cleaned).suffix
    if stem.upper() in WINDOWS_RESERVED_STEMS:
        cleaned = f"_{stem}{suffix}"
    return cleaned[:220]


def human_bytes(num_bytes: int | str | None) -> str:
    if num_bytes is None:
        return "0 B"
    val = float(int(num_bytes))
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(val) < 1024.0 or unit == "TB":
            return f"{val:.2f} {unit}" if unit != "B" else f"{int(val)} B"
        val /= 1024.0
    return f"{val:.2f} TB"


def categorize_item(mime_type: str, name: str) -> str:
    ext = Path(name).suffix.lower()
    if mime_type == FOLDER_MIME:
        return "folders"
    if mime_type == "application/pdf" or ext == ".pdf":
        return "pdfs"
    if mime_type.startswith("video/") or ext in {".mp4", ".mov", ".mkv", ".avi", ".webm"}:
        return "videos"
    if mime_type.startswith("image/") or ext in {".png", ".jpg", ".jpeg", ".webp", ".gif", ".svg", ".psd"}:
        return "images"
    if mime_type.startswith("audio/") or ext in {".mp3", ".wav", ".m4a", ".flac", ".ogg"}:
        return "audio"
    if mime_type in {GOOGLE_SHEET_MIME, "text/csv"} or ext in {".xlsx", ".xls", ".csv"}:
        return "spreadsheets"
    if mime_type == GOOGLE_SLIDES_MIME or ext in {".pptx", ".ppt"}:
        return "presentations"
    if mime_type == GOOGLE_DOC_MIME or ext in {".docx", ".doc", ".txt", ".md", ".rtf"}:
        return "documents"
    if ext in {".zip", ".rar", ".7z", ".tar", ".gz"} or "zip" in mime_type:
        return "archives"
    return "other"


class MultiDriveService:
    """High-level multi-account Google Drive orchestration and cleanup engine."""

    def __init__(
        self,
        account_manager: AccountManager,
        client_factory: Callable[[str], Any] | None = None,
        remote_mode: bool | None = None,
        public_url: str | None = None,
        signing_secret: str | None = None,
    ) -> None:
        self.accounts = account_manager
        self._client_factory = client_factory
        self.remote_mode = (
            remote_mode
            if remote_mode is not None
            else os.environ.get("GDRIVE_REMOTE_MODE", "").strip().lower() in ("1", "true", "yes")
        )
        self.public_url = (public_url or os.environ.get("GDRIVE_PUBLIC_URL", "")).strip().rstrip("/")
        self.signing_secret = (signing_secret or os.environ.get("GDRIVE_SIGNING_SECRET", "")).strip()
        self.staging_dir = (self.accounts.config_dir / "staging").resolve()
        self.downloads_dir = (self.accounts.config_dir / "downloads").resolve()
        if self.remote_mode:
            self.staging_dir.mkdir(parents=True, exist_ok=True)
            self.downloads_dir.mkdir(parents=True, exist_ok=True)

    def _resolve_staging_path(self, raw_path: str) -> Path:
        cleaned = (raw_path or "").strip().replace("\\", "/")
        for prefix in ("/data/staging/", "data/staging/", "staging/"):
            if cleaned.startswith(prefix):
                cleaned = cleaned[len(prefix) :]
                break
        if (
            not cleaned
            or cleaned.startswith("/")
            or (len(cleaned) >= 2 and cleaned[1] == ":")
            or ".." in cleaned.split("/")
        ):
            raise PermissionError(
                "Remote mode forbids arbitrary server paths. Pass content_text, content_base64, source_url, or a relative file inside /data/staging."
            )
        candidate = (self.staging_dir / cleaned).resolve()
        if not candidate.is_relative_to(self.staging_dir):
            raise PermissionError("Path traversal outside /data/staging is forbidden.")
        return candidate

    def _prune_old_downloads(self) -> None:
        if not self.downloads_dir.exists():
            return
        cutoff = time.time() - DOWNLOAD_RETENTION_SECONDS
        for path in self.downloads_dir.rglob("*"):
            if path.is_file():
                try:
                    if path.stat().st_mtime < cutoff:
                        path.unlink()
                except OSError:
                    pass

    def resolve_signed_download(self, token: str, account: str, filename: str) -> Path:
        clean_alias = self.accounts.validate_alias(account)
        safe_name = sanitize_windows_filename(filename, fallback="")
        if not safe_name or safe_name != filename:
            raise PermissionError("Invalid filename.")
        if not verify_download_token(self.signing_secret, token, clean_alias, safe_name):
            raise PermissionError("Invalid or expired download signature.")
        target = (self.downloads_dir / clean_alias / safe_name).resolve()
        if not target.is_relative_to(self.downloads_dir) or not target.is_file():
            raise FileNotFoundError("Requested file is no longer available in download cache.")
        return target

    def _client(self, alias: str) -> Any:
        clean = self.accounts.resolve_alias(alias)
        if self._client_factory is not None:
            return self._client_factory(clean)
        creds = self.accounts.get_credentials(clean)
        return build("drive", "v3", credentials=creds, cache_discovery=False)

    def _paginate_files(
        self,
        api: Any,
        q: str,
        limit: int = 100,
        order_by: str | None = "modifiedTime desc",
        fields: str = FILE_FIELDS,
        include_all_drives: bool = True,
        corpora: str | None = None,
    ) -> list[dict[str, Any]]:
        collected: list[dict[str, Any]] = []
        page_token: str | None = None
        while len(collected) < limit:
            page_size = min(100, limit - len(collected))
            kwargs: dict[str, Any] = {
                "q": q,
                "pageSize": page_size,
                "fields": f"nextPageToken, files({fields})",
                "supportsAllDrives": True,
                "includeItemsFromAllDrives": include_all_drives,
            }
            if corpora:
                kwargs["corpora"] = corpora
            if order_by:
                kwargs["orderBy"] = order_by
            if page_token:
                kwargs["pageToken"] = page_token
            resp = api.files().list(**kwargs).execute()
            batch = resp.get("files", [])
            collected.extend(batch)
            page_token = resp.get("nextPageToken")
            if not page_token or not batch:
                break
        return collected[:limit]

    def resolve_folder_id(
        self,
        account: str,
        folder_id_or_path: str = "root",
        parent_id: str = "root",
        create_if_missing: bool = False,
    ) -> str:
        raw = (folder_id_or_path or "root").strip()
        if raw in ("", "/", "root"):
            return parent_id if parent_id != "root" else "root"

        api = self._client(account)
        normalized = raw.replace("\\", "/").strip("/")

        if parent_id == "root" and "/" not in raw and "\\" not in raw and DRIVE_ID_HEURISTIC.match(raw):
            try:
                meta = api.files().get(
                    fileId=raw,
                    fields="id, mimeType, trashed",
                    supportsAllDrives=True,
                ).execute()
                if meta.get("mimeType") == FOLDER_MIME and not meta.get("trashed", False):
                    return meta["id"]
            except (KeyError, HttpError):
                pass

        current_parent = parent_id
        for segment in [s.strip() for s in normalized.split("/") if s.strip()]:
            q = (
                f"'{escape_q(current_parent)}' in parents and "
                f"mimeType = '{FOLDER_MIME}' and "
                f"name = '{escape_q(segment)}' and trashed = false"
            )
            found = self._paginate_files(api, q=q, limit=5, order_by=None, fields="id, name, mimeType")
            if found:
                current_parent = found[0]["id"]
            elif create_if_missing:
                created = (
                    api.files()
                    .create(
                        body={"name": segment, "mimeType": FOLDER_MIME, "parents": [current_parent]},
                        fields="id, name",
                        supportsAllDrives=True,
                    )
                    .execute()
                )
                current_parent = created["id"]
            else:
                if parent_id == "root" and "/" not in raw and "\\" not in raw:
                    try:
                        meta = api.files().get(
                            fileId=raw,
                            fields="id, mimeType, trashed",
                            supportsAllDrives=True,
                        ).execute()
                        if meta.get("mimeType") == FOLDER_MIME and not meta.get("trashed", False):
                            return meta["id"]
                    except (KeyError, HttpError):
                        pass
                raise FileNotFoundError(
                    f"Folder path segment '{segment}' not found in '{folder_id_or_path}' for account '{account}'."
                )
        return current_parent

    def ensure_folder_path(self, account: str, folder_path: str, parent_id: str = "root") -> str:
        return self.resolve_folder_id(
            account=account,
            folder_id_or_path=folder_path,
            parent_id=parent_id,
            create_if_missing=True,
        )

    def storage_report(self, account: str = "all", top_n_largest: int = 15) -> dict[str, Any]:
        targets = self.accounts.resolve_targets(account)
        reports: list[dict[str, Any]] = []
        errors: dict[str, str] = {}

        def _fetch_one(alias: str) -> dict[str, Any]:
            api = self._client(alias)
            about = api.about().get(fields="user(emailAddress,displayName),storageQuota").execute()
            quota = about.get("storageQuota", {})
            limit_b = int(quota["limit"]) if "limit" in quota else None
            usage_b = int(quota.get("usage", 0))
            drive_b = int(quota.get("usageInDrive", 0))
            trash_b = int(quota.get("usageInDriveTrash", 0))
            largest = self._paginate_files(
                api,
                q=f"'me' in owners and mimeType != '{FOLDER_MIME}' and trashed = false",
                limit=max(1, top_n_largest),
                order_by="quotaBytesUsed desc",
                include_all_drives=False,
                corpora="user",
            )
            return {
                "account": alias,
                "email": about.get("user", {}).get("emailAddress"),
                "limit_human": human_bytes(limit_b) if limit_b is not None else "unlimited",
                "used_total_human": human_bytes(usage_b),
                "used_in_drive_human": human_bytes(drive_b),
                "used_in_trash_human": human_bytes(trash_b),
                "free_human": human_bytes(max(0, limit_b - usage_b)) if limit_b is not None else "unlimited",
                "largest_files": [
                    {
                        "id": f["id"],
                        "name": f.get("name"),
                        "quota_bytes": int(f.get("quotaBytesUsed", f.get("size", 0))),
                        "size_human": human_bytes(f.get("quotaBytesUsed", f.get("size", 0))),
                        "mimeType": f.get("mimeType"),
                        "webViewLink": f.get("webViewLink"),
                    }
                    for f in largest
                ],
            }

        with ThreadPoolExecutor(max_workers=min(8, len(targets))) as pool:
            futs = {pool.submit(_fetch_one, a): a for a in targets}
            for fut in as_completed(futs):
                alias = futs[fut]
                try:
                    reports.append(fut.result())
                except Exception as exc:
                    errors[alias] = str(exc)

        reports.sort(key=lambda r: r["account"])
        return {"accounts": reports, "errors": errors}

    def search_files(
        self,
        query: str | None = None,
        account: str = "all",
        file_type: str | None = None,
        folder_id: str | None = None,
        full_text: bool = True,
        trashed: bool = False,
        modified_after: str | None = None,
        limit: int = 30,
    ) -> dict[str, Any]:
        targets = self.accounts.resolve_targets(account)
        clauses = [f"trashed = {'true' if trashed else 'false'}"]
        uses_fulltext = False

        if query and query.strip():
            safe = escape_q(query.strip())
            if full_text:
                clauses.append(f"(name contains '{safe}' or fullText contains '{safe}')")
                uses_fulltext = True
            else:
                clauses.append(f"name contains '{safe}'")

        if file_type:
            ft_key = file_type.strip().lower()
            if ft_key not in TYPE_QUERIES:
                valid = ", ".join(sorted(TYPE_QUERIES))
                raise ValueError(f"Unsupported file_type '{file_type}'. Valid types: {valid}")
            clauses.append(TYPE_QUERIES[ft_key])

        if modified_after:
            clauses.append(f"modifiedTime >= '{escape_q(modified_after.strip())}'")

        base_q = " and ".join(clauses)
        # Drive API v3 forbids orderBy whenever fullText appears in q; we sort locally below.
        api_order_by = None if uses_fulltext else "modifiedTime desc"
        all_items: list[dict[str, Any]] = []
        errors: dict[str, str] = {}

        def _search_one(alias: str) -> list[dict[str, Any]]:
            api = self._client(alias)
            info = self.accounts.get_account_info(alias)
            q_final = base_q
            if folder_id:
                resolved_fid = self.resolve_folder_id(alias, folder_id)
                q_final = f"{base_q} and '{escape_q(resolved_fid)}' in parents"
            rows = self._paginate_files(api, q=q_final, limit=limit, order_by=api_order_by)
            enriched: list[dict[str, Any]] = []
            for r in rows:
                item = dict(r)
                item["account"] = alias
                item["account_email"] = info.get("email")
                item["size_human"] = human_bytes(r.get("size")) if "size" in r else None
                enriched.append(item)
            return enriched

        with ThreadPoolExecutor(max_workers=min(8, len(targets))) as pool:
            futs = {pool.submit(_search_one, a): a for a in targets}
            for fut in as_completed(futs):
                alias = futs[fut]
                try:
                    all_items.extend(fut.result())
                except Exception as exc:
                    errors[alias] = str(exc)

        all_items.sort(key=lambda x: x.get("modifiedTime") or "", reverse=True)
        return {
            "total_returned": len(all_items),
            "accounts_searched": targets,
            "items": all_items,
            "errors": errors,
        }

    def list_folder(
        self,
        account: str,
        folder_id_or_path: str = "root",
        limit: int = 100,
    ) -> dict[str, Any]:
        clean = self.accounts.resolve_alias(account)
        fid = self.resolve_folder_id(clean, folder_id_or_path)
        api = self._client(clean)
        q = f"'{escape_q(fid)}' in parents and trashed = false"
        items = self._paginate_files(api, q=q, limit=limit, order_by="folder,name")
        folders = [i for i in items if i.get("mimeType") == FOLDER_MIME]
        files = [
            {**i, "size_human": human_bytes(i.get("size")) if "size" in i else None}
            for i in items
            if i.get("mimeType") != FOLDER_MIME
        ]
        return {
            "account": clean,
            "folder_id": fid,
            "folders_count": len(folders),
            "files_count": len(files),
            "folders": folders,
            "files": files,
        }

    def get_tree(
        self,
        account: str,
        folder_id_or_path: str = "root",
        max_depth: int = 3,
    ) -> dict[str, Any]:
        clean = self.accounts.resolve_alias(account)
        root_id = self.resolve_folder_id(clean, folder_id_or_path)
        api = self._client(clean)

        def _walk(fid: str, name: str, depth: int) -> dict[str, Any]:
            node: dict[str, Any] = {"id": fid, "name": name, "subfolders": []}
            if depth >= max_depth:
                return node
            q = f"'{escape_q(fid)}' in parents and mimeType = '{FOLDER_MIME}' and trashed = false"
            subs = self._paginate_files(api, q=q, limit=100, order_by="name", fields="id, name, mimeType")
            for sub in subs:
                node["subfolders"].append(_walk(sub["id"], sub["name"], depth + 1))
            return node

        return {"account": clean, "max_depth": max_depth, "tree": _walk(root_id, folder_id_or_path, 0)}

    def audit_mess(self, account: str, folder_id_or_path: str = "root") -> dict[str, Any]:
        clean = self.accounts.resolve_alias(account)
        fid = self.resolve_folder_id(clean, folder_id_or_path)
        api = self._client(clean)
        q = f"'{escape_q(fid)}' in parents and trashed = false"
        items = self._paginate_files(api, q=q, limit=500, order_by="name")

        subfolders = [i for i in items if i.get("mimeType") == FOLDER_MIME]
        loose_files = [i for i in items if i.get("mimeType") != FOLDER_MIME]

        by_category: dict[str, list[dict[str, Any]]] = defaultdict(list)
        copy_named: list[dict[str, Any]] = []

        for f in loose_files:
            cat = categorize_item(f.get("mimeType", ""), f.get("name", ""))
            summary = {
                "id": f["id"],
                "name": f.get("name"),
                "mimeType": f.get("mimeType"),
                "size_human": human_bytes(f.get("size")) if "size" in f else None,
            }
            by_category[cat].append(summary)
            if COPY_NAME_PATTERN.search(f.get("name", "")):
                copy_named.append(summary)

        empty_folders: list[dict[str, str]] = []
        for sf in subfolders[:60]:
            sub_q = f"'{escape_q(sf['id'])}' in parents and trashed = false"
            children = self._paginate_files(api, q=sub_q, limit=1, order_by=None, fields="id")
            if not children:
                empty_folders.append({"id": sf["id"], "name": sf.get("name", "")})

        suggested_folders = {
            "documents": "Documentos",
            "spreadsheets": "Planilhas",
            "presentations": "Apresentacoes",
            "pdfs": "PDFs e Contratos",
            "images": "Imagens e Criativos",
            "videos": "Videos",
            "audio": "Audios",
            "archives": "Compactados e Backups",
            "other": "Outros",
        }
        recommendations = [
            {
                "category": cat,
                "suggested_folder": suggested_folders.get(cat, cat.title()),
                "files_count": len(files_in_cat),
                "sample_files": [x["name"] for x in files_in_cat[:8]],
            }
            for cat, files_in_cat in sorted(by_category.items(), key=lambda kv: len(kv[1]), reverse=True)
        ]

        return {
            "account": clean,
            "audited_folder_id": fid,
            "subfolders_count": len(subfolders),
            "loose_files_count": len(loose_files),
            "categories_summary": {k: len(v) for k, v in by_category.items()},
            "copy_named_files": copy_named,
            "empty_folders": empty_folders,
            "suggested_organization": recommendations,
        }

    def find_duplicates(
        self,
        account: str = "all",
        min_size_bytes: int = 1024,
        max_files_per_account: int = 800,
    ) -> dict[str, Any]:
        targets = self.accounts.resolve_targets(account)
        by_md5: dict[str, list[dict[str, Any]]] = defaultdict(list)
        errors: dict[str, str] = {}

        def _scan_account(alias: str) -> list[dict[str, Any]]:
            api = self._client(alias)
            info = self.accounts.get_account_info(alias)
            q = f"mimeType != '{FOLDER_MIME}' and trashed = false"
            rows = self._paginate_files(api, q=q, limit=max_files_per_account, order_by="modifiedTime desc")
            valid: list[dict[str, Any]] = []
            for r in rows:
                md5 = r.get("md5Checksum")
                size = int(r.get("size", 0))
                if md5 and size >= min_size_bytes:
                    valid.append(
                        {
                            "account": alias,
                            "account_email": info.get("email"),
                            "id": r["id"],
                            "name": r.get("name"),
                            "size_bytes": size,
                            "size_human": human_bytes(size),
                            "md5Checksum": md5,
                            "modifiedTime": r.get("modifiedTime"),
                            "parents": r.get("parents", []),
                        }
                    )
            return valid

        with ThreadPoolExecutor(max_workers=min(8, len(targets))) as pool:
            futs = {pool.submit(_scan_account, a): a for a in targets}
            for fut in as_completed(futs):
                alias = futs[fut]
                try:
                    for item in fut.result():
                        by_md5[item["md5Checksum"]].append(item)
                except Exception as exc:
                    errors[alias] = str(exc)

        groups: list[dict[str, Any]] = []
        total_reclaimable = 0
        for md5, entries in by_md5.items():
            if len(entries) > 1:
                entries.sort(key=lambda e: e.get("modifiedTime") or "")
                unit_size = entries[0]["size_bytes"]
                reclaimable = unit_size * (len(entries) - 1)
                total_reclaimable += reclaimable
                groups.append(
                    {
                        "md5Checksum": md5,
                        "count": len(entries),
                        "unit_size_bytes": unit_size,
                        "reclaimable_bytes": reclaimable,
                        "reclaimable_human": human_bytes(reclaimable),
                        "files": entries,
                    }
                )

        groups.sort(key=lambda g: g["reclaimable_bytes"], reverse=True)
        return {
            "duplicate_groups_count": len(groups),
            "total_reclaimable_bytes": total_reclaimable,
            "total_reclaimable_human": human_bytes(total_reclaimable),
            "duplicate_groups": groups[:100],
            "errors": errors,
        }

    def move_or_rename(
        self,
        account: str,
        file_id: str,
        target_folder_id_or_path: str | None = None,
        new_name: str | None = None,
    ) -> dict[str, Any]:
        clean = self.accounts.resolve_alias(account)
        api = self._client(clean)
        current = api.files().get(
            fileId=file_id,
            fields="id, name, parents, mimeType, webViewLink",
            supportsAllDrives=True,
        ).execute()

        update_kwargs: dict[str, Any] = {
            "fileId": file_id,
            "fields": "id, name, parents, mimeType, webViewLink",
            "supportsAllDrives": True,
        }
        body: dict[str, Any] = {}
        if new_name and new_name.strip():
            body["name"] = new_name.strip()
        if body:
            update_kwargs["body"] = body

        if target_folder_id_or_path:
            dest_id = self.ensure_folder_path(clean, target_folder_id_or_path)
            old_parents = ",".join(current.get("parents", []))
            update_kwargs["addParents"] = dest_id
            if old_parents:
                update_kwargs["removeParents"] = old_parents

        updated = api.files().update(**update_kwargs).execute()
        return {"account": clean, "updated": updated}

    def batch_organize(
        self,
        account: str,
        moves: list[dict[str, Any]],
        dry_run: bool = True,
    ) -> dict[str, Any]:
        clean = self.accounts.resolve_alias(account)
        api = self._client(clean)
        planned: list[dict[str, Any]] = []
        errors: list[dict[str, Any]] = []

        for spec in moves:
            fid = spec.get("file_id")
            target_path = spec.get("target_folder_path") or spec.get("target_folder_id_or_path")
            new_name = spec.get("new_name")
            if not fid or (not target_path and not new_name):
                errors.append({"spec": spec, "error": "Each move requires file_id and target_folder_path or new_name."})
                continue
            try:
                meta = api.files().get(
                    fileId=fid,
                    fields="id, name, parents, mimeType",
                    supportsAllDrives=True,
                ).execute()
                planned.append(
                    {
                        "file_id": fid,
                        "current_name": meta.get("name"),
                        "new_name": new_name or meta.get("name"),
                        "current_parents": meta.get("parents", []),
                        "target_folder_path": target_path,
                    }
                )
            except Exception as exc:
                errors.append({"file_id": fid, "error": str(exc)})

        if dry_run:
            return {
                "account": clean,
                "dry_run": True,
                "message": "Dry-run preview complete. Re-run with dry_run=False after user confirmation to apply changes.",
                "planned_count": len(planned),
                "planned": planned,
                "errors": errors,
            }

        folder_cache: dict[str, str] = {}
        succeeded = 0
        applied: list[dict[str, Any]] = []

        for item in planned:
            try:
                update_kwargs: dict[str, Any] = {
                    "fileId": item["file_id"],
                    "fields": "id, name, parents",
                    "supportsAllDrives": True,
                }
                if item["new_name"] and item["new_name"] != item["current_name"]:
                    update_kwargs["body"] = {"name": item["new_name"]}

                target_path = item["target_folder_path"]
                if target_path:
                    if target_path not in folder_cache:
                        folder_cache[target_path] = self.ensure_folder_path(clean, target_path)
                    dest_id = folder_cache[target_path]
                    old_parents = ",".join(item["current_parents"])
                    update_kwargs["addParents"] = dest_id
                    if old_parents:
                        update_kwargs["removeParents"] = old_parents

                res = api.files().update(**update_kwargs).execute()
                succeeded += 1
                applied.append(res)
            except Exception as exc:
                errors.append({"file_id": item["file_id"], "error": str(exc)})

        return {
            "account": clean,
            "dry_run": False,
            "succeeded": succeeded,
            "failed": len(errors),
            "applied": applied,
            "errors": errors,
        }

    def trash_files(self, account: str, file_ids: list[str]) -> dict[str, Any]:
        clean = self.accounts.resolve_alias(account)
        api = self._client(clean)
        trashed: list[dict[str, Any]] = []
        errors: list[dict[str, Any]] = []
        for fid in file_ids:
            try:
                res = (
                    api.files()
                    .update(
                        fileId=fid,
                        body={"trashed": True},
                        fields="id, name, trashed",
                        supportsAllDrives=True,
                    )
                    .execute()
                )
                trashed.append(res)
            except Exception as exc:
                errors.append({"file_id": fid, "error": str(exc)})
        return {"account": clean, "trashed": trashed, "errors": errors}

    def restore_files(self, account: str, file_ids: list[str]) -> dict[str, Any]:
        clean = self.accounts.resolve_alias(account)
        api = self._client(clean)
        restored: list[dict[str, Any]] = []
        errors: list[dict[str, Any]] = []
        for fid in file_ids:
            try:
                res = (
                    api.files()
                    .update(
                        fileId=fid,
                        body={"trashed": False},
                        fields="id, name, trashed",
                        supportsAllDrives=True,
                    )
                    .execute()
                )
                restored.append(res)
            except Exception as exc:
                errors.append({"file_id": fid, "error": str(exc)})
        return {"account": clean, "restored": restored, "errors": errors}

    def list_trash(self, account: str, limit: int = 50) -> dict[str, Any]:
        clean = self.accounts.resolve_alias(account)
        api = self._client(clean)
        items = self._paginate_files(api, q="trashed = true", limit=limit)
        total_bytes = sum(int(i.get("size", 0)) for i in items)
        return {
            "account": clean,
            "count": len(items),
            "size_in_listed_trash_human": human_bytes(total_bytes),
            "items": items,
        }

    def delete_permanently(
        self,
        account: str,
        file_ids: list[str],
        confirm_permanent_delete: bool = False,
    ) -> dict[str, Any]:
        if not confirm_permanent_delete:
            raise PermissionError(
                "Permanent deletion blocked: set confirm_permanent_delete=True only when the user explicitly asked to permanently destroy files. Use gdrive_trash_files for safe deletion."
            )
        clean = self.accounts.resolve_alias(account)
        api = self._client(clean)
        deleted: list[str] = []
        errors: list[dict[str, Any]] = []
        for fid in file_ids:
            try:
                api.files().delete(fileId=fid, supportsAllDrives=True).execute()
                deleted.append(fid)
            except Exception as exc:
                errors.append({"file_id": fid, "error": str(exc)})
        return {"account": clean, "permanently_deleted": deleted, "errors": errors}

    def _download_bytes_internal(
        self,
        api: Any,
        meta: dict[str, Any],
        export_format: str | None = None,
    ) -> tuple[bytes, str]:
        fid = meta["id"]
        mime = meta.get("mimeType", "")
        safe_base = sanitize_windows_filename(meta.get("name"), fallback=fid)

        if mime in EXPORT_FORMATS:
            fmt_map = EXPORT_FORMATS[mime]
            chosen = (export_format or next(iter(fmt_map))).lower().lstrip(".")
            if chosen not in fmt_map:
                chosen = next(iter(fmt_map))
            export_mime, ext = fmt_map[chosen]
            stem = safe_base[: -len(ext)] if safe_base.lower().endswith(ext) else safe_base
            stem = stem.rstrip(". ") or fid
            try:
                req = api.files().export_media(fileId=fid, mimeType=export_mime)
                buf = io.BytesIO()
                downloader = MediaIoBaseDownload(buf, req)
                done = False
                while not done:
                    _, done = downloader.next_chunk()
                return buf.getvalue(), sanitize_windows_filename(f"{stem}{ext}", fallback=f"{fid}{ext}")
            except HttpError:
                if chosen == "md" and "txt" in fmt_map:
                    export_mime, ext = fmt_map["txt"]
                    req = api.files().export_media(fileId=fid, mimeType=export_mime)
                    buf = io.BytesIO()
                    downloader = MediaIoBaseDownload(buf, req)
                    done = False
                    while not done:
                        _, done = downloader.next_chunk()
                    return buf.getvalue(), sanitize_windows_filename(f"{stem}{ext}", fallback=f"{fid}{ext}")
                raise

        req = api.files().get_media(fileId=fid, supportsAllDrives=True)
        buf = io.BytesIO()
        downloader = MediaIoBaseDownload(buf, req)
        done = False
        while not done:
            _, done = downloader.next_chunk()
        return buf.getvalue(), safe_base

    def read_file(self, account: str, file_id: str, max_chars: int = 25000) -> dict[str, Any]:
        clean = self.accounts.resolve_alias(account)
        api = self._client(clean)
        meta = api.files().get(
            fileId=file_id,
            fields=FILE_FIELDS,
            supportsAllDrives=True,
        ).execute()
        mime = meta.get("mimeType", "")
        if mime == FOLDER_MIME:
            raise ValueError("Cannot read text content of a folder. Use gdrive_list_folder instead.")
        if mime.startswith(BINARY_NON_TEXT_PREFIXES) or mime in BINARY_NON_TEXT_MIMES:
            raise ValueError(
                f"Cannot read binary file of MIME type '{mime}' as text. Use gdrive_download_file instead."
            )
        size_bytes = int(meta.get("size", 0))
        if size_bytes > MAX_READ_FILE_BYTES:
            raise ValueError(
                f"File is too large to read inline ({human_bytes(size_bytes)} > 25 MB). Use gdrive_download_file instead."
            )

        raw_bytes, resolved_name = self._download_bytes_internal(api, meta)
        ext = Path(resolved_name).suffix.lower()

        text: str
        if mime == "application/pdf" or ext == ".pdf":
            from pypdf import PdfReader

            reader = PdfReader(io.BytesIO(raw_bytes))
            pages = [p.extract_text() or "" for p in reader.pages]
            text = "\n\n".join(pages)
        elif ext == ".docx" or mime == "application/vnd.openxmlformats-officedocument.wordprocessingml.document":
            import docx

            doc = docx.Document(io.BytesIO(raw_bytes))
            text = "\n".join(p.text for p in doc.paragraphs)
        else:
            text = raw_bytes.decode("utf-8", errors="replace")

        truncated = len(text) > max_chars
        return {
            "account": clean,
            "file_id": file_id,
            "name": meta.get("name"),
            "mimeType": mime,
            "truncated": truncated,
            "content": text[:max_chars],
        }

    @staticmethod
    def _stream_public_url_to_file(url: str, dest: Path) -> tuple[str | None, str | None]:
        current_url = validate_public_http_url(url)
        with httpx.Client(timeout=httpx.Timeout(60.0, connect=15.0), follow_redirects=False) as client:
            for _ in range(6):
                with client.stream("GET", current_url) as resp:
                    if resp.status_code in (301, 302, 303, 307, 308):
                        loc = resp.headers.get("location")
                        if not loc:
                            raise ValueError(f"Redirect HTTP {resp.status_code} missing Location header.")
                        current_url = validate_public_http_url(urljoin(current_url, loc))
                        continue
                    resp.raise_for_status()
                    content_type = (resp.headers.get("content-type") or "").split(";")[0].strip() or None
                    url_name = Path(urlparse(current_url).path).name or None
                    total = 0
                    with dest.open("wb") as fh:
                        for chunk in resp.iter_bytes(chunk_size=512 * 1024):
                            total += len(chunk)
                            if total > MAX_SOURCE_URL_BYTES:
                                raise ValueError(
                                    f"Remote file exceeds {human_bytes(MAX_SOURCE_URL_BYTES)} limit."
                                )
                            fh.write(chunk)
                    return url_name, content_type
            raise ValueError("Too many HTTP redirects while fetching source_url.")

    def _upload_stream(
        self,
        clean: str,
        fh: io.BufferedReader | io.BytesIO,
        file_size: int,
        final_name: str,
        ext_hint: str,
        upload_mime: str,
        target_folder_id_or_path: str,
        convert_to_google_format: bool,
    ) -> dict[str, Any]:
        dest_folder_id = self.ensure_folder_path(clean, target_folder_id_or_path)
        api = self._client(clean)
        body: dict[str, Any] = {"name": final_name, "parents": [dest_folder_id]}
        if convert_to_google_format:
            target_google_mime = GOOGLE_CONVERT_TARGETS.get(ext_hint.lower())
            if target_google_mime:
                body["mimeType"] = target_google_mime
                if Path(final_name).suffix.lower() in GOOGLE_CONVERT_TARGETS:
                    body["name"] = Path(final_name).stem

        use_resumable = file_size > 0
        media = MediaIoBaseUpload(
            fh,
            mimetype=upload_mime,
            chunksize=8 * 1024 * 1024,
            resumable=use_resumable,
        )
        req = api.files().create(
            body=body,
            media_body=media,
            fields=FILE_FIELDS,
            supportsAllDrives=True,
        )
        if use_resumable and hasattr(req, "next_chunk"):
            response = None
            while response is None:
                _, response = req.next_chunk()
        else:
            response = req.execute()
        return {"account": clean, "uploaded": response}

    def upload_file(
        self,
        account: str,
        local_path: str | None = None,
        target_folder_id_or_path: str = "root",
        new_name: str | None = None,
        convert_to_google_format: bool = False,
        content_text: str | None = None,
        content_base64: str | None = None,
        source_url: str | None = None,
        mime_type: str | None = None,
        _trusted_internal_path: bool = False,
    ) -> dict[str, Any]:
        clean = self.accounts.resolve_alias(account)
        sources_given = sum(
            x is not None
            for x in (
                local_path if (local_path and local_path.strip()) else None,
                content_text,
                content_base64,
                source_url if (source_url and source_url.strip()) else None,
            )
        )
        if sources_given != 1:
            raise ValueError(
                "Provide exactly one upload source: local_path, content_text, content_base64, or source_url."
            )

        if content_text is not None:
            raw_bytes = content_text.encode("utf-8")
            if len(raw_bytes) > MAX_INLINE_UPLOAD_BYTES:
                raise ValueError(f"content_text exceeds {human_bytes(MAX_INLINE_UPLOAD_BYTES)} inline limit.")
            final_name = (new_name or "documento.md").strip()
            ext = Path(final_name).suffix.lower() or ".txt"
            guessed, _ = mimetypes.guess_type(final_name)
            resolved_mime = mime_type or guessed or "text/plain"
            return self._upload_stream(
                clean=clean,
                fh=io.BytesIO(raw_bytes),
                file_size=len(raw_bytes),
                final_name=final_name,
                ext_hint=ext,
                upload_mime=resolved_mime,
                target_folder_id_or_path=target_folder_id_or_path,
                convert_to_google_format=convert_to_google_format,
            )

        if content_base64 is not None:
            b64_str = content_base64.strip()
            if b64_str.startswith("data:") and "," in b64_str:
                b64_str = b64_str.split(",", 1)[1]
            raw_bytes = base64.b64decode(b64_str, validate=True)
            if len(raw_bytes) > MAX_INLINE_UPLOAD_BYTES:
                raise ValueError(f"content_base64 exceeds {human_bytes(MAX_INLINE_UPLOAD_BYTES)} inline limit.")
            if not new_name or not new_name.strip():
                raise ValueError("new_name (e.g. 'relatorio.pdf') is required when uploading via content_base64.")
            final_name = new_name.strip()
            ext = Path(final_name).suffix.lower()
            guessed, _ = mimetypes.guess_type(final_name)
            resolved_mime = mime_type or guessed or "application/octet-stream"
            return self._upload_stream(
                clean=clean,
                fh=io.BytesIO(raw_bytes),
                file_size=len(raw_bytes),
                final_name=final_name,
                ext_hint=ext,
                upload_mime=resolved_mime,
                target_folder_id_or_path=target_folder_id_or_path,
                convert_to_google_format=convert_to_google_format,
            )

        if source_url and source_url.strip():
            with tempfile.TemporaryDirectory(prefix="gdrive_url_") as tmpdir:
                tmp_file = Path(tmpdir) / "downloaded.bin"
                url_name, header_mime = self._stream_public_url_to_file(source_url.strip(), tmp_file)
                final_name = (new_name or url_name or "arquivo_baixado").strip()
                ext = Path(final_name).suffix.lower()
                guessed, _ = mimetypes.guess_type(final_name)
                resolved_mime = mime_type or guessed or header_mime or "application/octet-stream"
                file_size = tmp_file.stat().st_size
                with tmp_file.open("rb") as fh:
                    return self._upload_stream(
                        clean=clean,
                        fh=fh,
                        file_size=file_size,
                        final_name=final_name,
                        ext_hint=ext,
                        upload_mime=resolved_mime,
                        target_folder_id_or_path=target_folder_id_or_path,
                        convert_to_google_format=convert_to_google_format,
                    )

        assert local_path is not None
        if self.remote_mode and not _trusted_internal_path:
            src = self._resolve_staging_path(local_path)
        else:
            src = Path(local_path).expanduser().resolve()

        if not src.exists() or not src.is_file():
            raise FileNotFoundError(f"Local file not found: {src}")

        guessed_mime, _ = mimetypes.guess_type(str(src))
        upload_mime = mime_type or guessed_mime or "application/octet-stream"
        final_name = (new_name or src.name).strip()
        file_size = src.stat().st_size

        with src.open("rb") as fh:
            return self._upload_stream(
                clean=clean,
                fh=fh,
                file_size=file_size,
                final_name=final_name,
                ext_hint=src.suffix.lower(),
                upload_mime=upload_mime,
                target_folder_id_or_path=target_folder_id_or_path,
                convert_to_google_format=convert_to_google_format,
            )

    def download_file(
        self,
        account: str,
        file_id: str,
        destination_dir: str | None = None,
        export_format: str | None = None,
        _trusted_internal_dir: bool = False,
    ) -> dict[str, Any]:
        clean = self.accounts.resolve_alias(account)
        api = self._client(clean)
        meta = api.files().get(fileId=file_id, fields=FILE_FIELDS, supportsAllDrives=True).execute()
        mime = meta.get("mimeType", "")
        if mime == FOLDER_MIME:
            raise ValueError("Cannot download a folder directly as a single file. List its files first.")

        if self.remote_mode and not _trusted_internal_dir:
            self._prune_old_downloads()
            base_dir = (self.downloads_dir / clean).resolve()
        else:
            base_dir = (
                Path(destination_dir).expanduser().resolve()
                if destination_dir
                else (Path.home() / "Downloads" / "GoogleDrive" / clean).resolve()
            )
        base_dir.mkdir(parents=True, exist_ok=True)

        if mime in EXPORT_FORMATS:
            raw_bytes, safe_name = self._download_bytes_internal(api, meta, export_format=export_format or "pdf")
            final_safe_name = sanitize_windows_filename(safe_name, fallback=file_id)
            out_path = base_dir / final_safe_name
            out_path.write_bytes(raw_bytes)
        else:
            final_safe_name = sanitize_windows_filename(meta.get("name"), fallback=file_id)
            out_path = base_dir / final_safe_name
            req = api.files().get_media(fileId=file_id, supportsAllDrives=True)
            with out_path.open("wb") as fh:
                downloader = MediaIoBaseDownload(fh, req, chunksize=8 * 1024 * 1024)
                done = False
                while not done:
                    _, done = downloader.next_chunk()

        result: dict[str, Any] = {
            "account": clean,
            "file_id": file_id,
            "filename": out_path.name,
            "saved_to": str(out_path),
            "size_bytes": out_path.stat().st_size,
            "size_human": human_bytes(out_path.stat().st_size),
        }
        if self.remote_mode and not _trusted_internal_dir and self.public_url and self.signing_secret:
            tok, expires = sign_download_token(self.signing_secret, clean, out_path.name)
            result["download_url"] = f"{self.public_url}/dl/{tok}/{clean}/{quote(out_path.name)}"
            result["download_url_expires_at"] = expires
        return result

    def copy_across_accounts(
        self,
        source_account: str,
        file_id: str,
        target_account: str,
        target_folder_path: str = "root",
        new_name: str | None = None,
    ) -> dict[str, Any]:
        src_alias = self.accounts.resolve_alias(source_account)
        dst_alias = self.accounts.resolve_alias(target_account)
        src_api = self._client(src_alias)
        meta = src_api.files().get(fileId=file_id, fields=FILE_FIELDS, supportsAllDrives=True).execute()
        mime = meta.get("mimeType", "")
        if mime == FOLDER_MIME:
            raise ValueError("Cannot copy a folder directly; create the target folder and copy its files.")

        dest_folder_id = self.ensure_folder_path(dst_alias, target_folder_path)

        if src_alias == dst_alias:
            body: dict[str, Any] = {"parents": [dest_folder_id]}
            if new_name:
                body["name"] = new_name
            copied = src_api.files().copy(
                fileId=file_id,
                body=body,
                fields=FILE_FIELDS,
                supportsAllDrives=True,
            ).execute()
            return {"mode": "same_account_server_copy", "account": dst_alias, "copied": copied}

        is_google_native = mime in ROUNDTRIP_GOOGLE_EXPORT
        export_fmt = ROUNDTRIP_GOOGLE_EXPORT.get(mime)

        with tempfile.TemporaryDirectory(prefix="gdrive_xfer_") as tmpdir:
            dl = self.download_file(
                src_alias,
                file_id=file_id,
                destination_dir=tmpdir,
                export_format=export_fmt,
                _trusted_internal_dir=True,
            )
            local_file = Path(dl["saved_to"])
            desired_name = new_name or (meta.get("name") if is_google_native else local_file.name)
            up = self.upload_file(
                dst_alias,
                local_path=str(local_file),
                target_folder_id_or_path=dest_folder_id,
                new_name=desired_name,
                convert_to_google_format=is_google_native,
                _trusted_internal_path=True,
            )
            return {
                "mode": "cross_account_transfer",
                "source_account": src_alias,
                "target_account": dst_alias,
                "uploaded": up["uploaded"],
            }

    def share_manage(
        self,
        account: str,
        file_id: str,
        action: str = "list",
        role: str = "reader",
        email: str | None = None,
        anyone_with_link: bool = False,
        permission_id: str | None = None,
    ) -> dict[str, Any]:
        clean = self.accounts.resolve_alias(account)
        api = self._client(clean)
        act = action.strip().lower()

        if act == "list":
            perms = (
                api.permissions()
                .list(
                    fileId=file_id,
                    fields="permissions(id, type, role, emailAddress, displayName)",
                    supportsAllDrives=True,
                )
                .execute()
            )
            meta = api.files().get(fileId=file_id, fields="id, name, webViewLink", supportsAllDrives=True).execute()
            return {"account": clean, "file": meta, "permissions": perms.get("permissions", [])}

        if act == "share":
            if anyone_with_link:
                perm_body: dict[str, Any] = {"type": "anyone", "role": role}
            elif email:
                perm_body = {"type": "user", "role": role, "emailAddress": email.strip()}
            else:
                raise ValueError("Provide email='...' or anyone_with_link=True when action='share'.")
            created = (
                api.permissions()
                .create(
                    fileId=file_id,
                    body=perm_body,
                    sendNotificationEmail=bool(email),
                    supportsAllDrives=True,
                )
                .execute()
            )
            meta = api.files().get(fileId=file_id, fields="id, name, webViewLink", supportsAllDrives=True).execute()
            return {"account": clean, "permission": created, "webViewLink": meta.get("webViewLink")}

        if act == "revoke":
            target_pid = permission_id or ("anyoneWithLink" if anyone_with_link else None)
            if not target_pid:
                raise ValueError("Provide permission_id or anyone_with_link=True when action='revoke'.")
            api.permissions().delete(fileId=file_id, permissionId=target_pid, supportsAllDrives=True).execute()
            return {"account": clean, "revoked_permission_id": target_pid}

        raise ValueError("Unsupported action. Choose 'list', 'share', or 'revoke'.")
