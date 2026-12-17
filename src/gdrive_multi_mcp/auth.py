from __future__ import annotations

import contextlib
import json
import os
import re
import secrets
import shutil
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from filelock import FileLock
from google.auth.transport.requests import Request
from google.oauth2.credentials import Credentials
from google_auth_oauthlib.flow import Flow, InstalledAppFlow
from googleapiclient.discovery import build

SCOPES = ["https://www.googleapis.com/auth/drive"]
ALIAS_PATTERN = re.compile(r"^[a-z0-9][a-z0-9_-]{0,39}$")
PENDING_GOOGLE_AUTH_TTL = 900  # 15 minutes


class _TimeoutRequest(Request):
    """Enforces an explicit HTTP socket timeout during OAuth token refresh."""

    def __call__(self, *args: Any, **kwargs: Any) -> Any:
        kwargs.setdefault("timeout", 15)
        return super().__call__(*args, **kwargs)


def default_config_dir() -> Path:
    override = os.environ.get("GDRIVE_MULTI_MCP_DIR")
    if override:
        return Path(override).expanduser().resolve()
    return (Path.home() / ".gdrive-multi-mcp").resolve()


class AccountManager:
    """Thread-safe and multi-process-safe Google Drive OAuth account store."""

    def __init__(self, config_dir: Path | str | None = None) -> None:
        self.config_dir = Path(config_dir) if config_dir else default_config_dir()
        self.tokens_dir = self.config_dir / "tokens"
        self.accounts_file = self.config_dir / "accounts.json"
        self.client_secret_path = self.config_dir / "client_secret.json"
        self.pending_google_file = self.config_dir / "pending_google_auth.json"
        self.lock_path = self.config_dir / "store.lock"
        self.config_dir.mkdir(parents=True, exist_ok=True)
        self.tokens_dir.mkdir(parents=True, exist_ok=True)

    @staticmethod
    def validate_alias(alias: str) -> str:
        normalized = (alias or "").strip().lower()
        if normalized == "all" or not ALIAS_PATTERN.match(normalized):
            raise ValueError(
                f"Invalid account alias '{alias}'. Use 1-40 lowercase letters, digits, '-' or '_' (except 'all')."
            )
        return normalized

    def _read_registry_unlocked(self) -> dict[str, Any]:
        if not self.accounts_file.exists():
            return {"accounts": {}}
        try:
            data = json.loads(self.accounts_file.read_text(encoding="utf-8"))
            if isinstance(data, dict) and isinstance(data.get("accounts"), dict):
                return data
        except json.JSONDecodeError:
            pass
        return {"accounts": {}}

    def _write_registry_unlocked(self, data: dict[str, Any]) -> None:
        tmp = self.accounts_file.with_suffix(".tmp")
        tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
        if os.name != "nt":
            os.chmod(tmp, 0o600)
        tmp.replace(self.accounts_file)

    def token_path_for(self, alias: str) -> Path:
        clean = self.validate_alias(alias)
        return self.tokens_dir / f"{clean}.json"

    def _token_lock_for(self, alias: str) -> FileLock:
        clean = self.validate_alias(alias)
        return FileLock(str(self.tokens_dir / f"{clean}.lock"), timeout=25)

    def install_client_secret(self, source_path: str | Path) -> Path:
        src = Path(source_path).expanduser().resolve()
        if not src.exists():
            raise FileNotFoundError(f"client_secret.json not found at: {src}")
        payload = json.loads(src.read_text(encoding="utf-8"))
        if "installed" not in payload and "web" not in payload:
            raise ValueError("Invalid Google OAuth client JSON: missing 'installed' or 'web' key.")
        with FileLock(str(self.lock_path), timeout=15):
            if src != self.client_secret_path:
                shutil.copy2(src, self.client_secret_path)
                if os.name != "nt":
                    os.chmod(self.client_secret_path, 0o600)
        return self.client_secret_path

    def save_account_record(
        self,
        alias: str,
        email: str,
        token_data: dict[str, Any] | str,
        display_name: str | None = None,
    ) -> dict[str, Any]:
        clean = self.validate_alias(alias)
        raw_json = token_data if isinstance(token_data, str) else json.dumps(token_data, indent=2, ensure_ascii=False)

        with self._token_lock_for(clean):
            token_path = self.token_path_for(clean)
            tmp_tok = token_path.with_suffix(".tmp")
            tmp_tok.write_text(raw_json, encoding="utf-8")
            if os.name != "nt":
                os.chmod(tmp_tok, 0o600)
            tmp_tok.replace(token_path)

        with FileLock(str(self.lock_path), timeout=15):
            reg = self._read_registry_unlocked()
            reg["accounts"][clean] = {
                "alias": clean,
                "email": email.strip(),
                "display_name": display_name or email.split("@")[0],
                "updated_at": datetime.now(timezone.utc).isoformat(),
            }
            self._write_registry_unlocked(reg)
            return dict(reg["accounts"][clean])

    def list_accounts(self) -> list[dict[str, Any]]:
        with FileLock(str(self.lock_path), timeout=15):
            reg = self._read_registry_unlocked()
            out: list[dict[str, Any]] = []
            for alias, info in sorted(reg["accounts"].items()):
                tp = self.tokens_dir / f"{alias}.json"
                entry = dict(info)
                entry["alias"] = alias
                entry["token_exists"] = tp.exists()
                out.append(entry)
            return out

    def resolve_alias(self, account: str) -> str:
        needle = (account or "").strip().lower()
        if not needle:
            raise ValueError("Account alias or email is required.")
        with FileLock(str(self.lock_path), timeout=15):
            reg = self._read_registry_unlocked()["accounts"]
            if needle in reg:
                return needle
            for alias, info in reg.items():
                if info.get("email", "").strip().lower() == needle:
                    return alias
            available = [f"{a} ({v.get('email')})" for a, v in sorted(reg.items())]
            hint = ", ".join(available) if available else "none connected yet (use gdrive_add_account)"
            raise ValueError(f"Account '{account}' not found. Connected accounts: {hint}")

    def resolve_targets(self, account: str = "all") -> list[str]:
        target = (account or "all").strip()
        if target.lower() == "all":
            items = self.list_accounts()
            if not items:
                raise ValueError(
                    "No Google Drive accounts connected yet. Run gdrive_add_account(alias='...') first."
                )
            return [i["alias"] for i in items]
        return [self.resolve_alias(target)]

    def get_account_info(self, alias: str) -> dict[str, Any]:
        clean = self.resolve_alias(alias)
        with FileLock(str(self.lock_path), timeout=15):
            reg = self._read_registry_unlocked()["accounts"]
            return dict(reg[clean])

    def remove_account(self, account: str) -> dict[str, Any]:
        clean = self.resolve_alias(account)
        with FileLock(str(self.lock_path), timeout=15):
            reg = self._read_registry_unlocked()
            removed = reg["accounts"].pop(clean, None)
            self._write_registry_unlocked(reg)
        with self._token_lock_for(clean):
            tp = self.tokens_dir / f"{clean}.json"
            if tp.exists():
                tp.unlink()
        return {"removed_alias": clean, "email": (removed or {}).get("email")}

    def get_credentials(self, account: str) -> Credentials:
        clean = self.resolve_alias(account)
        tp = self.tokens_dir / f"{clean}.json"
        with self._token_lock_for(clean):
            if not tp.exists():
                raise FileNotFoundError(
                    f"Token file missing for '{clean}'. Re-authenticate via gdrive_add_account(alias='{clean}')."
                )
            info = json.loads(tp.read_text(encoding="utf-8"))
            creds = Credentials.from_authorized_user_info(info, SCOPES)
            if not creds.valid:
                if creds.refresh_token:
                    creds.refresh(_TimeoutRequest())
                    tmp_tok = tp.with_suffix(".tmp")
                    tmp_tok.write_text(creds.to_json(), encoding="utf-8")
                    if os.name != "nt":
                        os.chmod(tmp_tok, 0o600)
                    tmp_tok.replace(tp)
                else:
                    raise PermissionError(
                        f"Credentials for '{clean}' are expired and have no refresh_token. Run gdrive_add_account(alias='{clean}')."
                    )
            return creds

    def _finalize_credentials(self, clean_alias: str, creds: Any) -> dict[str, Any]:
        service = build("drive", "v3", credentials=creds, cache_discovery=False)
        about = service.about().get(fields="user(emailAddress,displayName),storageQuota").execute()
        user = about.get("user", {})
        email = user.get("emailAddress", clean_alias)
        display_name = user.get("displayName", email)
        record = self.save_account_record(
            alias=clean_alias,
            email=email,
            token_data=creds.to_json(),
            display_name=display_name,
        )
        record["storage_quota"] = about.get("storageQuota", {})
        return record

    def _read_pending_google_unlocked(self) -> dict[str, Any]:
        if not self.pending_google_file.exists():
            return {}
        try:
            raw = json.loads(self.pending_google_file.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                now = time.time()
                return {k: v for k, v in raw.items() if float(v.get("expires_at", 0)) > now}
        except (OSError, json.JSONDecodeError):
            pass
        return {}

    def _write_pending_google_unlocked(self, data: dict[str, Any]) -> None:
        now = time.time()
        cleaned = {k: v for k, v in data.items() if float(v.get("expires_at", 0)) > now}
        tmp = self.pending_google_file.with_suffix(".tmp")
        tmp.write_text(json.dumps(cleaned, indent=2, ensure_ascii=False), encoding="utf-8")
        if os.name != "nt":
            os.chmod(tmp, 0o600)
        tmp.replace(self.pending_google_file)

    def start_remote_auth(
        self,
        alias: str,
        login_hint: str | None = None,
        redirect_uri: str | None = None,
    ) -> dict[str, Any]:
        clean = self.validate_alias(alias)
        if not self.client_secret_path.exists():
            raise FileNotFoundError(
                f"Missing OAuth client file at {self.client_secret_path}. Upload client_secret.json to config_dir first."
            )

        secret_payload = json.loads(self.client_secret_path.read_text(encoding="utf-8"))
        is_web = "web" in secret_payload
        client_cfg = secret_payload.get("web") or secret_payload.get("installed") or {}
        configured_uris = client_cfg.get("redirect_uris") or []

        chosen_redirect = redirect_uri
        if not chosen_redirect:
            if is_web and configured_uris:
                chosen_redirect = configured_uris[0]
            else:
                chosen_redirect = "http://localhost:53682/"

        flow = Flow.from_client_secrets_file(
            str(self.client_secret_path),
            scopes=SCOPES,
            redirect_uri=chosen_redirect,
        )
        state = f"{clean}_{secrets.token_urlsafe(18)}"
        auth_kwargs: dict[str, Any] = {
            "access_type": "offline",
            "prompt": "consent",
            "state": state,
        }
        if login_hint:
            auth_kwargs["login_hint"] = login_hint

        authorization_url, _ = flow.authorization_url(**auth_kwargs)
        code_verifier = getattr(flow, "code_verifier", None)

        with FileLock(str(self.lock_path), timeout=15):
            pending = self._read_pending_google_unlocked()
            pending[state] = {
                "alias": clean,
                "state": state,
                "redirect_uri": chosen_redirect,
                "code_verifier": code_verifier,
                "expires_at": time.time() + PENDING_GOOGLE_AUTH_TTL,
            }
            self._write_pending_google_unlocked(pending)

        is_localhost_redirect = chosen_redirect.startswith("http://localhost") or chosen_redirect.startswith(
            "http://127.0.0.1"
        )
        instructions = (
            "1. Open authorization_url in your browser and approve access.\n"
            "2. After approving, your browser will redirect to localhost (it may show 'This site can't be reached', which is expected).\n"
            "3. Copy the FULL URL from your browser's address bar (containing ?state=...&code=...) and pass it to gdrive_complete_account_auth(alias=..., callback_url_or_code=...)."
            if is_localhost_redirect
            else "Open authorization_url in your browser and approve access; the callback endpoint will save the token automatically."
        )

        return {
            "mode": "remote_oauth",
            "alias": clean,
            "state": state,
            "redirect_uri": chosen_redirect,
            "authorization_url": authorization_url,
            "expires_in_seconds": PENDING_GOOGLE_AUTH_TTL,
            "instructions": instructions,
        }

    def complete_remote_auth(
        self,
        alias_or_state: str,
        callback_url_or_code: str,
    ) -> dict[str, Any]:
        if not self.client_secret_path.exists():
            raise FileNotFoundError(f"Missing OAuth client file at {self.client_secret_path}.")

        raw_input = (callback_url_or_code or "").strip()
        if not raw_input:
            raise ValueError("Provide either the full redirect URL (http://localhost.../?code=...) or the authorization code.")

        extracted_code = raw_input
        extracted_state: str | None = None
        if "code=" in raw_input or raw_input.startswith(("http://", "https://")):
            parsed = urlparse(raw_input)
            qs = parse_qs(parsed.query)
            if "error" in qs:
                raise PermissionError(f"Google OAuth returned error: {qs['error'][0]}")
            if "code" not in qs or not qs["code"]:
                raise ValueError("No 'code' parameter found in the provided callback URL.")
            extracted_code = qs["code"][0]
            if "state" in qs and qs["state"]:
                extracted_state = qs["state"][0]

        lookup = (extracted_state or alias_or_state or "").strip()
        with FileLock(str(self.lock_path), timeout=15):
            pending = self._read_pending_google_unlocked()
            entry = pending.pop(lookup, None)
            if not entry:
                clean_target = self.validate_alias(alias_or_state)
                matched_key = None
                for k, v in pending.items():
                    if v.get("alias") == clean_target:
                        matched_key = k
                        entry = v
                if matched_key:
                    pending.pop(matched_key, None)
            self._write_pending_google_unlocked(pending)

        if not entry:
            raise ValueError(
                f"No active pending Google OAuth flow found for '{alias_or_state}'. Run gdrive_add_account first."
            )

        flow = Flow.from_client_secrets_file(
            str(self.client_secret_path),
            scopes=SCOPES,
            state=entry["state"],
            redirect_uri=entry["redirect_uri"],
        )
        if entry.get("code_verifier"):
            flow.code_verifier = entry["code_verifier"]

        flow.fetch_token(code=extracted_code)
        return self._finalize_credentials(entry["alias"], flow.credentials)

    def authenticate_interactive(
        self,
        alias: str,
        client_secret_path: str | None = None,
        login_hint: str | None = None,
        open_browser: bool = True,
        timeout_seconds: int = 180,
    ) -> dict[str, Any]:
        clean = self.validate_alias(alias)
        if client_secret_path:
            self.install_client_secret(client_secret_path)
        if not self.client_secret_path.exists():
            raise FileNotFoundError(
                f"Missing OAuth client file at {self.client_secret_path}. "
                "Place your Desktop OAuth client_secret.json there or pass client_secret_path."
            )

        flow = InstalledAppFlow.from_client_secrets_file(str(self.client_secret_path), SCOPES)
        extra_kwargs: dict[str, Any] = {"prompt": "consent", "access_type": "offline"}
        if login_hint:
            extra_kwargs["login_hint"] = login_hint

        # Redirect any stray stdout from google_auth_oauthlib to stderr so MCP stdio JSON-RPC stays intact.
        with contextlib.redirect_stdout(sys.stderr):
            creds = flow.run_local_server(
                host="127.0.0.1",
                port=0,
                open_browser=open_browser,
                authorization_prompt_message="Authorize Google Drive in your browser: {url}",
                success_message="Google Drive account connected! You may close this browser tab and return to your AI agent.",
                timeout_seconds=timeout_seconds,
                **extra_kwargs,
            )

        return self._finalize_credentials(clean, creds)
