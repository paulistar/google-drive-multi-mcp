from __future__ import annotations

import html
import hmac
import json
import os
import secrets
import time
from pathlib import Path
from typing import Any

from filelock import FileLock
from mcp.server.auth.provider import (
    AccessToken,
    AuthorizationCode,
    AuthorizationParams,
    AuthorizeError,
    RefreshToken,
    TokenError,
    construct_redirect_uri,
)
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken

ACCESS_TOKEN_TTL_SECONDS = 30 * 24 * 3600  # 30 days
REFRESH_TOKEN_TTL_SECONDS = 180 * 24 * 3600  # 180 days
AUTH_CODE_TTL_SECONDS = 300  # 5 minutes
PENDING_REQ_TTL_SECONDS = 600  # 10 minutes


class DualAuthMcpProvider:
    """Supports both static Bearer tokens (CLIs) and OAuth 2.1 PKCE + DCR (Claude.ai Web/Mobile)."""

    def __init__(
        self,
        config_dir: Path,
        public_url: str,
        static_bearer_token: str,
        admin_password: str,
        valid_scopes: list[str] | None = None,
    ) -> None:
        self.config_dir = Path(config_dir).resolve()
        self.config_dir.mkdir(parents=True, exist_ok=True)
        self.public_url = public_url.rstrip("/")
        self.static_bearer_token = static_bearer_token.strip()
        self.admin_password = admin_password.strip()
        self.valid_scopes = valid_scopes or ["gdrive"]
        self.store_path = self.config_dir / "mcp_oauth.json"
        self.lock_path = self.config_dir / "mcp_oauth.lock"

    def _lock(self) -> FileLock:
        return FileLock(str(self.lock_path), timeout=15)

    def _read_unlocked(self) -> dict[str, Any]:
        default: dict[str, Any] = {
            "clients": {},
            "pending_auth": {},
            "auth_codes": {},
            "access_tokens": {},
            "refresh_tokens": {},
        }
        if not self.store_path.exists():
            return default
        try:
            raw = json.loads(self.store_path.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                for key in default:
                    if not isinstance(raw.get(key), dict):
                        raw[key] = {}
                return raw
        except (OSError, json.JSONDecodeError):
            pass
        return default

    def _write_unlocked(self, data: dict[str, Any]) -> None:
        self._prune_unlocked(data)
        tmp = self.store_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
        if os.name != "nt":
            os.chmod(tmp, 0o600)
        tmp.replace(self.store_path)

    @staticmethod
    def _prune_unlocked(data: dict[str, Any]) -> None:
        now = time.time()
        data["pending_auth"] = {
            k: v for k, v in data["pending_auth"].items() if float(v.get("expires_at", 0)) > now
        }
        data["auth_codes"] = {
            k: v for k, v in data["auth_codes"].items() if float(v.get("expires_at", 0)) > now
        }
        data["access_tokens"] = {
            k: v
            for k, v in data["access_tokens"].items()
            if v.get("access", {}).get("expires_at") is None or float(v["access"]["expires_at"]) > now
        }
        data["refresh_tokens"] = {
            k: v
            for k, v in data["refresh_tokens"].items()
            if v.get("refresh", {}).get("expires_at") is None or float(v["refresh"]["expires_at"]) > now
        }

    def check_admin_secret(self, candidate: str) -> bool:
        cleaned = (candidate or "").strip()
        if not cleaned:
            return False
        if self.admin_password and hmac.compare_digest(cleaned, self.admin_password):
            return True
        if self.static_bearer_token and hmac.compare_digest(cleaned, self.static_bearer_token):
            return True
        return False

    async def get_client(self, client_id: str) -> OAuthClientInformationFull | None:
        with self._lock():
            data = self._read_unlocked()
            raw = data["clients"].get(client_id)
            if not raw:
                return None
            return OAuthClientInformationFull.model_validate(raw)

    async def register_client(self, client_info: OAuthClientInformationFull) -> None:
        if not client_info.client_id:
            client_info.client_id = f"mcp_{secrets.token_hex(12)}"
        with self._lock():
            data = self._read_unlocked()
            data["clients"][client_info.client_id] = client_info.model_dump(mode="json")
            self._write_unlocked(data)

    async def authorize(self, client: OAuthClientInformationFull, params: AuthorizationParams) -> str:
        if not client.client_id:
            raise AuthorizeError(error="invalid_request", error_description="Missing client_id")
        req_id = secrets.token_urlsafe(24)
        now = time.time()
        scopes = list(params.scopes) if params.scopes else list(self.valid_scopes)
        with self._lock():
            data = self._read_unlocked()
            data["pending_auth"][req_id] = {
                "client_id": client.client_id,
                "client_name": client.client_name or client.client_id,
                "scopes": scopes,
                "params": params.model_dump(mode="json"),
                "created_at": now,
                "expires_at": now + PENDING_REQ_TTL_SECONDS,
            }
            self._write_unlocked(data)
        return f"{self.public_url}/oauth/login?req_id={req_id}"

    def get_pending_request(self, req_id: str) -> dict[str, Any] | None:
        if not req_id:
            return None
        with self._lock():
            data = self._read_unlocked()
            entry = data["pending_auth"].get(req_id)
            if not entry or float(entry.get("expires_at", 0)) <= time.time():
                return None
            return dict(entry)

    def approve_pending_request(self, req_id: str, password: str) -> str:
        if not self.check_admin_secret(password):
            raise PermissionError("Senha de administrador ou token invalido.")
        with self._lock():
            data = self._read_unlocked()
            entry = data["pending_auth"].pop(req_id, None)
            if not entry or float(entry.get("expires_at", 0)) <= time.time():
                self._write_unlocked(data)
                raise ValueError("Solicitacao de autorizacao expirada ou inexistente. Inicie a conexao novamente.")

            params = AuthorizationParams.model_validate(entry["params"])
            code = secrets.token_urlsafe(32)
            scopes = entry.get("scopes") or list(self.valid_scopes)
            auth_code = AuthorizationCode(
                code=code,
                scopes=scopes,
                expires_at=time.time() + AUTH_CODE_TTL_SECONDS,
                client_id=entry["client_id"],
                code_challenge=params.code_challenge,
                redirect_uri=params.redirect_uri,
                redirect_uri_provided_explicitly=params.redirect_uri_provided_explicitly,
                resource=str(params.resource) if params.resource else None,
                subject="owner",
            )
            data["auth_codes"][code] = auth_code.model_dump(mode="json")
            self._write_unlocked(data)

        return construct_redirect_uri(str(params.redirect_uri), code=code, state=params.state)

    async def load_authorization_code(
        self, client: OAuthClientInformationFull, authorization_code: str
    ) -> AuthorizationCode | None:
        with self._lock():
            data = self._read_unlocked()
            raw = data["auth_codes"].get(authorization_code)
            if not raw:
                return None
            parsed = AuthorizationCode.model_validate(raw)
            if parsed.client_id != client.client_id or parsed.expires_at <= time.time():
                return None
            return parsed

    def _mint_token_pair_unlocked(
        self,
        data: dict[str, Any],
        client_id: str,
        scopes: list[str],
        resource: str | None,
        subject: str | None,
    ) -> OAuthToken:
        now_int = int(time.time())
        access_str = f"gdm_at_{secrets.token_urlsafe(32)}"
        refresh_str = f"gdm_rt_{secrets.token_urlsafe(32)}"
        resolved_scopes = scopes or list(self.valid_scopes)

        access_obj = AccessToken(
            token=access_str,
            client_id=client_id,
            scopes=resolved_scopes,
            expires_at=now_int + ACCESS_TOKEN_TTL_SECONDS,
            resource=resource,
            subject=subject or "owner",
        )
        refresh_obj = RefreshToken(
            token=refresh_str,
            client_id=client_id,
            scopes=resolved_scopes,
            expires_at=now_int + REFRESH_TOKEN_TTL_SECONDS,
            resource=resource,
            subject=subject or "owner",
        )

        data["access_tokens"][access_str] = {
            "access": access_obj.model_dump(mode="json"),
            "refresh_token": refresh_str,
        }
        data["refresh_tokens"][refresh_str] = {
            "refresh": refresh_obj.model_dump(mode="json"),
            "access_token": access_str,
        }

        return OAuthToken(
            access_token=access_str,
            token_type="Bearer",
            expires_in=ACCESS_TOKEN_TTL_SECONDS,
            scope=" ".join(resolved_scopes),
            refresh_token=refresh_str,
        )

    async def exchange_authorization_code(
        self, client: OAuthClientInformationFull, authorization_code: AuthorizationCode
    ) -> OAuthToken:
        with self._lock():
            data = self._read_unlocked()
            stored = data["auth_codes"].pop(authorization_code.code, None)
            if not stored:
                self._write_unlocked(data)
                raise TokenError(error="invalid_grant", error_description="Authorization code already used or invalid")
            token = self._mint_token_pair_unlocked(
                data=data,
                client_id=client.client_id or authorization_code.client_id,
                scopes=authorization_code.scopes,
                resource=authorization_code.resource,
                subject=authorization_code.subject,
            )
            self._write_unlocked(data)
            return token

    async def load_refresh_token(
        self, client: OAuthClientInformationFull, refresh_token: str
    ) -> RefreshToken | None:
        with self._lock():
            data = self._read_unlocked()
            entry = data["refresh_tokens"].get(refresh_token)
            if not entry:
                return None
            parsed = RefreshToken.model_validate(entry["refresh"])
            if parsed.client_id != client.client_id:
                return None
            if parsed.expires_at is not None and parsed.expires_at <= int(time.time()):
                return None
            return parsed

    async def exchange_refresh_token(
        self,
        client: OAuthClientInformationFull,
        refresh_token: RefreshToken,
        scopes: list[str],
    ) -> OAuthToken:
        with self._lock():
            data = self._read_unlocked()
            old_entry = data["refresh_tokens"].pop(refresh_token.token, None)
            if not old_entry:
                self._write_unlocked(data)
                raise TokenError(error="invalid_grant", error_description="Refresh token invalid or revoked")
            linked_at = old_entry.get("access_token")
            if linked_at:
                data["access_tokens"].pop(linked_at, None)

            effective_scopes = scopes or refresh_token.scopes or list(self.valid_scopes)
            token = self._mint_token_pair_unlocked(
                data=data,
                client_id=client.client_id or refresh_token.client_id,
                scopes=effective_scopes,
                resource=refresh_token.resource,
                subject=refresh_token.subject,
            )
            self._write_unlocked(data)
            return token

    async def load_access_token(self, token: str) -> AccessToken | None:
        cleaned = (token or "").strip()
        if not cleaned:
            return None

        if self.static_bearer_token and hmac.compare_digest(cleaned, self.static_bearer_token):
            return AccessToken(
                token=cleaned,
                client_id="static-bearer",
                scopes=list(self.valid_scopes),
                subject="owner",
            )

        with self._lock():
            data = self._read_unlocked()
            entry = data["access_tokens"].get(cleaned)
            if not entry:
                return None
            parsed = AccessToken.model_validate(entry["access"])
            if parsed.expires_at is not None and parsed.expires_at <= int(time.time()):
                return None
            return parsed

    async def revoke_token(self, token: AccessToken | RefreshToken) -> None:
        with self._lock():
            data = self._read_unlocked()
            if isinstance(token, AccessToken):
                entry = data["access_tokens"].pop(token.token, None)
                if entry and entry.get("refresh_token"):
                    data["refresh_tokens"].pop(entry["refresh_token"], None)
            else:
                entry = data["refresh_tokens"].pop(token.token, None)
                if entry and entry.get("access_token"):
                    data["access_tokens"].pop(entry["access_token"], None)
            self._write_unlocked(data)


def render_oauth_login_html(
    req_id: str,
    client_name: str,
    scopes: list[str],
    error_message: str | None = None,
) -> str:
    safe_req = html.escape(req_id, quote=True)
    safe_client = html.escape(client_name or "MCP Client")
    safe_scopes = html.escape(", ".join(scopes) if scopes else "gdrive")
    err_block = ""
    if error_message:
        err_block = f'<div class="err">{html.escape(error_message)}</div>'

    return f"""<!DOCTYPE html>
<html lang="pt-BR">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Autorizar gdrive-multi MCP</title>
  <style>
    body {{ font-family: system-ui, -apple-system, sans-serif; background: #0b0f17; color: #e5e7eb; display: flex; min-height: 100vh; align-items: center; justify-content: center; margin: 0; padding: 16px; }}
    .card {{ background: #151c2c; border: 1px solid #26324d; border-radius: 12px; max-width: 400px; width: 100%; padding: 28px; box-shadow: 0 20px 40px rgba(0,0,0,.45); }}
    h1 {{ font-size: 1.2rem; margin: 0 0 8px; color: #f9fafb; }}
    p {{ font-size: 0.9rem; color: #9ca3af; line-height: 1.45; margin: 0 0 18px; }}
    .meta {{ background: #0f1522; border: 1px solid #1f2a40; border-radius: 8px; padding: 10px 12px; font-size: 0.82rem; margin-bottom: 18px; color: #cbd5e1; }}
    label {{ display: block; font-size: 0.82rem; font-weight: 600; margin-bottom: 6px; color: #d1d5db; }}
    input[type="password"] {{ width: 100%; box-sizing: border-box; background: #0b0f17; border: 1px solid #334155; color: #f8fafc; border-radius: 8px; padding: 10px 12px; font-size: 0.95rem; margin-bottom: 16px; }}
    button {{ width: 100%; background: #2563eb; color: #fff; border: 0; border-radius: 8px; padding: 11px; font-size: 0.95rem; font-weight: 600; cursor: pointer; }}
    button:hover {{ background: #1d4ed8; }}
    .err {{ background: #451a1a; border: 1px solid #991b1b; color: #fecaca; border-radius: 8px; padding: 10px 12px; font-size: 0.85rem; margin-bottom: 16px; }}
  </style>
</head>
<body>
  <div class="card">
    <h1>Autorizar acesso ao Google Drive Multi-MCP</h1>
    <p>Confirme sua senha de administrador (ou o Bearer token do MCP) para conectar este cliente.</p>
    <div class="meta">
      <div><strong>Cliente:</strong> {safe_client}</div>
      <div><strong>Escopos:</strong> {safe_scopes}</div>
    </div>
    {err_block}
    <form method="POST" action="/oauth/login">
      <input type="hidden" name="req_id" value="{safe_req}">
      <label for="password">Senha de administrador</label>
      <input id="password" name="password" type="password" required autofocus autocomplete="current-password">
      <button type="submit">Autorizar conexao</button>
    </form>
  </div>
</body>
</html>"""
