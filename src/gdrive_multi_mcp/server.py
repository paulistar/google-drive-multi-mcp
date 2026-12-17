from __future__ import annotations

import html
import os
from typing import Any

from mcp.server.auth.settings import AuthSettings, ClientRegistrationOptions, RevocationOptions
from mcp.server.fastmcp import FastMCP
from mcp.server.transport_security import TransportSecuritySettings
from starlette.requests import Request
from starlette.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse, Response

from .auth import AccountManager
from .drive_client import MultiDriveService
from .oauth_provider import DualAuthMcpProvider, render_oauth_login_html

INSTRUCTIONS = (
    "Multi-account Google Drive MCP server. "
    "Search across all connected Gmail/Workspace accounts at once with account='all', "
    "audit messy folders with gdrive_audit_mess, find duplicates via MD5 checksum, "
    "organize folders in bulk using gdrive_batch_organize (always preview with dry_run=True first), "
    "and safely delete files via gdrive_trash_files (moves to Trash)."
)


def build_application(
    config_dir: str | None = None,
    transport: str | None = None,
    host: str | None = None,
    port: int | None = None,
    public_url: str | None = None,
    mcp_token: str | None = None,
    admin_password: str | None = None,
    signing_secret: str | None = None,
) -> tuple[FastMCP, AccountManager, MultiDriveService, DualAuthMcpProvider | None]:
    resolved_transport = (transport or os.environ.get("GDRIVE_TRANSPORT", "stdio")).strip().lower()
    is_http = resolved_transport == "streamable-http"

    resolved_host = host or os.environ.get("HOST", "0.0.0.0" if is_http else "127.0.0.1")
    resolved_port = int(port or os.environ.get("PORT", "8000"))
    resolved_public_url = (
        public_url or os.environ.get("GDRIVE_PUBLIC_URL") or f"http://{resolved_host}:{resolved_port}"
    ).rstrip("/")

    resolved_token = (mcp_token if mcp_token is not None else os.environ.get("GDRIVE_MCP_TOKEN", "")).strip()
    if is_http and not resolved_token:
        raise RuntimeError("GDRIVE_MCP_TOKEN environment variable is required when GDRIVE_TRANSPORT=streamable-http.")

    resolved_admin = (
        (admin_password if admin_password is not None else os.environ.get("GDRIVE_ADMIN_PASSWORD", "")).strip()
        or resolved_token
    )
    resolved_signing = (
        (signing_secret if signing_secret is not None else os.environ.get("GDRIVE_SIGNING_SECRET", "")).strip()
        or resolved_token
    )

    remote_env = os.environ.get("GDRIVE_REMOTE_MODE", "").strip().lower()
    is_remote = is_http if not remote_env else remote_env in ("1", "true", "yes")

    account_manager = AccountManager(config_dir=config_dir)
    drive_service = MultiDriveService(
        account_manager=account_manager,
        remote_mode=is_remote,
        public_url=resolved_public_url,
        signing_secret=resolved_signing,
    )

    oauth_provider: DualAuthMcpProvider | None = None
    auth_settings: AuthSettings | None = None
    transport_security: TransportSecuritySettings | None = None

    if is_http:
        oauth_provider = DualAuthMcpProvider(
            config_dir=account_manager.config_dir,
            public_url=resolved_public_url,
            static_bearer_token=resolved_token,
            admin_password=resolved_admin,
            valid_scopes=["gdrive"],
        )
        auth_settings = AuthSettings(
            issuer_url=resolved_public_url,
            resource_server_url=f"{resolved_public_url}/mcp",
            client_registration_options=ClientRegistrationOptions(
                enabled=True,
                valid_scopes=["gdrive"],
                default_scopes=["gdrive"],
            ),
            revocation_options=RevocationOptions(enabled=True),
            required_scopes=["gdrive"],
            validate_token_resource=False,
        )
        transport_security = TransportSecuritySettings(enable_dns_rebinding_protection=False)

    server = FastMCP(
        "gdrive-multi",
        instructions=INSTRUCTIONS,
        host=resolved_host,
        port=resolved_port,
        streamable_http_path="/mcp",
        stateless_http=is_http,
        json_response=is_http,
        max_request_body_size=50 * 1024 * 1024,
        auth_server_provider=oauth_provider,
        auth=auth_settings,
        transport_security=transport_security,
    )

    _register_tools(server, account_manager, drive_service, is_remote, resolved_public_url)
    if is_http and oauth_provider is not None:
        _register_http_routes(server, account_manager, drive_service, oauth_provider, resolved_public_url)

    return server, account_manager, drive_service, oauth_provider


def _register_http_routes(
    server: FastMCP,
    account_manager: AccountManager,
    drive_service: MultiDriveService,
    oauth_provider: DualAuthMcpProvider,
    public_url: str,
) -> None:
    @server.custom_route("/", methods=["GET"])
    async def root_info(_request: Request) -> Response:
        return JSONResponse(
            {
                "ok": True,
                "service": "gdrive-multi-mcp",
                "version": "0.2.0",
                "mcp_endpoint": f"{public_url}/mcp",
                "oauth_discovery": f"{public_url}/.well-known/oauth-authorization-server",
            }
        )

    @server.custom_route("/health", methods=["GET"])
    async def health(_request: Request) -> Response:
        accounts = account_manager.list_accounts()
        return JSONResponse(
            {
                "ok": True,
                "service": "gdrive-multi-mcp",
                "transport": "streamable-http",
                "accounts_connected": len(accounts),
                "client_secret_configured": account_manager.client_secret_path.exists(),
            }
        )

    @server.custom_route("/.well-known/oauth-protected-resource", methods=["GET", "OPTIONS"])
    async def well_known_protected_resource(_request: Request) -> Response:
        return JSONResponse(
            {
                "resource": f"{public_url}/mcp",
                "authorization_servers": [f"{public_url}/"],
                "scopes_supported": ["gdrive"],
                "bearer_methods_supported": ["header"],
            },
            headers={"Access-Control-Allow-Origin": "*"},
        )

    @server.custom_route("/oauth/login", methods=["GET", "POST"])
    async def oauth_login(request: Request) -> Response:
        if request.method == "GET":
            req_id = (request.query_params.get("req_id") or "").strip()
            pending = oauth_provider.get_pending_request(req_id)
            if not pending:
                return HTMLResponse(
                    "<h3>Solicitacao OAuth expirada ou invalida. Volte ao cliente e tente novamente.</h3>",
                    status_code=400,
                )
            return HTMLResponse(
                render_oauth_login_html(
                    req_id=req_id,
                    client_name=str(pending.get("client_name", "MCP Client")),
                    scopes=list(pending.get("scopes") or ["gdrive"]),
                )
            )

        form = await request.form()
        req_id = str(form.get("req_id") or "").strip()
        password = str(form.get("password") or "")
        pending = oauth_provider.get_pending_request(req_id)
        if not pending:
            return HTMLResponse(
                "<h3>Solicitacao OAuth expirada ou invalida. Volte ao cliente e tente novamente.</h3>",
                status_code=400,
            )
        try:
            redirect_target = oauth_provider.approve_pending_request(req_id=req_id, password=password)
            return RedirectResponse(url=redirect_target, status_code=302)
        except PermissionError as exc:
            return HTMLResponse(
                render_oauth_login_html(
                    req_id=req_id,
                    client_name=str(pending.get("client_name", "MCP Client")),
                    scopes=list(pending.get("scopes") or ["gdrive"]),
                    error_message=str(exc),
                ),
                status_code=401,
            )
        except ValueError as exc:
            return HTMLResponse(f"<h3>{html.escape(str(exc))}</h3>", status_code=400)

    @server.custom_route("/oauth/google/callback", methods=["GET"])
    async def google_oauth_callback(request: Request) -> Response:
        state = (request.query_params.get("state") or "").strip()
        if not state:
            return HTMLResponse("<h3>Parametro state ausente no callback do Google.</h3>", status_code=400)
        try:
            rec = account_manager.complete_remote_auth(state, str(request.url))
            alias = html.escape(str(rec.get("alias", "")))
            email = html.escape(str(rec.get("email", "")))
            return HTMLResponse(
                f"<h2>Conta Google Drive conectada com sucesso!</h2><p>Alias: <b>{alias}</b> ({email})</p>"
            )
        except Exception as exc:
            return HTMLResponse(
                f"<h2>Falha ao concluir autenticacao Google</h2><p>{html.escape(str(exc))}</p>",
                status_code=400,
            )

    @server.custom_route("/dl/{token}/{account}/{filename}", methods=["GET"])
    async def signed_download(request: Request) -> Response:
        token = request.path_params.get("token", "")
        account = request.path_params.get("account", "")
        filename = request.path_params.get("filename", "")
        try:
            file_path = drive_service.resolve_signed_download(token=token, account=account, filename=filename)
            return FileResponse(path=file_path, filename=file_path.name)
        except PermissionError as exc:
            return JSONResponse({"error": str(exc)}, status_code=403)
        except FileNotFoundError as exc:
            return JSONResponse({"error": str(exc)}, status_code=404)
        except ValueError as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)


def _register_tools(
    mcp: FastMCP,
    account_manager: AccountManager,
    drive_service: MultiDriveService,
    is_remote: bool,
    public_url: str,
) -> None:
    @mcp.tool()
    def gdrive_list_accounts() -> dict[str, Any]:
        """List all connected Google Drive accounts, aliases, emails, and token status."""
        accounts = account_manager.list_accounts()
        return {
            "count": len(accounts),
            "client_secret_configured": account_manager.client_secret_path.exists(),
            "remote_mode": is_remote,
            "accounts": accounts,
        }

    @mcp.tool()
    def gdrive_add_account(
        alias: str,
        login_hint: str | None = None,
        client_secret_path: str | None = None,
        redirect_uri: str | None = None,
    ) -> dict[str, Any]:
        """Connect a Google Drive / Gmail account under a short alias (e.g. 'work', 'personal', 'team').
        In remote HTTP mode, returns an authorization_url to open in your browser; finish with gdrive_complete_account_auth if prompted."""
        if is_remote:
            return account_manager.start_remote_auth(
                alias=alias,
                login_hint=login_hint,
                redirect_uri=redirect_uri,
            )
        return account_manager.authenticate_interactive(
            alias=alias,
            client_secret_path=client_secret_path,
            login_hint=login_hint,
            open_browser=True,
        )

    @mcp.tool()
    def gdrive_complete_account_auth(
        alias: str,
        callback_url_or_code: str,
    ) -> dict[str, Any]:
        """Complete a pending remote Google Drive OAuth login started by gdrive_add_account by passing the full redirected URL (http://localhost.../?code=...) or code."""
        return account_manager.complete_remote_auth(
            alias_or_state=alias,
            callback_url_or_code=callback_url_or_code,
        )

    @mcp.tool()
    def gdrive_remove_account(account: str) -> dict[str, Any]:
        """Disconnect a Google Drive account alias or email from token storage."""
        return account_manager.remove_account(account)

    @mcp.tool()
    def gdrive_storage_report(account: str = "all", top_n_largest: int = 15) -> dict[str, Any]:
        """Get storage quota breakdown (Drive, Trash, total, free) and largest space-consuming files for one or all accounts."""
        return drive_service.storage_report(account=account, top_n_largest=top_n_largest)

    @mcp.tool()
    def gdrive_search(
        query: str | None = None,
        account: str = "all",
        file_type: str | None = None,
        folder_id: str | None = None,
        full_text: bool = True,
        trashed: bool = False,
        modified_after: str | None = None,
        limit: int = 30,
    ) -> dict[str, Any]:
        """Search files/folders across ALL connected Google Drives simultaneously (account='all') or a specific alias/email.
        file_type options: folder, pdf, image, video, audio, doc, sheet, slides, archive."""
        return drive_service.search_files(
            query=query,
            account=account,
            file_type=file_type,
            folder_id=folder_id,
            full_text=full_text,
            trashed=trashed,
            modified_after=modified_after,
            limit=limit,
        )

    @mcp.tool()
    def gdrive_list_folder(
        account: str,
        folder_id_or_path: str = "root",
        limit: int = 100,
    ) -> dict[str, Any]:
        """List subfolders and files inside a folder (accepts 'root', a Drive folder ID, or a readable path like 'Financeiro/2026')."""
        return drive_service.list_folder(account=account, folder_id_or_path=folder_id_or_path, limit=limit)

    @mcp.tool()
    def gdrive_get_tree(
        account: str,
        folder_id_or_path: str = "root",
        max_depth: int = 3,
    ) -> dict[str, Any]:
        """Map the folder hierarchy tree up to max_depth to understand Drive structure before organizing."""
        return drive_service.get_tree(account=account, folder_id_or_path=folder_id_or_path, max_depth=max_depth)

    @mcp.tool()
    def gdrive_read_file(account: str, file_id: str, max_chars: int = 25000) -> dict[str, Any]:
        """Read text content of Google Docs (as Markdown), Sheets (as CSV), Slides, PDFs, DOCX, TXT, MD, or JSON directly in chat."""
        return drive_service.read_file(account=account, file_id=file_id, max_chars=max_chars)

    @mcp.tool()
    def gdrive_audit_mess(account: str, folder_id_or_path: str = "root") -> dict[str, Any]:
        """Diagnose a messy Drive folder/root: counts loose files by category, detects 'Copy of' / '(1)' clutter, finds empty folders, and suggests clean folder categories."""
        return drive_service.audit_mess(account=account, folder_id_or_path=folder_id_or_path)

    @mcp.tool()
    def gdrive_find_duplicates(
        account: str = "all",
        min_size_bytes: int = 1024,
        max_files_per_account: int = 800,
    ) -> dict[str, Any]:
        """Find exact duplicate files within an account or across multiple accounts using native Drive MD5 checksums without downloading files."""
        return drive_service.find_duplicates(
            account=account,
            min_size_bytes=min_size_bytes,
            max_files_per_account=max_files_per_account,
        )

    @mcp.tool()
    def gdrive_create_folder(account: str, folder_path: str, parent_id: str = "root") -> dict[str, Any]:
        """Create a folder or nested folder path (e.g. 'Clientes/2026/Contratos') idempotently without duplicating existing folders."""
        fid = drive_service.ensure_folder_path(account=account, folder_path=folder_path, parent_id=parent_id)
        return {"account": account_manager.resolve_alias(account), "folder_path": folder_path, "folder_id": fid}

    @mcp.tool()
    def gdrive_move_or_rename(
        account: str,
        file_id: str,
        target_folder_id_or_path: str | None = None,
        new_name: str | None = None,
    ) -> dict[str, Any]:
        """Move a single file/folder to another folder ID or path (creating missing folders automatically) and/or rename it."""
        return drive_service.move_or_rename(
            account=account,
            file_id=file_id,
            target_folder_id_or_path=target_folder_id_or_path,
            new_name=new_name,
        )

    @mcp.tool()
    def gdrive_batch_organize(
        account: str,
        moves: list[dict[str, Any]],
        dry_run: bool = True,
    ) -> dict[str, Any]:
        """Move and/or rename dozens of files in bulk. Each item in moves is {'file_id': '...', 'target_folder_path': '...', 'new_name': optional}.
        Defaults to dry_run=True to preview changes safely before executing with dry_run=False."""
        return drive_service.batch_organize(account=account, moves=moves, dry_run=dry_run)

    @mcp.tool()
    def gdrive_trash_files(account: str, file_ids: list[str]) -> dict[str, Any]:
        """Safely delete one or more files/folders by moving them to Google Drive Trash (recoverable for 30 days)."""
        return drive_service.trash_files(account=account, file_ids=file_ids)

    @mcp.tool()
    def gdrive_restore_files(account: str, file_ids: list[str]) -> dict[str, Any]:
        """Restore one or more files/folders from Google Drive Trash."""
        return drive_service.restore_files(account=account, file_ids=file_ids)

    @mcp.tool()
    def gdrive_list_trash(account: str, limit: int = 50) -> dict[str, Any]:
        """List trashed items and space occupied in Trash for an account."""
        return drive_service.list_trash(account=account, limit=limit)

    @mcp.tool()
    def gdrive_delete_permanently(
        account: str,
        file_ids: list[str],
        confirm_permanent_delete: bool = False,
    ) -> dict[str, Any]:
        """IRREVERSIBLE: Permanently delete files/folders bypassing Trash. Requires confirm_permanent_delete=True and explicit user instruction."""
        return drive_service.delete_permanently(
            account=account,
            file_ids=file_ids,
            confirm_permanent_delete=confirm_permanent_delete,
        )

    @mcp.tool()
    def gdrive_upload_file(
        account: str,
        local_path: str | None = None,
        target_folder_id_or_path: str = "root",
        new_name: str | None = None,
        convert_to_google_format: bool = False,
        content_text: str | None = None,
        content_base64: str | None = None,
        source_url: str | None = None,
        mime_type: str | None = None,
    ) -> dict[str, Any]:
        """Upload a file to Google Drive using ONE source: content_text (Markdown/CSV/JSON/text), content_base64 (binary), source_url (public HTTP/HTTPS URL), or local_path.
        Set convert_to_google_format=True to convert Markdown/DOCX/CSV/XLSX/PPTX into native Google Docs/Sheets/Slides."""
        return drive_service.upload_file(
            account=account,
            local_path=local_path,
            target_folder_id_or_path=target_folder_id_or_path,
            new_name=new_name,
            convert_to_google_format=convert_to_google_format,
            content_text=content_text,
            content_base64=content_base64,
            source_url=source_url,
            mime_type=mime_type,
        )

    @mcp.tool()
    def gdrive_download_file(
        account: str,
        file_id: str,
        destination_dir: str | None = None,
        export_format: str | None = None,
    ) -> dict[str, Any]:
        """Download a binary file from Drive or export native Google Docs/Sheets/Slides to pdf, docx, xlsx, csv, pptx, md, or txt.
        In remote HTTP mode, also returns a temporary signed download_url valid for 15 minutes."""
        return drive_service.download_file(
            account=account,
            file_id=file_id,
            destination_dir=destination_dir,
            export_format=export_format,
        )

    @mcp.tool()
    def gdrive_copy_across_accounts(
        source_account: str,
        file_id: str,
        target_account: str,
        target_folder_path: str = "root",
        new_name: str | None = None,
    ) -> dict[str, Any]:
        """Copy a file within the same Drive or transfer it directly from one connected Gmail Drive to another."""
        return drive_service.copy_across_accounts(
            source_account=source_account,
            file_id=file_id,
            target_account=target_account,
            target_folder_path=target_folder_path,
            new_name=new_name,
        )

    @mcp.tool()
    def gdrive_share_manage(
        account: str,
        file_id: str,
        action: str = "list",
        role: str = "reader",
        email: str | None = None,
        anyone_with_link: bool = False,
        permission_id: str | None = None,
    ) -> dict[str, Any]:
        """Manage sharing permissions on a file or folder. action: 'list', 'share', or 'revoke'. role: 'reader', 'commenter', or 'writer'."""
        return drive_service.share_manage(
            account=account,
            file_id=file_id,
            action=action,
            role=role,
            email=email,
            anyone_with_link=anyone_with_link,
            permission_id=permission_id,
        )


def main() -> None:
    transport = os.environ.get("GDRIVE_TRANSPORT", "stdio").strip().lower()
    server, _, _, _ = build_application(transport=transport)
    if transport == "streamable-http":
        server.run(transport="streamable-http")
    else:
        server.run(transport="stdio")


if __name__ == "__main__":
    main()
