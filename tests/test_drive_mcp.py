from __future__ import annotations

import io
from pathlib import Path
from typing import Any

import pytest


class FakeDriveRequest:
    def __init__(self, fn):
        self._fn = fn

    def execute(self) -> Any:
        return self._fn()


class FakeMediaRequest:
    def __init__(self, payload: bytes):
        self.payload = payload


class FakeFilesResource:
    def __init__(self, store: list[dict[str, Any]], calls: list[tuple[str, dict[str, Any]]]):
        self.store = store
        self.calls = calls
        self._counter = 100

    def list(self, **kwargs):
        def _run():
            self.calls.append(("list", kwargs))
            q = kwargs.get("q", "")
            order_by = kwargs.get("orderBy")
            if "fullText contains" in q and order_by:
                raise ValueError("400 Bad Request: Sorting is not supported for queries with fullText terms")
            if order_by and "quotaBytesUsed" in order_by and kwargs.get("includeItemsFromAllDrives", False):
                raise ValueError("400 Bad Request: quotaBytesUsed ordering invalid with includeItemsFromAllDrives=True")

            items = list(self.store)
            if "trashed = false" in q:
                items = [f for f in items if not f.get("trashed", False)]
            elif "trashed = true" in q:
                items = [f for f in items if f.get("trashed", False)]

            for item in list(items):
                parents = item.get("parents", [])
                if " in parents" in q:
                    for part in q.split("and"):
                        part = part.strip()
                        if part.endswith("in parents") and "'" in part:
                            pid = part.split("'")[1]
                            if pid not in parents and item in items:
                                items.remove(item)
                if "mimeType = 'application/vnd.google-apps.folder'" in q:
                    if item.get("mimeType") != "application/vnd.google-apps.folder" and item in items:
                        items.remove(item)
                if "mimeType != 'application/vnd.google-apps.folder'" in q:
                    if item.get("mimeType") == "application/vnd.google-apps.folder" and item in items:
                        items.remove(item)
                if "name = '" in q:
                    target_name = q.split("name = '")[1].split("'")[0].replace("\\'", "'")
                    if item.get("name") != target_name and item in items:
                        items.remove(item)
                if "contains '" in q:
                    import re as _re

                    m = _re.search(r"contains '((?:\\'|[^'])*)'", q)
                    term = (m.group(1).replace("\\'", "'") if m else "").lower()
                    haystack = (item.get("name", "") + " " + item.get("fullText", "")).lower()
                    if term not in haystack and item in items:
                        items.remove(item)
            return {"files": items, "nextPageToken": None}

        return FakeDriveRequest(_run)

    def get(self, **kwargs):
        def _run():
            self.calls.append(("get", kwargs))
            fid = kwargs["fileId"]
            for item in self.store:
                if item["id"] == fid:
                    return dict(item)
            raise KeyError(f"File not found: {fid}")

        return FakeDriveRequest(_run)

    def get_media(self, **kwargs):
        self.calls.append(("get_media", kwargs))
        fid = kwargs["fileId"]
        for item in self.store:
            if item["id"] == fid:
                return FakeMediaRequest(item.get("_bytes", b"binary-payload"))
        raise KeyError(f"File not found: {fid}")

    def export_media(self, **kwargs):
        self.calls.append(("export_media", kwargs))
        fid = kwargs["fileId"]
        for item in self.store:
            if item["id"] == fid:
                return FakeMediaRequest(item.get("_export_bytes", b"exported-doc-bytes"))
        raise KeyError(f"File not found: {fid}")

    def create(self, **kwargs):
        def _run():
            self.calls.append(("create", kwargs))
            media_body = kwargs.get("media_body")
            uploaded_bytes = b""
            if media_body is not None and hasattr(media_body, "stream"):
                stream = media_body.stream()
                pos = stream.tell()
                stream.seek(0)
                uploaded_bytes = stream.read()
                stream.seek(pos)
            self._counter += 1
            body = dict(kwargs.get("body", {}))
            new_item = {
                "id": f"new_{self._counter}",
                "name": body.get("name", "Untitled"),
                "mimeType": body.get("mimeType", "application/octet-stream"),
                "parents": body.get("parents", ["root"]),
                "size": str(len(uploaded_bytes)),
                "trashed": False,
                "webViewLink": f"https://drive.google.com/open?id=new_{self._counter}",
                "_bytes": uploaded_bytes,
            }
            self.store.append(new_item)
            return new_item

        return FakeDriveRequest(_run)

    def update(self, **kwargs):
        def _run():
            self.calls.append(("update", kwargs))
            fid = kwargs["fileId"]
            body = kwargs.get("body", {})
            for item in self.store:
                if item["id"] == fid:
                    if "name" in body:
                        item["name"] = body["name"]
                    if "trashed" in body:
                        item["trashed"] = body["trashed"]
                    remove_parents = kwargs.get("removeParents")
                    if remove_parents:
                        for rp in remove_parents.split(","):
                            if rp in item.get("parents", []):
                                item["parents"].remove(rp)
                    add_parents = kwargs.get("addParents")
                    if add_parents:
                        item.setdefault("parents", [])
                        for ap in add_parents.split(","):
                            if ap not in item["parents"]:
                                item["parents"].append(ap)
                    return dict(item)
            raise KeyError(f"File not found: {fid}")

        return FakeDriveRequest(_run)

    def delete(self, **kwargs):
        def _run():
            self.calls.append(("delete", kwargs))
            fid = kwargs["fileId"]
            self.store[:] = [i for i in self.store if i["id"] != fid]
            return {}

        return FakeDriveRequest(_run)


class FakeAboutResource:
    def __init__(self, email: str):
        self.email = email

    def get(self, **kwargs):
        return FakeDriveRequest(
            lambda: {
                "user": {"emailAddress": self.email, "displayName": self.email.split("@")[0]},
                "storageQuota": {
                    "limit": str(15 * 1024**3),
                    "usage": str(5 * 1024**3),
                    "usageInDrive": str(4 * 1024**3),
                    "usageInDriveTrash": str(512 * 1024**2),
                },
            }
        )


class FakeDriveAPI:
    def __init__(self, email: str, initial_files: list[dict[str, Any]]):
        self.email = email
        self.store = initial_files
        self.calls: list[tuple[str, dict[str, Any]]] = []
        self._files = FakeFilesResource(self.store, self.calls)
        self._about = FakeAboutResource(email)

    def files(self):
        return self._files

    def about(self):
        return self._about


def test_account_manager_registers_resolves_and_rejects_traversal(tmp_path: Path):
    from gdrive_multi_mcp.auth import AccountManager

    mgr = AccountManager(config_dir=tmp_path)
    with pytest.raises(ValueError, match="alias"):
        mgr.validate_alias("../escape")

    mgr.save_account_record(
        alias="work",
        email="work.user@example.com",
        token_data={"token": "abc", "refresh_token": "def", "scopes": ["https://www.googleapis.com/auth/drive"]},
    )
    mgr.save_account_record(
        alias="personal",
        email="personal.user@example.com",
        token_data={"token": "123", "refresh_token": "456", "scopes": ["https://www.googleapis.com/auth/drive"]},
    )

    assert mgr.resolve_alias("work") == "work"
    assert mgr.resolve_alias("personal.user@example.com") == "personal"
    accounts = mgr.list_accounts()
    assert len(accounts) == 2
    assert {a["alias"] for a in accounts} == {"work", "personal"}

    mgr.remove_account("personal.user@example.com")
    assert [a["alias"] for a in mgr.list_accounts()] == ["work"]


def test_cross_account_search_escapes_quotes_and_omits_orderby_on_fulltext(tmp_path: Path):
    from gdrive_multi_mcp.auth import AccountManager
    from gdrive_multi_mcp.drive_client import MultiDriveService

    mgr = AccountManager(config_dir=tmp_path)
    mgr.save_account_record("work", "work@example.com", {"refresh_token": "r1"})
    mgr.save_account_record("personal", "personal@example.com", {"refresh_token": "r2"})

    fake_apis = {
        "work": FakeDriveAPI(
            "work@example.com",
            [{"id": "f1", "name": "Contrato O'Reilly 2026.pdf", "mimeType": "application/pdf", "parents": ["root"], "size": "2048"}],
        ),
        "personal": FakeDriveAPI(
            "personal@example.com",
            [{"id": "f2", "name": "Nota O'Reilly.pdf", "mimeType": "application/pdf", "parents": ["root"], "size": "4096"}],
        ),
    }

    svc = MultiDriveService(mgr, client_factory=lambda alias: fake_apis[alias])
    results = svc.search_files(query="O'Reilly", account="all", file_type="pdf", full_text=True)

    assert results["errors"] == {}
    assert len(results["items"]) == 2
    assert {r["account"] for r in results["items"]} == {"work", "personal"}
    sent_kwargs = fake_apis["work"].calls[0][1]
    assert "O\\'Reilly" in sent_kwargs["q"]
    assert "orderBy" not in sent_kwargs


def test_ensure_folder_path_is_idempotent(tmp_path: Path):
    from gdrive_multi_mcp.auth import AccountManager
    from gdrive_multi_mcp.drive_client import MultiDriveService

    mgr = AccountManager(config_dir=tmp_path)
    mgr.save_account_record("work", "work@example.com", {"refresh_token": "r1"})
    api = FakeDriveAPI(
        "work@example.com",
        [
            {"id": "fld_clientes", "name": "Clientes", "mimeType": "application/vnd.google-apps.folder", "parents": ["root"]},
        ],
    )
    svc = MultiDriveService(mgr, client_factory=lambda _: api)

    fid1 = svc.ensure_folder_path("work", "Clientes/2026/Contratos")
    fid2 = svc.ensure_folder_path("work", "Clientes/2026/Contratos")

    assert fid1 == fid2
    create_calls = [c for c in api.calls if c[0] == "create"]
    assert len(create_calls) == 2


def test_batch_organize_dry_run_never_mutates_and_execute_moves_all(tmp_path: Path):
    from gdrive_multi_mcp.auth import AccountManager
    from gdrive_multi_mcp.drive_client import MultiDriveService

    mgr = AccountManager(config_dir=tmp_path)
    mgr.save_account_record("work", "work@example.com", {"refresh_token": "r1"})
    api = FakeDriveAPI(
        "work@example.com",
        [
            {"id": "doc1", "name": "boleto_jan.pdf", "mimeType": "application/pdf", "parents": ["root"]},
            {"id": "doc2", "name": "boleto_fev (1).pdf", "mimeType": "application/pdf", "parents": ["root"]},
        ],
    )
    svc = MultiDriveService(mgr, client_factory=lambda _: api)

    moves = [
        {"file_id": "doc1", "target_folder_path": "Financeiro/2026"},
        {"file_id": "doc2", "target_folder_path": "Financeiro/2026", "new_name": "boleto_fev.pdf"},
    ]

    preview = svc.batch_organize("work", moves=moves, dry_run=True)
    assert preview["dry_run"] is True
    assert len(preview["planned"]) == 2
    assert not any(c[0] in ("create", "update") for c in api.calls)

    applied = svc.batch_organize("work", moves=moves, dry_run=False)
    assert applied["dry_run"] is False
    assert applied["succeeded"] == 2
    updated_doc2 = next(i for i in api.store if i["id"] == "doc2")
    assert updated_doc2["name"] == "boleto_fev.pdf"
    assert "root" not in updated_doc2["parents"]


def test_audit_mess_storage_report_and_find_duplicates_across_accounts(tmp_path: Path):
    from gdrive_multi_mcp.auth import AccountManager
    from gdrive_multi_mcp.drive_client import MultiDriveService

    mgr = AccountManager(config_dir=tmp_path)
    mgr.save_account_record("work", "work@example.com", {"refresh_token": "r1"})
    mgr.save_account_record("personal", "personal@example.com", {"refresh_token": "r2"})

    fake_apis = {
        "work": FakeDriveAPI(
            "work@example.com",
            [
                {"id": "a1", "name": "Copy of video_final (1).mp4", "mimeType": "video/mp4", "parents": ["root"], "size": "10000", "quotaBytesUsed": "10000", "md5Checksum": "deadbeef"},
                {"id": "a2", "name": "video_final.mp4", "mimeType": "video/mp4", "parents": ["root"], "size": "10000", "quotaBytesUsed": "10000", "md5Checksum": "deadbeef"},
                {"id": "empty_f", "name": "Pasta Vazia", "mimeType": "application/vnd.google-apps.folder", "parents": ["root"]},
            ],
        ),
        "personal": FakeDriveAPI(
            "personal@example.com",
            [
                {"id": "b1", "name": "backup_video.mp4", "mimeType": "video/mp4", "parents": ["root"], "size": "10000", "quotaBytesUsed": "10000", "md5Checksum": "deadbeef"},
            ],
        ),
    }

    svc = MultiDriveService(mgr, client_factory=lambda a: fake_apis[a])
    mess = svc.audit_mess("work", "root")
    assert mess["loose_files_count"] == 2
    assert len(mess["copy_named_files"]) == 1
    assert len(mess["empty_folders"]) == 1

    report = svc.storage_report(account="all", top_n_largest=5)
    assert report["errors"] == {}
    assert len(report["accounts"]) == 2

    dupes = svc.find_duplicates(account="all", min_size_bytes=100)
    assert dupes["errors"] == {}
    assert len(dupes["duplicate_groups"]) == 1
    assert dupes["duplicate_groups"][0]["count"] == 3
    assert dupes["total_reclaimable_bytes"] == 20000


def test_trash_is_reversible_and_permanent_delete_requires_confirmation(tmp_path: Path):
    from gdrive_multi_mcp.auth import AccountManager
    from gdrive_multi_mcp.drive_client import MultiDriveService

    mgr = AccountManager(config_dir=tmp_path)
    mgr.save_account_record("work", "work@example.com", {"refresh_token": "r1"})
    api = FakeDriveAPI(
        "work@example.com",
        [{"id": "x1", "name": "importante.pdf", "mimeType": "application/pdf", "parents": ["root"], "trashed": False}],
    )
    svc = MultiDriveService(mgr, client_factory=lambda _: api)

    svc.trash_files("work", ["x1"])
    assert api.store[0]["trashed"] is True
    assert not any(c[0] == "delete" for c in api.calls)

    with pytest.raises(PermissionError, match="confirm_permanent_delete"):
        svc.delete_permanently("work", ["x1"], confirm_permanent_delete=False)

    svc.delete_permanently("work", ["x1"], confirm_permanent_delete=True)
    assert api.store == []


def test_windows_filename_sanitization_zero_byte_upload_and_cross_account_google_doc(tmp_path: Path, monkeypatch):
    import gdrive_multi_mcp.drive_client as dc
    from gdrive_multi_mcp.auth import AccountManager
    from gdrive_multi_mcp.drive_client import MultiDriveService, sanitize_windows_filename

    assert sanitize_windows_filename("Reuniao 14:30 / Q4?.pdf", "f1") == "Reuniao 14_30 _ Q4_.pdf"
    assert sanitize_windows_filename("..", "fallback_id") == "fallback_id"
    assert sanitize_windows_filename("CON.txt", "f2") == "_CON.txt"

    class FakeDownloader:
        def __init__(self, fd: io.IOBase, request: FakeMediaRequest, chunksize: int = 1024):
            self.fd = fd
            self.request = request
            self._done = False

        def next_chunk(self):
            if not self._done:
                self.fd.write(self.request.payload)
                self._done = True
            return None, True

    monkeypatch.setattr(dc, "MediaIoBaseDownload", FakeDownloader)

    mgr = AccountManager(config_dir=tmp_path)
    mgr.save_account_record("work", "work@example.com", {"refresh_token": "r1"})
    mgr.save_account_record("personal", "personal@example.com", {"refresh_token": "r2"})

    fake_apis = {
        "work": FakeDriveAPI(
            "work@example.com",
            [
                {
                    "id": "gdoc1",
                    "name": "Plano 14:30: Q4?",
                    "mimeType": "application/vnd.google-apps.document",
                    "parents": ["root"],
                    "_export_bytes": b"PK-fake-docx-content",
                },
                {
                    "id": "vid_huge",
                    "name": "bruto.mp4",
                    "mimeType": "video/mp4",
                    "size": str(500 * 1024 * 1024),
                    "parents": ["root"],
                },
            ],
        ),
        "personal": FakeDriveAPI("personal@example.com", []),
    }

    svc = MultiDriveService(mgr, client_factory=lambda a: fake_apis[a])

    # 1. Zero-byte upload & immediate file deletion on Windows (verifies no leaked file handle)
    empty_file = tmp_path / "empty.txt"
    empty_file.write_bytes(b"")
    up_zero = svc.upload_file("personal", str(empty_file), new_name="Contrato v1.2")
    empty_file.unlink()
    assert up_zero["uploaded"]["name"] == "Contrato v1.2"

    # 2. Cross-account copy of a native Google Doc preserves Google Doc mimeType and cleans up TemporaryDirectory on Windows
    copied = svc.copy_across_accounts("work", "gdoc1", "personal", target_folder_path="Importados")
    assert copied["uploaded"]["mimeType"] == "application/vnd.google-apps.document"

    # 3. read_file blocks binary video files before downloading into RAM
    with pytest.raises(ValueError, match="binary"):
        svc.read_file("work", "vid_huge")


def test_authenticate_interactive_never_writes_to_stdout(tmp_path: Path, monkeypatch, capsys):
    import gdrive_multi_mcp.auth as auth_mod
    from gdrive_multi_mcp.auth import AccountManager

    secret_file = tmp_path / "client_secret.json"
    secret_file.write_text('{"installed":{"client_id":"cid","client_secret":"sec"}}', encoding="utf-8")

    class FakeCreds:
        def to_json(self):
            return '{"token":"t","refresh_token":"rt","scopes":["https://www.googleapis.com/auth/drive"]}'

    captured_kwargs: dict[str, Any] = {}

    class FakeFlow:
        def run_local_server(self, **kwargs):
            captured_kwargs.update(kwargs)
            print("NOISY LIBRARY STDOUT THAT WOULD BREAK MCP STDIO!")
            return FakeCreds()

    monkeypatch.setattr(auth_mod.InstalledAppFlow, "from_client_secrets_file", lambda *a, **kw: FakeFlow())
    monkeypatch.setattr(auth_mod, "build", lambda *a, **kw: FakeDriveAPI("work@example.com", []))

    mgr = AccountManager(config_dir=tmp_path)
    rec = mgr.authenticate_interactive("work")

    captured = capsys.readouterr()
    assert captured.out == ""
    assert "NOISY LIBRARY STDOUT" in captured.err
    assert captured_kwargs.get("timeout_seconds") == 180
    assert rec["email"] == "work@example.com"


def test_dual_auth_provider_static_bearer_and_oauth_flow(tmp_path: Path):
    import asyncio
    from gdrive_multi_mcp.oauth_provider import DualAuthMcpProvider
    from mcp.server.auth.provider import AuthorizationParams
    from mcp.shared.auth import OAuthClientInformationFull

    async def _run():
        provider = DualAuthMcpProvider(
            config_dir=tmp_path,
            public_url="https://gdrive-mcp.example.com",
            static_bearer_token="tok_static_secret_123456",
            admin_password="admin_pass_secret_789",
            valid_scopes=["gdrive"],
        )

        # Static bearer check
        assert await provider.load_access_token("wrong") is None
        static_tok = await provider.load_access_token("tok_static_secret_123456")
        assert static_tok is not None
        assert static_tok.client_id == "static-bearer"

        # DCR + Authorize + Login + Token Exchange + Refresh rotation
        client = OAuthClientInformationFull(
            client_name="Claude Web",
            redirect_uris=["https://claude.ai/api/mcp/auth_callback"],
        )
        await provider.register_client(client)
        assert client.client_id is not None
        fetched = await provider.get_client(client.client_id)
        assert fetched is not None

        params = AuthorizationParams(
            state="xyz_state",
            scopes=["gdrive"],
            code_challenge="challenge_abc_123",
            redirect_uri="https://claude.ai/api/mcp/auth_callback",
            redirect_uri_provided_explicitly=True,
        )
        login_url = await provider.authorize(client, params)
        req_id = login_url.split("req_id=")[1]

        with pytest.raises(PermissionError):
            provider.approve_pending_request(req_id, "wrong_password")

        redirect_cb = provider.approve_pending_request(req_id, "admin_pass_secret_789")
        assert "code=" in redirect_cb and "state=xyz_state" in redirect_cb
        code_str = redirect_cb.split("code=")[1].split("&")[0]

        code_obj = await provider.load_authorization_code(client, code_str)
        assert code_obj is not None

        minted = await provider.exchange_authorization_code(client, code_obj)
        assert minted.access_token.startswith("gdm_at_")
        assert minted.refresh_token is not None

        # Single-use authorization code
        assert await provider.load_authorization_code(client, code_str) is None

        loaded_at = await provider.load_access_token(minted.access_token)
        assert loaded_at is not None

        rt_obj = await provider.load_refresh_token(client, minted.refresh_token)
        assert rt_obj is not None
        rotated = await provider.exchange_refresh_token(client, rt_obj, ["gdrive"])
        assert rotated.access_token != minted.access_token
        assert await provider.load_access_token(minted.access_token) is None
        assert await provider.load_access_token(rotated.access_token) is not None

    asyncio.run(_run())


def test_remote_sandbox_inline_uploads_ssrf_and_signed_downloads(tmp_path: Path, monkeypatch):
    import base64
    import gdrive_multi_mcp.drive_client as dc
    from gdrive_multi_mcp.auth import AccountManager
    from gdrive_multi_mcp.drive_client import MultiDriveService, SSRFBlockedError

    class FakeDownloader:
        def __init__(self, fd: io.IOBase, request: FakeMediaRequest, chunksize: int = 1024):
            self.fd = fd
            self.request = request
            self._done = False

        def next_chunk(self):
            if not self._done:
                self.fd.write(self.request.payload)
                self._done = True
            return None, True

    monkeypatch.setattr(dc, "MediaIoBaseDownload", FakeDownloader)

    mgr = AccountManager(config_dir=tmp_path)
    mgr.save_account_record("work", "work@example.com", {"refresh_token": "secret_rt"})
    api = FakeDriveAPI(
        "work@example.com",
        [
            {
                "id": "pdf1",
                "name": "Contrato_2026.pdf",
                "mimeType": "application/pdf",
                "parents": ["root"],
                "_bytes": b"%PDF-1.4 fake",
            }
        ],
    )
    svc = MultiDriveService(
        mgr,
        client_factory=lambda _: api,
        remote_mode=True,
        public_url="https://gdrive-mcp.example.com",
        signing_secret="hmac_sign_secret_999",
    )

    # 1. Path traversal attempt in remote mode is strictly blocked
    with pytest.raises(PermissionError):
        svc.upload_file("work", local_path="../tokens/work.json")
    with pytest.raises(PermissionError):
        svc.upload_file("work", local_path=str(tmp_path / "tokens" / "work.json"))

    # 2. SSRF protection blocks loopback and private IPs
    for bad_url in ("http://127.0.0.1:8000/health", "http://10.0.50.2/secret", "http://localhost/x", "file:///etc/passwd"):
        with pytest.raises(SSRFBlockedError):
            svc.upload_file("work", source_url=bad_url)

    # 3. Inline text upload with Google Docs conversion
    up_txt = svc.upload_file(
        "work",
        content_text="# Relatorio Mensal\nTudo certo.",
        new_name="Relatorio.md",
        convert_to_google_format=True,
    )
    assert up_txt["uploaded"]["mimeType"] == "application/vnd.google-apps.document"
    assert up_txt["uploaded"]["name"] == "Relatorio"

    # 4. Inline base64 upload
    b64_payload = base64.b64encode(b"col1,col2\n1,2\n").decode("ascii")
    up_b64 = svc.upload_file("work", content_base64=b64_payload, new_name="dados.csv")
    assert up_b64["uploaded"]["name"] == "dados.csv"

    # 5. Remote download generates valid HMAC signed URL and blocks tampering
    dl = svc.download_file("work", "pdf1")
    assert "download_url" in dl
    parts = dl["download_url"].split("/dl/")[1].split("/")
    tok, acc, fname = parts[0], parts[1], parts[2]
    resolved_file = svc.resolve_signed_download(tok, acc, fname)
    assert resolved_file.read_bytes() == b"%PDF-1.4 fake"

    with pytest.raises(PermissionError):
        svc.resolve_signed_download(tok + "tamper", acc, fname)


def test_streamable_http_asgi_endpoints_and_bearer_mcp(tmp_path: Path):
    import asyncio
    import httpx
    from gdrive_multi_mcp.server import build_application

    async def _run():
        server, account_mgr, _, _ = build_application(
            config_dir=str(tmp_path),
            transport="streamable-http",
            host="127.0.0.1",
            port=8000,
            public_url="https://gdrive-mcp.example.com",
            mcp_token="bearer_live_token_abc123",
            admin_password="admin_live_password",
        )
        account_mgr.save_account_record("work", "work@example.com", {"refresh_token": "r1"})
        app = server.streamable_http_app()

        async with app.router.lifespan_context(app):
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url="https://gdrive-mcp.example.com") as client:
                r_health = await client.get("/health")
                assert r_health.status_code == 200
                assert r_health.json()["accounts_connected"] == 1

                r_wk = await client.get("/.well-known/oauth-authorization-server")
                assert r_wk.status_code == 200
                assert "registration_endpoint" in r_wk.json()

                r_unauth = await client.post(
                    "/mcp",
                    json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
                    headers={"Accept": "application/json, text/event-stream"},
                )
                assert r_unauth.status_code == 401

                r_call = await client.post(
                    "/mcp",
                    json={
                        "jsonrpc": "2.0",
                        "id": 2,
                        "method": "tools/call",
                        "params": {"name": "gdrive_list_accounts", "arguments": {}},
                    },
                    headers={
                        "Authorization": "Bearer bearer_live_token_abc123",
                        "Accept": "application/json, text/event-stream",
                    },
                )
                assert r_call.status_code == 200
                assert "work@example.com" in r_call.text

    asyncio.run(_run())
