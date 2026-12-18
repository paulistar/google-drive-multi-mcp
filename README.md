# google-drive-multi-mcp

Multi-account Google Drive MCP server supporting `stdio` and `streamable-http` transports, Dual-Auth (Static Bearer + OAuth 2.1 DCR RFC 7591 with PKCE S256), cross-account search (`account="all"`), cross-account file copy, MD5 deduplication, dry-run batch organization, Anti-SSRF protection, and HMAC temporary download links.

## Architecture

```mermaid
flowchart LR
    Client["MCP Client (Claude, IDE, CLI)"] -->|stdio or Streamable HTTP| Auth["Dual-Auth Layer (Bearer + OAuth 2.1 DCR PKCE S256)"]
    Auth --> Server["FastMCP Server (google-drive-multi-mcp)"]
    Server --> Security["Anti-SSRF Guard & HMAC Download Signer"]
    Server --> Multi["MultiDriveService"]
    Multi --> Acc1["Account: work (Drive API v3)"]
    Multi --> Acc2["Account: personal (Drive API v3)"]
    Multi --> AccN["Account: team (Drive API v3)"]
```

## Key Features

- **Multi-Account Search (`account="all"`)**: Query files across all connected Google Drive accounts simultaneously, with proper query escaping and per-account error isolation.
- **Cross-Account Copy**: Transfer files between different Google Drive accounts without manual download and re-upload.
- **MD5 Deduplication**: Detect duplicate files by MD5 checksum across folders or accounts before cleaning up.
- **Dry-Run Batch Organizer**: Preview folder moves and batch organization rules safely with `dry_run=True` before applying mutations.
- **Dual-Transport (`stdio` + `streamable-http`)**: Run locally over `stdio` for desktop clients or deploy remotely over `streamable-http` with `/health` and ASGI support.
- **Dual-Auth (Bearer + OAuth 2.1 DCR RFC 7591 PKCE S256)**: Authenticate remote MCP clients via static Bearer token or full OAuth 2.1 Dynamic Client Registration (`/.well-known/oauth-authorization-server`, PKCE S256, and refresh token rotation).
- **Anti-SSRF Guard**: Blocks loopback, private IP ranges, and non-HTTP schemes when ingesting files from remote URLs.
- **HMAC Temporary Download Links**: Generates time-limited HMAC-signed download URLs (`/dl/<token>/<account>/<filename>`) in remote mode and rejects tampered tokens.

## Quick Start

### Local (`stdio`)

```bash
uv venv
uv pip install -e ".[dev]"
gdrive-auth add work
gdrive-multi-mcp
```

### Remote (`streamable-http` / Docker)

```bash
docker build -t google-drive-multi-mcp .
docker run -p 8000:8000 \
  -e GDRIVE_PUBLIC_URL=https://gdrive-mcp.example.com \
  -e GDRIVE_MCP_TOKEN=your-bearer-token \
  -e GDRIVE_ADMIN_PASSWORD=your-admin-password \
  google-drive-multi-mcp
```

## Running Tests

```bash
pytest -v
```

## License

MIT. See [LICENSE](LICENSE).

---

## Resumo em Portugues

Servidor MCP multi-conta para Google Drive com suporte a transporte duplo (`stdio` e `streamable-http`) e autenticação dupla (Bearer estático e OAuth 2.1 DCR RFC 7591 com PKCE S256). Permite busca simultânea entre contas (`account="all"`), cópia entre contas distintas, detecção de duplicatas por MD5, organização em lote com modo `dry-run`, proteção Anti-SSRF e links temporários de download assinados com HMAC.
