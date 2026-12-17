# Contributing to google-drive-multi-mcp

Thank you for your interest in contributing to `google-drive-multi-mcp`.

## Development Setup

```bash
uv venv
uv pip install -e ".[dev]"
pytest
```

## Guidelines

1. Keep changes focused and add or update unit tests in `tests/` for any new behavior.
2. Never commit OAuth client secrets, refresh tokens, `.env` files, or personal account data.
3. Run `pytest` before opening a pull request and ensure all tests pass.
4. Follow standard Python typing and clear docstrings for new public functions and MCP tools.
