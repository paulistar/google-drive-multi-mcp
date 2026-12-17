FROM python:3.12-slim

WORKDIR /app

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    UV_SYSTEM_PYTHON=1 \
    GDRIVE_MULTI_MCP_DIR=/data \
    GDRIVE_TRANSPORT=streamable-http \
    GDRIVE_REMOTE_MODE=true \
    HOST=0.0.0.0 \
    PORT=8000 \
    TZ=America/Sao_Paulo

RUN apt-get update \
    && apt-get install -y --no-install-recommends curl ca-certificates \
    && curl -LsSf https://astral.sh/uv/install.sh | sh \
    && apt-get purge -y --auto-remove curl \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /data/tokens /data/staging /data/downloads

ENV PATH="/root/.local/bin:${PATH}"

COPY pyproject.toml README.md ./
COPY src/ ./src/

RUN uv pip install --no-cache .

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD python3 -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=4)" || exit 1

EXPOSE 8000

CMD ["gdrive-multi-mcp"]
