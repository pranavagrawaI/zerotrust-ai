FROM python:3.12-slim AS model-builder

COPY --from=ghcr.io/astral-sh/uv:0.12 /uv /usr/local/bin/uv

WORKDIR /build
COPY scripts/prepare_onnx_model.py ./scripts/prepare_onnx_model.py
RUN uv run --no-cache --python /usr/local/bin/python3 \
    --with onnxruntime==1.32.0 --with onnx --with huggingface-hub \
    python scripts/prepare_onnx_model.py --output-dir /models/horizon-small-quint8

FROM python:3.12-slim

COPY --from=ghcr.io/astral-sh/uv:0.12 /uv /usr/local/bin/uv

WORKDIR /app

ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=never \
    UV_PYTHON=/usr/local/bin/python3 \
    HF_HUB_OFFLINE=1 \
    SENTINEL_BROKER_HOST=0.0.0.0 \
    SENTINEL_BROKER_PORT=8200 \
    ZEROTRUST_CONFIG=/app/config/broker.yaml \
    ZEROTRUST_POLICY_DIR=/app/config \
    ZEROTRUST_ONNX_MODEL_DIR=/app/models/horizon-small-quint8 \
    ZEROTRUST_AUDIT_LOG=/data/audit/audit.jsonl \
    ZEROTRUST_AUDIT_KEY_PATH=/var/lib/zerotrust/audit_signing.key \
    ZEROTRUST_DASHBOARD_PORT=8202 \
    PYTHONUNBUFFERED=1

COPY pyproject.toml uv.lock README.md ./
RUN uv sync --frozen --no-dev --extra onnx --no-install-project --no-cache

COPY src ./src
COPY config ./config
COPY --from=model-builder /models/horizon-small-quint8 /app/models/horizon-small-quint8
RUN uv sync --frozen --no-dev --extra onnx --no-cache \
    && mkdir -p /data/audit /var/lib/zerotrust \
    && chmod 0700 /var/lib/zerotrust

EXPOSE 8200 8202

ENTRYPOINT ["/app/.venv/bin/zerotrust-broker"]
