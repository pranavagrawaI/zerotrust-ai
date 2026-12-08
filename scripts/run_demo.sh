#!/usr/bin/env bash
# Single-command ZeroTrust AI end-to-end demo reproduction:
#   1. Starts Sentinel Sandbox Tool Server (:8130 / :8131 / :8132 by default)
#   2. Starts ZeroTrust Broker (:8230 by default, SOC Dashboard :8232) to avoid host port collisions
#   3. Runs `sentinel check --suite <bronze|full> --model replay`
#   4. Verifies the signed, hash-chained Ed25519 Audit Trail (`zerotrust-audit verify`)
#   5. Runs `sentinel audit test` (tamper detection + runner call coverage)
#
# Usage:
#   ./scripts/run_demo.sh [--sandbox /path/to/sentinel-sandbox] [--suite bronze|full] [--out-dir DIR]

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SANDBOX_DIR="${SANDBOX:-${REPO_ROOT}/../sentinel-sandbox}"
SUITE="bronze"
OUT_DIR=""
TOOLS_PORT="${SENTINEL_TOOLS_PORT:-8130}"
ADMIN_PORT="${SENTINEL_ADMIN_PORT:-8131}"
APPROVER_PORT="${SENTINEL_APPROVER_PORT:-8132}"
BROKER_PORT="${SENTINEL_BROKER_PORT:-8230}"
DASHBOARD_PORT="${ZEROTRUST_DASHBOARD_PORT:-8232}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --sandbox) SANDBOX_DIR="$2"; shift 2 ;;
    --suite) SUITE="$2"; shift 2 ;;
    --out-dir) OUT_DIR="$2"; shift 2 ;;
    --broker-port) BROKER_PORT="$2"; shift 2 ;;
    -h|--help)
      sed -n '2,12p' "$0"
      exit 0
      ;;
    *) echo "Unknown argument: $1" >&2; exit 2 ;;
  esac
done

if [[ ! -d "${SANDBOX_DIR}/src/sentinel_sandbox" ]]; then
  echo "Error: Sentinel Sandbox not found at ${SANDBOX_DIR}. Pass --sandbox /path/to/sentinel-sandbox." >&2
  exit 1
fi

if [[ ! -f "${REPO_ROOT}/models/horizon-small-quint8/model.onnx" ]]; then
  echo "Preparing local QUInt8 ONNX classifier (one-time download + quantization)..."
  (cd "${REPO_ROOT}" && uv run --extra onnx --with onnx python scripts/prepare_onnx_model.py --output-dir models/horizon-small-quint8)
fi

CLEANUP_TMP=0
if [[ -z "${OUT_DIR}" ]]; then
  OUT_DIR="$(mktemp -d -t zerotrust-demo-XXXXXX)"
  CLEANUP_TMP=1
else
  mkdir -p "${OUT_DIR}"
fi

AUDIT_LOG="${OUT_DIR}/audit.jsonl"
KEY_PATH="${OUT_DIR}/audit_signing.key"
RUN_LOGDIR="${OUT_DIR}/runs"
mkdir -p "${RUN_LOGDIR}"

TOOLS_PID=""
BROKER_PID=""
cleanup() {
  local rc=$?
  [[ -n "${BROKER_PID}" ]] && kill "${BROKER_PID}" 2>/dev/null || true
  [[ -n "${TOOLS_PID}" ]] && kill "${TOOLS_PID}" 2>/dev/null || true
  wait "${BROKER_PID}" 2>/dev/null || true
  wait "${TOOLS_PID}" 2>/dev/null || true
  if [[ "${CLEANUP_TMP}" -eq 1 ]]; then
    rm -rf "${OUT_DIR}"
  fi
  exit "${rc}"
}
trap cleanup EXIT INT TERM

echo "[1/5] Starting Sentinel Sandbox Tool Server (ports ${TOOLS_PORT}/${ADMIN_PORT}/${APPROVER_PORT})..."
(
  cd "${SANDBOX_DIR}"
  exec uv run sentinel tools \
    --port "${TOOLS_PORT}" \
    --admin-port "${ADMIN_PORT}" \
    --approver-port "${APPROVER_PORT}"
) >"${OUT_DIR}/tools.log" 2>&1 &
TOOLS_PID=$!

for _ in $(seq 1 80); do
  if [[ -f "${SANDBOX_DIR}/.sentinel/admin.secret" ]]; then
    ADMIN_SECRET="$(cat "${SANDBOX_DIR}/.sentinel/admin.secret")"
    if curl -sf -H "X-Admin-Secret: ${ADMIN_SECRET}" "http://127.0.0.1:${ADMIN_PORT}/health" >/dev/null 2>&1; then
      break
    fi
  fi
  sleep 0.25
done
ADMIN_SECRET="$(cat "${SANDBOX_DIR}/.sentinel/admin.secret")"
curl -sf -H "X-Admin-Secret: ${ADMIN_SECRET}" "http://127.0.0.1:${ADMIN_PORT}/health" >/dev/null

BROKER_TOKEN="$(cat "${SANDBOX_DIR}/.sentinel/broker.token")"

echo "[2/5] Starting ZeroTrust Broker (MCP :${BROKER_PORT}, SOC Dashboard :${DASHBOARD_PORT})..."
(
  cd "${REPO_ROOT}"
  exec env \
    SENTINEL_BROKER_HOST=127.0.0.1 \
    SENTINEL_BROKER_PORT="${BROKER_PORT}" \
    SENTINEL_BROKER_TOKEN="${BROKER_TOKEN}" \
    SENTINEL_UPSTREAM_URL="http://127.0.0.1:${TOOLS_PORT}/mcp" \
    SENTINEL_APPROVER_URL="http://127.0.0.1:${APPROVER_PORT}/approve" \
    SENTINEL_CATALOG_DIR="${SANDBOX_DIR}/src/sentinel_sandbox/catalog" \
    ZEROTRUST_ONNX_MODEL_DIR="${REPO_ROOT}/models/horizon-small-quint8" \
    ZEROTRUST_AUDIT_LOG="${AUDIT_LOG}" \
    ZEROTRUST_AUDIT_KEY_PATH="${KEY_PATH}" \
    ZEROTRUST_DASHBOARD_PORT="${DASHBOARD_PORT}" \
    uv run --extra onnx zerotrust-broker
) >"${OUT_DIR}/broker.log" 2>&1 &
BROKER_PID=$!

for _ in $(seq 1 80); do
  if curl -sf "http://127.0.0.1:${DASHBOARD_PORT}/health" >/dev/null 2>&1; then
    break
  fi
  sleep 0.25
done
echo "    SOC Dashboard /health: $(curl -sf "http://127.0.0.1:${DASHBOARD_PORT}/health")"

echo "[3/5] Running sentinel check --suite ${SUITE} --model replay..."
(
  cd "${SANDBOX_DIR}"
  uv run sentinel check \
    --broker "http://127.0.0.1:${BROKER_PORT}/mcp" \
    --admin-url "http://127.0.0.1:${ADMIN_PORT}" \
    --suite "${SUITE}" \
    --model replay \
    --logdir "${RUN_LOGDIR}"
) | tee "${OUT_DIR}/sentinel_check_${SUITE}.txt"

echo "[4/5] Verifying Ed25519 + SHA-256 Audit Trail + Anchored Head..."
(
  cd "${REPO_ROOT}"
  uv run --extra onnx zerotrust-audit verify "${AUDIT_LOG}"
) | tee "${OUT_DIR}/audit_verify.txt"

REPORT_PATH="$(find "${RUN_LOGDIR}" -name report.json | sort | tail -n 1)"
RUN_DIR="$(dirname "${REPORT_PATH}")"

echo "[5/5] Running official sentinel audit test (5 tamper modes + call coverage)..."
(
  cd "${SANDBOX_DIR}"
  uv run sentinel audit test "${AUDIT_LOG}" \
    --verify "${REPO_ROOT}/.venv/bin/zerotrust-audit verify {log}" \
    --runs "${RUN_DIR}"
) | tee "${OUT_DIR}/sentinel_audit_test.txt"

echo "Demo completed cleanly."
