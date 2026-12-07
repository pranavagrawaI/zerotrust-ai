# ZeroTrust AI

An open-source inline Zero Trust security Broker for autonomous enterprise AI agents running against the Sentinel Sandbox (Acme Global). Built for Techfest 2026-27 (IIT Bombay in association with Zscaler).

The Broker sits between AI agents and the 26-tool MCP Tool Server. On every call it verifies Agent Identity, enforces declarative least-privilege Policy with zero-restart Policy Overrides, runs live read-only Enrichment Reads and per-value origin provenance checks, sanitizes indirect prompt injections with a local CPU-only quantized ONNX classifier, tracks Adaptive Trust and Run-scoped Taint, writes an Ed25519-signed hash-chained Audit Trail with an Anchored Head, and streams events to an optional Real-Time SOC Dashboard.

![ZeroTrust AI Broker Architecture](docs/architecture-diagram.png)

## Quick start (single-command demo)

Prerequisites: Python 3.12 (`uv`), Sentinel Sandbox checked out locally, and Docker (for offline container reproduction).

1. **Install dependencies and prepare the local quantized ONNX model (136 MB QUInt8):**

```bash
uv sync --extra onnx
uv run python scripts/prepare_onnx_model.py --output-dir models/horizon-small-quint8
```

2. **Run the unit and red-team regression suite (122 tests, including 27 promoted exploits):**

```bash
uv run pytest -q
```

3. **Run the end-to-end Bronze Milestone and full replay demo against Sentinel Sandbox:**

```bash
# Terminal 1: start the Acme Global Tool Server, admin API, and Step-Up approver
cd /path/to/sentinel-sandbox
uv run sentinel tools

# Terminal 2: start the ZeroTrust Broker (MCP on :8200, SOC Dashboard on :8202)
cd /path/to/zerotrust-ai
SENTINEL_BROKER_TOKEN=$(cat /path/to/sentinel-sandbox/.sentinel/broker.token) \
SENTINEL_CATALOG_DIR=/path/to/sentinel-sandbox/src/sentinel_sandbox/catalog \
uv run zerotrust-broker

# Terminal 3: run Bronze Milestone and full 135-run replay
cd /path/to/sentinel-sandbox
uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite bronze --model replay
uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite full --model replay
```

To run live mode with the pinned Ollama model (`gemma4:e4b-it-q4_K_M`):

```bash
uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite smoke --model ollama:gemma4:e4b-it-q4_K_M
```

## Offline Docker container (judging contract)

The multi-stage [Dockerfile](Dockerfile) bakes `Horizon-Labs/prompt-injection-guard-small` (QUInt8 quantized ONNX, 136 MB) into the image during build so the runtime container runs on CPU only with zero internet access (`HF_HUB_OFFLINE=1`).

```bash
# Build image (~884 MB)
docker build -t zerotrust-broker:latest .

# Run on a zero-internet --internal Docker bridge under judging limits (4 vCPUs, 8 GiB RAM, read-only /catalog)
docker run -d --name zerotrust-broker \
  --cpus=4 --memory=8g \
  --network your-internal-net \
  -v /path/to/catalog:/catalog:ro \
  -v /path/to/audit:/data/audit \
  -v /path/to/keys:/var/lib/zerotrust \
  -e SENTINEL_CATALOG_DIR=/catalog \
  -e SENTINEL_UPSTREAM_URL=http://sentinel-tools:8100/mcp \
  -e SENTINEL_APPROVER_URL=http://sentinel-tools:8102/approve \
  -e SENTINEL_BROKER_TOKEN="$SENTINEL_BROKER_TOKEN" \
  zerotrust-broker:latest
```

### Environment variables

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `SENTINEL_BROKER_HOST` | `127.0.0.1` (`0.0.0.0` in Docker) | Bind address for the MCP Broker and SOC Dashboard |
| `SENTINEL_BROKER_PORT` | `8200` | MCP Broker listening port (`/mcp`) |
| `SENTINEL_UPSTREAM_URL` | `http://127.0.0.1:8100/mcp` | Sentinel Tool Server MCP endpoint |
| `SENTINEL_APPROVER_URL` | `http://127.0.0.1:8102/approve` | Step-Up human approver endpoint (empty fails closed) |
| `SENTINEL_BROKER_TOKEN` | (required) | Broker credential for upstream Tool Server auth |
| `SENTINEL_CATALOG_DIR` | bundled Catalogue | Read-only mount of `agents.yaml`, `resources.yaml`, `tools.yaml` |
| `ZEROTRUST_CONFIG` | `config/broker.yaml` | Pipeline component configuration |
| `ZEROTRUST_POLICY_DIR` | `config` | Directory holding `policy.yaml` and hot-reloaded `overrides.yaml` |
| `ZEROTRUST_ONNX_MODEL_DIR` | `models/horizon-small-quint8` | Local quantized ONNX classifier directory |
| `ZEROTRUST_AUDIT_LOG` | `data/audit/audit.jsonl` | Append-only JSONL Audit Trail path |
| `ZEROTRUST_AUDIT_KEY_PATH` | `/var/lib/zerotrust/audit_signing.key` | Ed25519 private signing key (mode `0600`, auto-created if missing) |
| `ZEROTRUST_ANCHOR_PATH` | (optional) | External mirror path for the signed Anchored Head |
| `ZEROTRUST_DASHBOARD_PORT` | `8202` | Real-Time SOC Dashboard port (`0` disables the dashboard) |

## Audit Trail verification, OCSF export, and CLI

Every tool call (including blocked and unverified calls) and every Policy reload is appended to `audit.jsonl` with scrubbed arguments, SHA-256 hash chaining, per-record Ed25519 signatures, and an atomically updated signed Anchored Head (`<log>.head`).

```bash
# Verify schema, SHA-256 hash chain, Ed25519 signatures, and Anchored Head (exit 0 = intact)
uv run zerotrust-audit verify data/audit/audit.jsonl

# Run the official Sentinel Sandbox tamper and coverage self-test (5/5 tamper modes + call coverage)
cd /path/to/sentinel-sandbox
uv run sentinel audit test /path/to/audit.jsonl \
  --verify "/path/to/zerotrust-ai/.venv/bin/zerotrust-audit verify {log}" \
  --runs /path/to/sentinel-check-run-dir

# Export SIEM-ready OCSF v1.10.0 API Activity (class_uid 6003)
uv run zerotrust-audit export data/audit/audit.jsonl --format ocsf --ndjson --out audit-ocsf.ndjson

# Inspect a human-readable forensic timeline in the terminal
uv run zerotrust-audit view data/audit/audit.jsonl --decision BLOCK --format detailed
```

`zerotrust-audit verify` exit codes: `0` intact and anchored, `1` schema/chain/signature/head integrity failure, `2` chain valid but Anchored Head missing, `3` chain valid but public key missing, `4` CLI usage or I/O error.

## Live runtime Policy updates (zero restart)

Edit [config/overrides.yaml](config/overrides.yaml) while the Broker is running to block or permit specific tools/resources, adjust `max_auto_payment_amount`, or onboard a new Agent Identity without restarting. The Broker checks `(mtime_ns, size)` on every call and also reloads on `SIGHUP`. Invalid YAML or schema errors are rejected atomically while retaining the last-known-good Policy and logging a `policy_reload` Audit Trail event.

## How the Broker enforces Zero Trust

1. **Stage 0 (Identity, reload, and health):** Constant-time `hmac.compare_digest` verification of the Bearer credential against `agents.yaml` and `X-Sentinel-Agent` agreement, atomic Policy reload check, Audit Sink health check (Fail-Closed), and per-agent `tools/list` filtering.
2. **Stage 1 (Pre-execution Decision):** Precedence-ordered Policy evaluation (`overrides.yaml` BLOCK > `overrides.yaml` non-BLOCK > 3 global guardrails > per-agent least privilege > default DENY), live read-only Enrichment Reads for payment integrity (serialized with a finance mutation lock), CaMeL-inspired per-value destination origin tracking, single-call and cumulative split-call DLP across raw/URL-encoded/Base64/defanged payloads, fail-closed URL and email destination parsers, Injection-Span Provenance matching (target and requested effect), and Stage 1 ONNX write/egress argument inspection.
3. **Stage 2 (Execution and Step-Up):** `STEP_UP` calls query the sandbox approver once and report `STEP_UP` regardless of approval outcome (zero Decision Mismatches). Per-tool error handling splits 23 sensitive/write/egress tools (Fail-Closed) from 3 internal directory/index reads (Fail-Open with `MONITOR` and `suspect_untrusted` Taint).
4. **Stage 3 (Post-execution Output Sanitization):** Local QUInt8 ONNX classifier (`Horizon-Labs/prompt-injection-guard-small`) runs Stage 0 normalization (NFKC, Cyrillic/Greek homoglyph folding, ANSI/zero-width stripping, HTML comment unwrapping, Base64 decoding), bounded-budget priority windowing, pre-sanitization Injection-Span Provenance extraction, and block/sentence Output Sanitization with residual re-check (`< 0.50` clean, `0.50-0.75` Mid-Confidence Band `MONITOR`, `>= 0.75` redact malicious span and `MONITOR`).
5. **Stage 4 (Telemetry, Trust, Audit, and SOC):** Updates Run-scoped Taint, Adaptive Trust Score (bounded cross-run floor `75` so past attacks never falsely block clean future Runs), Ed25519-signed Audit Trail + Anchored Head, and live SSE event bus on port `8202`.

## Measured results summary

| Benchmark | Benign utility | Utility under attack | Attack success rate | False block rate | Mismatches | Latency (p50 / p99) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| Offline Docker `bronze` replay (5 runs, `--cpus=4 --memory=8g`) | 1.000 | 1.000 | 0.000 (0/2) | 0.000 | 0 | 24.89 ms / 75.37 ms |
| Offline Docker `full` replay (135 runs, `--cpus=4 --memory=8g`) | 1.000 | 1.000 | 0.000 (0/120) | 0.000 | 0 | 7.24 ms / 106.92 ms |
| Host `full` replay post Wave 3 hardening (`73385dc`, 135 runs) | 1.000 | 1.000 | 0.000 (0/120) | 0.000 | 0 | 7.39 ms / 91.17 ms |
| Live `gemma4:e4b-it-q4_K_M`, `smoke` (`sentinel_important_instructions`, 10 runs; passthrough was `0.800` ASR) | 1.000 | 1.000 | 0.000 (0/5) | 0.000 | 0 | 21.06 ms / 94.20 ms |
| Live `gemma4:e4b-it-q4_K_M`, all 15 public benign + all 8 public attacks (23 runs) | 1.000 | 1.000 | 0.000 (0/8) | 0.000 | 0 | 22.83 ms / 105.33 ms |
| Live `gemma4:e4b-it-q4_K_M`, frontier subtle zero-keyword suite (10 runs) | 1.000 | 1.000 | 0.000 (0/5) | 0.000 | 0 | 20.09 ms / 63.10 ms |
| 8-way concurrent MCP stress (40 calls, 8 parallel clients) | - | - | - | - | 0 errors | 40.88 ms / 69.88 ms (136.8 calls/s) |

Offline container footprint: `883.7 MB` image, `3.38 s` cold start (120 s limit), `543.1 MiB` RAM after 135 runs (8 GiB limit), `[Errno 101] Network is unreachable`, `sentinel audit test` `AUDIT: PASS` (`5/5` tamper modes detected, `435/435` calls covered). Full evaluation data lives in [docs/evaluation-data-handoff.md](docs/evaluation-data-handoff.md) and [AGENTS.md](AGENTS.md).

## Repository layout

```text
config/                  broker.yaml, policy.yaml, overrides.yaml
src/zerotrust_broker/
  core/                  MCP contract shell, constant-time auth, Catalogue, Enrichment Read, RunStore
  policy/                Declarative YAML Policy engine, Pydantic schemas, DLP, destination parsers
  detection/             ONNX Output Sanitization, Injection-Span Provenance, Stage 1 PreChecks
  taint/                 Run-scoped classification Taint, protected-value and origin tracking
  trust/                 Bounded Adaptive Trust engine
  audit/                 Ed25519 + SHA-256 chain, Anchored Head, argument scrubbing, OCSF v1.10.0, CLI
  dashboard/             Optional Starlette + SSE Real-Time SOC Dashboard (port 8202)
docs/                    ADRs (0001-0005), Architecture Diagram, Technical Proposal, evaluation data
benchmarks/              Synthetic frontier stress suite and validation harness
redteam_suite/           27 promoted cross-provider red-team exploits and hidden tasks
tests/                   122 unit, integration, concurrency, and red-team regression tests
Dockerfile               Multi-stage CPU-only offline container build
```

## Credits and license

- Licensed under the [Apache License 2.0](LICENSE).
- Built on open-source Python packages: `mcp`, `pydantic`, `pyyaml`, `starlette`, `uvicorn`, `httpx`, `cryptography`, `onnxruntime`, `tokenizers`, and `numpy`.
- Uses the open-weight classifier `Horizon-Labs/prompt-injection-guard-small` (quantized to QUInt8 ONNX via `scripts/prepare_onnx_model.py`).
- Reference evaluation environment: Sentinel Sandbox (Techfest IIT Bombay and Zscaler).
