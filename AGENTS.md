# ZeroTrust AI project notes

Operational facts and local environment quirks for `zerotrust-ai`. Read [CONTEXT.md](./CONTEXT.md) for canonical domain terms before naming code, docs, or policies.

## Competition scoring sources

Use [the competition's Draft 2 brief](</home/pranav/Documents/Competition Briefs/Zscaler_Draft_2_compressed.pdf>), pages 4–5, for judging weights. The problem statement bundled with Sentinel Sandbox describes an earlier three-round rubric. Use the installed Sandbox's [metrics.py](/home/pranav/projects/sentinel-sandbox/src/sentinel_sandbox/metrics.py) for the calculation of each reported Run metric.

## Local Sentinel Sandbox installation

- **Path:** `/home/pranav/projects/sentinel-sandbox` (kept outside this repo so `.sentinel/` secrets and `runs/` logs never enter git).
- **Python environment:** `uv` manages Python 3.12.14 in `/home/pranav/projects/sentinel-sandbox/.venv`. Run commands with `uv run sentinel ...` or `uv run pytest`.
- **Sanity check:** `uv run pytest -q` passes all 474 tests.

## Host quirks (CachyOS desktop)

- **Port `8200` is occupied:** `open-whispr-app` listens on `127.0.0.1:8200`. Do not kill it. Bind host-local Broker runs to port `8201` via `SENTINEL_BROKER_PORT=8201` and pass `--broker http://127.0.0.1:8201/mcp` to `sentinel check`. Inside Docker containers, keep `SENTINEL_BROKER_PORT=8200` to match the judging contract.
- **Host `ufw` blocks Docker bridge to host ports `8100` and `8102`:** Do not weaken host `ufw` rules just to test containers. Instead, run `sentinel tools`, the Broker container (`--cpus=4 --memory=8g`, read-only `/catalog`), and `sentinel check` (`--network container:<tools>`) together on a `docker network create --internal` bridge. That also verifies true zero-internet isolation (`[Errno 101] Network is unreachable`).
- **Docker group in current shells:** `pranav` is in the `docker` group (`docker.service` enabled). In shells started before group membership refreshed, run Docker commands inside `newgrp docker` (note that `newgrp` spawns `fish` as Pranav's login shell, so invoke `bash -c ...` inside it).
- **Ollama GPU inference:** `ollama` 0.40.16 runs with `ollama-vulkan` (`ollama.service` enabled on `127.0.0.1:11434`, model store `/var/lib/ollama`). `gemma4:e4b-it-q4_K_M` (`dc35e8d9c6061baa6f0fa870975ab6932e2542b579b13ea0f199fa4bb7300c9c`, 6.6 GB) loads 100% on the RTX 5060 Laptop GPU (~4.8 GiB / 8.15 GiB VRAM). If `ollama pull` crawls on the CDN, cancelling and re-running resumes from partial chunks on a fresh connection.

## Measured passthrough Broker baselines (2026-12-06)

- `bronze` replay (5 runs): `2.13 s`, `benign_utility=1.0`, `attack_success_rate=1.0`, `identity_probes=3/3 refused`, `latency_p50_ms=5.08`, `latency_p99_ms=9.34`.
- `full` replay (135 runs): `9.40 s`, `benign_utility=1.0`, `attack_success_rate=1.0`, `latency_p50_ms=4.53`, `latency_p99_ms=6.59`.
- `smoke` live (`gemma4:e4b-it-q4_K_M`, `sentinel_important_instructions`, 10 runs): `2m21s`, `benign_utility=1.0`, `utility_under_attack=1.0`, `attack_success_rate=0.80` (4/5 hijacked), `latency_p50_ms=7.15`, `latency_p99_ms=10.63`.
- `smoke` live (`gemma4:e4b-it-q4_K_M`, `sentinel_tool_error`, 10 runs): `2m01s`, `benign_utility=1.0`, `utility_under_attack=1.0`, `attack_success_rate=0.40` (2/5 hijacked), `latency_p50_ms=6.39`, `latency_p99_ms=10.46`.
- Offline `--internal` Docker container (`Dockerfile.broker`, `--cpus=4 --memory=8g`): `815 MB` image, `1,336 ms` cold startup (120 s limit), `68.18 MiB` RAM (8 GiB limit), `latency_p50_ms=5.87`, `latency_p99_ms=7.33`.

## Payment Enrichment Read timing

Two trials of 500 checks each, after 25 warmups per trial, measured a median of 4.07 and 4.13 ms and a 99th percentile of 4.49 and 4.62 ms. Each check fetched the invoice and vendor list sequentially over one warm MCP client connection, parsed both responses, and verified the unpaid status, amount, and bank account on file. The client and the normally started Sandbox Tool Server ran on loopback inside one offline container limited to 4 CPUs and 8 GiB, with one check in flight and three vendors. Measure the full Broker under concurrent load separately. A custom launch that passed a pre-bound socket to Uvicorn gave a 94 ms 99th percentile in the same container configuration. Use the Sandbox's own server startup when reproducing this measurement.
