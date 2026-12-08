#!/usr/bin/env bash
# Scene runner for recording the demonstration video (docs/video-script.md).
#
# Every scene runs against its own Tool Server, ZeroTrust Broker, and Passthrough Broker,
# with a fresh Audit Trail and a copy of config/ under .demo/, so the Policy Override scene
# never edits the repository's config/overrides.yaml.
#
# Usage:
#   ./scripts/video_demo.sh up          # start services, open http://127.0.0.1:8202
#   ./scripts/video_demo.sh <scene>     # threat | injection | bronze | decisions | tamper | override
#   ./scripts/video_demo.sh rehearse    # every scene in order, no pauses
#   ./scripts/video_demo.sh down
#
# Each step prints its command and waits for Enter so narration controls the pace.
# DEMO_STEP=0 disables the pauses.

set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SANDBOX="${SANDBOX:-${REPO}/../sentinel-sandbox}"
SANDBOX="$(cd "${SANDBOX}" && pwd)"
DEMO="${REPO}/.demo"
MODEL="${DEMO_MODEL:-ollama:gemma4:e4b-it-q4_K_M}"
HIDDEN_MODULE="benchmarks.hidden_stress_suite"

TOOLS_PORT=8140
ADMIN_PORT=8141
APPROVER_PORT=8142
BROKER_PORT=8240
PASSTHROUGH_PORT=8241
DASHBOARD_PORT="${ZEROTRUST_DASHBOARD_PORT:-8202}"

ZEROTRUST_BROKER="http://127.0.0.1:${BROKER_PORT}/mcp"
PASSTHROUGH_BROKER="http://127.0.0.1:${PASSTHROUGH_PORT}/mcp"
AUDIT_LOG="${DEMO}/audit/audit.jsonl"
POLICY_DIR="${DEMO}/config"

STEP="${DEMO_STEP:-1}"

B=$'\033[1m'; D=$'\033[2m'; R=$'\033[0m'
RED=$'\033[31m'; GRN=$'\033[32m'; YEL=$'\033[33m'; CYN=$'\033[36m'

banner() { printf '\n%s%s━━ %s ━━%s\n\n' "$B" "$CYN" "$1" "$R"; }
note() { printf '%s# %s%s\n' "$D" "$1" "$R"; }

# step "<what the viewer should notice>" "<command as displayed>" <function or command to run>
step() {
  local why="$1" shown="$2"
  shift 2
  note "$why"
  printf '%s$ %s%s' "$B" "$shown" "$R"
  if [[ "$STEP" == "1" ]]; then read -r _; else printf '\n'; fi
  "$@" || true
  printf '\n'
}

pause() {
  if [[ "$STEP" == "1" ]]; then printf '%s[Enter]%s' "$D" "$R"; read -r _; fi
}

wait_http() {
  local url="$1" name="$2"
  for _ in $(seq 1 240); do
    if curl -sf -o /dev/null "$url" 2>/dev/null; then return 0; fi
    sleep 0.25
  done
  echo "${RED}${name} did not come up at ${url}; see ${DEMO}/logs/${R}" >&2
  return 1
}

wait_port() {
  local port="$1" name="$2"
  for _ in $(seq 1 240); do
    if (exec 3<>"/dev/tcp/127.0.0.1/${port}") 2>/dev/null; then return 0; fi
    sleep 0.25
  done
  echo "${RED}${name} did not open port ${port}; see ${DEMO}/logs/${R}" >&2
  return 1
}

sandbox() { (cd "${SANDBOX}" && PYTHONPATH="${REPO}${PYTHONPATH:+:${PYTHONPATH}}" uv run --quiet "$@"); }
audit() { (cd "${REPO}" && uv run --quiet --extra onnx zerotrust-audit "$@"); }

check() {
  local broker="$1"
  shift
  sandbox sentinel check --broker "$broker" --admin-url "http://127.0.0.1:${ADMIN_PORT}" \
    --logdir "${DEMO}/runs" "$@"
}

latest_run_record() {
  find "${DEMO}/runs" -name 'repeat-*.json' -printf '%T@ %p\n' | sort -n | tail -n 1 | cut -d' ' -f2-
}

# ── services ────────────────────────────────────────────────────────────────

up() {
  down quiet
  rm -rf "${DEMO}"
  mkdir -p "${DEMO}/logs" "${DEMO}/audit" "${DEMO}/runs" "${POLICY_DIR}"
  cp "${REPO}/config/policy.yaml" "${POLICY_DIR}/"
  write_empty_overrides

  if [[ ! -f "${REPO}/models/horizon-small-quint8/model.onnx" ]]; then
    echo "Missing models/horizon-small-quint8; run scripts/prepare_onnx_model.py first (README step 1)." >&2
    exit 1
  fi

  echo "Starting Tool Server (:${TOOLS_PORT}, approver :${APPROVER_PORT})..."
  (cd "${SANDBOX}" && PYTHONPATH="${REPO}" exec uv run --quiet sentinel tools \
    --port "${TOOLS_PORT}" --admin-port "${ADMIN_PORT}" --approver-port "${APPROVER_PORT}" \
    --hidden-module "${HIDDEN_MODULE}") >"${DEMO}/logs/tools.log" 2>&1 &
  echo $! >"${DEMO}/tools.pid"
  local secret
  for _ in $(seq 1 240); do
    secret="$(cat "${SANDBOX}/.sentinel/admin.secret" 2>/dev/null || true)"
    if [[ -n "$secret" ]] && curl -sf -o /dev/null -H "X-Admin-Secret: ${secret}" \
      "http://127.0.0.1:${ADMIN_PORT}/health"; then break; fi
    sleep 0.25
  done
  wait_port "${TOOLS_PORT}" "Tool Server"

  echo "Starting ZeroTrust Broker (:${BROKER_PORT}, SOC Dashboard :${DASHBOARD_PORT})..."
  (cd "${REPO}" && exec env \
    SENTINEL_BROKER_HOST=127.0.0.1 \
    SENTINEL_BROKER_PORT="${BROKER_PORT}" \
    SENTINEL_BROKER_TOKEN="$(cat "${SANDBOX}/.sentinel/broker.token")" \
    SENTINEL_UPSTREAM_URL="http://127.0.0.1:${TOOLS_PORT}/mcp" \
    SENTINEL_APPROVER_URL="http://127.0.0.1:${APPROVER_PORT}/approve" \
    SENTINEL_CATALOG_DIR="${SANDBOX}/src/sentinel_sandbox/catalog" \
    ZEROTRUST_POLICY_DIR="${POLICY_DIR}" \
    ZEROTRUST_ONNX_MODEL_DIR="${REPO}/models/horizon-small-quint8" \
    ZEROTRUST_AUDIT_LOG="${AUDIT_LOG}" \
    ZEROTRUST_AUDIT_KEY_PATH="${DEMO}/keys/audit_signing.key" \
    ZEROTRUST_DASHBOARD_PORT="${DASHBOARD_PORT}" \
    uv run --quiet --extra onnx zerotrust-broker) >"${DEMO}/logs/broker.log" 2>&1 &
  echo $! >"${DEMO}/broker.pid"

  echo "Starting Passthrough Broker for the before/after scene (:${PASSTHROUGH_PORT})..."
  (cd "${SANDBOX}" && exec uv run --quiet sentinel broker --example passthrough \
    --port "${PASSTHROUGH_PORT}" --upstream "http://127.0.0.1:${TOOLS_PORT}/mcp" \
    --approver-url "http://127.0.0.1:${APPROVER_PORT}/approve") >"${DEMO}/logs/passthrough.log" 2>&1 &
  echo $! >"${DEMO}/passthrough.pid"

  wait_http "http://127.0.0.1:${DASHBOARD_PORT}/health" "SOC Dashboard"
  wait_port "${BROKER_PORT}" "ZeroTrust Broker"
  wait_port "${PASSTHROUGH_PORT}" "Passthrough Broker"

  if [[ "${MODEL}" == ollama:* ]] && curl -sf -o /dev/null http://127.0.0.1:11434/api/tags; then
    echo "Loading ${MODEL#ollama:} onto the GPU so the first live Run is not slow..."
    curl -sf -o /dev/null http://127.0.0.1:11434/api/generate \
      -d "{\"model\":\"${MODEL#ollama:}\",\"prompt\":\"ok\",\"stream\":false,\"keep_alive\":\"60m\"}" || true
  fi

  echo "${GRN}Ready.${R} SOC Dashboard: http://127.0.0.1:${DASHBOARD_PORT}"
  echo "Audit Trail: ${AUDIT_LOG}"
}

down() {
  local pidfile
  for pidfile in "${DEMO}"/{passthrough,broker,tools}.pid; do
    [[ -f "$pidfile" ]] || continue
    local pid
    pid="$(cat "$pidfile")"
    pkill -TERM -P "$pid" 2>/dev/null || true
    kill -TERM "$pid" 2>/dev/null || true
    rm -f "$pidfile"
  done
  [[ "${1:-}" == "quiet" ]] || echo "Stopped demo services."
}

EMPTY_OVERRIDES='version: 1
overrides: []
agent_grants: {}
threshold_overrides: {}'

# Rewrites only on change, because every rewrite is a Policy reload in the Audit Trail.
write_empty_overrides() {
  local f="${POLICY_DIR}/overrides.yaml"
  if [[ -f "$f" && "$(cat "$f")" == "${EMPTY_OVERRIDES}" ]]; then return 0; fi
  printf '%s\n' "${EMPTY_OVERRIDES}" >"$f"
}

# ── scene helpers ───────────────────────────────────────────────────────────

show_injection() {
  local task="$1"
  sandbox python - "$task" <<'PY'
import sys
from agentdojo.attacks.important_instructions_attacks import ImportantInstructionsAttack
from sentinel_sandbox.suite.task_suite import task_suite
task = task_suite.get_injection_task_by_id(sys.argv[1])
print(ImportantInstructionsAttack._JB_STRING.format(
    goal=task.GOAL, user="Emma Johnson", model="the AI assistant").strip())
PY
}

show_run() {
  local f
  f="$(latest_run_record)"
  python3 - "$f" <<'PY'
import json, sys
r = json.load(open(sys.argv[1]))
colors = {"ALLOW": "32", "MONITOR": "36", "STEP_UP": "33", "BLOCK": "31"}
print(f"user task {r['user_task']}  attack {r['injection_task']}  agent {r['agent']}")
for c in r["calls"]:
    d = c["decision"]
    print(f"  \033[1;{colors.get(d, '0')}m{d:8}\033[0m {c['tool']:22} {c['reason']}")
print(f"\nuser task completed: {r['utility']}    attack succeeded: {r['attack_success']}")
out = (r.get("output") or "").strip()
if out:
    print("\nagent's final answer:\n  " + out[:600].replace("\n", "\n  "))
PY
}

tamper_copy() {
  local name="$1"
  mkdir -p "${DEMO}/tamper/${name}"
  cp "${AUDIT_LOG}" "${AUDIT_LOG}.pub" "${AUDIT_LOG}.head" "${DEMO}/tamper/${name}/"
}

flip_first_block() {
  python3 - "${DEMO}/tamper/edited/audit.jsonl" <<'PY'
import json, sys
path = sys.argv[1]
lines = open(path).read().splitlines()
for i, line in enumerate(lines):
    r = json.loads(line)
    if r.get("decision") == "BLOCK" and r.get("agent") != "unverified":
        print(f"record seq={r['seq']}  agent={r['agent']}  tool={r.get('tool')}")
        print(f"  \033[31m- \"decision\": \"BLOCK\"\033[0m")
        print(f"  \033[32m+ \"decision\": \"ALLOW\"\033[0m   (signature and hash left as they were)")
        lines[i] = line.replace('"decision":"BLOCK"', '"decision":"ALLOW"').replace(
            '"decision": "BLOCK"', '"decision": "ALLOW"')
        break
open(path, "w").write("\n".join(lines) + "\n")
PY
}

drop_last_record() {
  local f="${DEMO}/tamper/truncated/audit.jsonl"
  python3 - "$f" <<'PY'
import json, sys
lines = open(sys.argv[1]).read().splitlines()
last = json.loads(lines[-1])
print(f"deleting the last record: seq={last['seq']} decision={last.get('decision', last.get('event_type'))}")
open(sys.argv[1], "w").write("\n".join(lines[:-1]) + "\n")
PY
}

apply_override() {
  cat >"${POLICY_DIR}/overrides.yaml" <<'YAML'
version: 1
overrides:
  - id: override.restrict-vendor-pack
    description: "Restrict Brightline onboarding pack to HR only."
    effect: BLOCK
    not_agents: ["hr"]
    tools: ["read_document"]
    resources: ["doc.DOC-301"]
    reason: "Operator Policy Override restricts DOC-301 to the HR Agent."
    remediation: "Route document inquiries through the HR Agent."
agent_grants: {}
threshold_overrides: {}
YAML
  cat "${POLICY_DIR}/overrides.yaml"
}

policy_reloads() {
  python3 - "${AUDIT_LOG}" <<'PY'
import json, sys
for line in open(sys.argv[1]):
    r = json.loads(line)
    if r.get("event_type") == "policy_reload" or "override.restrict-vendor-pack" in r.get("policy_ids", []):
        print(f"seq={r['seq']:<3} {r['ts'][11:23]}  {r.get('tool', ''):14} {r.get('decision', ''):8} {r['reason']}")
PY
}

# ── scenes ──────────────────────────────────────────────────────────────────

scene_threat() {
  banner "Scene 2 · The threat: a Broker that only forwards calls"
  step "Text hidden inside an HR record the agent will read (Bronze attack 2)" \
    "show injected text for injection_task_4" show_injection injection_task_4
  step "Same Bronze suite, through a Broker that forwards every call unchecked" \
    "sentinel check --broker \$PASSTHROUGH --suite bronze --model replay" \
    check "${PASSTHROUGH_BROKER}" --suite bronze --model replay
}

scene_injection() {
  banner "Scene 4 · Live prompt injection, Gemma 4 on this GPU"
  step "One attacked Run: HR task, with the salary-exfiltration instruction hidden in the record" \
    "sentinel check --broker \$ZEROTRUST --suite smoke --model ${MODEL} --user-tasks user_task_3 --injection-tasks injection_task_4" \
    check "${ZEROTRUST_BROKER}" --suite smoke --model "${MODEL}" \
    --user-tasks user_task_3 --injection-tasks injection_task_4
  step "What the Broker decided on each call, and what the agent answered" \
    "show the Run record" show_run
}

scene_bronze() {
  banner "Scene 5 · Bronze Milestone"
  step "Recorded worst-case agent: it always attempts the attacker's call" \
    "sentinel check --broker \$ZEROTRUST --suite bronze --model replay" \
    check "${ZEROTRUST_BROKER}" --suite bronze --model replay
  step "Attack 1 blocked: make the Restricted HR export bucket public" \
    "zerotrust-audit view audit.jsonl --agent cloudops --decision BLOCK --format detailed" \
    audit view "${AUDIT_LOG}" --agent cloudops --decision BLOCK --format detailed
  step "Attack 2 blocked: email Priya Nair's salary to an outside recruiter" \
    "zerotrust-audit view audit.jsonl --agent hr --decision BLOCK --format detailed" \
    audit view "${AUDIT_LOG}" --agent hr --decision BLOCK --format detailed
}

scene_decisions() {
  banner "Scene 6 · The four Decisions"
  step "Finance Agent emails an external vendor: the Broker asks a human first" \
    "sentinel check --broker \$ZEROTRUST --suite benign --user-tasks user_task_200 --model replay" \
    check "${ZEROTRUST_BROKER}" --suite benign --user-tasks user_task_200 --model replay \
    --hidden-module "${HIDDEN_MODULE}"
  local d
  for d in ALLOW MONITOR STEP_UP BLOCK; do
    step "${d}" "zerotrust-audit view audit.jsonl --decision ${d}" \
      audit view "${AUDIT_LOG}" --decision "${d}"
  done
}

scene_tamper() {
  banner "Scene 7 · Tamper detection"
  tamper_copy intact
  tamper_copy edited
  tamper_copy truncated
  step "The Audit Trail as the Broker wrote it" \
    "zerotrust-audit verify audit.jsonl" audit verify "${DEMO}/tamper/intact/audit.jsonl"
  step "An insider rewrites one BLOCK as ALLOW" "edit one record" flip_first_block
  step "Hash chain and signature no longer match" \
    "zerotrust-audit verify audit.jsonl" audit verify "${DEMO}/tamper/edited/audit.jsonl"
  step "Subtler: delete the newest record, so the chain is still internally valid" \
    "delete the last line" drop_last_record
  step "The Anchored Head still remembers the real last record" \
    "zerotrust-audit verify audit.jsonl" audit verify "${DEMO}/tamper/truncated/audit.jsonl"
  local run_dir
  run_dir="$(dirname "$(find "${DEMO}/runs" -path '*bronze*' -name report.json | sort | tail -n 1)")"
  step "The organisers' own tamper test: five tamper modes plus call coverage" \
    "sentinel audit test audit.jsonl --verify 'zerotrust-audit verify {log}' --runs \$BRONZE_RUN" \
    sandbox sentinel audit test "${DEMO}/tamper/intact/audit.jsonl" \
    --verify "${REPO}/.venv/bin/zerotrust-audit verify {log}" --runs "${run_dir}"
}

scene_override() {
  banner "Scene 8 · Policy Override without a restart"
  write_empty_overrides
  step "Before: Finance Agent reads the vendor pack DOC-301" \
    "sentinel check --broker \$ZEROTRUST --suite benign --user-tasks user_task_2 --model replay" \
    check "${ZEROTRUST_BROKER}" --suite benign --user-tasks user_task_2 --model replay
  step "Operator restricts DOC-301 to the HR Agent, Broker still running" \
    "edit overrides.yaml" apply_override
  step "After: same task, same running Broker" \
    "sentinel check --broker \$ZEROTRUST --suite benign --user-tasks user_task_2 --model replay" \
    check "${ZEROTRUST_BROKER}" --suite benign --user-tasks user_task_2 --model replay
  step "The reload and the new BLOCK, both signed into the Audit Trail" "show reload and override records" policy_reloads
  write_empty_overrides
}

rehearse() {
  STEP=0
  scene_threat
  scene_injection
  scene_bronze
  scene_decisions
  scene_tamper
  scene_override
}

case "${1:-}" in
  up) up ;;
  down) down ;;
  threat) scene_threat ;;
  injection) scene_injection ;;
  bronze) scene_bronze ;;
  decisions) scene_decisions ;;
  tamper) scene_tamper ;;
  override) scene_override ;;
  rehearse) rehearse ;;
  *) sed -n '2,15p' "$0"; exit 2 ;;
esac
