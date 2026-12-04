#!/usr/bin/env bash
# lock-ai 3-Agent Event-Driven Collaboration Demo (Zero LLM API Key Required)
#
# Demonstrates:
#   1. Seeding a temporary host git repository (never mutated by sandbox work)
#   2. Spinning up an isolated temporary `lockai daemon` on a free localhost port
#   3. Launching ONE locked sandbox (bwrap + Rust locksh-shim) using configs/agent-team-proxy.yaml
#      with 3 least-privilege sessions sharing /workspace and the internal bus:
#        - planner  (read-only workspace)
#        - coder    (read-write workspace)
#        - reviewer (read-only workspace + git.patch + emit.response)
#   4. Zero-CPU event-driven handoff via `lockctl bus watch --channel <ch> --once`:
#        planner --(plan)--> coder --(edit + commit + review)--> reviewer --(git patch + emit)--> operator
#   5. Operator inspection via `lockai diff`, `lockai outputs`, and `lockai metrics`
#   6. Clean sandbox teardown + verification that the host seed repo is untouched

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../../.." && pwd)"
POLICY_FILE="${POLICY_FILE:-${REPO_ROOT}/configs/agent-team-proxy.yaml}"

resolve_bin() {
  local name="$1"
  if [[ -x "${REPO_ROOT}/bin/${name}" ]]; then
    printf '%s\n' "${REPO_ROOT}/bin/${name}"
    return 0
  fi
  if command -v "${name}" >/dev/null 2>&1; then
    command -v "${name}"
    return 0
  fi
  return 1
}

find_free_port() {
  if command -v python3 >/dev/null 2>&1; then
    python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()'
    return 0
  fi
  # Fallback to a random unprivileged port if python3 is unavailable.
  printf '%d\n' $((20000 + RANDOM % 30000))
}

LOCKAI_BIN="$(resolve_bin lockai)" || {
  echo "error: lockai binary not found (run 'make build' from ${REPO_ROOT})" >&2
  exit 1
}
LOCKCTL_BIN="$(resolve_bin lockctl)" || {
  echo "error: lockctl binary not found (run 'make build' from ${REPO_ROOT})" >&2
  exit 1
}
SHIM_BIN="$(resolve_bin locksh-shim)" || {
  echo "error: locksh-shim binary not found (run 'make build' from ${REPO_ROOT})" >&2
  exit 1
}

if [[ ! -f "${POLICY_FILE}" ]]; then
  echo "error: policy file not found: ${POLICY_FILE}" >&2
  exit 1
fi

if ! command -v git >/dev/null 2>&1; then
  echo "error: git is required for this demo" >&2
  exit 1
fi

TMP_ROOT="$(mktemp -d -t lockai-collab-demo-XXXXXX)"
SEED_DIR="${TMP_ROOT}/seed-repo"
STATE_DIR="${TMP_ROOT}/state"
DAEMON_LOG="${TMP_ROOT}/daemon.log"
PORT="$(find_free_port)"
export LOCKAI_ADDR="http://127.0.0.1:${PORT}"

DAEMON_PID=""
SANDBOX_ID=""
SANDBOX_DESTROYED=0

cleanup() {
  local exit_code=$?
  if [[ -n "${SANDBOX_ID}" && "${SANDBOX_DESTROYED}" -eq 0 ]]; then
    "${LOCKAI_BIN}" sandbox destroy "${SANDBOX_ID}" >/dev/null 2>&1 || true
  fi
  if [[ -n "${DAEMON_PID}" ]]; then
    kill "${DAEMON_PID}" >/dev/null 2>&1 || true
    wait "${DAEMON_PID}" >/dev/null 2>&1 || true
  fi
  if [[ "${exit_code}" -ne 0 && -f "${DAEMON_LOG}" ]]; then
    echo "--- lockai daemon log (${DAEMON_LOG}) ---" >&2
    tail -n 40 "${DAEMON_LOG}" >&2 || true
  fi
  rm -rf "${TMP_ROOT}"
  exit "${exit_code}"
}
trap cleanup EXIT INT TERM

echo "=== lock-ai 3-Agent Event-Driven Collaboration Demo ==="
echo "  Repo root:   ${REPO_ROOT}"
echo "  Policy:      ${POLICY_FILE}"
echo "  Control API: ${LOCKAI_ADDR}"
echo

# ---------------------------------------------------------------------------
# Step 1: Seed a temporary host git repository
# ---------------------------------------------------------------------------
echo "[1/6] Seeding temporary host git repository at ${SEED_DIR}..."
mkdir -p "${SEED_DIR}"
if git init -b main "${SEED_DIR}" >/dev/null 2>&1; then
  :
else
  git init "${SEED_DIR}" >/dev/null
  git -C "${SEED_DIR}" checkout -b main >/dev/null
fi
git -C "${SEED_DIR}" config user.name "Demo Host"
git -C "${SEED_DIR}" config user.email "host@lockai.local"
printf 'Hello from host seed repo!\n' > "${SEED_DIR}/hello.txt"
git -C "${SEED_DIR}" add hello.txt
git -C "${SEED_DIR}" commit -m "chore: initial host seed commit" >/dev/null

SEED_HEAD_BEFORE="$(git -C "${SEED_DIR}" rev-parse HEAD)"
SEED_CONTENT_BEFORE="$(cat "${SEED_DIR}/hello.txt")"
echo "  Seed HEAD: ${SEED_HEAD_BEFORE}"
echo "  Seed file: ${SEED_CONTENT_BEFORE}"

# ---------------------------------------------------------------------------
# Start temporary lockai daemon on free port
# ---------------------------------------------------------------------------
echo
echo "[2/6] Starting temporary lockai daemon and creating locked sandbox (bwrap + locksh-shim)..."
"${LOCKAI_BIN}" daemon \
  --listen "127.0.0.1:${PORT}" \
  --state-dir "${STATE_DIR}" \
  --driver bwrap \
  --lockctl "${LOCKCTL_BIN}" \
  --shim "${SHIM_BIN}" \
  --policy "${POLICY_FILE}" \
  >"${DAEMON_LOG}" 2>&1 &
DAEMON_PID=$!

ready=0
for _ in $(seq 1 60); do
  if "${LOCKAI_BIN}" health >/dev/null 2>&1; then
    ready=1
    break
  fi
  if ! kill -0 "${DAEMON_PID}" >/dev/null 2>&1; then
    echo "error: lockai daemon exited prematurely" >&2
    exit 1
  fi
  sleep 0.25
done
if [[ "${ready}" -ne 1 ]]; then
  echo "error: timed out waiting for lockai daemon at ${LOCKAI_ADDR}" >&2
  exit 1
fi

SANDBOX_JSON="$("${LOCKAI_BIN}" sandbox create \
  --name collab-demo \
  --driver bwrap \
  --seed "${SEED_DIR}" \
  --policy "${POLICY_FILE}")"

if command -v python3 >/dev/null 2>&1; then
  SANDBOX_ID="$(printf '%s' "${SANDBOX_JSON}" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
else
  SANDBOX_ID="$(printf '%s\n' "${SANDBOX_JSON}" | sed -n 's/.*"id"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1)"
fi

if [[ -z "${SANDBOX_ID}" ]]; then
  echo "error: failed to parse sandbox ID from response: ${SANDBOX_JSON}" >&2
  exit 1
fi
echo "  Sandbox ready: ${SANDBOX_ID}"

# Spawn planner, coder, and reviewer inside the SAME locked sandbox.
"${LOCKAI_BIN}" session spawn --sandbox "${SANDBOX_ID}" --name planner  --role planner  -- /bin/sh >/dev/null
"${LOCKAI_BIN}" session spawn --sandbox "${SANDBOX_ID}" --name coder    --role coder    -- /bin/sh >/dev/null
"${LOCKAI_BIN}" session spawn --sandbox "${SANDBOX_ID}" --name reviewer --role reviewer -- /bin/sh >/dev/null
echo "  Spawned sessions: planner (RO), coder (RW), reviewer (RO + git.patch)"

# ---------------------------------------------------------------------------
# Step 3: Arm event-driven watchers in coder and reviewer (zero-CPU wait)
# ---------------------------------------------------------------------------
echo
echo "[3/6] Starting event-driven bus watchers in coder (channel: plan) and reviewer (channel: review)..."

CODER_PIPELINE="lockctl bus watch --channel plan --once && printf 'Hello from locked multi-agent team (edited by coder)!\n' >> /workspace/hello.txt && git -C /workspace -c safe.directory=/workspace -c user.name='Coder Agent' -c user.email='coder@lockai.local' commit -am 'feat: add multi-agent greeting' && lockctl bus pub --channel review --kind handoff 'hello.txt updated and committed locally; ready for review'"

REVIEWER_PIPELINE="lockctl bus watch --channel review --once && cat /workspace/hello.txt && lockctl git patch && lockctl emit --kind summary --title 'review-approved' '{\"status\":\"approved\",\"file\":\"hello.txt\",\"reviewed_by\":\"reviewer\"}' && lockctl bus pub --channel done --kind status 'review complete and summary emitted'"

"${LOCKAI_BIN}" session send -- "${SANDBOX_ID}/coder" "${CODER_PIPELINE}"
"${LOCKAI_BIN}" session send -- "${SANDBOX_ID}/reviewer" "${REVIEWER_PIPELINE}"

# Give both sessions a brief moment to block on `lockctl bus watch --once`.
sleep 0.6

# ---------------------------------------------------------------------------
# Step 4: Trigger handoff chain from planner -> coder -> reviewer
# ---------------------------------------------------------------------------
echo
echo "[4/6] Planner publishing task plan on channel 'plan' (triggers coder -> reviewer chain)..."
"${LOCKAI_BIN}" session send -- "${SANDBOX_ID}/planner" \
  "lockctl bus pub --channel plan --kind handoff 'Task: append greeting to /workspace/hello.txt, commit locally, and notify reviewer on channel review'"

# Wait for reviewer's emitted summary output to arrive on the host control plane.
handoff_done=0
for _ in $(seq 1 80); do
  OUTPUTS_JSON="$("${LOCKAI_BIN}" outputs "${SANDBOX_ID}" 2>/dev/null || true)"
  if [[ "${OUTPUTS_JSON}" == *"review-approved"* ]]; then
    handoff_done=1
    break
  fi
  sleep 0.25
done

if [[ "${handoff_done}" -ne 1 ]]; then
  echo "error: timed out waiting for reviewer to emit 'review-approved' summary" >&2
  echo "--- bus messages ---" >&2
  "${LOCKAI_BIN}" bus "${SANDBOX_ID}" >&2 || true
  echo "--- outputs ---" >&2
  "${LOCKAI_BIN}" outputs "${SANDBOX_ID}" >&2 || true
  exit 1
fi
echo "  Event-driven 3-agent handoff completed (planner -> coder -> reviewer)!"

# ---------------------------------------------------------------------------
# Step 5: Operator inspects diff, emitted outputs, and live metrics
# ---------------------------------------------------------------------------
echo
echo "[5/6] Operator inspection (lockai diff / lockai outputs / lockai metrics)..."

echo "--- lockai bus ${SANDBOX_ID} ---"
"${LOCKAI_BIN}" bus "${SANDBOX_ID}"

echo "--- lockai diff ${SANDBOX_ID} ---"
"${LOCKAI_BIN}" diff "${SANDBOX_ID}"

echo "--- lockai outputs ${SANDBOX_ID} ---"
"${LOCKAI_BIN}" outputs "${SANDBOX_ID}"

echo "--- lockai metrics ---"
"${LOCKAI_BIN}" metrics

# ---------------------------------------------------------------------------
# Step 6: Destroy sandbox cleanly and verify host seed repo was never mutated
# ---------------------------------------------------------------------------
echo
echo "[6/6] Destroying sandbox and verifying host seed repository integrity..."
"${LOCKAI_BIN}" sandbox destroy "${SANDBOX_ID}"
SANDBOX_DESTROYED=1

SEED_HEAD_AFTER="$(git -C "${SEED_DIR}" rev-parse HEAD)"
SEED_CONTENT_AFTER="$(cat "${SEED_DIR}/hello.txt")"
SEED_STATUS_AFTER="$(git -C "${SEED_DIR}" status --porcelain)"

if [[ "${SEED_HEAD_BEFORE}" != "${SEED_HEAD_AFTER}" ]]; then
  echo "error: host seed git HEAD changed (${SEED_HEAD_BEFORE} -> ${SEED_HEAD_AFTER})" >&2
  exit 1
fi
if [[ "${SEED_CONTENT_BEFORE}" != "${SEED_CONTENT_AFTER}" ]]; then
  echo "error: host seed hello.txt content changed" >&2
  exit 1
fi
if [[ -n "${SEED_STATUS_AFTER}" ]]; then
  echo "error: host seed working tree is dirty: ${SEED_STATUS_AFTER}" >&2
  exit 1
fi

echo "  Verified: host seed repo HEAD (${SEED_HEAD_AFTER}) and hello.txt are 100% untouched."
echo
echo "=== 3-Agent Event-Driven Collaboration Demo PASSED ==="
