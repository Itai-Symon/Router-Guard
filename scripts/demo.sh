#!/usr/bin/env bash
#
# One-command interactive demo:
#   1. build router-guard if needed
#   2. create .venv on first run and install backend deps
#   3. start the backend on :8000
#   4. run router-guard once against samples/mixed.pcap (shows the full output)
#   5. loop that pcap every REPLAY_INTERVAL seconds so the dashboard keeps
#      ticking.  Edits made to the watchlist from the dashboard UI take
#      effect on the next iteration (router-guard re-fetches at each start).
#   6. Ctrl-C stops everything cleanly.
#
# Usage:
#   scripts/demo.sh            # offline demo against the sample pcap
#   scripts/demo.sh -i en0     # live capture (will sudo router-guard)
#
set -euo pipefail

cd "$(dirname "$0")/.."

PORT="${PORT:-8000}"
BASE="http://127.0.0.1:${PORT}"
REPLAY_INTERVAL="${REPLAY_INTERVAL:-4}"
BACKEND_LOG="${BACKEND_LOG:-/tmp/router-guard-backend.log}"

BACKEND_PID=""
LOOP_PID=""

# ── Cleanup ──────────────────────────────────────────────────────────────
# Ctrl-C delivers SIGINT to the whole foreground process group, so uvicorn
# and the replay loop are already unwinding by the time this runs.  We just
# wait briefly for them to finish, then SIGKILL anything still alive, and
# silence bash's job-done notifications on the way out.
cleanup() {
  local rc=$?
  trap - EXIT INT TERM
  echo ""
  echo "▸ stopping backend"

  local waited=0
  while [ $waited -lt 20 ]; do   # up to 2 s
    local alive=0
    [ -n "${BACKEND_PID}" ] && kill -0 "${BACKEND_PID}" 2>/dev/null && alive=1
    [ -n "${LOOP_PID}"    ] && kill -0 "${LOOP_PID}"    2>/dev/null && alive=1
    [ $alive -eq 0 ] && break
    sleep 0.1
    waited=$((waited + 1))
  done

  for pid in "${LOOP_PID}" "${BACKEND_PID}"; do
    if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
      kill -KILL "$pid" 2>/dev/null || true
    fi
  done

  # Reap in a subshell so bash's "Terminated: 15" job notifications don't
  # print on the way out.
  { wait "${LOOP_PID}"    2>/dev/null; } 2>/dev/null || true
  { wait "${BACKEND_PID}" 2>/dev/null; } 2>/dev/null || true

  # Ctrl-C and SIGTERM are clean shutdowns for a demo; translate 128+sig
  # exit codes to 0 so `make demo` doesn't print "Error 130".  Preserve
  # genuine error codes (e.g. backend failed to start).
  if [ "$rc" -ge 128 ]; then rc=0; fi
  exit "$rc"
}
trap cleanup EXIT INT TERM

# ── Build router-guard if needed ─────────────────────────────────────────
if [ ! -x ./router-guard ] || [ src/main.c -nt ./router-guard ]; then
  echo "▸ building router-guard"
  make >/dev/null
fi

# ── Set up venv on first run ─────────────────────────────────────────────
if [ ! -d .venv ]; then
  echo "▸ creating .venv and installing backend deps"
  python3 -m venv .venv
  .venv/bin/pip install -q --upgrade pip
  .venv/bin/pip install -q -r backend/requirements.txt
fi

# ── Start backend ────────────────────────────────────────────────────────
# --timeout-graceful-shutdown 1 keeps SSE from stalling shutdown.  All
# uvicorn output (including its SIGINT-cancel messages) goes to a logfile
# so the terminal stays clean.
echo "▸ starting backend on ${BASE}  (log: ${BACKEND_LOG})"
.venv/bin/uvicorn backend.app:app \
    --port "${PORT}" --log-level warning \
    --timeout-graceful-shutdown 1 \
    > "${BACKEND_LOG}" 2>&1 &
BACKEND_PID=$!

# Wait for the backend to answer /domains — up to ~5 s.  Silent while
# retrying (stderr suppressed so the user doesn't see connection-refused).
for _ in $(seq 1 50); do
  if curl -fs -o /dev/null "${BASE}/domains" 2>/dev/null; then break; fi
  sleep 0.1
done
if ! curl -fs -o /dev/null "${BASE}/domains" 2>/dev/null; then
  echo "backend did not come up on ${BASE} — see ${BACKEND_LOG}" >&2
  exit 1
fi

echo ""
echo "  ┌──────────────────────────────────────────────────────────────┐"
echo "  │  Dashboard: ${BASE}/                           │"
echo "  │  Open it in a browser — alerts will appear live and you can  │"
echo "  │  edit the watchlist on the right to see the effect.          │"
echo "  └──────────────────────────────────────────────────────────────┘"
echo ""

# ── Run router-guard once (verbose) ──────────────────────────────────────
if [ "$#" -gt 0 ]; then
  # Caller passed flags (e.g. -i en0) → live mode. No replay loop; the
  # interface is the traffic source and we just run one long-lived
  # router-guard.  Needs root.
  echo "▸ live mode: sudo ./router-guard $*"
  sudo ./router-guard "$@" -D "${BASE}/domains" -u "${BASE}/alert"
  exit 0
fi

echo "▸ first run against samples/mixed.pcap:"
./router-guard -r samples/mixed.pcap \
    -D "${BASE}/domains" -u "${BASE}/alert"

# ── Replay loop ──────────────────────────────────────────────────────────
echo ""
echo "▸ replaying samples/mixed.pcap every ${REPLAY_INTERVAL}s so the"
echo "  dashboard stays live. Edit the watchlist in the UI to add/remove"
echo "  domains — changes take effect on the next iteration."
echo "  Press Ctrl-C to stop."
echo ""

(
  # Clean exit on INT/TERM so bash doesn't print "Terminated: 15" when the
  # user hits Ctrl-C.
  trap 'exit 0' INT TERM
  while sleep "${REPLAY_INTERVAL}"; do
    ./router-guard -r samples/mixed.pcap \
        -D "${BASE}/domains" -u "${BASE}/alert" \
        >/dev/null 2>&1 || true
  done
) &
LOOP_PID=$!

# Wait on the backend; Ctrl-C hits the whole process group, trap does the rest.
wait "${BACKEND_PID}"
