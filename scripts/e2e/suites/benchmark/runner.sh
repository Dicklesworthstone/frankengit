#!/usr/bin/env bash
set -euo pipefail
# Keep the benchmark driver alive long enough to drain its session-owning
# listeners and meter threads. A foreground Python process would defer Bash's
# signal trap until the entire campaign finished.
benchmark_cancel() {
  local sig=$1
  trap '' INT TERM HUP
  fge_context benchmark_status cancelled
  if [[ -n ${FGE_SPAWN_PIDS[*]:-} ]]; then
    fge_reap benchmark-driver TERM
  fi
  fge__on_signal "$sig"
}

benchmark_run() {
  local log=$1 rc=0
  shift
  fge_spawn benchmark-driver bash -c 'log=$1; shift; exec "$@" >"$log" 2>&1' \
    benchmark-driver "$log" env PYTHONDONTWRITEBYTECODE=1 python3 "$@"
  wait "$FGE_LAST_PID" || rc=$?
  fge_reap benchmark-driver
  if [[ $rc == 130 || $rc == 143 ]]; then
    fge_context benchmark_status cancelled
    exit "$rc"
  fi
  return "$rc"
}

trap 'benchmark_cancel INT' INT
trap 'benchmark_cancel TERM' TERM
trap 'benchmark_cancel HUP' HUP
if [[ ! ${PERF_TARGETS_STRICT:-0} =~ ^[01]$ ]]; then
  fge_die 'PERF_TARGETS_STRICT must be 0 or 1'
fi
