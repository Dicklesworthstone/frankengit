#!/usr/bin/env bash
# Graceful drain helper for frankengit-http.service ExecStop.
# Writes the configured --stop-file so `fg serve-http --continuous` finishes
# in-flight sessions, emits `smart_http_drained`, and exits cleanly before
# systemd falls back to SIGTERM.
set -euo pipefail

stop_file="${1:-/run/frankengit/stop}"
main_pid="${2:-}"
timeout_secs="${FG_DRAIN_TIMEOUT_SECS:-30}"

mkdir -p "$(dirname "$stop_file")"
: > "$stop_file"

if [[ -n "$main_pid" && "$main_pid" =~ ^[0-9]+$ ]]; then
  deadline=$(( $(date +%s) + timeout_secs ))
  while kill -0 "$main_pid" 2>/dev/null; do
    if (( $(date +%s) >= deadline )); then
      echo "frankengit-http-stop: drain wait exceeded ${timeout_secs}s for pid ${main_pid}" >&2
      exit 1
    fi
    sleep 0.2
  done
  # Process has drained and exited; clear the stop sentinel so the next
  # `systemctl start` finds an absent `--stop-file` as required by StopFile::arm.
  unlink "$stop_file" 2>/dev/null || true
fi
