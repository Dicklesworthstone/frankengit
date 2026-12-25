#!/usr/bin/env bash
# Dual-hash real-binary E2E campaign for frankengit-http-idle-connection-lockout-sd5kt (AC 1, 2, 3, 5, 6, 8).
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/../../oracle/suite.sh"

E2E_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
# shellcheck source=../../lib.sh
. "${FGE_LIB:-$E2E_ROOT/lib.sh}"

fge_init transport-http-idle-connection-lockout
fge_kind e2e-binary
fge_context helper_runtime python3
fge_context bead frankengit-http-idle-connection-lockout-sd5kt
fge_context evidence_class e2e_binary_transport_dos
fge_context git_version "$("$GIT_ORACLE_BIN" --version)"
fge_context acceptance 'AC1/2/3/5/6/8: 64 idle sockets, slow-loris 1B/s sockets, pre-head pool overflow, and trusted-proxy saturation never lock out Git ls-remote/clone/push (<2s); split head and slow body > head_timeout succeed; stop-file drains cleanly'
fge_context non_claim 'Drives the real prebuilt fg binary and pinned stock Git on loopback across SHA-1 and SHA-256; injected EMFILE/ConnectionAborted listener tests live in Rust unit/integration tests.'

fge_phase setup
FG_BIN="${FG_BIN:-}"
if [ -z "$FG_BIN" ] && [ -n "${CARGO_TARGET_DIR:-}" ] && [ -x "${CARGO_TARGET_DIR}/debug/fg" ]; then
  FG_BIN="${CARGO_TARGET_DIR}/debug/fg"
fi
fge_assert_cmd IDLE-LOCKOUT-001 'FG_BIN names a prebuilt executable fg binary' test -n "$FG_BIN" -a -x "$FG_BIN"
fge_assert_cmd IDLE-LOCKOUT-002 'python3 and pinned git oracle are available' \
  bash -c 'command -v python3 >/dev/null && test -x "$1"' _ "$GIT_ORACLE_BIN"
fge_context fg_digest "$(fge_digest_file "$FG_BIN")"

WORK="$(fge_tempdir transport-http-idle-connection-lockout)"
NDJSON_LOG="${FGE_ARTIFACT_DIR}/http_idle_connection_lockout.ndjson"

fge_phase action
fge_capture idle-lockout-driver \
  env PYTHONDONTWRITEBYTECODE=1 python3 -IB "$E2E_ROOT/helpers/http_idle_connection_lockout.py" \
    --fg "$FG_BIN" \
    --git-oracle "$GIT_ORACLE_BIN" \
    --work "$WORK" \
    --ndjson "$NDJSON_LOG" || true
RC=$FGE_LAST_EXIT
OUT=$FGE_LAST_STDOUT

fge_phase assert
fge_assert_eq IDLE-LOCKOUT-003 0 "$RC" 'HTTP idle-connection & slow-loris lockout E2E passed across SHA-1 and SHA-256'
fge_assert_contains IDLE-LOCKOUT-004 "$OUT" '"status": "ok"' 'summary reports ok'
fge_assert_cmd IDLE-LOCKOUT-005 'NDJSON log contains all 10 SHA-1 + SHA-256 campaign records' \
  bash -c 'test "$(wc -l < "$1")" -ge 10' _ "$NDJSON_LOG"

fge_phase teardown
fge_note summary 'verified 64 idle connections, 72 over-pool eviction, 16 slow-loris 1B/s sockets, split head + slow body > head_timeout, stop-file drain with open idle sockets, and trusted-proxy saturation with Prometheus metrics across SHA-1 and SHA-256'
