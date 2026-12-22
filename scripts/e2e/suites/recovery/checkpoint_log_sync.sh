#!/usr/bin/env bash
# Live E2E suite for frankengit-checkpoint-log-sync-iq68j:
#   - AC 1: Generates >= 20 power-cut disk states per hash format (SHA-1 and
#     SHA-256) directly from the real `fg serve-http` syscall trace (random
#     subsets of checkpoint DB page writes + WAL as of its last sync before the
#     first DB page write) and verifies every state opens cleanly with readable
#     refs; when OLD_FG_BIN (0.4.10) is set, proves the same generator produces
#     unreadable/unopenable states on 0.4.10.
#   - AC 2: Verifies WAL sync precedes first DB page write for both shutdown
#     and live background auto-checkpoints.
#   - AC 3: Injects EIO on checkpoint WAL sync, verifies zero DB page writes
#     and clean retry recovery.
#   - AC 5: When OLD_FG_BIN is set, verifies 0.4.10 -> 0.4.13 upgrade and
#     records 0.4.13 -> 0.4.10 reverse open behavior.
#   - AC 8: Emits per-step NDJSON records with zero secret/repo-id leakage.
set -euo pipefail
# shellcheck source=../../oracle/suite.sh
. "$(dirname "${BASH_SOURCE[0]}")/../../oracle/suite.sh"

E2E_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
REPO_ROOT="$(cd "$E2E_ROOT/../.." && pwd -P)"
# shellcheck source=../../lib.sh
. "${FGE_LIB:-$E2E_ROOT/lib.sh}"

fge_init recovery-checkpoint-log-sync
fge_kind e2e-binary
fge_context bead frankengit-checkpoint-log-sync-iq68j
fge_context helper_runtime python3
fge_context git_version "$("$GIT_ORACLE_BIN" --version)"
fge_context non_claim 'Replays traced Linux syscalls of real fg serve-http and pinned stock Git on local loopback storage; does not pull hardware power plugs or test non-Linux filesystems.'

fge_phase setup
FG_BIN="${FG_BIN:-}"
if [ -z "$FG_BIN" ] && [ -n "${CARGO_TARGET_DIR:-}" ] && [ -x "${CARGO_TARGET_DIR}/debug/fg" ]; then
  FG_BIN="${CARGO_TARGET_DIR}/debug/fg"
fi

fge_assert_cmd CKPT-SYNC-001 'FG_BIN names a prebuilt executable fg binary' test -n "$FG_BIN" -a -x "$FG_BIN"
fge_assert_cmd CKPT-SYNC-002 'python3, strace, and pinned git oracle are available' \
  bash -c 'command -v python3 >/dev/null && command -v strace >/dev/null && test -x "$0"' "$GIT_ORACLE_BIN"
fge_context fg_digest "$(fge_digest_file "$FG_BIN")"

WORK="$(fge_tempdir recovery-checkpoint-log-sync)"
SUMMARY_REL="checkpoint_log_sync_summary.json"
NDJSON_REL="checkpoint_log_sync_receipts.ndjson"
SUMMARY_JSON="${FGE_ARTIFACT_DIR}/${SUMMARY_REL}"
NDJSON_LOG="${FGE_ARTIFACT_DIR}/${NDJSON_REL}"

OLD_ARGS=()
if [ -n "${OLD_FG_BIN:-}" ]; then
  fge_assert_cmd CKPT-SYNC-003 'OLD_FG_BIN names an executable previous fg binary' test -x "$OLD_FG_BIN"
  fge_context old_fg_digest "$(fge_digest_file "$OLD_FG_BIN")"
  OLD_ARGS=(--old-fg "$OLD_FG_BIN")
fi

fge_phase action
fge_run_timeout 600 checkpoint-log-sync-driver \
  env PYTHONDONTWRITEBYTECODE=1 python3 -IB "$REPO_ROOT/scripts/e2e/helpers/checkpoint_log_sync.py" \
    --fg "$FG_BIN" \
    "${OLD_ARGS[@]}" \
    --git-oracle "$GIT_ORACLE_BIN" \
    --work "$WORK/run" \
    --summary "$SUMMARY_JSON" \
    --ndjson "$NDJSON_LOG" \
    --states "${FGIT_IQ68J_STATES:-24}" || true
DRIVER_RC=$FGE_LAST_EXIT

if [ -f "$SUMMARY_JSON" ]; then
  fge_artifact "$SUMMARY_REL" checkpoint_log_sync_summary
fi
if [ -f "$NDJSON_LOG" ]; then
  fge_artifact "$NDJSON_REL" checkpoint_log_sync_receipts
fi

fge_phase assert
fge_assert_exit CKPT-SYNC-004 0 "$DRIVER_RC" \
  'dual-hash checkpoint log sync order, >=20 power-cut states per format, EIO retry, and upgrade checks passed'
fge_assert_file CKPT-SYNC-005 "$SUMMARY_JSON" 'checkpoint_log_sync_summary.json artifact emitted'
fge_assert_file CKPT-SYNC-006 "$NDJSON_LOG" 'checkpoint_log_sync_receipts.ndjson artifact emitted'

fge_phase teardown
fge_note checkpoint-log-sync-complete 'Completed dual-hash checkpoint WAL pre-sync, power-cut state replay, and EIO retry E2E checks.'
