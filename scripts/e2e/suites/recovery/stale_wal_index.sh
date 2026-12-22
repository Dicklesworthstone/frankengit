#!/usr/bin/env bash
# e2e: frankengit-stale-wal-index-owayu lock-guarded first-opener -shm rebuild
# and read-only stale-shm detection across SHA-1 and SHA-256.
set -euo pipefail
# shellcheck source=../../oracle/suite.sh
. "$(dirname "${BASH_SOURCE[0]}")/../../oracle/suite.sh"

E2E_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
REPO_ROOT="$(cd "$E2E_ROOT/../.." && pwd -P)"
# shellcheck source=../../lib.sh
. "${FGE_LIB:-$E2E_ROOT/lib.sh}"

fge_init recovery-stale-wal-index
fge_kind e2e-binary
fge_context bead frankengit-stale-wal-index-owayu
fge_context helper_runtime python3
fge_context git_version "$("$GIT_ORACLE_BIN" --version)"
fge_context non_claim 'Simulates POSIX-permitted power-cut states on disk copies with stale, empty, or torn -shm and -wal-cert sidecars; does not cycle physical power.'

fge_phase setup
FG_BIN="${FG_BIN:-}"
if [[ -z "$FG_BIN" && -n "${CARGO_TARGET_DIR:-}" && -x "${CARGO_TARGET_DIR}/debug/fg" ]]; then
    FG_BIN="${CARGO_TARGET_DIR}/debug/fg"
fi
if [[ -z "$FG_BIN" || ! -x "$FG_BIN" ]]; then
    fge_fail STALE-WAL-001 'FG_BIN must name an executable fg binary'
    exit 1
fi
fge_assert_cmd STALE-WAL-001 'FG_BIN is executable' test -x "$FG_BIN"
fge_assert_cmd STALE-WAL-002 'python3 and pinned git oracle are available' \
    bash -c 'command -v python3 >/dev/null && test -x "$0"' "$GIT_ORACLE_BIN"
fge_context fg_digest "$(fge_digest_file "$FG_BIN")"

WORK="$(fge_tempdir stale-wal-index)"
NDJSON_REL="stale_wal_index.ndjson"
NDJSON="$FGE_ARTIFACT_DIR/$NDJSON_REL"
SHA="$(git -C "$REPO_ROOT" rev-parse HEAD 2>/dev/null || echo unknown)"

EXTRA_ARGS=()
BEFORE_BIN="${OLD_FG_BIN:-${BEFORE_FG_BIN:-}}"
if [[ -n "$BEFORE_BIN" && -x "$BEFORE_BIN" ]]; then
    EXTRA_ARGS+=(--before-fg "$BEFORE_BIN")
    fge_context before_fg_digest "$(fge_digest_file "$BEFORE_BIN")"
fi

fge_phase action
HELPER_RC=0
fge_capture stale-wal-index-run \
    python3 -IB "$E2E_ROOT/helpers/stale_wal_index.py" \
    --fg "$FG_BIN" \
    --git "$GIT_ORACLE_BIN" \
    --work "$WORK" \
    --ndjson "$NDJSON" \
    --sha "$SHA" \
    "${EXTRA_ARGS[@]}" || HELPER_RC=$?

if [[ -f "$NDJSON" ]]; then
    fge_artifact "$NDJSON_REL" stale_wal_index_ndjson
fi

fge_phase assert
fge_assert_exit STALE-WAL-003 0 "$HELPER_RC" 'all dual-hash stale-wal-index acceptance checks pass'
fge_assert_file STALE-WAL-004 "$NDJSON" 'per-step NDJSON log exists and is non-empty'
