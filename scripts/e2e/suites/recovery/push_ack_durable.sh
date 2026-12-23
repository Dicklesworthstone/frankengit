#!/usr/bin/env bash
# e2e: frankengit-push-ack-before-durable-9kt0k per-commit WAL durability,
# synced-only power-cut reconstruction across push/merge/delete/approval/
# token-revocation/agent-settle, COMMIT-sync EIO ambiguity, kill -9 twin,
# and before/after 40-push alternating benchmark across SHA-1 and SHA-256.
set -euo pipefail
# shellcheck source=../../oracle/suite.sh
. "$(dirname "${BASH_SOURCE[0]}")/../../oracle/suite.sh"

E2E_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
REPO_ROOT="$(cd "$E2E_ROOT/../.." && pwd -P)"
# shellcheck source=../../lib.sh
. "${FGE_LIB:-$E2E_ROOT/lib.sh}"

fge_init recovery-push-ack-durable
fge_kind e2e-binary
fge_context bead frankengit-push-ack-before-durable-9kt0k
fge_context helper_runtime python3
fge_context git_version "$("$GIT_ORACLE_BIN" --version)"
fge_context non_claim 'Simulates POSIX-permitted power-cut disk states from real strace write/fsync/fdatasync traces on copies; does not cycle physical hardware power and does not claim multi-node replication (NEG-023).'

fge_phase setup
FG_BIN="${FG_BIN:-}"
if [[ -z "$FG_BIN" && -n "${CARGO_TARGET_DIR:-}" && -x "${CARGO_TARGET_DIR}/debug/fg" ]]; then
    FG_BIN="${CARGO_TARGET_DIR}/debug/fg"
fi
if [[ -z "$FG_BIN" || ! -x "$FG_BIN" ]]; then
    fge_fail PUSH-DUR-001 'FG_BIN must name an executable fg binary'
    exit 1
fi
fge_assert_cmd PUSH-DUR-001 'FG_BIN is executable' test -x "$FG_BIN"
fge_assert_cmd PUSH-DUR-002 'python3, strace, and pinned git oracle are available' \
    bash -c 'command -v python3 >/dev/null && command -v strace >/dev/null && test -x "$0"' "$GIT_ORACLE_BIN"
fge_context fg_digest "$(fge_digest_file "$FG_BIN")"

WORK="$(fge_tempdir push-ack-durable)"
NDJSON_REL="push_ack_durable.ndjson"
NDJSON="$FGE_ARTIFACT_DIR/$NDJSON_REL"
BENCH_REL="push_ack_durable_bench.json"
BENCH="$FGE_ARTIFACT_DIR/$BENCH_REL"
SHA="$(git -C "$REPO_ROOT" rev-parse HEAD 2>/dev/null || echo unknown)"

EXTRA_ARGS=()
BEFORE_BIN="${OLD_FG_BIN:-${BEFORE_FG_BIN:-}}"
if [[ -n "$BEFORE_BIN" && -x "$BEFORE_BIN" ]]; then
    EXTRA_ARGS+=(--before-fg "$BEFORE_BIN")
    fge_context before_fg_digest "$(fge_digest_file "$BEFORE_BIN")"
fi

fge_phase action
HELPER_RC=0
fge_capture push-ack-durable-run \
    python3 -IB "$E2E_ROOT/helpers/push_ack_durable.py" \
    --fg "$FG_BIN" \
    --git "$GIT_ORACLE_BIN" \
    --work "$WORK" \
    --ndjson "$NDJSON" \
    --bench-json "$BENCH" \
    --sha "$SHA" \
    "${EXTRA_ARGS[@]}" || HELPER_RC=$?

if [[ -f "$NDJSON" ]]; then
    fge_artifact "$NDJSON_REL" push_ack_durable_ndjson
fi
if [[ -f "$BENCH" ]]; then
    fge_artifact "$BENCH_REL" push_ack_durable_bench_json
fi

fge_phase assert
fge_assert_exit PUSH-DUR-003 0 "$HELPER_RC" 'all dual-hash push-ack-durable acceptance checks pass'
fge_assert_file PUSH-DUR-004 "$NDJSON" 'per-step NDJSON log exists and is non-empty'
