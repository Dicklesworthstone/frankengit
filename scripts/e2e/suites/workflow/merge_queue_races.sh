#!/usr/bin/env bash
# FG-083b: Merge-queue invalidation, concurrent enqueue race, policy-snapshot
# movement, cancellation, and reply-loss recovery campaign.
#
# Single-node release manifest row: `suites-workflow-merge_queue_races`
# Owner bead: `frankengit-fg083b-merge-queue-races-ipfh`
# Companion Rust Lab + FlatCombiner race matrix:
#   `crates/fgit-admission/tests/merge_queue_races.rs`
set -euo pipefail

E2E_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
REPO_ROOT="$(cd "$E2E_ROOT/../.." && pwd -P)"
# shellcheck source=../../lib.sh
. "${FGE_LIB:-$E2E_ROOT/lib.sh}"

fge_init workflow-merge-queue-races
fge_kind e2e-binary
fge_context bead frankengit-fg083b-merge-queue-races-ipfh
fge_context evidence_class fault_merge_queue_invalidation_and_races
fge_context rust_race_matrix crates/fgit-admission/tests/merge_queue_races.rs
fge_context non_claim 'Drives the real compiled fg binary across SHA-1 and SHA-256 through concurrent enqueue races, target-branch and policy-epoch candidate invalidation, queue reordering, dequeue cancellation, reply-loss idempotency recovery, and stock-git pack fsck verification; companion deterministic fgit-lab schedule permutations and FlatCombiner queue-head contention tests live in crates/fgit-admission/tests/merge_queue_races.rs and run in cargo test / ./scripts/verify.sh fast rather than spawning nested cargo builds inside this e2e-binary suite.'

fge_phase setup
: "${FG_BIN:?FG_BIN must name an executable compiled native fg binary}"
fge_assert_cmd FG-083B-001 'FG_BIN names an executable prebuilt fg binary' test -x "$FG_BIN"
fge_context fg_sha256 "$(fge_digest_file "$FG_BIN")"
fge_assert_file FG-083B-002 "$REPO_ROOT/crates/fgit-admission/tests/merge_queue_races.rs" \
  'companion Rust Lab + FlatCombiner merge-queue race matrix test file is present'

GIT_BIN=""
if [[ -n "${FGIT_ORACLE_ROOT:-}" && -x "${FGIT_ORACLE_ROOT}/installs/git-2.54.0/bin/git" ]]; then
  GIT_BIN="${FGIT_ORACLE_ROOT}/installs/git-2.54.0/bin/git"
elif command -v git >/dev/null 2>&1; then
  GIT_BIN="$(command -v git)"
fi
if [[ -n "$GIT_BIN" ]]; then
  fge_context git_version "$("$GIT_BIN" --version)"
fi

WORK="$(fge_tempdir merge-queue-races)"
REPORT_JSON="$FGE_ARTIFACT_DIR/merge_queue_races_report.json"

fge_phase action
unit_rc=0
fge_capture merge-queue-races-oracle-unit-tests \
  python3 -IB "$E2E_ROOT/helpers/test_workflow_merge_queue_races.py" -v \
  || unit_rc=$?
unit_err=""
if [[ -n "${FGE_LAST_STDERR_FILE:-}" && -f "${FGE_LAST_STDERR_FILE}" ]]; then
  fge_artifact "${FGE_LAST_STDERR_FILE}" merge-queue-races-unit-stderr
  unit_err="$(<"${FGE_LAST_STDERR_FILE}")"
fi

race_args=(
  python3 -IB "$E2E_ROOT/helpers/workflow_merge_queue_races.py"
  --fg "$FG_BIN"
  --work "$WORK/live"
  --out "$REPORT_JSON"
)
if [[ -n "$GIT_BIN" ]]; then
  race_args+=(--git "$GIT_BIN")
fi
race_rc=0
fge_capture merge-queue-races-live-campaign "${race_args[@]}" || race_rc=$?
if [[ -n "${FGE_LAST_STDERR_FILE:-}" && -f "${FGE_LAST_STDERR_FILE}" ]]; then
  fge_artifact "${FGE_LAST_STDERR_FILE}" merge-queue-races-live-stderr
fi

fge_phase assert
fge_assert_exit FG-083B-010 0 "$unit_rc" \
  'FG-083b race oracle unit tests (including planted stale-land & tie-break regressions) passed'
fge_assert_contains FG-083B-011 "$unit_err" 'OK' \
  'FG-083b race oracle unit suite reported OK'
fge_assert_exit FG-083B-020 0 "$race_rc" \
  'live real-fg SHA-1 and SHA-256 merge-queue race and invalidation campaign exited 0'
fge_assert_file FG-083B-021 "$REPORT_JSON" \
  'merge_queue_races_report.json artifact was produced'

if [[ -f "$REPORT_JSON" ]]; then
  fge_artifact "$REPORT_JSON" merge-queue-races-report
  fge_assert_cmd FG-083B-022 \
    'zero stale lands and exact named tie-break order [9, 7, 11] across SHA-1 and SHA-256' \
    jq -e '.oracle_ok == true and .formats.sha1.stale_lands == 0 and .formats.sha256.stale_lands == 0 and .formats.sha1.tie_break_order == [9,7,11] and .formats.sha256.tie_break_order == [9,7,11]' \
    "$REPORT_JSON"
  fge_assert_cmd FG-083B-023 \
    'concurrent enqueue race, target/policy invalidation, queue-only protection, and reply-loss recovery verified in both hash domains' \
    jq -e '.formats.sha1.wasted_checks_or_preparations >= 2 and .formats.sha256.wasted_checks_or_preparations >= 2 and .formats.sha1.reply_loss_recovered == true and .formats.sha256.reply_loss_recovered == true and .formats.sha1.key_reuse_refused == true and .formats.sha256.key_reuse_refused == true and .formats.sha1.direct_bypass_refused == true and .formats.sha256.direct_bypass_refused == true' \
    "$REPORT_JSON"
  fge_assert_cmd FG-083B-024 \
    'exported canonical packs verified via stock git fsck --full --strict in both SHA-1 and SHA-256' \
    jq -e '.formats.sha1.export_oracle.git_fsck_verified == true and .formats.sha256.export_oracle.git_fsck_verified == true' \
    "$REPORT_JSON"
fi

fge_phase teardown
