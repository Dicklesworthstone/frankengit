#!/usr/bin/env bash
# FG-083b: Merge-queue invalidation, concurrent enqueue race, policy-snapshot
# movement, cancellation, and reply-loss recovery campaign.
#
# Single-node release manifest row: `suites-workflow-merge_queue_races`
# Owner bead: `frankengit-fg083b-merge-queue-races-ipfh`
# Companion Rust Lab + FlatCombiner race matrix:
#   `crates/fgit-admission/tests/merge_queue_races.rs`
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/../../oracle/suite.sh"

E2E_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
REPO_ROOT="$(cd "$E2E_ROOT/../.." && pwd -P)"
# shellcheck source=../../lib.sh
. "${FGE_LIB:-$E2E_ROOT/lib.sh}"

fge_init workflow-merge-queue-races
fge_context helper_runtime python3
fge_kind e2e-binary
fge_context bead frankengit-fg083b-merge-queue-races-ipfh
fge_context evidence_class fault_merge_queue_invalidation_and_races
fge_context rust_race_matrix crates/fgit-admission/tests/merge_queue_races.rs
fge_context non_claim 'Single-node trusted fixture execution only. Rust lab schedules and FlatCombiner contention run separately in fgit-admission.'

fge_phase setup
: "${FG_BIN:?FG_BIN must name an executable compiled native fg binary}"
fge_assert_cmd FG-083B-001 'FG_BIN names an executable prebuilt fg binary' test -x "$FG_BIN"
fge_context fg_sha256 "$(fge_digest_file "$FG_BIN")"
fge_assert_file FG-083B-002 "$REPO_ROOT/crates/fgit-admission/tests/merge_queue_races.rs" \
  'companion Rust Lab + FlatCombiner merge-queue race matrix test file is present'

GIT_BIN="$GIT_ORACLE_BIN"
fge_context git_version "$("$GIT_BIN" --version)"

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
race_args+=(--git "$GIT_BIN")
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
  check_report() {
    python3 -IB - "$REPORT_JSON" "$1" <<'PY'
import json, sys
with open(sys.argv[1], encoding="utf-8") as stream:
    report = json.load(stream)
def check(row):
    if sys.argv[2] == "order":
        return (report["oracle_ok"] is True and type(row["stale_lands"]) is int
                and row["stale_lands"] == 0 and row["tie_break_order"] == [9, 7, 11])
    if sys.argv[2] == "recovery":
        return (row["wasted_checks_or_preparations"] >= 2 and row["reply_loss_recovered"] is True
                and row["key_reuse_refused"] is True and row["direct_bypass_refused"] is True)
    if sys.argv[2] == "checks":
        spec, ff, fresh, old, rotated = row["workflow_checks"]
        land7, land9, land11 = row["landed_transactions"]
        return (spec["commit"] != fresh["commit"] == land9["target_after"]
                and ff["commit"] == land7["target_after"] == fresh["target_before"]
                and old["commit"] == rotated["commit"] == land11["target_after"]
                and old["publisher"] != rotated["publisher"]
                and old["policy_epoch"] < rotated["policy_epoch"])
    return sys.argv[2] == "export" and row["export_oracle"]["git_fsck_verified"] is True
sys.exit(0 if all(check(report["formats"][fmt]) for fmt in ("sha1", "sha256")) else 1)
PY
  }
  fge_assert_cmd FG-083B-022 \
    'zero stale lands and exact named tie-break order [9, 7, 11] across SHA-1 and SHA-256' \
    check_report order
  fge_assert_cmd FG-083B-023 \
    'concurrent enqueue race, target/policy invalidation, queue-only protection, and reply-loss recovery verified in both hash domains' \
    check_report recovery
  fge_assert_cmd FG-083B-024 \
    'exported canonical packs verified via stock git fsck --full --strict in both SHA-1 and SHA-256' \
    check_report export
  fge_assert_cmd FG-083B-025 \
    'the changed base requires a distinct tested merge and publisher rotation requires a new check on the same commit' \
    check_report checks
fi

fge_phase teardown
