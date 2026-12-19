#!/usr/bin/env bash
# Joint interrupted issue + backup recovery campaign (frankengit-arji).
#
# Drives the real shipped JS issue and backup CLIs against a real disposable
# native `fg` binary in both SHA-1 and SHA-256:
#   - Independent event comparator unit tests (wrong keys, stale outcomes,
#     missing drain, duplicate requests, right source paired with wrong exe);
#   - Independent operator discovery calibration (sorted file enumeration,
#     deliberately interrupted run + clean pinned `verify_js.mjs operator`);
#   - Issue reply held AFTER real native admission on a disposable server;
#   - Separate backup acquisition interruption and native verification
#     interruption with zero partial destination and zero leaked children;
#   - Post-restart status and exact resume using only supported durable
#     material, reconciling backed-up basis vs canonical Rust reads vs later
#     recovered decision at its own position;
#   - Clean control, unsent cancellation, denied grant, stale key body,
#     same-key retry, and missing root/unresolved evidence;
#   - Independent comparator verification and secret/canary redaction scan.
#
# Usage:
#   FG_BIN=/abs/path/to/fg FGE_NODE=/abs/path/to/node-26.8.1 \
#     FGIT_ORACLE_ROOT=/abs/path/to/oracle \
#     bash scripts/e2e/suites/operator/interrupted_issue_backup_recovery.sh
set -euo pipefail

E2E_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
REPO_ROOT="$(cd "$E2E_ROOT/../.." && pwd)"
# shellcheck source=../../lib.sh
. "${FGE_LIB:-$E2E_ROOT/lib.sh}"

fge_init operator-interrupted-issue-backup-recovery
fge_context helper_runtime python3
fge_kind e2e-binary
fge_context bead frankengit-arji
fge_context related_bead frankengit-root-doctrine-x2mv.4.59
fge_context evidence_class joint_interrupted_issue_and_backup_native_recovery
SOURCE_SHA="$(fge__git_revision "$REPO_ROOT")"
fge_context git_sha "$SOURCE_SHA"
fge_context non_claim 'Joint interrupted issue and backup recovery against one real disposable native fg binary and loopback TLS fixture in SHA-1 and SHA-256. Live admission and native evidence are kept strictly separate from fixture/unit discovery calibration. No independent-host durability or release-profile credit.'

# Register the test-only bearer token pattern so no log line ever exposes it.
fge_register_secret "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"

fge_phase setup
NODE="${FGE_NODE:-$(command -v node || true)}"
fge_assert_cmd ARJI-001 "Prebuilt FG_BIN, pinned Node, Python 3, and test-only OpenSSL are available" \
  bash -c 'test -n "$1" -a -x "$1" -a -n "$2" -a -x "$2" && command -v python3 >/dev/null && command -v openssl >/dev/null' _ "${FG_BIN:-}" "$NODE"
if [ -z "${FG_BIN:-}" ] || [ ! -x "$FG_BIN" ] || [ -z "$NODE" ] || [ ! -x "$NODE" ]; then
  exit 1
fi
FG_SHA="$(fge_digest_file "$FG_BIN")"
fge_context binary_sha256 "$FG_SHA"
EXPECTED_NODE="$(tr -d '[:space:]' < "$REPO_ROOT/tests/node-version")"
fge_context expected_node "$EXPECTED_NODE"

# 1. Unit-test the independent event comparator first.
fge_phase action
fge_capture oracle-unit env PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover \
  -s "$E2E_ROOT/selftests" -p 'test_operator_interrupted_recovery_oracle.py' -v || true
fge_assert_exit ARJI-002 0 "$FGE_LAST_EXIT" \
  "independent event comparator unit tests pass (wrong keys, stale outcomes, missing drain, duplicate requests, wrong executable)"

# 2. Verify pinned sandboxed Git oracle.
ORACLE="$E2E_ROOT/oracle/oracle.sh"
fge_capture oracle-verify "$ORACLE" verify git-2.54.0 || true
fge_assert_exit ARJI-003 0 "$FGE_LAST_EXIT" "pinned sandboxed Git 2.54.0 verifies"
if [ "$FGE_LAST_EXIT" -ne 0 ]; then exit 1; fi
fge_capture oracle-create "$ORACLE" create-run git-2.54.0 operator-interrupted-recovery || true
fge_assert_exit ARJI-004 0 "$FGE_LAST_EXIT" "isolated retained oracle run created"
if [ "$FGE_LAST_EXIT" -ne 0 ]; then exit 1; fi
IFS= read -r ORACLE_RUN < "$FGE_LAST_STDOUT_FILE"
fge_context oracle_run "$ORACLE_RUN"

WORK="$(fge_tempdir operator-interrupted-recovery)"
SUMMARY="$WORK/summary.json"

# 3. Run the joint live SHA-1 + SHA-256 interrupted issue + backup recovery campaign.
fge_run_timeout 720 campaign env PYTHONDONTWRITEBYTECODE=1 python3 "$E2E_ROOT/operator_interrupted_recovery.py" \
  --fg "$FG_BIN" --node "$NODE" --work "$ORACLE_RUN/work/campaign" \
  --oracle-run "$ORACLE_RUN" --summary "$SUMMARY" --source-sha "$SOURCE_SHA" || true
fge_assert_exit ARJI-005 0 "$FGE_LAST_EXIT" \
  "joint SHA-1 and SHA-256 interrupted issue + backup recovery campaign completed cleanly"

# 4. Run the independent event comparator against the retained summary & repo root!
fge_phase assert
fge_capture independent-oracle env PYTHONDONTWRITEBYTECODE=1 python3 "$E2E_ROOT/operator_interrupted_recovery_oracle.py" \
  --bundle "$SUMMARY" \
  --expected-source-sha "$SOURCE_SHA" \
  --expected-fg-sha256 "$FG_SHA" \
  --expected-node-version "$EXPECTED_NODE" \
  --repo-root "$REPO_ROOT" \
  --forbidden-secret "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd" || true
fge_assert_exit ARJI-006 0 "$FGE_LAST_EXIT" \
  "independent event comparator verified SHA-1/SHA-256 single-decision recovery, position separation, drains, controls, and discovery parity"

# 5. Explicitly verify per-format live assertions from the independently audited bundle.
check_field() {
  python3 - "$SUMMARY" "$1" <<'PY'
import json, sys
d = json.loads(open(sys.argv[1], encoding="utf-8").read())
cur = d
for part in sys.argv[2].split("."):
    cur = cur[part]
print("true" if cur is True else "false")
PY
}

for fmt in sha1 sha256; do
  fge_assert_eq "ARJI-$fmt-007" true "$(check_field "live_admission_and_native_evidence.formats.$fmt.held_issue_recovery.proxy_admitted_before_hold")" \
    "$fmt: held issue reply proven admitted natively before hold"
  fge_assert_eq "ARJI-$fmt-008" true "$(check_field "live_admission_and_native_evidence.formats.$fmt.held_issue_recovery.restored_basis_matches_canonical_at_basis")" \
    "$fmt: restored older backup basis matches canonical Rust read without later in-flight issue"
  fge_assert_eq "ARJI-$fmt-009" true "$(check_field "live_admission_and_native_evidence.formats.$fmt.held_issue_recovery.restored_post_recovery_contains_recovered_issue")" \
    "$fmt: post-recovery backup restore contains recovered issue decision"
  fge_assert_eq "ARJI-$fmt-010" true "$(check_field "live_admission_and_native_evidence.formats.$fmt.backup_interruption_recovery.acquisition_interruption.interrupted")" \
    "$fmt: backup acquisition interruption failed closed with zero partial destination"
  fge_assert_eq "ARJI-$fmt-011" true "$(check_field "live_admission_and_native_evidence.formats.$fmt.backup_interruption_recovery.native_verify_interruption.interrupted")" \
    "$fmt: backup native verification interruption failed closed with zero leaked children"
  fge_assert_eq "ARJI-$fmt-012" true "$(check_field "live_admission_and_native_evidence.formats.$fmt.controls.stale_key_body_refused_preserving_decision")" \
    "$fmt: stale key body refused while preserving original single decision"
  fge_assert_eq "ARJI-$fmt-014" true "$(check_field "live_admission_and_native_evidence.formats.$fmt.contention_retry.first_failure_retained_separately_and_retry_committed")" \
    "$fmt: contention first failure retained separately and refreshed retry committed once"
done

fge_assert_eq ARJI-013 true "$(check_field "fixture_and_unit_evidence.operator_discovery.clean_profile_ok")" \
  "independent operator discovery matched full pinned profile on the same revision"

if [ -f "$SUMMARY" ]; then fge_artifact "$SUMMARY" json; fi
if [ -f "$ORACLE_RUN/work/campaign/commands.jsonl" ]; then
  cp "$ORACLE_RUN/work/campaign/commands.jsonl" "$WORK/commands.jsonl"
  fge_artifact "$WORK/commands.jsonl" ndjson
fi
fge_phase teardown
