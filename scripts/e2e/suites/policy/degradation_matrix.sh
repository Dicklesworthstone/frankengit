#!/usr/bin/env bash
# e2e: FG-088 degradation-matrix conformance lane (suites/policy/degradation_matrix.sh).
# Owner bead: frankengit-fg088-degradation-matrix-3rvu
#
# Proves ARCHITECTURE.md section 20's 12-row degradation matrix as a load-bearing
# whole across BOTH embedded (single-node) and hosted (serve-http) profiles and
# BOTH SHA-1 and SHA-256 hash domains, emits per-row NDJSON verdicts (DEG-001..DEG-012),
# and proves a seeded over-permissive rule (`canonical_mutation` under
# `authority_unavailable`) is caught.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/../../oracle/suite.sh"

E2E_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
REPO_ROOT="$(cd "$E2E_ROOT/../.." && pwd)"
# shellcheck source=/dev/null
. "${FGE_LIB:-$E2E_ROOT/lib.sh}"

fge_init policy-degradation-matrix
fge_context helper_runtime python3
fge_kind e2e-binary
fge_context bead frankengit-fg088-degradation-matrix-3rvu
fge_context evidence_class degradation_matrix_conformance
fge_context rust_conformance_policy crates/fgit-policy/tests/degradation_matrix.rs
fge_context rust_conformance_node crates/fgit-node/tests/degradation_matrix.rs
fge_context non_claim 'Drives 3-way ARCHITECTURE.md §20 / registries/degradation_modes.tsv / fgit-policy::degradation parity, planted over-permissive negative controls, and live real-fg embedded + loopback serve-http fault-injection probes across SHA-1 and SHA-256; full subsystem-level Rust fault-injection tests (fgit-atp-git, fgit-graph refinement, fgit-statistics PolicyGate, fgit-runner WorkflowPlan, fgit-release UnavailableTargetStep, fgit-verified-read HeadChainFloor, fgit-node RaptorQ repair) run in cargo test via crates/fgit-node/tests/degradation_matrix.rs and crates/fgit-policy/tests/degradation_matrix.rs rather than spawning nested cargo builds inside this e2e-binary suite.'

fge_phase setup
fge_assert_cmd FG-088-PREBUILT 'FG_BIN names an executable prebuilt fg binary' test -x "${FG_BIN:-}"
if [[ -z "${FG_BIN:-}" || ! -x "$FG_BIN" ]]; then
    fge_die 'FG_BIN must name an executable prebuilt fg binary'
fi
fge_context fg_sha256 "$(fge_digest_file "$FG_BIN")"

GIT_BIN="$GIT_ORACLE_BIN"
fge_context git_version "$("$GIT_BIN" --version)"

fge_assert_file FG-088-REGISTRY "$REPO_ROOT/registries/degradation_modes.tsv"
fge_assert_file FG-088-RUST-POLICY "$REPO_ROOT/crates/fgit-policy/tests/degradation_matrix.rs"
fge_assert_file FG-088-RUST-NODE "$REPO_ROOT/crates/fgit-node/tests/degradation_matrix.rs"

WORK="$(fge_tempdir policy-degradation-matrix)"
REPORT="$WORK/degradation_matrix_report.json"
fge_preserve "$WORK" 'degradation-matrix live stores, reports, and negative-control traces'

fge_phase action
fge_run_timeout 120 degradation-matrix-unit-tests \
    python3 -IB "$E2E_ROOT/helpers/test_policy_degradation_matrix.py" -v || true
UNIT_EXIT="$FGE_LAST_EXIT"
UNIT_STDERR="$FGE_LAST_STDERR"
if [[ -f "$UNIT_STDERR" ]]; then
    fge_artifact "$UNIT_STDERR" degradation-matrix-unit-stderr
fi

fge_run_timeout 600 degradation-matrix-live-campaign \
    python3 -IB "$E2E_ROOT/helpers/policy_degradation_matrix.py" \
    --repo-root "$REPO_ROOT" \
    --fg "$FG_BIN" \
    --git "$GIT_BIN" \
    --work "$WORK/live" \
    --out "$REPORT" || true
LIVE_EXIT="$FGE_LAST_EXIT"
LIVE_STDERR="$FGE_LAST_STDERR"
if [[ -f "$LIVE_STDERR" ]]; then
    fge_artifact "$LIVE_STDERR" degradation-matrix-live-stderr
fi

fge_phase assert
fge_assert_exit FG-088-UNIT-EXIT 0 "$UNIT_EXIT" \
    'FG-088 oracle unit tests (3-way parity + planted over-permissive negatives) passed'
fge_assert_exit FG-088-LIVE-EXIT 0 "$LIVE_EXIT" \
    'FG-088 live real-fg embedded + hosted degradation matrix campaign exited 0'
fge_assert_file FG-088-REPORT "$REPORT"
if [[ -f "$REPORT" ]]; then
    fge_artifact "$REPORT" degradation_matrix_report
fi

fge_assert_cmd FG-088-NEG-OVERPERMISSIVE \
    'seeded over-permissive, hosted-only, missing-row, missing-suite, and 0-test-rs negative controls caught' \
    python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); nc=d["negative_controls"]; assert nc["over_permissive_caught"] and nc["hosted_only_caught"] and nc["missing_row_caught"] and nc["missing_suite_caught"] and nc["zero_test_rs_caught"], nc' \
    "$REPORT"

for row_id in DEG-001 DEG-002 DEG-003 DEG-004 DEG-005 DEG-006 DEG-007 DEG-008 DEG-009 DEG-010 DEG-011 DEG-012; do
    fge_assert_cmd "FG-088-$row_id" \
        "degradation row $row_id verified honestly across single-node embedded & hosted profiles in SHA-1 and SHA-256" \
        python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); rid=sys.argv[2]; ok={"pass","not_applicable_single_node"}; assert all(d["domains"][f]["rows"][rid][p] in ok for f in ("sha1","sha256") for p in ("embedded","hosted")) and all(d["domains"][f]["rows"][rid]["embedded"]=="pass" or d["domains"][f]["rows"][rid]["hosted"]=="pass" for f in ("sha1","sha256")) and all(d["domains"][f]["rows"][rid]["fault_induced"] is True for f in ("sha1","sha256")), (rid, d["domains"]["sha1"]["rows"].get(rid), d["domains"]["sha256"]["rows"].get(rid))' \
        "$REPORT" "$row_id"
done

fge_phase teardown
