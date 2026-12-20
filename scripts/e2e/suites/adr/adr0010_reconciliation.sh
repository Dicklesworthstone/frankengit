#!/usr/bin/env bash
# =============================================================================
# e2e: ADR-0010 Reconciliation & Zero-Branch Nightly Qualification
#      suites/adr/adr0010_reconciliation.sh
# Owner bead: frankengit-root-doctrine-x2mv.4.84
#
# Verifies:
#   1. docs/ADR-0010-NIGHTLY-ADVANCEMENT-CADENCE.md reconciles with AGENTS.md
#      Standing Policy (Always on main, Never Git Worktrees), plus planted
#      side-branch contradiction detection.
#   2. Zero hardcoded dated nightly-YYYY-MM-DD literals in production Rust
#      sources (crates/*/src/**/*.rs) or ops/dsr/build-single-node-rc.sh,
#      plus planted literal detection.
#   3. Mechanical bootstrap-link coupling (scripts/check_toolchain_bootstrap_links.sh)
#      on the live repo, a clean zero-branch candidate export, and a planted
#      mismatch refusal (exit 3).
#   4. Real isolated zero-branch qualification comparing the pinned nightly
#      (rust-toolchain.toml) against an installed dated nightly candidate:
#      rustc/cargo metadata, A/A + A/B timings, fgit-types unit tests, CLM-007
#      8/8 compiler domain matrix replay, canonical-byte determinism parity
#      across toolchains, exact [workspace.lints] Clippy, rustfmt parity,
#      explicit pinned rollback, and NEG-059 negative-evidence binding when
#      candidate lint regressions hold the pin.
# =============================================================================
set -euo pipefail

SUITE_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
REPO_ROOT=$(cd "$SUITE_DIR/../../../.." && pwd)
# shellcheck source=/dev/null
. "$REPO_ROOT/scripts/e2e/lib.sh"

fge_init adr-adr0010-reconciliation
fge_context helper_runtime python3
fge_kind cargo-test-wrapper
fge_context bead frankengit-root-doctrine-x2mv.4.84
fge_context related_bead frankengit-nightly-advancement-50crate-fallout-pgej
fge_context evidence_class adr0010_reconciliation
fge_context non_claim "Isolated zero-branch multi-toolchain qualification over ADR-0010 reconciliation, production+scripts hardcoded-pin audit, bootstrap-link coupling, CLM-007 8/8 domain replay, fgit-types/fgit-deflate canonical-byte determinism, exact [workspace.lints] Clippy, rustfmt parity, and pinned rollback; moving rust-toolchain.toml on main still requires the separate pin-bump + CLM-007 re-binding commit in x2mv.4.84."

fge_phase setup
WORK_DIR=$(fge_tempdir adr0010-reconciliation)
OUT_DIR="$WORK_DIR/out"
HELPER="$REPO_ROOT/scripts/e2e/helpers/adr0010_reconciliation.py"
UNIT_TEST="$REPO_ROOT/scripts/e2e/helpers/test_adr0010_reconciliation.py"
MAX_PROBE_WALL_SECONDS="${MAX_PROBE_WALL_SECONDS:-600}"

fge_phase assert
fge_assert_file ADR0010-HELPER "$HELPER"
fge_assert_file ADR0010-UNIT-TEST "$UNIT_TEST"

fge_step helper-unit-tests
if PYTHONPATH="$REPO_ROOT" python3 -B -m unittest scripts/e2e/helpers/test_adr0010_reconciliation.py >"$WORK_DIR/unit.out" 2>&1; then
  fge_pass ADR0010-HELPER-UNIT "helper unit tests passed"
else
  fge_fail ADR0010-HELPER-UNIT "helper unit tests failed: $(cat "$WORK_DIR/unit.out")"
fi

fge_step isolated-qualification
DRIVER_RC=0
python3 -B "$HELPER" --repo-root "$REPO_ROOT" --out-dir "$OUT_DIR" --max-wall-seconds "$MAX_PROBE_WALL_SECONDS" >"$WORK_DIR/driver.json" 2>"$WORK_DIR/driver.err" || DRIVER_RC=$?
if [ "$DRIVER_RC" -eq 0 ]; then
  fge_pass ADR0010-DRIVER-EXIT "isolated zero-branch qualification driver exited 0"
elif [ "$DRIVER_RC" -eq 3 ]; then
  fge_unsupported ADR0010-DRIVER-EXIT "candidate dated nightly not installed on host (typed refusal exit 3)"
  fge_phase teardown
  exit 0
else
  fge_fail ADR0010-DRIVER-EXIT "qualification driver failed (rc=$DRIVER_RC): $(cat "$WORK_DIR/driver.err")"
fi

fge_assert_file ADR0010-REPORT "$OUT_DIR/report.json"
fge_assert_file ADR0010-NDJSON "$OUT_DIR/qualification.ndjson"

jq_field() {
  python3 -B - "$OUT_DIR/report.json" "$1" <<'PY'
import json, sys
data = json.load(open(sys.argv[1], encoding="utf-8"))
cur = data
for part in sys.argv[2].split("."):
    cur = cur[part]
if isinstance(cur, bool):
    print("true" if cur else "false")
elif isinstance(cur, (list, dict)):
    print(len(cur))
else:
    print(cur)
PY
}

PINNED_TC=$(jq_field pinned_toolchain)
CAND_TC=$(jq_field candidate_toolchain)
DISP=$(jq_field disposition)
fge_field pinned_toolchain "$PINNED_TC"
fge_field candidate_toolchain "$CAND_TC"
fge_field disposition "$DISP"

fge_assert_eq ADR0010-ZERO-BRANCH "true" "$(jq_field zero_branch_invariant)" "zero git branches or worktrees created"
fge_assert_eq ADR0010-DOC-CLEAN "0" "$(jq_field adr0010_errors)" "ADR-0010 has zero Standing Policy contradictions"
fge_assert_eq ADR0010-DOC-PLANTED "true" "$(jq_field planted_adr0010_errors_detected)" "planted branch-mandate contradiction detected"
fge_assert_eq ADR0010-PROD-CLEAN "0" "$(jq_field production_hardcoded_nightly_hits)" "zero hardcoded dated nightly literals in production code"
fge_assert_eq ADR0010-PROD-PLANTED "true" "$(jq_field planted_production_hit_detected)" "planted hardcoded production nightly literal detected"
fge_assert_eq ADR0010-BOOT-LIVE "0" "$(jq_field bootstrap.live_exit)" "live bootstrap-links preflight passes"
fge_assert_eq ADR0010-BOOT-CAND "0" "$(jq_field bootstrap.candidate_clean_exit)" "clean candidate bootstrap-links export passes"
fge_assert_eq ADR0010-BOOT-PLANTED "3" "$(jq_field bootstrap.planted_mismatch_exit)" "planted bootstrap-links URL mismatch refused with exit 3"
fge_assert_eq ADR0010-CLM007-OLD "8" "$(jq_field passes.pinned_aa_1.clm007_passed)" "pinned toolchain passes CLM-007 8/8"
fge_assert_eq ADR0010-CLM007-CAND "8" "$(jq_field passes.candidate_b.clm007_passed)" "candidate toolchain passes CLM-007 8/8"
fge_assert_eq ADR0010-DETERMINISM "true" "$(jq_field determinism_parity)" "canonical-byte determinism SHA-256 identical across pinned A/A, candidate, and rollback"
fge_assert_eq ADR0010-CLIPPY-PINNED "true" "$(jq_field pinned_clippy_clean)" "pinned toolchain passes exact workspace Clippy lints before and after rollback"
fge_assert_eq ADR0010-ROLLBACK-CLM007 "8" "$(jq_field passes.rollback_pinned.clm007_passed)" "rollback to pinned toolchain passes CLM-007 8/8"
fge_assert_eq ADR0010-RUSTFMT-CAND "0" "$(jq_field passes.candidate_b.rustfmt_exit)" "candidate rustfmt introduces zero formatting regressions on fgit-types/fgit-deflate"

if [ "$(jq_field candidate_clippy_regression_detected)" = "true" ]; then
  fge_assert_eq ADR0010-NEG059-LEDGER "true" "$(jq_field neg059_recorded.in_ledger)" "candidate regression recorded in NEGATIVE_EVIDENCE_LEDGER.md (NEG-059)"
  fge_assert_eq ADR0010-NEG059-TSV "true" "$(jq_field neg059_recorded.in_tsv)" "candidate regression recorded in registries/negative_evidence.tsv (NEG-059)"
else
  fge_pass ADR0010-CAND-CLIPPY-CLEAN "candidate toolchain passed exact workspace Clippy lints cleanly"
fi

fge_phase teardown
