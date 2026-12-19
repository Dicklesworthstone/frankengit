#!/usr/bin/env bash
# Companion E2E & Planted-Obstruction Verification Suite for Finite Cellular
# Sheaf Cohomology (H^1) Coherence Engine (`frankengit-joc0i`, `A8-T`).
#
# Layer-1 portable: zero host `git`, inherits build offload policy, drives real
# prebuilt `fg` (`FG_BIN`) and the Rust integration suite across BOTH SHA-1 and
# SHA-256, emitting `frankengit.e2e.v1` NDJSON receipts with exact replay command.
set -euo pipefail

E2E_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
REPO_ROOT="$(cd "$E2E_ROOT/../.." && pwd -P)"
# shellcheck source=../../lib.sh
. "${FGE_LIB:-$E2E_ROOT/lib.sh}"

fge_init recovery-sheaf-coherence
fge_kind e2e-binary
fge_context bead frankengit-joc0i
fge_context helper_runtime python3
fge_context evidence_class e2e_binary_sheaf_coherence
fge_context non_claim 'Verifies single-node cellular sheaf H^1 gluing across all 8 declared covers and all 6 planted obstruction classes in SHA-1 and SHA-256 against prebuilt fg and fgit-node integration tests; does not claim multi-region consensus.'

fge_phase setup
FG_BIN="${FG_BIN:-}"
if [ -z "$FG_BIN" ] && [ -n "${CARGO_TARGET_DIR:-}" ] && [ -x "${CARGO_TARGET_DIR}/debug/fg" ]; then
  FG_BIN="${CARGO_TARGET_DIR}/debug/fg"
fi

fge_assert_cmd JOC0I-001 'FG_BIN names a prebuilt executable fg binary' \
  test -n "$FG_BIN" -a -x "$FG_BIN"
fge_assert_cmd JOC0I-002 'python3 is available to drive live sheaf coherence E2E verification' \
  command -v python3
fge_assert_cmd JOC0I-003 'sheaf_coherence and coherence sources enforce #![forbid(unsafe_code)]' \
  bash -c 'grep -q "^#!\[forbid(unsafe_code)\]" "$1" && grep -q "^#!\[forbid(unsafe_code)\]" "$2" && grep -q "^#!\[forbid(unsafe_code)\]" "$3"' _ \
    "$REPO_ROOT/crates/fgit-evidence/src/sheaf_coherence.rs" \
    "$REPO_ROOT/crates/fgit-node/src/coherence.rs" \
    "$REPO_ROOT/crates/fgit-node/tests/sheaf_coherence_e2e.rs"
fge_context fg_digest "$(fge_digest_file "$FG_BIN")"

WORK="$(fge_tempdir recovery-sheaf-coherence)"
SUMMARY_REL="sheaf_coherence_summary.json"
NDJSON_REL="sheaf_coherence_receipts.ndjson"
SUMMARY_JSON="${FGE_ARTIFACT_DIR}/${SUMMARY_REL}"
NDJSON_LOG="${FGE_ARTIFACT_DIR}/${NDJSON_REL}"

fge_phase action
# 1. Live binary CLI E2E across SHA-1 & SHA-256 (baseline H^1==0, Obs 1/3/4/5,
#    repair convergence, silent-skip mutant control, offline card replay, SIGTERM drain).
fge_run_timeout 240 sheaf-coherence-live-cli \
  python3 -IB "$E2E_ROOT/helpers/sheaf_coherence_e2e.py" \
    --fg "$FG_BIN" \
    --work "$WORK/run" \
    --summary "$SUMMARY_JSON" \
    --ndjson-out "$NDJSON_LOG" || true
fge_assert_exit JOC0I-004 0 "$FGE_LAST_EXIT" \
  'live prebuilt fg doctor --check-coherence verifies coherent baseline, Obs 1/3/4/5, repair convergence, mutant guard, card replay, and SIGTERM drain in SHA-1 & SHA-256'
if [ -f "$SUMMARY_JSON" ]; then
  fge_artifact "$SUMMARY_REL" sheaf_coherence_summary
fi
if [ -f "$NDJSON_LOG" ]; then
  fge_artifact "$NDJSON_REL" sheaf_coherence_receipts
fi

# 2. Rust 8/8-cover & all-6-obstruction integration test (including Obs 2 SecurityRevocationSkew,
#    Obs 3b cross-hash PackBitmap, Obs 6 2-simplex triple-overlap descent, secret non-leakage).
if [ -n "${FGIT_JOC0I_TEST_BIN:-}" ] && [ -x "${FGIT_JOC0I_TEST_BIN}" ]; then
  fge_run_timeout 180 sheaf-coherence-rust-suite \
    "${FGIT_JOC0I_TEST_BIN}" --nocapture || true
else
  fge_run_timeout 240 sheaf-coherence-rust-suite \
    cargo test --offline -p fgit-node --test sheaf_coherence_e2e -- --nocapture || true
fi
fge_assert_exit JOC0I-005 0 "$FGE_LAST_EXIT" \
  'fgit-node sheaf_coherence_e2e verifies 8/8 covers, all 6 planted obstructions, topological descent repair, and secret non-leakage in SHA-1 & SHA-256'

fge_phase assert
fge_assert_cmd JOC0I-006 \
  'summary JSON confirms SHA-1 & SHA-256 baseline, planted obstructions, repair convergence, mutant guard, card replay, and 0 orphans' \
  python3 -IB -c '
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as fh:
    s = json.load(fh)
assert s["status"] == "pass", s
assert s["orphans"] == [], s
assert s["obligations_outstanding"] == 0, s
for fmt in ("sha1", "sha256"):
    row = s["formats"][fmt]
    assert row["baseline_h1_zero"] is True, row
    assert row["obs1_stale_index_detected_and_repaired"] is True, row
    assert row["obs3_corrupt_bitmap_detected_and_repaired"] is True, row
    assert row["obs4_missing_authority_fail_closed_and_mutant_caught"] is True, row
    assert row["obs5_unresolved_higher_root_anti_rollback"] is True, row
    assert row["witness_card_replay_and_tamper_rejected"] is True, row
' "$SUMMARY_JSON"

fge_note sheaf-coherence-complete 'Verified all 8 covers, all 6 planted gluing obstructions, descent repair convergence, silent-skip mutant control, offline card replay, and SIGTERM drain in SHA-1 & SHA-256.'
