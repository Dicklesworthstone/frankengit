#!/usr/bin/env bash
# Live dual-hash (SHA-1 & SHA-256) E2E suite for Structural Causal Model
# counterfactual latency diagnosis in `fg doctor --diagnose-latency --json`
# (`frankengit-gbvi9`, Ambition Round 5 Contract A16).
#
# Layer-1 portable: zero raw host `git` (uses pinned oracle/suite.sh), zero
# jq/awk/perl, inherits RCH offload policy, delegates orchestration to stdlib
# Python under scripts/e2e/helpers/causal_scm_doctor_e2e.py, emits
# `frankengit.e2e.v1` NDJSON receipts with exact replay command.
set -euo pipefail

E2E_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
REPO_ROOT="$(cd "$E2E_ROOT/../.." && pwd -P)"
# shellcheck source=../../oracle/suite.sh
. "$REPO_ROOT/scripts/e2e/oracle/suite.sh"
# shellcheck source=../../lib.sh
. "${FGE_LIB:-$E2E_ROOT/lib.sh}"

fge_init recovery-causal-scm-doctor
fge_cargo_target
fge_kind e2e-binary
fge_context bead frankengit-gbvi9
fge_context helper_runtime python3
fge_context evidence_class e2e_binary_causal_scm_diagnosis
fge_context non_claim 'Verifies single-node SCM backdoor counterfactual latency diagnosis via integer OffPolicyEvaluator across two live injected bottlenecks (maintenance fsync storm vs artificial combiner delay), associative rollback, insufficient-overlap fallback, Level 2 Galaxy-Brain Causal Cards, and zero authority mutation in SHA-1 and SHA-256; does not claim absence of unmeasured confounders.'

fge_phase setup
FG_BIN="${FG_BIN:-}"
if [ -z "$FG_BIN" ] && [ -n "${CARGO_TARGET_DIR:-}" ] && [ -x "${CARGO_TARGET_DIR}/debug/fg" ]; then
  FG_BIN="${CARGO_TARGET_DIR}/debug/fg"
fi
GIT_BIN="${GIT_ORACLE_BIN:-}"

fge_assert_cmd GBVI9-001 'FG_BIN names a prebuilt executable fg binary' \
  test -n "$FG_BIN" -a -x "$FG_BIN"
fge_assert_cmd GBVI9-002 'GIT_ORACLE_BIN names the pinned upstream git oracle binary' \
  test -n "$GIT_BIN" -a -x "$GIT_BIN"
fge_assert_cmd GBVI9-003 'python3 is available to drive live Causal SCM E2E verification' \
  command -v python3
fge_assert_cmd GBVI9-004 'causal_scm sources enforce #![forbid(unsafe_code)] and zero floating-point tokens' \
  python3 -IB -c '
import pathlib, re, sys
paths = [pathlib.Path(p) for p in sys.argv[1:]]
for p in paths:
    text = p.read_text(encoding="utf-8")
    assert "#![forbid(unsafe_code)]" in text, f"missing forbid(unsafe_code) in {p}"
    assert not re.search(r"\b(f32|f64|unsafe)\b|allow\(clippy", text), f"forbidden token in {p}"
' \
    "$REPO_ROOT/crates/fgit-statistics/src/causal_scm.rs" \
    "$REPO_ROOT/crates/fgit-statistics/tests/causal_scm_diagnosis.rs"

fge_context fg_digest "$(fge_digest_file "$FG_BIN")"

WORK="$(fge_tempdir recovery-causal-scm-doctor)"
SUMMARY_REL="causal_scm_doctor_summary.json"
NDJSON_REL="causal_scm_doctor_receipts.ndjson"
SUMMARY_JSON="${FGE_ARTIFACT_DIR}/${SUMMARY_REL}"
NDJSON_LOG="${FGE_ARTIFACT_DIR}/${NDJSON_REL}"

fge_phase action
fge_run_timeout 60 causal-scm-driver-unit-tests \
  python3 -IB "$E2E_ROOT/helpers/test_causal_scm_doctor_e2e.py" || true
fge_assert_exit GBVI9-005 0 "$FGE_LAST_EXIT" \
  'Causal SCM E2E driver fail-closed unit tests pass'

DRIVER_ERR="${WORK}/driver.stderr"
fge_run_timeout 240 causal-scm-live-dual-hash \
  bash -c 'python3 -IB "$1" --fg "$2" --git-bin "$3" --work "$4" --summary "$5" --ndjson-out "$6" 2>"$7" || { rc=$?; cat "$7" >&2; exit "$rc"; }' _ \
    "$E2E_ROOT/helpers/causal_scm_doctor_e2e.py" \
    "$FG_BIN" \
    "$GIT_BIN" \
    "$WORK/run" \
    "$SUMMARY_JSON" \
    "$NDJSON_LOG" \
    "$DRIVER_ERR" || true
fge_assert_exit GBVI9-006 0 "$FGE_LAST_EXIT" \
  'live fg serve-http + fg doctor --diagnose-latency verifies both injected bottlenecks, associative rollback, insufficient-overlap fallback, Galaxy-Brain cards, and zero authority mutation in SHA-1 & SHA-256'

if [ -f "$SUMMARY_JSON" ]; then
  fge_artifact "$SUMMARY_REL" causal_scm_doctor_summary
fi
if [ -f "$NDJSON_LOG" ]; then
  fge_artifact "$NDJSON_REL" causal_scm_doctor_receipts
fi

fge_phase assert
fge_assert_cmd GBVI9-007 \
  'summary JSON confirms SHA-1 & SHA-256 attribution, rollback, fallback, replay, zero mutation, and zero orphans' \
  python3 -IB -c '
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as fh:
    s = json.load(fh)
assert s["status"] == "pass", s
assert s["auto_repaired"] is False, s
assert s["orphans"] == [], s
assert s["obligations_outstanding"] == 0, s
for fmt in ("sha1", "sha256"):
    row = s["formats"][fmt]
    assert row["scenario1_top_intervention"] == "do(shed_index_maint)", row
    assert row["scenario1_associative_top"] == "do(switch_s3_fifo)", row
    assert row["scenario2_top_intervention"] == "do(shrink_combiner_window)", row
    assert row["insufficient_overlap_fallback_verified"] is True, row
    assert row["no_ledger_fallback_verified"] is True, row
    assert row["explain_card_matches_embedded"] is True, row
    assert row["bit_exact_replay_verified"] is True, row
    assert row["invalid_mode_refused_exit2"] is True, row
    assert row["zero_authority_mutation_verified"] is True, row
' "$SUMMARY_JSON"

fge_note causal-scm-doctor-complete 'Verified integer-only SCM backdoor counterfactual latency diagnosis via OffPolicyEvaluator across live SHA-1 & SHA-256 fg serve-http bottlenecks, associative rollback, insufficient-overlap fallback, Level 2 Galaxy-Brain Causal Cards, and zero authority mutation.'
