#!/usr/bin/env bash
# Companion E2E & Algebraic-Equivalence Suite for Unified Z-Set IVM Engine
# (`frankengit-2fbv`, `A2-T`).
#
# Layer-1 portable per B2: zero host `git`, zero `jq`/`awk`/`perl`, inherits
# build offload policy, drives real prebuilt `fg` (`FG_BIN`) and the compiled
# `ivm_delta_equivalence_campaign` Rust binary across BOTH SHA-1 and SHA-256.
set -euo pipefail

E2E_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
REPO_ROOT="$(cd "$E2E_ROOT/../.." && pwd -P)"
# shellcheck source=../../lib.sh
. "${FGE_LIB:-$E2E_ROOT/lib.sh}"

fge_init search-ivm-delta-equivalence
fge_kind e2e-binary
fge_context bead frankengit-2fbv
fge_context helper_runtime python3
fge_context evidence_class e2e_binary_ivm_delta_equivalence
fge_context non_claim 'Proves 50-step SHA-1 & SHA-256 delta-vs-full algebraic isomorphism across lexical, symbol, issue, PR, notification, and GRAPH-007 views (including renames, merges, and force-pushes, asserting IncrementalDelta on all 47 post-warmup steps), real 6,645-file 3-file-edit incremental refresh speedup with raw A/A samples, real child SIGKILL mid-delta rollback & convergence, corrupt-projection/missing-watermark full_rebuild_fallback, pre-allocation delta-budget ceiling fallback, and revoked-capability submission refusal (post-revocation projected search read non-disclosure is verified separately in source_index_revalidated_http/ranked.rs:209 and source_symbol_index_revalidated.rs:408); does not claim unbounded multi-million-file latency.'

fge_phase setup
FG_BIN="${FG_BIN:-}"
if [ -z "$FG_BIN" ] && [ -n "${CARGO_TARGET_DIR:-}" ] && [ -x "${CARGO_TARGET_DIR}/debug/fg" ]; then
  FG_BIN="${CARGO_TARGET_DIR}/debug/fg"
fi

CAMPAIGN_BIN="${FGIT_A2T_TEST_BIN:-}"
if [ -z "$CAMPAIGN_BIN" ] && [ -n "${CARGO_TARGET_DIR:-}" ]; then
  for cand in \
    "${CARGO_TARGET_DIR}"/debug/build/fgit-node/*/out/ivm_delta_equivalence_campaign-* \
    "${CARGO_TARGET_DIR}"/debug/deps/ivm_delta_equivalence_campaign-*; do
    if [ -f "$cand" ] && [ -x "$cand" ] && [[ "$cand" != *.d ]] \
      && [ "$cand" -nt "$REPO_ROOT/crates/fgit-node/tests/ivm_delta_equivalence_campaign.rs" ] \
      && [ "$cand" -nt "$REPO_ROOT/crates/fgit-graph/src/lexical/stored/refresh.rs" ] \
      && [ "$cand" -nt "$REPO_ROOT/crates/fgit-node/src/projections/mod.rs" ] \
      && [ "$cand" -nt "$REPO_ROOT/crates/fgit-projection/src/ivm.rs" ]; then
      if [ -z "$CAMPAIGN_BIN" ] || [ "$cand" -nt "$CAMPAIGN_BIN" ]; then
        CAMPAIGN_BIN="$cand"
      fi
    fi
  done
fi

fge_assert_cmd A2T-001 'FG_BIN names a prebuilt executable fg binary' \
  test -n "$FG_BIN" -a -x "$FG_BIN"
fge_assert_cmd A2T-002 'ivm_delta_equivalence_campaign source or prebuilt binary is present' \
  test -f "$REPO_ROOT/crates/fgit-node/tests/ivm_delta_equivalence_campaign.rs"
fge_assert_cmd A2T-003 'python3 is available and IVM implementation & campaign enforce #![forbid(unsafe_code)]' \
  python3 -IB -c '
import pathlib, sys
repo = pathlib.Path(sys.argv[1])
for rel in (
    "crates/fgit-projection/src/lib.rs",
    "crates/fgit-graph/src/lib.rs",
    "crates/fgit-node/src/lib.rs",
    "crates/fgit-node/tests/ivm_delta_equivalence_campaign.rs",
):
    text = (repo / rel).read_text(encoding="utf-8")
    assert "#![forbid(unsafe_code)]" in text, f"missing #![forbid(unsafe_code)] in {rel}"
' "$REPO_ROOT"

FG_DIGEST="$(fge_digest_file "$FG_BIN")"
fge_context fg_sha256 "$FG_DIGEST"
CAMPAIGN_ARGS=()
if [ -n "$CAMPAIGN_BIN" ] && [ -x "$CAMPAIGN_BIN" ]; then
  fge_context campaign_bin_digest "$(fge_digest_file "$CAMPAIGN_BIN")"
  CAMPAIGN_ARGS=(--campaign-bin "$CAMPAIGN_BIN")
fi

WORK="$(fge_tempdir search-ivm-delta-equivalence)"
SUMMARY_REL="ivm_delta_equivalence_summary.json"
NDJSON_REL="ivm_delta_equivalence_receipts.ndjson"
SUMMARY_JSON="${FGE_ARTIFACT_DIR}/${SUMMARY_REL}"
NDJSON_LOG="${FGE_ARTIFACT_DIR}/${NDJSON_REL}"

fge_phase action
GIT_SHA="$(fge__git_revision "$REPO_ROOT" 2>/dev/null || echo unknown)"
fge_run_timeout 1600 ivm-delta-equivalence-driver \
  env PYTHONDONTWRITEBYTECODE=1 python3 -IB "$E2E_ROOT/helpers/ivm_delta_equivalence.py" \
    --fg "$FG_BIN" \
    --repo-root "$REPO_ROOT" \
    "${CAMPAIGN_ARGS[@]}" \
    --git-sha "$GIT_SHA" \
    --fg-sha256 "$FG_DIGEST" \
    --work "$WORK/run" \
    --summary "$SUMMARY_JSON" \
    --ndjson-out "$NDJSON_LOG" || true
fge_assert_exit A2T-004 0 "$FGE_LAST_EXIT" \
  'live prebuilt fg and ivm_delta_equivalence_campaign pass 50-step isomorphism (47/50 incremental), 6,645-file refresh, SIGKILL crash/resume, corrupt/budget fallbacks, and revoked-capability submission refusal across SHA-1 & SHA-256'
if [ -f "$SUMMARY_JSON" ]; then
  fge_artifact "$SUMMARY_REL" ivm_delta_equivalence_summary
fi
if [ -f "$NDJSON_LOG" ]; then
  fge_artifact "$NDJSON_REL" ivm_delta_equivalence_receipts
fi

fge_phase assert
fge_assert_cmd A2T-005 \
  'summary JSON and frankengit.e2e.v1 NDJSON receipts prove 50-step parity, 6,645-file 3-file incremental delta speedup, SIGKILL recovery, budget ceiling, auth refusal, and 0 orphans' \
  python3 -IB -c '
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as fh:
    s = json.load(fh)
assert s["status"] == "pass", s
assert s["orphans"] == [], s
assert s["obligations_outstanding"] == 0, s
for fmt in ("sha1", "sha256"):
    live = s["live_fg"][fmt]
    assert live["files_total"] == 6645, live
    assert live["changed_files"] == 3, live
    assert live["new_tokens_found"] is True, live
    assert live["retracted_tokens_absent"] is True, live
    assert live["doctor_auto_repaired"] is False, live
    assert live["post_sigkill_query_ok"] is True, live
rc = s["rust_campaign"]
assert len(rc["fifty_step"]["formats"]) == 2, rc
for row in rc["fifty_step"]["formats"]:
    assert row["steps_verified"] == 50, row
    assert row["incremental_steps"] == 47, row
    assert row["warmup_rebuild_steps"] == 3, row
    assert row["all_steps_byte_identical"] is True, row
    assert row["force_push_fallback_verified"] is True, row
for row in rc["bench_6645"]["formats"]:
    assert row["ivm_mode"] == "incremental_delta", row
    assert row["changed_files"] == 3, row
    assert row["subtrees_skipped_unchanged"] >= 64, row
    assert row["delta_median_us"] < row["full_median_us"], row
    assert len(row["raw_full_us_samples"]) >= 3, row
    assert len(row["raw_delta_us_samples"]) >= 5, row
    assert len(row["refresh_phases"]) >= 5, row
faults = rc["faults"]
assert faults["sigkill_recovery_outcome"] == "atomic_rollback_and_exact_convergence", faults
assert faults["corrupt_fallback_verified"] is True, faults
assert faults["missing_watermark_fallback_verified"] is True, faults
assert faults["delta_budget_ceiling_fallback_verified"] is True, faults
assert faults["revoked_capability_submission_refused"] is True, faults
with open(sys.argv[2], "r", encoding="utf-8") as fh:
    lines = [json.loads(line) for line in fh if line.strip()]
assert len(lines) >= 7, len(lines)
for rec in lines:
    assert rec["schema"] == "frankengit.e2e.v1", rec
    assert rec["orphans"] == [], rec
    assert rec["obligations_outstanding"] == 0, rec
' "$SUMMARY_JSON" "$NDJSON_LOG"

fge_note search-ivm-delta-equivalence-complete 'Verified 50-step SHA-1 & SHA-256 delta-vs-full algebraic isomorphism across all 5 forge domains + lexical/symbol search (47/50 post-warmup IncrementalDelta steps), real 6,645-file 3-file-edit incremental refresh speedup with raw A/A samples, real child SIGKILL mid-delta recovery, corrupt/missing-watermark & delta-budget-ceiling fallbacks, revoked-capability submission refusal, and 0 orphans.'
