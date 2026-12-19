#!/usr/bin/env bash
# Companion E2E & Submodular-Optimality Verification Suite (`frankengit-83jl5`, `A12-T`,
# pairs `frankengit-zewke`): CELF / Leskovec Knapsack-CELF bitmap placement, LOUDS
# SuRF-Mixed succinct range filter (0% FN across 100k point + 10k range probes),
# and integer empirical conditional entropy floor (`info_budget`) in SHA-1 & SHA-256.
#
# Layer-1 portable: zero host `git`, inherits build offload policy, emits
# `frankengit.e2e.v1` NDJSON receipts with exact replay command.
set -euo pipefail

E2E_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
REPO_ROOT="$(cd "$E2E_ROOT/../.." && pwd -P)"
# shellcheck source=../../lib.sh
. "${FGE_LIB:-$E2E_ROOT/lib.sh}"

fge_init benchmark-celf-surf-entropy
fge_kind e2e-binary
fge_context bead frankengit-83jl5
fge_context helper_runtime python3
fge_context evidence_class e2e_binary_celf_surf_entropy
fge_context non_claim 'Proves exact (1-1/e) uniform-CELF and (1-1/sqrt(e)) Knapsack-CELF guarantees on 16-commit DAGs, walk reduction & bit-exact closures on 5,040-commit SHA-1/SHA-256 DAGs, 0% FN across 100k point + 10k range SuRF-Mixed probes, corrupt fallback, and integer milli-bits/byte info_budget accuracy locally; does not claim WAN transfer speedups.'

fge_phase setup
FG_BIN="${FG_BIN:-}"
if [ -z "$FG_BIN" ] && [ -n "${CARGO_TARGET_DIR:-}" ] && [ -x "${CARGO_TARGET_DIR}/debug/fg" ]; then
  FG_BIN="${CARGO_TARGET_DIR}/debug/fg"
fi

fge_assert_cmd A12T-001 'FG_BIN names a prebuilt executable fg binary' \
  test -n "$FG_BIN" -a -x "$FG_BIN"
fge_assert_cmd A12T-002 'python3 is available to drive A12-T E2E verification' \
  command -v python3
fge_assert_cmd A12T-003 'fgit-pack strictly stays L1 (zero fgit-graph, zero blake3) and enforces #![forbid(unsafe_code)]' \
  bash -c '! grep -q "fgit-graph" "$1" && ! grep -q "blake3" "$1" && grep -q "^#!\[forbid(unsafe_code)\]" "$2" && grep -q "^#!\[forbid(unsafe_code)\]" "$3" && grep -q "^#!\[forbid(unsafe_code)\]" "$4"' _ \
    "$REPO_ROOT/crates/fgit-pack/Cargo.toml" \
    "$REPO_ROOT/crates/fgit-pack/src/celf_bitmap.rs" \
    "$REPO_ROOT/crates/fgit-pack/src/surf_filter.rs" \
    "$REPO_ROOT/crates/fgit-benchmark/src/entropy_floor.rs"
fge_context fg_digest "$(fge_digest_file "$FG_BIN")"

WORK="$(fge_tempdir benchmark-celf-surf-entropy)"
SUMMARY_REL="celf_surf_entropy_summary.json"
NDJSON_REL="celf_surf_entropy_receipts.ndjson"
SUMMARY_JSON="${FGE_ARTIFACT_DIR}/${SUMMARY_REL}"
NDJSON_LOG="${FGE_ARTIFACT_DIR}/${NDJSON_REL}"

fge_phase action
# 1. Execute Rust CELF / Knapsack-CELF / 5k-commit DAG / 100k-point + 10k-range SuRF-Mixed /
#    integer entropy floor integration test suite in BOTH SHA-1 and SHA-256.
if [ -n "${FGIT_A12T_TEST_BIN:-}" ] && [ -x "${FGIT_A12T_TEST_BIN}" ]; then
  fge_run_timeout 240 celf-surf-entropy-rust-suite \
    "${FGIT_A12T_TEST_BIN}" --nocapture || true
else
  fge_run_timeout 300 celf-surf-entropy-rust-suite \
    cargo test --offline -p fgit-benchmark --test celf_surf_entropy_e2e -- --nocapture || true
fi
fge_assert_exit A12T-004 0 "$FGE_LAST_EXIT" \
  'fgit-benchmark celf_surf_entropy_e2e verifies exact OPT theorems, 5,040-commit walk reduction, 100k-point + 10k-range 0% FN SuRF-Mixed, corrupt fallback, cycle guard, and integer entropy floor in SHA-1 & SHA-256'

# 2. Execute live prebuilt fg CLI + perf_targets.py info_budget + SIGTERM drain verifier.
fge_run_timeout 180 celf-surf-entropy-live-cli \
  python3 -IB "$E2E_ROOT/helpers/celf_surf_entropy_e2e.py" \
    --repo-root "$REPO_ROOT" \
    --fg "$FG_BIN" \
    --work "$WORK/run" \
    --summary "$SUMMARY_JSON" \
    --ndjson-out "$NDJSON_LOG" || true
fge_assert_exit A12T-005 0 "$FGE_LAST_EXIT" \
  'live prebuilt fg info_budget witness card replay, perf_targets entropy floor sanity, and SIGTERM drain pass in SHA-1 & SHA-256'
if [ -f "$SUMMARY_JSON" ]; then
  fge_artifact "$SUMMARY_REL" celf_surf_entropy_summary
fi
if [ -f "$NDJSON_LOG" ]; then
  fge_artifact "$NDJSON_REL" celf_surf_entropy_receipts
fi

fge_phase assert
fge_assert_cmd A12T-006 \
  'summary JSON confirms 0-byte, incompressible, and repetitive JSONL entropy bounds, SHA-1/SHA-256 card replay/tamper rejection, and 0 orphans' \
  python3 -IB -c '
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as fh:
    s = json.load(fh)
assert s["status"] == "pass", s
assert s["zero_byte_milli_bpb"] == 0, s
assert s["random_h0_milli_bpb"] >= 7950, s
assert s["jsonl_hemp_milli_bpb"] < 2000, s
assert s["orphans"] == [], s
assert s["obligations_outstanding"] == 0, s
for fmt in ("sha1", "sha256"):
    row = s["formats"][fmt]
    assert row["doctor_ok"] is True, row
    assert row["info_budget_card_replay_ok"] is True, row
    assert row["info_budget_tamper_rejected"] is True, row
' "$SUMMARY_JSON"

fge_note celf-surf-entropy-complete 'Verified CELF/Knapsack-CELF optimality, 5k-commit walk reduction with bit-exact closures, SuRF-Mixed 0% FN across 100k point + 10k range probes, corrupt fallback, and integer info_budget entropy floor in SHA-1 & SHA-256.'
