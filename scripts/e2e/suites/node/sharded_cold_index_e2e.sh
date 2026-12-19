#!/usr/bin/env bash
# Live E2E suite for Bounded-RAM Sharded Cold Index Ingestion & Typed Per-Path
# SkippedOversizedBlob Provenance (`frankengit-mfu9`).
#
# Layer-1 portable: zero host `git`, inherits build offload policy, uses
# prebuilt `fg` (`FG_BIN`) and stdlib-only Python 3 helper to verify a real
# >= 6,645-file corpus containing a > 32 MiB JSONL blob in SHA-1 and SHA-256.
set -euo pipefail

E2E_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
REPO_ROOT="$(cd "$E2E_ROOT/../.." && pwd -P)"
# shellcheck source=../../lib.sh
. "${FGE_LIB:-$E2E_ROOT/lib.sh}"

fge_init node-sharded-cold-index
fge_kind e2e-binary
fge_context bead frankengit-mfu9
fge_context helper_runtime python3
fge_context evidence_class e2e_binary_sharded_cold_index
fge_context non_claim 'Verifies bounded-RAM checkpointed sharded cold index ingestion, shard-size invariance (64 vs 512), >32 MiB SkippedOversizedBlob provenance, symbol indexing, and zero-spin maintenance on a real >=6,645-file corpus in SHA-1 & SHA-256 against prebuilt fg. Does not claim unbounded corpus scalability beyond configured limits.'

fge_phase setup
FG_BIN="${FG_BIN:-}"
if [ -z "$FG_BIN" ] && [ -n "${CARGO_TARGET_DIR:-}" ] && [ -x "${CARGO_TARGET_DIR}/debug/fg" ]; then
  FG_BIN="${CARGO_TARGET_DIR}/debug/fg"
fi

fge_assert_cmd MFU9-001 'FG_BIN names a prebuilt executable fg binary' \
  test -n "$FG_BIN" -a -x "$FG_BIN"
fge_assert_cmd MFU9-002 'python3 is available to drive sharded cold index E2E verification' \
  command -v python3
fge_context fg_digest "$(fge_digest_file "$FG_BIN")"

WORK="$(fge_tempdir node-sharded-cold-index)"
SUMMARY_REL="sharded_cold_index_summary.json"
NDJSON_REL="sharded_cold_index_receipts.ndjson"
SUMMARY_JSON="${FGE_ARTIFACT_DIR}/${SUMMARY_REL}"
NDJSON_LOG="${FGE_ARTIFACT_DIR}/${NDJSON_REL}"

fge_phase action
fge_run_timeout 360 sharded-cold-index \
  python3 -IB "$E2E_ROOT/helpers/sharded_cold_index_e2e.py" \
    --repo-root "$REPO_ROOT" \
    --fg "$FG_BIN" \
    --work "$WORK/run" \
    --summary "$SUMMARY_JSON" \
    --ndjson-out "$NDJSON_LOG" || true

fge_assert_exit MFU9-003 0 "$FGE_LAST_EXIT" \
  '6,650-file + 36 MiB blob cold index converges with shard invariance, peak RSS <= 128 MiB, symbol query hits, zero-spin maintenance, and 0 orphans'
if [ -f "$SUMMARY_JSON" ]; then
  fge_artifact "$SUMMARY_REL" sharded_cold_index_summary
fi
if [ -f "$NDJSON_LOG" ]; then
  fge_artifact "$NDJSON_REL" sharded_cold_index_receipts
fi

fge_phase assert
fge_assert_cmd MFU9-004 \
  'summary JSON confirms >=6,645 files indexed, SkippedOversizedBlob provenance, shard invariance, corrupt-checkpoint fallback, and 0 orphans' \
  python3 -IB -c '
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as fh:
    s = json.load(fh)
assert s["status"] == "pass", s
assert s["total_files_discovered"] >= 6645, s
assert s["oversized_blob_bytes"] > 32 * 1024 * 1024, s
assert s["skipped_oversized_verified"] is True, s
assert s["shard_invariance_verified"] is True, s
assert s["corrupt_checkpoint_fallback_verified"] is True, s
assert s["symbol_query_hit_verified"] is True, s
assert s["symbol_indexed_search_verified"] is True, s
assert s["doctor_skipped_provenance_verified"] is True, s
rss = s["peak_rss_kib"]
assert rss <= 128 * 1024, f"peak RSS exceeded 128 MiB: {rss} KiB"
assert s["zero_spin_converged"] is True, s
assert s["sha256_verified"] is True, s
assert s["orphans"] == [], s
' "$SUMMARY_JSON"

fge_note sharded-cold-index-complete 'Verified bounded-RAM sharded cold index ingestion on 6,650-file + 36 MiB blob corpus against real prebuilt fg.'
