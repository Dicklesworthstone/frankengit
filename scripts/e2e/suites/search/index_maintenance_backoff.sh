#!/usr/bin/env bash
# e2e: head-pinned suppression and bounded backoff for index maintenance
# through the real prebuilt `fg` binary (`fg init`, `fg import`, `fg serve-http`)
# in BOTH SHA-1 and SHA-256 object formats (zero host git required).
# Bead: frankengit-index-maint-refusal-backoff-btmb.
set -euo pipefail

E2E_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
# shellcheck source=../../lib.sh
. "${FGE_LIB:-$E2E_ROOT/lib.sh}"

fge_init search-index-maintenance-backoff
fge_kind e2e-binary
fge_context bead frankengit-index-maint-refusal-backoff-btmb
fge_context helper_runtime python3
fge_context evidence_class e2e_binary_index_maintenance_backoff
fge_context non_claim 'Drives the real fg serve-http binary on loopback in SHA-1 and SHA-256 with narrowed --index-max-files 8; CPU percentage is observed on this single host over an idle suppressed window and does not constitute a multi-tenant SLA.'

fge_phase setup
FG_BIN="${FG_BIN:-}"
fge_assert_cmd INDEX-BACKOFF-001 'FG_BIN names a prebuilt executable fg binary' test -x "$FG_BIN"
fge_context fg_digest "$(fge_digest_file "$FG_BIN")"
WORK="$(fge_tempdir search-index-maintenance-backoff)"
SUMMARY_REL="index_maintenance_backoff_summary.json"
SUMMARY="$FGE_ARTIFACT_DIR/$SUMMARY_REL"

fge_phase action
fge_run_timeout 300 index-maintenance-backoff python3 -IB "$E2E_ROOT/helpers/index_maintenance_backoff.py" \
  --fg "$FG_BIN" --work "$WORK/run" --summary "$SUMMARY" || true
fge_assert_exit INDEX-BACKOFF-002 0 "$FGE_LAST_EXIT" \
  'live SHA-1 and SHA-256 index maintenance suppression, restart, push-wake, and config-widen campaign exited 0'
if [ -f "$SUMMARY" ]; then
  fge_artifact "$SUMMARY_REL" index_maintenance_backoff_summary
fi

fge_phase assert
fge_assert_cmd INDEX-BACKOFF-003 \
  'SHA-1 and SHA-256 both proved zero checkpoint writes on restart, CPU <5%, multi-ref fairness, live push wake, config-digest wake, and clean drain' \
  python3 -IB -c '
import json, sys
d = json.load(open(sys.argv[1]))
for fmt in ("sha1", "sha256"):
    row = d[fmt]
    assert row["multi_ref_fairness_ok"] is True, fmt
    assert row["restart_zero_checkpoint_writes"] is True, fmt
    assert row["restart_suppressed_events"] == {"lexical": 1, "symbols": 1}, (fmt, row)
    assert row["restart_refused_rebuilds"] == 0, (fmt, row)
    assert row["suppressed_window_cpu_pct"] < 5.0, (fmt, row)
    assert row["live_push_wake_indexed_both"] is True, fmt
    assert row["config_digest_widen_wake_indexed_both"] is True, fmt
    assert row["orphans"] == [] and row["leaked_locks"] == 0, (fmt, row)
' "$SUMMARY"

fge_phase teardown
