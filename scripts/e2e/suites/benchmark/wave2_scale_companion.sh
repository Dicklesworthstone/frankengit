#!/usr/bin/env bash
# Companion E2E & Benchmark Campaign (Wave 2 — `frankengit-lwfj`):
# Jointly verifies all five Wave 2 storage/pack/indexing/recovery/perf
# capabilities on ONE immutable SHA-256-bound `fg` executable across BOTH
# SHA-1 and SHA-256 against pinned `git-2.54.0`:
#   1. Pack Adaptive + Winnowing + Chu-Liu/Edmonds Arborescence (`6tv6` + `szl7`)
#   2. Sharded Cold Indexing >=6,645 files + >32 MiB SkippedOversizedBlob (`mfu9`)
#   3. Auto Outcome Checkpointing + Restart Idempotency + Zero-Spin (`sv9k`)
#   4. Systematic (k=6,m=2) Striped + 10 MiB Chunked RaptorQ Recovery (`738g`)
#   5. Hardened `perf_targets.py` Strict-Threshold & Advisory Gate (`auyv`)
#
# Layer-1 portable: verified pinned scripts/e2e/oracle/ (zero raw host `git`),
# zero jq/awk/perl, zero RCH_CARGO_WRAPPER_BYPASS=1, delegated stdlib Python.
set -euo pipefail

E2E_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
REPO_ROOT="$(cd "$E2E_ROOT/../.." && pwd -P)"
# shellcheck source=../../lib.sh
. "${FGE_LIB:-$E2E_ROOT/lib.sh}"

fge_init benchmark-wave2-scale-companion
fge_cargo_target
fge_kind e2e-binary
fge_context bead frankengit-lwfj
fge_context helper_runtime python3
fge_context evidence_class e2e_binary_wave2_scale_companion
fge_context non_claim 'Verifies single-node Wave 2 pack winnowing/arborescence, >=6,645-file sharded cold indexing <=128 MiB RSS, continuous auto-checkpointing + zero-spin, systematic (k=6,m=2) striped + 10 MiB RaptorQ recovery (with explicit --allow-logical-domain-test-only), and perf_targets.py strict/advisory gates on ONE immutable candidate fg binary across SHA-1 and SHA-256 against pinned git-2.54.0; does not claim multi-region consensus.'

fge_phase setup
FG_BIN="${FG_BIN:-}"
if [ -z "$FG_BIN" ] && [ -n "${CARGO_TARGET_DIR:-}" ] && [ -x "${CARGO_TARGET_DIR}/debug/fg" ]; then
  FG_BIN="${CARGO_TARGET_DIR}/debug/fg"
fi

ORACLE_SH="${REPO_ROOT}/scripts/e2e/oracle/oracle.sh"
ORACLE_ROOT="${FGIT_ORACLE_ROOT:-${HOME}/.cache/frankengit/git-oracle}"
ORACLE_INSTALL="${ORACLE_ROOT}/installs/git-2.54.0"

fge_assert_cmd LWFJ-001 'FG_BIN names a prebuilt executable fg binary' \
  test -n "$FG_BIN" -a -x "$FG_BIN"
fge_assert_cmd LWFJ-002 'pinned git-2.54.0 oracle verifies cleanly' \
  bash "$ORACLE_SH" verify git-2.54.0
fge_assert_cmd LWFJ-003 'pinned git-2.54.0 binary is executable' \
  test -x "${ORACLE_INSTALL}/bin/git"
fge_assert_cmd LWFJ-004 'python3 is available to drive Wave 2 scale companion campaign' \
  command -v python3

FG_DIGEST="$(fge_digest_file "$FG_BIN")"
fge_context fg_digest "$FG_DIGEST"

WORK="$(fge_tempdir benchmark-wave2-scale-companion)"
SUMMARY_REL="wave2_scale_companion_summary.json"
NDJSON_REL="wave2_scale_companion_receipts.ndjson"
SUMMARY_JSON="${FGE_ARTIFACT_DIR}/${SUMMARY_REL}"
NDJSON_LOG="${FGE_ARTIFACT_DIR}/${NDJSON_REL}"

fge_phase action
fge_run_timeout 60 wave2-driver-unit-tests \
  python3 -IB "$E2E_ROOT/helpers/test_wave2_scale_companion.py" || true
fge_assert_exit LWFJ-005 0 "$FGE_LAST_EXIT" \
  'Wave 2 companion driver fail-closed unit tests pass'

DRIVER_ERR="${WORK}/driver.stderr"
fge_run_timeout 900 wave2-scale-live-campaign \
  bash -c 'python3 -IB "$1" --fg "$2" --repo-root "$3" --oracle-install "$4" --work "$5" --summary "$6" --ndjson-out "$7" 2>"$8" || { rc=$?; cat "$8" >&2; exit "$rc"; }' _ \
    "$E2E_ROOT/helpers/wave2_scale_companion.py" \
    "$FG_BIN" \
    "$REPO_ROOT" \
    "$ORACLE_INSTALL" \
    "$WORK/run" \
    "$SUMMARY_JSON" \
    "$NDJSON_LOG" \
    "$DRIVER_ERR" || true
fge_assert_exit LWFJ-006 0 "$FGE_LAST_EXIT" \
  'all 5 Wave 2 scale stages (pack arborescence, sharded cold index, auto-checkpoint, striped RaptorQ, perf_targets) pass across SHA-1 & SHA-256 on one SHA-bound fg binary'

if [ -f "$SUMMARY_JSON" ]; then
  fge_artifact "$SUMMARY_REL" wave2_scale_companion_summary
fi
if [ -f "$NDJSON_LOG" ]; then
  fge_artifact "$NDJSON_REL" wave2_scale_companion_receipts
fi

fge_phase assert
fge_assert_cmd LWFJ-007 \
  'summary JSON validates all 5 stages across SHA-1 & SHA-256 with immutable fg SHA-256 and 0 orphans' \
  python3 -IB -c '
import json, sys
sys.path.insert(0, sys.argv[2])
import wave2_scale_companion as driver
with open(sys.argv[1], "r", encoding="utf-8") as fh:
    summary = json.load(fh)
driver.validate_campaign_summary(summary)
assert summary["fg_sha256_before"] == sys.argv[3], (summary["fg_sha256_before"], sys.argv[3])
assert summary["fg_sha256_after"] == sys.argv[3], (summary["fg_sha256_after"], sys.argv[3])
' "$SUMMARY_JSON" "$E2E_ROOT/helpers" "$FG_DIGEST"

fge_note wave2-scale-companion-complete 'Verified all 5 Wave 2 scale capabilities (6tv6/szl7 adaptive+arborescence pack >=2x reduction & depth<=50, mfu9 >=6,645-file sharded cold index <=128 MiB RSS & SkippedOversizedBlob, sv9k auto-checkpoint + restart idempotency + zero-spin, 738g (k=6,m=2) striped 10 MiB RaptorQ <1.5x + 2-loss heal + 3-loss refusal, auyv perf_targets.py strict/advisory gates) on ONE immutable candidate fg binary across SHA-1 & SHA-256.'
