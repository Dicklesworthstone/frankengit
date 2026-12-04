#!/usr/bin/env bash
# e2e: real `fg` binary storage-maintenance campaign across SHA-1 and SHA-256
# (authenticated GC/retention dry-run + --apply, RaptorQ protection + storage
# amplification measurement, planted bit-flip & deletion detection via fg scrub,
# stale-authority refusal, RaptorQ erasure-drill repair, equivalence-checked
# compaction, and post-maintenance full bundle equivalence).
# Bead: frankengit-root-doctrine-x2mv.4.10. Not a cargo-test wrapper.
set -euo pipefail
E2E_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=../../lib.sh
. "${FGE_LIB:-$E2E_ROOT/lib.sh}"

fge_init storage-maintenance-e2e
fge_kind e2e-binary
fge_context bead frankengit-root-doctrine-x2mv.4.10
fge_context evidence_class e2e_binary_storage_maintenance
fge_context non_claim 'Drives the real fg CLI over persisted SHA-1 and SHA-256 local nodes for DUR-016 microsegment_v1 (<=8 KiB objects); larger-class RaptorQ profiles remain separate under FG-077.'

fge_phase setup
FG_BIN="${FG_BIN:-}"
fge_assert_cmd MAINT-E2E-001 'FG_BIN names a prebuilt fg binary' test -n "$FG_BIN"
[ -x "$FG_BIN" ] || fge_die 'FG_BIN must name a prebuilt executable'

fge_phase action
WORK="$(fge_tempdir storage-maintenance-e2e)"
SUMMARY="$WORK/summary.json"
fge_run_timeout 300 campaign python3 "$E2E_ROOT/storage_maintenance_campaign.py" \
  --fg "$FG_BIN" --summary "$SUMMARY" || true
fge_assert_exit MAINT-E2E-002 0 "$FGE_LAST_EXIT" 'real fg binary storage maintenance campaign ran to completion'
fge_artifact "$SUMMARY"

field() {
  python3 -c 'import json, sys; d = json.load(open(sys.argv[1])); print(d[sys.argv[2]][sys.argv[3]])' \
    "$SUMMARY" "$1" "$2" 2>/dev/null || echo missing
}

fge_phase assert
idx=10
for fmt in sha1 sha256; do
  fge_context "${fmt}_metrics" "gc_freed_bytes=$(field "$fmt" gc_freed_bytes) objects_protected=$(field "$fmt" objects_protected) coding_amplification_per_mille=$(field "$fmt" coding_amplification_per_mille)"
  fge_assert_eq "$(printf 'MAINT-E2E-%03d' "$idx")" True "$(field "$fmt" gc_reclaimed)" \
    "$fmt: fg gc dry-run + --apply reclaimed planted orphans, staging, and superseded caches"
  idx=$((idx + 1))
  fge_assert_eq "$(printf 'MAINT-E2E-%03d' "$idx")" True "$(field "$fmt" gc_grace_matured)" \
    "$fmt: fg gc --grace-generations 1 persisted tombstones across processes and matured after head advance"
  idx=$((idx + 1))
  fge_assert_eq "$(printf 'MAINT-E2E-%03d' "$idx")" True "$(field "$fmt" staging_lease_protected)" \
    "$fmt: fg gc preserved cross-process flocked staging file until release, then reclaimed it"
  idx=$((idx + 1))
  fge_assert_eq "$(printf 'MAINT-E2E-%03d' "$idx")" True "$(field "$fmt" stale_maint_reclaimed)" \
    "$fmt: fg gc reclaimed obsolete .rq and superseded compaction artifacts while preserving live ones"
  idx=$((idx + 1))
  fge_assert_eq "$(printf 'MAINT-E2E-%03d' "$idx")" True "$(field "$fmt" scrub_detected_faults)" \
    "$fmt: fg scrub detected planted on-disk bit-flip and physical deletion"
  idx=$((idx + 1))
  fge_assert_eq "$(printf 'MAINT-E2E-%03d' "$idx")" True "$(field "$fmt" stale_head_refused)" \
    "$fmt: fg repair run refused stale --expected-head without mutating disk"
  idx=$((idx + 1))
  fge_assert_eq "$(printf 'MAINT-E2E-%03d' "$idx")" True "$(field "$fmt" repaired_and_verified_clean)" \
    "$fmt: fg repair run --apply --drop-source-symbols 2 reconstructed damaged objects and post-repair fg scrub passed clean"
  idx=$((idx + 1))
  fge_assert_eq "$(printf 'MAINT-E2E-%03d' "$idx")" True "$(field "$fmt" compaction_equivalence_verified)" \
    "$fmt: fg compact verified LogicalEquivalenceProof and deterministic GenerationId"
  idx=$((idx + 1))
  fge_assert_eq "$(printf 'MAINT-E2E-%03d' "$idx")" True "$(field "$fmt" restore_identical)" \
    "$fmt: post-maintenance fg bundle export matched pre-maintenance objects and refs identically"
  idx=$((idx + 1))
done

fge_phase teardown
