#!/usr/bin/env bash
# e2e: real `fg` binary ATP-Git offline transfer campaign across SHA-1 and
# SHA-256 (exact inventory ObjectDelta, Bloom false-positive + exact repair,
# section 33 statistical fallback, tamper/stale-lease refusals, idempotent
# replay, and measured wire/wall comparison against standard sync bundles).
# Bead: frankengit-root-doctrine-x2mv.4.22. Not a cargo-test wrapper.
set -euo pipefail
E2E_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=../../lib.sh
. "${FGE_LIB:-$E2E_ROOT/lib.sh}"

fge_init atp-transfer-e2e
fge_kind e2e-binary
fge_context bead frankengit-root-doctrine-x2mv.4.22
fge_context evidence_class e2e_binary_differential_atp
fge_context non_claim 'Drives the real fg CLI over local node-to-node artifact files for SHA-1 and SHA-256 fixtures; does not claim live WAN/QUIC packet transport.'

fge_phase setup
FG_BIN="${FG_BIN:-}"
fge_assert_cmd ATP-E2E-001 'FG_BIN names a prebuilt fg binary' test -n "$FG_BIN"
[ -x "$FG_BIN" ] || fge_die 'FG_BIN must name a prebuilt executable'

fge_phase action
WORK="$(fge_tempdir atp-transfer-e2e)"
SUMMARY="$WORK/summary.json"
fge_run_timeout 300 campaign python3 "$E2E_ROOT/atp_transfer_campaign.py" \
  --fg "$FG_BIN" --summary "$SUMMARY" || true
fge_assert_exit ATP-E2E-002 0 "$FGE_LAST_EXIT" 'real fg binary ATP-Git campaign ran to completion'
fge_artifact "$SUMMARY"

field() {
  python3 -c 'import json, sys; d = json.load(open(sys.argv[1])); print(d[sys.argv[2]][sys.argv[3]])' \
    "$SUMMARY" "$1" "$2" 2>/dev/null || echo missing
}

fge_phase assert
idx=10
for fmt in sha1 sha256; do
  fge_context "${fmt}_metrics" "std_inc_bytes=$(field "$fmt" std_inc_bytes) atp_total_bytes=$(field "$fmt" atp_total_bytes) std_wall_us=$(field "$fmt" std_wall_us) atp_wall_us=$(field "$fmt" atp_wall_us) bloom_missing=$(field "$fmt" bloom_missing_count)"
  fge_assert_eq "$(printf 'ATP-E2E-%03d' "$idx")" True "$(field "$fmt" parity_exact)" \
    "$fmt: exact-inventory ATP transfer matches standard bundle objects and refs"
  idx=$((idx + 1))
  fge_assert_eq "$(printf 'ATP-E2E-%03d' "$idx")" True "$(field "$fmt" parity_bloom_repair)" \
    "$fmt: Bloom false-positive repair round converges identically to standard bundle"
  idx=$((idx + 1))
  fge_assert_eq "$(printf 'ATP-E2E-%03d' "$idx")" True "$(field "$fmt" parity_fallback)" \
    "$fmt: section 33 RegimeAlarm fallback converges identically to standard bundle"
  idx=$((idx + 1))
  fge_assert_eq "$(printf 'ATP-E2E-%03d' "$idx")" True "$(field "$fmt" aa_equal)" \
    "$fmt: standard bundle A/A control produces identical wire bytes"
  idx=$((idx + 1))
done

fge_phase teardown
