#!/usr/bin/env bash
# e2e: real `fg` binary ATP-Git offline + live networked multi-endpoint
# Asupersync TCP transfer campaign and >=500-commit A/A-controlled benchmark
# across SHA-1 and SHA-256 (two live `fg serve-atp` processes + loopback delay
# proxy, real PathRacer loser cancellation/drain to quiescence, live
# fgit-statistics CUSUM + e-process automatic PackFallback, authentic
# persisted-receipt replay across process restarts, compact FGATPI02/FGATPP02
# thin-delta segment vs IncrementalBundle and pinned stock `git` with strict
# `git fsck`).
# Beads: frankengit-root-doctrine-x2mv.4.22, frankengit-root-doctrine-x2mv.4.88.
# Not a cargo-test wrapper.
set -euo pipefail
E2E_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=../../lib.sh
. "${FGE_LIB:-$E2E_ROOT/lib.sh}"

fge_init atp-transfer-e2e
fge_context helper_runtime python3
fge_kind e2e-binary
fge_context bead frankengit-root-doctrine-x2mv.4.88
fge_context evidence_class e2e_binary_differential_atp_networked
fge_context non_claim 'Loopback ATP over Asupersync TCP with a delay proxy. Git timings include oracle verification, sandbox startup and transcript capture. No WAN, QUIC, TLS or comparative speed claim.'

fge_phase setup
FG_BIN="${FG_BIN:-}"
fge_assert_cmd ATP-E2E-001 'FG_BIN names a prebuilt fg binary' test -n "$FG_BIN"
[ -x "$FG_BIN" ] || fge_die 'FG_BIN must name a prebuilt executable'

fge_phase action
WORK="$(fge_tempdir atp-transfer-e2e)"
SUMMARY="$WORK/summary.json"
NDJSON="$WORK/campaign.ndjson"
fge_run_timeout 420 campaign python3 "$E2E_ROOT/atp_transfer_campaign.py" \
  --fg "$FG_BIN" --summary "$SUMMARY" --ndjson "$NDJSON" || true
fge_assert_exit ATP-E2E-002 0 "$FGE_LAST_EXIT" 'real fg binary offline + live networked ATP-Git campaign ran to completion'
[[ "$FGE_LAST_EXIT" == 0 ]] || exit "$FGE_LAST_EXIT"
fge_artifact "$SUMMARY"
fge_artifact "$NDJSON"

field() {
  python3 -c 'import json, sys; d = json.load(open(sys.argv[1])); print(d[sys.argv[2]][sys.argv[3]])' \
    "$SUMMARY" "$1" "$2" || echo missing
}

fge_phase assert
idx=10
for fmt in sha1 sha256; do
  fge_context "${fmt}_git_pin" "$(field "$fmt" git_pin)"
  fge_context "${fmt}_offline_metrics" "std_inc_bytes=$(field "$fmt" std_inc_bytes) atp_total_bytes=$(field "$fmt" atp_total_bytes) std_wall_us=$(field "$fmt" std_wall_us) atp_wall_us=$(field "$fmt" atp_wall_us) bloom_missing=$(field "$fmt" bloom_missing_count)"
  fge_context "${fmt}_live_520_metrics" "git_inc_bytes=$(field "$fmt" bench_520_git_inc_bytes) std_inc_bytes=$(field "$fmt" bench_520_std_inc_bytes) atp_inv_bytes=$(field "$fmt" bench_520_atp_inv_bytes) atp_pkg_bytes=$(field "$fmt" bench_520_atp_pkg_bytes) atp_total_bytes=$(field "$fmt" bench_520_atp_total_bytes) beats_std=$(field "$fmt" bench_520_atp_beats_std_inc) beats_git=$(field "$fmt" bench_520_atp_beats_stock_git) loser_drain_us=$(field "$fmt" live_loser_drain_micros) git_wall_ms=$(field "$fmt" bench_520_git_wall_ms) std_wall_ms=$(field "$fmt" bench_520_std_wall_ms) atp_wall_ms=$(field "$fmt" bench_520_atp_wall_ms)"

  fge_assert_eq "$(printf 'ATP-E2E-%03d' "$idx")" True "$(field "$fmt" parity_exact)" \
    "$fmt: offline exact-inventory ATP transfer matches standard bundle objects and refs"
  idx=$((idx + 1))
  fge_assert_eq "$(printf 'ATP-E2E-%03d' "$idx")" True "$(field "$fmt" parity_bloom_repair)" \
    "$fmt: offline Bloom false-positive repair round converges identically to standard bundle"
  idx=$((idx + 1))
  fge_assert_eq "$(printf 'ATP-E2E-%03d' "$idx")" True "$(field "$fmt" parity_fallback)" \
    "$fmt: offline section 33 RegimeAlarm fallback converges identically to standard bundle"
  idx=$((idx + 1))
  fge_assert_eq "$(printf 'ATP-E2E-%03d' "$idx")" True "$(field "$fmt" aa_equal)" \
    "$fmt: offline standard bundle A/A control produces identical wire bytes"
  idx=$((idx + 1))
  fge_assert_eq "$(printf 'ATP-E2E-%03d' "$idx")" True "$(field "$fmt" live_multipath_parity)" \
    "$fmt: live two-process networked multipath ATP-Git matches stock git across 520 commits"
  idx=$((idx + 1))
  fge_assert_eq "$(printf 'ATP-E2E-%03d' "$idx")" True "$(field "$fmt" live_strict_fsck)" \
    "$fmt: live networked ATP-Git output passes pinned stock git fsck --strict"
  idx=$((idx + 1))
  fge_assert_eq "$(printf 'ATP-E2E-%03d' "$idx")" 2 "$(field "$fmt" live_winning_path)" \
    "$fmt: real multi-endpoint PathRacer selects fast path-2 over delayed proxy path-1"
  idx=$((idx + 1))
  fge_assert_eq "$(printf 'ATP-E2E-%03d' "$idx")" True "$(field "$fmt" live_losers_quiescent)" \
    "$fmt: losing network path-1 cancels and drains to quiescence"
  idx=$((idx + 1))
  fge_assert_eq "$(printf 'ATP-E2E-%03d' "$idx")" True "$(field "$fmt" live_persisted_replay_ok)" \
    "$fmt: post-restart idempotent retry returns authentic persisted receipt from broker"
  idx=$((idx + 1))
  fge_assert_eq "$(printf 'ATP-E2E-%03d' "$idx")" True "$(field "$fmt" live_cusum_fallback_ok)" \
    "$fmt: live CUSUM + e-process regime alarm automatically triggers deterministic PackFallback with strict fsck parity"
  idx=$((idx + 1))
  fge_assert_eq "$(printf 'ATP-E2E-%03d' "$idx")" True "$(field "$fmt" bench_520_aa_equal)" \
    "$fmt: 520-commit A/A control matches wire bytes identically on both ATP-Git and IncrementalBundle"
  idx=$((idx + 1))
done

fge_assert_cmd ATP-E2E-099 'both formats recorded pinned Git and all four receiver comparisons with strict fsck' \
  python3 -I -c 'import json, sys
rows = [json.loads(line) for line in open(sys.argv[1]) if line.strip()]
steps = {"stock_git_520_incremental", "fg_incremental_bundle_520", "fg_atp_networked_multipath_520_a",
         "fg_atp_networked_520_b_aa_control", "fg_atp_live_cusum_eprocess_fallback_520"}
assert len(rows) == 2 * len(steps)
for fmt in ("sha1", "sha256"):
    group = [row for row in rows if row["format"] == fmt]
    assert {row["step"] for row in group} == steps
    stock, = [row for row in group if row["step"] == "stock_git_520_incremental"]
    assert stock["git_pin"] == "git-2.54.0" and stock["git_version"] == "git version 2.54.0"
    assert all(row["sha256_object_parity"] and row["strict_fsck"] for row in group)' "$NDJSON"

fge_phase teardown
