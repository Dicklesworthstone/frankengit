#!/usr/bin/env bash
# e2e: real `fg` binary persistent GRAPH-001 commit ancestry campaign across
# SHA-1 and SHA-256 (auto-persistence on import/branch/merge, oracle verification,
# O(1) generation pruning, non-authority deletion proof on `fg merge prepare`,
# long-history `fg branch update` + `fg pr fast-forward`, and paired refusal
# twins for `refs/replace/*` and `info/grafts`).
# Bead: frankengit-root-doctrine-x2mv.4.36. Not a cargo-test wrapper.
set -euo pipefail
E2E_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=../../lib.sh
. "${FGE_LIB:-$E2E_ROOT/lib.sh}"

fge_init commit-ancestry-graph-e2e
fge_context helper_runtime python3
fge_kind e2e-binary
fge_context bead frankengit-root-doctrine-x2mv.4.36
fge_context evidence_class e2e_binary_graph_001_ancestry
fge_context non_claim 'Drives the real fg CLI over generated SHA-1 and SHA-256 long histories (default 512 first-parent commits plus criss-cross and 3-parent octopus topologies); 100K-commit comparative timings live in docs/COMMIT_ANCESTRY_INDEX.md.'

fge_phase setup
FG_BIN="${FG_BIN:-}"
fge_assert_cmd GRAPH001-E2E-001 'FG_BIN names a prebuilt fg binary' test -n "$FG_BIN"
[ -x "$FG_BIN" ] || fge_die 'FG_BIN must name a prebuilt executable'

fge_phase action
WORK="$(fge_tempdir commit-ancestry-graph-e2e)"
SUMMARY="$WORK/summary.json"
CHAIN_LEN="${FG_GRAPH_E2E_CHAIN_LEN:-512}"
fge_run_timeout 300 campaign python3 "$E2E_ROOT/graph_ancestry_campaign.py" \
  --fg "$FG_BIN" --summary "$SUMMARY" --chain-len "$CHAIN_LEN" || true
fge_assert_exit GRAPH001-E2E-002 0 "$FGE_LAST_EXIT" 'real fg binary GRAPH-001 ancestry campaign ran to completion'
fge_artifact "$SUMMARY"

field() {
  python3 -c 'import json, sys; d = json.load(open(sys.argv[1])); print(d[sys.argv[2]][sys.argv[3]])' \
    "$SUMMARY" "$1" "$2"
}

fge_phase assert
idx=10
for fmt in sha1 sha256; do
  fge_context "${fmt}_metrics" "commits=$(field "$fmt" commit_count) max_gen=$(field "$fmt" max_generation) index_bytes=$(field "$fmt" index_bytes) anc_idx_us=$(field "$fmt" anc_indexed_us) anc_base_us=$(field "$fmt" anc_baseline_us) anc_aa_us=$(field "$fmt" anc_aa_us) mb_idx_us=$(field "$fmt" mb_indexed_us) mb_base_us=$(field "$fmt" mb_baseline_us) mb_aa_us=$(field "$fmt" mb_aa_us)"
  fge_assert_eq "$(printf 'GRAPH001-E2E-%03d' "$idx")" True "$(field "$fmt" auto_persisted_on_import)" \
    "$fmt: fg import automatically persisted valid GRAPH-001 index bound to authority head"
  idx=$((idx + 1))
  fge_assert_eq "$(printf 'GRAPH001-E2E-%03d' "$idx")" True "$(field "$fmt" oracle_verified_all)" \
    "$fmt: is-ancestor, criss-cross, and octopus merge-base queries matched canonical oracle with 0 disagreements"
  idx=$((idx + 1))
  fge_assert_eq "$(printf 'GRAPH001-E2E-%03d' "$idx")" True "$(field "$fmt" non_authority_bundle_identical)" \
    "$fmt: deleting persisted .fggraph1 produced byte-identical fg merge prepare candidate and bundle"
  idx=$((idx + 1))
  fge_assert_eq "$(printf 'GRAPH001-E2E-%03d' "$idx")" True "$(field "$fmt" branch_ff_and_nff_verified)" \
    "$fmt: long-history fg branch update fast-forward committed and refreshed GRAPH-001 while NFF refused"
  idx=$((idx + 1))
  fge_assert_eq "$(printf 'GRAPH001-E2E-%03d' "$idx")" True "$(field "$fmt" pr_ff_long_history_committed)" \
    "$fmt: fg pr fast-forward committed across the full long history using persisted GRAPH-001"
  idx=$((idx + 1))
  fge_assert_eq "$(printf 'GRAPH001-E2E-%03d' "$idx")" True "$(field "$fmt" refusal_twins_verified)" \
    "$fmt: refs/replace/* and info/grafts refused with passing near-identical permitted twins"
  idx=$((idx + 1))
done

fge_phase teardown
