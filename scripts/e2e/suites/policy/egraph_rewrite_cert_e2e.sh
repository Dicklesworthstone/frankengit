#!/usr/bin/env bash
# Companion E2E & Soundness-Falsification Suite for E-Graph Certified Policy &
# Query Rewriter (`frankengit-a2tmb`, `A13-T`).
#
# Layer-1 portable: zero host `git`, zero `jq`/`awk`/`perl`, inherits build
# offload policy, drives real prebuilt `fg` (`FG_BIN`) and the Rust soundness
# campaign across BOTH SHA-1 and SHA-256, emitting `frankengit.e2e.v1` NDJSON
# receipts with exact single-command replay.
set -euo pipefail

E2E_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
REPO_ROOT="$(cd "$E2E_ROOT/../.." && pwd -P)"
# shellcheck source=../../lib.sh
. "${FGE_LIB:-$E2E_ROOT/lib.sh}"

fge_init policy-egraph-rewrite-cert
fge_kind e2e-binary
fge_context bead frankengit-a2tmb
fge_context helper_runtime python3
fge_context evidence_class e2e_binary_egraph_rewrite_cert
fge_context non_claim 'Proves zero auth widening across 10,240 policy trees (163,840 env checks), all 5 planted unsound/forged/cross-policy/step-tamper/hash-chained certificate controls, 512-clause AC-stress & pre-allocation bounds, live SHA-1/SHA-256 fg graph view --certified-rewrites on/off parity, offline Galaxy-Brain rewrite_cert reproducibility, and SIGTERM drain; does not claim unbounded general theorem proving.'

fge_phase setup
FG_BIN="${FG_BIN:-}"
if [ -z "$FG_BIN" ] && [ -n "${CARGO_TARGET_DIR:-}" ] && [ -x "${CARGO_TARGET_DIR}/debug/fg" ]; then
  FG_BIN="${CARGO_TARGET_DIR}/debug/fg"
fi

fge_assert_cmd A2TMB-001 'FG_BIN names a prebuilt executable fg binary' \
  test -n "$FG_BIN" -a -x "$FG_BIN"
fge_assert_cmd A2TMB-002 'python3 is available to drive live E-Graph RewriteCertificate E2E verification' \
  command -v python3
fge_assert_cmd A2TMB-003 'canonical_ast, egraph_cert, policy_bridge, and campaign test enforce #![forbid(unsafe_code)]' \
  bash -c 'for f in "$@"; do grep -q "^#!\[forbid(unsafe_code)\]" "$f" || exit 1; done' _ \
    "$REPO_ROOT/crates/fgit-policy/src/canonical_ast.rs" \
    "$REPO_ROOT/crates/fgit-policy/src/egraph_cert.rs" \
    "$REPO_ROOT/crates/fgit-node/src/policy_bridge.rs" \
    "$REPO_ROOT/crates/fgit-node/tests/egraph_rewrite_cert_campaign.rs"
fge_context fg_digest "$(fge_digest_file "$FG_BIN")"

WORK="$(fge_tempdir policy-egraph-rewrite-cert)"
SUMMARY_REL="egraph_rewrite_cert_summary.json"
NDJSON_REL="egraph_rewrite_cert_receipts.ndjson"
SUMMARY_JSON="${FGE_ARTIFACT_DIR}/${SUMMARY_REL}"
NDJSON_LOG="${FGE_ARTIFACT_DIR}/${NDJSON_REL}"

fge_phase action
# 1. Live prebuilt fg CLI E2E across SHA-1 & SHA-256 (--certified-rewrites on/off,
#    pairwise_reference rollback parity, invalid flag exit-2 refusal, SIGTERM drain).
fge_run_timeout 180 egraph-rewrite-cert-live-cli \
  env PYTHONDONTWRITEBYTECODE=1 python3 -IB "$E2E_ROOT/helpers/egraph_rewrite_cert_e2e.py" \
    --fg "$FG_BIN" \
    --work "$WORK/run" \
    --summary "$SUMMARY_JSON" \
    --ndjson-out "$NDJSON_LOG" || true
fge_assert_exit A2TMB-004 0 "$FGE_LAST_EXIT" \
  'live prebuilt fg graph view verifies SHA-1 & SHA-256 --certified-rewrites on/off & pairwise rollback parity, invalid flag refusal, and SIGTERM drain'
if [ -f "$SUMMARY_JSON" ]; then
  fge_artifact "$SUMMARY_REL" egraph_rewrite_cert_summary
fi
if [ -f "$NDJSON_LOG" ]; then
  fge_artifact "$NDJSON_REL" egraph_rewrite_cert_receipts
fi

# 2. Rust 10,240-tree soundness campaign, 5 planted falsification controls,
#    512-clause AC-stress, saturation caps, pre-allocation ceilings, and offline card replay.
if [ -n "${FGIT_A2TMB_TEST_BIN:-}" ] && [ -x "${FGIT_A2TMB_TEST_BIN}" ]; then
  fge_run_timeout 180 egraph-rewrite-cert-rust-campaign \
    "${FGIT_A2TMB_TEST_BIN}" --nocapture || true
else
  fge_run_timeout 240 egraph-rewrite-cert-rust-campaign \
    cargo test --offline -p fgit-node --test egraph_rewrite_cert_campaign -- --nocapture || true
fi
fge_assert_exit A2TMB-005 0 "$FGE_LAST_EXIT" \
  'fgit-node egraph_rewrite_cert_campaign verifies 10,240-tree zero-widening soundness, 5 planted certificate mutants, 512-clause AC-stress, pre-alloc bounds, and offline Galaxy-Brain replay'

fge_phase assert
fge_assert_cmd A2TMB-006 \
  'summary JSON confirms SHA-1 & SHA-256 live CLI parity, rollback parity, invalid-flag refusal, and 0 orphans after SIGTERM' \
  python3 -IB -c '
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as fh:
    s = json.load(fh)
assert s["status"] == "pass", s
assert s["orphans"] == [], s
assert s["obligations_outstanding"] == 0, s
for fmt in ("sha1", "sha256"):
    row = s["formats"][fmt]
    assert row["canonical_parity_on_vs_off"] is True, row
    assert row["canonical_parity_vs_pairwise"] is True, row
    assert row["invalid_flag_refused_exit_2"] is True, row
' "$SUMMARY_JSON"

fge_note egraph-rewrite-cert-complete 'Verified 10,240-tree zero-auth-widening soundness, 5 planted certificate falsification mutants, 512-clause AC-stress, pre-allocation bounds, live SHA-1 & SHA-256 --certified-rewrites on/off parity, offline Galaxy-Brain rewrite_cert replay, and SIGTERM drain.'
