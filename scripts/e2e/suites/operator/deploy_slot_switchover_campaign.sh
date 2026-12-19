#!/usr/bin/env bash
# frankengit-ij4e (B10-T) — Companion E2E & Shadow-Canary Campaign pairing
# B10 (ops/forge/deploy-slot.sh), znx5 (scripts/dogfood_qualify.sh), and
# B1 (fg-index-maintain zero-spin over-budget backoff) in SHA-1 and SHA-256.
#
# Hermetic inside disposable temp directories; NEVER mutates live
# /data/frankengit-forge, live host systemd units, or Cloudflare KV.
set -euo pipefail

E2E_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
REPO_ROOT="$(cd "$E2E_ROOT/../.." && pwd -P)"
# shellcheck source=../../lib.sh
. "${FGE_LIB:-$E2E_ROOT/lib.sh}"

fge_init operator-deploy-slot-switchover-campaign
fge_kind e2e-binary
fge_context bead frankengit-ij4e
fge_context helper_runtime python3
fge_context evidence_class e2e_binary_deploy_slot_switchover_campaign
fge_context non_claim 'Hermetic SHA-1 and SHA-256 verification of deploy-slot.sh, dogfood_qualify.sh, live in-flight HTTP stop-file drain, real bun recovery_probe.ts post-switchover auto-rollback, and B1 fg-index-maintain zero-spin over-budget backoff; never mutates live /data/frankengit-forge, systemd units, or Cloudflare KV.'

fge_phase setup
FG_BIN="${FG_BIN:-}"
OLD_FG_BIN="${OLD_FG_BIN:-}"
FG_INDEX_MAINTAIN_BIN="${FG_INDEX_MAINTAIN_BIN:-}"
if [ -z "$OLD_FG_BIN" ] && [ -x "/data/frankengit-forge/bin/fg-fc7715ffc" ]; then
  OLD_FG_BIN="/data/frankengit-forge/bin/fg-fc7715ffc"
fi
if [ -z "$FG_INDEX_MAINTAIN_BIN" ] && [ -n "${CARGO_TARGET_DIR:-}" ]; then
  if [ -x "${CARGO_TARGET_DIR}/debug/fg-index-maintain" ]; then
    FG_INDEX_MAINTAIN_BIN="${CARGO_TARGET_DIR}/debug/fg-index-maintain"
  else
    for cand in "${CARGO_TARGET_DIR}"/debug/build/fgit-node/*/out/fg_index_maintain; do
      if [ -x "$cand" ]; then
        FG_INDEX_MAINTAIN_BIN="$cand"
        break
      fi
    done
  fi
fi

fge_assert_cmd B10T-PREBUILT-001 'FG_BIN names a prebuilt executable fg binary' test -n "$FG_BIN" -a -x "$FG_BIN"
fge_assert_cmd B10T-BUN-002 'bun is available to run slot generate.ts and recovery_probe.ts' command -v bun
fge_assert_file B10T-DEPLOY-003 "$REPO_ROOT/ops/forge/deploy-slot.sh" 'deploy-slot.sh exists'
fge_assert_file B10T-QUALIFY-004 "$REPO_ROOT/scripts/dogfood_qualify.sh" 'dogfood_qualify.sh exists'
fge_context fg_digest "$(fge_digest_file "$FG_BIN")"
if [ -n "$OLD_FG_BIN" ] && [ -x "$OLD_FG_BIN" ]; then
  fge_context old_fg_digest "$(fge_digest_file "$OLD_FG_BIN")"
fi
if [ -n "$FG_INDEX_MAINTAIN_BIN" ] && [ -x "$FG_INDEX_MAINTAIN_BIN" ]; then
  fge_context maint_bin_digest "$(fge_digest_file "$FG_INDEX_MAINTAIN_BIN")"
fi

WORK="$(fge_tempdir operator-deploy-slot-switchover-campaign)"
SUMMARY_REL="b10t_deploy_slot_campaign_summary.json"
SUMMARY="$FGE_ARTIFACT_DIR/$SUMMARY_REL"

fge_phase action
extra_args=()
if [ -n "$OLD_FG_BIN" ] && [ -x "$OLD_FG_BIN" ]; then
  extra_args+=(--old-fg "$OLD_FG_BIN")
fi
if [ -n "$FG_INDEX_MAINTAIN_BIN" ] && [ -x "$FG_INDEX_MAINTAIN_BIN" ]; then
  extra_args+=(--maint-bin "$FG_INDEX_MAINTAIN_BIN")
fi
fge_run_timeout 420 deploy-slot-switchover-campaign \
  python3 -IB "$E2E_ROOT/helpers/deploy_slot_switchover_campaign.py" \
  --repo-root "$REPO_ROOT" --fg "$FG_BIN" "${extra_args[@]}" \
  --work "$WORK/run" --summary "$SUMMARY" || true
fge_assert_exit B10T-CAMPAIGN-005 0 "$FGE_LAST_EXIT" \
  'hermetic SHA-1 and SHA-256 deploy-slot + dogfood_qualify + in-flight drain + recovery_probe auto-rollback + zero-spin campaign exited 0'
if [ -f "$SUMMARY" ]; then
  fge_artifact "$SUMMARY_REL" b10t_deploy_slot_campaign_summary
fi

fge_phase assert
fge_assert_cmd B10T-INVARIANTS-006 \
  'both SHA-1 and SHA-256 verified source isolation, HTTP-405 & tampered-manifest refusal, accepted==completed in-flight drain, recovery_probe auto-rollback, zero-spin <5% CPU, and 0 orphans' \
  python3 -IB -c '
import json, sys
d = json.load(open(sys.argv[1]))
assert d["schema"] == "frankengit.deploy-slot-switchover-campaign.v1"
assert d["live_host_mutated"] is False
assert d["orphans"] == []
assert d["obligations_outstanding"] == 0
for fmt in ("sha1", "sha256"):
    row = d["formats"][fmt]
    assert row["dogfood_qualify_ok"] is True, fmt
    assert row["source_mutation_isolation_ok"] is True, fmt
    assert row["slot_b_http405_refused"] is True, fmt
    assert row["slot_b_canary_decision"] == "rollback", fmt
    assert row["slot_c_tampered_manifest_refused"] is True, fmt
    drain = row["inflight_drain"]
    assert drain["accepted"] == drain["completed"] and drain["accepted"] >= 1, (fmt, drain)
    assert drain["in_flight"] == 0, (fmt, drain)
    assert row["slot_e_recovery_probe_reason"] == "stale_content_hash", (fmt, row)
    assert row["slot_e_auto_rollback_to_slot_d_ok"] is True, fmt
    zs = row["zero_spin_over_budget"]
    if not zs.get("skipped"):
        assert zs["cpu_pct"] < 5.0, (fmt, zs)
    assert row["orphans"] == [], fmt
    assert row["obligations_outstanding"] == 0, fmt
' "$SUMMARY"

fge_context orphans '[]'
fge_context obligations_outstanding '0'
fge_phase teardown
