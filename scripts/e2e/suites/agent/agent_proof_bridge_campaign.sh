#!/usr/bin/env bash
# e2e-binary: Companion E2E Campaign for independent multi-key agent ECC
# verification (9 negative classes + permitted twin + recover-ecc +
# abort-reservation + monotonic revocation), GRAPH-007 zero-disclosure
# (CLI + live loopback HTTP + SIGTERM containment), and Lean 4 v4.32.0
# bidirectional proof bridge (HIST-04..08 + orphan-bead + claims check).
# Bead: frankengit-verify-agent-proof-bridge-campaign-k8eq
set -euo pipefail

E2E_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
REPO_ROOT="$(cd "$E2E_ROOT/../.." && pwd -P)"
# shellcheck source=../../lib.sh
. "${FGE_LIB:-$E2E_ROOT/lib.sh}"

fge_init agent-proof-bridge-campaign
fge_kind e2e-binary
fge_context bead frankengit-verify-agent-proof-bridge-campaign-k8eq
fge_context helper_runtime python3
fge_context evidence_class e2e_binary_agent_proof_bridge_campaign
fge_context non_claim 'Drives real prebuilt fg (two-process Ed25519 producer/verifier, native task situation, recover-ecc, abort-reservation, monotonic revocation, GRAPH-007 CLI & loopback HTTP + SIGTERM) across SHA-1 & SHA-256 alongside live Lean 4 v4.32.0 proof_lane.sh, check-inventory orphan guard, and fgit-registry-check claims on one local host; does not replace multi-host HSM custody or unbounded infinite-trace theorem proving.'

fge_phase setup
FG_BIN="${FG_BIN:-}"
fge_assert_cmd K8EQ-001 'FG_BIN names a prebuilt executable fg binary' test -x "$FG_BIN"
fge_assert_cmd K8EQ-002 'python3 is available to drive agent + proof-bridge campaign' command -v python3

FG_DIR="$(cd "$(dirname "$FG_BIN")" && pwd -P)"
PROOF_BRIDGE_BIN="${FGIT_PROOF_BRIDGE_BIN:-$FG_DIR/fgit-proof-bridge-gen}"
REGISTRY_CHECK_BIN="${FGIT_REGISTRY_CHECK_BIN:-$FG_DIR/fgit-registry-check}"
fge_assert_cmd K8EQ-003 'prebuilt fgit-proof-bridge-gen and fgit-registry-check binaries exist' \
  test -x "$PROOF_BRIDGE_BIN" -a -x "$REGISTRY_CHECK_BIN"

fge_context fg_digest "$(fge_digest_file "$FG_BIN")"
fge_context proof_bridge_digest "$(fge_digest_file "$PROOF_BRIDGE_BIN")"
fge_context registry_check_digest "$(fge_digest_file "$REGISTRY_CHECK_BIN")"

WORK="$(fge_tempdir agent-proof-bridge-campaign)"
SUMMARY_REL="agent_proof_bridge_campaign_summary.json"
SUMMARY="$FGE_ARTIFACT_DIR/$SUMMARY_REL"

fge_phase action
fge_run_timeout 600 agent-proof-bridge-campaign \
  python3 -IB "$E2E_ROOT/helpers/agent_proof_bridge_campaign.py" \
    --repo-root "$REPO_ROOT" \
    --fg "$FG_BIN" \
    --proof-bridge-bin "$PROOF_BRIDGE_BIN" \
    --registry-check-bin "$REGISTRY_CHECK_BIN" \
    --work "$WORK/run" \
    --summary "$SUMMARY" || true

fge_assert_exit K8EQ-004 0 "$FGE_LAST_EXIT" \
  'two-key agent ECC (9 negative classes + permitted twin + recover/abort/revocation), GRAPH-007 zero-disclosure (CLI + HTTP + SIGTERM), and Lean 4.32.0 proof bridge exited 0'

if [ -f "$SUMMARY" ]; then
  fge_artifact "$SUMMARY_REL" agent_proof_bridge_campaign_summary
fi

fge_phase assert
fge_assert_cmd K8EQ-005 \
  'summary JSON confirms SHA-1 & SHA-256 9/9 refusals, recover-ecc, abort-reservation, GRAPH-007 zero-disclosure, Lean HIST-04/05/07 closed-differentially + HIST-06/08 authority-store-real-component-modelled, claims check, and 0 orphans' \
  python3 -IB -c '
import json, sys
d = json.load(open(sys.argv[1]))
assert d["orphans"] == [], d
assert d["obligations_outstanding"] == 0, d
for fmt in ("sha1", "sha256"):
    row = d["domains"][fmt]
    negs = row["negative_refusals_9_of_9"]
    for k in (
        "missing_attestation",
        "producer_self_signed",
        "sponsor_signed",
        "verdict_rejected",
        "expired",
        "cross_tenant_replay",
        "revoked_verifier_key",
        "head_unchanged_after_pre_commit_refusals",
        "head_unchanged_after_revoked_refusal",
    ):
        assert negs[k] is True, (fmt, k, negs)
    assert negs["tampered_field"], (fmt, negs)
    assert negs["cross_domain_replay"], (fmt, negs)
    assert row["permitted_committed"] is True, (fmt, row)
    assert row["recover_ecc_idempotent"] is True, (fmt, row)
    assert row["abort_reservation_started_refused"] is True, (fmt, row)
    assert row["abort_reservation_unstarted_permitted"] is True, (fmt, row)
    assert row["abort_reservation_idempotent"] is True, (fmt, row)
    assert row["revoker_principal_exact_owner"] is True, (fmt, row)
    assert row["zero_principal_revocation_refused"] is True, (fmt, row)
    g = row["graph_007_cli"]
    assert g["owner_intent_runs"] == 1 and g["owner_effect_records"] >= 1, (fmt, g)
    assert g["non_owner_intent_runs"] == 0 and g["non_owner_effect_records"] == 0, (fmt, g)
    assert g["zero_disclosure_invariant_with_unauthorized_task"] is True, (fmt, g)
    h = row["graph_007_http_and_sigterm"]
    assert h["http_unauth_status"] in (401, 403), (fmt, h)
    assert h["http_auth_status"] == 200 and h["port_reaped"] is True, (fmt, h)
lean = d["lean_proof_bridge"]
assert "4.32.0" in lean["lean_version"], lean
assert lean["proof_lane_failed"] == 0 and lean["proof_lane_passed"] >= 50, lean
assert lean["proof_lane_orphans"] == [], lean
assert lean["check_inventory_live_ok"] is True, lean
assert lean["check_inventory_planted_orphan_refused"] is True, lean
assert lean["claims_check_ok"] is True, lean
' "$SUMMARY"

fge_phase teardown
fge_note 'Verified two-key independent Ed25519 agent ECC (9 negative classes + permitted twin + recover-ecc + abort-reservation + monotonic revocation), GRAPH-007 zero-disclosure (CLI + live loopback HTTP + SIGTERM), and live Lean 4.32.0 bidirectional proof bridge (HIST-04..08 + orphan-bead + claims check).'
