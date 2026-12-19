#!/usr/bin/env bash
# e2e: hermetic immutable deployment-slot packaging, preflight probe,
# source-checkout mutation isolation, HTTP-405/tamper refusal, pruning,
# auto-rollback, and explicit rollback in SHA-1 and SHA-256.
# Bead: frankengit-decouple-live-forge-deploy-slot-85na.
set -euo pipefail

E2E_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
REPO_ROOT="$(cd "$E2E_ROOT/../.." && pwd -P)"
# shellcheck source=../../lib.sh
. "${FGE_LIB:-$E2E_ROOT/lib.sh}"

fge_init operator-deploy-slot-switchover
fge_kind e2e-binary
fge_context bead frankengit-decouple-live-forge-deploy-slot-85na
fge_context helper_runtime python3
fge_context evidence_class e2e_binary_deploy_slot_switchover
fge_context non_claim 'Hermetic loopback verification of ops/forge/deploy-slot.sh, ops/forge/slot_canary.py, and ops/forge/systemd/ templates against real prebuilt fg binaries and bun in SHA-1 and SHA-256. Never touches live /data/frankengit-forge, live host systemd units, or Cloudflare KV.'

fge_phase setup
FG_BIN="${FG_BIN:-}"
OLD_FG_BIN="${OLD_FG_BIN:-}"
if [ -z "$OLD_FG_BIN" ] && [ -x "/data/frankengit-forge/bin/fg-fc7715ffc" ]; then
  OLD_FG_BIN="/data/frankengit-forge/bin/fg-fc7715ffc"
fi
fge_assert_cmd DEPLOY-SLOT-001 'FG_BIN names a prebuilt executable fg binary' test -n "$FG_BIN" -a -x "$FG_BIN"
fge_assert_cmd DEPLOY-SLOT-002 'bun is available to run slot generate.ts and recovery_probe.ts' command -v bun
fge_context fg_digest "$(fge_digest_file "$FG_BIN")"
if [ -n "$OLD_FG_BIN" ] && [ -x "$OLD_FG_BIN" ]; then
  fge_context old_fg_digest "$(fge_digest_file "$OLD_FG_BIN")"
fi

WORK="$(fge_tempdir operator-deploy-slot-switchover)"
SUMMARY_REL="deploy_slot_switchover_summary.json"
SUMMARY="$FGE_ARTIFACT_DIR/$SUMMARY_REL"

fge_phase action
extra_args=()
if [ -n "$OLD_FG_BIN" ] && [ -x "$OLD_FG_BIN" ]; then
  extra_args+=(--old-fg "$OLD_FG_BIN")
fi
fge_run_timeout 300 deploy-slot-switchover python3 -IB "$E2E_ROOT/helpers/deploy_slot_switchover.py" \
  --repo-root "$REPO_ROOT" --fg "$FG_BIN" "${extra_args[@]}" --work "$WORK/run" --summary "$SUMMARY" || true
fge_assert_exit DEPLOY-SLOT-003 0 "$FGE_LAST_EXIT" \
  'hermetic SHA-1 and SHA-256 deployment-slot stage, probe, isolation, 405/tamper refusal, and rollback campaign exited 0'
if [ -f "$SUMMARY" ]; then
  fge_artifact "$SUMMARY_REL" deploy_slot_switchover_summary
fi

fge_phase assert
fge_assert_cmd DEPLOY-SLOT-004 \
  'systemd templates bind all 3 services to /current/ with zero /data/projects/frankengit/web refs and both SHA-1 & SHA-256 scenarios verified' \
  python3 -IB -c '
import json, sys
d = json.load(open(sys.argv[1]))
assert d["live_host_mutated"] is False
for unit in (
    "frankengit-forge.service",
    "frankengit-forge-asupersync.service",
    "frankengit-forge-pages.service",
    "frankengit-forge-pages.timer",
):
    assert d["systemd_audit"][unit] is True, unit
for fmt in ("sha1", "sha256"):
    row = d["formats"][fmt]
    assert row["slot_a_fg_mode_octal"] == "0500", fmt
    assert row["mutation_isolation_ok"] is True, fmt
    assert row["tampered_manifest_refused"] is True, fmt
    assert row["disk_ceiling_refused"] is True, fmt
    assert row["auto_rollback_on_postfail_ok"] is True, fmt
    assert row["manual_rollback_c_to_a_ok"] is True, fmt
    assert row["max_retained_slots_pruned_count"] <= 5, (fmt, row)
    assert row["canary_counterfactuals"] == {"clean": "promote", "noisy": "hold", "degraded": "rollback"}, (fmt, row)
    assert row["orphans"] == [], (fmt, row)
' "$SUMMARY"

fge_phase teardown
