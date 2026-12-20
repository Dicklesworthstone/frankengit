#!/usr/bin/env bash
# Master Companion Integration Campaign (`frankengit-8wmnz`, `A1..A6` & `A8..A13`).
#
# Composes and interference-tests ALL single-node Alien-Graveyard + Alien-Artifact
# breakthroughs simultaneously on ONE immutable prebuilt `fg` binary + pinned
# `fgit-proof-bridge-gen` + pinned `git-2.54.0` + pinned `leanprover/lean4:v4.32.0`
# across BOTH SHA-1 and SHA-256.
#
# Usage:
#   FG_BIN=/abs/path/to/fg FGIT_PROOF_BRIDGE_BIN=/abs/path/to/fgit-proof-bridge-gen \
#   FGIT_ORACLE_ROOT=/abs/path/to/oracle-root \
#     bash scripts/e2e/suites/benchmark/ambition_composed_campaign.sh
set -euo pipefail

E2E_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
REPO_ROOT="$(cd "$E2E_ROOT/../.." && pwd -P)"
# shellcheck source=../../lib.sh
. "${FGE_LIB:-$E2E_ROOT/lib.sh}"

fge_init benchmark-ambition-composed-campaign
fge_kind e2e-binary
fge_context bead frankengit-8wmnz
fge_context helper_runtime python3
fge_context evidence_class e2e_binary_ambition_composed_campaign
fge_context non_claim 'Verifies single-node simultaneous composition of A1..A6 and A8..A13 breakthroughs on ONE immutable candidate fg binary + pinned git-2.54.0 + Lean 4.32.0 across SHA-1 and SHA-256, including peak-load adversarial refusals, stop-file drain, and static rollback; does not claim multi-region WAN consensus.'

fge_phase setup
FG_BIN="${FG_BIN:-}"
FGIT_PROOF_BRIDGE_BIN="${FGIT_PROOF_BRIDGE_BIN:-}"
ORACLE_ROOT="${FGIT_ORACLE_ROOT:-${HOME}/.cache/frankengit/git-oracle}"
ORACLE_INSTALL="${ORACLE_ROOT}/installs/git-2.54.0"

if [ -z "$FG_BIN" ] && [ -n "${CARGO_TARGET_DIR:-}" ] && [ -x "${CARGO_TARGET_DIR}/debug/fg" ]; then
  FG_BIN="${CARGO_TARGET_DIR}/debug/fg"
fi
if [ -z "$FGIT_PROOF_BRIDGE_BIN" ] && [ -n "$FG_BIN" ] && [ -x "$(dirname "$FG_BIN")/fgit-proof-bridge-gen" ]; then
  FGIT_PROOF_BRIDGE_BIN="$(dirname "$FG_BIN")/fgit-proof-bridge-gen"
fi

fge_assert_cmd MSTR-001 'FG_BIN names a prebuilt executable fg binary' test -n "$FG_BIN" -a -x "$FG_BIN"
fge_assert_cmd MSTR-002 'FGIT_PROOF_BRIDGE_BIN names a prebuilt executable proof-bridge binary' test -n "$FGIT_PROOF_BRIDGE_BIN" -a -x "$FGIT_PROOF_BRIDGE_BIN"
fge_assert_cmd MSTR-003 'python3 and pinned git-2.54.0 oracle verify cleanly' \
  bash -c 'command -v python3 >/dev/null && bash "$1" verify git-2.54.0 >/dev/null && test -x "$2/bin/git"' \
  _ "$REPO_ROOT/scripts/e2e/oracle/oracle.sh" "$ORACLE_INSTALL"
fge_assert_cmd MSTR-004 'Master companion driver fail-closed unit tests pass' \
  env PYTHONDONTWRITEBYTECODE=1 python3 -IB "$REPO_ROOT/scripts/e2e/helpers/test_ambition_composed_campaign.py"

fge_context fg_digest "$(fge_digest_file "$FG_BIN")"
fge_context fgit_proof_bridge_digest "$(fge_digest_file "$FGIT_PROOF_BRIDGE_BIN")"

WORK="$(fge_tempdir benchmark-ambition-composed-campaign)"
SUMMARY_REL="ambition_composed_campaign_summary.json"
NDJSON_REL="ambition_composed_campaign_receipts.ndjson"
SUMMARY_JSON="${FGE_ARTIFACT_DIR}/${SUMMARY_REL}"
NDJSON_LOG="${FGE_ARTIFACT_DIR}/${NDJSON_REL}"

EXTRA_ARGS=(--oracle-root "$ORACLE_ROOT")
if [ -n "${CARGO_TARGET_DIR:-}" ]; then
  EXTRA_ARGS+=(--cargo-target-dir "$CARGO_TARGET_DIR")
fi

fge_phase action
fge_run_timeout 1500 ambition-composed-driver \
  env PYTHONDONTWRITEBYTECODE=1 python3 -IB "$REPO_ROOT/scripts/e2e/helpers/ambition_composed_campaign.py" \
    --repo-root "$REPO_ROOT" \
    --fg "$FG_BIN" \
    --proof-bridge "$FGIT_PROOF_BRIDGE_BIN" \
    --oracle-install "$ORACLE_INSTALL" \
    --work "$WORK/run" \
    --summary "$SUMMARY_JSON" \
    --ndjson "$NDJSON_LOG" \
    "${EXTRA_ARGS[@]}" || true
DRIVER_RC=$FGE_LAST_EXIT

if [ -f "$SUMMARY_JSON" ]; then
  fge_artifact "$SUMMARY_REL" ambition_composed_campaign_summary
fi
if [ -f "$NDJSON_LOG" ]; then
  fge_artifact "$NDJSON_REL" ambition_composed_campaign_receipts
fi

fge_phase assert
fge_assert_exit MSTR-005 0 "$DRIVER_RC" \
  'Master campaign verified simultaneous A1..A6 + A8..A13 composition across SHA-1 & SHA-256 on one immutable candidate'
fge_assert_file MSTR-006 "$SUMMARY_JSON" 'ambition_composed_campaign_summary.json artifact emitted'
fge_assert_file MSTR-007 "$NDJSON_LOG" 'ambition_composed_campaign_receipts.ndjson artifact emitted'
fge_assert_cmd MSTR-008 'summary passes strict fail-closed Master validator with zero orphans and zero binary drift' \
  env PYTHONDONTWRITEBYTECODE=1 python3 -IB -c '
import json, pathlib, sys
sys.path.insert(0, str(pathlib.Path(sys.argv[1]).resolve()))
import ambition_composed_campaign as drv
drv.validate_master_summary(json.loads(pathlib.Path(sys.argv[2]).read_text(encoding="utf-8")))
' "$REPO_ROOT/scripts/e2e/helpers" "$SUMMARY_JSON"

fge_phase teardown
fge_note ambition-composed-complete 'Completed Master Companion Integration Campaign (A1..A6 & A8..A13) across SHA-1 and SHA-256.'
