#!/usr/bin/env bash
# e2e: Companion E2E & Counterfactual-Replay Verification for A11 Compiled
# Expected-Loss Decision Core (all 5 Loss Matrices) and Galaxy-Brain
# Transparency Card Engine across SHA-1 & SHA-256.
# Bead: frankengit-6mj0m.
set -euo pipefail

E2E_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
REPO_ROOT="$(cd "$E2E_ROOT/../.." && pwd -P)"
# shellcheck source=../../lib.sh
. "${FGE_LIB:-$E2E_ROOT/lib.sh}"

fge_init evidence-galaxy-brain-decision-core
fge_kind e2e-binary
fge_context bead frankengit-6mj0m
fge_context helper_runtime python3
fge_context evidence_class e2e_binary_galaxy_brain_decision_core
fge_context non_claim 'Companion verification of all 5 compiled expected-loss matrices, counterfactual flip tightness/accuracy, bit-exact offline NDJSON card replay, conservative fallback controls, and SIGTERM cleanup against real prebuilt fg in SHA-1 and SHA-256. Does not claim universal optimality outside the 5 declared loss matrices.'

fge_phase setup
FG_BIN="${FG_BIN:-}"
fge_assert_cmd GB-CORE-001 'FG_BIN names a prebuilt executable fg binary' test -n "$FG_BIN" -a -x "$FG_BIN"
fge_assert_cmd GB-CORE-002 'python3 is available to drive counterfactual-replay verification' command -v python3
fge_context fg_digest "$(fge_digest_file "$FG_BIN")"

WORK="$(fge_tempdir evidence-galaxy-brain-decision-core)"
NDJSON_LOG="$FGE_ARTIFACT_DIR/witness_decisions_evidence.ndjson"
SUMMARY="$FGE_ARTIFACT_DIR/galaxy_brain_decision_core_summary.json"

fge_phase action
fge_run_timeout 180 galaxy-brain-decision-core python3 -IB \
  "$E2E_ROOT/helpers/galaxy_brain_decision_core_e2e.py" \
  --repo-root "$REPO_ROOT" \
  --fg "$FG_BIN" \
  --work "$WORK/run" \
  --ndjson-out "$NDJSON_LOG" \
  --summary "$SUMMARY" || true

fge_assert_exit GB-CORE-003 0 "$FGE_LAST_EXIT" \
  'all 5 loss matrices pass tight counterfactual-flip verification, bit-exact NDJSON replay, conservative fallback, secret non-leakage, and SIGTERM hygiene in SHA-1 & SHA-256'

fge_phase assert
fge_assert_cmd GB-CORE-004 'summary JSON confirms 10 counterfactual flips, planted mutant rejection, 10 offline replays, and 0 orphans' \
  python3 -IB -c '
import json, sys
s = json.load(open(sys.argv[1], encoding="utf-8"))
assert s["status"] == "pass"
assert s["matrices_count"] == 5
assert len(s["counterfactual_verdicts"]) == 10
assert all(v["tight_at_minus_one"] and v["flipped_at_exact_shift"] for v in s["counterfactual_verdicts"])
assert s["planted_counterfactual_mutant_rejected"] is True
assert s["offline_replayed_cards"] == 10
assert s["tampered_card_rejected"] is True
assert s["all_8_card_kinds_verified"] == 8
assert s["compat_ledger_explain_verified"] is True
assert s["adversarial_conservative_fallbacks_verified"] == 55
assert s["cancellation"]["orphans"] == []
' "$SUMMARY"

fge_phase teardown
fge_note 'Verified all 5 compiled expected-loss matrices, 8 Galaxy-Brain card kinds, counterfactual flip accuracy, bit-exact offline replay from NDJSON, conservative fallback controls, and SIGTERM cleanup against real prebuilt fg.'
