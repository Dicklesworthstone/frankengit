#!/usr/bin/env bash
# Companion Planted-Mutation & Independent Replay Campaign (`frankengit-1s2a`,
# `B11-T`, pairs `frankengit-harden-perf-targets-oracle-gaps-auyv`).
#
# Layer-1 portable: uses pinned sandboxed Git 2.54.0 (`oracle.sh`), ZERO host
# `git`, ZERO `RCH_CARGO_WRAPPER_BYPASS=1`, declares `helper_runtime python3`,
# and emits `frankengit.e2e.v1` NDJSON receipts with exact replay command.
set -euo pipefail

E2E_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
REPO_ROOT="$(cd "$E2E_ROOT/../.." && pwd -P)"
# shellcheck source=../../lib.sh
. "${FGE_LIB:-$E2E_ROOT/lib.sh}"

fge_init benchmark-perf-oracle-hardening
fge_kind e2e-binary
fge_context bead frankengit-1s2a
fge_context helper_runtime python3
fge_context evidence_class e2e_binary_perf_oracle_hardening
fge_context non_claim 'Proves all 5 planted single-field oracle mutations (PERF-007 pagination/cohort, PERF-009 forge restore readback in SHA-1 & SHA-256, PERF-001 direct-vs-proxy isolation, PERF-008 stale incremental lag, strict-threshold + smoke disclosure), SIGINT no-credit cancellation, and clean live A/A replay against prebuilt fg + pinned git-2.54.0; does not promote smoke runs as hosted SLOs.'

fge_phase setup
FG_BIN="${FG_BIN:-}"
if [ -z "$FG_BIN" ] && [ -n "${CARGO_TARGET_DIR:-}" ] && [ -x "${CARGO_TARGET_DIR}/debug/fg" ]; then
  FG_BIN="${CARGO_TARGET_DIR}/debug/fg"
fi

fge_assert_cmd B11T-001 'FG_BIN names a prebuilt executable fg binary' \
  test -n "$FG_BIN" -a -x "$FG_BIN"
fge_assert_cmd B11T-002 'python3 is available to drive B11-T planted-mutation campaign' \
  command -v python3
fge_assert_cmd B11T-003 'verify.sh perf executes both perf_targets.sh and independent_replay.sh' \
  bash -c 'grep -q "suites/benchmark/perf_targets.sh" "$1" && grep -q "suites/benchmark/independent_replay.sh" "$1"' _ \
    "$REPO_ROOT/scripts/verify.sh"
fge_context fg_digest "$(fge_digest_file "$FG_BIN")"

WORK="$(fge_tempdir benchmark-perf-oracle-hardening)"
SUMMARY_REL="perf_oracle_hardening_summary.json"
NDJSON_REL="perf_oracle_hardening_receipts.ndjson"
SUMMARY_JSON="${FGE_ARTIFACT_DIR}/${SUMMARY_REL}"
NDJSON_LOG="${FGE_ARTIFACT_DIR}/${NDJSON_REL}"

fge_phase action
fge_run_timeout 2700 perf-oracle-hardening-driver \
  env PYTHONDONTWRITEBYTECODE=1 python3 -IB \
    "$E2E_ROOT/helpers/perf_oracle_hardening_campaign.py" \
    --repo-root "$REPO_ROOT" \
    --fg "$FG_BIN" \
    --work "$WORK/run" \
    --summary "$SUMMARY_JSON" \
    --ndjson-out "$NDJSON_LOG" || true
fge_assert_exit B11T-004 0 "$FGE_LAST_EXIT" \
  'all 5 planted oracle mutations killed, clean SHA-1 & SHA-256 live replay passed, and SIGINT cancellation left zero fabricated pass receipt'

if [ -f "$SUMMARY_JSON" ]; then
  fge_artifact "$SUMMARY_REL" perf_oracle_hardening_summary
fi
if [ -f "$NDJSON_LOG" ]; then
  fge_artifact "$NDJSON_REL" perf_oracle_hardening_receipts
fi

fge_phase assert
fge_assert_cmd B11T-005 \
  'summary JSON confirms 5/5 mutants killed, explicit gzl_smoke_mode & threshold_enforcement_state, raw A/A samples, and 0 orphans' \
  python3 -IB -c '
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as fh:
    s = json.load(fh)
assert s["status"] == "pass", s
assert s["mutants_killed"] == 5 and s["mutants_total"] == 5, s
assert s["gzl_smoke_mode"] is True, s
assert s["threshold_enforcement_state"] == "advisory_specified", s
assert s["mutant_5_strict_and_replay"]["strict_enforcement_state"] == "enforced_active", s
assert s["mutant_5_strict_and_replay"]["strict_exit_code"] != 0, s
assert s["mutant_5_strict_and_replay"]["advisory_oracle_failures"] == 0, s
assert s["orphans"] == [], s
assert s["obligations_outstanding"] == 0, s
assert s["sigint_cancellation"]["fg_serve_http_observed_before_sigint"] >= 1, s
assert s["sigint_cancellation"]["orphan_negative_control_caught"] is True, s
' "$SUMMARY_JSON"

fge_note perf-oracle-hardening-complete 'Verified 5/5 planted perf_targets.py oracle mutations killed, clean SHA-1 & SHA-256 live replay with raw A/A samples, explicit gzl_smoke_mode & threshold_enforcement_state disclosure, and SIGINT no-credit cancellation.'
