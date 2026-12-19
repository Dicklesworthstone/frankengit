#!/usr/bin/env bash
# Deterministic PCT simulation suite over real fgit-admission, fgit-authority,
# and persisted OneNode (FsqliteAuthorityStore) driven by fgit-lab::pct and
# asupersync::lab::LabRuntime.
# Bead: frankengit-root-doctrine-x2mv.4.47.
#
# HONEST EVIDENCE LABEL: this is a deterministic simulation over the real
# admission and authority code, NOT an end-to-end run of the compiled `fg`
# binary and NOT proof of native OS thread parking, sockets, or wall-clock I/O.
set -euo pipefail
E2E_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
REPO_ROOT="$(cd "$E2E_ROOT/../.." && pwd)"
# shellcheck source=../../lib.sh
. "${FGE_LIB:-$E2E_ROOT/lib.sh}"

fge_init admission-pct-simulation
fge_cargo_target
fge_kind cargo-test-wrapper
fge_context bead frankengit-root-doctrine-x2mv.4.47
fge_context evidence_class deterministic_pct_simulation
fge_context non_claim 'Deterministic PCT simulation over real fgit-admission, fgit-authority, and persisted OneNode code; NOT an end-to-end fg binary run and makes no claim about OS thread parking, sockets, or wall-clock timing.'

fge_phase setup
SEEDS="${FGIT_LAB_PCT_SEEDS:-256}"
fge_context seed_budget "$SEEDS"

fge_phase action
pct_unit_exit=0
fge_capture lab-pct-unit env \
  RCH_REQUIRE_REMOTE="${RCH_REQUIRE_REMOTE:-0}" \
  RCH_QUEUE_WHEN_BUSY="${RCH_QUEUE_WHEN_BUSY:-0}" \
  cargo test --locked -p fgit-lab --lib pct || pct_unit_exit=$?
fge_assert_exit LAB-PCT-001 0 "$pct_unit_exit" \
  'fgit-lab::pct scheduler unit tests (determinism, depth-2 inversion, refusal twins) pass'

sim_exit=0
fge_capture lab-pct-admission env \
  RCH_REQUIRE_REMOTE="${RCH_REQUIRE_REMOTE:-0}" \
  RCH_QUEUE_WHEN_BUSY="${RCH_QUEUE_WHEN_BUSY:-0}" \
  FGIT_LAB_PCT_SEEDS="$SEEDS" \
  cargo test --locked -p fgit-node --test admission_pct_lab -- --nocapture || sim_exit=$?
fge_assert_exit LAB-PCT-002 0 "$sim_exit" \
  'PCT admission simulation passes HEAD seed budget, basis-bound receive revalidation + refusal twins, byte-identical replay, persisted OneNode rounds, and oracle self-tests'

fge_phase assert
STDOUT_FILE="${FGE_LAST_STDOUT_FILE:-}"
STDERR_FILE="${FGE_LAST_STDERR_FILE:-}"
RECEIPT_FILE=""
RECEIPT_LINE=""
for candidate in "$STDOUT_FILE" "$STDERR_FILE"; do
  if [ -n "$candidate" ] && [ -f "$candidate" ]; then
    found="$(grep '"schema":"frankengit.lab.pct_admission.v1"' "$candidate" | tail -n 1 || true)"
    if [ -n "$found" ]; then
      RECEIPT_FILE="$candidate"
      RECEIPT_LINE="$found"
      break
    fi
  fi
done
fge_assert_cmd LAB-PCT-003 'simulation captured output file with receipt' test -n "$RECEIPT_FILE" -a -f "$RECEIPT_FILE"
if [ -n "$RECEIPT_FILE" ] && [ -f "$RECEIPT_FILE" ]; then
  fge_artifact "$RECEIPT_FILE" admission-pct-output
fi

fge_assert_cmd LAB-PCT-004 'canonical PCT denominator receipt emitted' test -n "$RECEIPT_LINE"
fge_assert_contains LAB-PCT-005 "$RECEIPT_LINE" '"not_fg_e2e":true' \
  'receipt explicitly declares not_fg_e2e=true (honest simulation evidence boundary)'
fge_assert_contains LAB-PCT-006 "$RECEIPT_LINE" '"per_seed_bound_denominator":' \
  'receipt records theoretical PCT per-seed coverage denominator'
fge_assert_contains LAB-PCT-007 "$RECEIPT_LINE" '"trace_fingerprint_seed_0":' \
  'receipt records deterministic seed-0 trace fingerprint'
fge_context pct_receipt "$RECEIPT_LINE"

BASIS_BOUND_RECEIPT_LINE=""
if [ -n "$RECEIPT_FILE" ] && [ -f "$RECEIPT_FILE" ]; then
  BASIS_BOUND_RECEIPT_LINE="$(grep '"schema":"frankengit.lab.pct_basis_bound.v1"' "$RECEIPT_FILE" | tail -n 1 || true)"
fi
fge_assert_contains LAB-PCT-008 "$BASIS_BOUND_RECEIPT_LINE" '"stale_revalidation_seeds":' \
  'basis-bound receive PCT receipt emitted with stale-basis revalidation count and seed-0 fingerprint'
fge_context basis_bound_receipt "$BASIS_BOUND_RECEIPT_LINE"

fge_phase teardown
