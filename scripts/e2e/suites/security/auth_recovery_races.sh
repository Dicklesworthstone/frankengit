#!/usr/bin/env bash
# e2e: FG-042c auth recovery races, adversarial boundaries, and anti-downgrade campaign.
#
# Exercises race conditions, anti-downgrade invariants, privilege elevation bounds,
# passkey clone/replay detection, OAuth PKCE/redirect confinement, and oracle opacity
# in fgit-identity.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
REPOSITORY_ROOT="$(cd "$SCRIPT_DIR/../../../.." && pwd -P)"
# shellcheck source=/dev/null
. "$REPOSITORY_ROOT/scripts/e2e/lib.sh"

readonly ACCOUNT_SEC_TARGET='account_security'
readonly RECOVERY_TARGET='auth_adversarial_recovery'
readonly RUN_OBLIGATION='fg042c-auth-recovery-races-runner'

main() {
  local acct_exit=0
  local rec_exit=0
  local acct_output=''
  local rec_output=''
  local acct_passed=0
  local rec_passed=0

  fge_phase setup
  fge_context bead frankengit-fg042c-account-security-evidence-9xq9
  fge_context suite auth-recovery-races
  fge_context evidence_class local_exact
  fge_context non_claim 'in-process race and boundary model; does not claim distributed multi-node quorum recovery coordination'

  fge_phase action
  fge_obligation_open "$RUN_OBLIGATION" RunnerSlot
  fge_capture auth-account-security-tests \
    env CARGO_TARGET_DIR="${CARGO_TARGET_DIR}" \
    cargo test --locked -p fgit-identity --test "$ACCOUNT_SEC_TARGET" -- --nocapture || acct_exit=$?
  if [[ -n "${FGE_LAST_STDOUT_FILE:-}" && -f "${FGE_LAST_STDOUT_FILE}" ]]; then
    fge_artifact "$FGE_LAST_STDOUT_FILE" auth-account-security-stdout
    acct_output="$(<"${FGE_LAST_STDOUT_FILE}")"
  fi
  if [[ -n "${FGE_LAST_STDERR_FILE:-}" && -f "${FGE_LAST_STDERR_FILE}" ]]; then
    fge_artifact "$FGE_LAST_STDERR_FILE" auth-account-security-stderr
    acct_output="${acct_output}"$'\n'"$(<"${FGE_LAST_STDERR_FILE}")"
  fi

  fge_capture auth-adversarial-recovery-tests \
    env CARGO_TARGET_DIR="${CARGO_TARGET_DIR}" \
    cargo test --locked -p fgit-identity --test "$RECOVERY_TARGET" -- --nocapture || rec_exit=$?
  if [[ -n "${FGE_LAST_STDOUT_FILE:-}" && -f "${FGE_LAST_STDOUT_FILE}" ]]; then
    fge_artifact "$FGE_LAST_STDOUT_FILE" auth-adversarial-recovery-stdout
    rec_output="$(<"${FGE_LAST_STDOUT_FILE}")"
  fi
  if [[ -n "${FGE_LAST_STDERR_FILE:-}" && -f "${FGE_LAST_STDERR_FILE}" ]]; then
    fge_artifact "$FGE_LAST_STDERR_FILE" auth-adversarial-recovery-stderr
    rec_output="${rec_output}"$'\n'"$(<"${FGE_LAST_STDERR_FILE}")"
  fi
  fge_obligation_close "$RUN_OBLIGATION"

  acct_passed="$(printf '%s\n' "$acct_output" | grep -c '^test .* ok$' || true)"
  rec_passed="$(printf '%s\n' "$rec_output" | grep -c '^test .* ok$' || true)"

  fge_phase assert
  fge_assert_exit 'FG-042C-RACE-001' 0 "$acct_exit" \
    'fgit-identity account_security test target completes successfully'
  fge_assert_cmd 'FG-042C-RACE-001B' \
    'fgit-identity account_security executed at least 13 real Rust tests' \
    test "$acct_passed" -ge 13
  fge_assert_exit 'FG-042C-RACE-001C' 0 "$rec_exit" \
    'fgit-identity auth_adversarial_recovery test target completes successfully'
  fge_assert_cmd 'FG-042C-RACE-001D' \
    'fgit-identity auth_adversarial_recovery executed at least 7 real Rust tests' \
    test "$rec_passed" -ge 7

  fge_assert_contains 'FG-042C-RACE-002' "$acct_output" \
    'account_recovery_delay_and_cancellation_flow ... ok' \
    'active sessions successfully cancel pending recovery requests before delay expiration'
  fge_assert_contains 'FG-042C-RACE-003' "$acct_output" \
    'account_recovery_yields_honest_single_factor_strength ... ok' \
    'recovery session cannot masquerade as MultiFactor or satisfy strong-auth requirements'
  fge_assert_contains 'FG-042C-RACE-004' "$acct_output" \
    'privilege_elevation_lifecycle_and_strength_bounds ... ok' \
    'elevation tokens fail closed upon replay, expiration, principal mismatch, or action mismatch'
  fge_assert_contains 'FG-042C-RACE-005' "$acct_output" \
    'passkey_counter_regression_refused ... ok' \
    'passkey counter rollback or clone assertion replay is refused with CounterRegression'
  fge_assert_contains 'FG-042C-RACE-006' "$acct_output" \
    'authorization_code_redemption_and_single_use ... ok' \
    'OAuth authorization codes refuse re-redemption replay attempts'
  fge_assert_contains 'FG-042C-RACE-007' "$acct_output" \
    'redirect_uri_validation_rules ... ok' \
    'OAuth redirect URIs reject fragment identifiers and wildcards'
  fge_assert_contains 'FG-042C-RACE-008' "$acct_output" \
    'rate_limiting_lockout_and_oracle_defense ... ok' \
    'rate limiting preserves Invariant 17 oracle opacity between valid and nonexistent accounts'
  fge_assert_contains 'FG-042C-RACE-009' "$rec_output" \
    'holder_cancelled_recovery_stays_cancelled ... ok' \
    'holder-cancelled recovery cannot be revived by a racing completion attempt'
}

fge_init fg042c-auth-recovery-races
fge_cargo_target
fge_kind cargo-test-wrapper
main
