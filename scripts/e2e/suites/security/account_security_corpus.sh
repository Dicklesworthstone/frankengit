#!/usr/bin/env bash
# e2e: FG-042c account security adversarial and recovery campaign.
#
# Exercises passkeys, OAuth PKCE, rate limiting, delay-and-notify recovery,
# and privilege elevation reauth controls via fgit-identity test targets.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
REPOSITORY_ROOT="$(cd "$SCRIPT_DIR/../../../.." && pwd -P)"
# shellcheck source=../../lib.sh
. "$REPOSITORY_ROOT/scripts/e2e/lib.sh"

readonly TEST_NAME='account_security'
readonly RUN_OBLIGATION='fg042c-account-security-corpus-runner'

main() {
  local test_exit=0
  local output=''

  fge_phase setup
  fge_context bead frankengit-fg042c-account-security-evidence-9xq9
  fge_context suite account-security-corpus
  fge_context evidence_class local_exact
  fge_context non_claim 'in-process pure-Rust cryptographic and protocol validation; does not claim live third-party WebAuthn browser hardware token interaction'

  fge_phase action
  fge_obligation_open "$RUN_OBLIGATION" RunnerSlot
  fge_cargo_test account-security-corpus-tests \
    -p fgit-identity --test "$TEST_NAME" -- --nocapture || test_exit=$?
  fge_obligation_close "$RUN_OBLIGATION"

  if [[ -n "${FGE_TEST_STDOUT_FILE:-}" && -f "${FGE_TEST_STDOUT_FILE}" ]]; then
    fge_artifact "$FGE_TEST_STDOUT_FILE" account-security-corpus-stdout
    output="$(<"$FGE_TEST_LOG")"
  fi
  if [[ -n "${FGE_TEST_STDERR_FILE:-}" && -f "${FGE_TEST_STDERR_FILE}" ]]; then
    fge_artifact "$FGE_TEST_STDERR_FILE" account-security-corpus-stderr
  fi

  fge_phase assert
  fge_assert_exit 'FG-042C-E2E-001' 0 "$test_exit" \
    'the account security corpus test target completes successfully'
  fge_assert_contains 'FG-042C-E2E-002' "$output" \
    'passkey_registration_and_assertion_roundtrip' \
    'passkey WebAuthn registration and assertion roundtrip succeeds with MultiFactor strength'
  fge_assert_contains 'FG-042C-E2E-003' "$output" \
    'passkey_counter_regression_refused' \
    'passkey authenticator clone/replay attempts trip monotonic counter regression defense'
  fge_assert_contains 'FG-042C-E2E-004' "$output" \
    'authorization_code_redemption_and_single_use' \
    'an OAuth code with a PKCE S256 challenge is redeemed once and refused the second time'
  fge_assert_contains 'FG-042C-E2E-005' "$output" \
    'redirect_uri_validation_rules' \
    'OAuth redirect URI validation strictly rejects fragments and wildcards'
  fge_assert_contains 'FG-042C-E2E-006' "$output" \
    'rate_limiting_lockout_and_oracle_defense' \
    'three failures lock an account for the configured time, and an unknown account answers the same'
  fge_assert_contains 'FG-042C-E2E-007' "$output" \
    'account_recovery_delay_and_cancellation_flow' \
    'recovery needs a notification and 24 hours, and stays refused once the holder cancelled it'
  fge_assert_contains 'FG-042C-E2E-008' "$output" \
    'account_recovery_yields_honest_single_factor_strength' \
    'recovery sessions bind strictly to single-factor authentication strength'
  fge_assert_contains 'FG-042C-E2E-009' "$output" \
    'privilege_elevation_lifecycle_and_strength_bounds' \
    'privilege elevation tokens enforce 300s window and action binding'
  fge_assert_contains 'FG-042C-E2E-010' "$output" \
    'pkce_s256_derivation_and_verification' \
    'PKCE S256 accepts the right verifier and refuses a wrong and a short one'
  fge_assert_contains 'FG-042C-E2E-011' "$output" \
    'authorization_code_exact_redirect_uri_enforced' \
    'an OAuth code is refused for a redirect URI other than the registered one'
  fge_assert_contains 'FG-042C-E2E-012' "$output" '0 ignored' \
    'no account security test is skipped'
}

fge_init fg042c-account-security-corpus
fge_context helper_runtime python3
fge_cargo_target python3 -IB "$FGE_REPO_ROOT/scripts/e2e/helpers/cargo_test.py"
fge_kind cargo-test-wrapper
main
