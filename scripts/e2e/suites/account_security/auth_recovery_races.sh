#!/usr/bin/env bash
# e2e: FG-042c recovery + re-auth race, elevation-token lifecycle, session revocation,
# and live `fg principal` revocation/reactivation controls across SHA-1 and SHA-256.
#
# Exercises the recovery state machine's delay/notification/downgrade wall,
# real reauth/elevation-token enforcement (single use, principal/action binding,
# strength floor, expiry), session revocation & rotation walls, and live `fg`
# principal deprovision/idempotent-replay/reactivation controls.
#
# Pure bash plus coreutils, per FG-000A-PORT-019.
set -euo pipefail

AR_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
AR_REPO=$(cd "$AR_DIR/../../../.." && pwd)
# shellcheck source=/dev/null
. "$AR_REPO/scripts/e2e/lib.sh"

fge_init fg042c-auth-recovery-races
fge_cargo_target
fge_kind cargo-test-wrapper
fge_context bead frankengit-fg042c-account-security-evidence-9xq9
fge_context crate fgit-identity
fge_context evidence_class E1+E2

run_fg_principal_revocation_domain() {
  local fg_bin="$1"
  local work_dir="$2"
  local domain="$3"
  local store="$work_dir/$domain/store"
  local tenant="11111111111111111111111111111111"
  local repo="22222222222222222222222222222222"
  local admin="33333333333333333333333333333333"
  local user="44444444444444444444444444444444"

  mkdir -p "$store"
  fge_run_ok "fg-init-${domain}" "$fg_bin" init "$store" "$tenant" "$repo" "$domain"

  local dep_rc=0 dep_out=""
  fge_capture "fg-deprov-${domain}" \
    "$fg_bin" principal deprovision "$store" "$tenant" "$repo" "$user" \
    --trusted-local --principal "$admin" --idempotency-key "deprov-${domain}" \
    --reason "account_compromise_drill" --object-format "$domain" --json || dep_rc=$?
  dep_out="${FGE_LAST_STDOUT:-}"$'\n'"${FGE_LAST_STDERR:-}"
  fge_assert_exit "FG-042C-RACES-020-${domain}" 0 "$dep_rc" \
    "fg principal deprovision revokes target principal (${domain})"
  fge_assert_contains "FG-042C-RACES-021-${domain}" "$dep_out" \
    '"outcome":"revoked"' \
    "deprovision receipt records outcome=revoked (${domain})"

  local replay_rc=0 replay_out=""
  fge_capture "fg-deprov-replay-${domain}" \
    "$fg_bin" principal deprovision "$store" "$tenant" "$repo" "$user" \
    --trusted-local --principal "$admin" --idempotency-key "deprov-${domain}" \
    --reason "account_compromise_drill" --object-format "$domain" --json || replay_rc=$?
  replay_out="${FGE_LAST_STDOUT:-}"$'\n'"${FGE_LAST_STDERR:-}"
  fge_assert_exit "FG-042C-RACES-022-${domain}" 0 "$replay_rc" \
    "replayed deprovision key is idempotent (${domain})"
  fge_assert_contains "FG-042C-RACES-023-${domain}" "$replay_out" \
    '"idempotent_replay":true' \
    "replayed deprovision reports idempotent_replay=true (${domain})"

  local st_rc=0 st_out=""
  fge_capture "fg-status-deprov-${domain}" \
    "$fg_bin" principal status "$store" "$tenant" "$repo" "$user" \
    --trusted-local --object-format "$domain" --json || st_rc=$?
  st_out="${FGE_LAST_STDOUT:-}"$'\n'"${FGE_LAST_STDERR:-}"
  fge_assert_exit "FG-042C-RACES-024-${domain}" 0 "$st_rc" \
    "fg principal status reads deprovisioned state (${domain})"
  fge_assert_contains "FG-042C-RACES-025-${domain}" "$st_out" \
    '"status":"deprovisioned"' \
    "principal status confirms status=deprovisioned (${domain})"

  local react_rc=0 react_out=""
  fge_capture "fg-reactivate-${domain}" \
    "$fg_bin" principal reactivate "$store" "$tenant" "$repo" "$user" \
    --trusted-local --principal "$admin" --idempotency-key "react-${domain}" \
    --reason "verified_recovery_complete" --object-format "$domain" --json || react_rc=$?
  react_out="${FGE_LAST_STDOUT:-}"$'\n'"${FGE_LAST_STDERR:-}"
  fge_assert_exit "FG-042C-RACES-026-${domain}" 0 "$react_rc" \
    "fg principal reactivate restores principal after verified recovery (${domain})"
  fge_assert_contains "FG-042C-RACES-026B-${domain}" "$react_out" \
    "\"principal\":\"${user}\"" \
    "reactivate receipt records exact target principal (${domain})"

  local st2_rc=0 st2_out=""
  fge_capture "fg-status-active-${domain}" \
    "$fg_bin" principal status "$store" "$tenant" "$repo" "$user" \
    --trusted-local --object-format "$domain" --json || st2_rc=$?
  st2_out="${FGE_LAST_STDOUT:-}"$'\n'"${FGE_LAST_STDERR:-}"
  fge_assert_exit "FG-042C-RACES-027-${domain}" 0 "$st2_rc" \
    "fg principal status reads reactivated state (${domain})"
  fge_assert_contains "FG-042C-RACES-028-${domain}" "$st2_out" \
    '"reactivation_count":1' \
    "principal status preserves reactivation_count=1 audit trail (${domain})"
}

fge_phase setup

fge_assert_file FG-042C-RACES-FILE \
  "$AR_REPO/crates/fgit-identity/src/recovery.rs" \
  "the delay-and-notify recovery state machine is present"

work_dir="$(fge_tempdir auth-recovery-races)"
fg_bin="${FG_BIN:-}"
if [[ -z "$fg_bin" ]]; then
  fge_run_ok fg-build env CARGO_TARGET_DIR="${CARGO_TARGET_DIR}" \
    cargo build --locked -p fgit-cli --bin fg
  fg_bin="${CARGO_TARGET_DIR}/debug/fg"
fi

fge_phase action

recovery_rc=0
recovery_out=""
fge_capture "recovery-races" \
  env CARGO_TARGET_DIR="${CARGO_TARGET_DIR}" \
  cargo test --locked -p fgit-identity --test auth_adversarial_recovery -- --nocapture || recovery_rc=$?
recovery_out="${FGE_LAST_STDOUT:-}"$'\n'"${FGE_LAST_STDERR:-}"
recovery_passed="$(printf '%s\n' "$recovery_out" | grep -c '^test .* ok$' || true)"

reauth_rc=0
reauth_out=""
fge_capture "reauth-elevation" \
  env CARGO_TARGET_DIR="${CARGO_TARGET_DIR}" \
  cargo test --locked -p fgit-identity --test account_security -- privilege_elevation_lifecycle_and_strength_bounds --nocapture || reauth_rc=$?
reauth_out="${FGE_LAST_STDOUT:-}"$'\n'"${FGE_LAST_STDERR:-}"
reauth_passed="$(printf '%s\n' "$reauth_out" | grep -c '^test .* ok$' || true)"

elevation_rc=0
elevation_out=""
fge_capture "reauth-lifecycle" \
  env CARGO_TARGET_DIR="${CARGO_TARGET_DIR}" \
  cargo test --locked -p fgit-identity --test auth_adversarial_rate_limit -- elevation --nocapture || elevation_rc=$?
elevation_out="${FGE_LAST_STDOUT:-}"$'\n'"${FGE_LAST_STDERR:-}"
elevation_passed="$(printf '%s\n' "$elevation_out" | grep -c '^test .* ok$' || true)"

sessions_rc=0
sessions_out=""
fge_capture "session-revocation-races" \
  env CARGO_TARGET_DIR="${CARGO_TARGET_DIR}" \
  cargo test --locked -p fgit-identity --test auth_adversarial_sessions -- --nocapture || sessions_rc=$?
sessions_out="${FGE_LAST_STDOUT:-}"$'\n'"${FGE_LAST_STDERR:-}"
sessions_passed="$(printf '%s\n' "$sessions_out" | grep -c '^test .* ok$' || true)"

fge_phase assert

fge_assert_exit FG-042C-RACES-001 0 "$recovery_rc" \
  'delay floor, notification requirement, early-completion refusal, one-shot completion, and the SingleFactor downgrade wall all execute and pass'
fge_assert_cmd FG-042C-RACES-001B \
  'auth_adversarial_recovery executed at least 7 real Rust tests' \
  test "$recovery_passed" -ge 7
fge_assert_contains FG-042C-RACES-001C "$recovery_out" \
  'recovered_session_can_never_pass_a_multi_factor_gate ... ok' \
  'SingleFactor downgrade wall executed and passed'

fge_assert_exit FG-042C-RACES-002 0 "$reauth_rc" \
  'reauth/privilege-elevation lifecycle and strength bounds execute and pass (never -- --list)'
fge_assert_cmd FG-042C-RACES-002B \
  'account_security privilege_elevation executed at least 1 real Rust test' \
  test "$reauth_passed" -ge 1
fge_assert_contains FG-042C-RACES-002C "$reauth_out" \
  'privilege_elevation_lifecycle_and_strength_bounds ... ok' \
  'privilege_elevation_lifecycle_and_strength_bounds executed and passed'

fge_assert_exit FG-042C-RACES-003 0 "$elevation_rc" \
  'elevation tokens are single-use, principal/action bound, and expiry bounded'
fge_assert_cmd FG-042C-RACES-003B \
  'auth_adversarial_rate_limit elevation filter executed at least 2 real Rust tests' \
  test "$elevation_passed" -ge 2
fge_assert_contains FG-042C-RACES-003C "$elevation_out" \
  'elevation_is_single_use_principal_bound_action_bound_and_expiry_bound ... ok' \
  'elevation single-use/principal/action/expiry test executed and passed'

fge_assert_exit FG-042C-RACES-004 0 "$sessions_rc" \
  'session confinement, rotation non-escalation, and revocation enforcement execute and pass'
fge_assert_cmd FG-042C-RACES-004B \
  'auth_adversarial_sessions executed at least 11 real Rust tests' \
  test "$sessions_passed" -ge 11
fge_assert_contains FG-042C-RACES-004C "$sessions_out" \
  'revoked_sessions_are_dead_for_authorize_and_rotate ... ok' \
  'revoked session enforcement test executed and passed'

run_fg_principal_revocation_domain "$fg_bin" "$work_dir" sha1
run_fg_principal_revocation_domain "$fg_bin" "$work_dir" sha256

fge_phase teardown
