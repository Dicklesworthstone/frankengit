#!/usr/bin/env bash
# e2e: FG-043c -- policy rollout modes, canary lifecycle diffs, historical snapshot replay,
# and live `fg protection` staged-version / stale-epoch / unauthorized refusal controls
# across SHA-1 and SHA-256.
#
# Asserts:
# 1. Simulation, shadow, warn, cohort hashing, policy diff, and canary lifecycle tests
#    actually compile and execute (`fgit-policy --test rollout_tests`).
# 2. Historical snapshot replay, persisted authority replay, TOCTOU/substitution refusal,
#    and receive-pack/effects bridge tests actually execute (`fgit-admission --test policy_snapshot_replay`).
# 3. Live `fg protection set/show` across SHA-1 & SHA-256 commits staged policy versions,
#    replays idempotently on identical keys, refuses stale-epoch rollback (`EvidenceStale`),
#    and refuses unauthorized principal updates (`ProtectedRefTransitionDenied`).
#
# Pure bash plus coreutils, per FG-000A-PORT-019.
set -euo pipefail

POLICY_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
POLICY_REPO=$(cd "$POLICY_DIR/../../../.." && pwd)
# shellcheck source=/dev/null
. "$POLICY_REPO/scripts/e2e/lib.sh"

fge_init suites-policy-policy_rollout_replay
fge_cargo_target
fge_kind cargo-test-wrapper
fge_context bead frankengit-fg043c-policy-evidence-vfrn
fge_context crate fgit-policy
fge_context campaign policy_rollout_replay
fge_context evidence_class E1+E2

readonly ROLLOUT_TESTS="$POLICY_REPO/crates/fgit-policy/tests/rollout_tests.rs"
readonly REPLAY_TESTS="$POLICY_REPO/crates/fgit-admission/tests/policy_snapshot_replay.rs"

run_fg_protection_rollout_domain() {
  local fg_bin="$1"
  local work_dir="$2"
  local domain="$3"
  local store="$work_dir/$domain/store"
  local tenant="11111111111111111111111111111111"
  local repo="22222222222222222222222222222222"
  local admin="33333333333333333333333333333333"
  local rev1="44444444444444444444444444444444"
  local rev2="66666666666666666666666666666666"
  local outsider="55555555555555555555555555555555"

  mkdir -p "$store"
  fge_run_ok "fg-init-${domain}" "$fg_bin" init "$store" "$tenant" "$repo" "$domain"

  local set_v1_rc=0 set_v1_out=""
  fge_capture "fg-prot-set-v1-${domain}" \
    "$fg_bin" protection set "$store" "$tenant" "$repo" --trusted-local \
    --principal "$admin" --idempotency-key "rollout-v1-${domain}" \
    --expected-version 0 --expected-epoch 1 --admin "$admin" \
    --require-reviewer "refs/heads/main:${rev1}" \
    --object-format "$domain" || set_v1_rc=$?
  set_v1_out="${FGE_LAST_STDOUT:-}"$'\n'"${FGE_LAST_STDERR:-}"
  fge_assert_exit "FG-043C-E2E-150-${domain}" 0 "$set_v1_rc" \
    "fg protection set installs policy v1 (${domain})"
  fge_assert_contains "FG-043C-E2E-151-${domain}" "$set_v1_out" \
    '"committed":true' \
    "policy v1 publication commits atomically (${domain})"
  fge_assert_contains "FG-043C-E2E-152-${domain}" "$set_v1_out" \
    '"committed_policy_epoch":2' \
    "policy v1 advances canonical policy_epoch to 2 (${domain})"

  # Idempotent replay of exact v1 key returns identical committed decision without drift.
  local replay_v1_rc=0 replay_v1_out=""
  fge_capture "fg-prot-replay-v1-${domain}" \
    "$fg_bin" protection set "$store" "$tenant" "$repo" --trusted-local \
    --principal "$admin" --idempotency-key "rollout-v1-${domain}" \
    --expected-version 0 --expected-epoch 1 --admin "$admin" \
    --require-reviewer "refs/heads/main:${rev1}" \
    --object-format "$domain" || replay_v1_rc=$?
  replay_v1_out="${FGE_LAST_STDOUT:-}"$'\n'"${FGE_LAST_STDERR:-}"
  fge_assert_exit "FG-043C-E2E-153-${domain}" 0 "$replay_v1_rc" \
    "exact idempotency-key replay of policy v1 succeeds deterministically (${domain})"
  fge_assert_contains "FG-043C-E2E-154-${domain}" "$replay_v1_out" \
    '"committed_policy_epoch":2' \
    "idempotent replay retains original committed_policy_epoch=2 (${domain})"

  # Planted negative control 1: stale-epoch/version rollback MUST refuse with EvidenceStale.
  local stale_rc=0 stale_out=""
  fge_capture "fg-prot-stale-${domain}" \
    "$fg_bin" protection set "$store" "$tenant" "$repo" --trusted-local \
    --principal "$admin" --idempotency-key "rollout-stale-${domain}" \
    --expected-version 0 --expected-epoch 1 --admin "$admin" --clear \
    --object-format "$domain" || stale_rc=$?
  stale_out="${FGE_LAST_STDOUT:-}"$'\n'"${FGE_LAST_STDERR:-}"
  fge_assert_exit "FG-043C-E2E-155-${domain}" 3 "$stale_rc" \
    "stale expected-version/expected-epoch rollback refuses fail-closed (${domain})"
  fge_assert_contains "FG-043C-E2E-156-${domain}" "$stale_out" \
    '"refusal_code":"EvidenceStale"' \
    "stale rollback emits typed refusal_code=EvidenceStale (${domain})"

  # Planted negative control 2: unauthorized principal MUST refuse with ProtectedRefTransitionDenied.
  local unauth_rc=0 unauth_out=""
  fge_capture "fg-prot-unauth-${domain}" \
    "$fg_bin" protection set "$store" "$tenant" "$repo" --trusted-local \
    --principal "$outsider" --idempotency-key "rollout-unauth-${domain}" \
    --expected-version 1 --expected-epoch 2 --admin "$outsider" --clear \
    --object-format "$domain" || unauth_rc=$?
  unauth_out="${FGE_LAST_STDOUT:-}"$'\n'"${FGE_LAST_STDERR:-}"
  fge_assert_exit "FG-043C-E2E-157-${domain}" 3 "$unauth_rc" \
    "unauthorized principal policy override refuses fail-closed (${domain})"
  fge_assert_contains "FG-043C-E2E-158-${domain}" "$unauth_out" \
    '"refusal_code":"ProtectedRefTransitionDenied"' \
    "unauthorized override emits typed refusal_code=ProtectedRefTransitionDenied (${domain})"

  # Staged rollout v1 -> v2 with exact pinned expected-version=1 and expected-epoch=2 succeeds.
  local set_v2_rc=0 set_v2_out=""
  fge_capture "fg-prot-set-v2-${domain}" \
    "$fg_bin" protection set "$store" "$tenant" "$repo" --trusted-local \
    --principal "$admin" --idempotency-key "rollout-v2-${domain}" \
    --expected-version 1 --expected-epoch 2 --admin "$admin" \
    --require-reviewer "refs/heads/main:${rev1}" \
    --require-reviewer "refs/heads/main:${rev2}" \
    --require-approvals "refs/heads/main:2" \
    --object-format "$domain" || set_v2_rc=$?
  set_v2_out="${FGE_LAST_STDOUT:-}"$'\n'"${FGE_LAST_STDERR:-}"
  fge_assert_exit "FG-043C-E2E-159-${domain}" 0 "$set_v2_rc" \
    "staged policy v2 transition commits with exact predecessor version/epoch (${domain})"
  fge_assert_contains "FG-043C-E2E-160-${domain}" "$set_v2_out" \
    '"committed_policy_epoch":3' \
    "staged policy v2 advances policy_epoch to 3 (${domain})"

  local show_v2_rc=0 show_v2_out=""
  fge_capture "fg-prot-show-v2-${domain}" \
    "$fg_bin" protection show "$store" "$tenant" "$repo" --trusted-local \
    --object-format "$domain" || show_v2_rc=$?
  show_v2_out="${FGE_LAST_STDOUT:-}"$'\n'"${FGE_LAST_STDERR:-}"
  fge_assert_exit "FG-043C-E2E-161-${domain}" 0 "$show_v2_rc" \
    "fg protection show reads persisted policy v2 (${domain})"
  fge_assert_contains "FG-043C-E2E-162-${domain}" "$show_v2_out" \
    '"version":2' \
    "fg protection show reports exact version=2 (${domain})"
  fge_assert_contains "FG-043C-E2E-163-${domain}" "$show_v2_out" \
    '"required_approvals":2' \
    "fg protection show reflects updated required_approvals=2 (${domain})"
}

fge_phase setup

fge_assert_file FG-043C-E2E-101 "$ROLLOUT_TESTS" 'rollout integration test suite is present'
fge_assert_file FG-043C-E2E-102 "$REPLAY_TESTS" 'policy snapshot replay integration test suite is present'

work_dir="$(fge_tempdir policy-rollout-replay)"
fg_bin="${FG_BIN:-}"
if [[ -z "$fg_bin" ]]; then
  fge_run_ok fg-build env CARGO_TARGET_DIR="${CARGO_TARGET_DIR}" \
    cargo build --locked -p fgit-cli --bin fg
  fg_bin="${CARGO_TARGET_DIR}/debug/fg"
fi

fge_phase action

rollout_rc=0
rollout_out=""
fge_capture rollout-tests env CARGO_TARGET_DIR="${CARGO_TARGET_DIR}" \
  cargo test --locked -p fgit-policy --test rollout_tests -- --nocapture || rollout_rc=$?
rollout_out="${FGE_LAST_STDOUT:-}"$'\n'"${FGE_LAST_STDERR:-}"
rollout_passed="$(printf '%s\n' "$rollout_out" | grep -c '^test .* ok$' || true)"

replay_rc=0
replay_out=""
fge_capture snapshot-replay-tests env CARGO_TARGET_DIR="${CARGO_TARGET_DIR}" \
  cargo test --locked -p fgit-admission --test policy_snapshot_replay -- --nocapture || replay_rc=$?
replay_out="${FGE_LAST_STDOUT:-}"$'\n'"${FGE_LAST_STDERR:-}"
replay_passed="$(printf '%s\n' "$replay_out" | grep -c '^test .* ok$' || true)"

fge_phase assert

fge_assert_exit FG-043C-E2E-110 0 "$rollout_rc" \
  'fgit-policy rollout_tests compiled and passed'
fge_assert_cmd FG-043C-E2E-111 \
  'fgit-policy rollout_tests executed at least 5 real Rust tests' \
  test "$rollout_passed" -ge 5
fge_assert_contains FG-043C-E2E-120 "$rollout_out" \
  'rollout_cohort_percentage_hashing_is_deterministic ... ok' \
  'rollout cohort hashing determinism test executed and passed'
fge_assert_contains FG-043C-E2E-121 "$rollout_out" \
  'shadow_mode_detects_divergence_without_blocking_effective_decision ... ok' \
  'shadow mode divergence test executed and passed'
fge_assert_contains FG-043C-E2E-122 "$rollout_out" \
  'warn_and_simulation_modes_do_not_block ... ok' \
  'warn and simulation modes non-blocking test executed and passed'
fge_assert_contains FG-043C-E2E-130 "$rollout_out" \
  'policy_diff_detects_added_removed_and_modified_rules ... ok' \
  'policy diff computation test executed and passed'
fge_assert_contains FG-043C-E2E-131 "$rollout_out" \
  'canary_lifecycle_events_are_recorded_immutably ... ok' \
  'canary lifecycle immutability test executed and passed'

fge_assert_exit FG-043C-E2E-135 0 "$replay_rc" \
  'fgit-admission policy_snapshot_replay compiled and passed'
fge_assert_cmd FG-043C-E2E-136 \
  'fgit-admission policy_snapshot_replay executed at least 5 real Rust tests' \
  test "$replay_passed" -ge 5
fge_assert_contains FG-043C-E2E-140 "$replay_out" \
  'in_memory_retroactivity_replay_drill ... ok' \
  'in-memory retroactivity replay drill executed and passed'
fge_assert_contains FG-043C-E2E-141 "$replay_out" \
  'persisted_authority_storage_retroactivity_replay ... ok' \
  'persisted authority store retroactivity replay drill executed and passed'
fge_assert_contains FG-043C-E2E-142 "$replay_out" \
  'toctou_and_substitution_fail_closed ... ok' \
  'snapshot substitution and TOCTOU fail-closed test executed and passed'
fge_assert_contains FG-043C-E2E-143 "$replay_out" \
  'receive_pack_and_effects_protection_bridge ... ok' \
  'receive-pack and merge protection bridge test executed and passed'

run_fg_protection_rollout_domain "$fg_bin" "$work_dir" sha1
run_fg_protection_rollout_domain "$fg_bin" "$work_dir" sha256
