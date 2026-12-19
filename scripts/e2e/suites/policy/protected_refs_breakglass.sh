#!/usr/bin/env bash
# e2e: FG-043c -- protected ref governance vocabulary, break-glass emergency override protocol,
# planted bypass defense, and live `fg protection` GCM-051 enforcement across SHA-1 and SHA-256.
#
# Asserts:
# 1. Machine-readable vocabulary matrix (`fgit-policy --test vocabulary_matrix`) actually
#    compiles and executes admit/refuse coverage, composition, and expiry/revocation rules.
# 2. Break-glass emergency override tests (`fgit-policy --test break_glass_evidence`) actually
#    execute auth-strength, reason, threshold, self-approval, scope, audit-tamper, and
#    displaced-state retention invariants.
# 3. Planted inline-bypass tests (`fgit-admission --test planted_bypasses`) actually execute
#    against receive-pack, canonical ref-state, merge protection, and effects protection.
# 4. Live `fg protection` controls across SHA-1 & SHA-256 enforce protected-branch rules,
#    refuse unauthorized clears and stale overrides, and permit authenticated admin changes
#    while preserving immutable policy history.
#
# Pure bash plus coreutils, per FG-000A-PORT-019.
set -euo pipefail

POLICY_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
POLICY_REPO=$(cd "$POLICY_DIR/../../../.." && pwd)
# shellcheck source=/dev/null
. "$POLICY_REPO/scripts/e2e/lib.sh"

fge_init suites-policy-protected_refs_breakglass
fge_cargo_target
fge_kind cargo-test-wrapper
fge_context bead frankengit-fg043c-policy-evidence-vfrn
fge_context crate fgit-policy
fge_context campaign protected_refs_breakglass
fge_context evidence_class E1+E2

readonly VOCAB_MATRIX="$POLICY_REPO/crates/fgit-policy/tests/vocabulary_matrix.rs"
readonly BREAK_GLASS_EVIDENCE="$POLICY_REPO/crates/fgit-policy/tests/break_glass_evidence.rs"
readonly PLANTED_BYPASSES="$POLICY_REPO/crates/fgit-admission/tests/planted_bypasses.rs"

run_fg_protected_refs_domain() {
  local fg_bin="$1"
  local work_dir="$2"
  local domain="$3"
  local store="$work_dir/$domain/store"
  local tenant="11111111111111111111111111111111"
  local repo="22222222222222222222222222222222"
  local admin="33333333333333333333333333333333"
  local reviewer="44444444444444444444444444444444"
  local publisher="77777777777777777777777777777777"
  local outsider="55555555555555555555555555555555"
  local graph_sha="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

  mkdir -p "$store"
  fge_run_ok "fg-init-${domain}" "$fg_bin" init "$store" "$tenant" "$repo" "$domain"

  # Install GCM-051 branch protection: reviewer quorum + authenticated reviewers + required check.
  local install_rc=0 install_out=""
  fge_capture "fg-gcm051-install-${domain}" \
    "$fg_bin" protection set "$store" "$tenant" "$repo" --trusted-local \
    --principal "$admin" --idempotency-key "gcm051-install-${domain}" \
    --expected-version 0 --expected-epoch 1 --admin "$admin" \
    --require-reviewer "refs/heads/main:${reviewer}" \
    --require-approvals "refs/heads/main:1" \
    --require-authenticated-reviewers "refs/heads/main" \
    --require-candidate-check "refs/heads/main:${publisher}:${graph_sha}:ci" \
    --object-format "$domain" || install_rc=$?
  install_out="${FGE_LAST_STDOUT:-}"$'\n'"${FGE_LAST_STDERR:-}"
  fge_assert_exit "FG-043C-E2E-050-${domain}" 0 "$install_rc" \
    "GCM-051 protected branch policy with reviewer + required check commits (${domain})"
  fge_assert_contains "FG-043C-E2E-051-${domain}" "$install_out" \
    '"committed":true' \
    "GCM-051 policy publication reports committed=true (${domain})"
  fge_assert_contains "FG-043C-E2E-052-${domain}" "$install_out" \
    '"required_candidate_checks":[{' \
    "GCM-051 policy persists required candidate check binding (${domain})"

  # Negative control 1: unprivileged actor cannot strip protection (ProtectedRefTransitionDenied).
  local unpriv_rc=0 unpriv_out=""
  fge_capture "fg-gcm051-unpriv-${domain}" \
    "$fg_bin" protection set "$store" "$tenant" "$repo" --trusted-local \
    --principal "$outsider" --idempotency-key "gcm051-unpriv-${domain}" \
    --expected-version 1 --expected-epoch 2 --admin "$outsider" --clear \
    --object-format "$domain" || unpriv_rc=$?
  unpriv_out="${FGE_LAST_STDOUT:-}"$'\n'"${FGE_LAST_STDERR:-}"
  fge_assert_exit "FG-043C-E2E-053-${domain}" 3 "$unpriv_rc" \
    "unprivileged protection clear refuses fail-closed (${domain})"
  fge_assert_contains "FG-043C-E2E-054-${domain}" "$unpriv_out" \
    '"refusal_code":"ProtectedRefTransitionDenied"' \
    "unprivileged clear emits typed ProtectedRefTransitionDenied (${domain})"

  # Negative control 2: stale-epoch emergency clear refuses fail-closed (EvidenceStale).
  local stale_rc=0 stale_out=""
  fge_capture "fg-gcm051-stale-${domain}" \
    "$fg_bin" protection set "$store" "$tenant" "$repo" --trusted-local \
    --principal "$admin" --idempotency-key "gcm051-stale-${domain}" \
    --expected-version 0 --expected-epoch 1 --admin "$admin" --clear \
    --object-format "$domain" || stale_rc=$?
  stale_out="${FGE_LAST_STDOUT:-}"$'\n'"${FGE_LAST_STDERR:-}"
  fge_assert_exit "FG-043C-E2E-055-${domain}" 3 "$stale_rc" \
    "stale-epoch clear refuses fail-closed (${domain})"
  fge_assert_contains "FG-043C-E2E-056-${domain}" "$stale_out" \
    '"refusal_code":"EvidenceStale"' \
    "stale-epoch clear emits typed EvidenceStale (${domain})"

  # Permitted control: authorized admin clear with exact predecessor version/epoch retains admin & advances epoch.
  local clear_rc=0 clear_out=""
  fge_capture "fg-gcm051-clear-${domain}" \
    "$fg_bin" protection set "$store" "$tenant" "$repo" --trusted-local \
    --principal "$admin" --idempotency-key "gcm051-clear-${domain}" \
    --expected-version 1 --expected-epoch 2 --admin "$admin" --clear \
    --object-format "$domain" || clear_rc=$?
  clear_out="${FGE_LAST_STDOUT:-}"$'\n'"${FGE_LAST_STDERR:-}"
  fge_assert_exit "FG-043C-E2E-057-${domain}" 0 "$clear_rc" \
    "authorized admin clear succeeds with exact predecessor version/epoch (${domain})"
  fge_assert_contains "FG-043C-E2E-058-${domain}" "$clear_out" \
    '"committed_policy_epoch":3' \
    "authorized clear advances monotonic policy_epoch to 3 without erasing history (${domain})"

  local show_rc=0 show_out=""
  fge_capture "fg-gcm051-show-${domain}" \
    "$fg_bin" protection show "$store" "$tenant" "$repo" --trusted-local \
    --object-format "$domain" || show_rc=$?
  show_out="${FGE_LAST_STDOUT:-}"$'\n'"${FGE_LAST_STDERR:-}"
  fge_assert_exit "FG-043C-E2E-059-${domain}" 0 "$show_rc" \
    "fg protection show verifies post-clear canonical policy record (${domain})"
  fge_assert_contains "FG-043C-E2E-060-${domain}" "$show_out" \
    "\"administrators\":[\"${admin}\"]" \
    "fg protection show preserves explicit administrator accountability (${domain})"
}

fge_phase setup

fge_assert_file FG-043C-E2E-001 "$VOCAB_MATRIX" 'vocabulary matrix integration test suite is present'
fge_assert_file FG-043C-E2E-002 "$BREAK_GLASS_EVIDENCE" 'break-glass evidence integration test suite is present'
fge_assert_file FG-043C-E2E-003 "$PLANTED_BYPASSES" 'planted bypasses integration test suite is present'

work_dir="$(fge_tempdir protected-refs-breakglass)"
fg_bin="${FG_BIN:-}"
if [[ -z "$fg_bin" ]]; then
  fge_run_ok fg-build env CARGO_TARGET_DIR="${CARGO_TARGET_DIR}" \
    cargo build --locked -p fgit-cli --bin fg
  fg_bin="${CARGO_TARGET_DIR}/debug/fg"
fi

fge_phase action

vocab_rc=0
vocab_out=""
fge_capture vocab-matrix-tests env CARGO_TARGET_DIR="${CARGO_TARGET_DIR}" \
  cargo test --locked -p fgit-policy --test vocabulary_matrix -- --nocapture || vocab_rc=$?
vocab_out="${FGE_LAST_STDOUT:-}"$'\n'"${FGE_LAST_STDERR:-}"
vocab_passed="$(printf '%s\n' "$vocab_out" | grep -c '^test .* ok$' || true)"

bg_rc=0
bg_out=""
fge_capture break-glass-tests env CARGO_TARGET_DIR="${CARGO_TARGET_DIR}" \
  cargo test --locked -p fgit-policy --test break_glass_evidence -- --nocapture || bg_rc=$?
bg_out="${FGE_LAST_STDOUT:-}"$'\n'"${FGE_LAST_STDERR:-}"
bg_passed="$(printf '%s\n' "$bg_out" | grep -c '^test .* ok$' || true)"

bypass_rc=0
bypass_out=""
fge_capture planted-bypass-tests env CARGO_TARGET_DIR="${CARGO_TARGET_DIR}" \
  cargo test --locked -p fgit-admission --test planted_bypasses -- --nocapture || bypass_rc=$?
bypass_out="${FGE_LAST_STDOUT:-}"$'\n'"${FGE_LAST_STDERR:-}"
bypass_passed="$(printf '%s\n' "$bypass_out" | grep -c '^test .* ok$' || true)"

fge_phase assert

# Vocabulary matrix execution
fge_assert_exit FG-043C-E2E-010 0 "$vocab_rc" \
  'fgit-policy vocabulary_matrix compiled and passed'
fge_assert_cmd FG-043C-E2E-011 \
  'fgit-policy vocabulary_matrix executed at least 4 real Rust tests' \
  test "$vocab_passed" -ge 4
fge_assert_contains FG-043C-E2E-020 "$vocab_out" \
  'vocabulary_matrix_machine_readable_admit_and_refuse_coverage ... ok' \
  'vocabulary matrix admit/refuse coverage test executed and passed'
fge_assert_contains FG-043C-E2E-021 "$vocab_out" \
  'composition_fixtures_composite_governance_rule ... ok' \
  'composition governance rule test executed and passed'
fge_assert_contains FG-043C-E2E-022 "$vocab_out" \
  'revocation_and_temporal_expiry_fixtures ... ok' \
  'revocation and temporal expiry test executed and passed'

# Break-glass invariant execution
fge_assert_exit FG-043C-E2E-025 0 "$bg_rc" \
  'fgit-policy break_glass_evidence compiled and passed'
fge_assert_cmd FG-043C-E2E-026 \
  'fgit-policy break_glass_evidence executed at least 8 real Rust tests' \
  test "$bg_passed" -ge 8
fge_assert_contains FG-043C-E2E-030 "$bg_out" \
  'break_glass_weak_or_missing_authentication_refusal ... ok' \
  'break-glass weak/missing authentication refusal executed and passed'
fge_assert_contains FG-043C-E2E-031 "$bg_out" \
  'break_glass_missing_or_overlong_reason_refusal ... ok' \
  'break-glass missing/overlong reason refusal executed and passed'
fge_assert_contains FG-043C-E2E-032 "$bg_out" \
  'break_glass_approval_threshold_and_deduplication_race ... ok' \
  'break-glass approval threshold and deduplication race executed and passed'
fge_assert_contains FG-043C-E2E-033 "$bg_out" \
  'break_glass_self_approval_prohibition ... ok' \
  'break-glass self-approval prohibition executed and passed'
fge_assert_contains FG-043C-E2E-034 "$bg_out" \
  'break_glass_scope_and_temporal_bounds ... ok' \
  'break-glass scope and temporal bounds executed and passed'
fge_assert_contains FG-043C-E2E-035 "$bg_out" \
  'break_glass_audit_token_tamper_detection_and_notification_integrity ... ok' \
  'break-glass audit token tamper detection executed and passed'
fge_assert_contains FG-043C-E2E-036 "$bg_out" \
  'break_glass_successful_execution_retains_displaced_state_and_post_review ... ok' \
  'break-glass displaced state retention and post-review obligation executed and passed'

# Planted bypass execution
fge_assert_exit FG-043C-E2E-038 0 "$bypass_rc" \
  'fgit-admission planted_bypasses compiled and passed'
fge_assert_cmd FG-043C-E2E-039 \
  'fgit-admission planted_bypasses executed at least 8 real Rust tests' \
  test "$bypass_passed" -ge 8
fge_assert_contains FG-043C-E2E-040 "$bypass_out" \
  'planted_bypass_receive_pack_force_push_on_protected_ref_is_caught ... ok' \
  'planted receive-pack force push bypass catch executed and passed'
fge_assert_contains FG-043C-E2E-041 "$bypass_out" \
  'planted_bypass_canonical_ref_state_apply_force_update_is_refused ... ok' \
  'planted canonical ref-state force bypass refusal executed and passed'
fge_assert_contains FG-043C-E2E-042 "$bypass_out" \
  'planted_bypass_merge_protection_direct_push_violation_is_caught ... ok' \
  'planted merge direct push violation catch executed and passed'
fge_assert_contains FG-043C-E2E-043 "$bypass_out" \
  'planted_bypass_effects_protection_catches_unadmitted_updates ... ok' \
  'planted effects protection catch executed and passed'

run_fg_protected_refs_domain "$fg_bin" "$work_dir" sha1
run_fg_protected_refs_domain "$fg_bin" "$work_dir" sha256
