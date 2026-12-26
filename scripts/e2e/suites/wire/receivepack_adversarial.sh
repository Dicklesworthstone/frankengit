#!/usr/bin/env bash
# FG-019c: receive-pack adversarial and race campaign, driven end to end.
#
# The bead's acceptance asks for this script to be registered in run_all.sh.
# PATH DEVIATION, DECLARED: the bead names `scripts/e2e/receivepack_adversarial.sh`.
# run_all.sh discovers suites by walking `scripts/e2e/suites/**`, so a script at
# the bead's literal path would never run. It lives here instead, which
# satisfies registration through discovery and needs NO edit to the frozen
# harness.
#
# WHAT THIS ADDS BEYOND `cargo test`. The Rust targets already assert the
# properties. What a lane adds is the evidence boundary: a receipt naming which
# corpora ran, at which revision, with the counts visible so a reader can tell a
# campaign that exercised eleven probes from one that silently shrank to two.
# Assertion counts are checked as NUMBERS, not merely as a zero exit, because a
# suite that stopped running probes would still exit zero.
#
#   * `fge_cargo_test` retains the exit code. `fge_run_ok` calls `fge_die` on a
#     non-zero exit, which would abort before a single assertion ran and discard
#     the evidence of WHICH probe failed.
#
# Suite logic uses Bash. The declared Python helper handles Cargo receipts.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd -P)"
REPOSITORY_ROOT="$(cd "$SCRIPT_DIR/../../../.." && pwd -P)"
# shellcheck source=../../lib.sh
. "$REPOSITORY_ROOT/scripts/e2e/lib.sh"

# The corpora and the probe count each must run. Pinned as numbers so a
# corpus that silently stopped emitting probes fails this lane instead of
# quietly shrinking it.
readonly WIRE_PROBES=9
readonly ADMISSION_PROBES=4
# Revised UPWARD as the corpus grows, which is the maintenance a pin exists
# for; it still fails on a SHRINKING corpus, which is the direction it was
# written to catch. The narrative that used to sit here had gone stale behind
# its own revisions -- it read "now 16" beside a pin of 20 -- so it is replaced
# by the rule plus the current delta rather than a history nobody re-measured.
# 20 -> 21 (frankengit-fg019c, CloudyTiger): the client-visible hidden-ref
# disclosure probe. Counted two independent ways rather than incremented by
# eye: the `#[test]` attributes in the source, and this lane's own grep over
# the target output.
readonly RACE_PROBES=21
readonly PROPAGATION_PROBES=3
readonly NODE_HIDDEN_PROBES=12
readonly NODE_RACE_PROBES=3

main() {
  local wire_exit=0 admission_exit=0 race_exit=0 propagation_exit=0
  local hidden_exit=0 closure_exit=0 node_race_exit=0
  local wire_out='' admission_out='' race_out='' propagation_out=''
  local hidden_out='' closure_out='' node_race_out=''
  local wire_passed=0 admission_passed=0 race_passed=0 propagation_passed=0
  local hidden_passed=0 node_race_passed=0

  fge_phase setup
  local artifacts=''
  artifacts="$(fge_artifact_path receivepack-adversarial)"
  mkdir -p "${artifacts}"

  # ---- wire layer: quarantine, disconnect matrix, quota bounds -------------
  fge_phase action
  fge_cargo_test wire-probes -p fgit-wire --test receivepack_adversarial \
    || wire_exit=$?
  wire_exit=${wire_exit:-0}
  wire_out=$(<"$FGE_TEST_LOG")

  # ---- admission layer: pre-seal refusal boundary ---------------------------
  fge_cargo_test admission-probes -p fgit-admission --test receive_admission_adversarial \
    || admission_exit=$?
  admission_exit=${admission_exit:-0}
  admission_out=$(<"$FGE_TEST_LOG")

  # ---- authority layer: disconnect matrix and the racing-push corpus -------
  fge_cargo_test race-probes -p fgit-admission --test receive_disconnect_and_race \
    || race_exit=$?
  race_exit=${race_exit:-0}
  race_out=$(<"$FGE_TEST_LOG")

  # ---- composition: do the session's configured pack bounds reach the reader?
  fge_cargo_test propagation-probes -p fgit-wire --test receivepack_limits_propagation \
    || propagation_exit=$?
  propagation_exit=${propagation_exit:-0}
  propagation_out=$(<"$FGE_TEST_LOG")

  # ---- production node: the stored hidden-ref policy, from publication to push
  fge_cargo_test node-hidden-ref-probes -p fgit-node --test hidden_ref_policy_end_to_end \
    || hidden_exit=$?
  hidden_exit=${hidden_exit:-0}
  hidden_out=$(<"$FGE_TEST_LOG")

  # ---- production receive check: a pack may not build on hidden-only objects
  fge_cargo_test node-hidden-object-probes -p fgit-node --lib \
    quarantine_validator::reused_targets::visibility_tests:: || closure_exit=$?
  closure_out=$(<"$FGE_TEST_LOG")

  # ---- production node: seeded non-delete object-bearing pack races & retry
  fge_cargo_test node-non-delete-race-probes -p fgit-node --test receivepack_adversarial_races \
    || node_race_exit=$?
  node_race_exit=${node_race_exit:-0}
  node_race_out=$(<"$FGE_TEST_LOG")

  fge_phase assert
  fge_assert_exit 'FG-019C-E2E-001' 0 "${wire_exit}" \
    'the wire-layer adversarial corpus passes'
  fge_assert_exit 'FG-019C-E2E-002' 0 "${admission_exit}" \
    'the admission-boundary corpus passes'
  fge_assert_exit 'FG-019C-E2E-003' 0 "${race_exit}" \
    'the disconnect-matrix and race corpus passes'
  fge_assert_exit 'FG-019C-E2E-004' 0 "${propagation_exit}" \
    'the pack-limit propagation corpus passes'
  fge_assert_exit 'FG-019C-E2E-005' 0 "${hidden_exit}" \
    'the production hidden-ref policy suite passes'
  fge_assert_exit 'FG-019C-E2E-006' 0 "${node_race_exit}" \
    'the production seeded non-delete pack race and disconnect suite passes'
  fge_assert_exit 'FG-019C-E2E-007' 0 "${closure_exit}" \
    'the hidden-object closure probes of the receive check pass'

  # Counts, not just exits. A corpus that stopped running probes would exit 0
  # and satisfy the two assertions above while proving nothing.
  wire_passed="$(printf '%s' "${wire_out}" | grep -c '^test .* ok$' || printf '0')"
  admission_passed="$(printf '%s' "${admission_out}" | grep -c '^test .* ok$' || printf '0')"
  race_passed="$(printf '%s' "${race_out}" | grep -c '^test .* ok$' || printf '0')"
  propagation_passed="$(printf '%s' "${propagation_out}" | grep -c '^test .* ok$' || printf '0')"
  hidden_passed="$(printf '%s' "${hidden_out}" | grep -c '^test .* ok$' || printf '0')"
  node_race_passed="$(printf '%s' "${node_race_out}" | grep -c '^test .* ok$' || printf '0')"

  fge_assert_eq 'FG-019C-E2E-010' "${WIRE_PROBES}" "${wire_passed}" \
    'every wire-layer probe ran and passed, so the corpus did not shrink'
  fge_assert_eq 'FG-019C-E2E-011' "${ADMISSION_PROBES}" "${admission_passed}" \
    'every admission-boundary probe ran and passed'
  fge_assert_eq 'FG-019C-E2E-012' "${RACE_PROBES}" "${race_passed}" \
    'every disconnect-matrix and race probe ran and passed'
  fge_assert_eq 'FG-019C-E2E-013' "${PROPAGATION_PROBES}" "${propagation_passed}" \
    'every pack-limit propagation probe ran and passed'
  fge_assert_cmd 'FG-019C-E2E-014' \
    'every production hidden-ref policy probe ran and passed' \
    test "${hidden_passed}" -ge "${NODE_HIDDEN_PROBES}"
  fge_assert_eq 'FG-019C-E2E-015' "${NODE_RACE_PROBES}" "${node_race_passed}" \
    'every production seeded non-delete pack race and disconnect probe ran and passed'

  # The two load-bearing probes named explicitly, so a rename or deletion is a
  # failure rather than a silent reduction in what this lane covers.
  fge_assert_contains 'FG-019C-E2E-020' "${wire_out}" \
    'cancelling_at_every_checkpoint_leaves_no_stuck_intermediate' \
    'the disconnect matrix probe is present in the run'
  fge_assert_contains 'FG-019C-E2E-021' "${wire_out}" \
    'a_refusal_after_pack_bytes_were_buffered_still_leaves_nothing' \
    'the non-vacuous quarantine-discard probe is present in the run'
  fge_assert_contains 'FG-019C-E2E-022' "${admission_out}" \
    'a_pack_requiring_request_without_a_pack_is_refused_and_the_delete_twin_is_admitted' \
    'the pre-seal refusal probe and its permitted twin are present in the run'
  fge_assert_contains 'FG-019C-E2E-023' "${race_out}" \
    'every_disconnect_at_every_phase_leaves_a_resolvable_transaction' \
    'the authority-layer disconnect matrix is present in the run'
  # The line-3 race probes named individually. A numeric count alone cannot tell
  # a deleted concurrency probe from a renamed one, and these three cover
  # different schedules, so losing any ONE of them silently narrows what the
  # lane proves while the total still matches.
  fge_assert_contains 'FG-019C-E2E-030' "${race_out}" \
    'two_concurrent_sessions_deleting_one_ref_yield_exactly_one_commit' \
    'the real-thread concurrent race is present in the run'
  fge_assert_contains 'FG-019C-E2E-031' "${race_out}" \
    'a_scheduled_push_race_forces_the_stale_cas_window_and_still_yields_one_winner' \
    'the fgit-lab scheduled stale-CAS race is present in the run'
  fge_assert_contains 'FG-019C-E2E-032' "${race_out}" \
    'a_basis_bound_loser_is_refused_authority_receipt_stale_not_expected_old_ref_mismatch' \
    'the production basis-bound loser-status probe is present in the run'
  fge_assert_contains 'FG-019C-E2E-033' "${race_out}" \
    'a_scheduled_race_through_the_basis_bound_entrypoint_refuses_the_stale_witness' \
    'the basis-bound scheduled race is present in the run'
  # Acceptance line 1's disclosure half, named for the same reason: the other
  # hidden-ref probes pin the internal RefusalCode, and only this one pins the
  # bytes a client receives. A corpus that lost it would still satisfy the
  # count while losing the property the line is about.
  fge_assert_contains 'FG-019C-E2E-034' "${race_out}" \
    'a_hidden_ref_push_reports_the_same_client_bytes_as_a_push_to_a_ref_the_principal_cannot_see' \
    'the hidden-ref client-visible disclosure probe is present in the run'
  fge_assert_contains 'FG-019C-E2E-024' "${race_out}" \
    'a_transaction_that_cannot_be_resolved_is_classified_stuck' \
    'the presence case proving the forbidden state is detectable is present in the run'
  fge_assert_contains 'FG-019C-E2E-025' "${race_out}" \
    'a_decision_that_landed_during_a_lost_response_is_not_decided_twice' \
    'the decide-once probe over the push path is present in the run'
  fge_assert_contains 'FG-019C-E2E-026' "${race_out}" \
    'the_authority_mechanics_do_not_depend_on_which_adapter_drove_them' \
    'the publication-route agnosticism probe is present in the run'
  fge_assert_contains 'FG-019C-E2E-027' "${propagation_out}" \
    'a_tightened_session_bound_refuses_the_very_pack_a_permissive_one_accepts' \
    'the same-bytes paired-twin propagation probe is present in the run'
  fge_assert_contains 'FG-019C-E2E-028' "${propagation_out}" \
    'each_probed_bound_is_refused_on_its_own_terms' \
    'the distinct-discriminant probe proving bounds are separately consulted is present'
  fge_assert_contains 'FG-019C-E2E-040' "${hidden_out}" \
    'a_stored_policy_excludes_hidden_only_objects_from_streamed_bundles_even_if_caller_unhides' \
    'the production hidden-object closure exclusion probe ran in both hash formats'
  fge_assert_contains 'FG-019C-E2E-041' "${hidden_out}" \
    'a_stored_policy_refuses_a_push_beneath_the_hidden_prefix_and_admits_its_twin' \
    'the production hidden-ref push refusal and permitted twin probe ran in both hash formats'
  # The pushed pack itself is accepted; what it builds on is stored but can be
  # reached only through hidden refs. Every probe has the twin in which a
  # visible ref reaches the same objects.
  fge_assert_contains 'FG-019C-E2E-045' "${closure_out}" \
    'uploaded_wrappers_cannot_publish_hidden_only_graph_inputs ... ok' \
    'a pushed commit on a hidden-only tree or parent is refused, and accepted once a visible ref reaches it'
  fge_assert_contains 'FG-019C-E2E-046' "${closure_out}" \
    'copying_a_hidden_delta_base_including_its_exact_oid_does_not_prove_upload_ownership ... ok' \
    'a delta on a hidden-only object is refused, and accepted once a visible ref reaches it'
  fge_assert_contains 'FG-019C-E2E-047' "${closure_out}" \
    'complete_uploaded_bodies_and_forward_deltas_remain_valid_without_visible_originals ... ok' \
    'a pack that brings the same objects itself is accepted'
  fge_assert_contains 'FG-019C-E2E-042' "${node_race_out}" \
    'seeded_concurrent_non_delete_update_races_yield_one_winner_and_typed_loser_in_both_formats' \
    'the production seeded concurrent non-delete update race probe ran in both hash formats'
  fge_assert_contains 'FG-019C-E2E-043' "${node_race_out}" \
    'seeded_three_way_non_delete_branch_creation_race_yields_one_winner_and_two_losers' \
    'the production seeded three-way non-delete creation race probe ran in both hash formats'
  fge_assert_contains 'FG-019C-E2E-044' "${node_race_out}" \
    'non_delete_pack_disconnect_cancellation_leaves_resolvable_state_and_clean_retry' \
    'the production non-delete disconnect cancellation and retry probe ran in both hash formats'

  # Preserve all outputs whatever happened, so a failure is diagnosable from
  # the run's artifacts alone rather than needing a re-run.
  printf '%s\n' "${wire_out}" > "${artifacts}/wire-probes.txt"
  printf '%s\n' "${admission_out}" > "${artifacts}/admission-probes.txt"
  printf '%s\n' "${race_out}" > "${artifacts}/race-probes.txt"
  printf '%s\n' "${propagation_out}" > "${artifacts}/propagation-probes.txt"
  printf '%s\n' "${hidden_out}" > "${artifacts}/hidden-ref-probes.txt"
  printf '%s\n' "${closure_out}" > "${artifacts}/hidden-object-probes.txt"
  printf '%s\n' "${node_race_out}" > "${artifacts}/node-race-probes.txt"
  fge_artifact "${artifacts}/wire-probes.txt" receivepack-wire-probes
  fge_artifact "${artifacts}/admission-probes.txt" receivepack-admission-probes
  fge_artifact "${artifacts}/race-probes.txt" receivepack-race-probes
  fge_artifact "${artifacts}/propagation-probes.txt" receivepack-propagation-probes
  fge_artifact "${artifacts}/hidden-ref-probes.txt" receivepack-hidden-ref-probes
  fge_artifact "${artifacts}/hidden-object-probes.txt" receivepack-hidden-object-probes
  fge_artifact "${artifacts}/node-race-probes.txt" receivepack-node-race-probes
}

fge_init fg019c-receivepack-adversarial
fge_context helper_runtime python3
fge_cargo_target python3 -IB "$FGE_REPO_ROOT/scripts/e2e/helpers/cargo_test.py"
fge_kind cargo-test-wrapper
fge_context bead frankengit-fg019c-receivepack-adversarial-sht
fge_context evidence_class adversarial
fge_context method 'independent adversary over ProudJaguar receive-pack (fgit-wire) and admission (fgit-admission); every probe drives the public API and no source of theirs is modified'
fge_context covered 'quarantine discard proven non-vacuously (real bytes buffered then asserted gone); cancellation contract exactly as its owner specified; quota bound refused past and accepted at; pre-seal refusal boundary with its documented delete-only twin; authority-layer disconnect matrix over fault-kind x every operation position a push reaches, classified from the authenticated decision stream; decide-once under a lost response; a duplicated head CAS does not decide one push twice; two sessions each answered from their own authenticated decision'
fge_context hidden_refs 'NO LONGER BLOCKED, and corrected here rather than left standing. This line previously recorded that RefusalCode::HiddenRefUnauthorized (0x0206) was PRODUCED BY NOTHING and that no layer knew principal ref visibility. That was true when written and is false now: fgit-admission raises it at src/lib.rs:2001 via hides_any_target, and three probes drive it (a_push_targeting_a_hidden_ref_is_refused_as_hidden_ref_unauthorized, its permitted twin, and a_prefix_hide_rule_refuses_a_push_beneath_it, 38bb98f). Upstream agrees this is the right shape: pinned git-2.54.0 Documentation/config/receive.adoc:111 says an attempt to update or delete a hidden ref by git push is rejected. The OBJECT side is decided and enforced since 3f187e13c: a pushed pack may build only on stored objects that a visible ref still reaches, and the node-hidden-object-probes step drives that with packs whose tree, parent or delta base is hidden-only. The DISCLOSURE half is now pinned at the bytes rather than at the code: a_hidden_ref_push_reports_the_same_client_bytes_as_a_push_to_a_ref_the_principal_cannot_see drives a hidden push and a push to a ref the principal cannot see through admission and requires identical client-visible status, with a ProtectedRefTransitionDenied control so the identity is not satisfied by an emit route that says one thing to everyone'
fge_context claim_class 'BOUNDED MODEL, not invariant. The disconnect results range over seven fault kinds crossed with every operation position a clean admission reaches. They do not quantify over all schedules'
fge_context projection_bound 'RETRACTION, ProudJaguar 9209: the test adapters are NOT conforming projections. snapshot ignores the PublicationBasis and AuthenticatedHead it is handed, and materialize_commit mints roots from seed bytes rather than from state, so three adapters are three variants of ONE unbound adapter and quantifying over them buys nothing about ref semantics. Every claim resting on ref state or on a session observing the successor basis is WITHDRAWN. What survives never depended on the adapter: faults are injected in the store beneath it, and the assertions are about whether a transaction can be RESOLVED and whether it is DECIDED ONCE, never about what was decided'
fge_context stuck_state_is_detectable 'the forbidden stuck-intermediate class is proven reachable and recognised by driving the exported reconcile_outcome to its fail-closed accelerator-conflict arm, with an agreeing-reads twin, so the matrix assertion can fail in the direction that matters'
fge_context bomb_packs_through_the_push_path 'covered as a COMPOSITION question rather than by re-testing fgit-pack: the same real pack is pushed twice through ReceivePack, changing only one field of ReceiveLimits.pack, and must be refused when tightened and accepted when permissive, with the reader error naming the CONFIGURED value. A receive path that validated with PackLimits::default() would leave every fgit-pack bomb test green while silently ignoring every operator-configured bound. Three bounds probed (max_entries, max_object_bytes, max_total_expanded_bytes); delta and inflate-work bounds are NOT covered'
fge_context line3_schedules 'acceptance line 3 (exactly-one-winner over ref state with correct per-loser statuses) is covered by FOUR probes, and this line has been wrong twice before -- first claiming a head-bound projection was missing after it existed, then claiming concurrency was impossible on an Rc-bound fixture after that double was converted. Both are dead. Covered now: sequential exact-winner with a typed ExpectedOldRefMismatch loser (f8d5055); a real-thread concurrent race whose interleaving was measured, first 50 second 14 of 64 (544285a); an fgit-lab scheduled race that forces the stale-CAS window by construction and pins the canonical schedule bytes (6cd6196); and the PRODUCTION basis-bound entrypoint, whose stale loser is AuthorityReceiptStale rather than the generic path ExpectedOldRefMismatch (70a155c). What remains open is line 1, not line 3: object-bearing hidden-ref disclosure and retention await the owner policy ruling'
fge_context non_claim 'in-process and loopback durable FsqliteAuthorityStore probes across fgit-wire, fgit-admission, and fgit-node (SHA-1 and SHA-256); nothing here is differential evidence against upstream Git, and nothing speaks for a multi-host network peer'
main
