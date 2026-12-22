#!/usr/bin/env bash
# =============================================================================
# e2e: FG-041 proof lane  --  suites/proof/proof_lane.sh
# Owner bead: frankengit-fg041c-proof-refinement-wuy
#
# WHY THIS EXISTS. FG-041b landed a real Lean development at a19a78f --
# fourteen theorems, named model-boundary assumptions, a pinned toolchain, and
# a planted false variant that the checker must reject. And NOTHING INVOKED IT.
# `grep -rn 'proofs/fg041' scripts/ .github/` returned empty: the proofs ran
# nowhere, so a regression in them would have been invisible until someone
# opened the directory. A proof artifact that no lane executes is documentation
# with a .lean extension.
#
# The bead's acceptance names `scripts/e2e/proof_lane.sh`. This file is at
# `suites/proof/proof_lane.sh` instead, DELIBERATELY, because run_all.sh
# discovers suites rather than registering them -- its own header says
# "ANYTHING OUTSIDE `suites/` IS NOT DISCOVERED AND RUNS NOWHERE". Writing the
# literal path would have satisfied the acceptance's words while defeating the
# thing it asks for, which is that the lane actually runs. The bead predates
# the discovery convention.
#
# WHAT THIS LANE DOES AND DOES NOT COVER, stated rather than implied:
#   - it runs the FG-041 Lean checker and asserts the exit code, including the
#     typed refusal (2) when the pinned toolchain is absent. An environment
#     without `elan` must SKIP loudly, never pass quietly: a proof lane whose
#     absent-checker path is indistinguishable from success is worse than no
#     lane, because it reports green forever on a machine that has no Lean.
#   - it asserts the theorem set the registry will cite is actually present in
#     the artifact, so a theorem being renamed or deleted cannot silently
#     orphan a claim that names it.
#   - it DOES now check the claims registry, which the original version of this
#     header correctly said it did not: the rows did not exist yet, and
#     asserting consistency before them would have been a check that passed
#     because there was nothing to check. FG-041c lines 1-2 landed CLM-002..005,
#     so the demotion drill below has something real to break. It runs against a
#     sandbox root, never the checkout.
#   - it does NOT establish that the Rust implementation refines the Lean
#     model. `proofs/fg041/README.md` says so in its own non-claims section and
#     this lane does not quietly upgrade it.
# =============================================================================
set -euo pipefail

PRF_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
PRF_REPO=$(cd "$PRF_DIR/../../../.." && pwd)
# shellcheck source=/dev/null
. "$PRF_REPO/scripts/e2e/lib.sh"

fge_init fg041-proof-lane
fge_cargo_target
fge_kind cargo-test-wrapper
fge_context bead frankengit-fg041c-proof-refinement-wuy
fge_context scope 'ordered-residue model, registered reference vectors and both winner orders for distinct and shared refs'

# Resolve tools on the caller host before handing them temporary local paths.
prf_have_pinned_lean=0
if command -v elan >/dev/null 2>&1 &&
    elan toolchain list | rg -Fx -- "$(<"$PRF_REPO/proofs/fg041/lean-toolchain")" >/dev/null; then
  prf_have_pinned_lean=1
fi
if command -v cargo >/dev/null 2>&1; then
  # shellcheck source=../../../verify_native_tools.sh
  source "$PRF_REPO/scripts/verify_native_tools.sh"
  if [[ -z ${FGIT_REGISTRY_CHECK_BIN:-} ]]; then
    FGIT_REGISTRY_CHECK_BIN=$(cd "$PRF_REPO" && verified_tool_path fgit-registry-check fgit-registry-check)
  fi
  if [[ -z ${FGIT_PROOF_BRIDGE_BIN:-} && $prf_have_pinned_lean == 1 ]]; then
    FGIT_PROOF_BRIDGE_BIN=$(cd "$PRF_REPO" && verified_tool_path fgit-proof-bridge fgit-proof-bridge-gen)
  fi
fi
export FGIT_REGISTRY_CHECK_BIN FGIT_PROOF_BRIDGE_BIN

PRF_CHECK="$PRF_REPO/proofs/fg041/check.sh"
PRF_MAIN="$PRF_REPO/proofs/fg041/OrderedResidue.lean"
PRF_CONTROL="$PRF_REPO/proofs/fg041/FalseVariant.lean"
PRF_ASSUMPTIONS="$PRF_REPO/proofs/fg041/ASSUMPTIONS.md"

# -----------------------------------------------------------------------------
fge_phase setup
fge_step artifacts-present
# -----------------------------------------------------------------------------
for f in "$PRF_CHECK" "$PRF_MAIN" "$PRF_CONTROL" "$PRF_ASSUMPTIONS"; do
  [ -f "$f" ] || fge_die "required proof artifact missing: $f"
done
fge_field artifacts_present 1

# -----------------------------------------------------------------------------
fge_phase assert
fge_step theorems-the-registry-will-cite-are-present
# -----------------------------------------------------------------------------
# The five acceptance properties of FG-041b map onto named theorems. A claims
# row cites a theorem BY NAME, so a rename or deletion must fail here rather
# than leaving a registry row pointing at nothing. This is a cheap check and it
# is the one that catches the drift a digest alone would also catch but could
# not explain.
prf_missing=""
for theorem in \
  terminal_outcome_is_unique \
  accepted_publish_is_continuous \
  head_chain_is_continuous_and_monotone \
  ref_and_forge_visibility_is_atomic \
  policy_epoch_pinned_per_attempt \
  head_policy_epoch_is_monotone \
  unsealed_decision_is_not_fabricated \
  crash_retry_does_not_lose_or_fabricate_decision \
  interrupted_publication_is_anti_rollback \
  deterministic_tie_break_preserves_serial_equivalence \
  durable_epoch_survives_process_crash \
  retention_revalidation_forbids_live_object_reclaim
do
  LC_ALL=C grep -qE "^theorem[[:space:]]+${theorem}\b" "$PRF_MAIN" \
    || prf_missing="$prf_missing $theorem"
done
fge_field theorems_missing "${prf_missing:-none}"
fge_assert_eq fg041-cited-theorems-present "" "$prf_missing" \
  "every theorem a claims row may cite is present in OrderedResidue.lean by name"

# -----------------------------------------------------------------------------
fge_phase assert
fge_step planted-control-is-still-planted
# -----------------------------------------------------------------------------
# check.sh requires FalseVariant.lean to FAIL. That guarantee is only worth
# anything while the file still contains a false statement -- emptying it would
# make the control pass vacuously and check.sh's own rejection step would then
# be asserting nothing. Verified structurally here so the control cannot rot
# into a no-op without this lane noticing.
prf_control_lines=$(LC_ALL=C grep -cE '^[[:space:]]*(theorem|example|lemma)' "$PRF_CONTROL" || true)
fge_field control_statements "$prf_control_lines"
fge_assert_ne fg041-control-is-not-empty 0 "$prf_control_lines" \
  "the planted false variant still states something for the checker to reject"

# -----------------------------------------------------------------------------
fge_phase assert
fge_step lean-checker
# -----------------------------------------------------------------------------
# The checker's own exit vocabulary: 0 proved, 2 typed refusal (toolchain
# absent or mismatched, admitted placeholder, control accepted or control
# failed for the wrong reason). An absent toolchain is a SKIP, loudly, and is
# never allowed to read as a pass.
if ! command -v elan >/dev/null 2>&1; then
  fge_field lean_available 0
  fge_skip fg041-proof-check "elan is unavailable; the pinned Lean toolchain cannot be exercised here"
else
  fge_field lean_available 1
  prf_exit=0
  # Invoked through `bash` rather than executed directly: check.sh is not
  # marked +x in the tree, and an exec-bit change to another bead's file is
  # not this lane's to make. Running it directly returned 126 here, which the
  # assertion below reported as a proof FAILURE -- a lane that miscounts its
  # own invocation error as a broken proof is worse than one that does not run.
  bash "$PRF_CHECK" >"$FGE_ARTIFACT_DIR/fg041-check.log" 2>&1 || prf_exit=$?
  fge_field proof_check_exit "$prf_exit"
  if [ "$prf_exit" -eq 2 ] && rg -Fq "is not installed; refusing network installation" "$FGE_ARTIFACT_DIR/fg041-check.log"; then
    fge_skip fg041-proof-check "the pinned toolchain is unavailable; see fg041-check.log"
  else
    fge_assert_eq fg041-proof-check 0 "$prf_exit" \
      "the FG-041 Lean lane proves every theorem and rejects the planted false variant"
  fi
fi

# -----------------------------------------------------------------------------
fge_phase assert
fge_step claims-registry-demotion-drill
# -----------------------------------------------------------------------------
# The half this lane's header said was not landed yet. FG-041c lines 1-2 landed
# CLM-002..CLM-005, four CLAIM-002 rows citing the exact theorems, each bound to
# the five proof artifacts by SHA-256. This is the drill that proves the binding
# is load-bearing rather than decorative: break it and the claim must stop
# presenting as verified, automatically, with no reviewer in the loop.
#
# THE DRILL RUNS IN A SANDBOX ROOT, NEVER IN THE CHECKOUT. `fgit-registry-check`
# takes `--root`, so the mutation happens to a copy. That matters more here than
# usual: sixteen panes share this worktree, so a transient edit to
# proofs/fg041/OrderedResidue.lean would be in every one of their compilers and
# every one of their `git status` outputs for as long as it sat there. A drill
# that has to damage the shared tree to prove a point is a drill nobody can run
# twice. The last assertion below checks the checkout is untouched, so this
# property is enforced rather than asserted in a comment.
#
# TWO AXES, because they fail for different reasons and a lane that probed one
# would report green while the other rotted:
#   digest   -- an artifact changed under a row that still claims it
#   rank     -- a row claiming proof strength on weaker evidence
# The rank axis is the one the checker CAN catch mechanically. It cannot catch a
# row whose evidence is misdescribed at the right rank; that judgement stays
# human, and the bead comment records it.
if [[ -z ${FGIT_REGISTRY_CHECK_BIN:-} ]] && ! command -v cargo >/dev/null 2>&1; then
  fge_field registry_checker_available 0
  fge_skip fg041-registry-demotion 'cargo is unavailable; the registry checker cannot be exercised here'
else
  fge_field registry_checker_available 1
  prf_model_before=$(fge_digest_file "$PRF_REPO/proofs/fg041/OrderedResidue.lean")
  prf_sb=$(fge_tempdir fg041-registry-drill)
  mkdir -p "$prf_sb/registries" "$prf_sb/proofs/fg041" \
           "$prf_sb/crates/fgit-claim/src" "$prf_sb/tools/registry-check/src"
  cp "$PRF_REPO/registries/claims.tsv" "$PRF_REPO/registries/claim_classes.tsv" \
     "$PRF_REPO/registries/invariants.tsv" "$prf_sb/registries/"
  cp "$PRF_REPO/README.md" "$prf_sb/"
  cp "$PRF_REPO/proofs/fg041/ASSUMPTIONS.md" "$PRF_REPO/proofs/fg041/FalseVariant.lean" \
     "$PRF_REPO/proofs/fg041/OrderedResidue.lean" "$PRF_REPO/proofs/fg041/check.sh" \
     "$PRF_REPO/proofs/fg041/toolchain.json" "$prf_sb/proofs/fg041/"
  # The bounded refinement rows bind the bridge artifacts, so the baseline needs them or it
  # would fail for an unavailable artifact rather than for anything the drill did.
  mkdir -p "$prf_sb/proofs/fg041/generated"
  cp "$PRF_REPO/proofs/fg041/Refinement.lean" "$prf_sb/proofs/fg041/"
  cp "$PRF_REPO/proofs/fg041/generated/Vectors.lean" \
     "$PRF_REPO/proofs/fg041/generated/COVERAGE_INVENTORY.md" \
     "$prf_sb/proofs/fg041/generated/"
  # CLM-001 binds sources outside proofs/, and an unavailable artifact demotes
  # exactly like a changed one. Without these the baseline would fail for a
  # reason that has nothing to do with the drill, and the drill would be
  # measuring its own sandbox rather than the claim binding.
  cp "$PRF_REPO/crates/fgit-claim/src/lib.rs" "$prf_sb/crates/fgit-claim/src/"
  cp "$PRF_REPO/tools/registry-check/src/claims.rs" \
     "$PRF_REPO/tools/registry-check/src/main.rs" "$prf_sb/tools/registry-check/src/"
  # The unmodified registry also checks the eight Git OID type judgements.
  mkdir -p "$prf_sb/crates/fgit-types/src" "$prf_sb/crates/fgit-types/tests/fixtures"
  cp "$PRF_REPO/rust-toolchain.toml" "$prf_sb/"
  cp "$PRF_REPO/crates/fgit-types/Cargo.toml" "$prf_sb/crates/fgit-types/"
  cp "$PRF_REPO/crates/fgit-types/src/"{lib,native}.rs "$prf_sb/crates/fgit-types/src/"
  cp "$PRF_REPO/crates/fgit-types/tests/native.rs" "$prf_sb/crates/fgit-types/tests/"
  cp "$PRF_REPO/crates/fgit-types/tests/fixtures/git_oid_domain_matrix.json" \
     "$prf_sb/crates/fgit-types/tests/fixtures/"

  prf_check_sandbox() {
    "$FGIT_REGISTRY_CHECK_BIN" --root "$prf_sb" claims 2>&1
  }

  # Baseline. A drill whose starting state already fails proves nothing about
  # the mutation, so this is the presence case for the two assertions below.
  prf_base_exit=0
  prf_base_out=$(prf_check_sandbox) || prf_base_exit=$?
  printf '%s\n' "$prf_base_out" >"$FGE_ARTIFACT_DIR/fg041-registry-baseline.log"
  fge_field registry_baseline_exit "$prf_base_exit"
  fge_assert_eq fg041-registry-baseline-verified 0 "$prf_base_exit" \
    'the unmutated sandbox verifies, so a later failure is caused by the mutation'

  # Axis one: break the bridge. One appended comment changes the artifact's
  # digest without changing a single theorem, which is the point -- the binding
  # is to the bytes, not to whether the proof still happens to be true.
  printf '\n-- fg041c demotion drill: transient sandbox mutation\n' \
    >>"$prf_sb/proofs/fg041/OrderedResidue.lean"
  prf_digest_exit=0
  prf_digest_out=$(prf_check_sandbox) || prf_digest_exit=$?
  printf '%s\n' "$prf_digest_out" >"$FGE_ARTIFACT_DIR/fg041-registry-digest-drill.log"
  fge_field registry_digest_drill_exit "$prf_digest_exit"
  fge_assert_ne fg041-demotes-on-changed-artifact 0 "$prf_digest_exit" \
    'a changed proof artifact must fail the registry check, not be waved through'
  fge_assert_contains fg041-demotion-names-the-claim "$prf_digest_out" 'CLM-002' \
    'the demotion names the claim that lost its binding'
  # The checker wraps the path in backticks, so the needle is the reason alone
  # and the path is asserted separately. A single needle spanning both would
  # couple this assertion to the checker's quoting style, which is not what it
  # is about.
  fge_assert_contains fg041-demotion-names-the-artifact "$prf_digest_out" \
    'proofs/fg041/OrderedResidue.lean' \
    'the demotion names the artifact that changed'
  fge_assert_contains fg041-demotion-names-the-reason "$prf_digest_out" \
    'digest changed' \
    'the demotion gives the reason, not just a failure'
  # CLM-001 binds different artifacts and must be untouched. Without this the
  # drill would pass on a checker that demoted everything on any change.
  fge_assert_not_contains fg041-demotion-is-scoped "$prf_digest_out" 'CLM-001' \
    'only claims bound to the changed artifact demote'

  # Restore the bridge, then axis two: the same rows, honest artifacts, but one
  # row claiming proof strength on bounded-model evidence.
  cp "$PRF_REPO/proofs/fg041/OrderedResidue.lean" "$prf_sb/proofs/fg041/"
  sed -E 's/^(CLM-002\t([^\t]*\t){4})[^\t]*/\1CLAIM-003/' \
    "$prf_sb/registries/claims.tsv" >"$prf_sb/registries/claims.rank.tsv"
  mv "$prf_sb/registries/claims.rank.tsv" "$prf_sb/registries/claims.tsv"
  prf_rank_exit=0
  prf_rank_out=$(prf_check_sandbox) || prf_rank_exit=$?
  printf '%s\n' "$prf_rank_out" >"$FGE_ARTIFACT_DIR/fg041-registry-rank-drill.log"
  fge_field registry_rank_drill_exit "$prf_rank_exit"
  fge_assert_ne fg041-demotes-on-weak-evidence 0 "$prf_rank_exit" \
    'a proof-rank claim on weaker evidence must not present as verified'
  fge_assert_contains fg041-weak-evidence-names-the-ranks "$prf_rank_out" \
    'is weaker than claim class' \
    'the demotion explains the rank comparison rather than failing opaquely'

  # Restore the registry before the next axis. An earlier version did not, and
  # the drifted-trace axis below inherited this axis's weakened CLM-002 row --
  # so its scoping assertion failed for a reason that had nothing to do with a
  # drifted trace. A probe that does not restore is not a probe of the next
  # thing; it is a probe of the sum of everything before it.
  cp "$PRF_REPO/registries/claims.tsv" "$prf_sb/registries/"

  # The checkout itself never moved. This is the assertion that keeps the drill
  # runnable in a shared worktree.

  # CLM-002, CLM-003, and CLM-004 cite the checked-in reference Vectors.lean;
  # changing its bytes demotes all three while sparing CLM-005 (whose differential
  # crash/lostResponse traces live in Refinement.lean + authority-diff, not
  # reference-only Vectors.lean). Changing Refinement.lean demotes all four
  # CLM-002..CLM-005 while sparing CLM-001.
  printf '\n-- fg041d drill: a drifted trace\n' \
    >>"$prf_sb/proofs/fg041/generated/Vectors.lean"
  prf_drift_exit=0
  prf_drift_out=$(prf_check_sandbox) || prf_drift_exit=$?
  printf '%s\n' "$prf_drift_out" >"$(fge_artifact_path fg041-registry-drift-drill.log)"
  fge_field registry_drift_drill_exit "$prf_drift_exit"
  fge_assert_ne fg041-demotes-on-drifted-trace 0 "$prf_drift_exit" \
    'a drifted trace must demote the claims that rest on it'
  fge_assert_contains fg041-drift-demotes-the-refinement-row "$prf_drift_out" 'CLM-004' \
    'the row that took refinement evidence is the one that loses its binding'
  fge_assert_contains fg041-drift-demotes-terminal-uniqueness "$prf_drift_out" 'CLM-002' \
    'terminal uniqueness cites the replayed decisions and must demote on drift'
  fge_assert_contains fg041-drift-demotes-atomic-visibility "$prf_drift_out" 'CLM-003' \
    'atomic visibility cites ref_forge_atomic_visibility vectors and must demote on drift'
  fge_assert_not_contains fg041-drift-spares-crash-retry "$prf_drift_out" 'CLM-005' \
    'crash/lostResponse row does not bind reference-only Vectors.lean'
  cp "$PRF_REPO/proofs/fg041/generated/Vectors.lean" "$prf_sb/proofs/fg041/generated/"

  printf '\n-- fg041 hist04/hist05 drill: drifted Refinement.lean\n' \
    >>"$prf_sb/proofs/fg041/Refinement.lean"
  prf_ref_drift_exit=0
  prf_ref_drift_out=$(prf_check_sandbox) || prf_ref_drift_exit=$?
  printf '%s\n' "$prf_ref_drift_out" >"$(fge_artifact_path fg041-registry-refinement-drift.log)"
  fge_assert_ne fg041-refinement-drift-demotes 0 "$prf_ref_drift_exit" \
    'drifting Refinement.lean must demote CLM-002..CLM-005'
  fge_assert_contains fg041-refinement-drift-clm005 "$prf_ref_drift_out" 'CLM-005' \
    'CLM-005 binds Refinement.lean and must demote on drift'
  fge_assert_not_contains fg041-refinement-drift-spares-clm001 "$prf_ref_drift_out" 'CLM-001' \
    'CLM-001 does not bind Refinement.lean'
  cp "$PRF_REPO/proofs/fg041/Refinement.lean" "$prf_sb/proofs/fg041/"

  # Axis four (x2mv.4.67): attempting to append a new claims row that crosses
  # the model-to-Rust boundary (CLAIM-002 backed only by CLAIM-003 bounded
  # differential evidence) MUST be refused by fgit-registry-check claims.
  printf 'CLM-099\tCLAIM-002\trust-implementation-refinement-boundary-crossing\tINV-001\tproofs/fg041/OrderedResidue.lean@sha256:%s\tCLAIM-003\tverified\tworking-tree-source-digests\tleanprover/lean4:v4.32.0\tverification-only\tbounded-diff-only\tnot-a-proof\ton-every-change\tdemoted-on-weak-evidence\n' \
    "$prf_model_before" >>"$prf_sb/registries/claims.tsv"
  prf_boundary_exit=0
  prf_boundary_out=$(prf_check_sandbox) || prf_boundary_exit=$?
  printf '%s\n' "$prf_boundary_out" >"$(fge_artifact_path fg041-registry-boundary-drill.log)"
  fge_field registry_boundary_drill_exit "$prf_boundary_exit"
  fge_assert_ne fg041-boundary-crossing-claim-refused 0 "$prf_boundary_exit" \
    'a new claim row crossing the refinement boundary without proof evidence must be refused'
  fge_assert_contains fg041-boundary-crossing-names-claim "$prf_boundary_out" 'CLM-099' \
    'the refusal names the boundary-crossing claim row'
  fge_assert_contains fg041-boundary-crossing-names-rank "$prf_boundary_out" 'is weaker than claim class' \
    'the refusal explains that bounded differential evidence cannot back a proof-rank claim'
  cp "$PRF_REPO/registries/claims.tsv" "$prf_sb/registries/"

  # Digest the exact file the drill mutates in its sandbox, not the directory
  # it lives in. TWO earlier versions of this assertion were scoped wider than
  # the property: the first named registries/claims.tsv and failed while the
  # commit introducing those rows was in flight; the second watched all of
  # proofs/fg041 and failed the moment this bead added Refinement.lean beside
  # it. Both conflated "the drill damaged nothing" with "nobody is editing
  # nearby". A digest of the mutated artifact is the property itself, and it is
  # immune to anyone's unrelated work.
  prf_model_after=$(fge_digest_file "$PRF_REPO/proofs/fg041/OrderedResidue.lean")
  fge_field proof_artifact_digest "$prf_model_after"
  fge_assert_eq fg041-drill-left-the-checkout-clean "$prf_model_before" "$prf_model_after" \
    'the drill mutates only its sandbox copy; the checked-in proof artifact is byte-identical'
fi

# -----------------------------------------------------------------------------
fge_phase assert
fge_step trace-refinement-bridge
# -----------------------------------------------------------------------------
# The normal entry point checks the exact private copy the kernel imports.
# Exercise its source gate independently with a stale copy of the real vectors.
if [[ $prf_have_pinned_lean == 0 || -z ${FGIT_PROOF_BRIDGE_BIN:-} ]]; then
  fge_skip fg041-trace-refinement 'the pinned Lean toolchain or Rust proof bridge is unavailable'
else
  fge_assert_contains fg041-trace-refinement "$(cat "$FGE_ARTIFACT_DIR/fg041-check.log")" \
    'FG-041 replayed the recorded reference histories' \
    'the ordinary checker completed reference replay and kernel refinement'

  prf_bridge=$(fge_tempdir fg041-stale-vectors)
  cp "$PRF_REPO/proofs/fg041/generated/Vectors.lean" "$prf_bridge/"
  printf '\n-- stale private copy\n' >> "$prf_bridge/Vectors.lean"
  prf_gate_log=$(fge_artifact_path fg041-vectors-gate.log)
  prf_gate_exit=0
  "$FGIT_PROOF_BRIDGE_BIN" check "$PRF_REPO/crates/fgit-reference/tests/goldens" "$prf_bridge" \
    >"$prf_gate_log" 2>&1 || prf_gate_exit=$?
  fge_assert_eq fg041-stale-vectors-refused 1 "$prf_gate_exit" \
    'the source replay gate must reject a stale copy'
  fge_assert_contains fg041-stale-vectors-reason "$(cat "$prf_gate_log")" 'Stale' \
    'the refusal identifies vector drift'

  prf_dpor_log=$(fge_artifact_path fg041-dpor.log)
  prf_dpor_exit=0
  bash "$PRF_CHECK" --dpor >"$prf_dpor_log" 2>&1 || prf_dpor_exit=$?
  fge_field dpor_replay_exit "$prf_dpor_exit"
  fge_assert_eq fg041-dpor-refinement 0 "$prf_dpor_exit" \
    'the kernel replays both winner orders for each ref scenario'

  prf_missing_exit=0
  FGIT_PROOF_BRIDGE_BIN="$FGE_ARTIFACT_DIR/missing-bridge" bash "$PRF_CHECK" --dpor \
    >"$FGE_ARTIFACT_DIR/fg041-missing-dpor-bridge.log" 2>&1 || prf_missing_exit=$?
  fge_assert_eq fg041-explicit-dpor-bridge-unavailable 2 "$prf_missing_exit" \
    'requesting replay with a missing bridge must refuse'
  fge_assert_contains fg041-missing-dpor-bridge-reason \
    "$(cat "$FGE_ARTIFACT_DIR/fg041-missing-dpor-bridge.log")" \
    'specified proof bridge is not executable' \
    'a caller can distinguish a missing reference bridge from a Lean toolchain refusal'

  # Planted stale-bridge negative (`frankengit-3wzm`): an older bridge binary
  # lacking schema=3 capability stamp MUST fail closed with a clear version-mismatch
  # refusal BEFORE Lean ever runs.
  prf_stale_bin_dir=$(fge_tempdir fg041-stale-bridge-bin)
  prf_stale_bin="$prf_stale_bin_dir/stale-fgit-proof-bridge-gen"
  cat >"$prf_stale_bin" <<'EOF'
#!/usr/bin/env bash
echo 'usage: legacy fgit-proof-bridge-gen' >&2
exit 2
EOF
  chmod +x "$prf_stale_bin"
  prf_stale_bin_exit=0
  FGIT_PROOF_BRIDGE_BIN="$prf_stale_bin" bash "$PRF_CHECK" --dpor \
    >"$FGE_ARTIFACT_DIR/fg041-stale-bridge-bin.log" 2>&1 || prf_stale_bin_exit=$?
  fge_assert_eq fg041-stale-bridge-version-mismatch-refused 2 "$prf_stale_bin_exit" \
    'stale bridge binary without schema=3 capability stamp must fail closed with exit 2'
  fge_assert_contains fg041-stale-bridge-version-mismatch-reason \
    "$(cat "$FGE_ARTIFACT_DIR/fg041-stale-bridge-bin.log")" \
    'bridge binary version/capability mismatch' \
    'stale bridge refusal emits explicit version-mismatch diagnostic instead of cryptic Lean errors'
  fge_assert_not_contains fg041-stale-bridge-no-cryptic-lean-error \
    "$(cat "$FGE_ARTIFACT_DIR/fg041-stale-bridge-bin.log")" \
    'Unknown identifier' \
    'stale bridge refusal stops before Lean compiles DporRace.lean'

  # Generated coverage inventory freshness + mechanical orphan-bead gate
  # (x2mv.4.67, frankengit-lean-proof-bridge-hist04-hist05-l2ft, frankengit-3wzm).
  prf_inv_log=$(fge_artifact_path fg041-inventory-check.log)
  prf_inv_exit=0
  "$FGIT_PROOF_BRIDGE_BIN" check-inventory "$PRF_REPO/crates/fgit-reference/tests/goldens" \
    "$PRF_REPO/proofs/fg041/generated" --beads "$PRF_REPO/.beads/issues.jsonl" \
    >"$prf_inv_log" 2>&1 || prf_inv_exit=$?
  fge_assert_eq fg041-coverage-inventory-current 0 "$prf_inv_exit" \
    'generated COVERAGE_INVENTORY.md matches live corpus/authority-diff census and cites zero orphaned beads'

  prf_stale_inv=$(fge_tempdir fg041-stale-inventory)
  cp "$PRF_REPO/proofs/fg041/generated/COVERAGE_INVENTORY.md" "$prf_stale_inv/"
  printf '\n<!-- stale inventory copy -->\n' >>"$prf_stale_inv/COVERAGE_INVENTORY.md"
  prf_stale_inv_log=$(fge_artifact_path fg041-stale-inventory.log)
  prf_stale_inv_exit=0
  "$FGIT_PROOF_BRIDGE_BIN" check-inventory "$PRF_REPO/crates/fgit-reference/tests/goldens" \
    "$prf_stale_inv" --beads "$PRF_REPO/.beads/issues.jsonl" \
    >"$prf_stale_inv_log" 2>&1 || prf_stale_inv_exit=$?
  fge_assert_eq fg041-stale-inventory-refused 1 "$prf_stale_inv_exit" \
    'check-inventory must reject a stale inventory copy'
  fge_assert_contains fg041-stale-inventory-reason "$(cat "$prf_stale_inv_log")" 'Stale' \
    'stale inventory refusal identifies drift'

  # Planted orphan-bead negative: a planned/modelled row citing a closed bead MUST fail closed.
  prf_orphan_beads="$prf_stale_inv/planted-closed-beads.jsonl"
  printf '{"id":"frankengit-proof-production-paths-xu4iw","title":"live modelled owner","status":"open"}\n{"id":"frankengit-3wzm","title":"planted closed owner","status":"closed"}\n' \
    >"$prf_orphan_beads"
  prf_orphan_log=$(fge_artifact_path fg041-orphan-bead-negative.log)
  prf_orphan_exit=0
  "$FGIT_PROOF_BRIDGE_BIN" check-inventory "$PRF_REPO/crates/fgit-reference/tests/goldens" \
    "$PRF_REPO/proofs/fg041/generated" --beads "$prf_orphan_beads" \
    --planted-planned-owner frankengit-3wzm \
    >"$prf_orphan_log" 2>&1 || prf_orphan_exit=$?
  fge_assert_eq fg041-orphan-bead-refused 1 "$prf_orphan_exit" \
    'check-inventory must fail closed when a planned-* row cites a closed bead'
  fge_assert_contains fg041-orphan-bead-reason "$(cat "$prf_orphan_log")" 'OrphanOwnerBeads' \
    'orphan-bead refusal emits typed OrphanOwnerBeads diagnostic'
  fge_assert_contains fg041-orphan-bead-names-id "$(cat "$prf_orphan_log")" 'frankengit-3wzm' \
    'orphan-bead refusal names the closed owner bead'

  # Live Rust fgit-authority differential check through Lean 4 Refinement.lean
  # covering HIST-03/04/05/07 (closed-differentially) and HIST-06/08
  # (authority-store-real, combiner/GC/repair modelled pending xu4iw) across
  # SHA-1 & SHA-256 plus all 7 planted-divergence controls.
  prf_auth_work=$(fge_tempdir fg041-authority-diff)
  cp "$PRF_REPO/proofs/fg041/OrderedResidue.lean" "$PRF_REPO/proofs/fg041/Refinement.lean" \
    "$prf_auth_work/"
  prf_lean_tc=$(<"$PRF_REPO/proofs/fg041/lean-toolchain")
  "$FGIT_PROOF_BRIDGE_BIN" authority-diff >"$prf_auth_work/Vectors.lean"
  prf_auth_sorry=0
  rg -n -w '(sorry|admit)' "$prf_auth_work/Vectors.lean" >/dev/null 2>&1 || prf_auth_sorry=$?
  fge_assert_ne fg041-authority-diff-no-sorry 0 "$prf_auth_sorry" \
    'live authority-diff vectors must contain no sorry/admit placeholders'
  prf_auth_log=$(fge_artifact_path fg041-authority-diff.log)
  prf_auth_exit=0
  (
    cd "$prf_auth_work"
    LEAN_PATH=. elan run "$prf_lean_tc" lean -o OrderedResidue.olean OrderedResidue.lean
    LEAN_PATH=. elan run "$prf_lean_tc" lean -o Vectors.olean Vectors.lean
    LEAN_PATH=. elan run "$prf_lean_tc" lean Refinement.lean
  ) >"$prf_auth_log" 2>&1 || prf_auth_exit=$?
  fge_field authority_diff_lean_exit "$prf_auth_exit"
  fge_assert_eq fg041-authority-diff-refinement 0 "$prf_auth_exit" \
    'Lean kernel Refinement.lean accepts live Rust fgit-authority HIST-03/04/05/07 + modelled-component HIST-06/08 histories (SHA-1 & SHA-256)'

  for prf_div in \
    interrupted-advances-gen \
    retry-flips-outcome \
    lost-response-fabricates-duplicate-decision \
    split-ref-without-forge-event \
    combiner-swaps-tie-break \
    sigkill-rolls-back-durable-root \
    gc-reclaims-live-pinned-object
  do
    "$FGIT_PROOF_BRIDGE_BIN" authority-diff --planted-divergence "$prf_div" >"$prf_auth_work/Vectors.lean"
    prf_div_vec_log=$(fge_artifact_path "fg041-authority-diff-planted-${prf_div}-vectors.log")
    prf_div_vec_exit=0
    (
      cd "$prf_auth_work"
      LEAN_PATH=. elan run "$prf_lean_tc" lean -o Vectors.olean Vectors.lean
    ) >"$prf_div_vec_log" 2>&1 || prf_div_vec_exit=$?
    fge_assert_eq "fg041-authority-diff-planted-${prf_div}-vectors-valid" 0 "$prf_div_vec_exit" \
      "planted divergence ${prf_div} must compile as valid Lean vectors before Refinement.lean rejects it"
    prf_div_log=$(fge_artifact_path "fg041-authority-diff-planted-${prf_div}.log")
    prf_div_exit=0
    (
      cd "$prf_auth_work"
      LEAN_PATH=. elan run "$prf_lean_tc" lean Refinement.lean
    ) >"$prf_div_log" 2>&1 || prf_div_exit=$?
    fge_assert_ne "fg041-authority-diff-planted-${prf_div}-refused" 0 "$prf_div_exit" \
      "Lean kernel Refinement.lean must reject planted divergence ${prf_div}"
    fge_assert_contains "fg041-authority-diff-planted-${prf_div}-reason" \
      "$(cat "$prf_div_log")" 'decide' \
      "planted divergence ${prf_div} must fail inside kernel decide"
  done

  # Deterministic single-command replay receipt with exact artifact digests.
  fge_field lean_toolchain "$prf_lean_tc"
  fge_field ordered_residue_sha256 "$(fge_digest_file "$PRF_REPO/proofs/fg041/OrderedResidue.lean")"
  fge_field refinement_sha256 "$(fge_digest_file "$PRF_REPO/proofs/fg041/Refinement.lean")"
  fge_field vectors_sha256 "$(fge_digest_file "$PRF_REPO/proofs/fg041/generated/Vectors.lean")"
  fge_field inventory_sha256 "$(fge_digest_file "$PRF_REPO/proofs/fg041/generated/COVERAGE_INVENTORY.md")"
  fge_field replay_command "FGIT_PROOF_BRIDGE_BIN=$FGIT_PROOF_BRIDGE_BIN bash proofs/fg041/check.sh"
fi

fge_phase teardown
fge_note 'The kernel lane covers the contained Lean model and bounded reference-model histories. Native storage and release qualification have separate gates.'
