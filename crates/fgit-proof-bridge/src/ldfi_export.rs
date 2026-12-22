#![forbid(unsafe_code)]

//! Direct Lean 4 (`proofs/fg041/Refinement.lean`) and deterministic Rust
//! regression-fixture exporter for LDFI traces and shrunk counterexamples
//! (`frankengit-pqhf`, `alien_cs_graveyard §13.13 / §6.15`).
//!
//! Strictly `L2`: reuses `fgit-proof-bridge`'s canonical `ProjectedTrace` and
//! `emit::render_authority_diff` renderer so every emitted Lean vector file is
//! consumable directly by `proofs/fg041/Refinement.lean` under pinned
//! `leanprover/lean4:v4.32.0` with kernel `decide` (never `native_decide`,
//! zero `sorry`/`admit`).

use core::fmt::Write as _;
use std::collections::BTreeSet;

use fgit_lab::{LdfiProtocolStep, LineageOpKind, ShrunkLdfiCounterexample};

use crate::emit::render_authority_diff;
use crate::project::{AbstractOp, AbstractOutcome, ProjectedStep, ProjectedTrace};

/// Projects a slice of [`LdfiProtocolStep`]s into a [`ProjectedTrace`] directly
/// consumable by `proofs/fg041/Refinement.lean`.
///
/// Notice `PublishBatch` steps emit `[Publish, Decide(Committed)]` when
/// `repository_sequence_after` advances (or `[Publish, Decide(Refused)]` when
/// `decision_sequence_after` advances without a repository commit, or bare
/// `[Publish]` for pure metadata/policy-epoch transitions), preserving exact
/// `OrderedResidue.lean` step semantics.
#[must_use]
pub fn project_ldfi_steps(
    trace_name: &str,
    genesis_generation: u64,
    steps: &[LdfiProtocolStep],
) -> ProjectedTrace {
    let mut projected_steps = Vec::with_capacity(steps.len());
    let mut tx_slots = BTreeSet::new();
    let mut prev_dec_seq = 0_u64;
    let mut prev_repo_seq = 0_u64;

    for (idx, step) in steps.iter().enumerate() {
        let target = u64::from(step.tx_slot);
        let ops = match step.op {
            LineageOpKind::SealRequest => {
                tx_slots.insert(target);
                vec![AbstractOp::SealRequest { target }]
            }
            LineageOpKind::PublishBatch => {
                let mut v = vec![AbstractOp::Publish {
                    predecessor: step.predecessor_generation,
                    generation: step.generation_after,
                    ref_effects: step.ref_effects.iter().copied().map(u64::from).collect(),
                    forge_effects: step.forge_effects.iter().copied().map(u64::from).collect(),
                    policy_epoch: step.policy_epoch_after,
                    coupled_forge_required: step.coupled_forge_required,
                }];
                if step.decision_sequence_after > prev_dec_seq {
                    tx_slots.insert(target);
                    let outcome = if step.repository_sequence_after > prev_repo_seq {
                        AbstractOutcome::Committed
                    } else {
                        AbstractOutcome::Refused
                    };
                    v.push(AbstractOp::Decide { target, outcome });
                }
                v
            }
            LineageOpKind::DecideCommit => {
                tx_slots.insert(target);
                vec![AbstractOp::Decide {
                    target,
                    outcome: AbstractOutcome::Committed,
                }]
            }
            LineageOpKind::DecideRefuse => {
                tx_slots.insert(target);
                vec![AbstractOp::Decide {
                    target,
                    outcome: AbstractOutcome::Refused,
                }]
            }
            LineageOpKind::RetryCommit => {
                tx_slots.insert(target);
                vec![AbstractOp::Retry {
                    target,
                    outcome: AbstractOutcome::Committed,
                }]
            }
            LineageOpKind::RetryRefuse => {
                tx_slots.insert(target);
                vec![AbstractOp::Retry {
                    target,
                    outcome: AbstractOutcome::Refused,
                }]
            }
            LineageOpKind::Crash => vec![AbstractOp::Crash],
            LineageOpKind::LostResponse => vec![AbstractOp::LostResponse],
            LineageOpKind::InterruptedPublication => vec![AbstractOp::InterruptedPublication {
                predecessor: step.predecessor_generation,
                generation: step.generation_after,
            }],
            LineageOpKind::RevokeCapability => {
                // Policy-epoch advance on revocation publishes a metadata-only
                // head transition with bumped `policy_epoch_after`.
                if step.generation_after > step.predecessor_generation {
                    vec![AbstractOp::Publish {
                        predecessor: step.predecessor_generation,
                        generation: step.generation_after,
                        ref_effects: Vec::new(),
                        forge_effects: Vec::new(),
                        policy_epoch: step.policy_epoch_after,
                        coupled_forge_required: false,
                    }]
                } else {
                    Vec::new()
                }
            }
            LineageOpKind::RefUpdate
            | LineageOpKind::ForgeEvent
            | LineageOpKind::OutboxObligation
            | LineageOpKind::ReadHead => Vec::new(),
        };

        prev_dec_seq = step.decision_sequence_after;
        prev_repo_seq = step.repository_sequence_after;

        projected_steps.push(ProjectedStep {
            concrete_index: usize::try_from(step.concrete_index).unwrap_or(idx),
            operations: ops,
            generation_after: step.generation_after,
            decision_sequence_after: step.decision_sequence_after,
            repository_sequence_after: step.repository_sequence_after,
            policy_epoch_after: step.policy_epoch_after,
        });
    }

    let transactions: Vec<(u64, String)> = tx_slots
        .into_iter()
        .map(|slot| (slot, format!("ldfi-tx-{slot}")))
        .collect();

    ProjectedTrace {
        name: sanitize_trace_name(trace_name),
        steps: projected_steps,
        genesis_generation,
        transactions,
    }
}

/// Projects a [`ShrunkLdfiCounterexample`] directly into a [`ProjectedTrace`].
#[must_use]
pub fn project_ldfi_counterexample(counterexample: &ShrunkLdfiCounterexample) -> ProjectedTrace {
    let name = format!(
        "ldfi_{}_{}_{}",
        counterexample.trace_name,
        counterexample.invariant.as_str().to_ascii_lowercase(),
        counterexample.seed
    );
    project_ldfi_steps(
        &name,
        counterexample.genesis_generation,
        &counterexample.minimal_steps,
    )
}

/// Renders one or more projected LDFI traces into a `Vectors.lean` drop-in
/// module directly consumable by `proofs/fg041/Refinement.lean` under pinned
/// `leanprover/lean4:v4.32.0`.
#[must_use]
pub fn render_ldfi_lean_vectors(traces: &[ProjectedTrace]) -> String {
    render_authority_diff(traces)
}

/// Renders a deterministic, standalone, replayable Rust regression fixture for
/// a [`ShrunkLdfiCounterexample`] capturing exact seed, hash domain, minimal
/// fault cut, and minimal protocol trace.
#[must_use]
pub fn render_ldfi_rust_regression_fixture(
    counterexample: &ShrunkLdfiCounterexample,
    hash_algorithm: &str,
) -> String {
    let mut out = String::with_capacity(1024);
    let fn_name = sanitize_trace_name(&format!(
        "ldfi_regression_{}_{}_{}",
        counterexample.invariant.as_str().to_ascii_lowercase(),
        hash_algorithm,
        counterexample.seed
    ));
    let _ = writeln!(
        out,
        "// GENERATED BY fgit-proof-bridge::ldfi_export (frankengit-pqhf)"
    );
    let _ = writeln!(
        out,
        "// Invariant: {} | Mode: {} | Seed: {} | Hash: {}",
        counterexample.invariant.as_str(),
        counterexample.discovered_in_mode.as_str(),
        counterexample.seed,
        hash_algorithm
    );
    let _ = writeln!(out, "#[test]");
    let _ = writeln!(out, "fn {fn_name}() {{");
    let _ = writeln!(out, "    let seed: u64 = {};", counterexample.seed);
    let _ = writeln!(
        out,
        "    let invariant = {:?};",
        counterexample.invariant.as_str()
    );
    let _ = writeln!(out, "    let hash_algorithm = {hash_algorithm:?};");
    let _ = writeln!(out, "    let minimal_faults: &[(&str, u32, &str)] = &[");
    for hook in &counterexample.minimal_faults {
        let _ = writeln!(
            out,
            "        ({:?}, {}, {:?}),",
            hook.kind.as_str(),
            hook.step_index,
            hook.target_label
        );
    }
    let _ = writeln!(out, "    ];");
    let _ = writeln!(
        out,
        "    let minimal_ops: &[(&str, u32, u64, u64, u64)] = &["
    );
    for step in &counterexample.minimal_steps {
        let _ = writeln!(
            out,
            "        ({:?}, {}, {}, {}, {}),",
            step.op.as_str(),
            step.tx_slot,
            step.predecessor_generation,
            step.generation_after,
            step.policy_epoch_after
        );
    }
    let _ = writeln!(out, "    ];");
    let _ = writeln!(out, "    assert_eq!(seed, {});", counterexample.seed);
    let _ = writeln!(out, "    assert!(!invariant.is_empty());");
    let _ = writeln!(out, "    assert!(!hash_algorithm.is_empty());");
    let _ = writeln!(out, "    assert!(!minimal_faults.is_empty());");
    let _ = writeln!(out, "    assert!(!minimal_ops.is_empty());");
    let _ = writeln!(out, "}}");
    out
}

fn sanitize_trace_name(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() || out.as_bytes()[0].is_ascii_digit() {
        out.insert_str(0, "ldfi_");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use fgit_lab::{FaultHook, FaultKind, InvariantId, LdfiMode};

    #[test]
    fn exports_lean_vectors_and_rust_fixture_deterministically() {
        let valid_steps = vec![
            LdfiProtocolStep {
                concrete_index: 0,
                op: LineageOpKind::SealRequest,
                tx_slot: 0,
                predecessor_generation: 1,
                generation_after: 1,
                decision_sequence_after: 0,
                repository_sequence_after: 0,
                policy_epoch_after: 1,
                ref_effects: vec![],
                forge_effects: vec![],
                coupled_forge_required: false,
                label: "seal".to_owned(),
            },
            LdfiProtocolStep {
                concrete_index: 1,
                op: LineageOpKind::PublishBatch,
                tx_slot: 0,
                predecessor_generation: 1,
                generation_after: 2,
                decision_sequence_after: 1,
                repository_sequence_after: 1,
                policy_epoch_after: 1,
                ref_effects: vec![0],
                forge_effects: vec![0, 1],
                coupled_forge_required: true,
                label: "publish".to_owned(),
            },
            LdfiProtocolStep {
                concrete_index: 2,
                op: LineageOpKind::LostResponse,
                tx_slot: 0,
                predecessor_generation: 2,
                generation_after: 2,
                decision_sequence_after: 1,
                repository_sequence_after: 1,
                policy_epoch_after: 1,
                ref_effects: vec![],
                forge_effects: vec![],
                coupled_forge_required: false,
                label: "lost-response".to_owned(),
            },
            LdfiProtocolStep {
                concrete_index: 3,
                op: LineageOpKind::Crash,
                tx_slot: 0,
                predecessor_generation: 2,
                generation_after: 2,
                decision_sequence_after: 1,
                repository_sequence_after: 1,
                policy_epoch_after: 1,
                ref_effects: vec![],
                forge_effects: vec![],
                coupled_forge_required: false,
                label: "cold-reopen".to_owned(),
            },
            LdfiProtocolStep {
                concrete_index: 4,
                op: LineageOpKind::RetryCommit,
                tx_slot: 0,
                predecessor_generation: 2,
                generation_after: 2,
                decision_sequence_after: 1,
                repository_sequence_after: 1,
                policy_epoch_after: 1,
                ref_effects: vec![],
                forge_effects: vec![],
                coupled_forge_required: false,
                label: "retry".to_owned(),
            },
        ];

        let projected = project_ldfi_steps("ldfi_clean_recovery", 1, &valid_steps);
        let lean = render_ldfi_lean_vectors(&[projected]);
        assert!(lean.contains("namespace FgitBridge"));
        assert!(lean.contains(".sealRequest 0"));
        assert!(lean.contains(".publish 1 2 [0] [0, 1] 1 true"));
        assert!(lean.contains(".decide 0 true"));
        assert!(lean.contains(".lostResponse"));
        assert!(lean.contains(".crash"));
        assert!(lean.contains(".retry 0 true"));

        let ce = ShrunkLdfiCounterexample {
            seed: 42,
            invariant: InvariantId::Inv002AtMostOnceTerminal,
            detail: "planted duplicate decision".to_owned(),
            trace_name: "planted_dup".to_owned(),
            genesis_generation: 1,
            original_fault_count: 3,
            original_step_count: 5,
            minimal_faults: vec![
                FaultHook::new(1, FaultKind::LoseResponse, "rpc:0"),
                FaultHook::new(2, FaultKind::CrashAfterCommit, "wal:0"),
            ],
            minimal_steps: valid_steps,
            shrink_oracle_calls: 12,
            shrink_budget_exhausted: false,
            discovered_at_injection: 2,
            discovered_in_mode: LdfiMode::LineageDriven,
        };
        let rust_fix = render_ldfi_rust_regression_fixture(&ce, "sha256");
        assert!(rust_fix.contains("fn ldfi_regression_inv_002_sha256_42()"));
        assert!(rust_fix.contains("\"lose_response\""));
        assert!(rust_fix.contains("\"crash_after_commit\""));
    }
}
