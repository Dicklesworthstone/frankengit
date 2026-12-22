//! Evidence for the FG-041d exporter and its staleness gate.
//!
//! Every forbidden case is paired with the near-identical permitted one.

use std::path::{Path, PathBuf};

use fgit_proof_bridge::project::AbstractOp;
use fgit_proof_bridge::{
    ARTIFACT, BridgeRefusal, check, first_difference, project_corpus, render, write,
};

fn goldens() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates/")
        .join("fgit-reference/tests/goldens")
}

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("fgit-proof-bridge-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

// ------------------------------------------------------------------- the gate

/// `check` must refuse a missing artifact and must not create one.
///
/// A gate that repairs what it finds cannot fail, and a gate that cannot fail is
/// decoration. The second assertion is the one that matters: it is what
/// distinguishes a refusal from a silent regeneration.
#[test]
fn check_refuses_a_missing_artifact_and_leaves_it_missing() {
    let rendered = render(&project_corpus(&goldens()).expect("corpus projects"));
    let dir = scratch("missing");

    match check(&dir, &rendered) {
        Err(BridgeRefusal::ArtifactMissing { path }) => {
            assert_eq!(path, dir.join(ARTIFACT));
        }
        other => panic!("a missing artifact must be refused, got {other:?}"),
    }
    assert!(
        !dir.join(ARTIFACT).exists(),
        "check must never write; a gate that repairs what it finds cannot fail"
    );

    // Permitted twin: the same directory once the artifact is written.
    write(&dir, &rendered).expect("writes");
    assert_eq!(check(&dir, &rendered), Ok(rendered.len()));
    let _ = std::fs::remove_dir_all(&dir);
}

/// Staleness names the first differing byte, not merely that something differs.
#[test]
fn a_stale_artifact_is_refused_at_its_first_differing_byte() {
    let rendered = render(&project_corpus(&goldens()).expect("corpus projects"));
    let dir = scratch("stale");
    write(&dir, &rendered).expect("writes");

    // A byte appended at the end differs exactly at the original length, which
    // is where the truncation of the shorter string begins.
    std::fs::write(dir.join(ARTIFACT), format!("{rendered}x")).expect("writes");
    match check(&dir, &rendered) {
        Err(BridgeRefusal::Stale { offset, .. }) => assert_eq!(offset, rendered.len()),
        other => panic!("an extended artifact must be stale, got {other:?}"),
    }

    // And a byte changed in the middle is reported there rather than at the end.
    let mut edited = rendered.clone().into_bytes();
    let middle = edited.len() / 2;
    edited[middle] = if edited[middle] == b'X' { b'Y' } else { b'X' };
    std::fs::write(dir.join(ARTIFACT), edited).expect("writes");
    match check(&dir, &rendered) {
        Err(BridgeRefusal::Stale { offset, .. }) => assert_eq!(offset, middle),
        other => panic!("an edited artifact must be stale, got {other:?}"),
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn first_difference_reports_truncation_where_it_begins_and_nothing_for_equals() {
    assert_eq!(first_difference("abc", "abc"), None);
    assert_eq!(first_difference("abc", "abd"), Some(2));
    assert_eq!(first_difference("abc", "ab"), Some(2));
    assert_eq!(first_difference("ab", "abc"), Some(2));
    assert_eq!(first_difference("", "a"), Some(0));
}

/// The generator is a pure function of its inputs.
///
/// Without this, a clock, a hostname or a tool version in the output would make
/// every `check` fail for reasons unrelated to the corpus, and the gate would be
/// abandoned rather than trusted.
#[test]
fn rendering_the_same_corpus_twice_is_byte_identical() {
    let once = render(&project_corpus(&goldens()).expect("corpus projects"));
    let twice = render(&project_corpus(&goldens()).expect("corpus projects"));
    assert_eq!(first_difference(&once, &twice), None);
}

#[test]
fn corpus_replay_checks_the_full_recorded_head_before_projection() {
    use fgit_proof_bridge::{CorpusRefusal, project};
    use fgit_reference::trace::{DivergenceKind, decode, encode};
    use fgit_types::DecisionSequence;

    let dir = scratch("replay");
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("simple_commit.fgtrace");
    let bytes = std::fs::read(goldens().join("simple_commit.fgtrace")).unwrap();
    std::fs::write(&path, &bytes).unwrap();
    let expected = project_corpus(&dir).unwrap();
    assert_eq!(
        project("simple_commit", &decode(&bytes).unwrap()).unwrap(),
        expected[0]
    );

    let mut changed = decode(&bytes).unwrap();
    let last = changed.steps.len() - 1;
    let decision = &mut changed.steps[last].head.latest_decision_sequence;
    assert_eq!(*decision, Some(DecisionSequence::FIRST));
    *decision = Some(DecisionSequence::try_new(2).unwrap());
    assert!(matches!(
        project("simple_commit", &changed),
        Err(fgit_proof_bridge::ProjectionRefusal::Diverged {
            concrete_index, kind: DivergenceKind::Head,
        }) if concrete_index == last
    ));
    std::fs::write(&path, encode(&changed).unwrap()).unwrap();
    assert_eq!(
        project_corpus(&dir),
        Err(CorpusRefusal::Diverged {
            golden: "simple_commit".to_owned(),
            step_index: last,
            kind: DivergenceKind::Head,
        })
    );
    std::fs::remove_dir_all(dir).unwrap();
}

// -------------------------------------------------------------- the projection

/// The corpus must actually exercise the abstract operations it claims to.
///
/// This is the assertion that earned its place: the first version of the
/// projection emitted ZERO `decide` operations, because these goldens never use
/// `ModelInput::Decide` — a decision becomes canonical at the head CAS, not at a
/// separate decide step. The vectors compiled, the gate passed, and they proved
/// nothing about any outcome theorem. A census is the only thing that notices
/// that, because every other check is happy with a file full of stutters.
#[test]
fn the_projected_corpus_exercises_seals_publications_and_outcomes() {
    let corpus = project_corpus(&goldens()).expect("corpus projects");
    assert!(!corpus.is_empty(), "the golden corpus must not be empty");

    let mut seals = 0_usize;
    let mut decides = 0_usize;
    let mut publishes = 0_usize;
    let mut interrupted = 0_usize;
    let mut retries = 0_usize;
    let mut ref_effect_publications = 0_usize;
    let mut forge_effect_publications = 0_usize;
    for trace in &corpus {
        for step in &trace.steps {
            for op in &step.operations {
                match op {
                    AbstractOp::SealRequest { .. } => seals += 1,
                    AbstractOp::Decide { .. } => decides += 1,
                    AbstractOp::Publish {
                        ref_effects,
                        forge_effects,
                        ..
                    }
                    | AbstractOp::CombinerPublish {
                        ref_effects,
                        forge_effects,
                        ..
                    } => {
                        publishes += 1;
                        if !ref_effects.is_empty() {
                            ref_effect_publications += 1;
                        }
                        if !forge_effects.is_empty() {
                            forge_effect_publications += 1;
                        }
                    }
                    // A re-decide against an already-terminal transaction.
                    AbstractOp::Retry { .. } => retries += 1,
                    AbstractOp::InterruptedPublication { .. } => interrupted += 1,
                    AbstractOp::Crash
                    | AbstractOp::LostResponse
                    | AbstractOp::MarkDurable { .. }
                    | AbstractOp::SigkillReopen { .. }
                    | AbstractOp::PinRetentionRoot { .. }
                    | AbstractOp::GcReclaim { .. }
                    | AbstractOp::RepairRepublish { .. } => {}
                }
            }
        }
    }
    assert!(
        seals > 0,
        "no sealRequest projected: the vectors say nothing about sealing"
    );
    assert!(
        decides > 0,
        "no decide projected: the vectors say nothing about any outcome theorem"
    );
    assert!(
        publishes > 0,
        "no publish projected: the vectors say nothing about head continuity"
    );
    assert!(
        interrupted > 0,
        "no interruptedPublication projected: the vectors say nothing about anti-rollback"
    );
    assert!(
        retries > 0,
        "no retry projected: the vectors say nothing about a duplicate decision \
         against an already-terminal transaction"
    );
    assert!(
        ref_effect_publications > 0,
        "no publication carries ref effects: the atomic-visibility data path is unexercised"
    );
    assert!(
        forge_effect_publications > 0,
        "no publication carries forge effects: the atomic-visibility data path is unexercised"
    );
}

/// A won publication decides the capsules its batch staged, in that order.
///
/// The order is load-bearing rather than cosmetic: Lean's `decide` only records
/// an outcome for a target that is already sealed, and the publication is why
/// the decision is canonical at all. Emitting the decide first would describe a
/// machine where outcomes precede the head movement that makes them true.
#[test]
fn a_won_publication_publishes_before_it_decides() {
    let corpus = project_corpus(&goldens()).expect("corpus projects");
    let mut checked = 0_usize;
    for trace in &corpus {
        for step in &trace.steps {
            if step.operations.len() > 1 {
                assert!(
                    matches!(step.operations[0], AbstractOp::Publish { .. }),
                    "a multi-operation step must lead with its publication"
                );
                assert!(
                    step.operations[1..]
                        .iter()
                        .all(|op| matches!(op, AbstractOp::Decide { .. })),
                    "only decisions may follow a publication within one step"
                );
                checked += 1;
            }
        }
    }
    assert!(
        checked > 0,
        "the corpus must contain a won publication that decided something"
    );
}

/// Both labels must survive one atomic publication, even when the batch's
/// repository sequence advanced by one and its decision sequence by two.
#[test]
fn mixed_batch_exports_both_ordered_terminal_decisions() {
    use fgit_proof_bridge::AbstractOutcome::{Committed, Refused};
    use fgit_reference::machine::ModelInput;
    use fgit_reference::trace::{TraceRecorder, decode};

    let corpus = project_corpus(&goldens()).expect("replayed corpus");
    let mixed = corpus
        .iter()
        .find(|trace| trace.name == "multi_decision_batch")
        .unwrap();
    let last = mixed.steps.last().unwrap();
    assert!(matches!(
        last.operations.as_slice(),
        [
            AbstractOp::Publish { .. },
            AbstractOp::Decide {
                target: 0,
                outcome: Committed
            },
            AbstractOp::Decide {
                target: 1,
                outcome: Refused
            }
        ]
    ));
    assert_eq!(last.decision_sequence_after, 2);
    assert_eq!(last.repository_sequence_after, 1);

    // Admission orders these decisions by transaction identity. Reversing
    // the caller's capsule list must leave the published order intact.
    let bytes = std::fs::read(goldens().join("multi_decision_batch.fgtrace")).unwrap();
    let original = decode(&bytes).unwrap();
    let mut recorder = TraceRecorder::new(original.genesis);
    let mut reversed = 0;
    for step in original.steps {
        let mut input = step.input;
        if let ModelInput::Stage(batch) = &mut input {
            assert_eq!(batch.capsules.len(), 2);
            batch.capsules.reverse();
            reversed += 1;
        }
        let actual = recorder.apply(input).unwrap();
        assert_eq!(actual.roots, step.roots);
        assert_eq!(actual.head, step.head);
    }
    assert_eq!(reversed, 1);
    assert_eq!(
        &fgit_proof_bridge::project(&mixed.name, &recorder.finish()).unwrap(),
        mixed
    );
}

/// Stuttering steps keep their concrete index, so a divergence names a real step.
#[test]
fn stuttering_steps_are_kept_rather_than_dropped() {
    let corpus = project_corpus(&goldens()).expect("corpus projects");
    let mut stutters = 0_usize;
    for trace in &corpus {
        for (position, step) in trace.steps.iter().enumerate() {
            assert_eq!(
                step.concrete_index, position,
                "step indices must stay dense and aligned with the concrete trace"
            );
            if step.operations.is_empty() {
                stutters += 1;
            }
        }
    }
    // Corpus-wide, not per trace. An earlier version required EVERY history to
    // stutter and failed on one that happens not to -- which conflated "the
    // projection preserves stutters" with "every history has one". Only the
    // first is a property of this code.
    assert!(
        stutters > 0,
        "the concrete model has steps the residue does not observe; dropping them \
         would silently renumber every later step"
    );
}

#[test]
fn inventory_staleness_gate_refuses_missing_and_stale_and_is_deterministic() {
    use fgit_proof_bridge::{
        COVERAGE_CATALOG, CoverageDisposition, INVENTORY_ARTIFACT, check_inventory,
        record_memory_authority_diff_suite, render_inventory, write_inventory,
    };

    let reference = project_corpus(&goldens()).expect("corpus projects");
    let authority = record_memory_authority_diff_suite().expect("authority diff suite runs");
    let once = render_inventory(&reference, &authority);
    let twice = render_inventory(&reference, &authority);
    assert_eq!(
        first_difference(&once, &twice),
        None,
        "generated coverage inventory must be deterministic"
    );
    assert!(
        COVERAGE_CATALOG
            .iter()
            .any(|row| row.disposition == CoverageDisposition::ClosedDifferentially),
        "inventory must record at least one differentially closed production history class"
    );
    assert!(
        once.contains("HIST-03") && once.contains("closed-differentially"),
        "rendered inventory must expose the differentially closed authority history class"
    );

    let dir = scratch("inventory-gate");
    match check_inventory(&dir, &once) {
        Err(BridgeRefusal::ArtifactMissing { path }) => {
            assert_eq!(path, dir.join(INVENTORY_ARTIFACT));
        }
        other => panic!("missing inventory must be refused, got {other:?}"),
    }
    assert!(
        !dir.join(INVENTORY_ARTIFACT).exists(),
        "check_inventory must never silently write a missing inventory"
    );

    write_inventory(&dir, &once).expect("writes inventory");
    assert_eq!(check_inventory(&dir, &once), Ok(once.len()));

    std::fs::write(dir.join(INVENTORY_ARTIFACT), format!("{once}drift")).expect("mutates");
    match check_inventory(&dir, &once) {
        Err(BridgeRefusal::Stale { offset, .. }) => assert_eq!(offset, once.len()),
        other => panic!("stale inventory must be refused at exact offset, got {other:?}"),
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn authority_differential_vectors_render_cleanly_and_reject_planted_divergences() {
    use fgit_proof_bridge::{
        AuthorityDiffRefusal, PlantedDivergence, plant_divergence,
        record_memory_authority_diff_suite, render_authority_diff, verify_against_ordered_residue,
    };

    let traces = record_memory_authority_diff_suite().expect("authority differential suite");
    assert_eq!(traces.len(), 14);
    for trace in &traces {
        verify_against_ordered_residue(trace).expect("authority trace must refine OrderedResidue");
    }
    let lean = render_authority_diff(&traces);
    assert!(lean.contains("namespace FgitBridge"));
    assert!(lean.contains("def trace_authority_interrupted_publication"));
    assert!(lean.contains("def trace_authority_cas_loser_retry_disjoint"));
    assert!(lean.contains("def trace_authority_cas_loser_retry_conflict_refusal"));
    assert!(lean.contains("def trace_authority_coupled_ref_forge_policy_sha1"));
    assert!(lean.contains("def trace_authority_coupled_ref_forge_policy_sha256"));
    assert!(lean.contains("def trace_authority_flat_combiner_serial_equiv_sha1"));
    assert!(lean.contains("def trace_authority_flat_combiner_serial_equiv_sha256"));
    assert!(lean.contains("def trace_authority_wal_durable_sigkill_reopen_sha1"));
    assert!(lean.contains("def trace_authority_wal_durable_sigkill_reopen_sha256"));
    assert!(lean.contains("def trace_authority_gc_repair_retention_revalidation_sha1"));
    assert!(lean.contains("def trace_authority_gc_repair_retention_revalidation_sha256"));
    assert!(lean.contains("def trace_authority_fault_injected_interrupted_publication"));
    assert!(lean.contains("def trace_authority_lost_response_commit_before_loss_crash_retry"));
    assert!(lean.contains("def trace_authority_lost_response_loss_before_commit_crash_retry"));

    for kind in PlantedDivergence::ALL {
        let planted = plant_divergence(&traces, kind);
        let failures: Vec<_> = planted
            .iter()
            .filter_map(|trace| verify_against_ordered_residue(trace).err())
            .collect();
        assert_eq!(
            failures.len(),
            1,
            "planted divergence {kind:?} must fail exactly one trace"
        );
        assert!(matches!(
            failures[0],
            AuthorityDiffRefusal::LeanOracleMismatch { .. }
        ));
    }

    // Overflow guard: generation == u64::MAX must fail closed as LeanOracleMismatch, never panic.
    let overflow_trace = fgit_proof_bridge::ProjectedTrace {
        name: "overflow_guard".to_owned(),
        genesis_generation: 0,
        transactions: Vec::new(),
        steps: vec![fgit_proof_bridge::ProjectedStep {
            concrete_index: 0,
            operations: vec![AbstractOp::Publish {
                predecessor: 0,
                generation: u64::MAX,
                ref_effects: Vec::new(),
                forge_effects: Vec::new(),
                policy_epoch: 1,
                coupled_forge_required: false,
            }],
            generation_after: u64::MAX,
            decision_sequence_after: 0,
            repository_sequence_after: 0,
            policy_epoch_after: 1,
        }],
    };
    assert!(matches!(
        verify_against_ordered_residue(&overflow_trace),
        Err(AuthorityDiffRefusal::LeanOracleMismatch { .. })
    ));

    // Bound guard: exceeding MAX_PROJECTED_STEPS fails closed before running steps.
    let oversized_trace = fgit_proof_bridge::ProjectedTrace {
        name: "too_many_steps".to_owned(),
        genesis_generation: 1,
        transactions: Vec::new(),
        steps: (0..=fgit_proof_bridge::MAX_PROJECTED_STEPS)
            .map(|i| fgit_proof_bridge::ProjectedStep {
                concrete_index: i,
                operations: Vec::new(),
                generation_after: 1,
                decision_sequence_after: 0,
                repository_sequence_after: 0,
                policy_epoch_after: 1,
            })
            .collect(),
    };
    assert!(matches!(
        verify_against_ordered_residue(&oversized_trace),
        Err(AuthorityDiffRefusal::LeanOracleMismatch { reason, .. })
            if reason.contains("MAX_PROJECTED_STEPS")
    ));
}

#[test]
fn check_inventory_with_beads_passes_on_live_tracker_and_refuses_planted_closed_owner() {
    use fgit_proof_bridge::{
        check_inventory_with_beads, check_inventory_with_beads_and_planted_owner,
        record_memory_authority_diff_suite, render_inventory, write_inventory,
    };

    let reference = project_corpus(&goldens()).expect("corpus projects");
    let authority = record_memory_authority_diff_suite().expect("authority diff suite runs");
    let rendered = render_inventory(&reference, &authority);
    let dir = scratch("inventory-beads");
    write_inventory(&dir, &rendered).expect("writes inventory");

    let live_beads = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates/")
        .parent()
        .expect("repo root")
        .join(".beads/issues.jsonl");
    assert_eq!(
        check_inventory_with_beads(&dir, &rendered, &live_beads),
        Ok(rendered.len()),
        "live .beads/issues.jsonl must satisfy every planned-* owner bead in COVERAGE_CATALOG"
    );

    // Planted negative: mark frankengit-3wzm as closed in a private temp JSONL and
    // inject a planted planned owner citation -> MUST fail closed. Keep the live
    // modelled-component owner bead open so only the planted closed bead triggers.
    let closed_beads = dir.join("planted_closed.jsonl");
    std::fs::write(
        &closed_beads,
        concat!(
            "{\"id\":\"frankengit-proof-production-paths-xu4iw\",\"title\":\"live modelled owner\",\"status\":\"open\"}\n",
            "{\"id\":\"frankengit-3wzm\",\"title\":\"closed copy\",\"status\":\"closed\"}\n",
        ),
    )
    .expect("write planted closed beads");
    match check_inventory_with_beads_and_planted_owner(
        &dir,
        &rendered,
        &closed_beads,
        Some("frankengit-3wzm"),
    ) {
        Err(BridgeRefusal::OrphanOwnerBeads { violations, .. }) => {
            assert!(
                violations
                    .iter()
                    .any(|v| v.contains("frankengit-3wzm") && v.contains("closed")),
                "expected frankengit-3wzm closed violation, got {violations:?}"
            );
        }
        other => panic!("planted closed owner bead must fail closed, got {other:?}"),
    }

    // Planted negative: empty JSONL (missing owner) -> MUST fail closed.
    let empty_beads = dir.join("planted_empty.jsonl");
    std::fs::write(&empty_beads, "").expect("write empty beads");
    assert!(matches!(
        check_inventory_with_beads_and_planted_owner(
            &dir,
            &rendered,
            &empty_beads,
            Some("frankengit-3wzm"),
        ),
        Err(BridgeRefusal::OrphanOwnerBeads { .. })
    ));

    let _ = std::fs::remove_dir_all(&dir);
}
