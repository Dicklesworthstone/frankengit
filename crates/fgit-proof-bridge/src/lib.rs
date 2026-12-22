#![forbid(unsafe_code)]

//! The FG-041 proof bridge: the reference model's recorded histories, projected
//! onto the Lean model as test vectors.
//!
//! # What this crate is for
//!
//! FG-041c measured, and recorded on its bead, that **no refinement evidence
//! existed**: six `.fgtrace` goldens, zero Rust files referencing the Lean
//! model, and `OrderedResidue.lean:107` calling the bridge future work. A proof
//! about a model that nothing connects to the code is a proof about a model that
//! is free to drift. This crate is the connection.
//!
//! # The direction is code to model
//!
//! Every exported vector is a history the *reference model actually produced*,
//! projected onto the ordered residue. The claim it can support is that the
//! executable model's behaviour is admitted by the Lean model — bounded
//! refinement evidence over a finite corpus, not a proof and not an exhaustive
//! exploration. The claims registry must say exactly that and nothing stronger.
//!
//! The exporter checks the recorded observations against fresh reference-model
//! replay. It reads each terminal from the replayed decision stream in order and
//! compares it with the recorded head's outcome entry. The Lean checker uses
//! the head generation and both sequence positions at each step as its observations.
//!
//! # Stated limits of the corpus
//!
//! The projection produces `sealRequest`, `decide`, `retry`, `publish` and
//! `interruptedPublication`. It never produces `crash` or `lostResponse`: the
//! reference model records cancellations rather than crashes, and mapping one
//! onto the other would assert a correspondence nothing checks. A pure §10.14
//! decide — one that concludes without changing state — also stutters:
//! emitting an abstract decide for it would fabricate exactly the
//! pre-terminal decision the uniqueness theorem forbids. Only decisions that
//! became canonical at a won compare-and-swap project onto `decide`, and a
//! re-decide against an already-terminal transaction projects onto `retry`,
//! whose Lean application preserves the recorded outcome. Published batches
//! carry real effect vectors now, dictionary-encoded from the canonical roots
//! each step recorded, so a golden that moves a ref or advances a forge
//! stream exercises `ref_and_forge_visibility_is_atomic` through the bridge.
//! Whether any claim row may cite which theorem remains the claims registry's
//! decision, not this crate's.

pub mod authority_diff;
pub mod emit;
pub mod gate;
pub mod inventory;
pub mod ldfi_export;
pub mod project;

/// Schema version emitted by `fgit-proof-bridge-gen capabilities` and checked
/// fail-closed by `proofs/fg041/check.sh` to refuse stale prebuilt bridge binaries
/// (`frankengit-3wzm`).
pub const BRIDGE_CAPABILITY_SCHEMA: u32 = 3;

/// Deterministic machine-readable capability stamp printed by
/// `fgit-proof-bridge-gen capabilities`.
pub const BRIDGE_CAPABILITIES_STAMP: &str = "fgit-proof-bridge-schema=3\nfeatures=check,generate,inventory,check-inventory,dpor,dpor-conflict,authority-diff,hist04,hist05,hist06,hist07,hist08,sha1,sha256\n";

pub use authority_diff::{
    AuthorityDiffRefusal, ObservedAuthorityTransition, PlantedDivergence, plant_divergence,
    project_observed_head_chain, record_authority_histories, record_crash_lost_response_histories,
    record_fault_injected_interrupted_publication, record_hist06_08_histories,
    record_memory_authority_diff_suite, record_wal_durable_sigkill_histories,
    verify_against_ordered_residue, verify_persisted_authority_histories,
};
pub use emit::{render, render_authority_diff};
pub use gate::{ARTIFACT, BridgeRefusal, check, first_difference, write};
pub use inventory::{
    COVERAGE_CATALOG, ClosedDifferentialBindingViolation, CoverageDisposition,
    HistoryCoverageClass, INVENTORY_ARTIFACT, MAX_BEADS_JSONL_BYTES, OperationCensus,
    OrphanBeadCitation, check_closed_differential_bindings, check_inventory,
    check_inventory_with_beads, check_inventory_with_beads_and_planted_owner,
    check_planned_owner_beads, render_inventory, write_inventory,
};
pub use ldfi_export::{
    project_ldfi_counterexample, project_ldfi_steps, render_ldfi_lean_vectors,
    render_ldfi_rust_regression_fixture,
};
pub use project::{
    AbstractOp, AbstractOutcome, MAX_EFFECTS_PER_PUBLISH, MAX_OPS_PER_STEP, MAX_PROJECTED_STEPS,
    MAX_TRACE_BYTES, ProjectedStep, ProjectedTrace, ProjectionRefusal, project,
};

use std::path::Path;

/// Replays every golden against the reference model before projecting it.
///
/// The corpus is discovered by reading the directory rather than by a hard-coded
/// list, so a golden added by the reference model's own tests cannot be silently
/// omitted from the bridge. Names are sorted, which is what makes the rendered
/// artifact a pure function of the directory's contents rather than of the
/// filesystem's iteration order.
///
/// # Errors
///
/// A refusal naming the first golden that could not be read, decoded,
/// faithfully replayed, or projected.
pub fn project_corpus(goldens: &Path) -> Result<Vec<ProjectedTrace>, CorpusRefusal> {
    let mut names = Vec::new();
    let entries = std::fs::read_dir(goldens).map_err(|error| CorpusRefusal::Unreadable {
        message: error.to_string(),
    })?;
    for entry in entries {
        let entry = entry.map_err(|error| CorpusRefusal::Unreadable {
            message: error.to_string(),
        })?;
        let path = entry.path();
        if path
            .extension()
            .is_some_and(|extension| extension == "fgtrace")
            && let Some(stem) = path.file_stem().and_then(|stem| stem.to_str())
        {
            names.push((stem.to_owned(), path));
        }
    }
    names.sort();

    let mut projected = Vec::with_capacity(names.len());
    for (name, path) in names {
        let meta = std::fs::metadata(&path).map_err(|error| CorpusRefusal::Unreadable {
            message: error.to_string(),
        })?;
        let actual_bytes = usize::try_from(meta.len()).unwrap_or(usize::MAX);
        if actual_bytes > MAX_TRACE_BYTES {
            return Err(CorpusRefusal::TraceTooLarge {
                golden: name,
                actual: actual_bytes,
                limit: MAX_TRACE_BYTES,
            });
        }
        let bytes = std::fs::read(&path).map_err(|error| CorpusRefusal::Unreadable {
            message: error.to_string(),
        })?;
        let trace =
            fgit_reference::trace::decode(&bytes).map_err(|error| CorpusRefusal::Undecodable {
                golden: name.clone(),
                message: format!("{error:?}"),
            })?;
        let replay =
            fgit_reference::trace::replay(&trace).map_err(|error| CorpusRefusal::ReplayFailed {
                golden: name.clone(),
                error,
            })?;
        if let Some(divergence) = replay.divergence {
            return Err(CorpusRefusal::Diverged {
                golden: name,
                step_index: divergence.step_index,
                kind: divergence.kind,
            });
        }
        projected.push(
            project::project_replayed(&name, &trace, replay.state.decisions()).map_err(
                |refusal| CorpusRefusal::Unprojectable {
                    golden: name.clone(),
                    refusal,
                },
            )?,
        );
    }
    Ok(projected)
}

/// Why the corpus could not be projected.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CorpusRefusal {
    /// The golden directory or one of its files could not be read.
    Unreadable {
        /// What the filesystem said.
        message: String,
    },
    /// A golden's bytes are not a decodable trace.
    Undecodable {
        /// Which golden.
        golden: String,
        /// What the codec said.
        message: String,
    },
    /// The reference model could not execute the recorded inputs.
    ReplayFailed {
        /// Which golden.
        golden: String,
        /// The refused model or codec operation.
        error: fgit_reference::trace::TraceError,
    },
    /// The model disagreed with a recorded observation.
    Diverged {
        /// Which golden.
        golden: String,
        /// The first differing step, starting at zero.
        step_index: usize,
        /// Whether the outcome, roots, or head differed.
        kind: fgit_reference::trace::DivergenceKind,
    },
    /// A golden file exceeded [`MAX_TRACE_BYTES`] before decoding.
    TraceTooLarge {
        /// Which golden.
        golden: String,
        /// Observed byte length.
        actual: usize,
        /// Configured ceiling.
        limit: usize,
    },
    /// A faithfully replayed golden could not be projected.
    Unprojectable {
        /// Which golden.
        golden: String,
        /// Why.
        refusal: ProjectionRefusal,
    },
}
