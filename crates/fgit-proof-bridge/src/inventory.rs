//! Machine-generated refinement-bridge coverage inventory (`x2mv.4.67`).
//!
//! Replaces hand-written prose ("uncovered histories") with a deterministic,
//! staleness-checked Markdown inventory generated directly by
//! `fgit-proof-bridge-gen inventory` from the live reference corpus census,
//! live Rust `fgit-authority` differential suite, and the typed boundary
//! catalog below.

use core::fmt::Write as _;
use std::fs;
use std::path::Path;

use crate::gate::{BridgeRefusal, first_difference};
use crate::project::{AbstractOp, ProjectedTrace};

/// Generated inventory file name relative to `proofs/fg041/generated`.
pub const INVENTORY_ARTIFACT: &str = "COVERAGE_INVENTORY.md";

/// How one ordered-residue history class is disposed of at the proof boundary.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CoverageDisposition {
    /// Covered on the executable reference model (`fgit-reference`) and DPOR schedules.
    CoveredReferenceAndDpor,
    /// Previously uncovered production Rust class, now closed by an executable
    /// differential check replaying real Rust traces through Lean `Refinement.lean`.
    ClosedDifferentially,
    /// Uncovered class scheduled for future differential testing against the Lean model.
    PlannedDifferential,
    /// Uncovered class requiring a new Lean theorem / boundary discharge.
    PlannedDischarge,
    /// Explicitly outside the contained ordered-residue model; recorded as a
    /// permanent boundary / negative-evidence non-claim rather than stretched.
    NegativeEvidenceBoundary,
}

impl CoverageDisposition {
    /// Stable column token rendered in the generated inventory table.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::CoveredReferenceAndDpor => "covered-reference-model",
            Self::ClosedDifferentially => "closed-differentially",
            Self::PlannedDifferential => "planned-differential",
            Self::PlannedDischarge => "planned-discharge",
            Self::NegativeEvidenceBoundary => "negative-evidence-boundary",
        }
    }
}

/// One row of the refinement-bridge coverage catalog.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HistoryCoverageClass {
    /// Stable identifier (e.g. `HIST-01`).
    pub id: &'static str,
    /// Short name of the history class.
    pub name: &'static str,
    /// Disposition across the proof/differential/negative-evidence boundary.
    pub disposition: CoverageDisposition,
    /// Existing Lean theorem or exact new theorem needed.
    pub lean_theorem: &'static str,
    /// Rust production or reference path bound to this history class.
    pub rust_path: &'static str,
    /// Concrete executable gate (or planned gate) for this class.
    pub gate: &'static str,
    /// Scope limit / explicit non-claim.
    pub non_claim: &'static str,
}

/// Complete, typed catalog of covered, differentially closed, and uncovered
/// history classes at the FG-041 ordered-residue refinement boundary.
pub const COVERAGE_CATALOG: &[HistoryCoverageClass] = &[
    HistoryCoverageClass {
        id: "HIST-01",
        name: "Reference-model golden corpus (seal, decide, retry, publish, interrupted, ref+forge atomic)",
        disposition: CoverageDisposition::CoveredReferenceAndDpor,
        lean_theorem: "terminal_outcome_is_unique, accepted_publish_is_continuous, head_chain_is_continuous_and_monotone, ref_and_forge_visibility_is_atomic, interrupted_publication_is_anti_rollback",
        rust_path: "crates/fgit-reference/tests/goldens/*.fgtrace -> crates/fgit-proof-bridge/src/project.rs",
        gate: "bash proofs/fg041/check.sh (proofs/fg041/Refinement.lean)",
        non_claim: "Finite 8-trace corpus over the executable reference model, not a general proof of production Rust.",
    },
    HistoryCoverageClass {
        id: "HIST-02",
        name: "Competing two-writer DPOR CAS schedules (disjoint refs and shared-ref conflict)",
        disposition: CoverageDisposition::CoveredReferenceAndDpor,
        lean_theorem: "accepted_publish_is_continuous, interrupted_publication_is_anti_rollback, DporRace.both_sealed_writers_win_once",
        rust_path: "crates/fgit-proof-bridge/src/bin/fgit-proof-bridge-gen/race.rs + fgit-lab Dpor",
        gate: "bash proofs/fg041/check.sh --dpor (proofs/fg041/DporRace.lean)",
        non_claim: "Two contenders over fgit-reference only; does not cover N>2 contention or OS scheduling.",
    },
    HistoryCoverageClass {
        id: "HIST-03",
        name: "Live Rust AuthorityStore interrupted publication and CAS loser retry (disjoint + shared-ref refusal + fault-injected LoseRequest)",
        disposition: CoverageDisposition::ClosedDifferentially,
        lean_theorem: "interrupted_publication_is_anti_rollback, accepted_publish_is_continuous, terminal_outcome_is_unique",
        rust_path: "crates/fgit-authority/src/outcome.rs::publish_decisions + crates/fgit-authority/src/seal.rs::seal_request + crates/fgit-authority-fsqlite/src/lib.rs::FsqliteAuthorityStore",
        gate: "fgit-proof-bridge-gen authority-diff -> Lean Refinement.lean + crates/fgit-authority-fsqlite/tests/lean_differential.rs (with planted-divergence failure controls)",
        non_claim: "Bounded differential check across MemoryAuthorityStore and file-backed FsqliteAuthorityStore; does not prove universal Rust refinement or WAL durability.",
    },
    HistoryCoverageClass {
        id: "HIST-04",
        name: "Explicit crash and lostResponse RPC ambiguity recovery (ambiguous CAS after commit vs before commit)",
        disposition: CoverageDisposition::PlannedDifferential,
        lean_theorem: "crash_retry_does_not_lose_or_fabricate_decision (boundary axiom: crash_retry_history_is_observed)",
        rust_path: "crates/fgit-authority/src/contract.rs::resolve_ambiguous_cas + crates/fgit-authority/src/outcome.rs::resolve_outcome + crates/fgit-authority-fsqlite/tests/fault_conformance.rs",
        gate: "Planned: extend Refinement.lean applyStep with explicit Op.crash / Op.lostResponse projection from FaultKind::LoseResponse histories",
        non_claim: "Currently exercised by AF-01..AF-08 fault conformance in Rust, not yet projected as Op.crash/Op.lostResponse in Refinement.lean (census counts = 0).",
    },
    HistoryCoverageClass {
        id: "HIST-05",
        name: "Full OneNode / fgit-admission receive-pack + merge + policy-snapshot coupled ref/forge publication",
        disposition: CoverageDisposition::PlannedDifferential,
        lean_theorem: "ref_and_forge_visibility_is_atomic + new policy_epoch_pinned_per_attempt theorem",
        rust_path: "crates/fgit-admission/src/lib.rs + crates/fgit-node/src/treefs_workspace/native_merge.rs",
        gate: "Planned: deterministic simulation differential lane under frankengit-root-doctrine-x2mv.4.47 (fgit-lab PCT + OneNode)",
        non_claim: "Admission currently verifies ref/forge atomicity via Rust integration tests; Lean projection of live OneNode policy-gated batches is not yet wired.",
    },
    HistoryCoverageClass {
        id: "HIST-06",
        name: "Cross-session flat combiner and multi-transaction group publication under head contention",
        disposition: CoverageDisposition::PlannedDifferential,
        lean_theorem: "terminal_outcome_is_unique, accepted_publish_is_continuous + new deterministic_tie_break_preserves_serial_equivalence theorem",
        rust_path: "crates/fgit-txn/src/combiner/mod.rs + crates/fgit-txn/src/lanes/mod.rs (tracked in frankengit-root-doctrine-x2mv.4.9)",
        gate: "Planned: randomized differential equivalence vs serial single-decision oracle under x2mv.4.9",
        non_claim: "Multi-session combiner is not yet wired into production admission (single-writer gate baseline recorded in NEG-040).",
    },
    HistoryCoverageClass {
        id: "HIST-07",
        name: "WAL checkpoint durability (PublicationEpoch::Durable) and power-loss / SIGKILL crash recovery",
        disposition: CoverageDisposition::PlannedDischarge,
        lean_theorem: "New durable_epoch_survives_process_crash theorem (discharging publication_epochs_preserve_authenticated_head beyond Staged/Visible)",
        rust_path: "crates/fgit-authority-fsqlite/src/lib.rs + crates/fgit-authority-fsqlite/tests/publication_epochs.rs",
        gate: "Empirical: publication_epochs.rs witnesses Staged->Visible only; WAL durability remains outside OrderedResidue.lean",
        non_claim: "OrderedResidue.lean models Visible authority-head transitions only and makes zero claim about OS/fsync durability.",
    },
    HistoryCoverageClass {
        id: "HIST-08",
        name: "GC root revalidation and quarantine repair racing with live authority publication",
        disposition: CoverageDisposition::PlannedDischarge,
        lean_theorem: "New retention_revalidation_forbids_live_object_reclaim theorem",
        rust_path: "crates/fgit-node/src/storage_maintenance/gc.rs + crates/fgit-repair/src/lib.rs",
        gate: "Empirical: crates/fgit-node/tests/storage_maintenance.rs concurrent-push race and RaptorQ stale-authority refusal tests",
        non_claim: "Object-fabric retention and RaptorQ repair live outside the ordered-residue state machine.",
    },
    HistoryCoverageClass {
        id: "HIST-09",
        name: "Unbounded / arbitrary-length histories and multi-cell / multi-region replication",
        disposition: CoverageDisposition::NegativeEvidenceBoundary,
        lean_theorem: "Out of scope for finite kernel `decide` vector replay; requires inductive refinement proof over Rust semantics",
        rust_path: "crates/fgit-node/src/lib.rs + future distributed authority backends (FG-036b)",
        gate: "Recorded boundary limit: claims registry rows CLM-002..CLM-005 remain CLAIM-002 contained Lean model only; fgit-registry-check refuses unbacked promotion",
        non_claim: "No finite differential corpus can certify all unbounded histories or multi-region replication; no claim row may cross this boundary without matching proof evidence.",
    },
];

/// Live machine-counted operation census across one slice of projected traces.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct OperationCensus {
    /// Number of traces inspected.
    pub traces: usize,
    /// Total concrete steps across all traces (including stutters).
    pub steps: usize,
    /// Total `Op.sealRequest` operations emitted.
    pub seal_requests: usize,
    /// Total `Op.decide` operations emitted.
    pub decides: usize,
    /// Total `Op.retry` operations emitted.
    pub retries: usize,
    /// Total `Op.publish` operations emitted.
    pub publishes: usize,
    /// Total `Op.interruptedPublication` operations emitted.
    pub interrupted_publications: usize,
    /// Publications carrying non-empty ref effects.
    pub ref_effect_publications: usize,
    /// Publications carrying non-empty forge effects.
    pub forge_effect_publications: usize,
    /// `Operation.crash` steps projected (always 0 in current bridge).
    pub crashes: usize,
    /// `Operation.lostResponse` steps projected (always 0 in current bridge).
    pub lost_responses: usize,
}

impl OperationCensus {
    /// Computes an exact operation census over `traces`.
    #[must_use]
    pub fn from_traces(traces: &[ProjectedTrace]) -> Self {
        let mut census = Self {
            traces: traces.len(),
            ..Self::default()
        };
        for trace in traces {
            census.steps += trace.steps.len();
            for step in &trace.steps {
                for op in &step.operations {
                    match op {
                        AbstractOp::SealRequest { .. } => census.seal_requests += 1,
                        AbstractOp::Decide { .. } => census.decides += 1,
                        AbstractOp::Retry { .. } => census.retries += 1,
                        AbstractOp::Publish {
                            ref_effects,
                            forge_effects,
                            ..
                        } => {
                            census.publishes += 1;
                            if !ref_effects.is_empty() {
                                census.ref_effect_publications += 1;
                            }
                            if !forge_effects.is_empty() {
                                census.forge_effect_publications += 1;
                            }
                        }
                        AbstractOp::InterruptedPublication { .. } => {
                            census.interrupted_publications += 1;
                        }
                    }
                }
            }
        }
        census
    }
}

/// Renders the deterministic Markdown coverage inventory from live projected
/// reference-model traces and live Rust `fgit-authority` differential traces.
#[must_use]
pub fn render_inventory(
    reference_traces: &[ProjectedTrace],
    authority_traces: &[ProjectedTrace],
) -> String {
    let ref_census = OperationCensus::from_traces(reference_traces);
    let auth_census = OperationCensus::from_traces(authority_traces);

    let mut out = String::with_capacity(8192);
    out.push_str(
        "<!-- GENERATED FILE -- do not edit by hand.\n\
         Produced by `fgit-proof-bridge-gen inventory` from the checked-in\n\
         `.fgtrace` reference goldens, the live Rust `fgit-authority` differential\n\
         suite, and `crates/fgit-proof-bridge/src/inventory.rs`.\n\
         Check freshness with `fgit-proof-bridge-gen check-inventory`. -->\n\n\
         # FG-041 Refinement-Bridge Coverage Inventory\n\n\
         This inventory is generated by `fgit-proof-bridge` rather than maintained\n\
         as hand-written prose (`frankengit-root-doctrine-x2mv.4.67`). It records\n\
         every ordered-residue history class covered by the Lean refinement bridge,\n\
         every class closed differentially against production Rust authority code,\n\
         and every uncovered class with the Lean theorem needed, the Rust path\n\
         bound, and its explicit disposition.\n\n\
         ## Machine-counted operation census\n\n\
         | Suite | Traces | Steps | `sealRequest` | `decide` | `retry` | `publish` | `interruptedPublication` | Ref-effect pubs | Forge-effect pubs | `crash` | `lostResponse` |\n\
         |---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|\n",
    );
    let _ = writeln!(
        out,
        "| Reference goldens (`crates/fgit-reference/tests/goldens`) | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} |",
        ref_census.traces,
        ref_census.steps,
        ref_census.seal_requests,
        ref_census.decides,
        ref_census.retries,
        ref_census.publishes,
        ref_census.interrupted_publications,
        ref_census.ref_effect_publications,
        ref_census.forge_effect_publications,
        ref_census.crashes,
        ref_census.lost_responses,
    );
    let _ = writeln!(
        out,
        "| Live Rust `fgit-authority` differential (`authority-diff`) | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} |",
        auth_census.traces,
        auth_census.steps,
        auth_census.seal_requests,
        auth_census.decides,
        auth_census.retries,
        auth_census.publishes,
        auth_census.interrupted_publications,
        auth_census.ref_effect_publications,
        auth_census.forge_effect_publications,
        auth_census.crashes,
        auth_census.lost_responses,
    );

    out.push_str("\n### Included reference traces\n\n");
    for trace in reference_traces {
        let step_word = if trace.steps.len() == 1 {
            "step"
        } else {
            "steps"
        };
        let tx_word = if trace.transactions.len() == 1 {
            "transaction"
        } else {
            "transactions"
        };
        let _ = writeln!(
            out,
            "- `{}` ({} {step_word}, {} {tx_word})",
            trace.name,
            trace.steps.len(),
            trace.transactions.len(),
        );
    }

    out.push_str("\n### Included live Rust authority differential traces\n\n");
    for trace in authority_traces {
        let step_word = if trace.steps.len() == 1 {
            "step"
        } else {
            "steps"
        };
        let tx_word = if trace.transactions.len() == 1 {
            "transaction"
        } else {
            "transactions"
        };
        let _ = writeln!(
            out,
            "- `{}` ({} {step_word}, {} {tx_word})",
            trace.name,
            trace.steps.len(),
            trace.transactions.len(),
        );
    }

    out.push_str(
        "\n## History-class coverage and gap disposition\n\n\
         | ID | History class | Disposition | Lean theorem (existing or needed) | Rust path bound | Gate / plan | Limit / non-claim |\n\
         |---|---|---|---|---|---|---|\n",
    );
    for row in COVERAGE_CATALOG {
        let _ = writeln!(
            out,
            "| `{}` | {} | `{}` | {} | `{}` | {} | {} |",
            row.id,
            row.name,
            row.disposition.label(),
            row.lean_theorem,
            row.rust_path,
            row.gate,
            row.non_claim,
        );
    }

    let covered_count = COVERAGE_CATALOG
        .iter()
        .filter(|r| r.disposition == CoverageDisposition::CoveredReferenceAndDpor)
        .count();
    let closed_diff_count = COVERAGE_CATALOG
        .iter()
        .filter(|r| r.disposition == CoverageDisposition::ClosedDifferentially)
        .count();
    let uncovered_count = COVERAGE_CATALOG.len() - covered_count - closed_diff_count;

    let _ = write!(
        out,
        "\n## Summary and non-claims\n\n\
         - Cataloged history classes: {} total ({} covered on `fgit-reference`/DPOR, {} closed differentially against live Rust `fgit-authority`/`FsqliteAuthorityStore`, {} remaining uncovered or boundary-limited).\n\
         - **Not a proof of the Rust implementation.** Both the golden corpus and the live Rust `authority-diff` check are bounded, finite differential checks against `proofs/fg041/OrderedResidue.lean` and `proofs/fg041/Refinement.lean`.\n\
         - **Claims-registry boundary preserved.** Rows `CLM-002..CLM-005` in `registries/claims.tsv` remain `CLAIM-002` (contained Lean model under the three named boundary assumptions in `proofs/fg041/ASSUMPTIONS.md`). `fgit-registry-check claims` refuses any row attempting to claim proof strength across this boundary on weaker evidence.\n",
        COVERAGE_CATALOG.len(),
        covered_count,
        closed_diff_count,
        uncovered_count,
    );
    out
}

/// Writes `COVERAGE_INVENTORY.md` into `directory`, returning bytes written.
///
/// # Errors
///
/// Whatever the filesystem reports.
pub fn write_inventory(directory: &Path, rendered: &str) -> std::io::Result<usize> {
    fs::create_dir_all(directory)?;
    let path = directory.join(INVENTORY_ARTIFACT);
    fs::write(&path, rendered)?;
    Ok(rendered.len())
}

/// Refuses when `COVERAGE_INVENTORY.md` is missing or stale. Never writes.
///
/// # Errors
///
/// [`BridgeRefusal`] naming missing/unreadable/stale status and exact differing byte offset.
pub fn check_inventory(directory: &Path, rendered: &str) -> Result<usize, BridgeRefusal> {
    let path = directory.join(INVENTORY_ARTIFACT);
    if !path.exists() {
        return Err(BridgeRefusal::ArtifactMissing { path });
    }
    let committed = fs::read_to_string(&path).map_err(|error| BridgeRefusal::Unreadable {
        path: path.clone(),
        message: error.to_string(),
    })?;
    first_difference(&committed, rendered).map_or(Ok(committed.len()), |offset| {
        Err(BridgeRefusal::Stale { path, offset })
    })
}
