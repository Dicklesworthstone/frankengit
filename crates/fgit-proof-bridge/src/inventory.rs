//! Machine-generated refinement-bridge coverage inventory (`x2mv.4.67`,
//! `frankengit-lean-proof-bridge-hist04-hist05-l2ft`).
//!
//! Replaces hand-written prose ("uncovered histories") with a deterministic,
//! staleness-checked Markdown inventory generated directly by
//! `fgit-proof-bridge-gen inventory` from the live reference corpus census,
//! live Rust `fgit-authority` differential suite, and the typed boundary
//! catalog below.
//!
//! `check_inventory_with_beads` additionally cross-checks every `planned-*`
//! row against `.beads/issues.jsonl` and fails closed if any planned owner bead
//! is `closed`, `tombstone`, or missing.

use core::fmt::Write as _;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use crate::gate::{BridgeRefusal, first_difference};
use crate::project::{AbstractOp, ProjectedTrace};

/// Generated inventory file name relative to `proofs/fg041/generated`.
pub const INVENTORY_ARTIFACT: &str = "COVERAGE_INVENTORY.md";

/// Hard ceiling on `.beads/issues.jsonl` bytes read during orphan-bead checking.
pub const MAX_BEADS_JSONL_BYTES: usize = 64 * 1024 * 1024;

/// How one ordered-residue history class is disposed of at the proof boundary.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CoverageDisposition {
    /// Covered on the executable reference model (`fgit-reference`) and DPOR schedules.
    CoveredReferenceAndDpor,
    /// Previously uncovered production Rust class, now closed by an executable
    /// differential check replaying real Rust traces through Lean `Refinement.lean`
    /// from a test target whose crate depends on every listed production symbol's crate.
    ClosedDifferentially,
    /// The authority store (`fgit-authority`) runs for real, while the named
    /// higher-level component (combiner, GC, or repair) is modelled in the
    /// bridge helper until its owning bead runs the production component.
    AuthorityStoreRealComponentModelled,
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
            Self::AuthorityStoreRealComponentModelled => "authority-store-real-component-modelled",
            Self::PlannedDifferential => "planned-differential",
            Self::PlannedDischarge => "planned-discharge",
            Self::NegativeEvidenceBoundary => "negative-evidence-boundary",
        }
    }

    /// True when this row represents pending work (planned or with a modelled
    /// component) that MUST cite at least one live non-closed owner bead in
    /// `.beads/issues.jsonl`.
    #[must_use]
    pub const fn is_planned(self) -> bool {
        matches!(
            self,
            Self::AuthorityStoreRealComponentModelled
                | Self::PlannedDifferential
                | Self::PlannedDischarge
        )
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
    /// Active owner bead IDs for pending/modelled rows (checked mechanically
    /// against `.beads/issues.jsonl` so closed/tombstone/missing owners fail closed).
    pub planned_owner_beads: &'static [&'static str],
    /// For [`CoverageDisposition::AuthorityStoreRealComponentModelled`], names
    /// the production component that is currently modelled rather than executed.
    pub modelled_component: Option<&'static str>,
    /// Workspace-relative Rust test target executing the differential check
    /// (required for [`CoverageDisposition::ClosedDifferentially`]).
    pub test_target: &'static str,
    /// Production Rust symbols (`crates/<crate>/<path>::<symbol>`) actually
    /// executed by `test_target`. Mechanically verified against `test_target`'s
    /// owning crate manifest for every `ClosedDifferentially` row.
    pub production_symbols: &'static [&'static str],
    /// Existing Lean theorem or exact new theorem needed.
    pub lean_theorem: &'static str,
    /// Rust production or reference path bound to this history class.
    pub rust_path: &'static str,
    /// Concrete executable gate (or planned gate) for this class.
    pub gate: &'static str,
    /// Scope limit / explicit non-claim.
    pub non_claim: &'static str,
}

/// Complete, typed catalog of covered, differentially closed, modelled, and
/// boundary-limited history classes at the FG-041 ordered-residue boundary.
pub const COVERAGE_CATALOG: &[HistoryCoverageClass] = &[
    HistoryCoverageClass {
        id: "HIST-01",
        name: "Reference-model golden corpus (seal, decide, retry, publish, interrupted, ref+forge atomic)",
        disposition: CoverageDisposition::CoveredReferenceAndDpor,
        planned_owner_beads: &[],
        modelled_component: None,
        test_target: "",
        production_symbols: &[],
        lean_theorem: "terminal_outcome_is_unique, accepted_publish_is_continuous, head_chain_is_continuous_and_monotone, ref_and_forge_visibility_is_atomic, interrupted_publication_is_anti_rollback",
        rust_path: "crates/fgit-reference/tests/goldens/*.fgtrace -> crates/fgit-proof-bridge/src/project.rs",
        gate: "bash proofs/fg041/check.sh (proofs/fg041/Refinement.lean)",
        non_claim: "Finite 8-trace corpus over the executable reference model, not a general proof of production Rust.",
    },
    HistoryCoverageClass {
        id: "HIST-02",
        name: "Competing two-writer DPOR CAS schedules (disjoint refs and shared-ref conflict)",
        disposition: CoverageDisposition::CoveredReferenceAndDpor,
        planned_owner_beads: &[],
        modelled_component: None,
        test_target: "",
        production_symbols: &[],
        lean_theorem: "accepted_publish_is_continuous, interrupted_publication_is_anti_rollback, DporRace.both_sealed_writers_win_once",
        rust_path: "crates/fgit-proof-bridge/src/bin/fgit-proof-bridge-gen/race.rs + fgit-lab Dpor",
        gate: "bash proofs/fg041/check.sh --dpor (proofs/fg041/DporRace.lean)",
        non_claim: "Two contenders over fgit-reference only; does not cover N>2 contention or OS scheduling.",
    },
    HistoryCoverageClass {
        id: "HIST-03",
        name: "Live Rust AuthorityStore interrupted publication and CAS loser retry (disjoint + shared-ref refusal + fault-injected LoseRequest)",
        disposition: CoverageDisposition::ClosedDifferentially,
        planned_owner_beads: &[],
        modelled_component: None,
        test_target: "crates/fgit-authority-fsqlite/tests/lean_differential.rs",
        production_symbols: &[
            "crates/fgit-authority/src/outcome.rs::publish_decisions",
            "crates/fgit-authority/src/seal.rs::seal_request",
            "crates/fgit-authority-fsqlite/src/engine.rs::FsqliteAuthorityStore",
        ],
        lean_theorem: "interrupted_publication_is_anti_rollback, accepted_publish_is_continuous, terminal_outcome_is_unique",
        rust_path: "crates/fgit-authority/src/outcome.rs::publish_decisions + crates/fgit-authority/src/seal.rs::seal_request + crates/fgit-authority-fsqlite/src/engine.rs::FsqliteAuthorityStore",
        gate: "fgit-proof-bridge-gen authority-diff -> Lean Refinement.lean + crates/fgit-authority-fsqlite/tests/lean_differential.rs (with planted-divergence failure controls)",
        non_claim: "Bounded differential check across MemoryAuthorityStore and file-backed FsqliteAuthorityStore; does not prove universal Rust refinement or WAL durability.",
    },
    HistoryCoverageClass {
        id: "HIST-04",
        name: "Explicit crash and lostResponse RPC ambiguity recovery (ambiguous CAS commit-before-loss vs loss-before-commit + reopen)",
        disposition: CoverageDisposition::ClosedDifferentially,
        planned_owner_beads: &[],
        modelled_component: None,
        test_target: "crates/fgit-authority-fsqlite/tests/lean_differential.rs",
        production_symbols: &[
            "crates/fgit-authority/src/contract.rs::resolve_ambiguous_cas",
            "crates/fgit-authority/src/outcome.rs::resolve_outcome",
            "crates/fgit-authority-fsqlite/src/engine.rs::FsqliteAuthorityStore",
        ],
        lean_theorem: "crash_retry_does_not_lose_or_fabricate_decision, terminal_outcome_is_unique, interrupted_publication_is_anti_rollback (boundary axiom: crash_retry_history_is_observed)",
        rust_path: "crates/fgit-authority/src/contract.rs::resolve_ambiguous_cas + crates/fgit-authority/src/outcome.rs::resolve_outcome + crates/fgit-authority-fsqlite/src/engine.rs::FsqliteAuthorityStore",
        gate: "fgit-proof-bridge-gen authority-diff (Op.crash + Op.lostResponse) -> Lean Refinement.lean + crates/fgit-authority-fsqlite/tests/lean_differential.rs (with planted lost-response-fabricates-duplicate-decision control)",
        non_claim: "Bounded differential check over scripted store-boundary LoseResponse/LoseRequest and close+reopen histories; does not prove OS crash or WAL fsync durability.",
    },
    HistoryCoverageClass {
        id: "HIST-05",
        name: "Coupled ref+forge publication with pinned monotone policy_epoch across SHA-1 and SHA-256 authority batches",
        disposition: CoverageDisposition::ClosedDifferentially,
        planned_owner_beads: &[],
        modelled_component: None,
        test_target: "crates/fgit-authority-fsqlite/tests/lean_differential.rs",
        production_symbols: &[
            "crates/fgit-authority/src/outcome.rs::publish_decisions",
            "crates/fgit-authority-fsqlite/src/engine.rs::FsqliteAuthorityStore",
        ],
        lean_theorem: "ref_and_forge_visibility_is_atomic, accepted_publish_is_continuous, policy_epoch_pinned_per_attempt, head_policy_epoch_is_monotone",
        rust_path: "crates/fgit-proof-bridge/src/authority_diff.rs::project_observed_head_chain + crates/fgit-authority/src/outcome.rs::publish_decisions + crates/fgit-authority-fsqlite/src/engine.rs::FsqliteAuthorityStore",
        gate: "fgit-proof-bridge-gen authority-diff (SHA-1 & SHA-256 coupled ref+forge+policy_epoch) -> Lean Refinement.lean + crates/fgit-authority-fsqlite/tests/lean_differential.rs (with planted split-ref-without-forge-event control)",
        non_claim: "Bounded differential check over finite coupled SHA-1/SHA-256 batches and pinned policy_epoch transitions; does not prove general implementation refinement across all admission paths.",
    },
    HistoryCoverageClass {
        id: "HIST-06",
        name: "Cross-session flat combiner and multi-transaction group publication in canonical tie-break order (SHA-1 & SHA-256)",
        disposition: CoverageDisposition::AuthorityStoreRealComponentModelled,
        planned_owner_beads: &["frankengit-proof-production-paths-xu4iw"],
        modelled_component: Some("FlatCombiner (crates/fgit-txn/src/combiner/mod.rs)"),
        test_target: "crates/fgit-proof-bridge/tests/hist06_08_projection.rs",
        production_symbols: &["crates/fgit-authority/src/outcome.rs::publish_decisions"],
        lean_theorem: "deterministic_tie_break_preserves_serial_equivalence, terminal_outcome_is_unique, accepted_publish_is_continuous",
        rust_path: "real: crates/fgit-authority/src/outcome.rs::publish_decisions; modelled: FlatCombiner (crates/fgit-txn/src/combiner/mod.rs via crates/fgit-proof-bridge/src/authority_diff.rs::record_flat_combiner_serial_equiv_history)",
        gate: "Authority store real, FlatCombiner modelled in bridge helper -> Lean Refinement.lean + crates/fgit-proof-bridge/tests/hist06_08_projection.rs; production combiner execution pending frankengit-proof-production-paths-xu4iw",
        non_claim: "Authority publication/head reads run against a real AuthorityStore, but FlatCombiner batching/tie-break decisions are modelled in fgit-proof-bridge and crates/fgit-txn does not run here (tracked by frankengit-proof-production-paths-xu4iw).",
    },
    HistoryCoverageClass {
        id: "HIST-07",
        name: "WAL checkpoint durability (PublicationEpoch::Staged->Visible->Durable) and SIGKILL crash recovery (SHA-1 & SHA-256)",
        disposition: CoverageDisposition::ClosedDifferentially,
        planned_owner_beads: &[],
        modelled_component: None,
        test_target: "crates/fgit-authority-fsqlite/tests/lean_differential.rs",
        production_symbols: &[
            "crates/fgit-authority/src/outcome.rs::publish_decisions",
            "crates/fgit-authority-fsqlite/src/engine.rs::FsqliteAuthorityStore",
        ],
        lean_theorem: "durable_epoch_survives_process_crash, durable_generation_is_monotone, head_chain_is_continuous_and_monotone",
        rust_path: "crates/fgit-proof-bridge/src/authority_diff.rs::record_wal_durable_sigkill_reopen_history + crates/fgit-authority/src/outcome.rs::publish_decisions + crates/fgit-authority-fsqlite/src/engine.rs::FsqliteAuthorityStore",
        gate: "fgit-proof-bridge-gen authority-diff (Op.markDurable + Op.sigkillReopen) -> Lean Refinement.lean + real child-process SIGKILL + cold reopen in crates/fgit-authority-fsqlite/tests/lean_differential.rs (with planted sigkill-rolls-back-durable-root control)",
        non_claim: "Bounded differential check over finite Staged->Visible->Durable + child-SIGKILL traces; does not prove hardware power-loss or filesystem barrier durability.",
    },
    HistoryCoverageClass {
        id: "HIST-08",
        name: "GC retention-root revalidation and quarantine repair racing with live authority publication (SHA-1 & SHA-256)",
        disposition: CoverageDisposition::AuthorityStoreRealComponentModelled,
        planned_owner_beads: &["frankengit-proof-production-paths-xu4iw"],
        modelled_component: Some(
            "GcWorker and quarantine repair (crates/fgit-node/src/storage_maintenance/gc.rs, crates/fgit-repair/src/lib.rs)",
        ),
        test_target: "crates/fgit-proof-bridge/tests/hist06_08_projection.rs",
        production_symbols: &["crates/fgit-authority/src/outcome.rs::publish_decisions"],
        lean_theorem: "retention_revalidation_forbids_live_object_reclaim, gc_stale_generation_cannot_reclaim, accepted_publish_is_continuous",
        rust_path: "real: crates/fgit-authority/src/outcome.rs::publish_decisions; modelled: GcWorker & quarantine repair (crates/fgit-node/src/storage_maintenance/gc.rs, crates/fgit-repair/src/lib.rs via crates/fgit-proof-bridge/src/authority_diff.rs::record_gc_repair_retention_revalidation_history)",
        gate: "Authority store real, GC and repair decisions modelled with fixed object IDs in bridge helper -> Lean Refinement.lean + crates/fgit-proof-bridge/tests/hist06_08_projection.rs; production GC/repair execution pending frankengit-proof-production-paths-xu4iw",
        non_claim: "Authority publication/head reads run against a real AuthorityStore, but GC sweep and quarantine repair steps are appended by fgit-proof-bridge with fixed object IDs and neither fgit-node GC nor fgit-repair runs here (tracked by frankengit-proof-production-paths-xu4iw).",
    },
    HistoryCoverageClass {
        id: "HIST-09",
        name: "Unbounded / arbitrary-length histories and multi-cell / multi-region replication",
        disposition: CoverageDisposition::NegativeEvidenceBoundary,
        planned_owner_beads: &[],
        modelled_component: None,
        test_target: "",
        production_symbols: &[],
        lean_theorem: "Out of scope for finite kernel `decide` vector replay; requires inductive refinement proof over Rust semantics",
        rust_path: "crates/fgit-node/src/lib.rs + future distributed authority backends (FG-036b)",
        gate: "Recorded boundary limit: claims registry rows CLM-002..CLM-005 remain CLAIM-002 contained Lean model only; fgit-registry-check refuses unbacked promotion",
        non_claim: "No finite differential corpus can certify all unbounded histories or multi-region replication; no claim row may cross this boundary without matching proof evidence.",
    },
];

/// One mechanical production-dependency binding violation detected on a
/// `closed-differentially` catalog row.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ClosedDifferentialBindingViolation {
    /// History class ID (e.g. `HIST-06`).
    pub history_id: String,
    /// Declared test target path.
    pub test_target: String,
    /// Owning crate of `test_target`, if resolved.
    pub target_crate: String,
    /// Cited production crate or symbol that failed binding verification.
    pub production_ref: String,
    /// Human-readable reason for refusal.
    pub reason: String,
}

impl core::fmt::Display for ClosedDifferentialBindingViolation {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "{}: test target `{}` (crate `{}`) cannot claim closed-differentially for `{}`: {}",
            self.history_id, self.test_target, self.target_crate, self.production_ref, self.reason
        )
    }
}

/// One mechanical orphan-bead violation detected on a `planned-*` catalog row.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OrphanBeadCitation {
    /// History class ID (e.g. `HIST-05`).
    pub history_id: String,
    /// Offending bead ID, or `<missing>` if a `planned-*` row declared none.
    pub bead_id: String,
    /// Exact observed status (`closed`, `tombstone`, `missing`, or `undeclared`).
    pub observed_status: String,
}

impl core::fmt::Display for OrphanBeadCitation {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "{}: planned owner bead `{}` is {}",
            self.history_id, self.bead_id, self.observed_status
        )
    }
}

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
    /// `Operation.crash` steps projected.
    pub crashes: usize,
    /// `Operation.lostResponse` steps projected.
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
                        AbstractOp::Crash => census.crashes += 1,
                        AbstractOp::LostResponse => census.lost_responses += 1,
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
                        AbstractOp::SigkillReopen { .. } => {
                            census.crashes += 1;
                        }
                        AbstractOp::MarkDurable { .. }
                        | AbstractOp::PinRetentionRoot { .. }
                        | AbstractOp::GcReclaim { .. }
                        | AbstractOp::RepairRepublish { .. } => {}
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
         as hand-written prose (`frankengit-root-doctrine-x2mv.4.67`,\n\
         `frankengit-lean-proof-bridge-hist04-hist05-l2ft`). It records\n\
         every ordered-residue history class covered by the Lean refinement bridge,\n\
         every class closed differentially against production Rust authority code,\n\
         and every uncovered class with the Lean theorem needed, the Rust path\n\
         bound, its active owner bead, and its explicit disposition.\n\n\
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
        let disposition_cell = match (row.disposition, row.modelled_component) {
            (CoverageDisposition::AuthorityStoreRealComponentModelled, Some(component)) => {
                let owners = row.planned_owner_beads.join(", ");
                format!(
                    "`{}` (modelled: {}; owner: `{}`)",
                    row.disposition.label(),
                    component,
                    owners
                )
            }
            _ => format!("`{}`", row.disposition.label()),
        };
        let _ = writeln!(
            out,
            "| `{}` | {} | {} | {} | `{}` | {} | {} |",
            row.id,
            row.name,
            disposition_cell,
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
    let modelled_count = COVERAGE_CATALOG
        .iter()
        .filter(|r| r.disposition == CoverageDisposition::AuthorityStoreRealComponentModelled)
        .count();
    let uncovered_count =
        COVERAGE_CATALOG.len() - covered_count - closed_diff_count - modelled_count;

    let _ = write!(
        out,
        "\n## Summary and non-claims\n\n\
         - Cataloged history classes: {} total ({} covered on `fgit-reference`/DPOR, {} closed differentially against live Rust `fgit-authority`/`FsqliteAuthorityStore` via `crates/fgit-authority-fsqlite/tests/lean_differential.rs`, {} authority-store-real with named component modelled pending `frankengit-proof-production-paths-xu4iw`, {} boundary-limited).\n\
         - **Not a proof of the Rust implementation.** Both the golden corpus and the live Rust `authority-diff` check are bounded, finite differential checks against `proofs/fg041/OrderedResidue.lean` and `proofs/fg041/Refinement.lean`.\n\
         - **Modelled components are disclosed explicitly.** `HIST-06` (`FlatCombiner`) and `HIST-08` (`GcWorker` and quarantine repair) exercise a real `AuthorityStore` for publication and head reads while modelling the named component in `fgit-proof-bridge`; `check-inventory` mechanically refuses any `closed-differentially` row whose test target crate does not depend on every cited production symbol's crate.\n\
         - **Claims-registry boundary preserved.** Rows `CLM-002..CLM-005` and `CLM-008` in `registries/claims.tsv` remain `CLAIM-002` (contained Lean model under the three named boundary assumptions in `proofs/fg041/ASSUMPTIONS.md`). `fgit-registry-check claims` refuses any row attempting to claim proof strength across this boundary on weaker evidence.\n",
        COVERAGE_CATALOG.len(),
        covered_count,
        closed_diff_count,
        modelled_count,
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

/// Checks both `COVERAGE_INVENTORY.md` freshness AND that every `planned-*`
/// row in [`COVERAGE_CATALOG`] cites only live, non-closed, non-tombstone
/// beads present in `beads_jsonl_path`.
///
/// # Errors
///
/// Returns [`BridgeRefusal`] if the inventory is missing/stale, if
/// `beads_jsonl_path` cannot be read or exceeds [`MAX_BEADS_JSONL_BYTES`], or
/// if any `planned-*` row cites an orphaned bead.
pub fn check_inventory_with_beads(
    directory: &Path,
    rendered: &str,
    beads_jsonl_path: &Path,
) -> Result<usize, BridgeRefusal> {
    check_inventory_with_beads_and_planted_owner(directory, rendered, beads_jsonl_path, None)
}

/// Variant of [`check_inventory_with_beads`] that optionally injects one
/// synthetic `planned-differential` row citing `planted_owner` so proof-lane
/// negative tests can mechanically exercise [`BridgeRefusal::OrphanOwnerBeads`]
/// even when every finite catalog class (`HIST-01..08`) has been discharged.
pub fn check_inventory_with_beads_and_planted_owner(
    directory: &Path,
    rendered: &str,
    beads_jsonl_path: &Path,
    planted_owner: Option<&str>,
) -> Result<usize, BridgeRefusal> {
    let bytes = check_inventory(directory, rendered)?;
    let mut violations = check_planned_owner_beads(COVERAGE_CATALOG, beads_jsonl_path)?;
    if let Some(owner_id) = planted_owner {
        let statuses = load_beads_statuses(beads_jsonl_path)?;
        match statuses.get(owner_id).map(String::as_str) {
            None => violations.push(OrphanBeadCitation {
                history_id: "HIST-PLANTED-ORPHAN".to_owned(),
                bead_id: owner_id.to_owned(),
                observed_status: "missing".to_owned(),
            }),
            Some("closed") => violations.push(OrphanBeadCitation {
                history_id: "HIST-PLANTED-ORPHAN".to_owned(),
                bead_id: owner_id.to_owned(),
                observed_status: "closed".to_owned(),
            }),
            Some("tombstone") => violations.push(OrphanBeadCitation {
                history_id: "HIST-PLANTED-ORPHAN".to_owned(),
                bead_id: owner_id.to_owned(),
                observed_status: "tombstone".to_owned(),
            }),
            Some(_) => {}
        }
    }
    if !violations.is_empty() {
        return Err(BridgeRefusal::OrphanOwnerBeads {
            beads_path: beads_jsonl_path.to_path_buf(),
            violations: violations.into_iter().map(|v| v.to_string()).collect(),
        });
    }
    if let Some(workspace_root) = infer_workspace_root(directory, beads_jsonl_path) {
        let binding_violations =
            check_closed_differential_bindings(COVERAGE_CATALOG, &workspace_root)?;
        if !binding_violations.is_empty() {
            return Err(BridgeRefusal::UnlinkedDifferentialBindings {
                workspace_root,
                violations: binding_violations
                    .into_iter()
                    .map(|v| v.to_string())
                    .collect(),
            });
        }
    }
    Ok(bytes)
}

fn infer_workspace_root(directory: &Path, beads_jsonl_path: &Path) -> Option<std::path::PathBuf> {
    for start in [directory, beads_jsonl_path] {
        let abs = if start.is_absolute() {
            start.to_path_buf()
        } else {
            std::env::current_dir().ok()?.join(start)
        };
        for ancestor in abs.ancestors() {
            if ancestor.join("Cargo.toml").is_file() && ancestor.join("crates").is_dir() {
                return Some(ancestor.to_path_buf());
            }
        }
    }
    None
}

/// Mechanically checks every [`CoverageDisposition::ClosedDifferentially`] row
/// in `catalog` against `workspace_root`:
///
/// 1. The row must name a concrete workspace-relative `test_target` under
///    `crates/<target-crate>/...` that exists on disk.
/// 2. The row must list at least one production symbol formatted as
///    `crates/<prod-crate>/<rel-path>::<symbol>`.
/// 3. Each cited production file must exist and contain `<symbol>`.
/// 4. `<target-crate>`'s `Cargo.toml` must either equal `<prod-crate>` or
///    declare `<prod-crate>` in `[dependencies]` or `[dev-dependencies]`.
///
/// Checking `<target-crate>`'s manifest (rather than only `fgit-proof-bridge`)
/// accepts honest rows such as `HIST-03`, `HIST-04`, `HIST-05`, and `HIST-07`
/// whose real test target lives in `crates/fgit-authority-fsqlite/tests/lean_differential.rs`,
/// while failing closed whenever a row claims `closed-differentially` for a
/// crate that the test target cannot link.
///
/// # Errors
///
/// Returns [`BridgeRefusal::Unreadable`] only on unexpected I/O failure reading
/// a present file; missing targets, symbols, or manifest dependencies are
/// returned as [`ClosedDifferentialBindingViolation`] items.
pub fn check_closed_differential_bindings(
    catalog: &[HistoryCoverageClass],
    workspace_root: &Path,
) -> Result<Vec<ClosedDifferentialBindingViolation>, BridgeRefusal> {
    let mut violations = Vec::new();
    for row in catalog {
        if row.disposition != CoverageDisposition::ClosedDifferentially {
            continue;
        }
        if row.test_target.is_empty() {
            violations.push(ClosedDifferentialBindingViolation {
                history_id: row.id.to_owned(),
                test_target: "<missing>".to_owned(),
                target_crate: "<unknown>".to_owned(),
                production_ref: "<test_target>".to_owned(),
                reason: "closed-differentially row must declare a non-empty test_target".to_owned(),
            });
            continue;
        }
        let Some(target_crate) = crate_dir_from_rel_path(row.test_target) else {
            violations.push(ClosedDifferentialBindingViolation {
                history_id: row.id.to_owned(),
                test_target: row.test_target.to_owned(),
                target_crate: "<invalid>".to_owned(),
                production_ref: "<test_target>".to_owned(),
                reason: "test_target must be a workspace-relative path under crates/<crate>/"
                    .to_owned(),
            });
            continue;
        };
        let test_path = workspace_root.join(row.test_target);
        if !test_path.is_file() {
            violations.push(ClosedDifferentialBindingViolation {
                history_id: row.id.to_owned(),
                test_target: row.test_target.to_owned(),
                target_crate: target_crate.to_owned(),
                production_ref: row.test_target.to_owned(),
                reason: "test_target file does not exist".to_owned(),
            });
            continue;
        }
        let manifest_path = workspace_root
            .join("crates")
            .join(target_crate)
            .join("Cargo.toml");
        if !manifest_path.is_file() {
            violations.push(ClosedDifferentialBindingViolation {
                history_id: row.id.to_owned(),
                test_target: row.test_target.to_owned(),
                target_crate: target_crate.to_owned(),
                production_ref: manifest_path.display().to_string(),
                reason: "owning crate Cargo.toml does not exist".to_owned(),
            });
            continue;
        }
        let manifest_text =
            fs::read_to_string(&manifest_path).map_err(|error| BridgeRefusal::Unreadable {
                path: manifest_path.clone(),
                message: error.to_string(),
            })?;
        let (declared_pkg, declared_deps) = parse_manifest_package_and_deps(&manifest_text);
        let owner_crate_norm =
            normalize_crate_name(declared_pkg.as_deref().unwrap_or(target_crate));

        if row.production_symbols.is_empty() {
            violations.push(ClosedDifferentialBindingViolation {
                history_id: row.id.to_owned(),
                test_target: row.test_target.to_owned(),
                target_crate: owner_crate_norm,
                production_ref: "<none>".to_owned(),
                reason: "closed-differentially row must list at least one production symbol"
                    .to_owned(),
            });
            continue;
        }

        for &entry in row.production_symbols {
            let Some((rel_path, symbol)) = entry.split_once("::") else {
                violations.push(ClosedDifferentialBindingViolation {
                    history_id: row.id.to_owned(),
                    test_target: row.test_target.to_owned(),
                    target_crate: owner_crate_norm.clone(),
                    production_ref: entry.to_owned(),
                    reason: "production symbol must use `<crates/crate/path>::<symbol>` syntax"
                        .to_owned(),
                });
                continue;
            };
            if symbol.is_empty() {
                violations.push(ClosedDifferentialBindingViolation {
                    history_id: row.id.to_owned(),
                    test_target: row.test_target.to_owned(),
                    target_crate: owner_crate_norm.clone(),
                    production_ref: entry.to_owned(),
                    reason: "production symbol name after `::` is empty".to_owned(),
                });
                continue;
            }
            let Some(prod_crate_dir) = crate_dir_from_rel_path(rel_path) else {
                violations.push(ClosedDifferentialBindingViolation {
                    history_id: row.id.to_owned(),
                    test_target: row.test_target.to_owned(),
                    target_crate: owner_crate_norm.clone(),
                    production_ref: entry.to_owned(),
                    reason: "production path must be under crates/<crate>/".to_owned(),
                });
                continue;
            };
            let prod_file = workspace_root.join(rel_path);
            if !prod_file.is_file() {
                violations.push(ClosedDifferentialBindingViolation {
                    history_id: row.id.to_owned(),
                    test_target: row.test_target.to_owned(),
                    target_crate: owner_crate_norm.clone(),
                    production_ref: entry.to_owned(),
                    reason: "cited production source file does not exist".to_owned(),
                });
                continue;
            }
            let source_text =
                fs::read_to_string(&prod_file).map_err(|error| BridgeRefusal::Unreadable {
                    path: prod_file.clone(),
                    message: error.to_string(),
                })?;
            if !source_text.contains(symbol) {
                violations.push(ClosedDifferentialBindingViolation {
                    history_id: row.id.to_owned(),
                    test_target: row.test_target.to_owned(),
                    target_crate: owner_crate_norm.clone(),
                    production_ref: entry.to_owned(),
                    reason: format!("symbol `{symbol}` not found in `{rel_path}`"),
                });
                continue;
            }
            let prod_manifest_path = workspace_root
                .join("crates")
                .join(prod_crate_dir)
                .join("Cargo.toml");
            let prod_pkg = fs::read_to_string(&prod_manifest_path)
                .ok()
                .and_then(|txt| parse_manifest_package_and_deps(&txt).0);
            let prod_crate_norm =
                normalize_crate_name(prod_pkg.as_deref().unwrap_or(prod_crate_dir));
            if prod_crate_norm != owner_crate_norm && !declared_deps.contains(&prod_crate_norm) {
                violations.push(ClosedDifferentialBindingViolation {
                    history_id: row.id.to_owned(),
                    test_target: row.test_target.to_owned(),
                    target_crate: owner_crate_norm.clone(),
                    production_ref: entry.to_owned(),
                    reason: format!(
                        "crate `{owner_crate_norm}` (manifest `crates/{target_crate}/Cargo.toml`) does not depend on `{prod_crate_norm}`"
                    ),
                });
            }
        }
    }
    Ok(violations)
}

fn crate_dir_from_rel_path(rel_path: &str) -> Option<&str> {
    let rest = rel_path.strip_prefix("crates/")?;
    let (crate_dir, tail) = rest.split_once('/')?;
    if crate_dir.is_empty()
        || tail.is_empty()
        || rel_path.split('/').any(|seg| seg == ".." || seg.is_empty())
    {
        return None;
    }
    Some(crate_dir)
}

fn normalize_crate_name(name: &str) -> String {
    name.trim().replace('_', "-")
}

fn parse_manifest_package_and_deps(text: &str) -> (Option<String>, BTreeSet<String>) {
    #[derive(Clone, Copy, Eq, PartialEq)]
    enum Section {
        Other,
        Package,
        Deps,
        DepSubtable,
    }
    let mut section = Section::Other;
    let mut package_name = None;
    let mut deps = BTreeSet::new();
    let mut pending_subtable_dep: Option<String> = None;

    for raw_line in text.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            if let Some(prev) = pending_subtable_dep.take() {
                deps.insert(prev);
            }
            let header = line[1..line.len() - 1].trim();
            if header == "package" {
                section = Section::Package;
            } else if header == "dependencies"
                || header == "dev-dependencies"
                || (header.starts_with("target.")
                    && (header.ends_with(".dependencies") || header.ends_with(".dev-dependencies")))
            {
                section = Section::Deps;
            } else if let Some(dep_name) = header
                .strip_prefix("dependencies.")
                .or_else(|| header.strip_prefix("dev-dependencies."))
            {
                section = Section::DepSubtable;
                pending_subtable_dep = Some(normalize_crate_name(dep_name.trim_matches('"')));
            } else {
                section = Section::Other;
            }
            continue;
        }
        let Some((lhs, rhs)) = line.split_once('=') else {
            continue;
        };
        let key = lhs.trim();
        let val = rhs.trim();
        match section {
            Section::Package if key == "name" => {
                if let Some(quoted) = strip_toml_string(val) {
                    package_name = Some(normalize_crate_name(quoted));
                }
            }
            Section::DepSubtable if key == "package" => {
                if let Some(quoted) = strip_toml_string(val) {
                    pending_subtable_dep = Some(normalize_crate_name(quoted));
                }
            }
            Section::Deps => {
                let dep_key = key
                    .split('.')
                    .next()
                    .unwrap_or(key)
                    .trim()
                    .trim_matches('"');
                let resolved = extract_inline_package_rename(val)
                    .map(normalize_crate_name)
                    .unwrap_or_else(|| normalize_crate_name(dep_key));
                if !resolved.is_empty() {
                    deps.insert(resolved);
                }
            }
            _ => {}
        }
    }
    if let Some(prev) = pending_subtable_dep.take() {
        deps.insert(prev);
    }
    (package_name, deps)
}

fn strip_toml_string(val: &str) -> Option<&str> {
    let trimmed = val.trim();
    trimmed
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .or_else(|| {
            trimmed
                .strip_prefix('\'')
                .and_then(|s| s.strip_suffix('\''))
        })
}

fn extract_inline_package_rename(val: &str) -> Option<&str> {
    let inner = val.trim().strip_prefix('{')?.strip_suffix('}')?;
    for part in inner.split(',') {
        let (k, v) = part.split_once('=')?;
        if k.trim() == "package" {
            return strip_toml_string(v);
        }
    }
    None
}

/// Cross-checks every `planned-*` row in `catalog` against `beads_jsonl_path`.
///
/// Fails closed if a `planned-*` row declares no `planned_owner_beads`, or if
/// any declared owner bead OR any `frankengit-*` bead ID cited in its `gate`
/// or `rust_path` text is missing, `closed`, or `tombstone` in
/// `beads_jsonl_path`.
///
/// # Errors
///
/// Returns [`BridgeRefusal::Unreadable`] if `beads_jsonl_path` is unreadable
/// or exceeds [`MAX_BEADS_JSONL_BYTES`].
pub fn check_planned_owner_beads(
    catalog: &[HistoryCoverageClass],
    beads_jsonl_path: &Path,
) -> Result<Vec<OrphanBeadCitation>, BridgeRefusal> {
    let statuses = load_beads_statuses(beads_jsonl_path)?;
    let mut violations = Vec::new();
    for row in catalog {
        if !row.disposition.is_planned() {
            continue;
        }
        let mut cited: BTreeSet<String> = row
            .planned_owner_beads
            .iter()
            .map(|id| (*id).to_owned())
            .collect();
        for text in [row.gate, row.rust_path] {
            for id in extract_frankengit_bead_ids(text) {
                cited.insert(id);
            }
        }
        if row.planned_owner_beads.is_empty() {
            violations.push(OrphanBeadCitation {
                history_id: row.id.to_owned(),
                bead_id: "<none>".to_owned(),
                observed_status: "undeclared".to_owned(),
            });
        }
        for bead_id in cited {
            match statuses.get(&bead_id).map(String::as_str) {
                None => violations.push(OrphanBeadCitation {
                    history_id: row.id.to_owned(),
                    bead_id,
                    observed_status: "missing".to_owned(),
                }),
                Some("closed") => violations.push(OrphanBeadCitation {
                    history_id: row.id.to_owned(),
                    bead_id,
                    observed_status: "closed".to_owned(),
                }),
                Some("tombstone") => violations.push(OrphanBeadCitation {
                    history_id: row.id.to_owned(),
                    bead_id,
                    observed_status: "tombstone".to_owned(),
                }),
                Some(_) => {}
            }
        }
    }
    Ok(violations)
}

fn load_beads_statuses(path: &Path) -> Result<BTreeMap<String, String>, BridgeRefusal> {
    let meta = fs::metadata(path).map_err(|error| BridgeRefusal::Unreadable {
        path: path.to_path_buf(),
        message: error.to_string(),
    })?;
    let actual = usize::try_from(meta.len()).unwrap_or(usize::MAX);
    if actual > MAX_BEADS_JSONL_BYTES {
        return Err(BridgeRefusal::Unreadable {
            path: path.to_path_buf(),
            message: format!(
                "beads jsonl size {actual} exceeds MAX_BEADS_JSONL_BYTES ({MAX_BEADS_JSONL_BYTES})"
            ),
        });
    }
    let text = fs::read_to_string(path).map_err(|error| BridgeRefusal::Unreadable {
        path: path.to_path_buf(),
        message: error.to_string(),
    })?;
    let mut statuses = BTreeMap::new();
    for (idx, line) in text.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((id, status)) = extract_top_level_id_and_status(trimmed) else {
            return Err(BridgeRefusal::Unreadable {
                path: path.to_path_buf(),
                message: format!(
                    "malformed beads jsonl record at line {}: missing top-level id/status",
                    idx + 1
                ),
            });
        };
        statuses.insert(id, status);
    }
    Ok(statuses)
}

fn extract_frankengit_bead_ids(text: &str) -> Vec<String> {
    let bytes = text.as_bytes();
    let needle = b"frankengit-";
    let mut out = Vec::new();
    let mut i = 0;
    while i + needle.len() <= bytes.len() {
        if &bytes[i..i + needle.len()] == needle
            && (i == 0
                || !(bytes[i - 1].is_ascii_alphanumeric()
                    || bytes[i - 1] == b'_'
                    || bytes[i - 1] == b'-'))
        {
            let mut end = i + needle.len();
            while end < bytes.len()
                && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'-' || bytes[end] == b'.')
            {
                end += 1;
            }
            while end > i + needle.len() && (bytes[end - 1] == b'.' || bytes[end - 1] == b'-') {
                end -= 1;
            }
            if end > i + needle.len() {
                out.push(text[i..end].to_owned());
            }
            i = end;
        } else {
            i += 1;
        }
    }
    out
}

/// Zero-dependency top-level JSON object scanner extracting ONLY top-level
/// `"id"` and `"status"` string fields (ignoring nested objects, arrays, and
/// escaped strings inside descriptions/comments).
fn extract_top_level_id_and_status(line: &str) -> Option<(String, String)> {
    let bytes = line.as_bytes();
    let mut i = 0;
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    if bytes.get(i).copied() != Some(b'{') {
        return None;
    }
    i += 1;
    let mut id = None;
    let mut status = None;
    loop {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        match bytes.get(i).copied()? {
            b'}' => break,
            b',' => {
                i += 1;
                continue;
            }
            b'"' => {
                let (key, next) = parse_json_string(bytes, i)?;
                i = next;
                while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                    i += 1;
                }
                if bytes.get(i).copied() != Some(b':') {
                    return None;
                }
                i += 1;
                while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                    i += 1;
                }
                if (key == "id" || key == "status") && bytes.get(i).copied() == Some(b'"') {
                    let (val, next) = parse_json_string(bytes, i)?;
                    i = next;
                    if key == "id" {
                        id = Some(val);
                    } else {
                        status = Some(val);
                    }
                    if id.is_some() && status.is_some() {
                        return Some((id?, status?));
                    }
                } else {
                    i = skip_json_value(bytes, i)?;
                }
            }
            _ => return None,
        }
    }
    Some((id?, status?))
}

fn parse_json_string(bytes: &[u8], start: usize) -> Option<(String, usize)> {
    if bytes.get(start).copied() != Some(b'"') {
        return None;
    }
    let mut out = String::new();
    let mut i = start + 1;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'"' {
            return Some((out, i + 1));
        }
        if b == b'\\' {
            i += 1;
            let esc = *bytes.get(i)?;
            match esc {
                b'"' => out.push('"'),
                b'\\' => out.push('\\'),
                b'/' => out.push('/'),
                b'b' => out.push('\u{0008}'),
                b'f' => out.push('\u{000C}'),
                b'n' => out.push('\n'),
                b'r' => out.push('\r'),
                b't' => out.push('\t'),
                b'u' => {
                    if i + 4 >= bytes.len() {
                        return None;
                    }
                    let hex = core::str::from_utf8(&bytes[i + 1..i + 5]).ok()?;
                    let code = u32::from_str_radix(hex, 16).ok()?;
                    if let Some(ch) = char::from_u32(code) {
                        out.push(ch);
                    }
                    i += 4;
                }
                _ => return None,
            }
            i += 1;
        } else {
            let rest = core::str::from_utf8(&bytes[i..]).ok()?;
            let ch = rest.chars().next()?;
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    None
}

fn skip_json_value(bytes: &[u8], start: usize) -> Option<usize> {
    let mut i = start;
    match *bytes.get(i)? {
        b'"' => {
            i += 1;
            while i < bytes.len() {
                match bytes[i] {
                    b'"' => return Some(i + 1),
                    b'\\' => i = i.checked_add(2)?,
                    _ => i += 1,
                }
            }
            None
        }
        b'{' | b'[' => {
            let mut depth: usize = 0;
            let mut in_string = false;
            while i < bytes.len() {
                let b = bytes[i];
                if in_string {
                    if b == b'\\' {
                        i = i.checked_add(2)?;
                        continue;
                    }
                    if b == b'"' {
                        in_string = false;
                    }
                } else {
                    match b {
                        b'"' => in_string = true,
                        b'{' | b'[' => depth += 1,
                        b'}' | b']' => {
                            depth = depth.checked_sub(1)?;
                            if depth == 0 {
                                return Some(i + 1);
                            }
                        }
                        _ => {}
                    }
                }
                i += 1;
            }
            None
        }
        _ => {
            while i < bytes.len()
                && !matches!(bytes[i], b',' | b'}' | b']' | b' ' | b'\t' | b'\r' | b'\n')
            {
                i += 1;
            }
            if i == start { None } else { Some(i) }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn orphan_bead_gate_rejects_closed_tombstone_missing_and_ignores_nested_strings() {
        let dir = std::env::temp_dir().join(format!(
            "fgit-proof-bridge-orphan-beads-{}",
            std::process::id()
        ));
        let _ = fs::create_dir_all(&dir);
        let jsonl = dir.join("issues.jsonl");
        fs::write(
            &jsonl,
            concat!(
                "{\"id\":\"frankengit-open-1\",\"description\":\"contains \\\"status\\\":\\\"closed\\\" in body\",\"status\":\"open\"}\n",
                "{\"id\":\"frankengit-closed-1\",\"title\":\"old\",\"status\":\"closed\"}\n",
                "{\"id\":\"frankengit-tomb-1\",\"title\":\"dead\",\"status\":\"tombstone\"}\n",
            ),
        )
        .expect("write jsonl");

        let ok_catalog = [HistoryCoverageClass {
            id: "HIST-TEST-OK",
            name: "live planned row",
            disposition: CoverageDisposition::PlannedDifferential,
            planned_owner_beads: &["frankengit-open-1"],
            modelled_component: None,
            test_target: "",
            production_symbols: &[],
            lean_theorem: "t",
            rust_path: "r",
            gate: "Planned (frankengit-open-1)",
            non_claim: "n",
        }];
        assert_eq!(
            check_planned_owner_beads(&ok_catalog, &jsonl).expect("check ok"),
            Vec::new()
        );

        let bad_catalog = [
            HistoryCoverageClass {
                id: "HIST-CLOSED",
                name: "closed owner",
                disposition: CoverageDisposition::PlannedDifferential,
                planned_owner_beads: &["frankengit-closed-1"],
                modelled_component: None,
                test_target: "",
                production_symbols: &[],
                lean_theorem: "t",
                rust_path: "r",
                gate: "Planned (frankengit-closed-1)",
                non_claim: "n",
            },
            HistoryCoverageClass {
                id: "HIST-TOMB",
                name: "tombstone owner",
                disposition: CoverageDisposition::PlannedDischarge,
                planned_owner_beads: &["frankengit-tomb-1"],
                modelled_component: None,
                test_target: "",
                production_symbols: &[],
                lean_theorem: "t",
                rust_path: "r",
                gate: "Planned",
                non_claim: "n",
            },
            HistoryCoverageClass {
                id: "HIST-MISSING",
                name: "missing owner in text",
                disposition: CoverageDisposition::PlannedDifferential,
                planned_owner_beads: &["frankengit-open-1"],
                modelled_component: None,
                test_target: "",
                production_symbols: &[],
                lean_theorem: "t",
                rust_path: "r",
                gate: "Planned under frankengit-does-not-exist",
                non_claim: "n",
            },
        ];
        let violations = check_planned_owner_beads(&bad_catalog, &jsonl).expect("check bad");
        assert_eq!(violations.len(), 3);
        assert!(
            violations
                .iter()
                .any(|v| v.history_id == "HIST-CLOSED" && v.observed_status == "closed")
        );
        assert!(
            violations
                .iter()
                .any(|v| v.history_id == "HIST-TOMB" && v.observed_status == "tombstone")
        );
        assert!(
            violations
                .iter()
                .any(|v| v.history_id == "HIST-MISSING" && v.observed_status == "missing")
        );

        let _ = fs::remove_file(&jsonl);
        let _ = fs::remove_dir(&dir);
    }

    #[test]
    fn closed_differential_binding_gate_passes_live_hist03_04_05_07_and_refuses_unlinked_crate() {
        let workspace_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("crates/")
            .parent()
            .expect("repo root");

        // 1. Live catalog passes: HIST-03, HIST-04, HIST-05, HIST-07 run through
        //    crates/fgit-authority-fsqlite/tests/lean_differential.rs whose crate
        //    depends on fgit-authority and defines FsqliteAuthorityStore; HIST-06
        //    and HIST-08 honestly carry AuthorityStoreRealComponentModelled.
        let live_violations = check_closed_differential_bindings(COVERAGE_CATALOG, workspace_root)
            .expect("check live bindings");
        assert_eq!(
            live_violations,
            Vec::new(),
            "live COVERAGE_CATALOG must satisfy closed-differential crate bindings: {live_violations:?}"
        );
        let closed_ids: Vec<&str> = COVERAGE_CATALOG
            .iter()
            .filter(|r| r.disposition == CoverageDisposition::ClosedDifferentially)
            .map(|r| r.id)
            .collect();
        assert_eq!(closed_ids, vec!["HIST-03", "HIST-04", "HIST-05", "HIST-07"]);
        let modelled_ids: Vec<&str> = COVERAGE_CATALOG
            .iter()
            .filter(|r| r.disposition == CoverageDisposition::AuthorityStoreRealComponentModelled)
            .map(|r| r.id)
            .collect();
        assert_eq!(modelled_ids, vec!["HIST-06", "HIST-08"]);

        // 2. Planted negative (AC 2): marking HIST-06 or HIST-08 closed-differentially
        //    from fgit-proof-bridge/tests/hist06_08_projection.rs MUST fail closed
        //    because fgit-proof-bridge does not depend on fgit-txn or fgit-node.
        let planted_unlinked = [
            HistoryCoverageClass {
                id: "HIST-06-PLANTED",
                name: "planted combiner claim",
                disposition: CoverageDisposition::ClosedDifferentially,
                planned_owner_beads: &[],
                modelled_component: None,
                test_target: "crates/fgit-proof-bridge/tests/hist06_08_projection.rs",
                production_symbols: &["crates/fgit-txn/src/combiner/mod.rs::FlatCombiner"],
                lean_theorem: "t",
                rust_path: "r",
                gate: "g",
                non_claim: "n",
            },
            HistoryCoverageClass {
                id: "HIST-08-PLANTED",
                name: "planted gc claim",
                disposition: CoverageDisposition::ClosedDifferentially,
                planned_owner_beads: &[],
                modelled_component: None,
                test_target: "crates/fgit-proof-bridge/tests/hist06_08_projection.rs",
                production_symbols: &["crates/fgit-node/src/storage_maintenance/gc.rs::GcWorker"],
                lean_theorem: "t",
                rust_path: "r",
                gate: "g",
                non_claim: "n",
            },
        ];
        let planted_violations =
            check_closed_differential_bindings(&planted_unlinked, workspace_root)
                .expect("check planted unlinked");
        assert_eq!(planted_violations.len(), 2, "{planted_violations:?}");
        assert!(
            planted_violations
                .iter()
                .any(|v| v.history_id == "HIST-06-PLANTED" && v.reason.contains("fgit-txn"))
        );
        assert!(
            planted_violations
                .iter()
                .any(|v| v.history_id == "HIST-08-PLANTED" && v.reason.contains("fgit-node"))
        );

        // 3. Near-identical permitted twin: same test target in fgit-proof-bridge
        //    citing fgit-authority (which fgit-proof-bridge DOES depend on) passes.
        let permitted_twin = [HistoryCoverageClass {
            id: "HIST-TWIN-OK",
            name: "permitted authority dependency twin",
            disposition: CoverageDisposition::ClosedDifferentially,
            planned_owner_beads: &[],
            modelled_component: None,
            test_target: "crates/fgit-proof-bridge/tests/hist06_08_projection.rs",
            production_symbols: &["crates/fgit-authority/src/outcome.rs::publish_decisions"],
            lean_theorem: "t",
            rust_path: "r",
            gate: "g",
            non_claim: "n",
        }];
        assert_eq!(
            check_closed_differential_bindings(&permitted_twin, workspace_root)
                .expect("check permitted twin"),
            Vec::new()
        );
    }
}
