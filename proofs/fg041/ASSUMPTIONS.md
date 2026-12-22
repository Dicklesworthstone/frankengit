# FG-041 ordered-residue proof assumptions

The Lean development proves properties of the explicit state machine in
`OrderedResidue.lean`.  It does not claim that a proof of that model is a
proof of every Rust implementation.  The following external assumptions are
named at the model boundary and have concrete empirical gates.

| Lean boundary name | Meaning | Empirical gate | Limit |
|---|---|---|---|
| `authority_store_linearizable_cas` | A successful authority compare-and-swap has one linearization point and only accepts the exact predecessor/version. | `crates/fgit-authority-fsqlite/tests/engine_conformance.rs::fg004_history_checker_accepts_a_recorded_fsqlite_authority_history`, `::the_unchanged_fg004_conformance_suite_passes_against_the_engine`, `crates/fgit-authority-fsqlite/tests/lean_differential.rs` (`HIST-03`/`HIST-05`), and `crates/fgit-proof-bridge/tests/hist06_08_projection.rs` (`HIST-06`/`HIST-08` authority-store-real with combiner/GC/repair modelled pending `frankengit-proof-production-paths-xu4iw`) | These are finite conformance and differential histories (SHA-1 and SHA-256), not a universal proof of a storage engine. |
| `crash_retry_history_is_observed` | A client with a lost response resolves through the recorded authority/outcome history rather than inferring non-commit from cancellation. | `crates/fgit-authority-fsqlite/tests/fault_conformance.rs::fault_conformance_covers_every_declared_cell` and `crates/fgit-authority-fsqlite/tests/lean_differential.rs` (`HIST-04`: `Op.crash`/`Op.lostResponse` commit-before-loss and loss-before-commit with real SQLite close+reopen) | The gates exercise declared store-boundary fault cells and bounded differential traces; they do not quantify over all failures or OS-level crashes. |
| `publication_epochs_preserve_authenticated_head` | Interrupted publication leaves the last authenticated visible head intact; `Staged -> Visible -> Durable` promotion preserves `durableGeneration` across process `SIGKILL` and cold reopen. | `crates/fgit-authority-fsqlite/tests/publication_epochs.rs` and `crates/fgit-authority-fsqlite/tests/lean_differential.rs` (`HIST-03`/`HIST-04`/`HIST-07` real child-process `SIGKILL` + cold reopen in SHA-1 & SHA-256) | This is finite backend and child-`SIGKILL` differential evidence, not a hardware power-loss or filesystem barrier durability proof. |

The model has no ambient authority path, mutable accelerator, or partial
ref/forge projection.  That is intentional: the theorems are only about
the ordered residue.  The FG-041c/d trace-refinement and DPOR replay bridge
(`crates/fgit-proof-bridge`, `Refinement.lean`, `./scripts/verify.sh proof`,
`CLM-002..CLM-005`, `CLM-008`) checks bounded reference-model histories plus
live Rust `fgit-authority` / `FsqliteAuthorityStore` differential histories
across `HIST-03`, `HIST-04`, `HIST-05`, and `HIST-07` (`closed-differentially`
via `crates/fgit-authority-fsqlite/tests/lean_differential.rs`, including
`Op.crash`, `Op.lostResponse`, coupled SHA-1/SHA-256 ref+forge visibility,
pinned monotone `policy_epoch`, and `Staged -> Visible -> Durable`
child-`SIGKILL` cold-reopen), plus `HIST-06` and `HIST-08`
(`authority-store-real-component-modelled`: authority publication and head reads
run against a real `AuthorityStore`, while `FlatCombiner` in `HIST-06` and
`GcWorker`/quarantine repair in `HIST-08` are modelled in `fgit-proof-bridge`
pending `frankengit-proof-production-paths-xu4iw`), with seven planted-divergence
failure controls, a fail-closed bridge capability-schema stamp check
(`fgit-proof-bridge-schema=3`), and a mechanical orphan-owner and
closed-differential dependency binding gate (`fgit-proof-bridge-gen check-inventory`).
Unbounded/arbitrary-length histories and multi-region replication (`HIST-09`)
remain explicitly outside this finite kernel `decide` boundary, and no theorem
here upgrades the Rust implementation to a universal proof claim.
