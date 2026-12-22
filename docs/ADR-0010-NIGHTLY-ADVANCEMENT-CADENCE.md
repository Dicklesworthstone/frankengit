# ADR-0010: The Toolchain Advances on Evidence, on a Fixed Cadence, Never on Convenience

- **Status:** **accepted 2026-08-21 by GoldLotus ruling (fg061 comment 1103)**; **Amendment 1 (`frankengit-root-doctrine-x2mv.4.84`, `2026-12-18`): accepted 2026-12-21 by the repository owner's ruling, recorded by WildLeopard (frankengit-root-doctrine-x2mv.4.84 comment 7543)** (reconciles Clauses 1, 2, and the Supersession Rule with `AGENTS.md` Standing Policy: Always on `main`, Never Git Worktrees)
- **Date:** 2026-08-21
- **Clarified:** 2026-09-04, pin/transport-metadata coupling; cadence and advancement evidence requirements unchanged; 2026-12-18 Amendment 1 reconciles candidate evaluation with `AGENTS.md` Standing Policy (Always on `main`, Never Git Worktrees)
- **Decision owners:** FrankenGit architecture (toolchain, release)
- **Scope:** plan decision D15 — dated-nightly pinning and the advancement procedure
- **Binds:** `frankengit-fg068-toolchain-refresh-x5y3`, `frankengit-fg041a-proof-toolchain-cww`, `frankengit-root-doctrine-x2mv.4.84`
- **Spec sections:** plan §D15, `AGENTS.md` §3.4 (latest nightly, reproducibly), §7 (performance evidence), §12 (local verification)

## Context

`rust-toolchain.toml` pins a dated nightly, which `AGENTS.md` §3.4 calls a material change to advance. Without a stated cadence, advancement happens the way it always does: someone hits a compiler bug or wants a stabilised feature, bumps the pin, and the diff is invisible because everything still compiles. The risk is not that the build breaks — it is that it does not, while behaviour, lint set, or codegen has moved underneath the evidence.

## Settled

- The pin is a dated nightly, never a floating `nightly` string.
- Advancement requires compatibility, conformance, determinism, and performance checks, with regressions recorded as negative evidence (`AGENTS.md` §3.4).
- Clippy pedantic and nursery are `deny`. A new nightly routinely adds lints, so an advancement is expected to produce work, and that work is not optional.

## Decision scope

The cadence, and who may advance the pin.

## Decision

1. **Scheduled, not reactive.** A candidate advancement is evaluated on a fixed cadence, and the pin moves only when a candidate passes. An urgent advancement to obtain a fix is permitted but takes the same evidence path, compressed rather than skipped. **The initial cadence is six weeks, aligned to the upstream Rust release train**, which is the natural forcing function for the lint and feature drift this ADR exists to absorb: aligning to it means each evaluation window contains at most one stable release's worth of change, so a regression has a bounded set of candidate causes. The candidate is evaluated in an isolated zero-branch qualification workspace as clause 2 (reconciled by Amendment 1) requires; the cadence sets when an evaluation STARTS, never whether the evidence path may be shortened. Six weeks is the starting value, not a measured optimum, and it is revisited if two consecutive windows either find nothing to evaluate or cannot complete the lane in time.
2. **The candidate is evaluated in an isolated zero-branch qualification workspace, never by mutating `rust-toolchain.toml` on `main` ahead of evidence (Amendment 1, reconciling with `AGENTS.md` Standing Policy).** Because `AGENTS.md` Standing Policy permanently forbids creating side/feature/review git branches or linked `git worktree` checkouts, candidate toolchains are qualified without branches or worktrees by using an explicit `RUSTUP_TOOLCHAIN=nightly-YYYY-MM-DD` (or `rustc +nightly-YYYY-MM-DD`) invocation with an isolated `CARGO_TARGET_DIR` and/or a read-only `git archive` snapshot exported outside Git. All required compatibility, conformance, lint, determinism, performance, and rollback checks must pass BEFORE updating `rust-toolchain.toml` and `tooling-rust-bootstrap-links.md` directly on `main`.
3. **Advancement is one commit that moves the pin and its mechanically coupled transport metadata**, alongside a separate commit for any lint, API, or implementation fallout. When `tooling-rust-bootstrap-links.md` exists, its declared pin and archive/checksum URLs must move with `rust-toolchain.toml`; `scripts/check_toolchain_bootstrap_links.sh`, called by the docs lane, checks that coupling without downloading or rewriting either input. These URLs are derived transport metadata, never a second toolchain authority or advancement evidence. A pin bump bundled with its own implementation fallout is unreviewable, which is how a behaviour change hides.
4. **Determinism is the blocking check.** Golden artifacts, canonical bytes, and rendered surfaces must be byte-identical across the old and new toolchain. A codegen or formatting difference that changes a canonical byte blocks advancement outright; a difference that changes only a rendered surface requires an explicit marked golden change with a stated reason.
5. **Regressions are recorded even when the advancement proceeds.** A performance regression inside tolerance still goes to `docs/NEGATIVE_EVIDENCE_LEDGER.md` and `registries/negative_evidence.tsv`, because the next investigator needs to know it was seen and accepted.
6. **Rollback is always available and is exercised**, not merely assumed: the previous pin must build and pass the lane at the moment of advancement.

## Alternatives and why they are rejected

**A. Track the latest nightly automatically.** Rejected: it makes every build a different toolchain, which destroys reproducibility and makes any evidence unbound to a compiler.

**B. Pin and never advance.** Rejected: the pin ages into a compiler nobody can install, and the project loses fixes it depends on. Deferral is not stability.

**C. Advance whenever a developer needs a feature.** Rejected: that is the reactive path, and it consistently bundles the pin with the change that motivated it, which is exactly what makes the diff unreviewable.

**D. Advance on a cadence with no evidence gate.** Rejected: a schedule without a gate is just a slower version of tracking latest.

## Evidence required before acceptance

- the lane definition that a candidate must pass, executable locally without network or hosted-runner dependence (`AGENTS.md` §12);
- a determinism comparison across toolchains over the committed golden artifacts;
- a demonstrated rollback on a populated tree;
- the negative-evidence recording path proven by an actual recorded regression, not by a description of one.

## Migration and rollback

Advancement changes the authoritative pin and, while it exists, the mechanically coupled bootstrap note in one commit. Rollback restores both together and rebuilds, which is required to be demonstrated at advancement time rather than assumed. Neither direction bundles implementation fallout or weakens the evidence requirements above. Because canonical bytes are a blocking check, no advancement can leave durable state that the previous toolchain cannot read.

## Dependency, target, and unsafe consequences

None directly. Advancement may change the lint surface and the target matrix; both changes are recorded rather than absorbed. A new nightly that requires a first-party unsafe relaxation is refused, not accommodated.

## Non-claims

- No claim that a passing lane means the new toolchain is bug-free; it means the declared checks were run and recorded.
- No performance claim across toolchains beyond the recorded samples.
- No claim that the cadence is optimal. It is stated so advancement is a decision rather than an accident.

## Supersession rule

A future ADR may change the cadence. It may not remove the determinism gate on canonical bytes, it may not permit moving `rust-toolchain.toml` on `main` without a pre-evaluated candidate, and it may not contradict `AGENTS.md` Standing Policy by requiring side branches or linked `git worktree` checkouts.

## Amendment 1 (`2026-12-18`, `frankengit-root-doctrine-x2mv.4.84`): Always-on-`main`, Zero-Branch Isolated Qualification

- **Amendment status:** accepted by the repository owner on `2026-12-21` (`frankengit-root-doctrine-x2mv.4.84` comment 7543), which also accepts `NEG-059` and `NEG-060` as the result of this cycle and keeps `nightly-2026-08-31` for the first release; proposed by `TanBluff` (`frankengit-root-doctrine-x2mv.4.84`, `2026-12-18`) to resolve the direct contradiction between the original `2026-08-21` Clause 1/Clause 2/Supersession wording and `AGENTS.md` Standing Policy (*Always on `main`, Never Git Worktrees*, enforced in `a841b3ce`).
- **Historical provenance:** The original `2026-08-21` text required evaluating candidate toolchains on a git branch prior to `AGENTS.md` adopting the single-checkout `main`-only Standing Policy. That Standing Policy explicitly overrides older branch and worktree guidance across the repository; this amendment reconciles `ADR-0010` cleanly without weakening its isolation, determinism, rollback, or negative-evidence guarantees.
- **Zero-branch isolated qualification procedure:**
  1. Never create a git branch or `git worktree` and never switch `rust-toolchain.toml` to a floating `"nightly"` channel.
  2. Qualify a dated candidate `nightly-YYYY-MM-DD` without mutating `rust-toolchain.toml` on `main`, using explicit `RUSTUP_TOOLCHAIN=nightly-YYYY-MM-DD` (or `+nightly-YYYY-MM-DD` toolchain selection) with a dedicated isolated `CARGO_TARGET_DIR=/data/frankengit-targets/nightly-eval-<date>` and/or a read-only `git archive HEAD` snapshot unpacked outside Git.
  3. Run the machine-enforced qualification suite [`scripts/e2e/suites/adr/adr0010_reconciliation.sh`](../scripts/e2e/suites/adr/adr0010_reconciliation.sh) (plus full workspace verification before advancing):
     - mechanically coupled bootstrap metadata preflight (`scripts/check_toolchain_bootstrap_links.sh`) on a clean exported candidate copy and planted mismatch refusal;
     - static audit verifying zero hardcoded `nightly-YYYY-MM-DD` date literals in production `crates/*/src/**/*.rs` files (all production provenance stamps derive from `rust-toolchain.toml`);
     - `rustfmt --edition 2024 --check` parity against the current pin;
     - exact `[workspace.lints]` (`pedantic = deny`, `nursery = deny`) Clippy evaluation under both current and candidate toolchains;
     - canonical-byte determinism comparison across old and candidate toolchains (`fgit-types` + `fgit-deflate` golden/round-trip digest parity);
     - `CLM-007` compiler domain matrix (`crates/fgit-types/tests/fixtures/git_oid_domain_matrix.json`) replay under both toolchains;
     - A/A and A/B timing comparison and explicit rollback verification on the current pin.
  4. **Fail-closed advancement rule:** If the candidate encounters any compiler, Clippy (`pedantic`/`nursery`), canonical-byte determinism, `CLM-007`, or build-fleet regression, `rust-toolchain.toml` remains unchanged on the current pin and the observed regression is recorded in [`docs/NEGATIVE_EVIDENCE_LEDGER.md`](NEGATIVE_EVIDENCE_LEDGER.md) and [`registries/negative_evidence.tsv`](../registries/negative_evidence.tsv) until the separate lint/API fallout commit (Clause 3) and fleet readiness prerequisites are complete.
- **First isolated zero-branch qualification (`2026-12-18`, `nightly-2026-08-31` vs `nightly-2026-12-12` / `nightly-2026-12-02`):** Recorded honestly as `NEG-059`. Both `nightly-2026-12-02` and `nightly-2026-12-12` pass `fgit-types` and `fgit-deflate` compilation, unit tests, `CLM-007` 8/8 compiler domain checks, `rustfmt` parity, and canonical-byte determinism parity, but **fail** exact `[workspace.lints]` Clippy (`-D clippy::nursery` -> `clippy::missing_const_for_fn`) at `crates/fgit-types/src/gossip.rs:90` (`GossipView::len`) and `crates/fgit-types/src/gossip.rs:96` (`GossipView::is_empty`) after Rust `1.102` stabilized `const BTreeMap::len`/`is_empty`. Per Clauses 3 and 5, `rust-toolchain.toml` remains honestly pinned to `nightly-2026-08-31` pending the separate `const fn` lint-fallout commit, remote RCH worker rollout of the target dated nightly, and full workspace + `CLM-007` re-binding.
