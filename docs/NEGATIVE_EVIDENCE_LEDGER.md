# Negative Evidence Ledger

**Status:** normative evidence profile  
**Version:** 1.0  
**Last revised:** 2026-08-22

FrankenGit records failed hypotheses, invalidated designs, unsafe shortcuts, non-reproducing benchmarks, and incomplete proof attempts as durable project knowledge. Positive evidence alone creates selection bias: agents repeatedly rediscover attractive ideas whose failure artifacts were never preserved.

## 1. Purpose

A negative-evidence entry answers:

- What was proposed?
- What exact assumptions made it plausible?
- What experiment/model/review was run?
- What failed, under which workload and version?
- Was correctness, performance, operability, economics, or evidence quality the blocker?
- Which narrower claim remains valid?
- What changed conditions would justify revisiting it?
- Which code/artifacts/commits reproduce the result?

The ledger is not a graveyard of opinions. Each entry is tied to evidence and has a scope.

## 2. Required entry classes

- `correctness_counterexample`;
- `model_counterexample`;
- `performance_regression`;
- `tail_or_memory_regression`;
- `operational_complexity`;
- `economic_loss`;
- `security_boundary_failure`;
- `conformance_divergence`;
- `non_reproducible_result`;
- `insufficient_evidence`;
- `dependency_rejection`;
- `abandoned_migration`;
- `overclaim_correction`.

## 3. Initial architectural negative evidence

Every entry names its machine row in `registries/negative_evidence.tsv`; the revisit protocol in §4 cites that ID. The two lists must stay in one-to-one correspondence — a prose entry without a registry row, or a registry row without a rationale here, is a ledger defect.

1. **Repository-local C Git as production engine** (`NEG-002`) — rejected by the pure-Rust/memory-safety/dependency constitution. C Git remains an external conformance oracle only.
2. **External relational ref database plus object log as two truths** (`NEG-001`) — rejected in favor of one immutable decision log and CAS authority head. A local FrankenSQLite row may implement the same authority primitive but does not create a competing model.
3. **One lease-owned primary required for correctness** (`NEG-013`) — rejected when authority backend supplies proven linearizable CAS; rendezvous-selected executor is an optimization.
4. **Different ref names imply independent commits** (`NEG-003`) — false because policy, forge entities, quota, retention, merge queue, and shared metadata can overlap. Exact witnesses are required.
5. **Lower-level lock elimination proves end-to-end concurrent-writer scaling** (`NEG-014`) — false in FrankenFS/SQLite-style systems when higher shared metadata remains a first-committer-wins hotspot.
6. **Successful RaptorQ decode is repair** (`NEG-004`) — false until original digest/OID/structure and current placement authority verify.
7. **Search/graph centrality can authorize review or merge** (`NEG-006`) — rejected; rankings are evidence/candidate selection only.
8. **GitHub Actions status is release evidence** (`NEG-005`) — rejected; local DSR lane receipts and signed root-last manifest are authoritative.
9. **Probabilistic have-summary can prove transfer completeness** (`NEG-015`) — false; closure verification and exact repair are mandatory.
10. **A benchmark speedup justifies semantic drift** (`NEG-016`) — rejected by optimization proof and claim-lattice rules.
11. **Silent rollback to an older valid checkpoint is safe** (`NEG-007`) — false when a newer acknowledged generation is structurally present but fails authentication/closure; recovery must fail closed or perform an explicit restore event.
12. **A green CI receipt proves code safety** (`NEG-017`) — false beyond the named runner/input/check evidence class.
13. **Unsafe or FFI shortcuts are required for world-class Git performance** (`NEG-008`) — rejected; algorithmic work reduction, safe SIMD, and layout evidence are the strategy, and any exception would require a public constitutional amendment.
14. **A periodic repository capsule can serve as an ordinary current-state pin** (`NEG-009`) — rejected; an `AuthorityReadReceipt` plus optional checkpoint suffix is required, because a capsule proves a past state, not currentness.
15. **Banning a few known-bad crates is a closed dependency policy** (`NEG-010`) — rejected; closed-world means every resolved dependency, including transitive ones, must match an explicit active allow row.
16. **Search, semantic, and graph shards from different generations may be combined opportunistically** (`NEG-011`) — rejected; exact source positions and declared join receipts are required.
17. **A dormant full/release lane may return success with an explanatory message** (`NEG-012`) — rejected; dormant release-blocking lanes return a typed refusal (exit 3), never a false green.

### Implementation-era entries

Section 3 records what design review rejected before code existed. This subsection records what running code disproved, in the same one-to-one correspondence with the registry.

18. **A canonical decoder that validates every field accepts only canonical bytes** (`NEG-018`) — false, and found by the `FG-002c` mutation campaign rather than by review. The codec validated every field it read and re-verified collection ordering on the way in, but the frame carries a codec minor and a schema minor that a strict decode never compared against its own. Bumping either left the payload untouched, so the mutant decoded to the *canonical value* while carrying different bytes: `encode(decode(b)) == b` failed, which is invariant 1 of `docs/ADR-0002-CANONICAL-CODEC.md`. Identity still differed, because the codec version travels inside it, so this was never an identity collision — it was a second encoding of one value, which is the defect one step upstream of one. The general lesson is the entry: **a field a decoder reads but never compares is a field that admits a second encoding**, and "I validated everything I parsed" is not the same claim as "I accept only what I would emit". Strict decoding now refuses any minor it cannot reproduce; the preserving path still accepts and relays such a body byte-for-byte, so forward compatibility was not the price.
19. **Host-probed BLAKE3 assembly is reproducible and constitutionally admissible** (`NEG-019`) — false. `blake3 1.8.7` chooses x86-64 assembly after probing the host C compiler, so identical source and lockfile can link different native objects on hosts with different toolchains. The `FG-069a` interim remedy forces `blake3/pure` through Cargo feature unification. A fresh-target syntax gate then observed zero BLAKE3 native object/archive artifacts and zero active `_ffi` cfg emissions; its only x86 cfg emissions select Rust intrinsics. This is not a performance claim: the portable path is required until a safe, reproducible SIMD path is admitted.

20. **A stored-block pack profile is size-competitive with upstream `git pack-objects`** (`NEG-020`) — false, and quantified rather than merely asserted. `FG-017b` packed three corpora chosen to span compressibility regimes and handed the *identical object sets* to pinned git 2.54.0:

    | corpus | source | FrankenGit | git | ratio |
    |---|---|---|---|---|
    | compressible (long runs) | 197 520 | 197 901 | 1 513 | **130.80×** |
    | similar (near-identical revisions) | 166 550 | 8 467 | 2 098 | **4.04×** |
    | **history (twelve commits, trees, revisions)** | **28 408** | **5 997** | **3 553** | **1.69×** |
    | incompressible (pseudo-random) | 197 568 | 197 949 | 197 623 | **1.00×** |

    **Read the history row, not the headline.** The 130× is a synthetic worst case built from long byte runs. On a real commit history — commits, per-revision trees, a stable subdirectory, successive blob revisions, which is the shape an actual fetch carries — the penalty is **1.69×**. An earlier revision of this entry published only the synthetic figure and thereby overstated the practical cost; the history corpus was added on the writer owner's recommendation and this row was corrected before the bead was verified.

    The monotone ordering is the mechanism evidence: the gap collapses to framing overhead exactly where DEFLATE has nothing to remove, so the loss *is* compression rather than something else wearing its clothes. Our own delta selection is doing real work — 166 KB to 8.5 KB on the `similar` corpus, a 20× reduction — and git still wins there 4× by deltifying *and* compressing.

    This is a **designed** loss, not a regression: `PackWriteProfile::STORED_V1` documents stored blocks as the price of an especially auditable first slice, and this row is the baseline a later compressing profile must beat. The benchmark lane *asserts* the loss (`FG-017B-BENCH-041`): if FrankenGit ever packs the compressible corpus no larger than git, the profile is not storing and the lane fails loudly rather than quietly reporting an improvement nobody designed.

    Two limits belong with the number. Only **size** was compared; the timing arms are not comparable, because FrankenGit's is an in-process call while git's is a sandboxed process spawn paying fork, exec, linking and sandbox setup before it packs anything, and dividing them would produce a figure that looks like a speed-up and measures process startup. CPU and RSS were not measured at all. The corpora are small and synthetic, and plan §38.4 is explicit that a microbenchmark cannot carry an end-to-end claim — which is moot here, since the only comparable dimension is a loss.

21. **The `FG-014b` flat-combining benchmark can support a latency comparison at the harness minimum sample count** (`NEG-021`) — false, and false in *both* directions, which is the part worth recording. Flat combining is a real structural win on the honest metric the bead names: committed decisions per authority CAS rises from 1 to the batch size, and that is **counted rather than timed**, so it cannot be noise. The latency comparison is a different claim and the measurement will not carry it. Across six runs at `MIN_SAMPLES_PER_VARIANT = 3`, the A/A noise floor swung **36x** (16,951 to 613,409 ns) and the baseline-candidate p95 delta swung **1,348x** (52,568 to 70,838,847 ns, the largest a scheduling outlier), and the "delta clears the noise floor" verdict **flipped between runs**. The first run observed showed the delta comfortably *inside* the floor, which invited the conclusion "combining is not faster" — and that conclusion was as unsupported as the speedup claim it replaced. The general lesson is the entry: **an A/A control does not license a latency claim merely by existing; it licenses one only when the floor is stable relative to the effect being claimed.** A benchmark whose instrument varies by more than its signal is evidence about the instrument. This is the `NEG-014` shape one level down — eliminating compare-and-exchange attempts at one level is not an end-to-end result — and the test pins the sample count so that raising it becomes a deliberate act that revisits this row rather than quietly making a claim admissible.

### NEG-022 — `checkpoint-under-load` is unreachable or inapplicable for `FsqliteAuthorityStore` (FG-005b)

**Disproven by measurement.** Three separate source-reading arguments concluded that `checkpoint-under-load` was unreachable for `FsqliteAuthorityStore` (scanning only the `fsqlite` facade and missing `fsqlite-wal`, asserting automatic checkpoints without proving the journal mode, and reading `fsqlite-pager`'s `JournalMode::Delete` enum `#[default]` as the new-file connection default). Executing `PRAGMA journal_mode` against a database opened by `FsqliteAuthorityStore`'s own file-backed open path answered `wal` (pinned upstream at `fsqlite-core` `connection.rs` `test_pragma_journal_mode_default_is_wal_for_new_file_database`, and corroborated by `-wal`/`-shm` sidecar cleanup in `crates/fgit-authority-fsqlite/tests/crash_equivalence.rs`). The `checkpoint-under-load` envelope cell is therefore live and must be exercised rather than documented away. Revisit only if `FsqliteAuthorityStore`'s journal mode is deliberately changed (`frankengit-zru1`).

22. **A successful authority publication establishes the `Durable` epoch** (`NEG-023`) — rejected as an active applicability limit, not as a claim that checkpointing is unreachable. `FsqliteAuthorityStore` witnesses a candidate body as `Staged` before the exact-predecessor head CAS and as `Visible` after CAS plus a head read; `PublicationOutcome::Published` therefore establishes only `Visible`. A checkpoint is driveable and observable from a **test-owned second connection** issuing `PRAGMA wal_checkpoint`, but not from the store's published surface, whose closed statement set has no `PRAGMA`. More importantly, that result is whole-log backfill state (`busy`, `log`, `checkpointed`), not an event attributable to one publication. It cannot answer whether a particular transaction has reached `Durable`; WAL sidecar size is likewise not a per-publication witness. This does not contradict `NEG-022`: that row preserves the disproven hypothesis that the checkpoint-under-load cell was unreachable, whereas this row records the true, expected-to-remain limit of the shipped authority surface. The reopen condition is concrete: a caller that needs durable-before-acknowledge must define the required per-publication durability profile and witness before a new production surface is justified.

    > **2026-12-22 update (`frankengit-push-ack-before-durable-9kt0k`, settling NPC §9 vs `NEG-023`):** The single-node power-cut durability gap recorded here has been discharged for `FsqliteAuthorityStore` under the single-node profile defined in [`docs/NORMATIVE_PROTOCOL_CONTRACTS.md`](NORMATIVE_PROTOCOL_CONTRACTS.md) §9.1: every writable authority connection runs `PRAGMA synchronous = FULL` from its first statement (`WalCommitSyncPolicy::PerCommit`), COMMIT-time I/O/sync failures return `AuthorityFailure::Ambiguous(NoResponse)` and taint the connection until reopen/reconciliation, and `owayu` + `iq68j` preserve WAL recovery across power cuts. This row remains `active` in `registries/negative_evidence.tsv` for its still-true narrower limits: (a) `PRAGMA wal_checkpoint` observes whole-log backfill into the main `.fsqlite` file rather than a per-publication event, (b) generic `AuthorityStore` backends (such as the in-memory reference store) establish only `Visible` unless their profile proves persistence, and (c) single-node WAL `fsync`/`fdatasync` does not claim multi-node or multi-region replication.

### NEG-024 — CALM registry coverage is not enforceable yet (FG-012 acceptance 5c)

**Hypothesis.** Every operation classified in `registries/calm_operations.tsv` can be shown to have a
first-party implementation, making registry *coverage* — a built operation must have a row —
mechanically enforceable.

**Disposition: NOT ENFORCED, recorded as a named open weakness rather than dropped.** Two facts
block it. Zero of the fourteen classified operations have a first-party implementation today, so
there is nothing to check coverage against; and no checker can currently enumerate "the operations
this system implements" in order to prove a built one is missing its row. Enforcing coverage now
would create an obligation nobody can discharge, and quietly dropping it would discard a real future
requirement because it is inconvenient today.

**What IS enforced instead.** FG-012 acceptance 5a: every value in the registry's `class` column must
be one of the seven coordination classes declared in
[`docs/CALM_AND_OBLIGATIONS.md`](CALM_AND_OBLIGATIONS.md) section 1, validated by
`tools/registry-check` and parsed from that document rather than restated in the checker. That makes
the rows load-bearing today — running code branches on them — and guards the vocabulary against
drift while coverage remains unenforceable.

**Revisit condition.** The first operation named in `calm_operations.tsv` gains a first-party
implementation. At that point coverage is checkable for at least that operation, and the enumeration
question stops being hypothetical.

**Why this is retained rather than closed.** The registry is a design-time classification of a system
that is mostly unbuilt. An unenforced obligation that is *named* stays visible to the next reader; an
unenforced obligation that is deleted becomes a gap nobody knows to look for.

> **2026-12-03 update (`frankengit-root-doctrine-x2mv.4.85`):** `registries/calm_operations.tsv` has grown from 14 to 26 rows, and `fgit-calm` is now consulted in production forge-event admission (`fgit_forge::event::admission::classify_event` via `crates/fgit-admission/src/merge/native/metadata.rs:17,163`). Mechanical whole-workspace enumeration proving that no implemented operation lacks a registry row remains unenforced, so this weakness remains `active`.

## 4. Revisit protocol

A rejected idea may be revisited only when the proposal identifies:

- the prior ledger ID;
- the exact assumption or implementation condition that changed;
- a new experiment designed to discriminate the old failure mode;
- safety/rollback limits;
- the claim level sought.

A new benchmark on different hardware without addressing the old correctness counterexample is not a revisit.

### NEG-025 — a fixed-point Beta expected-loss recurrence returns 0 ppm, silently (FG-054)

**Hypothesis.** `P(theta_b > theta_a)` for two Beta posteriors can be evaluated in bounded
fixed-point integer arithmetic by iterating its exact term recurrence at a large scale, so
`fgit-statistics` needs no arbitrary-precision rationals to implement Beta-Bernoulli expected loss.

**Disposition: DISPROVEN BY MEASUREMENT, and the failure mode is the dangerous one.** A `u128`
implementation at scale `1e24` returns **exactly `0` ppm** for ordinary parameter sizes. That is not
an inaccurate answer, it is a confidently wrong one: `0 ppm` reads as *the candidate policy never
beats the fallback*, which would pin a controller to its fallback permanently while presenting as
evidence. The closed form and its recurrence are exact and were independently confirmed; it is the
fixed-point **evaluation** that fails.

This is recorded because the approach is the obvious one and looks sound from every angle that
usually matters. The recurrence is factorial-free, every factor is a small rational of the
parameters, and nothing in its shape suggests underflow.

**Evidence.** The series spans more dynamic range than any fixed scale can hold. Measured `T0`
against exact rational values:

| parameters | `T0` | peak term |
|---|---|---|
| `Beta(3,4)` vs `Beta(5,2)` | `3.571e-01` | `3.571e-01` |
| `Beta(101,101)` vs `Beta(151,51)` | `7.166e-14` | `3.275e-02` |
| `Beta(501,501)` vs `Beta(601,401)` | `2.955e-96` | `1.053e-02` |
| `Beta(1001,1001)` vs `Beta(1501,501)` | `1.169e-129` | `1.031e-02` |

The peak term is `~1e-2` in every case, so the series **starts negligibly small and grows**,
spanning roughly 127 orders of magnitude between its first term and its peak, while `u128` offers
about 38 decimal digits. `T0` truncates to `0` at scale `1e24`, and every later term is `0 * ratio
= 0`. Exact-rational evaluation agrees with numerical integration on four parameter sets, including
the symmetric control `Beta(2,2)` vs `Beta(3,3)` = `500000` ppm exactly, so the mathematics is not
in question.

**Revisit when** someone implements a mantissa-plus-exponent representation (which is reinventing
floating point and owes its own constitutional argument), or arbitrary-precision rationals (no
admitted crate provides them), or restructures the summation to begin at the peak term and work
outward so no value near `T0` is ever represented. The last is plausible and unanalysed.

**Superseded 2026-08-22 by `529b8a7` (`frankengit-s76z`), on the third route.** The clause above is
discharged as written: `crates/fgit-statistics/src/expected_loss.rs` finds the peak index, evaluates
`T(peak)` directly as a balanced product of consecutive-integer runs, and walks outward in both
directions. No value near `T0` is ever represented.

**The registry row stays `active`, deliberately.** Section 6 speaks of supersession, but
`registries/negative_evidence.tsv` admits only
`active|specified|implemented|verified|experimental|rejected`, so there is no `superseded` value to
set -- and on the merits `active` is the right one anyway. This row warns against evaluating the
recurrence upward from `T0` in fixed point, and that warning is exactly as true now as it was
before. What changed is that one of its three named revisit routes was taken. The supersession is a
link, recorded here, not a retraction. If a machine-readable supersession status is wanted, that is
a checker-vocabulary change and belongs to whoever owns `tools/registry-check`.

Per section 6 this entry is not rewritten, because **most of it is still true and still
load-bearing**:

- the hypothesis as stated — that iterating the recurrence *from `T0`* at a fixed scale suffices —
  remains **disproven**, and the measured `T0` values above remain the reason;
- the dynamic-range analysis is what *selected* the replacement, so it is the entry's most useful
  part, not its obsolete part;
- the underflow region did not disappear. Concentrated far-from-even posteriors still push
  `T(peak)` itself below `2^-96`. What changed is that underflow is now **observable** rather than
  silent: the running value reaches zero and the function returns
  `ExpectedLossRefusal::PeakTermUnrepresentable` instead of a plausible `0 ppm`. Measured over the
  sweep below, every set that refuses has an exact value under `1 ppm`, and that property is
  asserted rather than assumed.

What the replacement owes and pays, measured against exact rational evaluation of the same closed
form (generator committed at `crates/fgit-statistics/tests/oracle/generate.py`, swept by
`crates/fgit-statistics/tests/expected_loss_error_evidence.rs`):

| region | measurement |
|---|---|
| 500 deterministic sets, all parameters in `1..=300` | 457 answer, 43 refuse |
| the 457 answers | every one equals the exact floor **exactly**; 327 have a non-zero exact value |
| direction | **zero overestimates** — every division floors |
| the 43 refusals | every one has an exact value below `1 ppm` |
| exact ppm boundaries (a posterior against itself) | short by **exactly 1 ppm, never more**, over `Beta(n,n)` for `n` in `1..=200` |

The stated bound is therefore **1 ppm, one-directional**, attained only at exact ppm boundaries. The
random sweep alone would have supported a tighter claim of `0`; it is not made, because a randomly
drawn parameter set essentially never lands on a boundary, and the boundary is the only place the
flooring can move the reported integer.

The one-directional half is the part a controller depends on. An under-stated
`P(theta_b exceeds theta_a)` under-states a candidate policy's advantage over its fallback, so the
error can delay a policy switch but never provoke one. Rounding the final conversion to nearest
would make the boundary cases exact and would cost exactly that property, so it is not done.

**Still unattempted, and still owed their own constitutional argument:** the other two routes named
above. Widening the representable region past `2^-96` needs a mantissa-plus-exponent representation
or arbitrary-precision rationals, and neither is introduced here.

### NEG-026 — a float-literal ban is not enforceable in first-party source (FG-f5i1 follow-on)

**Hypothesis.** The no-floating-point rule can be enforced over first-party
production source as a float-*literal* ban, catching floats that enter without
their type ever being named.

**Why it looked right.** `frankengit-f5i1` shipped a type-and-arithmetic check
and deferred the literal half on the grounds that section references (`33.4`,
`16.1`, `5.2`) are lexically identical to float literals in a codebase that
cites clauses constantly. That reason turned out to be weaker than assumed:
stripping comments **and string literals**, and excluding tuple-index chains
(`x.0.1` reads as `0.1`), the scan produced **zero false positives across the
whole production tree**.

**What killed it.** The same scan found two real sites:

```
crates/fgit-raptorq/src/lib.rs:680   repair_overhead: 1.0,
crates/fgit-raptorq/src/lib.rs:692   repair_overhead: 1.0,
```

`EncodingConfig` and `DecodingConfig` are **asupersync's** types, and
`repair_overhead` is float-typed in the admitted runtime's own API. First-party
code cannot express that configuration without writing a float. A hard-error
literal ban would therefore red the constitution lane workspace-wide on a
construct with no compliant alternative, escapable only through an `#[allow]`
that §16.3 forbids or an upstream API change nobody here controls. That is an
obligation nobody can discharge — the same reason NEG-024 declines registry
coverage.

**What this does not say.** The risk at these two sites is low: `1.0` is exactly
representable, both are compile-time `const` configuration values, and neither
is accumulation. Nothing here makes canonical bytes depend on rounding mode,
NaN payload, signed zero, or host width, which is what §3.1 and NPC §33.1
protect. The type-and-arithmetic check shipped in `frankengit-f5i1` remains
correct and is not weakened by this row.

**A claim this supersedes.** The sentence "this workspace has zero floating
point in production source" circulated between two agents and is false. Both
measurements used type-*name* greps (`f64`/`f32`), and the type name never
appears at either site because it is inferred from the struct field. The
accurate statement is: **no first-party float types and no float arithmetic;
two exact float constants at an admitted runtime's API boundary.** Recorded here
because the failure was methodological — a second agent verifying with the same
method as the first inherits the blind spot rather than removing it.

**Revisit condition.** Asupersync exposes an integer or fixed-point
configuration surface for `repair_overhead`, at which point the literal ban
becomes dischargeable and should be reconsidered.

### NEG-027 — the tree parser's overflow arm is unreachable, and the exclusion is the record (FG-xd45 follow-on)

**Hypothesis.** `MissingTreeNameTerminator`'s second construction site — the
`mode_end.checked_add(1)` overflow guard at
`crates/fgit-git-object/src/lib.rs:543-545` — is a reachable refusal that a test
corpus can cover, so leaving it uncovered is a coverage gap.

**Why it looked right.** It is a real `?`-propagating arm on a public parse path,
it names a variant the crate's refusal vocabulary genuinely uses, and a coverage
scan counting construction sites sees an untested one. Every signal a mechanical
sweep can read says "gap".

**What settled it.** `mode_end` is derived as `cursor + position(..)` over
`body[cursor..]`, so it is a byte position *inside* `body`. Therefore
`mode_end + 1 <= body.len()` for any slice that exists, the `checked_add` can
never return `None`, and the arm cannot be entered from any input. It is a
defensive guard, correctly written, and permanently unreachable.

`frankengit-xd45` settled it by reading and recorded the disposition in its
acceptance, verbatim:

> `MissingTreeNameTerminator`'s SECOND site is `mode_end.checked_add(1)` at
> `src/lib.rs:543-545` — an overflow guard on a byte position INSIDE `body`, so
> it cannot overflow `usize` for any slice that exists. UNREACHABLE, documented
> at the exclusion, no fixture manufactured, NOT counted as a covered site.

Its non-claim block counts **three** newly covered variants and excludes this
site from that total, so the coverage figure that bead published already reflects
the exclusion.

**Why this is a ledger row and not just a bead comment.** The analysis lived only
in the bead that performed it, and that bead is closed. Without a row, the next
coverage sweep meets the same untested construction site with none of the
reasoning attached, and has two bad options: re-derive the proof, or manufacture
a fixture — and a fixture here can only be reached by lying about the input,
which would convert a correct defensive guard into a test that asserts something
untrue. **Preserving the negative result is what stops the second outcome.** The
reachable `MissingTreeNameTerminator` site — the NUL scan — is separately covered
by `crates/fgit-git-object/tests/tree_entry_refusals.rs`; this row is only about
the overflow arm.

**Non-claim.** This says nothing about whether the guard should exist. Failing
closed if the surrounding derivation ever changes is reasonable, and the guard is
cheap. The claim is narrower: it cannot be entered today, and it must not be
counted as covered.

**Revisit condition.** `parse_tree_entries` stops deriving `name_start` from a
position inside `body` — for example `mode_end` becomes caller-supplied, is
widened from a different integer domain, or the parser is refactored to compute
offsets before bounds-checking them. At that point overflow becomes expressible,
the arm becomes reachable, and it needs a fixture rather than this row.

### NEG-029 — read mode is not distinguishable by latency here (FG-036c)

**Hypothesis.** The four read modes differ enough in served-read latency that a
per-mode ordering is a reportable result.

**Rejected**, at this sample size on this host. Mode-to-mode spread on one cell
was 6–13 ms. The A/A noise floor, measured on the *same* configurations, was
3.1–33.7 ms. A difference that does not clear the floor is not an effect.

**Why this one is worth a row rather than a shrug.** The claim it rejects is
attractive: *Offline is cheapest because it makes no currentness claim.* It has a
mechanism, it matches intuition, and the medians appear to support it — Offline
did measure fastest. An unguarded harness would have reported it, and a reader
would have believed it. The A/A control is the only thing standing between that
story and the artifact.

The floor is measured **per configuration, every run**, because it moved by an
order of magnitude *within* a single run on this shared host. Anything assuming
one global noise figure manufactures effects. fg028c reached the same conclusion
independently for its own latency family, which is corroboration rather than
coincidence: two harnesses, one host, same instability.

**What is reported instead.** Only quantities that are exact rather than timed —
storage amplification (1.0×, byte-identical across 1, 3 and 5 cells),
served-versus-refused per (state, mode), and the `fgit-types` versus `fgit-node`
admission differential. Those carry no noise-floor caveat because they are
counts.

Recorded on bead `frankengit-fg036c-slo-economics-v6n`.

### NEG-030 — no capacity model is supportable on this host (FG-036c)

**Hypothesis.** Aggregate read throughput can be measured precisely enough here
to locate a stable saturation point and support a capacity model.

**Rejected.** Two sweeps of identical code, twenty minutes apart, put saturation
at concurrency **8** and at concurrency **2**. Inside the second sweep, two
*identical* back-to-back arms returned 95 and 15 ops/s at concurrency 2, and 7
and 93 ops/s at concurrency 4 — spreads of 6.3× and 13× between measurements
that differ in nothing at all.

**Raising the sample count fivefold did not help.** That is the part worth
keeping. The intuition is that more samples average noise away; here the longer
measurement window is *more* exposed to other panes' build bursts, because the
interference is non-stationary rather than independent jitter. Averaging cancels
jitter. It does not cancel a neighbour starting a release build halfway through
your window.

**Cause is deliberately not attributed** between sample size and changing host
load: the two sweeps were not simultaneous, so that comparison cannot separate
them. The consequence is the same either way — the saturation point is set by
host interference rather than by the system under test, so a model fitted to
these points would not be *validated* by them. Fitting one anyway would have
produced a confident curve, a plausible knee, and a number someone would later
provision against.

**The harness is not the problem.** `all_offered_reads_served` stayed true at
every level of both sweeps, so the counts are exact; only the rates move. The
instrument is correctly reporting that it cannot support the claim.

**Revisit** on a quiet or dedicated host, or with the window pinned against
concurrent build load, such that two identical arms agree within a small
fraction of the gain being claimed. The per-level repeat spread is already
recorded, so that condition is checkable rather than a judgement call.

Recorded on bead `frankengit-fg036c-slo-economics-v6n`.

## 5. Integration with agents

Context Packets for architecture/performance work include relevant negative-evidence rows. An agent proposing a known-rejected dependency or mechanism must cite and rebut the row. The system does not block creative reconsideration; it prevents amnesia.

## 6. Retention

Negative evidence is append-only. A row may be superseded by a later result, but it is not deleted or rewritten. Supersession links preserve both artifacts and explain why the conclusion changed.

### 6.1 Supersession is recorded as a link, not as a status

A superseded row **keeps its existing status**. Supersession is recorded in the
row's ledger entry as a link naming three things:

1. the **superseding commit SHA**;
2. the **bead ID** that discharged the clause;
3. the **reason** — specifically, *which* revisit condition was met.

There is deliberately no `superseded` status value. The status column's
vocabulary is shared across every registry that has one (§6.2), and a value
meaningful to exactly one of them would be dead weight in the rest. The stronger
reason is semantic: a status flip reads as *the warning is retired*, and that is
usually false. A row typically names several revisit routes, and discharging one
of them does not make the caution stop applying.

**Worked example — NEG-025, superseded at `091032e`.** Its entry carries
*"Superseded 2026-08-22 by `529b8a7` (`frankengit-s76z`), on the third route"*,
and its status remains `active`. That is correct rather than an oversight: the
row warns against evaluating the Beta recurrence upward from `T(0)` in fixed
point, and that walk still silently returns `0 ppm`. Someone will still reach
for it. One of three named revisit routes was taken; the warning is untouched.

A reader who needs to know whether a caution still binds reads the entry, not
the status column.

### 6.2 Status vocabulary

The status column of every registry admits exactly these values, and no others:

<!-- registry-status-vocabulary:begin -->
- `active`
- `specified`
- `implemented`
- `verified`
- `experimental`
- `rejected`
<!-- registry-status-vocabulary:end -->

This block is **machine-read**. `tools/registry-check` parses it and asserts it
equals the checker's own `is_known_status` set exactly, in both directions, so
the document and the code cannot drift apart. Changing one without the other is
a verification failure rather than a silent divergence.

That pin exists because the drift already happened: §6 promised supersession
while the checker had no way to express it, and nothing compared the two. The
vocabulary lived in exactly one place — the code — with prose beside it that
nobody checked against it. Recorded on bead
`frankengit-negative-evidence-supersession-status-8373`.

### NEG-031 — notes emission fanout shape is not a count function (FG-084)

**Hypothesis.** In pinned git-2.54.0, the shape of a written notes tree
(flat vs 2-hex fanout) is determined by the number of entries: below some
threshold flat, above it fanned. A compatible emitter can therefore pick its
layout from `count` alone.

**Disproven by paired execution.** Two independent pinned-oracle runs on this
host disagree at the *same* count:

- The FG-084 corpus build (`scripts/e2e/oracle/notes_corpus.sh`, incremental
  `git notes add`) produced a **fully fanned** root at 255 entries — about a
  hundred two-hex directories holding one to three leaves each, nested at
  least two levels deep by 257.
- An independent crossing probe (fresh repository, same operation pattern,
  counts 249 through 256) stayed **entirely flat** at every count including
  255 and 256.

Same binary, same pin, same operation, same count — different tree shape.
Whatever the upstream writer keys on (write history, consolidation timing,
internal rebalancing), it is not observable as a function of entry count from
these datasets.

**Consequence.** Any FrankenGit emitter that guesses a threshold would match
one dataset and diverge from the other. Rather than ship a guess,
`FG084-DIV-001` records flat-versus-fanned-at-the-boundary as a **versioned
accepted divergence**: parse equality is asserted byte-exactly against every
captured tree, emission equality is asserted only where both datasets agree
(flat at low counts), and the boundary stays an explicit non-claim until a
dedicated study pins the writer rule.

**Why this row survives.** The attractive claim ("fan out past 256") has a
mechanism, matches folklore, and is *almost* right — which is exactly why a
guessed threshold would have passed a two-point test and shipped. Both
datasets are preserved (`/data/tmp/notes-out-7QoZ/corpus-sha1`,
`/data/tmp/notes-xc-out/crossing.tsv`), and the harness that produced them
(`notes_corpus.sh` + `notes_differential.rs`) re-runs the comparison on any
future oracle pin.

### NEG-032 — an admitted sibling's normal dependency can silently unify a proc-macro into every first-party manifest (sqlmodel-core 0.4.x)

**Class:** dependency. **Status context:** recorded 2026-08-29 at `be60ac19` after the
reality-check constitution-lane investigation.

**What was believed:** admitting a published, registry-sourced sibling crate
(`sqlmodel-core 0.4.1`, FG-093a admission) carries no first-party consequence beyond
the rows admitted with it, because our manifests declare it `default-features = false`.

**What the resolved graph shows:** `sqlmodel-core` requests `asupersync` in
**normal** dependencies with `features = ["test-internals"]` (verified in the packed
manifests of **both** published 0.4.x releases, 0.4.0 and 0.4.1). `test-internals` is
asupersync's private-API/test feature ("NOT for production use") and pulls
`dep:visibility` — a proc-macro crate. One consuming first-party crate
(`fgit-projection`, commit `40afdfef`) is therefore enough for cargo feature
unification to activate `test-internals` for asupersync **workspace-wide**:
`cargo tree --locked --offline -i visibility -e features` renders
`visibility ← asupersync feature "test-internals" ← sqlmodel-core ← fgit-projection`,
and the Cargo.lock asupersync entry lists `tracing-log`, `tracing-subscriber`,
`visibility`. The FG-069 derive guard (GoldLotus ruling 5) then correctly refuses all
8 first-party manifests that declare asupersync directly, and `verify.sh fast` cannot
go green.

**Why it matters:** the derive-macro supply-chain boundary is only as strong as the
weakest normal dependency in any admitted crate. "Published + registry-sourced +
default-features = false" does not bound the transitive macro surface; only reading
the *resolved* graph does (which is exactly what `derive_acquisitions` now does).

**Verified non-fixes (do not retry):** feature choices in our manifests (the sibling's
asupersync edge is unconditional); downgrade (0.4.0 identical); `[patch.crates-io]`
path substitution (violates the no-unpublished-path rule, AGENTS 3.3, and undoes
FG-093a); weakening `derive_acquisitions` (RH-1 gate self-weakening).

**Disposition:** unfixable inside frankengit until the owned sibling republishes.
Tracked as blocked bead `frankengit-sqlmodel-test-internals-defect-o7qc` with the full
upstream-fix specification. The constitution lane stays red on exactly these 8 errors
— an honest, precisely-explained red rather than a laundered green.

**Revisit conditions:** (1) sqlmodel-core (and sqlmodel-frankensqlite if it repeats
the pattern) publishes ≥ 0.4.2 with the asupersync edge moved to dev-dependencies or
removed, and asupersync keeps `visibility` inside `test-internals` — then bump our
manifests, regenerate the lock, re-admit the closure rows, and rerun the lane;
(2) asupersync moves `visibility` out of `test-internals` — same bump-and-verify
path; (3) the checker grows an owned, ledgered exception mechanism sanctioned by a
ruling — then and only then record the edge as an explicit exception instead.

> **2026-11-11 / 2026-12-03 update (`frankengit-root-doctrine-x2mv.4.15`, `x2mv.4.85`):** Revisit condition (1) was discharged when `sqlmodel-core 0.5.0` and `sqlmodel-frankensqlite 0.5.0` dropped the `asupersync/test-internals` normal dependency and converged on `asupersync 0.5.0` / `fsqlite 0.4.10` (`constellation.lock`, [`docs/ASUPERSYNC_AND_FRANKENSQLITE_INTEGRATION_PROFILE.md`](ASUPERSYNC_AND_FRANKENSQLITE_INTEGRATION_PROFILE.md) §1). The historical `0.4.0`/`0.4.1` evidence and `derive_acquisitions` resolved-graph lesson remain retained here append-only so no future sibling upgrade can reintroduce silent normal-dependency proc-macro unification.

### NEG-028 — an ambient, unpinned, or silently downloaded proof assistant can support a FG-041 machine-proof claim

**Hypothesis.** A proof lane that invokes whatever Lean is on `PATH`, downloads a
toolchain on demand, or accepts any checker binary could back a `CLAIM-002`
("machine-checked") row with evidence from an environment nobody pinned — making the
formal-verification claim a function of the host rather than of the repository.

**Why it looked right.** Provisioning proof toolchains on demand is the default
posture almost everywhere else in the ecosystem, the lane's theorems are small and
machine-checked either way, and an unpinned invocation is invisible in the resulting
output: a green `Lean` verdict prints no version, no source, and no checker identity.

**What settled it.** The lane refuses the entire premise instead of managing it:
`proofs/fg041/check.sh` accepts only the installed exact toolchain
`leanprover/lean4:v4.32.0` with the exact checker identity pinned in
`proofs/fg041/toolchain.json`, refuses to run when that toolchain is absent rather
than fetching it, and is required to reject a planted false theorem before any real
claim is trusted. Dependency row `DEP-221` carries the supply-chain side. A proof
claim is therefore reproducible from the repository alone, on any host that has the
pinned toolchain, and a compromised or drifting toolchain turns the lane red instead
of silently re-verifying.

**Consequence.** `fgit-registry-check` may promote FG-041 rows to `verified` only
against artifacts bound to that exact checker; any future proof lane (new theorem
families, new assistants) must clone the same pattern — exact identity, offline
refusal, planted-negative control — or its claims stay below `CLAIM-002`.

**Why this row survives.** The tempting shortcut ("just use whatever Lean is
installed") reappears every time a new proof lane is proposed, and the failure mode
is silent: an unpinned checker still prints green. The row is the review-time
counterexample to reach for.

**Revisit conditions:** only when toolchain supply-chain admission is separately
reviewed AND a replacement checker passes the same offline identity and
planted-false-theorem controls — at which point `proofs/fg041/toolchain.json` and the
row are updated together, never separately.

### NEG-033 — exact delta-search bounds do not remove the cost of unrelated large blobs (x2mv.4.4)

**Hypothesis.** Serving a large pack spends its time in the interior-block
delta search (`perf` of `fg serve` producing the 200 MB x2mv.4.4 clone at
f839fa0c: 48% `BaseDeltaIndex::best_match`, 42% `make_indexed_delta_program`).
Two optimizations that cannot change the emitted plan should remove most of it:
a per-entry fingerprint pre-check (a candidate whose block fingerprint differs
can never match, so its random read of the base is skipped) and a bounded scan
(stop once `program + insert cost of the pending literal run` reaches
`min(target, best program so far, prefix/suffix program)`).

**What the measurement showed.** Both landed in 80e3e08b behind an oracle test
that compares every plan with the pre-change planner. An in-binary A/B
(`writer::tests::delta_search_throughput_against_the_reference`, release, three
rounds, the reference run twice as an A-A control) on 24 unrelated random
1 MiB blobs plus 4 in-place versions in one 32-entry window measured the
reference at 9.78–10.04 s and the bounded planner at 8.54–8.62 s: about 13%.
A first corpus whose seeding produced duplicate blobs showed 2.25×, only because
a perfect delta lets every later candidate stop at once; that number describes
duplicate-heavy data, not this fixture.

**Why the rest cannot be bounded exactly.** For a target that shares no block
with any candidate, no program ever beats the target, so the bound is the
target length and the scan must visit every position to prove it. The remaining
cost is per-position rolling hashing and bucket walks, not base reads.

**Consequence.** Serving large repositories of unrelated binary content stays
slow under COMPRESSED_V2 (the 200 MB clone took ~500 s at 4f465b79). The next
lever changes output: skip a candidate pair when a sampled probe of target
windows finds no indexed block, as upstream Git's size and window heuristics
effectively do. That must be a new, separately identified profile, measured
against COMPRESSED_V2 for pack size as well as time, never a silent revision.

**Revisit conditions:** a proposed sampled-probe profile, or a planner that
reuses stored deltas, measured on real repositories as well as this fixture.

**Follow-up (2026-09-29, frankengit-77qh).** The output-changing lever now
exists as a separate profile, `COMPRESSED_V3` (`git-pack-compressed-v3`), and
serving selects it. It does not use the sampled probe alone. The served-clone
cost that motivated it is the opposite shape: 24 *similar* 13 MB blobs, where
every candidate is a good base and a probe skips nothing. A symbolized `perf`
of that clone at 0b142c15 put 76.5% of CPU in the delta search.

V3 therefore bounds work per target at `max(4 MiB, 4 x target length)` of
scanned bytes. Only when that allowance cannot pay for every window candidate
does it probe (32 samples, every alignment) and spend its scans on the
best-probed candidates. A candidate with a zero score is never scanned.
Wherever the window fits the allowance, V3 plans exactly as V2; an oracle test
asserts this.

Measured in-binary (`writer::tests::bounded_work_profile_throughput`, release,
three interleaved rounds, load ~165-183):
- this fixture: V2 12.9-13.3 s against V3 0.45-0.49 s, with an identical plan
  shape (4 deltas, 300 program bytes);
- 12 similar 2 MiB blobs: V2 3.3-3.5 s against V3 2.0-2.1 s, +5 bytes over
  18.76 MB of delta programs;
- the FG-028c shape (32 shifted `seq` blobs in object-ID order): V2 0.80-0.94 s
  against V3 0.33-0.40 s, +885 bytes of programs.

A first V3 probe asked `best_match`, which measures each match to its end. On
the shifted shape every candidate is a near-copy, so each probe hit compared
about a megabyte, and V3 ran 10x *slower* than V2 (15.2 s against 1.4 s). The
probe now asks only whether one block matches (`BaseDeltaIndex::has_block`),
with an oracle test proving it agrees with `best_match` at every position.
Keep this in mind for any future probe: a probe must be bounded per sample,
never by match length.

This row stays refuted: output-preserving bounds still cannot skip hopeless
pairs. V3 is the separately identified, measured change the consequence
paragraph called for. A planner that reuses stored deltas remains deferred.

**Follow-up (2026-10-30, frankengit-1tl9; partial implementation).** Network
upload-pack now carries raw-basename hints from the already verified visible
tree graph into the existing pack ordering inputs. Recency stays zero; an
object with multiple visible names takes the smallest basename hash. This
keeps related versions in the candidate window without another body read or a
change to disclosure, the profile comparator, delta rules or resource limits.
It intentionally can change served pack bytes from the previous all-zero-hint
inputs. Trusted local export keeps zero hints.

The native `fgit-pack/tests/path_grouping.rs` fixture exercises deliberately
dispersed object IDs, real V5 encoding, exact unpacked identities, reversed
selection order and both hash formats. Its optional A/B/A measurement is a
component experiment, not a whole-repository throughput claim. Selected bodies
are still expanded, read and verified; no persisted pack representation is
reused. The original large-history cold-clone workload and full node integration
remain outstanding, so this follow-up does not close the bead or overturn the
original negative result. See the
[served ordering contract](UPLOAD_PACK_VISIBILITY_AND_TAGS.md#verified-basename-grouping-for-served-packs).

### NEG-034 — thin-pack bases chosen by program length, measured by bytes written, mislead in both directions (frankengit-pazc)

**Hypothesis.** When the client requests thin-pack, letting pack entries delta
against same-path objects the client holds (REF_DELTA) should cut the FG-028c
stale fetch (3 commits behind, 4 shifted 300k-line files) from about a clone's
bytes to the size of its deltas.

**What the measurement showed.** The matched harness (pinned git 2.54,
protocol 1; egress = bytes the fetch added to the stale repository) gave:

| build | pairing | "egress" | wire pack |
|---|---|---|---|
| b1ffbc90 | no thin | 931,928 B | ~932 KB |
| e0caaddb | wanted tip only | 654,465 B | 1,668 B |
| d1a45802 | every sent commit | 1,305,835 B | 1,841 B |

The wire column comes from GIT_TRACE_PACKFILE and a raw pack dissection of
the same fetch. The d1a45802 row made E2E-030 (fetch < clone) fail.

**Why.** Two separate effects.
1. The harness metric counted bytes written. Stock git completes a thin pack
   with index-pack --fix-thin, which appends every base the pack names, whole,
   to the stored pack: about 650 KB per blob base here. So bytes written track
   the number of distinct client bases, not the transfer.
   - The same effect inflates upstream git daemon's fetch number: 1,957,035 B,
     three times its own clone.
2. d1a45802 chose client bases by program length alone. A REF_DELTA entry also
   carries the 20-byte base ID, so middle versions took thin deltas one byte
   shorter than in-pack ones. Each such entry got larger on the wire, and each
   named another base that the client then stored whole.

**Consequence.**
- The planner now compares effective length, program plus base ID. A client
  base must beat the best in-pack choice by more than the ID, so middle
  versions chain in-pack and only a path's chain root goes thin.
- The driver records wire_pack_bytes, and the harness gates the transfer on it
  with a declared bound (E2E-036).
- E2E-030 stays on bytes written: a thin fetch's stored cost includes its
  bases, whatever crossed the wire.
- Measured after the fix, in the matched lane (pinned git 2.54, protocol 1,
  5 samples per variant, exact across samples; fg 77a0c0f3 sha256 143350ca,
  driver fb32c305):
  - fg clone: 933,177 B on the wire, 935,871 B written, in both builds;
  - fg fetch: 930,515 B on the wire before (99.7% of clone), 1,818 B after
    (0.19%); written drops from 931,927 to 654,591 B;
  - upstream git daemon for comparison: fetch 1,899 B on the wire, its
    "1,957,034 B egress" being fix-thin bases; clone 639,823 B.
  - E2E-036 (wire <= 10% of clone) fails on the b1ffbc90 binary and passes on
    77a0c0f3; E2E-030 passes on 77a0c0f3.

**Revisit conditions:** a planner that prices distinct client bases by the
whole object the client must store, or a harness metric for client storage
growth.

### NEG-035 — a fresh index is not a faster single ancestry query (x2mv.4.36)

**Hypothesis.** Dense parent adjacency and generation pruning justify building
a new commit-ancestry index for every single fast-forward ancestry check.

**Disposition: REFUTED for the recorded cold synthetic workloads.** At
`0f3dea1ef5f8262b01d7f36480f19a973c512ffb` (`fgit-diff` subtree
`ddcd54e58c79f2d51816ffa06c6b6f57d3da9795`), seven samples per variant on
100,000-commit graphs measured these p50 times, including index construction
and teardown:

| Graph / ancestry answer | Exact parent-walk baseline | Fresh index + query | Candidate/baseline |
|---|---:|---:|---:|
| Chain / true | 46.199 ms | 147.591 ms | 3.195× |
| Chain / false | 10.474 ms | 112.967 ms | 10.786× |
| Merge-heavy / true | 12.461 ms | 122.505 ms | 9.831× |
| Merge-heavy / false | 60.963 ms | 147.418 ms | 2.418× |

**Mechanism and scope.** The walk can stop early or visit only the descendant
history. A fresh index discovers and validates the complete union closure,
builds dense adjacency, detects cycles, and computes every generation before
its first query. Reused-index negative queries needed only one visited commit
and zero examined edges, but that excludes the construction cost. No persistent
production index exists to amortize it across requests. The ancestry baseline
validates endpoints and walked parents; this is not an equal-preparation or
end-to-end native admission comparison. Seven shared-host samples and their
A-A controls are descriptive evidence, not a tail-latency guarantee.

**Consequence.** Native fast-forward admission retains its existing exact,
checkpointed walk after complete native closure verification. Merge and squash
admission share a request-owned index for two ancestry queries, without a
performance claim for that integration. A narrower measured gain remains:
cold all-best merge-base p50 improved from 335.261 to 151.316 ms on the chain
and from 435.700 to 140.133 ms on the merge-heavy graph. Every benchmark answer
matched its oracle; this row records a performance loss, not semantic drift.

**Evidence.** The full
[raw campaign](evidence/ancestry-index-2026-10-12.ndjson) retains all 168 samples,
source/toolchain/host provenance, A-A arms, p95/p99 summaries, and the successful
terminal denominator. [Implementation and reproduction details](COMMIT_ANCESTRY_INDEX.md)
identify the in-memory inputs, validation scopes, exclusions, and unimplemented
production cache/CLI evidence. CPU time and total memory were not measured.

**Revisit when** an independently source-bound reusable index, an incremental
publication-maintained index, or a lower-cost exact construction algorithm is
available. Measure native fast-forward admission with current object
availability, cancellation, and all existing verification work included;
retain raw baseline/candidate/A-A samples and include cold misses as well as
cache hits. A warm-only microbenchmark does not discharge this condition.

### NEG-036 — charging a cached base's whole chain on every hit refuses ordinary histories (frankengit-z6rb)

**Hypothesis.** Charging each cache hit the entry's cumulative `logical_work`
(the full chain that originally built it) bounds delta reconstruction work, so
"caching cannot turn a work refusal into success", without refusing ordinary
repositories.

**Disposition: REFUTED.** The charge is quadratic in chain length (the sum of
depth x size), while the resolver's real work with its cache is linear: each
object is reconstructed once and copied out of the cache on later hits.
Ordinary histories crossed the 256 MiB `max_delta_work` default:
- 80 revisions of a 120 KB file repacked at Git's default depth 50: `fg import`
  refused with `DeltaWorkLimit { attempted: 272720564 }`, and the same history
  pushed was refused (`DeltaBudgetExceeded`). That is the Tier A delta corpus,
  in both formats, at 878e4958 and e2ced51a.
- A 50-deep chain of 240 KB objects: the old model charged 269,417,258 and
  refused. The real work is a few MiB.

**Replacement.** `max_delta_work` is charged the work actually performed: bytes
copied or inserted while reconstructing, plus bytes copied out of the cache on a
hit. The charge stays a deterministic function of the pack and the limits: the
cache fills in resolution order up to `max_cached_bytes` and never evicts, and
an object that did not fit is re-resolved, and re-charged, each time. A
cacheless replay of the same chain still does quadratic work and is refused, by
the expansion bound under the defaults and by the work bound when that is
lifted (the twin in `an_ordinary_edit_chain_fits_the_default_work_budget_and_a_cacheless_replay_does_not`).

The old model also under-charged in the other direction. A hit on a base object
charged that object's reconstruction work, which is zero, so a hot base copied
once per delta was free. Measured on the old resolver (c9eb8039) with
`every_copy_of_a_cached_base_is_charged_so_a_hot_base_cannot_amplify_work`:
eight full copies of a 64 KiB base were charged 233 units in total. The
real-work charge counts each copy and refuses thirty-two of them under a 1 MiB
budget. The cost of that fix: a pack in which many deltas each keep a small
part of one large base is now refused sooner than before, because every copy
of the base is real work this resolver does. Applying deltas to the cached
bytes in place, without the copy, would remove that cost; it is not
implemented.

**Revisit when** a resolver path can do more real work than it charges (for
example cache eviction that re-resolves without charging), or a pack is shown
that amplifies real work beyond what the real-work charge refuses.

### NEG-037 — charging every lookup's linear scan refuses any pack over ~16k objects (frankengit-eq4h)

**Hypothesis.** Charging `max_delta_work` one unit per pack object scanned, on
every offset, id and fanout lookup, bounds resolver work without refusing
ordinary packs.

**Disposition: REFUTED.** Every lookup scanned the whole object list, and it
continued past a match to detect duplicates. Resolving each object of an
N-object pack therefore charged at least N^2 through the one operation-wide
budget that `fg import` and the receive validator share. Measured with a
release `fg` at d376cb0d, one commit of N one-line files, `git repack -adq`:
- 14,072 objects imported in 272.8 s;
- 18,092 objects were refused after 3.8 s with
  `DeltaWorkLimit { attempted: 268435457, limit: 268435456 }`.
That shape has no deltas at all, so no repository over about 16.4k objects
could be imported whatever it held. In unit form, 50,000 objects resolved
in pack order are refused with the same error on the old resolver.

**Replacement.** `ScalarResolver::new` sorts an offset index, an id index and
a fanout index once. Each lookup is a binary search charged its bit length
(16 for 50,000 objects). The answers equal the scan's, checked against it on
200 generated slices that include duplicate offsets, duplicate ids and fanout
collisions. A duplicate is still refused only when its key is looked up. The
receive validator also stopped finding each resolved object by scanning the
object list, which made every pass quadratic in CPU.

**Revisit when** a lookup path walks the pack per probe again, or a probe is
shown to charge less than the work it performs.

### NEG-038 — sealing an import batch on several threads does not shorten an fsync-bound import (frankengit-pc9g)

**Hypothesis.** SHA hashing on the main thread (about 48% of `fg import`'s
main-thread samples at 1574a9d5) is on the import's critical path. Verifying
each batch's custody bytes and sealing their envelopes on up to eight threads,
with identical output, therefore shortens the import.

**Disposition: REFUTED on this host's disk (ext4 on NVMe); it holds only where
durability is nearly free.** The candidate split each batch into contiguous
shares of about equal bytes and kept the first refusal in object order, so
batches, envelopes and refusals equalled one-at-a-time sealing (six planted
negatives caught). Release-perf builds of 7ab43fc3 (A) and A plus the
candidate (B), each built in its own target directory, alternated three times
at load 7-20:
- charmed.git (7,566 objects, 532.5 MiB expanded): A 15.5-16.8 s, B 15.3-16.1 s;
  user CPU 9.2-9.5 s for both.
- A 1,200-commit corpus (4,800 objects): A 3.31-3.48 s, B 3.34-3.47 s.
- With every fsync of a batch already concurrent (the replacement below, S),
  adding the candidate changed nothing: charmed 13.1-13.5 s against
  12.8-13.7 s, the corpus 1.76-1.84 s against 1.78-1.80 s.
- Control with the node on tmpfs, where fsync is nearly free: charmed A
  11.3 s, B 8.8-9.0 s (-21%); the corpus 0.54 s for both.
- gdb samples of the main thread during a charmed import (0.1 s): B moved
  hashing off it (32% of samples to 16%; the rest is the graph walk's identity
  hash), while its waits in `publish_staged_batch` on the previous batch's
  fsyncs grew from 35% to 48%. One sample waited for a sealing thread.
- Every pair stored byte-identical objects once each node's namespace was
  normalized (with an A/A control), and the receipts matched.

Hashing the next batch already overlaps the previous batch's fsyncs
(frankengit-ai60), so finishing it sooner only lengthens that wait. The
candidate was not landed.

**Replacement.** Every staged file of a batch now syncs on its own thread, so
all of a batch's fsyncs share journal commits, where 32 threads each ran up
to eight in sequence (fgit-object-fabric `MAX_SYNC_THREADS`, commit 18672988). With identical
stored bytes, alternating three times against A: the corpus 3.60-3.81 s to
1.76-1.97 s, charmed 16.4-17.7 s to 13.7-14.9 s, and a stock push of one
24,000-file commit over git:// 16.3-17.0 s to 8.2-8.8 s. System CPU rose by
25-55%; user CPU did not change.

**Revisit when** durability no longer bounds a batch on the target disk, for
example once a batch becomes one durable unit (frankengit-pc9g). The tmpfs
control shows hashing is then on the critical path for repositories of large
objects again.

### NEG-039 — one fsync fence over a whole 1,024-object batch needs 1,024 descriptors (frankengit-pc9g)

**Hypothesis.** A push spends much of its wall time on per-batch durability
fences: each 256-object placement batch syncs its staged files, links them
and syncs about three directories (roughly 7 ms each). Raising the batch to
1,024 objects, with every staged file of the batch synced concurrently as one
fence, shortens a large push with identical stored bytes.

**Disposition: REFUTED as built; the time saving holds, the descriptor cost
does not.** Release-perf builds of ed8bbf62 (A) and A with 1,024-object
batches and 1,024 sync threads (B), alternated three times on this host
(soft `RLIMIT_NOFILE` 65,535):
- A stock push of one 24,000-file commit over git://: A 7.8-8.2 s, B 6.0-6.2 s.
- A 1,200-commit import (4,800 objects): A 1.52-1.62 s, B 1.27-1.53 s.
- Stored objects were byte-identical and the receipts matched.

But B kept every staged file of a batch open until its fence. Under the
common 1,024 soft limit (`ulimit -Sn 1024`), B refused the same push as
`[remote rejected] (object graph failed validation (EvidenceInvalid))` after
1.4 s, while A admitted it in 8.3 s. The import's overlapped form
(frankengit-ai60) holds one batch open while the next is staged, so it would
need twice as many.

**Replacement.** The blocking placement batch is 1,024 objects (receive
stages up to 1,024 objects and 32 MiB), but staged files are written and
synced in groups of 256 and closed before the next group, so a batch never
holds more than 256 staged descriptors. Linking and the directory syncs stay
once per 1,024 objects. The overlapped import form keeps its 256-object cap.
Alternated four times against A at load 3-8: the 24,000-file push 8.8-9.9 s to
7.6-8.0 s (mean 9.2 s to 7.8 s), the import unchanged, stored bytes identical.
The push also succeeds under `ulimit -Sn 1024`. A fabric test reads
`/proc/self/fd` and asserts that a full batch never holds more than 256 staged
files open.

**Revisit when** a batch becomes one durable unit (one file per batch), so
there is one descriptor per batch rather than one per object.

### NEG-040 — a single writer permit held over validation and staging serializes concurrent pushes (frankengit-root-doctrine-x2mv.4.9)

**Hypothesis (the x2mv.4.27 end state).** One writer per process
(`MAX_CONCURRENT_WRITERS = 1`), taken after ingress and structural quarantine,
makes concurrent writers deterministic at an acceptable cost. Under the permit
the node selects its basis, validates and stages the pack, then admits it.

**Disposition: REFUTED as an end state for concurrent pushes; the
determinism it bought is kept.** Release-perf fg of db023d86 (A), git:// with
stock git 2.56. N clients each push a new branch with 1,000 unique files on a
shared root, all started together (`fg serve --continuous --max-in-flight 16`).
Three runs per N:
- N=1: 0.4-0.5 s.
- N=4: total 1.2-1.3 s; the last push 1.2-1.3 s.
- N=16: total 4.9-6.1 s; per-push latencies step by about 0.3 s, p50
  2.4-2.7 s, slowest 4.9-6.1 s.

About 0.3 s of a 0.5 s push is serialized. For one 24,000-file push,
/proc/<pid>/io sampling puts staging (staged-file writes, grouped fsyncs,
links) at about 80% of the 7.4-8.0 s, all under the permit.

**Replacement.** A receive that finds the permit busy pre-stages while it
waits: it runs the production validator against the basis current then, over
a borrowed quarantine (`ReceiveQuarantine::speculate`), and discards every
result. The authoritative handoff under the permit still selects its basis
after admission and decides exactly as before; it finds the objects placed and
re-verifies them instead of writing and syncing them. A receive that finds a
free permit runs exactly as before. Alternated three times against A (B):
- N=1: 0.4-0.5 s, unchanged.
- N=4: total 0.9-1.0 s.
- N=16: total 2.6-3.4 s (mean 5.4 s to 2.9 s); slowest push 2.6-3.4 s;
  about 0.11-0.15 s serialized per push.
- The N=16 nodes stored byte-identical objects (16,130 files, namespace
  normalized), and every ref landed in every run.
- Load rose to 114 from other processes during the last rounds.

**Revisit when** the remaining in-permit work (re-verifying placed objects
and the head CAS) dominates contended pushes, or when a flat combiner is wired
into cross-session admission. Measure it against this baseline.

### NEG-041 — retained u32 back-distance links regress small-member compression (frankengit-1tl9 / frankengit-g4a9)

**Hypothesis.** Retaining a DEFLATE matcher's heads and a compact ring of
`u32` back-distance links across blocks removes enough allocation and history
rehashing to improve compression with identical match decisions and work.

**Disposition: REFUTED for the first implementation.** The unpublished first
rolling-index variant used per-position range validation and back-distance
conversion. It passed member-byte/scalar conformance but regressed a 4,096-byte
text member repeated 2,000 times: pooled A1/A2 median elapsed **33.2965945 ms**
versus B **41.839618 ms** (**+25.66%**), process CPU **35.7905 ms** versus
**48.0620 ms** (**+34.29%**). A/A wall median spread was **4.04%**. B's fastest
sample, **38.341471 ms**, was slower than the slowest baseline, **37.640037 ms**;
all five B trials lost to both paired controls. All samples had 9,984 KiB peak
RSS, so there was no observed process-memory benefit on this workload.

**Source and scope.** A1/A2 use the native deflater at immutable baseline
`d98eb110a9fce6306627302f7561f3c3986294c1`; B is that deflater plus the unpublished
`u32`-distance rolling-index attempt, not any later absolute-`usize` or pruned
variant. Host: AMD EPYC 9V74, x86_64 Linux 6.18.55; pinned
`nightly-2026-08-31`. Both rlibs and the identical public probe were built
directly with `rustc --edition=2024 -C opt-level=3 -C debuginfo=0`, default
codegen settings and no LTO. These are not Cargo release/LTO measurements.

The probe repeats the bytes `the quick bounded repository object\n` to 4,096
bytes before starting its timer. Each timed iteration constructs a fresh
`Deflater` with `GIT_OBJECT` limits and `FIXED_OR_STORED`, pushes the input,
finishes and drains output through `black_box`. Five trials each use fresh
processes in A1/A2/B order on even trials and B/A2/A1 on odd trials. CPU below
is process user + system time; peak RSS also covers the whole process, including
setup and reporting outside the codec timer. Every sample reports cumulative
output length 156,000 bytes and work 16,422,000 units. Those timed fields and
passing member-byte oracles are distinct from a raw cross-process byte comparison.

| Trial | Arm | Codec elapsed, ms | Process CPU, ms | Peak RSS, KiB |
| --- | --- | ---: | ---: | ---: |
| 0 | A1 | 28.852220 | 34.366 | 9984 |
| 0 | A2 | 34.925417 | 36.733 | 9984 |
| 0 | B | 41.839618 | 48.062 | 9984 |
| 1 | A1 | 36.819244 | 37.759 | 9984 |
| 1 | A2 | 33.041166 | 35.839 | 9984 |
| 1 | B | 50.020799 | 46.277 | 9984 |
| 2 | A1 | 32.205265 | 35.742 | 9984 |
| 2 | A2 | 32.217046 | 29.844 | 9984 |
| 2 | B | 46.863188 | 50.417 | 9984 |
| 3 | A1 | 31.309624 | 46.952 | 9984 |
| 3 | A2 | 33.552023 | 31.298 | 9984 |
| 3 | B | 38.341471 | 45.974 | 9984 |
| 4 | A1 | 37.640037 | 46.762 | 9984 |
| 4 | A2 | 36.749523 | 34.719 | 9984 |
| 4 | B | 40.545683 | 51.868 | 9984 |

**Follow-up: the final pruned-usize variant was also rejected and unshipped.**
It replaced back-distances with absolute predecessors, checked recording runs
once, added a literal fast path and exact first-final allocation, and pruned
expired heads/history links at each block boundary. Its unpublished source
SHA-256 was `76226eb40ec770991fe53f0ffef2f749c14f1b8cd21f7e131b5964764267a239`.
The public pack control was `6aff7387e91c277e76b658aee6a4bfb0406f097b`, which
retained the original deflater. Five A1/A2/B trials of seven cases (105 samples),
using Cargo release opt3, fat LTO, one codegen unit, panic abort and stripping,
gave these pooled-baseline versus candidate observations:

- Twelve unrelated 1 MiB objects: 563.245 to 704.536 ms (**+25.09%**), process
  CPU 619.840 to 766.709 ms (**+23.69%**), A/A wall spread 1.74%.
- Two unrelated 8 MiB objects: 883.450 to 996.877 ms (**+12.84%**), process
  CPU 986.396 to 1086.391 ms (**+10.14%**), A/A wall spread 1.97%.
- Two 8 MiB text objects did improve 20.45% in wall time. A separate fat-LTO
  codec probe on 1 MiB repetitive text improved 37.57% in wall time and 37.11%
  in CPU. Neither compensated for the public writer's unrelated-data losses.

Every timed pack case preserved its length, checksum and delta count. All
codec output lengths/work totals matched. The prototype passed 64 deflate tests
with 0 failures and 1 ignored, plus strict all-target deflate Clippy; those
tests were part of the rejected prototype, not shipped test coverage. The
[experiment record](ROLLING_DEFLATE_MATCH_INDEX.md) retains all 105 pack and
45 final LTO codec elapsed samples, process CPU/RSS scope, compiler/source/
binary identities and equivalence limits. This follow-up does not erase the
first u32 failure or combine measurements from the different implementations.

**Revisit when** a changed mechanism removes the complete writer's regressions
and demonstrates small-member behavior and public pack construction together,
with baseline, candidate and A/A controls. A repetitive-text codec improvement
alone is insufficient. The original deflater was retained; after restoration,
the shipped pack/deflate suites at `6aff7387` passed 341 tests with 0 failures
and 10 ignored across 40 targets. No full-node, transport or real-repository
clone improvement, or completion of `frankengit-1tl9`, follows from this work.

### NEG-042 — Equal file timestamps establish unchanged streamed content

**Rejected.** At `24c95101ccdbb2712fc389b143d08ffcc4a049b7`, Node 26.8.1 on
Linux, the complete browser contract campaign accepted an overwrite of the
already-hashed first byte in `bundle-attestation-stream.test.mjs` where the
unchanged refusal test required `attestation_file_changed`. Nanosecond timestamp
fields do not imply that every intervening write has distinguishable metadata.
The first failed campaign remains retained at
`/data/tmp/frankengit-gap-work-20261030/browser-contract-with-chrome`.

The focused regression keeps actual file reads/writes and freezes only observed
mtime/ctime fields: the original signer, authenticator and authenticated copier
all incorrectly succeed, while their unchanged-content twin succeeds correctly.
The correction compares complete SHA-256 traversals through the same descriptor
and retains EOF/path/metadata checks at both boundaries. It reuses one 64 KiB
buffer and the original cancellation/deadline budget, with a second traversal's
data I/O and hash cost counted explicitly. Tests stop inside that traversal and
retain the existing greater-than-1-GiB independent-digest/memory case.

This is bounded regression evidence, not proof that two matching reads establish
an atomic snapshot. The operator must still provide a quiescent filesystem;
arbitrary concurrent writers remain outside the profile. Canonical attestation
bytes and signature scope do not change. Revisit the extra traversal only with
an admitted immutable input/snapshot primitive that preserves this content and
ownership boundary. Owner: `frankengit-attestation-content-consistency-i3ex`;
reproducer and permitted twins: `tests/browser/bundle-attestation-stream.test.mjs`.

### NEG-043 — Interior-block delta search caused the ~15.5 s clone latency regression (`frankengit-1n25` / `frankengit-x7ja`)

**Disproven by profiling and A/B isolation at `a1e203c108f79ba872272fd9c8b233ed3f829fae`.** After `frankengit-x7ja` restored compressed delta serving (cutting clone egress ~42x), FG-028c clone wall latency rose to 15.46–15.51 s (~15.2 s CPU) and fetch latency to ~14.8 s. The initial hypothesis blamed `DeltaSearch::IndexedBlocks`. Profiling a served clone instead attributed ~79% of CPU cycles to per-unit cancellation polling inside `fgit-deflate`: charging one work unit per literal byte and match-chain step polled both the transport session deadline (`Instant::now`) and the Asupersync budget context (`TimerDriver::now`), driving millions of dual-clock reads per multi-megabyte object. Decoupling the exact per-unit work counter from cancellation polling (probing once per `DEFLATE_CANCELLATION_PROBE_UNITS = 16_384` units plus at each `push`/`finish` entry) cut clone latency from 15.5 s to 2.31 s (**6.7x**) and fetch latency from 14.8 s to 1.70 s (**8.7x**) with byte-identical 935,531 B packs (`scripts/e2e/suites/benchmark/perf_baseline.sh`, pinned Git 2.54.0). Revisit delta-search cost only on profiles taken *after* clock-poll amortization (`NEG-033`).

### NEG-044 — Charging `max_total_expanded_bytes` on cached delta-base hits bounds decompression bombs cleanly (`frankengit-rpqx`)

**Refuted at `100eec199dd9ac630efea7df1fdd6a72d8b9f0db`.** In `crates/fgit-pack/src/delta.rs`, `CachedResolver` charged `add_expanded` on every `resolve_object` call including cache hits. During quarantine validation (`quarantine_validator.rs`), where retained entries share one `ResolutionBudget`, a delta base referenced across a chain was re-charged once per child delta: an 85,422,744 B unique-content push (16 blobs across 4 commits) was accounted as 150,902,152 B and refused with `PackError::TotalExpandedLimit` under the 128 MiB ceiling. `max_total_expanded_bytes` bounds unique inflated object bytes, whereas reconstruction effort is bounded separately by `max_delta_work` (still charged on cache hits). Charging each offset's expanded size once on first resolution eliminated the false refusal while preserving aggregate bomb defense. Revisit if cache eviction ever re-inflates an evicted entry from compressed pack bytes.

### NEG-045 — A fixed 300 s wall-clock receive deadline bounds abusive clients without aborting valid large pushes (`frankengit-asb8`)

**Refuted.** `GitDaemonSessionDeadline` (`GitDaemonSessionTimeout::DEFAULT = 300 s`, started at socket accept) and downstream fixed 300 s receive-processing caps abort legitimate large initial pushes whose inflate, delta-resolution, and authority-seal work exceeds 300 s under host load, surfacing mid-seal ambiguous cancellation or non-diagnosable refusals (`PUSH-038/039/042/045` observed during batch verification at `14ce0fa1` even after outer wire-envelope scaling in `73cadd59`). Receive deadlines must scale deterministically with admitted work budgets across every processing stage and refuse before transmission/seal with typed budget diagnostics.

### NEG-046 — Forcing `blake3/pure` (`DEP-220`) eliminates `cc`-assembled native objects from the workspace (`DEP-182` / `DEP-262`)

**Disproven by build-script native-linkage inspection (`frankengit-audit-native-linkage-l0xt` at `e8dbdf17` / `14ce0fa1`).** After `DEP-220` forced pure-Rust `blake3 1.8.7`, `DEP-182` (`cc 1.4.3`) recorded `absent_after_forced_pure`. Once `enabled_macros.rs` was updated to read `nightly-2026-08-31`'s `build/<pkg>/<hash>/run/stdout` layout, fresh builds showed `psm 0.1.32` (`DEP-262`, reached via `fsqlite-core 0.4.10 -> stacker 0.1.25 -> psm 0.1.32`) invoking `cc 1.4.3` to assemble and link architecture-specific stack-pointer probe stubs (`psm_s`). Reconciled on `2026-11-11` via Owner Decision D4 as an explicit constitutional carve-out in [`DEPENDENCY_AND_MEMORY_SAFETY_CONSTITUTION.md`](DEPENDENCY_AND_MEMORY_SAFETY_CONSTITUTION.md) §5 and `registries/dependency_policy.tsv` (`DEP-182`, `DEP-262`). Revisit when `fsqlite-core` replaces `stacker`/`psm` or Rust stabilizes a safe stack-probe primitive.

### NEG-047 — The retained October pack requires higher resource limits

The 45,661-object pack for tip `1dc3bcba` occupied 33,636,244 wire bytes (SHA-256 `e862b41649a011b7d1c4d29fca56b99aac45c449fd28adece53bc9abb2473831`). Its 94,683,357 inflated entry-program bytes fit the 128 MiB parser limit. During ordered restoration at `441103e9`, repeated reconstruction of evicted OFS bases exhausted the 8 GiB work limit at entry 35,254. At `a13cb73e`, expiring each base after its last direct child brought actual reconstruction to 5,737,503,425 bytes with the same work limit and 64 MiB resident allowance. All 45,661 typed headers and 5,349,966,674 payload bytes matched stock Git 2.54.0. This observation covers this ordered OFS pack. Revisit when a mixed REF/OFS pack, unordered reader, or different live-parent distribution exhausts the same limits. [Resolver](../crates/fgit-pack/src/delta/ofs_restoration.rs)

### NEG-048 — Conservative whole-object ATP-Git (`ConservativeInterimV1`) beats standard Git bundles on wire bytes across small and incremental single-peer transfers (`frankengit-root-doctrine-x2mv.4.22`; revisited for networked compact delta-segment `FGATPI02`/`FGATPP02` under `frankengit-root-doctrine-x2mv.4.88`)

**Disproven for `ConservativeInterimV1` (`FGATPI01`/`FGATPP01`) on single-peer local transfers (`crates/fgit-node/tests/atp_transfer.rs` and `scripts/e2e/suites/transport/atp_transfer_e2e.sh`); overcome on wire bytes for 520-commit incremental histories by networked compact v2 (`FGATPI02`/`FGATPP02`) (`frankengit-root-doctrine-x2mv.4.88`), while wall-clock latency on debug builds, tiny-repo v1 overhead, and thin-pack smart-protocol comparisons remain open boundaries.**

- **`ConservativeInterimV1` (`FGATPI01`/`FGATPP01`, `frankengit-root-doctrine-x2mv.4.22`):** Wired onto real `OneNode` storage and `fg bundle atp-*` with bounded `fgit-deflate` compression and `fgit-statistics` fallback gating, conservative ATP-Git matches standard transfer byte-for-byte on both SHA-1 and SHA-256 repositories and beats a full bundle on shared-history incremental updates (`3,075 B` vs `4,440 B` on `shared_history_incremental`, with lower end-to-end wall/CPU time `157 ms` / `30` ticks vs `265 ms` / `50` ticks for file-backed incremental bundle import, A/A control `4,440 B == 4,440 B`). However, conservative ATP-Git **loses on total wire bytes** against `IncrementalBundle` (`3,075 B` = `428 B` inventory + `2,647 B` package vs `779 B` incremental pack; real-binary CLI fixture `1,354 B` vs `547 B` on SHA-1, `1,592 B` vs `747 B` on SHA-256) and on tiny cold repositories (`cold_small_random`: `1,563 B` vs `712 B`), because `ConservativeInterimV1` carries an explicit 93-byte `TransferObjectEntry` descriptor per object in the manifest closure plus per-envelope SHA-256 checksums.
- **Revisit under networked compact v2 (`FGATPI02`/`FGATPP02` with basis-tip + optional IBLT inventories, thin + in-segment delta encoding, and single-stream `fgit-deflate`, `frankengit-root-doctrine-x2mv.4.88`):** Measured on live multi-process loopback `fg serve-atp` (2 servers + 350 ms TCP delay proxy) and `fg fetch-atp` (debug `fg` built from clean `43dfe977feb98c45038c5762974277be0eb59996`, `sha256:4fc0855cbe910b68ca83e066203b5650cf65a2d5e1dbcbff942162cd558b57df`, host stock `git version 2.56.1` — suite subsequently migrated to the sandboxed pinned oracle `git-2.54.0` in `dcda3ecc4`, `scripts/e2e/suites/transport/atp_transfer_e2e.sh` run `20261214T021333Z-1856589-dd495100`, 25/25 assertions PASS) across a **520-commit** incremental corpus (`420` shared base commits + `100` incremental commits, `2,610` total objects, `git fsck --strict` and full SHA-256 object/ref parity verified):
  - **SHA-1:** compact v2 ATP-Git = **`26,807 B`** (`184 B` inventory + `26,623 B` delta segment; `27,219 B` total framed RPC bytes including probes/auth; A/A exact `26,807 B == 26,807 B`) vs FrankenGit `IncrementalBundle` `278,499 B` (**10.39× smaller**) vs host stock `git bundle create` `193,120 B` (**7.20× smaller**); winning direct path `PathId(2)` drained the 350 ms proxy loser `PathId(1)` to quiescence in `147 µs`; sustained 6-fault injection alarmed both live `Cusum` and anytime-valid `EProcess` and routed automatically to deterministic `PackFallback` (`5,673,013 B`, `strict_fsck = true`).
  - **SHA-256:** compact v2 ATP-Git = **`35,435 B`** (`196 B` inventory + `35,239 B` delta segment; `35,847 B` total framed RPC bytes; A/A exact `35,435 B == 35,435 B`) vs `IncrementalBundle` `299,756 B` (**8.46× smaller**) vs host stock `git bundle create` `200,288 B` (**5.65× smaller**); 350 ms loser drained in `131 µs`; sustained 6-fault `PackFallback` (`5,810,413 B`, `strict_fsck = true`).
- **Retained negative boundaries and non-claims:** (1) `ConservativeInterimV1` (`FGATPI01`/`FGATPP01`) still loses on tiny single-peer fixtures (`1,354 B` vs `547 B` SHA-1; `1,592 B` vs `747 B` SHA-256). (2) On unoptimized debug `fg`, compact v2 wall-clock (`5,084.2 ms` SHA-1 / `5,361.0 ms` SHA-256; client CPU `1,803.8 ms` / `1,941.4 ms`, server export CPU in separate `fg serve-atp` process) remained slower than `IncrementalBundle` (`4,236.5 ms` / `4,599.1 ms`) and optimized C `git 2.56.1` (`135.7 ms` / `145.0 ms`); `release-perf` throughput/wall benchmarks remain unmeasured. (3) `git bundle create` emits self-contained non-thin incremental packs, whereas compact v2 uses thin deltas against known receiver bases; direct wire comparison against `git fetch` thin-pack smart-HTTP/SSH over large real-world corpora remains open. (4) Network proof covers loopback Asupersync TCP framed RPC only (no WAN QUIC, public-internet TLS, or multi-host swarm claim). ATP-Git therefore remains strictly opt-in (`fg serve-atp`, `fg fetch-atp`, `fg bundle atp-*`) and standard Git transfer remains the default reference.

### NEG-049 — `DUR-016` (`microsegment_v1`) RaptorQ coding beats 3x replication across all local repository shapes (`frankengit-root-doctrine-x2mv.4.10`; revisited for multi-tier `DUR-002` under `frankengit-fg077-raptorq-permeation-2zav.1`)

**Disproven for `DUR-016` (`microsegment_v1`) on tiny repositories and objects above 8 KiB (`crates/fgit-node/tests/storage_maintenance.rs` and `scripts/e2e/suites/repair/storage_maintenance_e2e.sh`); partially overcome on mixed `100 B..2 MiB` repositories by multi-tier `DUR-002` (`adaptive_segment_v1`) (`frankengit-fg077-raptorq-permeation-2zav.1`, `scripts/e2e/suites/repair/raptorq_hardening_e2e.sh`).**

- **`DUR-016` (`microsegment_v1`, `<= 8 KiB` single-tier):** Packing 30 small Git blobs (~300 B each plus tree/commit, `11,115 B` raw object payload) into `microsegment_v1` segments (`21,280 B` canonical microsegment bytes) produces `24,576 B` of RaptorQ symbols (`32,898 B` persisted under `FGRQSG02` with per-symbol secret-keyed MAC tags and framing) vs `33,345 B` for 3x replication — a **2.211x** symbol amplification factor (`beats_3x = true`). However, on a tiny repository with 1 small 64 B blob + tree/commit (`298 B` raw) plus 1 oversized 16 KiB blob, `microsegment_v1`'s fixed `8 × 128 B = 1,024 B` repair symbols plus canonical envelope/index overhead produce `3,712 B` of symbols (`5,300 B` persisted) vs `894 B` for 3x replication (**12.456x**, `beats_3x = false`), and the 16 KiB blob is skipped (`oversized_skipped = 1`) because `MicrosegmentRaptorProfile::MAX_SOURCE_BYTES` is capped at `8,192 B`.
- **Revisit under multi-tier `DUR-002` (`adaptive_segment_v1`, `MediumSegmentV1 <= 68 KiB` at `1 KiB` symbols and `LargeSegmentV1 <= 4.125 MiB` striped multi-block at `16 KiB` symbols with `12.5%` default repair overhead):** On a mixed corpus of 40 small blobs (`200 B..2 KiB`), 8 medium blobs (`16..58 KiB`), 2 large blobs (`512 KiB` and `2 MiB`), plus tree/commit (`2,969,981 B` raw payload, `2,987,021 B` canonical segment bytes across 7 `MediumSegmentV1` + 1 `LargeSegmentV1` segment, `oversized_skipped = 0`), external custody alone produces **`3,496,960 B`** of RaptorQ symbols (**1.177x** external coding amplification) and **`3,522,472 B`** persisted (`FGRQSG02` + per-symbol HMAC + outer SHA-256 = **1.186x** external persisted amplification, protect `1,442 ms`). **Total storage with the primary fabric copy retained** is `2,969,981 B + 3,522,472 B =` **`6,492,453 B` (`2.186x` total amplification)** vs `8,909,943 B` for 3x replication. Note the distinct durability guarantees: 3x replication survives two complete domain losses, whereas primary + external RaptorQ custody survives complete loss of the primary domain plus up to `R` lost symbols per block in the external custody store.
- **Surfaced architectural contradiction (`AGENTS.md` §2):** The bead plan requests `< 1.5x` *total* storage amplification while AC1 requires complete repository recovery from the external failure domain alone after total primary loss. Recovering solely from external custody requires storing at least `K` symbols (`>= 1.0x`) outside primary; while a full unstriped primary copy (`1.0x`) is also retained, total storage is mathematically bounded below by `2.0x` (`2.186x` measured). Achieving `< 1.5x` *total* storage requires an Owner/Architecture decision (for example, serving primary reads from erasure-coded stripes distributed across multiple domains rather than keeping a full primary copy alongside an independent external RaptorQ store).
- **Retained negative boundary:** Tiny repositories below ~1 KiB total payload still exceed 3x replication under `DUR-016`, and single objects larger than `LargeSegmentV1`'s `4.125 MiB` ceiling (`MAX_SEGMENT_SOURCE_BYTES`) remain skipped (`oversized_skipped`, with a stderr warning in `fg repair protect`) under the unstriped 2-domain `DUR-002` (`adaptive_segment_v1`) profile rather than silently truncated.
- **Revisit resolution under `DUR-002-STRIPED-V2` (`frankengit-738g`, preserving the historical unstriped `NEG-049` disproof above):** Separating the two profiles resolves both the `< 1.5x` total-storage contradiction and the `> 4.125 MiB` uncoded large-blob gap without weakening the 2-domain unstriped accounting:
  - Under systematic `(k=6, m=2)` multi-domain striping across 8 strictly distinct failure domains (`DUR-002-STRIPED-V2` / `striped_km_v2`, `crates/fgit-raptorq/src/striped.rs`, `crates/fgit-node/src/storage_maintenance/raptorq_repair/striped.rs`), `4 MiB` chunks subdivided into `1 MiB` sub-blocks (`T = 16 KiB`, `K = 64`, `13` repair symbols per repair shard) achieve **`< 1.45x` (`~1.41x`) total persisted storage** across all 8 domains (including `FGRS0001` headers, per-symbol keyed MACs, and `m + 1 = 3` replicated `FGCM0001` `ChunkedRaptorQManifest`s) while recovering byte-identically from ALL `C(8, 2) = 28` simultaneous 2-domain erasures (and refusing 3-domain erasures fail-closed) under `<= 16 MiB` bounded decode scratch.
  - Objects exceeding `4.125 MiB` (`8 MiB`, `10 MiB`, `20 MiB` verified across SHA-1 and SHA-256 in `crates/fgit-raptorq/tests/striped_chunked.rs`, `crates/fgit-node/tests/raptorq_striped_large_blob.rs`, and `scripts/e2e/suites/repair/raptorq_striped_large_blob_e2e.sh`) are encoded into deterministic `4 MiB` chunks bound by a domain-separated SHA-256 Merkle root, native Git OID, and strong SHA-256 payload digest inside `ChunkedRaptorQManifest`, with zero `oversized_skipped` objects up to `16 GiB` (`4096 × 4 MiB`).
  - **Retained non-claim:** Historical unstriped 2-domain `DUR-002` (`adaptive_segment_v1`) still carries `>= 2.1x` (`2.186x` measured) total storage when a full primary copy is retained alongside external custody; tiny `< 1 KiB` single-object repositories still carry fixed framing/header overhead; and distinct local directories on one physical `st_dev` are refused fail-closed unless explicitly opted into `non_claim = "logical_domain_test_only"`.
- **Correction (`frankengit-default-repair-protection-fkbd4`, 2026-12-26):** the two totals above are not comparable. `2.186x` includes the store's own copy of every object; `~1.41x` counts only the pieces, although the store keeps its own copy in that profile too. Counted the same way the repair data costs `1.19x` against `1.41x`, so `(k=6, m=2)` needs more disk than one set of repair data, not less. "Resolves the `< 1.5x` total-storage contradiction" therefore holds only for a store that would drop its own copy, which FrankenGit does not do. The gain of the striped profile is another one: it survives the loss of two folders together with the store, and it covers objects above `4.125 MiB`.
- **Correction (`frankengit-vryi7`, 2026-12-26):** recovery from every tolerated loss held for the tested sizes, not for all. The layout leaves at least `K + 2` symbols, but the readers gave up when the first `K` of them had no solution. Over all block sizes from 1 to 128 symbols and the default layouts for 3 to 18 folders, 622 of 142,976 tolerated losses were refused; in `(k=6, m=2)` the loss of a single folder was enough for blocks of 70, 92 and 93 symbols. The stored pieces were correct. Since `95c556aff` a reader goes on with the next symbol, and `crates/fgit-raptorq/tests/striped_chunked.rs` tries every one of these losses (9 to 18 folders with `--ignored`): none is refused.

### NEG-050 — Adaptive e-process authority-CAS retry backoff (`1..=256 ms` candidate vs `2..=512 ms` fixed fallback) improves live single-node concurrent-writer loser latency tails or total store attempts (`frankengit-root-doctrine-x2mv.4.37`)

**Disproven on live single-node HTTP concurrent-writer campaigns (`scripts/e2e/suites/statistics/adaptive_authority_retry.sh`, `release-perf` `fg`, 4 interleaved runs: `fixed-1`, `adaptive-1`, `fixed-2`, `adaptive-2`; Linux x86_64, `nightly-2026-08-31`, stock Git `2.56.1`).** Sharing one `Arc<SharedAdaptiveRetryController>` across `OneNode` and its pooled `NodeLanes` children wires `fgit-statistics` directly into live `fg serve-http` traffic with `--authority-retry-policy adaptive|fixed`, emitting complete `AGENTS.md §8` `statistical_policy_epoch` JSON records and `authority_retry_summary` counters on drain. Across all four runs (`38,346` total whole-transaction store attempts), terminal decision classes were 100% identical (1 push winner / 7 typed rejections, 1 edit winner / 7 typed 409s, 8 comments / 0 refused, 8 additive labels / 0 refused, 0 unknown outcomes, restart & lost-reply recovery intact), and **zero transient store retries occurred in any run** (`total_retry_attempts = 0`, `contended_observations = 0`):

- **Baseline / A-A (`--authority-retry-policy fixed`):**
  - `fixed-1`: `9,586` store attempts (`0` retries, `20` non-blocking stats `try_lock` drops); all 14 losers (7 pushes + 7 edits): `min 29.690 ms`, `p50 102.665 ms`, `p95 263.480 ms`, `max 281.790 ms`; raw ms `[29.69, 41.645, 52.586, 64.806, 77.849, 88.763, 102.665, 146.835, 167.924, 191.908, 215.655, 237.976, 263.48, 281.79]`.
  - `fixed-2` (A-A): `9,586` store attempts (`0` retries, `14` drops); all 14 losers: `min 30.240 ms`, `p50 103.671 ms`, `p95 266.082 ms`, `max 288.595 ms`; raw ms `[30.24, 42.518, 53.701, 66.431, 78.513, 89.066, 103.671, 148.251, 170.441, 195.316, 216.91, 241.022, 266.082, 288.595]`.
  - Pooled `fixed` (28 samples): `p50 146.835 ms`, `p95 281.790 ms`, `max 288.595 ms`.
- **Candidate (`--authority-retry-policy adaptive`):**
  - `adaptive-1`: `9,586` store attempts (`0` retries, `17` drops); server-1 epochs `fallback:support-failure -> candidate -> fallback:evidence-gap`, server-2 epochs `fallback:support-failure -> candidate`; all 14 losers: `min 29.426 ms`, `p50 100.985 ms`, `p95 261.505 ms`, `max 287.673 ms`; raw ms `[29.426, 42.925, 53.659, 64.644, 76.185, 89.88, 100.985, 149.264, 173.671, 195.737, 215.889, 241.307, 261.505, 287.673]`.
  - `adaptive-2`: `9,588` store attempts (`0` retries, `11` drops); server-1 epochs `fallback:support-failure -> candidate -> fallback:evidence-gap`, server-2 epochs `fallback:support-failure -> candidate`; all 14 losers: `min 29.207 ms`, `p50 102.351 ms`, `p95 260.616 ms`, `max 286.656 ms`; raw ms `[29.207, 42.715, 53.473, 66.134, 76.458, 88.436, 102.351, 146.798, 169.392, 192.982, 215.181, 242.687, 260.616, 286.656]`.
  - Pooled `adaptive` (28 samples): `p50 146.798 ms`, `p95 286.656 ms`, `max 287.673 ms`.

**Mechanism:** On a single embedded FrankenSQLite node, mutations serialize ahead of the store at the process-local single-writer permit (`x2mv.4.9`), and conflicting concurrent pushes/edits fail logically at the canonical head-CAS / aggregate-version precondition check on attempt 1 (`CasOutcome::PredecessorMismatch` / HTTP `409`), never triggering transient SQLite engine retries (`Busy` / `WriteConflict`). Meanwhile, under a 16-writer simultaneous barrier, ~`0.15–0.28%` of concurrent pooled-lane completions collide on the non-blocking optional statistics mutex (`try_lock() == WouldBlock`) and fail closed to `fallback:evidence-gap` (`2..=512 ms`) rather than delaying authority delivery. Adaptive retry strictly reduces wait time only under planted transient engine contention (`crates/fgit-authority-fsqlite/src/adaptive_retry.rs::tests::baseline_versus_adaptive_versus_aa_contention_campaign_preserves_outcomes_and_bounds_tails`), not on the single-node single-writer-permit workload. Revisit when multi-process authority writers, distributed external authority backends, or concurrent-writer SQLite profiles generate non-zero retryable transient engine contention on live campaigns.

### NEG-051: Ramping 16 concurrent per-agent pushers past the single-writer saturation knee holds plateau throughput or triggers early typed backpressure refusals (`frankengit-epic-zy8q.54`)

**Disproven on loopback `release-perf` `fg` (`d0ce79d2c`, binary `sha256:53d513a3f826d384f0fdacb4ff4a58fb950ea489088fe26cee000499affddb17`, pinned oracle `git 2.54.0`, `--agents 16 --principal-mode per-agent --max-in-flight 16 --step-seconds 60 --aa-control`, artifact [`docs/evidence/push-throughput-2026-12-10.ndjson`](evidence/push-throughput-2026-12-10.ndjson), summary [`docs/PUSH_THROUGHPUT.md`](PUSH_THROUGHPUT.md)).** Across 2,665 real push attempts (1,865 accepted; both baseline and A-A control passing `git ls-remote` tip checks, `git fsck --full --strict`, and clean `smart_http_drained` shutdown):

- Peak sustained throughput occurred at 480/min offered: **262.43 pushes/min** (baseline) and **281.18 pushes/min** (A-A control; 6.67% A-A spread, aggregate `p95` noise 100.7 ms).
- Increasing offered rate from 480/min to 720/min caused **accepted throughput to regress** in both passes (`262.43 -> 233.43/min`, `-11.0%` baseline; `281.18 -> 222.80/min`, `-20.8%` A-A) as `main`-branch non-fast-forward retries (`168–192/min`) and single-writer `WriterGate` serialization inflated `p50` from `90–99 ms` (at 60/min) to `1,661–1,671 ms` and `p99` from `125–138 ms` to `5,616–7,674 ms`.
- Despite severe queuing latency and throughput regression, **zero typed backpressure refusals fired** (`refusal_onset = null`, zero HTTP 429/503/5xx): all 16 in-flight connections queued inside `WriterGate` up to the session timeout rather than shedding load early.

**Revisit condition:** Re-measure with A-A control after microbatched head-CAS combining (`frankengit-x0v8`) or bounded `WriterGate` queue-depth shedding lands.

### NEG-052: A 16-agent swarm sharing one operator/deploy token accesses the single-writer engine's ~260–280 pushes/min loopback throughput (`frankengit-epic-zy8q.54`)

**Disproven on loopback `release-perf` `fg` (`sha256:53d513a3f826d384f0fdacb4ff4a58fb950ea489088fe26cee000499affddb17`, `--agents 16 --principal-mode shared --steps 30,60,120,240,480,960 --step-seconds 20`).** Because `PushQuota::default()` (`crates/fgit-node/src/lib.rs:5761`) enforces a 120-event / 60 s sliding window keyed by `PrincipalId`, a shared credential fires clean `HTTP 429 Too Many Requests` starting at 240/min offered (`21/80` throttled at 240/min, `140/161` at 480/min, `280/327` at 960/min), capping sustained throughput at **120.0 pushes/min** (less than half of the 262–281 pushes/min single-writer engine ceiling) and producing `177 -> 60 -> 120 pushes/min` window-boundary sawtooth oscillation under bursty ramps.

**Revisit condition:** Revisit if `PushQuota` becomes explicitly configurable per profile or if per-agent sponsored credentials become mandatory for every swarm deployment.

### NEG-053: Per-object DEFLATE without cross-version deltas (`candidate_c_deflate_only`) cannot control agent-driven or deep-history storage amplification (`frankengit-epic-zy8q.50`)

**Refuted across the 12-repository amplification ladder (`sha=5143ff2911fb33fc573ac39f947cc95040762e26`, `fgit-benchmark` `release-perf` `sha256:dcf76efff6c73dd0dd8c667d3a48fc032878cd30b39415e489cf2fe12ac46d20`, `--threads 24 --aa-passes 2`, artifact [`docs/evidence/delta-storage-prototype-2026-12-10.ndjson`](evidence/delta-storage-prototype-2026-12-10.ndjson), report [`docs/DELTA_STORAGE_PROTOTYPE.md`](DELTA_STORAGE_PROTOTYPE.md)).** Compressing each Git object independently with first-party `fgit-deflate` (plus `72 B` per-object index/record overhead) leaves **`A_obj = 61.36x`** median across `agent_driven_small_write` repositories (`11.33x` `beads_rust`, `61.36x` `frankengit`, **`182.40x`** / `52.69 GiB` on `asupersync`), **`9.52x`** median on `large_deep_history` (`7.05x`–`9.88x`), and **`7.07x`** median across all 12 repositories (vs `1.48x` for compressed `candidate_a_git_delta` `depth=50`), while providing **0.00%** direct clone-pack delta reuse. Per-object compression cannot recover cross-version redundancy on repeatedly rewritten files and cannot satisfy Exit Test CG2b (`A_total <= 5x`, `frankengit-epic-zy8q.13`).

**Revisit condition:** None for general multi-version Git storage; per-object compression applies only to base/root records inside a delta-aware segment store (`frankengit-epic-zy8q.51`).

### NEG-054: Content-defined block deduplication (`candidate_b_cdc_blocks`) loses to compressed Git deltas on all four ADR-0004 corpus classes, blows up manifest cardinality, and yields 0% clone delta reuse (`frankengit-epic-zy8q.50`)

**Refuted across all three target block sizes (`4 KiB`, `16 KiB`, `64 KiB`, Gear-hash FastCDC + SHA-256 block dedup + `fgit-deflate`) on the 12-repository amplification ladder (`sha=5143ff2911fb33fc573ac39f947cc95040762e26`, `fgit-benchmark` `sha256:dcf76eff...`, artifact [`docs/evidence/delta-storage-prototype-2026-12-10.ndjson`](evidence/delta-storage-prototype-2026-12-10.ndjson), report [`docs/DELTA_STORAGE_PROTOTYPE.md`](DELTA_STORAGE_PROTOTYPE.md)).** Across all 12 repositories (`0` OID mismatches, `aa_bytes_exact == true`):

- **Loses on 4 of 4 ADR-0004 corpus classes** against compressed `candidate_a_git_delta` (`depth=50, window=10, fgit-deflate`): `agent_driven_small_write` median `4.86x / 5.04x / 7.06x` vs `1.80x`; `large_deep_history` `4.94x / 6.09x / 8.11x` vs `1.63x`; `binary_heavy` `1.59x / 1.79x / 1.94x` vs `1.12x`; `many_small_repositories` `3.33x / 3.80x / 4.07x` vs `1.46x`; all-12 median **`3.90x / 4.63x / 5.90x` vs `1.48x`**.
- **Severe chunk-manifest cardinality blow-up (ADR-0004's named failure mode):** At `4 KiB`, `asupersync` accumulates `38,496,064` chunk references and `1,267,905,896 B` (`1.27 GiB`, `64.8%` of stored bytes) of index/manifest overhead vs `17.88 MiB` for Candidate A (`70.9x` larger metadata); `frankengit` accumulates `1,080,682` chunk references and `41.38 MiB` overhead (`30.1%` of stored bytes) vs `3.87 MiB`. On small-file repositories (`thiserror`), all three CDC sizes (`3.18x–3.39x`) lose even to plain `candidate_c_deflate_only` (`3.05x`).
- **Zero Git pack delta reuse (`0.00%` across all 12 repos):** Every full clone must still re-delta from reconstructed objects, whereas compressed Candidate A directly reuses stored deltas on `63.66%` median (`55%–71%`) of pack entries. Only on `asupersync` did CDC `16 KiB` (`5.04x`) temporarily beat prototype Candidate A (`8.97x`), caused specifically by `BaseDeltaIndex`'s fixed `65_536`-entry (`768 B` stride) cap on `49 MiB` blobs (`crates/fgit-pack/src/writer.rs:2855-2876`).

**Revisit condition:** Revisit only for a separate large-blob/LFS content-addressable tier (`>16 MiB` non-delta-friendly binary archives) where cross-repository chunk dedup is desired without serving Git pack deltas.

### NEG-055: Uncompressed Git delta storage (`candidate_a_git_delta`, `raw`) leaves insufficient headroom below CG2b and regresses large-blob reconstruction tails (`frankengit-epic-zy8q.50`)

**Refuted at both chain depths (`depth=10` and `depth=50`, `window=10`, `compression=raw`) on the 12-repository amplification ladder (`sha=5143ff2911fb33fc573ac39f947cc95040762e26`, `fgit-benchmark` `sha256:dcf76eff...`, artifact [`docs/evidence/delta-storage-prototype-2026-12-10.ndjson`](evidence/delta-storage-prototype-2026-12-10.ndjson), report [`docs/DELTA_STORAGE_PROTOTYPE.md`](DELTA_STORAGE_PROTOTYPE.md)).** Storing Git delta programs and bases without `fgit-deflate` leaves all-12 median `A_obj` at **`3.29x` (`depth=50`) / `4.01x` (`depth=10`)** and `agent_driven_small_write` median at **`4.79x` / `5.01x`** (`32.38x–32.84x` on `asupersync`) vs `1.48x` / `1.80x` with `fgit-deflate`. Once `1.3x–2.0x` non-object storage overhead (`authority_db + derived_index + received_pack_cache`) is included, uncompressed deltas breach Exit Test CG2b's `A_total <= 5x` ceiling on agent-driven repositories. In addition, skipping compression did not uniformly protect reconstruction tails: on `asupersync`, `depth=50, raw` hit `reconstruct_ms_p99 = 5,941.7 ms` (A-A noise `927.1 ms`, `p99` bytes read `72.70 MiB`), worse than `depth=50, fgit-deflate`'s `3,238.8 ms` (A-A noise `557.0 ms`, `p99` bytes read `21.40 MiB`).

**Revisit condition:** Revisit only if a fast pure-Rust codec (admitted through `registries/dependency_policy.tsv`) or pre-compressed binary-only tier demonstrates both `A_total <= 5x` and strictly lower `p99` reconstruction latency across all four ADR-0004 corpus classes.

### NEG-056 — Fusing byte coordinates into the per-byte word loop can cost more than the second scan (`frankengit-j7cr`)

The first fused verifier at `9dd4393d92d55b594f179650b9dcb7edc861e9e5` removed the
synchronous prefix scan after verification. On the [8 MiB samples](evidence/indexed-word-scan-2026-12-13.ndjson)
the median time after verification fell from 14.7 and 15.9 ms to under 0.01 ms.
Total median time rose to 331.3 ms against 303.7 and 320.4 ms for two runs
of `18735dddca2576b971285d8c7c289e1e311dab52`. Counting passes alone
gave the wrong prediction for that workload.

Each line records one run on a shared host with Node 26.8.1. The first revision
in `hashes` supplies A and AA, the second B. The two SHA-256 digests cover
`search-index.mjs` and `search-context-verify.mjs` in order. Each arm used
12 warm in-memory inputs across both Git formats, ASCII and Unicode, three
seeds and 32 terms with the last word at EOF. Timing covers blob verification,
cooperative yields and position lookup. All arms made 2,179 polls per large
input. Original-byte LF counts and byte columns agreed for 13,440 positions
per run including smaller controls. Peak RSS is cumulative per process.

The second line compares the same baseline with `ec4890f580b2a725d459ebad34a5f93788490bdb`,
which computes the next poll or yield boundary once per chunk. Median totals
were 297.3, 300.3 and 226.7 ms for A, AA and B. Other work overlapped the run.
This measures a verifier workload only. Revisit per-byte checks if repeated
measurements on a target engine recover total latency while preserving the
same checks, yields, original byte positions and cancellation precedence.

### NEG-057 — Selecting the same objects from overlapping packs can change the wire bytes (`frankengit-cr3p`)

An unchanged disclosure and negotiation did not preserve the pack after a
native writer filled gaps in a thin push. In the [two retained samples](evidence/received-pack-overlap-2026-12-13.ndjson),
Git 2.54.0 verified the same 1,051 objects and names before and after removing
a merged branch. The SHA-1 pack grew from 78,341 to 87,682 bytes. The SHA-256
pack grew from 117,089 to 132,542 bytes. The warm selector changed 515 and
513 OFS deltas to REF respectively. Six and four entries also changed bases.

The client and server ran on loopback with debug `fg` at
`6497d189b359c7ca345e4643de484d7c2be374ac` and the driver at
`86f0c0edfb4972b9f4096e8ced98ee527a61e755`. To reproduce, set `FG_BIN` and
`FG_SOURCE` for the executable and run

```sh
VISIBILITY_COLD_BASE=absent VISIBILITY_PROFILE=second-parent \
VISIBILITY_LAYOUT=distinct VISIBILITY_ADVANCE=8 \
  scripts/e2e/suites/benchmark/visibility_scaling.sh
```

`VIS-SCALE-001` stopped on SHA-1 in run `20261213T223916Z-3247293-219a5d64`.
The rows retain individual `Campaign.series` reproductions for both formats.
Each started with only the incremental representation available at restart.
Stock Git indexed the original base and fixed the thin pack in a separate
oracle repository. Its entry identities and delta parents identified 18
independent entries and nine overlapping entries. Joining the 18 to the
complete 1,033-entry native run reproduced the first pack byte for byte in
both formats. This comparison used captured bytes from the older server.

**Recheck at `f827bc702c463c6d7ba0f573aa05a87e8a664efe`.** With strict
selection tracing enabled, the development binary reproduced the fresh
pack after branch deletion and again after the second restart in all four
[missing-base cases](evidence/received-pack-rewind-2026-12-13.ndjson).
The first mismatch moved to the rewind. Git verified all 1,024 base objects
and names and the negotiation digest matched. The pack bytes differed.

| Git hash | Advance | Original bytes | Rewind bytes |
| --- | ---: | ---: | ---: |
| SHA-1 | 1 | 76,538 | 85,715 |
| SHA-1 | 8 | 76,538 | 90,691 |
| SHA-256 | 1 | 114,897 | 130,067 |
| SHA-256 | 8 | 114,897 | 139,634 |

Run `20261213T233513Z-3983804-219a5d64` stopped on SHA-1 at advance 8.
The other three cases exercised the same persistence-enabled
`Campaign.series` directly. With original custody retained, advances 1 and
8 completed both hash formats and all three controls in
`20261213T233740Z-4024719-219a5d64` and
`20261213T233544Z-3992117-219a5d64` respectively.

Separate reproductions at advance 8 matched both original and rewind pack
digests in each format. Git 2.54.0 accepted each pack with `index-pack --strict`
in an empty repository. Matching `verify-pack -v` entries by object ID showed
that the order changed in both formats. In SHA-1, 134 objects changed delta
parent or switched between full and delta encoding. The SHA-256 count was
179. Comparing the compressed streams after the entry and base headers
found 11 and 14 changed bodies respectively. Replacing REF headers with OFS
headers alone cannot reproduce either original pack. Keep the exact-byte
assertion when testing changes to delta selection after rewind.

### NEG-058 — Current whole-object single-node storage exceeds the proposed `PERF-010` (`<= 500 pct`) storage amplification target (`frankengit-root-doctrine-x2mv.4.63`)

- **Class:** `performance`
- **Status:** `active`
- **Claim class:** `CLAIM-006` (benchmark measurement only; does not establish a hosted SLO or performance-leadership claim).
- **Hypothesis tested:** The existing uncompressed whole-object single-node store fits inside the proposed `<= 500 pct` (`<= 5.0x` packed `.git` objects) CG2b storage amplification target (`PERF-010` in [`registries/performance_targets.tsv`](../registries/performance_targets.tsv)) on a modest 24-commit dogfood Rust repository (`crates/fgit-graph/src/`).
- **Disposition:** Refuted. In the first full two-pass A-A run of `./scripts/verify.sh --no-artifact perf` (run `20261214T181318Z-1040055-36f8318b`, debug `fg` `sha256:14240a2a901f3c7d74335a961ec8c6e78289c78a1afc0a8a8a6e8caa8e95d2eb` built from `d7336d4e4`, host `git 2.56.1`, `single_host_linux_x86_64_nvme` `64c / 251 GiB`, 0 oracle failures across all 10 rows):
  - `PERF-010` (`storage_footprint_amplification_x100`, cold, `sha1`) measured **`708,508 B`** on-disk `fg` store against **`67,986 B`** packed `.git/objects` = **`1042 pct` (`10.42x`)**, with exact `0.0%` A-A spread (`A1=1042`, `A2=1042`), exceeding the proposed `<= 500 pct` threshold by more than `2x` even on a small 24-commit history. This directly corroborates `NEG-053`–`NEG-055` and confirms that CG2b compressed delta-aware segment storage (`frankengit-epic-zy8q.13`) is required before `PERF-010` can pass.
  - All other single-node benchmark rows (`PERF-001`–`PERF-009`) passed their proposed `status=specified` bounds with zero equivalence-oracle failures (clone `p95=241 ms`, clone bytes ratio `p50=100 pct`, incremental fetch `p95=47 ms`, SHA-1 push `p99=119 ms`, SHA-256 push `p99=126 ms`, 4-writer disjoint push `1111 pushes/min` & `p99=210 ms`, forge issue read `p95=73 ms` with paired `--limit 101` over-bound refusal, search index lag `p95=508 ms` & query `p95=214 ms`, backup/restore RTO `p95=2679 ms`).
  - Secondary observation on `PERF-006` (`frankengit-root-doctrine-x2mv.4.9`): under `MAX_CONCURRENT_WRITERS = 1` on debug `fg`, 4 concurrent disjoint-ref pushes showed `25.69%` A-A median spread (`A1 p50=109 ms`, `A2 p50=137 ms`, `1277` vs `1111 pushes/min`) due to serialized single-writer permit scheduling.
- **Revisit condition:** Re-run `./scripts/verify.sh perf` (and pinned `git-2.54.0` + `release-perf` campaigns) after delta-aware compressed segment storage (`frankengit-epic-zy8q.13`) lands and verify `PERF-010 <= 500 pct` with exact OID-closure equivalence and A-A stability.

### NEG-059 — Direct advancement of `rust-toolchain.toml` from `nightly-2026-08-31` to `nightly-2026-12-12` (or `nightly-2026-12-02`) fails the workspace's `-D clippy::nursery` gate without a prior separate lint-fallout commit (`frankengit-root-doctrine-x2mv.4.84`)

- **Class:** `release`
- **Status:** `active`
- **Claim class:** `CLAIM-006` (isolated zero-branch toolchain qualification evidence under [`ADR-0010`](ADR-0010-NIGHTLY-ADVANCEMENT-CADENCE.md) Amendment 1; not a full-workspace release claim).
- **Hypothesis tested:** Advancing `rust-toolchain.toml` directly from `nightly-2026-08-31` (`rustc 1.100.0-nightly 908501772 2026-08-30`, LLVM `23.1.0`) to an installed current dated nightly (`nightly-2026-12-02` `rustc 1.102.0-nightly 852931e6d 2026-12-01` or `nightly-2026-12-12` `rustc 1.102.0-nightly cb1dc3302 2026-12-11`, LLVM `23.1.7`) passes the workspace's exact `[workspace.lints]` (`pedantic = deny`, `nursery = deny`) without a prior separate lint-fallout commit.
- **Disposition:** Refuted by isolated zero-branch qualification (`scripts/e2e/suites/adr/adr0010_reconciliation.sh`):
  - **What passed on `nightly-2026-12-12` vs `nightly-2026-08-31`:** `fgit-types` compiled (`478.6 ms` vs `507.5 ms`), passed `9/9` unit tests, and passed all `8/8` `CLM-007` compiler domain matrix cases (`4` compile + `4` `E0308`); `fgit-deflate` compiled (`833.0 ms` vs `1159.6 ms`), passed `46/46` unit tests, passed exact `[workspace.lints]` Clippy (`0` errors), and matched canonical-byte determinism; `rustfmt --edition 2024 --check` across `crates/` introduced `0` new formatting diffs (`33` pre-existing diff lines under both pins); rollback to `nightly-2026-08-31` built and passed `CLM-007` `8/8`, `fgit-types` Clippy (`0` errors), and `fgit-deflate` tests (`46/46`).
  - **Observed blocking regression:** Under the workspace's exact `[workspace.lints]` (`Cargo.toml`), both `nightly-2026-12-02` and `nightly-2026-12-12` **fail** `clippy-driver` on `fgit-types` with `2` errors (`-D clippy::missing-const-for-fn`, implied by `-D clippy::nursery`) at `crates/fgit-types/src/gossip.rs:90` (`GossipView::len`) and `crates/fgit-types/src/gossip.rs:96` (`GossipView::is_empty`), because Rust `1.102` stabilized `const BTreeMap::len` and `const BTreeMap::is_empty`.
  - **Additional advancement prerequisites verified:** Per `ADR-0010` Clause 3, lint fallout must land in a separate commit from the pin + `tooling-rust-bootstrap-links.md` move; `CLM-007` (`registries/claims.tsv`) pins the SHA-256 digests of `rust-toolchain.toml` and `crates/fgit-types/tests/fixtures/git_oid_domain_matrix.json` and must be re-executed and re-bound; and remote RCH build workers must have the candidate dated nightly installed before advancing `rust-toolchain.toml` on `main`.
  - **Action taken:** Kept `rust-toolchain.toml` honestly pinned to `nightly-2026-08-31`, eliminated all hardcoded production dated-nightly literals across `crates/*/src/**/*.rs` and `ops/dsr/build-single-node-rc.sh` (including fixing a false hardcoded `"rust-nightly-2026-12-12"` stamp in `crates/fgit-node/src/evidence_exchange.rs`), and automated repeatable zero-branch qualification in `scripts/e2e/suites/adr/adr0010_reconciliation.sh`.
- **Revisit condition:** Land the separate `const fn` lint-fallout commit across the workspace (including `crates/fgit-types/src/gossip.rs:90,96`), verify the target dated nightly is installed across RCH workers, and re-run `scripts/e2e/suites/adr/adr0010_reconciliation.sh` plus full workspace `clippy`/`test` and `CLM-007` re-binding before moving `rust-toolchain.toml` and `tooling-rust-bootstrap-links.md` on `main`.

### NEG-060 — A single pre-bump commit cannot simultaneously satisfy `-D clippy::nursery` on `nightly-2026-12-12` and compile on `nightly-2026-08-31` across all 50 workspace packages due to Rust 1.102 `const_btree_len` / `const_vecdeque_len` mutual exclusion (`frankengit-nightly-advancement-50crate-fallout-pgej`)

- **Class:** `release`
- **Status:** `active`
- **Claim class:** `CLAIM-006` (full 50-package isolated zero-branch qualification under [`ADR-0010`](ADR-0010-NIGHTLY-ADVANCEMENT-CADENCE.md) Amendment 1; not a completed pin advancement).
- **Hypothesis tested:** Executing a separate pre-pin-bump lint-fallout commit (`ADR-0010` Clause 3) with zero `#[allow]` lint weakening can make all 50 workspace packages (`49` crates + `fgit-registry-check`) pass `cargo clippy --workspace --all-targets --locked -- -D warnings` under BOTH `nightly-2026-08-31` (`rustc 1.100.0-nightly 908501772 2026-08-30`, required by Clause 6 rollback) AND `nightly-2026-12-12` (`rustc 1.102.0-nightly cb1dc3302 2026-12-11`, LLVM `23.1.7`) before moving `rust-toolchain.toml`.
- **Disposition:** Refuted by full 50-package isolated zero-branch qualification (`2026-12-19`, private `CARGO_TARGET_DIR`, zero branches/worktrees, `rust-toolchain.toml` unmutated):
  - **Mutually exclusive `const fn` stop condition (`AGENTS.md` §15):** Rust `1.102` stabilized `const fn` for `BTreeMap::{len, is_empty}`, `BTreeSet::{len, is_empty}`, and `VecDeque::{len, is_empty}`. Under `[workspace.lints.clippy] nursery = "deny"` (`-D clippy::missing-const-for-fn`), `nightly-2026-12-12` rejects every wrapper method (~57 clean committed sites across `crates/fgit-types/src/gossip.rs:90,96`, `fgit-schema`, `fgit-crypto`, `fgit-git-object`, `fgit-witness`, `fgit-treefs`, `fgit-reference`, `fgit-evidence`, `fgit-lab`, `fgit-atp-git`, `fgit-projection`) unless declared `const fn`. Conversely, paired `rustc +nightly-2026-08-31` vs `rustc +nightly-2026-12-12` probes prove that declaring any of those methods `const fn` fails to compile on `nightly-2026-08-31` (`error[E0658]: BTreeMap::<K, V, A>::len is not yet stable as a const fn`, `BTreeSet::len` `E0658`, `error[E0015]: cannot call non-const method VecDeque::len in constant functions`), while adding `#![feature(const_btree_len)]` fails `-D warnings` (`stable_features`) on `nightly-2026-12-12`.
  - **Complete 50-package `nightly-2026-12-12` fallout catalog (clean committed tree):** `1` hard borrow-checker compile error (`E0502` two-phase borrow in `crates/fgit-node/tests/graph_ancestry_index.rs:738`, fixed compatibly for both toolchains); `443` unique Clippy/Cargo diagnostics across `296` committed files (`231` `clippy::redundant_clone`, `84` `clippy::missing_const_for_fn` [~57 Rust-1.102-exclusive collection `len`/`is_empty` + ~27 dual-compatible], `47` `clippy::unnecessary_box_pin`, `10` `clippy::large_futures`, `9` `clippy::unnecessary_lazy_evaluations`, `5` `clippy::assigning_clones`, `4` each of `bool_to_int_with_if` / `chunks_exact_to_as_chunks` / `used_underscore_binding`, `3` `redundant_pub_crate`, `42` 1-to-2-site lints, plus `5` Cargo `1.102` manifest warnings: `4` `cargo::unused_workspace_dependencies` in `Cargo.toml` and `1` `cargo::unused_dependencies` in `crates/fgit-ssh/Cargo.toml`).
  - **Verified cross-toolchain parity & fleet readiness:**
    - `fgit-schema-gen check` and `generate` produced `7/7` bit-identical generated artifacts across `nightly-2026-08-31` (`bin=44eea0052a77abe4`, `18.2s`) and `nightly-2026-12-12` (`bin=c8d5b5351ad60187`, `19.1s`); `constellation.lock` (`52afef517f00e4ec...`) remained 100% invariant.
    - All `7` remaining hardcoded `nightly-2026-08-31` script pins were parameterized from `rust-toolchain.toml` (`verify_selected_cargo_fixture_sources.py`, `compat_ledger.py` fail-closed, `doctor_evidence.py`, `policy_degradation_matrix.py`, `check_toolchain_bootstrap_links.sh`, `dsr_policy_hygiene.sh`, `dependency_and_workflow_policy.sh`), and `scripts/e2e/suites/adr/adr0010_reconciliation.sh` (extended to audit `scripts/` and return typed exit `3` when a candidate nightly is absent) passed `22/22` assertions across SHA-1 & SHA-256.
    - RCH fleet inventory (`rch workers capabilities --json`, `2026-12-19`): `14/15` workers (`vmi1156319`, `vmi1149989`, `hz4`, `hz3`, `ovh-b`, `vmi1152480`, `vmi1153651`, `vmi1264463`, `vmi1293453`, `vmi1227854`, `vmi1167313`, `hz2`, `ovh-a` Linux x86_64 + `wsurf` Windows) already have `nightly-2026-12-12` with `clippy` + `rustfmt`; only `hz1` lacks `nightly-2026-12-12` (capped at `nightly-2026-08-31`, `3.6 GB` free).
- **Revisit condition:** Owner ruling / ADR-0010 Amendment 2 either (a) splitting dual-toolchain-compatible fallout (`E0502`, `redundant_clone`, `unnecessary_box_pin`, `large_futures`, `chunks_exact_to_as_chunks`, non-1.102-exclusive `const fn`) into a pre-bump commit while landing strictly Rust-1.102-stabilized `const fn` promotions (`BTreeMap`/`BTreeSet`/`VecDeque` `len`/`is_empty`) as an atomic rollback pair with the `rust-toolchain.toml` + `tooling-rust-bootstrap-links.md` + `CLM-007` bump, OR (b) authorizing temporary workspace-level `missing_const_for_fn = "allow"` across the pin-bump boundary; plus installing `nightly-2026-12-12` on `hz1` (or retiring `hz1`).

### NEG-061 — The historical ledger pack reduction depends on the input bytes

The original `frankengit-szl7` fixture encoded sequence numbers such as
`00042`. JSON numbers forbid those leading zeros. Replacing them with spaces
preserves the width of every record and the branch structure, but changes Git
object IDs and the bytes available for compression. The large reduction in
the original run did not carry over to valid JSONL.

| Fixed-width sequence | Git format | Linear pack bytes | Arborescence pack bytes |
| --- | --- | ---: | ---: |
| Leading zeros (historical) | SHA-1 | 1,222,121 | 540,919 |
| Leading spaces (JSONL) | SHA-1 | 544,925 | 541,372 |
| Leading zeros (historical) | SHA-256 | 714,117 | 542,193 |
| Leading spaces (JSONL) | SHA-256 | 545,633 | 542,116 |

The [paired export and HTTP test](../scripts/e2e/suites/transport/delta_arborescence_bench.sh)
at `f60ef019a3bd138918bee53b9fbbe715337c8921` produced these rows in run
`20261221T073409Z-2-48261f6e`. The SHA-256 of `delta-arborescence-summary.ndjson`
was `05ab2e50c4c64865232642c1dbd80e8a4724504cb1594a00178d1f6319e46f86`.
The prebuilt `fg` had SHA-256
`5993dcbede4c3f51cf5546653ba3424de8bbb5102ab028857f2e57734dd34a32`.
Its exact source revision was unverified. These numbers describe only
that executable and those inputs.

Both repeated exports agreed within each mode, and the default matched
linear. Pinned Git 2.54.0 verified the source tips for both packs and the
HTTP clone. The size gate failed on both valid JSONL inputs. Keep the
linear default and rerun both byte streams with a revision-bound executable
before reconsidering it. The experiment does not isolate the effect of
ordering from the effect of compression.

### NEG-062 — More cache hits alone did not establish lower tail latency

The [mixed clone and source read benchmark](../scripts/e2e/suites/benchmark/s3_fifo_cache_e2e.sh)
used a 256 KiB decoded-object budget on a disposable listener for each policy.
In run `20261221T075043Z-2-3b51edf7`, both S3-FIFO trials on the SHA-1 fixture
recorded 257,910 hits per million lookups, versus 234,675 for LRU. Yet the
first S3-FIFO trial had a source API p99 of 51,582 µs, the repeat measured
66,237 µs, and LRU measured 36,497 µs. The SHA-256 repeat also missed the
LRU API p99, at 56,533 µs versus 41,101 µs.

Each trial contains 64 timed API reads and ten hot clones. The nearest-rank
clone p95 and p99 both select the slowest clone. The driver checks the
observed cache policy, recalculates the percentiles from the raw samples and
keeps latency failures even when all clone and API checksums match.
The final resident-byte count is a shutdown snapshot. It cannot establish
peak residency during the scan.

The three harness files matched `2557795f7abd419bed5779cee8365e55a89f7235`.
The prebuilt executable was the same one used for NEG-061. The SHA-256 of
`s3_fifo_report.json` was `b2512560018c0c41dd9fce761689b33d9c6397975c195c92dad4a9eb0f60a0da`.
These samples leave the latency target open. Revisit with longer interleaved
trials on a known build and host load before drawing a general conclusion
about either policy.
