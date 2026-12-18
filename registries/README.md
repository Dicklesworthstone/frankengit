# FrankenGit Constitutional Registries

The registries are canonical, reviewable TSV files. They use tabs rather than a general configuration language so the bootstrap checker remains a zero-dependency, safe-Rust binary. Every file starts with its versioned `# franken-registry-vN` marker; the next non-comment line is the exact header; data rows are sorted by `id`. `dependency_policy.tsv` is currently v2; the other registries are v1.

TSV values may contain spaces, commas, colons, slashes, and Markdown-style paths, but not tabs or newlines. Schema evolution creates a new version and migration for the affected registry; it does not reinterpret old columns silently or force unrelated registries to change version.

`cargo run -p fgit-registry-check -- all` validates schemas, IDs, statuses, cross-file requirements, Markdown integrity, toolchain/workflow policy, and first-party unsafe/FFI rules.

`crate_layers.tsv` is the source of truth for the Plan section 43.2 crate DAG.
It has one row for every workspace package, assigning it an L0–L4 layer and a
sorted restriction on first-party dependency layers. `none` means that the
crate permits no first-party dependencies. The `layer-report` checker command
emits the resolved rows and direct first-party edges as deterministic TSV; a
new crate therefore requires an explicit placement before it can join the
constitutional workspace.

The currently exceptional but deliberate placements are recorded in the
registry rather than inferred from a crate name: the independent
`fgit-codec-verify` is L0, `fgit-deflate` is the L1 pack primitive, and
`fgit-crypto` is L1 because it constitutionally owns identity hashes. Its
consumer `fgit-codec`, plus the authority/object-fabric primitives that
depend on canonical codec framing, are L2. `fgit-diff` and `fgit-witness` are
L2 canonical-engine support, the embedded `fgit-authority-fsqlite` store is
L2 beside the authority contract, and `fgit-admission` is an L4 receive-pack
product adapter. `fgit-runtime` and `fgit-lab` are L2 because they provide
execution of canonical engines rather than an alternate product runtime.

`evidence_packs.tsv` binds every `fgit-evidence` canonical pack family to its
emitting source and the mandatory `replay_completeness` field. The registry
checker pins the four closed protocol spellings and refuses a source whose
encoder no longer carries the declaration.

`artifact_inventory.tsv` binds the forbidden-artifact gate in `fgit-registry-check`:
active `keep` rows register explicit product inputs outside standard crate or
`scripts/` locations, while `rejected` `remove` rows record prohibited
patch-transport debris and fail verification if reintroduced on disk.

`performance_targets.tsv` defines the single-node performance and unit-economics
target rows measured by `./scripts/verify.sh perf` (`LANE-014`). Every row is
constrained to benchmark/SLO claim classes (`CLAIM-006` / `CLAIM-005`), names
its exact equivalence oracle and owning benchmark suite, and binds writer
throughput (`PERF-006`) directly to `frankengit-root-doctrine-x2mv.4.9`.

`degradation_modes.tsv` (`FG-088`) turns `ARCHITECTURE.md` section 20's twelve-row
degradation matrix into a checked registry binding each failure class to its typed
`allowed_service_mode`, `forbidden_behavior`, required `embedded,hosted` deployment
profiles, owning subsystem/bead, and executable conformance suites. `fgit-registry-check`
enforces exact 12-row completeness against `ARCHITECTURE.md` section 20 and rejects
over-permissive rules (such as permitting canonical mutation when authority is unavailable)
or missing suite references.

`compatibility_ledger.tsv` (`FG-090`) binds every one of the 57 rows in
`docs/GIT_COMPATIBILITY_MATRIX.md` (`GCM-001`..`GCM-057`) to its stable row ID,
section, target status, cohort, claiming release profiles, existing executable
producer suites, Tier A binding, registered accepted divergences, and owning
bead. It never stores compatibility verdicts, case IDs, seeds, or receipts:
current compatibility status (`present`, `accepted_divergence`, `partial`,
`unsupported`, `missing`) and FG-055 release claims are generated strictly from
executable verdict artifacts bound to exact revision, toolchain, oracle/client
identity, and release profile.
