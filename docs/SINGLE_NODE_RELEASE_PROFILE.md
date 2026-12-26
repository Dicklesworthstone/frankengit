# Single-Node Release Profile (`single-node`)

Owner bead: `frankengit-epic-zy8q.56`  
Ratified by: `frankengit-epic-zy8q.2` (2026-12-09 owner ruling)  
Profile manifest: [`scripts/e2e/manifests/single-node.tsv`](../scripts/e2e/manifests/single-node.tsv)  
Reviewed suite bindings: [`scripts/e2e/manifests/single-node.bindings.tsv`](../scripts/e2e/manifests/single-node.bindings.tsv)  
Profile registry: [`registries/release_profiles.tsv`](../registries/release_profiles.tsv)  
Verification lane: `./scripts/verify.sh release-single-node` (`LANE-012` in [`registries/verification_lanes.tsv`](../registries/verification_lanes.tsv))

## 1. Release Status and Licensing

Any release produced under the `single-node` profile is a **pre-1.0 profile release** scoped strictly to a single-node, single-tenant FrankenGit installation. It is **not** a full multi-region or 1.0 release: `./scripts/verify.sh release` remains unchanged and continues to gate the full FG-091 release surface (`frankengit-fg091-release-gate-vem2`).

FrankenGit is distributed under `LicenseRef-MIT-OpenAI-Anthropic-Rider` (see [`docs/LICENSING_DECISION.md`](LICENSING_DECISION.md)). Because that rider withholds rights from named parties, it is **not** OSI-approved open source.

### First-Release Target Availability (2026-12-21 Owner Ruling)

Per the 2026-12-21 owner ruling recorded on `frankengit-fg035-dsr-release-crz`, the first single-node release ships **Linux `x86_64-unknown-linux-gnu` only**. Every other target is listed as `"not yet available"` with no promised date (full asset, signing, and verification details live in [`docs/RELEASE_TARGETS.md`](RELEASE_TARGETS.md)):

| Target Triple | Status |
| --- | --- |
| `x86_64-unknown-linux-gnu` | Shipped (first single-node release) |
| `aarch64-unknown-linux-gnu` | not yet available |
| `x86_64-unknown-linux-musl` | not yet available |
| `aarch64-unknown-linux-musl` | not yet available |
| `aarch64-apple-darwin` | not yet available |
| `x86_64-apple-darwin` | not yet available |
| `x86_64-pc-windows-msvc` | not yet available |
| `aarch64-pc-windows-msvc` | not yet available |

## 2. What the Single-Node Profile Claims

When `./scripts/verify.sh release-single-node` exits `0` at a clean, named commit SHA:

1. The D14 licensing gate (`./scripts/license_gate.sh`), documentation consistency lane (`./scripts/verify.sh docs`), and constitutional safety/dependency lane (`./scripts/verify.sh constitution`) have passed at that SHA.
2. Every one of the **45 kept FG-091 release-gate owners** recorded as `kept` in [`registries/release_profiles.tsv`](../registries/release_profiles.tsv) is closed in `.beads/issues.jsonl` with exact set equality against `frankengit-fg091-release-gate-vem2` minus the four owner-ruled exclusions below.
3. Every `required` suite in [`scripts/e2e/manifests/single-node.tsv`](../scripts/e2e/manifests/single-node.tsv) is discovered and passes under `scripts/e2e/run_all.sh --profile single-node`, with zero missing required suites and zero unregistered suites in any claimed area.

An intact campaign with open owners exits **`3`** and lists each open owner. A missing required script, an unregistered sibling or an incomplete run takes precedence and exits **`1`**. The terminal record retains the open owner IDs in both cases.

## 3. Published Non-Claims (Owner-Ruled Exclusions)

The 2026-12-09 ruling on `frankengit-epic-zy8q.2` excluded exactly four of FG-091's 49 blocking dependencies from the `single-node` profile. Each excluded owner is recorded in [`registries/release_profiles.tsv`](../registries/release_profiles.tsv) with its non-claim and remains a hard blocker on the full `release` profile (`frankengit-fg091-release-gate-vem2`):

| Excluded FG-091 Owner | Published Non-Claim |
| --- | --- |
| `frankengit-fg036b-distributed-faults-3ab` | Distributed multi-region operation, network partitions, and region-loss failover are outside the single-node profile. |
| `frankengit-root-doctrine-x2mv.4.88` | Networked ATP-Git multi-endpoint transfer is outside the single-node profile. |
| `frankengit-fg053-lfs-i3h` | Git LFS transfer and LFS payload custody are outside the single-node profile. |
| `frankengit-fg071-cross-tenant-oracle-nrpg` | Multi-tenant isolation and cross-tenant existence-oracle defenses are outside the single-node, single-tenant profile. |

No other FG-091 blocker is excluded. All 16 single-node blockers that were open on 2026-12-09 (and all closed FG-091 blockers) remain in the 45-owner `kept` set.

### Limits inside claimed areas

The 2026-12-21 owner ruling on `frankengit-release-gate-unsupported-cells-olg41` publishes these limits. Two optional suites report each one as `unsupported`: [`unclaimed_interruption_points.sh`](../scripts/e2e/suites/treefs/unclaimed_interruption_points.sh) and [`engine_cancellation_unclaimed.sh`](../scripts/e2e/suites/authority/engine_cancellation_unclaimed.sh). The full `release` profile still needs all of them.

| Not claimed | What it means for a user |
| --- | --- |
| Mounted TreeFS (FUSE) | Workspaces are ordinary directories that `fg` writes. There is no mounted view. |
| Workspace sessions that survive process loss | If `fg` stops, unpublished edits in an open session are gone. Published commits and refs are not affected. |
| Lazy object fetch in workspaces | A workspace reads objects from the local node only. |
| Cancellation observed inside the database engine | A cancelled request is reported at the caller. Tests pin that answer. They do not show that the engine stopped mid-statement. |

## 4. Claimed vs. Unclaimed E2E Suite Areas

`scripts/e2e/run_all.sh --profile single-node` enforces set equality on every top-level suite directory under `scripts/e2e/suites/` that contains at least one `required` row in [`scripts/e2e/manifests/single-node.tsv`](../scripts/e2e/manifests/single-node.tsv).

### Claimed Areas (31)

`account_security`, `adr`, `agent`, `authority`, `calm`, `checker`, `constitution`, `crypto`, `deflate`, `diff`, `doc`, `forge`, `git-object`, `harness`, `license`, `node`, `obligations`, `pack`, `policy`, `projection`, `recovery`, `release`, `repair`, `runner`, `security`, `smokes`, `tier-a`, `transport`, `treefs`, `wire`, `workflow`.

The [manifest](../scripts/e2e/manifests/single-node.tsv) declares 83 required campaigns covering 45 kept owners and records 199 optional entries. The runner checks every discovered `.sh` in claimed areas. A rename without a matching manifest change produces both a missing ID and an unregistered ID. Run `scripts/e2e/run_all.sh --profile single-node --list` to check the sets without starting any suite.

The required [root-last compaction campaign](../scripts/e2e/suites/repair/compaction_e2e.sh) and [RaptorQ failure-domain hardening campaign](../scripts/e2e/suites/repair/raptorq_hardening_e2e.sh) run under `repair`. The [layer campaign](../scripts/e2e/suites/checker/layer_constitution_gate.sh) checks the real layer report and the build DAG. The [decision campaign](../scripts/e2e/suites/constitution/settled_decisions_gate.sh) checks OD-1 and OD-4 against the lock and registries. The [runtime campaign](../scripts/e2e/suites/obligations/runtime_evidence.sh) distinguishes supervised cancellation on an owned LabRuntime from a production task's cancelled outcome. Production-executor AppSpec startup remains outside that evidence.

### Unclaimed Areas (41) and Reasons

| Area(s) | Reason Not Claimed by `single-node` |
| --- | --- |
| `git-lfs` | Excluded by owner ruling (`frankengit-fg053-lfs-i3h` non-claim). |
| `compaction` | The separate protocol suite is optional. The required persisted-node campaign lives in `repair`. |
| `durability` | Power-cut crash-state simulation campaigns (`power_cut_states.sh`) run as dedicated optional durability suites outside FG-091's 45-owner set. |
| `raptorq` | The separate microsegment and drill suites are optional. The required failure-domain hardening campaign lives in `repair`. |
| `ecosystem` | The joint campaign covers clustered authority, cross-repository deduplication, the TypeScript client and autonomous merge, all outside the single-node profile. |
| `federation`, `hosted` | Multi-node federation and hosted control-plane topologies are outside the single-node profile. |
| `benchmark`, `statistics` | Performance and statistical benchmark campaigns run on dedicated benchmark hardware/lanes rather than the functional single-node gate. |
| `browser`, `cli`, `ftui`, `mcp`, `operator`, `packages`, `porcelain`, `product`, `workspace` | UI, CLI ergonomics, operator, TUI, MCP, porcelain CLI, and product suites are governed by their own lanes (`operator`, `e2e`) rather than FG-091's 45-owner set. |
| `admission`, `bisection`, `chronicle`, `claims`, `codec`, `evidence`, `fabric`, `graph`, `lab`, `model`, `object-fabric`, `objectstore`, `oracle`, `proof`, `quota`, `resource`, `schema`, `search`, `storage`, `toolchain`, `txn`, `verify`, `witness` | Subsystem-internal or separate-lane verification suites (`proof`, `lab-admission`, unit/model lanes) whose parent FG-091 release obligations are gated through the 45 kept owners above. |

## 5. Verification Command and Structured Evidence

Run the profile lane locally:

```bash
./scripts/verify.sh release-single-node
```

The lane runs in order:

1. `./scripts/license_gate.sh`
2. `./scripts/verify.sh docs`
3. `./scripts/verify.sh constitution`
4. Read-only bead-graph verification against `.beads/issues.jsonl`, closed manifest vocabulary validation (`gate` in `g0..g6`, `targets` in `any`/`linux`/`macos`/`windows`, `proof_class` in `mechanism`/`differential`/`fault`/`security`, `expected_terminal=pass` on required rows), reconciliation against [`scripts/e2e/manifests/single-node.bindings.tsv`](../scripts/e2e/manifests/single-node.bindings.tsv) (exact suite-to-owner, tuple, `FGE_KINDS` evidence mapping, and explicit reviewed shared-attribution reason/consumer checks), and target applicability / host-target compatibility checks (`--target`).
5. `scripts/e2e/run_all.sh --profile single-node --list` for exact discovery before the candidate build
6. A native-host release build of `fg` through [the shared native tools](../scripts/verify_native_tools.sh) and an [owner-private executable copy](../scripts/prepare_operator_native.py) under the caller's private `CARGO_TARGET_DIR`
7. `scripts/e2e/run_all.sh --profile single-node` with the selected executable in `FG_BIN`

The required suites build about 90 Rust test programs in about 100 separate Cargo calls. On a shared build fleet each call waits in the queue, and a refused call fails its suite although no test ran. [`suite_test_programs.py`](../scripts/e2e/helpers/suite_test_programs.py) builds these programs in one job; its head shows the command. Set `FGE_TEST_PROGRAMS` to the resulting folder, and the suites run those programs on this host instead of building their own. Before each run the harness compares every file that the build could read, the compiler and the digest of the program, and refuses a folder that does not match. A target that is not in the folder is built as before. The suite log records `build=prepared` for each such run.

The driver requires the same clean commit before and after compilation and after execution, and verifies that neither the manifest nor the reviewed bindings table changes during execution. It checks executable identity and SHA-256 at entry and exit. Clone, incremental fetch, tags, maintenance, compaction and RaptorQ hardening record the digest they used. The driver compares the exact required, selected, started and passed IDs with the individual script records and their retained child logs, checking each suite's emitted `evidence_kind`, `fge_context bead`, `env.target`, and terminal outcome against its reviewed binding before awarding credit. A later success cannot replace a failed first attempt. These checks depend on trusted build delivery and do not authenticate release signatures or exclude transient changes between inspections.

Each execution gets a private `single-node-*` directory under `VERIFY_ARTIFACT_DIR` (default `evidence/verify`). Keep the receipt and logs for replay, including failures. A stop request between structural validation and execution aborts cleanly (`campaign_cancelled`, `cancelled_stage=pre_execution`) without launching suites; a stop request during execution drains the active script under its timeout and prevents dispatch of the next one. The driver bounds its combined output and each inspected child log at 64 MiB and its suite receipt at 16 MiB. A retry uses a fresh directory.

`--graph-only` checks the owner graph, manifest vocabulary, reviewed bindings, target applicability, and declared file presence without invoking a build or suites. An intact all-closed fixture returns `graph_checked` with zero executions. `--skip-prereqs` selects diagnostic mode. Native diagnostics require an explicit `--diagnostic-fg` and matching `--diagnostic-sha256`. Both modes set `release_evidence` to false. An ambient `FG_BIN` cannot select a release candidate, and `--bindings`, `--host-target`, or `--max-log-bytes` overrides are refused in release mode (`release_input_override`).

Every run emits a structured NDJSON record carrying:
`sha`, `profile`, `manifest_digest`, `bindings_digest`, `declared_target`, `target_class`, `host_target`, `owners_expected`, `owners_reached`, `owners_open`, `suites_required`, `suites_passed`, `suites_missing`, `outcome`, `refusal_cause`, `elapsed_ms`, `mode`, `release_evidence`, `campaign`. The campaign records missing and optional IDs separately and includes the receipt location, digest, executable identity, build time, aborted attempts, orphan counts, per-kind totals, and per-suite claim/execution-method/target/attribution records when available.

Exit codes:

- `0`: All prerequisite lanes passed, all 45 kept owners are closed with exact FG-091 set equality, and all required suites passed.
- `3` requires a complete campaign with at least one open kept owner.
- `1` or `2` indicates a prerequisite failure, manifest or registry error, owner-graph defect, undeclared suite in a claimed area, missing required suite, or failed or interrupted campaign.
