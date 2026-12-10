# Single-Node Release Profile (`single-node`)

Owner bead: `frankengit-epic-zy8q.56`  
Ratified by: `frankengit-epic-zy8q.2` (2026-12-09 owner ruling)  
Profile manifest: [`scripts/e2e/manifests/single-node.tsv`](../scripts/e2e/manifests/single-node.tsv)  
Profile registry: [`registries/release_profiles.tsv`](../registries/release_profiles.tsv)  
Verification lane: `./scripts/verify.sh release-single-node` (`LANE-012` in [`registries/verification_lanes.tsv`](../registries/verification_lanes.tsv))

## 1. Release Status and Licensing

Any release produced under the `single-node` profile is a **pre-1.0 profile release** scoped strictly to a single-node, single-tenant FrankenGit installation. It is **not** a full multi-region or 1.0 release: `./scripts/verify.sh release` remains unchanged and continues to gate the full FG-091 release surface (`frankengit-fg091-release-gate-vem2`).

FrankenGit is distributed under `LicenseRef-MIT-OpenAI-Anthropic-Rider` (see [`docs/LICENSING_DECISION.md`](LICENSING_DECISION.md)). Because that rider withholds rights from named parties, it is **not** OSI-approved open source.

## 2. What the Single-Node Profile Claims

When `./scripts/verify.sh release-single-node` exits `0` at a clean, named commit SHA:

1. The D14 licensing gate (`./scripts/license_gate.sh`), documentation consistency lane (`./scripts/verify.sh docs`), and constitutional safety/dependency lane (`./scripts/verify.sh constitution`) have passed at that SHA.
2. Every one of the **45 kept FG-091 release-gate owners** recorded as `kept` in [`registries/release_profiles.tsv`](../registries/release_profiles.tsv) is closed in `.beads/issues.jsonl` with exact set equality against `frankengit-fg091-release-gate-vem2` minus the four owner-ruled exclusions below.
3. Every `required` suite in [`scripts/e2e/manifests/single-node.tsv`](../scripts/e2e/manifests/single-node.tsv) is discovered and passes under `scripts/e2e/run_all.sh --profile single-node`, with zero missing required suites and zero unregistered suites in any claimed area.

While any kept owner remains open (or in `rework` / `in_progress` / `batch_pending`), `./scripts/verify.sh release-single-node` exits **`3`** and lists every open kept owner.

## 3. Published Non-Claims (Owner-Ruled Exclusions)

The 2026-12-09 ruling on `frankengit-epic-zy8q.2` excluded exactly four of FG-091's 49 blocking dependencies from the `single-node` profile. Each excluded owner is recorded in [`registries/release_profiles.tsv`](../registries/release_profiles.tsv) with its non-claim and remains a hard blocker on the full `release` profile (`frankengit-fg091-release-gate-vem2`):

| Excluded FG-091 Owner | Published Non-Claim |
| --- | --- |
| `frankengit-fg036b-distributed-faults-3ab` | Distributed multi-region operation, network partitions, and region-loss failover are outside the single-node profile. |
| `frankengit-root-doctrine-x2mv.4.88` | Networked ATP-Git multi-endpoint transfer is outside the single-node profile. |
| `frankengit-fg053-lfs-i3h` | Git LFS transfer and LFS payload custody are outside the single-node profile. |
| `frankengit-fg071-cross-tenant-oracle-nrpg` | Multi-tenant isolation and cross-tenant existence-oracle defenses are outside the single-node, single-tenant profile. |

No other FG-091 blocker is excluded. All 16 single-node blockers that were open on 2026-12-09 (and all closed FG-091 blockers) remain in the 45-owner `kept` set.

## 4. Claimed vs. Unclaimed E2E Suite Areas

`scripts/e2e/run_all.sh --profile single-node` enforces set equality on every top-level suite directory under `scripts/e2e/suites/` that contains at least one `required` row in [`scripts/e2e/manifests/single-node.tsv`](../scripts/e2e/manifests/single-node.tsv).

### Claimed Areas (30)

`account_security`, `adr`, `agent`, `authority`, `calm`, `checker`, `compaction`, `constitution`, `crypto`, `deflate`, `diff`, `doc`, `forge`, `git-object`, `harness`, `license`, `node`, `obligations`, `policy`, `projection`, `raptorq`, `recovery`, `release`, `repair`, `runner`, `security`, `transport`, `treefs`, `wire`, `workflow`.

Every discovered executable `.sh` suite inside these 30 areas is explicitly accounted for in `scripts/e2e/manifests/single-node.tsv` as either `required` (the 58 required suites covering all 45 kept FG-091 owners, including expected script paths for owners whose suites have not yet landed) or `optional` (sibling suites in the same directories that belong to non-FG-091 slices or excluded distributed/ATP scope, recorded in `manifest_optional` for auditability). Any newly added undeclared `.sh` file in a claimed area causes `run_all.sh --profile single-node` to fail closed as `unregistered`.

### Unclaimed Areas (36) and Reasons

| Area(s) | Reason Not Claimed by `single-node` |
| --- | --- |
| `git-lfs` | Excluded by owner ruling (`frankengit-fg053-lfs-i3h` non-claim). |
| `federation` | Multi-node federation is outside single-node scope. |
| `benchmark`, `statistics` | Performance and statistical benchmark campaigns run on dedicated benchmark hardware/lanes rather than the functional single-node gate. |
| `browser`, `ftui`, `mcp`, `operator`, `packages`, `product`, `smokes`, `workspace` | UI, operator, TUI, MCP, and exploratory smoke suites are governed by their own lanes (`operator`, `e2e`) rather than FG-091's 45-owner set. |
| `admission`, `chronicle`, `claims`, `codec`, `evidence`, `fabric`, `graph`, `lab`, `model`, `object-fabric`, `objectstore`, `oracle`, `pack`, `proof`, `quota`, `resource`, `schema`, `search`, `storage`, `tier-a`, `toolchain`, `txn`, `verify`, `witness` | Subsystem-internal or separate-lane verification suites (`proof`, `tier-a`, `lab-admission`, unit/model lanes) whose parent FG-091 release obligations are gated through the 45 kept owners above. |

## 5. Verification Command and Structured Evidence

Run the profile lane locally:

```bash
./scripts/verify.sh release-single-node
```

The lane runs in order:

1. `./scripts/license_gate.sh`
2. `./scripts/verify.sh docs`
3. `./scripts/verify.sh constitution`
4. `scripts/e2e/run_all.sh --profile single-node`
5. Read-only bead-graph verification against `.beads/issues.jsonl`

Every run emits a structured NDJSON record carrying:
`sha`, `profile`, `manifest_digest`, `owners_expected`, `owners_reached`, `owners_open`, `suites_required`, `suites_passed`, `suites_missing`, `outcome`, `refusal_cause`, `elapsed_ms`.

Exit codes:

- `0`: All prerequisite lanes passed, all 45 kept owners are closed with exact FG-091 set equality, and all required suites passed.
- `3`: Structural checks passed, but one or more kept owners remain open (every open owner is listed with its current status).
- `1` / `2`: Prerequisite failure, manifest/registry parse error, planted or accidental owner-graph defect (`detached_owner`, `substituted_owner`, `tombstoned_owner`, `duplicate_owner`, `unexpected_owner`), unregistered suite in a claimed area, or required suite missing/failing after all owners close.
