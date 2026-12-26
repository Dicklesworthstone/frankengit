# FrankenGit

**A Git server with issues, reviews and merges in one Rust binary. It remembers every state it has ever been in, and it can tell you what became of any write.**

> **Status, December 22, 2026: working prototype, no release yet.** You can build it, run it on one machine and use it with ordinary Git. Do not trust it with your only copy of anything. The [current assessment](docs/REALITY_CHECK_AND_BRIDGE_PLAN.md) lists what works, what does not and what comes next.
>
> **License:** `LicenseRef-MIT-OpenAI-Anthropic-Rider`, the MIT licence plus a rider that withholds rights from named parties. It is source-available and **not** OSI-approved open source. See the [licensing decision](docs/LICENSING_DECISION.md).

## What it does that other Git servers do not

A usual forge keeps branches in Git, and issues and reviews in a database beside it. The two can disagree, and neither can show you yesterday. FrankenGit puts every change, to a branch or an issue alike, into one ordered list of decisions.

- **Read the past.** Ask for the branches, issues, pull requests or reviews as they were at any earlier decision.
- **Ask what happened.** If the connection drops during a write, look the write up by its key. The answer is "committed", "refused", or "never seen here".
- **Repeat a write safely.** Sending the same write twice returns the first answer. It does not create a second issue or a second merge.
- **Move a branch and close its pull request in one step.** There is no moment at which only half of a merge has happened.
- **Check a file yourself.** A client can demand proof that a file belongs to a state it already trusts. This needs a repository created with a Merkle layout, which is not the default yet.

It speaks ordinary Git over HTTP and SSH. The server is written in Rust without `unsafe` code of its own, and it never calls the `git` program.

## Try it in five minutes

You need Linux on x86-64, stock Git and [rustup](https://rustup.rs). No root, no database server. There is no download yet, so build the program first. The repository names its exact compiler, and `rustup` fetches it. The lock file lists 285 packages, so give the first build time. After that, the trial itself takes less than a minute of machine time. Its commands also use `cat`, `cut`, `grep`, `head`, `sleep` and `touch`.

```bash
git clone https://github.com/Dicklesworthstone/frankengit
cd frankengit
cargo build --release --locked -p fgit-cli --bin fg
mkdir ../fg-trial && cp target/release/fg ../fg-trial/ && ln -sfn fg ../fg-trial/frankengit && cd ../fg-trial
export PATH="$PWD:$PATH"
```

`fg` is also a job-control builtin in every common shell (`bash`, `zsh`, `dash`, `fish`), so FrankenGit also installs the shell-safe second name `frankengit` (a symlink to the same `fg` binary). Both `frankengit` on `PATH` and `./fg` or `env fg` run the same binary; usage output shows whichever name you typed.

<!-- quickstart:begin -->

**1. Create a forge and start it.**

```bash
umask 077
HERE="$PWD"
value() { grep -o "\"$1\":\"[^\"]*\"" "$2" | head -n 1 | cut -d '"' -f 4; }
frankengit setup init "$HERE/store" "$HERE/config" --listen 127.0.0.1:8476 --stop-file "$HERE/stop" > init.json
frankengit setup claim "$HERE/config" --idempotency-key first --token "$(value setup_token init.json)" > claim.json
frankengit serve-http 127.0.0.1:8476 --trusted-local --repositories-file "$HERE/config/repositories.table" \
  --continuous --stop-file "$HERE/stop" \
  --allow-receive --allow-issues --allow-outcomes --allow-pulls --allow-source > server.log 2>&1 &
for second in 1 2 3 4 5 6 7 8 9; do grep -q listening server.log && break; sleep 1; done
```

**2. Use it with ordinary Git.** Your access token goes into a private file, not onto the command line.

```bash
printf 'http://me:%s@127.0.0.1:8476\n' "$(value operator_token claim.json)" > git-credentials
git clone -c credential.helper= -c credential.helper="store --file $HERE/git-credentials" \
  http://127.0.0.1:8476/default/initial.git work
echo "Hello" > work/hello.txt
git -C work add hello.txt
git -C work -c user.name=You -c user.email=you@example.com commit -m "First commit"
git -C work push origin HEAD:refs/heads/main
```

**3. Open an issue, twice.** The second call repeats the first one exactly, as a client would after a lost connection.

```bash
ROOT="$(value repo_root init.json)"
TENANT="$(value tenant_id init.json)"
REPO="$(value repository_id init.json)"
ME="$(value principal_id claim.json)"
open_issue() {
  frankengit issue open "$ROOT" "$TENANT" "$REPO" 1 --trusted-local --principal "$ME" \
    --idempotency-key issue-1 --expected-version 0 --title "Parser is slow" --body "Large files take a minute."
}
open_issue > first.json
open_issue > second.json
value tx_id first.json
value tx_id second.json
```

Both lines show the same transaction. There is one issue.

**4. Ask what became of that write.**

```bash
frankengit outcome "$ROOT" "$TENANT" "$REPO" --trusted-local --principal "$ME" --idempotency-key issue-1 > outcome.json
value state outcome.json
```

It prints `committed`. For a key it has never seen, the answer is `key_not_observed`.

**5. Change the issue, then look back.**

```bash
frankengit issue edit "$ROOT" "$TENANT" "$REPO" 1 --trusted-local --principal "$ME" \
  --idempotency-key issue-1-title --expected-version 1 --title "Parser is slow on large files" > edit.json
frankengit at "$ROOT" "$TENANT" "$REPO" decision:3 issues
frankengit at "$ROOT" "$TENANT" "$REPO" latest issues
frankengit at "$ROOT" "$TENANT" "$REPO" decision:1 refs
```

Decision 3 shows the old title and the latest one shows the new title. At decision 1 the `main` branch does not exist yet.

**6. Stop it.**

```bash
touch stop
wait
```

<!-- quickstart:end -->

Everything lives in the trial directory. To start again later, remove the `stop` file and run the `serve-http` command from step 1.

## What works, and what does not

| Area | Today |
| --- | --- |
| Clone, fetch and push with stock Git, SHA-1 and SHA-256 | Works over HTTP and SSH. Two gaps: large clones send many more bytes than stock Git, and a push from a **shallow** clone fails (use `git fetch --unshallow` first). |
| Issues, pull requests, reviews, protected branches | Work, from the command line, over HTTP and in the built-in web pages. |
| Merging | Works for edits in the same files. A branch that **renames and edits** a file can report a conflict that Git would not have. |
| Search in code and history | Works on a local index. |
| Backup and restore | Works for one repository at a time. The supplied daily job still leaves out release files and attachments. |
| Webhooks | HTTP targets only. Do not run `fg webhook compact` with waiting deliveries: it can drop them. |
| Coding agents | They can work on a private copy and propose changes, locally and through MCP. The independent check of their work is **not** trustworthy yet. |
| CI | Runs trusted jobs on the same machine **without isolation**. Do not run code from strangers. |
| Encryption | None built in for HTTP. Keep it on the local machine or put a proxy in front. SSH works directly. |
| Disk use | High. Every version of a file is stored whole for now. |
| Several servers, several customers, package registry | Not available. |

### Why an unrelated LFS rule can leave a text merge alone

Suppose one branch edits the first line of `f.txt` and another edits the
last. The repository also has this line in `.gitattributes` on all three
snapshots.

```gitattributes
*.psd filter=lfs diff=lfs merge=lfs -text
```

With the default `builtin-attributes-v1` profile, the line merger sees the
original bytes of `f.txt`. The pattern matches Photoshop files. It has no
effect on this edit. Change the rule to `f.txt binary` and the same edits
need a human choice. Change it to `f.txt merge=union` and automatic
preparation stops with the path, rule and line that selected an unsupported
driver. FrankenGit never starts a program named in an attribute file.

The planner first reuses identical objects and one-sided changes. For a
two-sided content edit it checks the attribute files along the path in the
base, target and source trees. A closer directory takes precedence. Within
one file the last matching assignment for each attribute wins. If the three
trees disagree about the rules, the planner reports that difference. It
cannot quietly choose the rules from whichever branch happens to be checked
out. The [matcher and its limits](docs/NATIVE_BUILTIN_ATTRIBUTES_MERGE.md)
explain which patterns it accepts and how it bounds the work.

**Keep the preparation receipt with the bundle.** A receipt names the
algorithm and exact inputs. To resolve a stopped merge, retain the target,
source, base, method and profile. The resolver reconstructs that comparison
and requires a choice for every reported path. An edit to a clean path is
rejected. Review and application then use the resulting candidate commit.
When repeating a publication, reuse its original key and candidate.

For a worked command see [native merge preparation](docs/NATIVE_MERGE_PREPARATION.md).
The [upgrade guide](docs/SINGLE_NODE_UPGRADE.md#keeping-a-merge-reproducible-across-the-default-change)
lists the legacy spellings for automation. Rename detection still needs an
explicit profile. The attribute matcher makes no similarity guesses.

### When an approval arrives after a refused landing

Suppose a protected branch requires one review of the exact candidate at
the front of the merge queue. You can prepare that candidate before anyone
approves it. The PR and queue pages show the merge profile beside the
inspection report. The profile explains how FrankenGit combined the files.
The commit ID identifies the exact result the reviewer is being asked to
approve. An imported bundle can be inspected without a preparation receipt,
so the page leaves out the profile in that case.

If you try to land too early, the server can record an `EvidenceMissing`
refusal. Approval changes what a **new** attempt can do. Repeating the first
request with its original key still returns the refusal. Once you know that
decision and have the approval, submit the reviewed candidate with a fresh
key and the same queue and branch guards if they are still current.

If the connection instead drops before you know the result, keep the
original key, principal and command. A retry can recover a recorded decision
even after the queue moves. A decided request can omit the bundle on retry.
Keep the bytes until you have the decision, since a first submission needs
them. See [preparing the queue head](docs/NATIVE_HTTP_QUEUE_PREPARATION.md)
and [recovering a landing](docs/NATIVE_HTTP_QUEUES.md).

### Checking a candidate across clients

An agent can prepare the queue head with `fg mcp` and a reviewer can open
the same pull request in a browser. To compare their results, start with
the same snapshot, PR version, target and source tips, policy epoch and
commit metadata. A different timestamp alone can change the commit ID
while leaving the tree unchanged.

| Question | What to compare |
| --- | --- |
| Did both clients use the same rules? | Compare MCP `merge_profile` with HTTP `profile` in the preparation receipts. |
| Did they compute the same files and modes? | Compare the root tree IDs within the same object format. |
| Did they produce the same commit? | Compare the commit IDs. These also cover the ordered parents, author, committer and message. |
| Did they hand off the same bundle? | Compare the SHA-256 digests of the bundle bytes, even for a SHA-1 repository. |

If preparation stops at a conflict, compare the path bytes and conflict
kind. If it reaches a [resource limit](docs/NATIVE_BUILTIN_ATTRIBUTES_MERGE.md),
the planner stops before writing a bundle. A short pattern repeated across
many directories can consume the matching budget even when each file is
small. The planner caches identical attribute files by object ID and
charges matching work for each path it evaluates.

On disconnect the PR and queue pages clear draft choices, including the
replay base and the option to drop empty commits. An unresolved request
keeps its original bytes and key in memory. Save the recovery receipt
before leaving the page.

## Where to go next

| You want to | Read |
| --- | --- |
| Know the exact state, faults and plan | [Current assessment](docs/REALITY_CHECK_AND_BRIDGE_PLAN.md) |
| Install it as a service on a Linux server | [Single-node installation](docs/INSTALL_SINGLE_NODE.md) |
| See what is promised for the first release | [Single-node release profile](docs/SINGLE_NODE_RELEASE_PROFILE.md) |
| Check a Git feature | [Compatibility matrix](docs/GIT_COMPATIBILITY_MATRIX.md) |
| Find out which receiver still needs a webhook | [Resuming an interrupted delivery](#resuming-an-interrupted-delivery) |
| Understand the design | [The sections below](#tldr), then [ARCHITECTURE.md](ARCHITECTURE.md) |
| Read what was built when, feature by feature | [Integration log](docs/INTEGRATION_LOG.md) |
| Contribute | [CONTRIBUTING.md](CONTRIBUTING.md) and [AGENTS.md](AGENTS.md) |

FrankenGit is built spec-first. The [normative contracts](docs/NORMATIVE_PROTOCOL_CONTRACTS.md) were written before the code, every part must follow them, and some of what they describe is not built yet. The design sections below say which.

---

## TL;DR

FrankenGit is not “GitHub rewritten in Rust.” It is a forge designed around a different center of gravity:

- **one immutable repository decision stream and one tiny conditional authority head, rather than a mutable bare repository plus a separately authoritative product database;**
- **a production implementation that is pure Rust, strictly memory-safe in first-party code, and never links or invokes C Git, `libgit2`, or another Git engine;**
- **a design for parallel, per-core preparation and microbatched publication instead of forcing expensive work through one repository process (partly in use, see section 3 below);**
- **Git-object-aware adaptive transport, sparse semantic workspaces, typed graph fabrics, evidence-carrying agent changes, and locally reproducible releases;**
- **repair, checkpoints, indexes, policy promotion, and release publication that all follow the same body-first/root-last, anti-rollback discipline.**

The project is a synthesis of concrete machinery from Asupersync, FrankenSQLite, FrankenFS, FrankenSearch, franken_markdown, FrankenGraphDB, FrankenNetworkX, and Doodlestein Self-Releaser — combined with the object-store-native insight in Cursor’s “Git at Any Scale.” The initial 2026-08 stack specification named `fastapi_rust` for the gateway/API, `sqlmodel_rust`'s FrankenSQLite backend for derived projection read-models, a DOM-oriented pure-Rust/WASM primary web UI (Leptos or Dioxus with SSR and Tailwind, with a generated TypeScript client and React reference as the supported alternative), and the `frankentui` (`ftui`) kernel for a terminal TUI and optional terminal-style web surface. The detailed source-to-design map is in [`docs/FRANKEN_SUITE_DEEP_DIVE_SYNTHESIS.md`](docs/FRANKEN_SUITE_DEEP_DIVE_SYNTHESIS.md); the concrete defects found in the first-cut architecture and their dispositions are in [`docs/FRANKENSUITE_DEEP_AUDIT_2026-08-19.md`](docs/FRANKENSUITE_DEEP_AUDIT_2026-08-19.md).

### The problem

A conventional forge accumulates several partially authoritative systems:

- refs and objects inside mutable repository directories;
- issues, pull requests, protections, and queues inside a database;
- CI, artifacts, packages, search, graph, and notifications in separate services;
- caches and replicas with different notions of freshness;
- agents operating through human-shaped APIs and overly broad tokens;
- release systems whose “truth” is a remote workflow status and a mutable asset page.

At agent scale, the waste compounds: hundreds of workers clone or hydrate the same repository, assemble overlapping context, rerun overlapping work, produce ambiguous retries, and retain enormous derived state.

### The proposed solution

For each repository, FrankenGit defines canonical truth as:

1. immutable Git objects and immutable internal records;
2. immutable transaction seals and prepared evidence capsules;
3. an immutable sequence of `RepositoryDecisionBatch` objects;
4. one small authenticated `RepositoryAuthorityHead` selected by a linearizable conditional compare-and-swap.

A mutation becomes canonical only when the exact predecessor head is conditionally replaced. Any execution cell can prepare or attempt publication. Rendezvous routing, local caches, per-core lanes, and commit combiners make the healthy path fast but never become authority.

Everything else is rebuildable: bare repositories, packs, MIDX, bitmaps, commit graphs, FrankenSQLite read models, issue/PR tables, search/vector/graph generations, CI workspaces, dashboards, counters, and notification feeds.

---

## The architecture in one diagram

```text
Git clients / humans / agents / CI / mirrors
                    |
          pure-Rust Git/API gateways
                    |
          stateless execution cells
          /         |          \
 per-core prep   local MVCC   immutable bodies
 lanes/combiner  and caches   and segments
          \         |          /
             AuthorityStore
        conditional repository-head CAS
                    |
      immutable repository decision stream
                    |
     materializers / forge projections /
     search / typed graphs / repair / CI
```

The one strong operation is deliberately small:

```text
compare_exchange(
  repository_head_key,
  exact_predecessor_version_token,
  canonical_new_head_bytes
)
```

A backend is not trusted because it calls itself “S3-compatible.” It must pass the `AuthorityStore` conformance and fault suite, including ABA, ambiguous-response, proxy, failover, lifecycle, and version-token behavior.

The single-node profile implements the same authority interface with FrankenSQLite. Clustered deployments may use a conforming object store or a future small pure-Rust `fgit-authorityd`. Product semantics do not change with the backend.

---

## Core innovations

### 1. Repository decisions, not a database/repository split

**Status: in use.** Every push, issue, review and merge goes through it.

A successful repository mutation publishes one `RepositoryCommitRecord` binding:

- exact ref effects and resulting authenticated ref root;
- exact admitted Git object closure;
- exact forge-event batch and resulting forge-position root;
- policy input, decision, and evidence roots;
- retention and outbox effects;
- conflict, verifier, and resource receipts.

A merged PR cannot reach a state where the target ref moved but the PR remains open, or vice versa. Both effects belong to one committed record and one authority-head transition.

A `RepositoryDecisionBatch` may include many ordered terminal decisions and committed records. Refusals receive decision order for audit/idempotency but do not pretend to advance source history.

### 2. Stable retry identity and immutable outcomes

**Status: in use.** Steps 3 and 4 of the trial above show it.

A network attempt and a logical mutation are distinct. Ingress seals one canonical semantic request under one stable transaction identity. Reusing the idempotency key with different semantics fails closed.

After sealing, the transaction eventually has one terminal result:

- committed repository record; or
- canonical typed refusal.

Connection loss and cancellation are never reported as proof of non-commit. The client queries the authenticated outcome index by transaction identity.

### 3. Per-core preparation and group publication

**Status: partly in use.** The ref changes of one push can share a publication (`crates/fgit-admission/src/microbatch.rs`). Pushes from different connections are published one after another. The per-core lanes and the flat combiner are tested libraries in `fgit-txn`, and no server path calls them yet. A controller does run on every push. It calculates a batch size that nothing uses yet, and it can refuse pushes when it sees an overload. On slow storage it refuses too many (`frankengit-lone-push-refused-as-overload-ui81z`); `fg serve-http --combiner-window-mode static` turns that off.

In the target design, object validation, policy-independent analysis, graph/search work, tests, semantic effect construction, and witness generation run in parallel. Per-core append-only lanes avoid central hot locks and allocator traffic. A flat combiner:

1. gathers a bounded microbatch;
2. constructs the transaction conflict graph;
3. chooses a deterministic admissible order;
4. evaluates intents against scratch state;
5. emits target-disjoint net effects;
6. stages one decision batch and candidate head;
7. attempts one conditional head replacement.

A writer that loses the race keeps its sealed transaction, checks it again and retries it. In the target design it also refines its witnesses when that is expected to save more retry work than it costs. The code computes this refinement today and does not use the result yet.

“Different refs” is not automatically independence: branch protection, merge queues, quotas, retention, policy epochs, and forge aggregates can overlap even when ref strings do not.

### 4. ATP-Git: transport the object graph, not just a file

**Status: opt-in, not part of the first release.** `fg serve-atp` and `fg fetch-atp` move a repository between two endpoints, encrypted by default. Swarm scheduling by rarity and endgame requests are a library that no command uses yet.

Asupersync’s Adaptive Transport Protocol becomes FrankenGit’s native internal and aware-client transport profile. The design covers:

- exact and bounded probabilistic receiver have-sets;
- Git object/segment/pack delta plans;
- unique-byte deduplication with deterministic reconstruction;
- typed path graphs across direct, LAN, IPv6, tunnel, relay, mailbox, or other policy-approved paths;
- bounded multipath racing with loser cancellation and drain;
- swarm rarity and peer-availability scheduling;
- endgame duplicate requests;
- adaptive RaptorQ overhead and pacing;
- trust-scoped caches and peer evidence;
- complete deterministic transfer receipts.

It accelerates internal replication, agent/CI inputs, migration, repair, artifacts, and FrankenGit-aware clone/fetch. Ordinary Git clients still receive standards-compatible smart-HTTP/SSH streams from the pure-Rust Git engine. ATP-Git never changes native Git object identity or semantics.

See [`docs/ATP_GIT_PROFILE.md`](docs/ATP_GIT_PROFILE.md).

### 5. Git TreeFS: sparse workspaces with shared immutable inputs

**Status: in use on Linux** for agent and workflow workspaces, as ordinary directories. There is no mounted file system. The figures below come from the project’s own suite and still await independent verification.

An agent or CI job opens:

- an immutable Git tree/object base pinned to an exact repository state;
- a sparse, capability-scoped copy-on-write semantic overlay;
- lazy authorized object reads;
- typed edit intents and source-span lineage;
- explicit staged, visible, and durable output epochs.

The reference interface is a direct Rust API. The implemented Linux sparse-directory
adapter supports ordinary trusted local tools under `openat2` confinement. Its
invocation-owned source cache supports verified `FICLONE` reflinks on supporting
filesystems (`prefer-reflink`, `require-reflink`) and, under `reflink-or-hardlink` /
`require-hardlink`, falls back on non-reflink filesystems to mode-segregated
read-only (`0400`/`0500`) hardlinks into a private content-addressed cache with
atomic copy-on-write on first write (`copy_up_for_write`, `write_file`, and
pre-spawn copy-up of declared writable outputs). Measured at `0091e2732` with the
prebuilt `fg` debug binary (`scripts/e2e/suites/treefs/shared_host_materialization.sh`,
12/12 assertions) on Linux `ext4` (no `FICLONE`, hardlink + copy-on-write active)
for **1,000 simultaneously live workspaces over one 100 MiB (102-file) committed
tree** where every workspace performs a unique copy-on-write edit: total
inode-deduplicated physical allocation across all 1,000 live workspaces plus the
CAS cache is **113,057,792 bytes (~107.8 MiB) file blocks** (**121,262,080 bytes /
~115.6 MiB** including directories), or **8,192 bytes (8 KiB) file blocks /
16,384 bytes (16 KiB) total per additional workspace**, versus **104,869,888 bytes
(~100.0 MiB) file blocks / 104,878,080 bytes total per workspace** measured in
private copy mode on the same tree and filesystem (projected ~97.7 GiB for 1,000
copy-mode workspaces); additional workspace creation measured **40.9 ms p50 /
50.8 ms p95 / 42.0 ms mean** versus **1,181.0 ms mean** in copy mode, with 0
leaked entries on close and verified isolation against symlink, hardlink-alias,
and same-UID tamper attacks. *Non-claims:* this measures one local Linux `ext4`
host with a trusted same-UID profile and 1,000 live workspaces (not "a million
workspaces", not multi-tenant hostile-process isolation, and not a reflink-FS
extent measurement); FrankenFS/FUSE remains an architectural adapter path. Export
produces exact Git objects plus a proposed repository transaction; a workspace
gains no publication authority from a local file.

See [`docs/GIT_TREE_FS.md`](docs/GIT_TREE_FS.md).

### 6. Typed graph fabrics, not one opaque “knowledge graph”

**Status: partly in use.** `fg graph view` and context search use some of these graphs. The federation graph, max-flow and min-cut are planned.

The design keeps separate graphs for:

- commit ancestry and object reachability;
- files, symbols, calls, imports, and dependencies;
- ownership and review history;
- builds, checks, artifacts, and provenance;
- agents, tasks, capabilities, and evidence;
- object placement, failure domains, repair, and retention;
- federation and trust observations.

Exact, deterministic-derived, and statistical edges have different types and authority limits. Graph algorithms that can influence reviewer assignment, build order, context assembly, merge planning, placement, or risk declare an observable tie-break policy and emit a decision-path/complexity witness.

The algorithm palette includes reachability, SCC/condensation, dominators, bridges/articulation, shortest and k-shortest paths, matching, min-cost flow, max-flow/min-cut, topological/critical path, transitive reduction, centrality, community/k-core, and dynamic graph maintenance.

See [`docs/GRAPH_INTELLIGENCE_ARCHITECTURE.md`](docs/GRAPH_INTELLIGENCE_ARCHITECTURE.md).

#### Why a lower-ranked file can still earn a place in the context

Imagine a search for `authority` that finds two files about the same ref
update and a third about the checkpoint that preserves it. The first file
may already cover most of what the second contributes. With room for two
files, the checkpoint code can add more information per token.

On an indexed local repository, this example requests hybrid refinement
and sets a separate token budget for the suggested context. The search
term is the hexadecimal encoding of `authority`.

```bash
env fg search --context "$STORE" "$TENANT" "$REPO" --trusted-local \
  --object-format sha1 --refine-mode hybrid --refine-budget-ms 50 \
  --celf-token-budget 4096 ref=refs/heads/main term_hex=617574686f72697479 \
  context_selection=context-weighted-rrf-q16-v1
```

Look at `refinement.rank_changes` for the ranking and
`refinement.celf_packet.selected_paths_hex` for the suggested files.
The [selector](crates/fgit-graph/src/refinement/celf_context.rs) gives
each additional match on an already covered topic the same or less weight.
That lets it keep earlier gains as upper bounds in a priority queue. It
recomputes a candidate's gain when the candidate reaches the front, then
checks whether it still wins. This is the lazy part of cost-effective
lazy forward selection (CELF).

The selector compares exact gains per token before rounding for display.
It also checks the best single file that fits. If that file wins, the
greedy `trace` explains the alternative considered. Compare `achieved_ppm`
with `upper_bound_ppm` to read the certificate. For example, a score of
900 against an upper bound of 1,000 certifies at least 90% of the best
feasible coverage under that scoring rule. It says nothing about how
accurately those files answer the question.

Check the packet's `mode` and `fallback_reason` first. A zero time budget
or a pool below the configured minimum selects the deterministic ranked
fallback. The [live example](scripts/e2e/suites/node/graph_refinement_live.sh)
compares the generation and packet digests across the CLI, HTTP and MCP
for the same query in each object format.

**What happens when the request runs out of work or stops?** If the graph
stage spends its work budget, the refinement reports `budget_exceeded`.
The packet gets zero remaining time for greedy selection, so its own
fallback reason is `zero_time_budget`. It takes the authorized lexical
rankings in score order, skipping files that no longer fit. The original
`refine_budget_ms` still shows what the caller requested.

Cancellation has a different outcome. A cached graph answer must clear
the same final cancellation check as a freshly computed answer. The node
also checks the request while building the packet, including during
fallback and before returning the certificate. A cancelled selection
returns no partial packet. If a progressive client already received
`Initial`, it can keep those rows even when refinement fails.

#### Reading only the files that fit

The weighted example above lets you compare the suggested packet with
the excerpts that ordinary fusion returns. To spend source reads only on
the files in the packet, request `context-celf-v1`. This example keeps
the initial matches available while the node prepares up to two files.

```bash
env fg search --progressive "$STORE" "$TENANT" "$REPO" --trusted-local \
  --object-format sha1 --celf-token-budget 128 \
  ref=refs/heads/main term_hex=617574686f72697479 \
  context_selection=context-celf-v1 context_max_files=2
```

The file limit applies **after** ranking. A two-file answer can draw
from up to 32 authorized candidates. The token cost comes from local
features of each path. A short filename can still refer to a large
file, so use `context_max_source_bytes` to bound decoding and
`context_max_excerpt_bytes` to bound the source bytes kept in excerpts.

In the second record, read `answer.refinement.celf_packet.selected_paths_hex`
for priority order and join it to `answer.files` by `path_hex` for the
excerpts. The node reads each selected file once in raw path order.
If no candidate fits, a successful selection returns an empty file list
and zero source blob reads. The initial hits explain what was omitted.
Exit status 3 flags incomplete coverage, including deliberate omissions.
See [packet selection and read limits](docs/SOURCE_CONTEXT.md#packet-selection-and-read-limits)
for the same option over HTTP and MCP.

You can try this on the repository's **Combined indexed search** page at
`/ui/search/`. Enable source excerpts and choose **Token-budgeted packet
(CELF)**. Keep the original hits visible while the excerpts load by
enabling progressive delivery. A priority beside each filename tells you
when it was selected, even though the display stays in raw path order.

The downloaded report keeps the ordered paths, feature cost and
fallback reasons. It becomes available only after the terminal answer
has been checked and the stream has ended. The
[browser walkthrough](docs/SOURCE_CONTEXT.md#checking-a-packet-in-the-browser)
shows how to request that answer from JavaScript and explains what
the client checks before displaying it.

#### Why the first match can disappear from the final excerpts

Suppose `src/a.txt` and `src/run` contain the same matching blob. The
content channel sees both paths. With equal evidence, raw byte order
puts `src/a.txt` first. Set a four-token budget and a one-file limit,
and the only file that fits is `src/run`.

| Path | Word features | Three-byte features | Total cost |
| --- | --- | --- | --- |
| `src/a.txt` | `src`, `a`, `txt` | `src`, `txt` | 5 |
| `src/run` | `src`, `run` | `src`, `run` | 4 |

This small pool uses deterministic top-K selection. It skips a file
that would exceed the remaining budget and continues through the ranks.
Taking the first file and then checking its cost would lose both hits.
The two paths also explain why a consumer must join on the raw path
as well as the blob ID. The executable and the text file share bytes.

The [remote capture tool](docs/REMOTE_SOURCE_CONTEXT.md#select-excerpts-with-a-path-feature-budget)
can replay the selection when you inspect a saved bundle offline.
For a full 32-file pool, the server uses a priority queue to avoid
rescoring every candidate after every pick. The reader has a different
job. It can afford to recalculate every remaining gain, check the
winning path and compare the finished greedy set with the best single
file. That independent calculation can catch a stale priority or a
tie broken in the wrong order. It cannot tell you whether the search
index omitted an authorized match.

The same calculation checks how many scores the server had to refresh.
Each new file can only reduce the additional coverage of another file.
That makes a candidate's last known gain an upper bound on its next
gain. The first pick uses fresh scores. On each later pick, the server
must rescore the winner and every other file that still fits and whose
old priority beats the winner's new priority. A file that no longer fits
can be discarded without rescoring. The reader counts these cases and
checks the reported `lazy_reevaluations` even when the winning paths
and token totals look right.

#### What changes if you spend one more token?

Keep the one-file limit in the example above. At four tokens the first
path is too expensive, so the reader gets `src/run`. At five tokens the
higher-ranked `src/a.txt` fits and takes the only slot. A larger budget
can replace a file even when it cannot increase the file count.

Try **Compare token budgets** in a [browser packet result](docs/SOURCE_CONTEXT.md#comparing-token-budgets-without-another-search)
or use [`inspect --preview-tokens 5`](docs/REMOTE_SOURCE_CONTEXT.md#comparing-budgets-on-a-saved-packet)
on a saved capture. Both clients rerun selection over the original pool
of up to 32 candidates. They show the feature cost of each path, the
score changes reported by the node and the files that would enter or
leave the selection. This runs locally, even when the original budget
couldn't fit a single file. The original excerpts stay intact.

#### Taking a smaller packet back to the server

Suppose a teammate needs a shorter reading list for the same revision.
You can try several budgets offline, then spend a single read on the
one you want. In the [live graph example](scripts/e2e/suites/node/graph_refinement_live.sh),
the query `catalog` matches 32 files. A 36-token preview picks two.
At one token the same query still finds all the candidates, and the
node reads zero source blobs. An empty excerpt list alone cannot tell
you whether the index found anything.

To reproduce the decision on your own data, keep the manifest hash from
the original `context-celf-v1` capture. Use `inspect --preview-tokens`
and sort the candidates with a non-null `preview_position` by that
position. Then [continue from the pinned bundle](docs/REMOTE_SOURCE_CONTEXT.md#requesting-the-smaller-packet)
with the original terms and a smaller allowance. This works even if the
new selection includes a path whose bytes you never downloaded.

The preview uses the scores already in the bundle. The follow-up checks
read access again, pins the source revision and requires at least the
previously observed index checkpoints. A newer eligible index can change
the candidate pool. Use the new bundle's selected paths when deciding
which excerpts to show. Keep the parent and child receipts together so
you can trace the decision back to the original query.

#### Why the packet has two path orders

Suppose the search ranks `z` ahead of `a/a` and both fit. The native
`files` array still lists `a/a` first so readers can join excerpts to
the sorted source inventory. The packet records `z` first so a reader
with room for only one excerpt knows which one to show. Sorting both
arrays would preserve every file and lose that decision.

The browser and remote operator rebuild the
[native selection digest](crates/fgit-graph/src/refinement/celf_context.rs)
using the paths in priority order. They decode each hexadecimal path
back to its original bytes, preserving even names that are invalid UTF-8.
The SHA-256 input also includes the selection mode, candidate count,
token budget and spend, objective, upper bound, violation count and
greedy trace. If the best single file beats the greedy set, the trace
still describes the losing run. Both decisions matter when replaying
the comparison.

This check catches a receipt copied from another budget even if that
budget happened to select the same files. It cannot tell you who
produced the receipt or whether the semantic scores were good. The
[offline reader](docs/REMOTE_SOURCE_CONTEXT.md#select-excerpts-with-a-path-feature-budget)
checks the digest again from the full capture. The compact browser report
omits the trace, so save a capture if you need to repeat the check later.

#### Which dependencies really meet again?

Suppose two services pin the same library revision. A third project pins
both services. That forms a diamond, with two distinct routes from the
library to the downstream project. `fg graph org-impact` shows those
diamonds in `cycle_analysis.diamonds_4way`. A query for one seed lists
paths from that seed, while the join analysis covers the authorized
snapshot as a whole. A diamond elsewhere in that snapshot can appear
even when neither arm is reachable from the seed.

The pairwise engine first pairs the outgoing edges of each root. A root
with *d* consumers contributes *d²* ordered pairs before the engine checks
for a shared sink. [Leapfrog](crates/fgit-graph/src/leapfrog.rs) intersects
sorted candidate values one variable at a time and skips ranges that
cannot extend the current binding. The final ordering rule keeps one
orientation of each pair of distinct arms. Every reported diamond includes
the minimum authorization epoch and a count of distinct supporting edge
witnesses. The count alone cannot identify the edges.

The same engine can find directed triangles among issue links. On a
trusted local repository, set `FG_BIN` to a prebuilt executable and run
the following with the repository's actual object format.

```bash
"$FG_BIN" graph view "$STORE" "$TENANT" "$REPO" --trusted-local \
  --object-format sha256 --view graph-007 --join-engine leapfrog
```

Look under `analysis.coordination_joins.matches`. A triangle starts at
its smallest node ID, so rotating the start point adds no match.
Reversing all three links can yield a different match. To compare engines,
repeat with `--join-engine pairwise_reference` and pass the first reply's
`snapshot_token` as `--expected-head`. A moved head invalidates
the comparison. Either result is advisory.

#### Which edges support a match?

Append `--join-witnesses` to the command above or to a fresh
`graph org-impact --seed` query. Each match gains a `why_witness`
object. Read `derivations` as alternatives. Within one list, all the
edges are needed together. A second list describes another route to the
same result. Removing an edge that occurs in just one alternative leaves
the other alternative intact. If `truncated` is true, the engine reached
its [provenance limits](crates/fgit-graph/src/provenance_semiring.rs).
The lists can then omit edges or entire alternatives.

The IDs are fixed-width hexadecimal strings so a JSON reader can retain
all 64 bits. Compare them within the same authorized snapshot. For issue
links, the [coordination query](crates/fgit-node/src/graph_views.rs)
uses the directed node IDs and relation name. For a dependency diamond,
the [org-impact query](crates/fgit-node/src/org_impact.rs) numbers
authorized nodes in sorted order and binds the edge provenance digest
and both endpoint generations. A change in visibility can renumber
those nodes. The IDs are local explanations and confer no authority.

To check a triangle, pick the three directed edges in the reported
node order and close the loop from the last node to the first. The
[test helper](scripts/e2e/helpers/leapfrog_provenance_e2e.py) recomputes
their IDs, compares the complete set with both engines, and removes
each link in turn to check exactly which matches disappear.

#### How much work can a graph join do?

On `graph view --view graph-007` and `graph org-impact --seed`, you can
lower two independent [engine defaults](crates/fgit-graph/src/leapfrog.rs).
For example, append `--max-join-seeks 20000 --max-join-tuples 100` to the
command above. Both limits are inclusive and apply to either join engine.

| Option | Accepted range | What consumes the budget |
| --- | --- | --- |
| `--max-join-seeks` | 1 through 1,000,000 | Charged iterator work in Leapfrog or probes and matches in the pairwise engine |
| `--max-join-tuples` | 1 through 65,536 | Distinct output tuples after filtering, summed across patterns |

Each execution has one allowance. If coordination cycles use 80 of 100
slots, the triangle query can add 20. A 21st triangle refuses the entire
report. In org-impact, triangles run first and diamonds use the remaining
slots. A refusal in the second pattern reports its remaining allowance,
which can be zero. These flags do not cap graph construction, traversal
paths or intermediate memory. Checkpoint resume continues the pinned
traversal without rerunning the joins, so it rejects join options.

The organization snapshot also has [independent size limits](crates/fgit-graph/src/org_impact/mod.rs).
Both traversal and join analysis count at most 8,192 distinct authorized
nodes and 32,768 distinct authorized edges. Repeated copies of one edge
cost one slot. Two edges with different provenance digests cost two.
Admission stops at the first excess entry, before the join builds its
indexes. A refusal reports that first excess count, so it need not reveal
the total size of an oversized graph.

On exhaustion, `graph view` exits 3 with `resource_budget_exceeded` on
stderr and no report on stdout. `graph org-impact` exits 2 with a JSON
refusal. Neither command silently switches engines or returns a partial
answer. To reproduce a boundary on an unchanged snapshot, use the
successful engine's `seeks` value as the seek ceiling and the number of
matches as the tuple ceiling. For org-impact, add `cycles_3way_count`
and `diamonds_4way_count` to get that number. Omit a limit if the count
is zero.

To exercise both commands on disposable stores, run
`FG_BIN=/absolute/path/to/fg bash scripts/e2e/suites/node/leapfrog_provenance_e2e.sh`.
The [fixture](scripts/e2e/helpers/leapfrog_provenance_e2e.py) unlinks
and restores issue edges, changes access to one branch of a diamond,
and retries a paused query after revocation. The harness saves the first
raw reply for each case and engine in `replies.ndjson.gz`. In `joins.json`,
`raw_sha256` includes the engine name and seek count. The shared
`answer_sha256` excludes just those two fields and preserves tuple order.
Seek counts measure join work. Wall samples also include opening stores,
reading authorization state and writing the response.

### 7. CALM classification and obligation-typed side effects

Every operation is classified as:

- monotone/coordination-free;
- bounded commutative;
- coordinated.

Append-only immutable objects, evidence, and some social events can propagate without global coordination. Refs, authorization, retention, billing, merge queues, and destructive transitions require ordered authority.

Every side effect that acquires responsibility creates an obligation: object placement, authority-CAS attempt, secret lease, runner allocation, outbox delivery, workspace output, repair, context fetch, or billing reserve. An obligation must commit, abort, transfer, or drain before its Asupersync region closes. “Fire and forget” is not a valid state.

See [`docs/CALM_AND_OBLIGATIONS.md`](docs/CALM_AND_OBLIGATIONS.md).

#### Resuming an interrupted delivery

Imagine three registrations for the same destination. Route 7 subscribes to
issues, 8 to discussions and 9 to all public events. An issue arrives. The
operator runs [canonical fanout](docs/WEBHOOK_DISPATCHER.md#canonical-dispatch-with-an-explicit-route-intent)
with all three routes and a budget of one send. Route 7 acknowledges the
request. The worker stops before contacting route 9.

How does the next worker know where to start? Before the first send,
FrankenGit records the matching routes in the repository decision history.
The plan for this issue contains 7 and 9. Route 8 has no obligation for this
batch. On restart, the dispatcher checks the filtered plan against the saved
principal, route identities, endpoint bindings and retry schedules. With
the same command it can finish route 9 without sending to 7 again. Dropping
9 or adding a newly eligible recipient would change the plan and is refused.

To inspect a delivery on a trusted local node, first list the retained
entries. These commands use the variables from the quickstart and the
default SHA-1 format.

```sh
./fg webhook outbox "$ROOT" "$TENANT" "$REPO" --trusted-local
```

Set `DELIVERY_ID` and `DESTINATION` from the same entry. For an event
already claimed by canonical dispatch, read the matching routes.

```sh
./fg webhook progress "$ROOT" "$TENANT" "$REPO" --trusted-local \
  --delivery-id "$DELIVERY_ID" --destination "$DESTINATION"
```

For SHA-256 repositories, include `--object-format sha256` in both commands.
Add `--expected-head` with
the page's `snapshot_token` to require that exact view. A saved ID and
destination also let you read canonical progress after the entry leaves the
active outbox, subject to the [history limits](docs/WEBHOOK_OPERATOR_DELIVERY.md#recover-a-retired-delivery-receipt).

An `in_flight` marker means a send was reserved. If the worker disappears
before recording a reply, the receiver may already have processed the event.
HTTP recovery records that uncertainty as `indeterminate` and keeps the entry.
Check [the individual route states](docs/WEBHOOK_OPERATOR_DELIVERY.md#read-canonical-route-progress)
before considering explicit replay. A finished plan can still contain an
unknown outcome. A legacy local journal cannot establish canonical completion.

### 8. Repair is an authority-governed mutation

**Status: opt-in.** Nothing is protected until you run `fg repair protect`. Without folders it keeps one set of repair data inside the store, which helps against damaged files but not against the loss of the disk; `--repair-store` puts it on another disk. Objects above 4.125 MiB are then not covered: the command names them and ends with exit status 5. Three or more `--domain-store` folders on separate disks cover files up to 1 GiB and the loss of a disk together with the store. [Costs and layouts](docs/NATIVE_RAPTORQ_REPAIR.md#what-is-covered-and-where-the-repair-data-lies).

RaptorQ and replicas may reconstruct bytes, but decoder success is not acceptance. Recovered bytes must verify their original length, digest, internal/Git/LFS/package identity, manifest/Merkle closure, tenant namespace, and structural codec.

A verified repair then revalidates the current placement/retention authority before publishing. A repair prepared against stale state cannot overwrite a newer placement or resurrect deleted data.

RaptorQ applies only to registered immutable classes where coding wins against simpler replicas. It is not consensus, cryptographic integrity, authorization, or current metadata.

See [`docs/RAPTORQ_PERMEATION_MAP.md`](docs/RAPTORQ_PERMEATION_MAP.md).

#### When a missing shard hides a second failure

Suppose a disk fails and another disk returns a file of the right size with
one byte changed. Restoring just the missing file leaves the repository one
failure closer to data loss. The [one-node repair path](crates/fgit-node/src/storage_maintenance/raptorq_repair/lrc_por.rs)
keeps track of which shards it actually read and which ones matched the
manifest. A peer that fails verification joins the list of files to replace.

The opt-in `lrc-8-2-2` profile divides each chunk into eight data shards.
Each group of four has one XOR parity shard. Two additional RaptorQ shards
cover the whole chunk. Each row below assumes a healthy primary object and
a single affected chunk. The [node tests](crates/fgit-node/tests/raptorq_striped_large_blob.rs)
exercise the read counts and compare the restored files byte for byte.

| What went wrong | How repair proceeds | Shard files read |
|---|---|---:|
| One local parity shard is missing | XOR the four data shards in its group | 4 |
| One global parity shard is missing | Re-encode the affected chunk from the verified primary and check its descriptor | 0 |
| One data shard in each group is missing | Rebuild each independently from three data shards and local parity | 8 |
| Two data shards in the same group are missing | Gather the survivors for global recovery | 10 |
| One data shard is missing and a peer in its group is corrupt | Keep the good reads, discard the damaged input, recover both | 11 |

`repair_bytes_read` includes damaged shard bytes read during recovery.
`global_equivalent_bytes` counts one full set of data shards per reconstructed
chunk. Two separate XOR repairs in the same chunk can therefore save no
bytes at all. These counters exclude primary object reads, manifests,
metadata probes and the work of generating audit proofs.

**Why zero peer reads can still involve substantial work.** During
`fg repair run`, the node already has to verify the primary. It feeds the
bounded payload to the same streaming verifier used by the LRC decoder and
checks the native Git ID, strong payload commitment and chunk digests. If
only global parity is missing, the node reuses the affected slice of that
payload. It compares the regenerated descriptor with the manifest, including
the length, digest and proof root of every shard. A mismatch stops repair
before publication. A value of `1000` in `bandwidth_reduction_per_mille`
in this case means the node avoided all peer shard reads. The primary scan
and the work of encoding parity still took place.

For two losses in the same group, the decoder reconstructs the affected
chunk from peers and checks its bytes against the primary. Healthy chunks
need no peer reads. A missing or corrupt primary changes the plan. The node
reconstructs every chunk and verifies the entire object before replacing it.
`fg repair audit-por --heal` works from custody shards independently of the
primary, so its repair counts can differ from `fg repair run`.

Repair stages the files for an object before the last authority and
cancellation checks. Audit healing does this per chunk. Each rename is
atomic within its own directory. A failure on another device can leave
earlier renames in place. Repair writes same-size damage first so that an
interruption leaves a missing file or unhealthy primary for a retry to find.

**Choose the command by the symptom.** For an already protected repository,
use the same object format, key ring and ordered `--domain-store` paths as
the original `fg repair protect` invocation. The order assigns shard numbers.

- `fg repair run` checks the primary and looks for missing or wrong-sized
  shards. It reads peers as needed. A quiet run can miss same-size corruption
  in a shard it never opens. Exit 3 on a repairable preview lets you inspect
  the plan before repeating it with `--apply --expected-head "$snapshot_token"`.
  Take the token from the preview. A changed head requires a fresh decision.
- `fg repair audit-por` checks the protected shards even when the primary
  is healthy. Add `--heal` to repair failures. `fg doctor --audit-durability`
  also reports the audit as a structured card. The local responder reads
  each shard to construct its proof. The [32 KiB ceiling](crates/fgit-repair/src/por.rs)
  applies to one encoded proof. It says nothing about total disk reads.
- Let the verifier choose a fresh nonce from OS entropy. The explicit
  `--nonce-hex` option supports reproducible inputs. The replay guard lasts
  for one invocation, so callers supplying nonces must ensure freshness
  across invocations.

The [dual-format exercise](scripts/e2e/suites/repair/lrc_por_e2e.sh) uses
disposable repositories, an explicit logical-domain simulation and a pinned
Git oracle. It checks the mixed failure, a clean retry, audit healing, primary
loss and bundle identity. Physical device independence and remote proof
transport require separate evidence.

### 9. Identity-bound conformal/e-process policy

**Status: mostly reporting.** Most of these controllers record what they would do and do not decide yet.

Conformal bounds, e-processes/e-martingales, no-regret controllers, off-policy evaluation, changepoint detection, Beta posteriors, and Lyapunov/progress governors may adapt bounded operational policies such as:

- ATP path/block/repair parameters;
- cache and prefetch budgets;
- scrub/repair priority;
- search/rerank/context budgets;
- witness-refinement and retry policy;
- reversible admission throttles;
- canary escalation and resource allocation.

The evidence identity includes metric, population, selection rule, exact sequence window, regime epoch, candidate/fallback policy, assumptions, and numeric/toolchain fingerprint. Insufficient support or regime shift selects the deterministic fallback.

Statistics never decide Git identity, signatures, authorization, ref atomicity, retention roots, whether committed data exists, or irreversible punishment.

### 10. Local, root-last releases through DSR

**Status: planned.** Building, signing and checking a test bundle works. Publishing does not exist yet, so there is no release.

FrankenGit does not depend on GitHub-hosted Actions. Repository-owned commands define verification. Workflow YAML is a thin portable adapter executed locally through Doodlestein Self-Releaser/`act`, with macOS and Windows lanes on registered native hosts.

A release is authoritative only after the complete target matrix, exact asset set, checksum sidecars, SBOM, provenance, signatures, installer/extraction/version/smoke tests, and verification evidence pass. The signed local release manifest is published last. GitHub Releases is reconciled as a distribution mirror.

See [`docs/LOCAL_VERIFICATION_AND_RELEASE_PIPELINE.md`](docs/LOCAL_VERIFICATION_AND_RELEASE_PIPELINE.md).

---

## Beyond parity: what the architecture unlocks

The core innovations above are intended to make FrankenGit a correct,
economical forge. The same primitives — one authenticated head, an immutable
decision stream, content-addressed evidence, and pinned build capsules — will
also unlock five capabilities that are difficult to graft onto a mutable forge.
Two of them can be used today: proofs for single files, refs and objects, and
reading or searching past states with `fg at` and `fg bisect`. The others are
internal slices. Each stays scoped by the claim lattice, its comprehensive-plan
section, and its backlog work.

### Verifiable reads, not just verifiable writes

**Status: opt-in.** `fg verify-read`, `fg verify-ref` and `fg verify-object` work on
repositories created with a Merkle layout (`--root-layout ref-merkle-v2` or
`authority-object-merkle-v2`). `fg doctor` and `fg verify-read` report the
active layout and what it can prove, and `fg verify-read --head-floor <file>`
refuses rolled-back or forked heads against the last verified head seen by that
client. The default `legacy` layout cannot serve these proofs, and **path
absence is not proven yet** in any layout (`frankengit-prove-path-absence-1cjs4`
will add path-absence proofs from the existing Git tree objects later).

Every supported FrankenGit read will derive from an authenticated
`RepositoryAuthorityHead`. The verified-read protocol will let a ref,
object-membership, PR-state, or outcome answer carry a Merkle proof connecting
it to a head the client verifies independently. The authenticated roots and
bounded proof/verifier slices now include standalone native, HTTP and MCP
object proofs plus offline `fg verify-object` verification against an
independently retained head. Complete proof coverage, mirror/CDN serving, and
general product UX remain open. A verifying client authenticates its selected
head independently of the serving cell. (Plan §18.7, backlog FG-037.)

### Time travel as a product primitive

**Status: in use.** `fg at` and `fg bisect` read past states, as step 5 of the trial shows.
They have not been measured on very long histories.

Because canonical state will remain an immutable decision stream, “the entire
forge at decision N” will be a well-defined object rather than a reconstruction
heuristic over mutable tables. `fg at <decision>` will open a complete read-only
forge snapshot, and bisection will generalize from commits to forge state.
The [dated reality snapshot](docs/INTEGRATION_LOG.md#reality-snapshot-2026-10-21) above identifies the
bounded `at` and `bisect` implementation and its historical evidence.
The trusted-local [`fg bisect` command](docs/FORGE_STATE_BISECTION.md) can also
find the first published state where an exact workflow job concluded failure,
success, cancellation, timeout or action-required. It follows the latest
canonical observation for the selected branch, commit, publisher, workflow
graph and job, and catches temporary failures between successful runs.
The remaining historical projection work requires non-empty durable-history
coverage and verification of the production checkpoint path, not just parser
coverage or an older passing revision. A complete time-travel product is not yet
claimed. (Plan §31.8, backlog FG-038.)

#### Reading both sides of a checkpoint

Suppose a pull request was open when an operator checkpointed the repository
and closed before the next backup. The checkpoint receipt identifies the
state the operator captured and the head that published it. They share a
decision number but have different head IDs. A later decision can still
carry the old checkpoint pointer, so looking for the most recent occurrence
of that pointer would select the wrong pull request state.

For a newly published repository checkpoint, set `capsule_id` and
`published_head` from the corresponding JSON receipt fields. Keep each
field's complete string, including its algorithm.

```bash
env fg at "$root" "$tenant" "$repo" "capsule:$capsule_id"
env fg at "$root" "$tenant" "$repo" "capsule:$capsule_id" prs
env fg at "$root" "$tenant" "$repo" "capsule:$capsule_id" diff "head:$published_head"
env fg at "$root" "$tenant" "$repo" latest diff "capsule:$capsule_id"
```

The first summary names the receipt's `source_head`. The first diff should
report zero ref and PR changes because activation publishes no new decision.
The second diff can show the later closure. The same commands work against
a restored node with the retained history. The [position reader](docs/NATIVE_POSITION_SNAPSHOTS.md)
checks the activation against its predecessor and replays complete batches
from genesis. Current access rules still govern disclosure. The
[offline campaign](scripts/e2e/suites/bisection/forge_snapshot_offline.sh)
compares live and restored answers and checks both successful and refused
queries.

#### Did the reviewer approve this candidate at the time?

An approval and its withdrawal can leave both branches and the pull request
title unchanged. A ref diff alone will miss that sequence. To inspect PR 1
before and after a checkpoint, compare the reviewer decisions directly.

```bash
env fg at "$root" "$tenant" "$repo" "capsule:$capsule_id" reviews 1
env fg at "$root" "$tenant" "$repo" latest reviews 1
```

The reader follows each reviewer’s recorded event stream to its latest
decision at the selected head. The heading identifies the PR version and
policy epoch there. Each row shows the version the reviewer saw and whether
the vote covered an exact candidate commit or only the source. A vote can
be current at the checkpoint and withdrawn today. Merge admission still
checks present policy and votes. For the discussion behind a decision,
use `comments 1` at the same position.

#### Was an issue reopened between two closed snapshots?

Imagine the backup shows issue 1 closed and the current listing also shows
it closed. To check what happened between those observations, take the
`repository_commit_id` from the intervening issue command's committed
receipt. Keep the full identifier in `rcr`. This is a forge decision record,
distinct from the Git commit at the branch tip.

```bash
env fg at "$root" "$tenant" "$repo" "capsule:$capsule_id" issues --pin
env fg at "$root" "$tenant" "$repo" "commit:$rcr" issues --pin
env fg at "$root" "$tenant" "$repo" latest issues --pin
```

In the [offline scenario](scripts/e2e/suites/bisection/forge_snapshot_offline.sh)
the three rows for issue 1 read `[closed] v2`, `[open] v3` and `[closed] v4`.
Those versions count changes to that issue alone. The repository decision
sequence also advances for other work, so comparing version numbers alone
cannot tell you which decision reopened the issue. A ref and PR diff can
be empty throughout an issue edit.

Copy the entire `head:…` position after `issues at` into `position` to
inspect another view of that same state. The command resolves each endpoint
once. A later write can move `latest` without changing the saved identifier.

```bash
env fg at "$root" "$tenant" "$repo" "$position" refs
env fg at "$root" "$tenant" "$repo" "$position"
env fg at "$root" "$tenant" "$repo" "$position" diff latest --pin
```

The summary includes the retention root committed at that head. A saved
head identifies a read position. It reserves no storage and grants no access.
Replay still needs the retained history and current permission to read it.

### The evidence economy

Evidence-Carrying Changes and check receipts will be content-addressed and
self-describing so they can travel between organizations without silently
upgrading their claims. Schema, signing, import-policy, and adversarial slices
exist, but no deployed cross-organization exchange service exists. Imported
evidence will be allowed to tighten local checks and will never bypass them.
(Plan §34.8, backlog FG-039.)

### Deterministic build outputs as derived state

FrankenGit will treat deterministic CI outputs like other profile-identified
derived artifacts: trust-scoped, content-addressed, and keyed by the exact
`BuildInputCapsule`. The Unix
[durable output store](docs/DURABLE_BUILD_OUTPUT_STORE.md) now retains exact
producer receipts, capsule inputs and class quarantine across restarts by
replaying validated reuse operations. Current declaration and policy still
control every lookup. Production workflow reuse integration, a hostile-execution
substrate and a deployed payload-cache service remain incomplete.
(Plan §29.8, backlog FG-040.)

### Formal verification of the tiny core

The design concentrates trust into a deliberately small ordered residue: seals,
terminal outcomes, batch admission, one head compare-and-swap, and root-last
publication. Contained Lean theorems now cover named properties under explicit
boundary assumptions, as recorded in the generated claim table below. They are
not a proof of the production Rust implementation: the machine-generated
[refinement-bridge coverage inventory](proofs/fg041/generated/COVERAGE_INVENTORY.md)
lists every covered, differentially closed (live Rust `fgit-authority` /
`FsqliteAuthorityStore` interrupted-publication and CAS-loser-retry traces
checked by Lean `Refinement.lean`), and remaining gap class, and no claim may
cross that boundary without matching evidence. (Plan §40.8, backlog FG-041.)

---

## Pure Rust and dependency constitution

The production implementation is pure Rust on Rust 2024 with a dated current nightly pin.

Non-negotiable rules:

- every first-party crate uses `#![forbid(unsafe_code)]`;
- no C/C++ FFI or linked native Git/crypto/network/compression/database engine;
- no production subprocess invocation of `git` or another VCS engine;
- upstream Git is a separately executed, pinned differential oracle only;
- Asupersync is the sole async runtime;
- FrankenSuite crates are preferred for existing mechanisms;
- external crates are exceptional, fundamental, pure-Rust, registry-approved, and dependency-evidence tracked;
- no Tokio, generic ORM/database/framework stack, opaque distributed system, or alternate runtime in production;
- no empty crate scaffolds or in-memory maps presented as final durable abstractions.

World-class performance is expected from algorithmic work reduction, safe portable SIMD, dense layouts, bounded arenas, per-core lanes, immutable sharing, batching, and cache-aware data structures—not raw pointers or hidden C fallbacks.

See [`docs/DEPENDENCY_AND_MEMORY_SAFETY_CONSTITUTION.md`](docs/DEPENDENCY_AND_MEMORY_SAFETY_CONSTITUTION.md) and [`registries/dependency_policy.tsv`](registries/dependency_policy.tsv).

Under the 2026-11-11 constitutional alignment (`frankengit-root-doctrine-x2mv.4.15`,
independently verified at `cb36aafb`), `constellation.lock`,
[`docs/DEPENDENCY_AND_MEMORY_SAFETY_CONSTITUTION.md`](docs/DEPENDENCY_AND_MEMORY_SAFETY_CONSTITUTION.md),
and [`docs/ASUPERSYNC_AND_FRANKENSQLITE_INTEGRATION_PROFILE.md`](docs/ASUPERSYNC_AND_FRANKENSQLITE_INTEGRATION_PROFILE.md)
are synchronized on Asupersync `0.5.0`, FrankenSQLite `0.4.10`,
`sqlmodel-frankensqlite 0.5.0`, and `ftui 0.10.0` (`specified`):

- **Owner Decision OD-1 (`2026-11-11`, formerly cited as Owner Decision D1; distinct from Plan §47 D1 canonical codec):** FrankenGit's owned pure-Rust HTTP gateway and embedded vanilla browser UI are ratified as the primary web surface on `main` (superseding the initial `fastapi_rust` / WASM-first gateway-UI requirement without dropping the TypeScript/React alternative or precluding future WASM or `ftui` surfaces; see [`docs/ADR-0011-WEB1-GATEWAY-FRAMEWORK.md`](docs/ADR-0011-WEB1-GATEWAY-FRAMEWORK.md) and [`docs/ADR-0013-WEB3-PRIMARY-WEB-UI.md`](docs/ADR-0013-WEB3-PRIMARY-WEB-UI.md)).
- **Owner Decision OD-4 (`2026-11-11`, formerly cited as Owner Decision D4; distinct from Plan §47 D4 pure-Rust DEFLATE):** the transitive `stacker 0.1.25` -> `psm 0.1.32` (`DEP-262`) / `cc 1.4.3` (`DEP-182`) stack-pointer probe stub (`psm_s`) reached through `fsqlite-core 0.4.10` is recorded as a narrow ledgered carve-out (see [`docs/DEPENDENCY_AND_MEMORY_SAFETY_CONSTITUTION.md`](docs/DEPENDENCY_AND_MEMORY_SAFETY_CONSTITUTION.md) §5 and `NEG-046`).

The exact runtime, cancellation, connection, retry, shutdown and verification obligations remain in
[`docs/ASUPERSYNC_AND_FRANKENSQLITE_INTEGRATION_PROFILE.md`](docs/ASUPERSYNC_AND_FRANKENSQLITE_INTEGRATION_PROFILE.md).

---

## Git compatibility is constitutional

FrankenGit preserves ordinary Git where it claims support:

- native SHA-1 and SHA-256 object identity as distinct typed domains;
- exact object framing, pack/delta/DEFLATE, pkt-line, sideband, upload-pack, and receive-pack;
- protocol-accurate fetch/clone and push terminology;
- atomic/non-atomic push semantics;
- shallow/partial/promisor operation;
- tags, notes, submodules, signed pushes, LFS, commit graphs, bitmaps, MIDX, bundles, and migration subsets according to explicit registry rows;
- observable iteration order, tie-breaks, error/refusal behavior, and resource limits.

FrankenGit does **not** claim a fictional standardized “protocol v2 push” command. Fetch and push are tracked as separate services/capability matrices.

Compatibility is differential against pinned upstream Git versions and source-derived/adversarial corpora. “Clone worked once” is not evidence of compatibility.

Tier A covers pinned Git 2.54.0 over `git://` in SHA-1 and SHA-256 across
seven repository histories. On November 24 the optimized `f5960537` binary
**passed all 18 rows and all 624 checks**. The same executable served the
45,661-object mirrors over all three transports. Its official Tier A receipt
has SHA-256 `f6bfd526758883e9c50fc383e9467e11d7ebce110788dbd23cd2b13163f1a7b5`.

The earlier `a184cab0` binary passed 18 of 18 rows on one Linux worker
and 10 of 18 on another. The latter run encountered SHA-256 deadlines,
a connection reset and two late drains. Both affected histories subsequently
passed on both workers. The original discrepancy remains unresolved.

`./scripts/verify.sh tier-a` builds the executable and writes a
`tier_a_receipt.json`. These comparisons ran the declared suite and
official receipt generator with separately built release executables.
[Declared rows](registries/compatibility_tiers.tsv) ·
[Compatibility matrix](docs/GIT_COMPATIBILITY_MATRIX.md#tier-a-the-declared-differential-tier) ·
[Dated assessment](docs/REALITY_CHECK_AND_BRIDGE_PLAN.md)

### Replaying a compatibility decision

A successful clone answers a narrow question. A release reviewer also needs to
know which other operations ran, which candidate they exercised, and whether
any required evidence is missing. The [producer registry](registries/compatibility_ledger.tsv)
connects each matrix row to the suites that can supply that evidence.
`fg compat-ledger` uses the [Rust evaluator](crates/fgit-evidence/src/compat_ledger.rs)
for both generation and verification.

For example, the merge queue row (`GCM-052`) can reach `present` with a
successful [race and recovery run](scripts/e2e/suites/workflow/merge_queue_races.sh).
The tag row (`GCM-026`) needs both the tag lifecycle suite and Tier A evidence.
The lifecycle run alone leaves that row `partial`. Removing the queue receipt
from a fresh selection makes the queue row `missing` without changing the tag
result. This distinction lets a reviewer identify the next test to run even
when the overall release decision stays blocked.

To replay retained evidence, set `FG_BIN` to the native executable,
`CANDIDATE` to the independently recorded full source revision and
`RECEIPTS` to a directory containing one original `.ndjson` log per suite.
For Tier A, include the matching `tier_a_receipt.json` alongside the suite
log. Set `FGE_RELEASE_PROFILE=single-node` when collecting the runs. The
ordinary `debug` or `release` label describes how the executable was built.

```bash
work=$(mktemp -d)
args=(--profile single-node --revision "$CANDIDATE"
      --registry registries/compatibility_ledger.tsv
      --receipts "$RECEIPTS" --out "$work/ledger")
"$FG_BIN" compat-ledger generate "${args[@]}"
"$FG_BIN" compat-ledger verify "${args[@]}"
```

Run these commands from the repository root. Both commands use the same exit
codes. A partial campaign normally returns `1` on **both** calls. In a script
using `set -e`, capture that status explicitly before invoking verification.

| Exit | Meaning |
| --- | --- |
| `0` | The selected profile has admissible evidence for every required row. |
| `1` | The inputs produced a blocked decision. The bundle contains no release claims. |
| `2` | The command failed. Check input, output or projection mismatch diagnostics. |

Generation writes a fresh directory with `ledger.tsv`, `claims.json` and
`claims.md`. The TSV names the blocking rows and their reasons. When the
profile is admissible, the JSON carries canonical FG-055 frames and their
identities. Verification recomputes the three files and compares their bytes
without repairing them. Keep receipt paths stable because the ledger includes
artifact locations as well as content digests. A matching replay establishes
consistency with the supplied inputs. Build provenance and independent release
approval still require their own evidence.

The [live campaign](scripts/e2e/suites/release/compat_ledger.sh) demonstrates
the partial, failed and withdrawn cases with an existing executable. It also
checks that a stale revision, a wrong release profile and an optimistic edit to
a generated file cannot turn a blocked release into an approved one.

### What happens if a large push stops halfway through?

Suppose a non-atomic push contains 130 branch updates. The
[receive coordinator](crates/fgit-admission/src/microbatch.rs) can publish
them in groups of 64, 64 and 2. Each command has its own identity and
outcome. A group shares one conditional change of the repository head.
After a disconnect the first 128 decisions might already be durable,
even if the client saw no status lines.

An intervening background checkpoint can change the head without deciding
any more commands. To continue across it, asynchronous admission checks
the stored capsule against the exact predecessor and verifies the
decisions it attributes to this push. An authorization tied to one exact
head cannot be extended across a checkpoint this way.

For a keyed HTTP push, the original principal with an `outcomes-read`
grant can use the [receive recovery API](docs/HTTP_RECEIVE_SESSION_RECOVERY.md)
when the server has enabled it. Read the per-command observations in
wire order. A recorded refusal is terminal. An unresolved observation
can still change. Listing today's refs cannot reconstruct that distinction
after another writer has moved a branch.

| Response `state` | What the caller knows |
| --- | --- |
| `session_not_observed` | There is no verified command list for this lookup. The push could still have taken effect. |
| `partial` | The command count is known and at least one outcome remains unresolved. |
| `complete` | Every outcome is terminal. Check each one for a commit or refusal. |

If all updates must succeed together, request an atomic push. The
[admission limits](docs/GIT_COMPATIBILITY_MATRIX.md) allow up to 4,096
commands in one atomic push and 16,384 in a non-atomic session. Byte,
object and work limits apply independently. The
[many-ref suite](scripts/e2e/suites/transport/many_ref_admission.sh)
compares the last permitted count with one additional command so that
a server which fails halfway through a permitted push fails the test too.

### What a transport receipt proves

Suppose a client can list refs over HTTP but fails as soon as it requests
objects. A successful advertisement alone would miss that failure. The
Smart HTTP upload row (`GCM-001`) brings together three observations.

| Producer | What to inspect |
| --- | --- |
| [Smart HTTP smoke](scripts/e2e/suites/transport/smart_http_smoke.sh) | Stock Git can clone, fetch and push over HTTP in both object formats. |
| [Capability parity](scripts/e2e/suites/transport/capability_parity.sh) | The transports agree on their advertised capabilities. |
| [Stock transport campaign](scripts/e2e/suites/transport/stock_transport_capabilities.sh) | Clients can act on those advertisements and complete a clone. |

The stock suite can also isolate a single operation. For example,
`FGIT_STOCK_TRANSPORT_FOCUS=absent-deletes` exercises deletion of a missing
ref and can finish successfully before the clone checks run. The compatibility
collector selects `all` explicitly, even when the calling shell has a diagnostic
focus set. For a successful stock receipt the native reader checks the terminal
focus, both client campaigns, the pinned client identity and the individual
clone assertions for SHA-1 and SHA-256 over Git, HTTP and SSH. Editing the
focus label on a diagnostic log leaves those assertions missing.

To investigate a partial row, look up `GCM-001` in `ledger.tsv`. The
`demotion_reasons` column identifies missing producers. The `artifacts`
column binds the retained paths to their byte digests. You can supply the
three logs in any order with repeated `--receipts` arguments. If a runner
receipt already includes one of those suites, omit its standalone log.
The reader rejects overlapping evidence so that input order can never
select a more favorable attempt.

SSH upload and receive share the stock campaign and the
[OpenSSH interoperability suite](scripts/e2e/suites/transport/ssh_git_compat.sh).
That suite pushes a delta-bearing history, fetches changes, interrupts a
clone and compares the objects served by SSH and HTTP from the same node.
Those two receipts can establish SSH receive (`GCM-004`). SSH upload
(`GCM-002`) stays partial until the capability parity receipt is also
present. Check the SSH log's `base_bytes` and `versions` fields before
drawing conclusions about transfer size. The default fixture exercises
interoperability. The suite documents a separate large-transfer run with
a release executable.

### Replaying a suite runner receipt

The native reader also accepts the `receipt.ndjson` produced by
[`run_all.sh`](scripts/e2e/run_all.sh). This is useful for claims that
depend on several producers. For example, the issues and pull requests row
needs both the issue lifecycle run and the PR workflow run. Supplying only
one of those logs leaves the row partial. The review row has a separate
pair of producers.

With the same `FG_BIN` and `CANDIDATE` as above, this example runs both pairs
against one candidate. Use a fresh directory and keep the runner receipt
beside its original `scripts/` directory.

```bash
work=$(mktemp -d)
FGE_RELEASE_PROFILE=single-node FG_BIN="$FG_BIN" scripts/e2e/run_all.sh \
  --out "$work/run" \
  scripts/e2e/suites/forge/issues_notifications.sh \
  scripts/e2e/suites/forge/pr_workflow_gaps.sh \
  scripts/e2e/suites/smokes/candidate_review.sh \
  scripts/e2e/suites/smokes/source_review.sh
args=(--profile single-node --revision "$CANDIDATE"
      --registry registries/compatibility_ledger.tsv
      --receipts "$work/run/receipt.ndjson" --out "$work/ledger")
"$FG_BIN" compat-ledger generate "${args[@]}"
"$FG_BIN" compat-ledger verify "${args[@]}"
```

The reader checks the aggregate's run identity and sequence, resolves each
first-attempt log under the supplied directory, and compares its digest,
build labels and assertion IDs with the runner's record. The selected,
started and successful script sets must agree. Each credited row references
the aggregate digest, which binds the individual log digests. Editing a
child alone breaks that link.

This input form requires a complete, successful runner invocation. An
incomplete or inconsistent aggregate returns `2`. Use the individual log
form above to diagnose failed producers or to pair a Tier A summary with
its child log. A successful four-suite run still leaves other required
rows without evidence and returns `1` from the ledger commands.

### How Tier A fits into a single-node campaign

The [Tier A registry](registries/compatibility_tiers.tsv) names a suite
and an assertion for each Git operation and object format. A standalone
Tier A run names exactly those suites. A single-node release run discovers
absolute script paths and includes other required suites as well. The
[receipt reader](scripts/e2e/helpers/tier_a_receipt.py) checks that entire
selection against the [single-node manifest](scripts/e2e/manifests/single-node.tsv)
before matching each Tier A owner to its repository-relative name. This
keeps a successful Git comparison tied to the campaign that actually ran.
For example, a changed log from a different required suite invalidates the
campaign even if the Git comparison itself still has the same bytes.

For a retained single-node campaign, keep `tier_a_receipt.json` next to
`receipt.ndjson` and keep the original child directories in place. Pass
the receipt **file** to `--receipts`. The [native reader](crates/fgit-cli/src/compat_ledger/receipts.rs)
matches the summary's revision, executable digest, registered tuples,
run IDs and passed assertion IDs to the retained evidence. Tier A producer
entries cite the summary digest. Other producers in the same aggregate
cite the runner digest.

The envelope, child logs and summary share a 64 MiB input budget. The
summary also has a 1 MiB JSON limit. An absent summary leaves Tier A
evidence missing. A directory or a symlink at the summary path is an input
error. This distinction helps a reviewer tell an incomplete run from a
damaged collection of receipts.

### Combining retained compatibility runs

The standalone Tier A command writes its summary in the campaign directory
and its runner receipt under `run/`. A reviewer can combine these files
with a separate producer directory by repeating `--receipts`. For example,
the tag lifecycle suite and the registered Tier A clone comparisons both
contribute to `GCM-026`. Neither input has to be moved or rewritten.

Set `TIER_A` to the original Tier A output directory and `OTHER_LOGS` to
the directory of other producers. Collect both with the same candidate,
executable and `FGE_RELEASE_PROFILE=single-node`. As above, an incomplete
selection returns exit code 1 even when verification reproduces it exactly.

```bash
work=$(mktemp -d)
args=(--profile single-node --revision "$CANDIDATE"
      --registry registries/compatibility_ledger.tsv
      --receipts "$TIER_A/run/receipt.ndjson"
      --receipts "$TIER_A/tier_a_receipt.json"
      --receipts "$OTHER_LOGS" --out "$work/ledger")
"$FG_BIN" compat-ledger generate "${args[@]}"
"$FG_BIN" compat-ledger verify "${args[@]}"
```

The CLI sorts paths and checks every first attempt before grading the
combined selection. All inputs share the byte and run limits. A second
receipt for the same producer, a second summary or conflicting executable
digests on successful runs for one candidate cause a refusal. If the summary
is already beside the runner receipt, omit its explicit argument.

---

## Agent-native collaboration

**Status: partly in use, and one part must not be relied on.**

| Part | Today |
| --- | --- |
| Private workspace, saved context, proposed change with evidence | Works from the command line and MCP. |
| `IntentRun` | Holds the allowed operation classes, a budget and an expiry. It is not signed. Ref and path limits live in separate agent credentials. |
| Broker for network, secret and outside effects | Not connected. Only tests use the outside-effect class. |
| Independent verification | **Not trustworthy.** Any key can act as the verifier, so an agent on the same machine can approve its own change. |

In the target design, an agent operates through a signed `IntentRun` sponsored by a human or service principal. Authority is attenuated by repository, ref, path, object/secret/effect class, network domain, time, compute, storage, transfer, token, and monetary budget.

The run receives provenance-preserving `ContextPacket` objects and a TreeFS workspace. Network, secret, CI, publication, package, and external-service effects are meant to go through a non-textual capability broker and return immutable receipts.

An `EvidenceCarryingChange` binds:

- exact base authority state and proposed Git object closure;
- workspace intents and net effect;
- context identities, transforms, ranks, and omissions;
- tests/checks/build/tool/effect receipts;
- claimed invariants and explicit non-claims;
- graph/conflict/complexity witnesses;
- verifier attestations and independence class;
- requested publication/effects and budgets.

The rule behind all of this: text from a repository or a search result is data. It must never widen capabilities, reveal secrets, suppress mandatory verification, approve a change, or alter retention or disclosure policy.

See [`docs/AGENT_PROTOCOL.md`](docs/AGENT_PROTOCOL.md).

### Available agent context interfaces

`fg agent context` reads real indexed source from an existing node into an
Agent Protocol `ContextPacket`. It requires an explicit trusted-local grant and
operator-asserted sponsor, authenticates the current authority head, and binds
source identity, index generations, omissions, byte ranges and expiry into the
result. Repository excerpts are emitted separately as untrusted data. A moved
expected head, missing required index, expired request or exceeded output bound
refuses; the command does not rebuild indexes or publish changes.

The authenticated HTTP `source/agent-context` endpoint and the independently
granted MCP `frankengit_agent_context` tool now use that same implementation.
HTTP binds the sponsor to the current read credential; MCP binds it to the
operator's launch principal and exact repository incarnation. Client arguments
cannot select a different identity. Both preserve exact evidence and explicit
partial results, with finite deadlines and complete-document output bounds.

This is a read-only, invocation-local run. It does not create a durable run
controller, authenticate a remote agent principal or grant effects. Complete
context exits 0; bounded partial context reports its omissions and exits 3.
See [the command and limits](docs/AGENT_CONTEXT_COMMAND.md) for setup, byte-safe
selectors, exact-head preconditions and the JSON evidence contract.

Native durable tasks can now retain source context in their original claim:
`fg agent task native prepare-claim --context-spec` reads existing strict source
indexes under explicitly granted read operations, then saves the ContextPacket,
source/index/span/omission evidence, operator selection and fixed limits in the
private request. Those identities bind the claim plan and later patch candidate.
`fg agent task native context` verifies the original request/run pins and reads
that saved observation after restart, expiry or source advancement without
reissuing source reads. Existing requests without context remain compatible.
See [native task source context](docs/NATIVE_AGENT_TASK_CONTEXT.md) for the bounded
selection profile, combined preparation/patch budget, and verification scope.

`fg agent task show` now reads an exact task through the concrete Beads adapter
and binds its observation to a native authenticated repository head. It exposes
an unclaimed-task snapshot when the row supports one, preserves stored claim
history, and labels task content as untrusted data. The same adapter prepares
native claims from the existing pulse, plan and complete run, then confirms
ownership from both the database and flushed export. Native ownership does not
activate an agent claim or authorize publication. See
[the Beads command and adapter](docs/AGENT_CONTROL_PLANE_BEADS_ADAPTER.md).

`fg agent recover` inspects one original native publication after restart.
`fg agent settle` now durably acknowledges that publication's authenticated
committed or refused outcome in its existing responsibility journal. The
explicit trusted-local command checks the original principal under exclusive
journal custody, requires independently retained run/tail anchors, and can
finish a matching interrupted ACK without duplicating it. It returns the new
tail for independent retention; an undecided transaction leaves the journal
unchanged. This closes one publication's cleanup debt, without resubmitting a
transaction, renewing a capability or establishing whole-run quiescence. See
[agent publication settlement](docs/AGENT_EFFECT_JOURNAL.md#cli-publication-settlement).

`fg agent settle --action abort-reserved` also clears a recovered publication
reservation that never reached its durable start boundary. It requires the same
original principal and independently retained run/tail pins, appends only the
checked deterministic Abort frame, and refuses started work or any unrelated
suffix. Its receipt reports `canonical_status: not_observed`: another attempt
may have published the same transaction, and reservation cleanup neither
cancels that transaction nor permits a retry. See
[reservation recovery](docs/AGENT_EFFECT_JOURNAL.md#abort-a-recovered-pre-start-reservation).

---

## Deployment profiles

### Embedded

**Status: works.** This is what the trial above starts.

- one binary/node;
- FrankenSQLite authority profile and local immutable object fabric;
- same canonical formats and transaction semantics as clustered operation;
- local TreeFS/materializations/search/graph;
- portable capsule backup/export.

### Self-hosted cluster

**Status: planned.** A clustered authority exists as a separate program, and no `fg serve` command can use it yet. The target:

- stateless execution cells;
- conforming conditional authority backend or future `fgit-authorityd`;
- policy-driven immutable placement;
- active-active reads/materializations/projections;
- any eligible cell may attempt canonical publication;
- no repository “home cell” correctness dependency.

### FrankenGit.com

**Status: a demonstration.** One machine serves public repositories. None of the following is offered as a service yet.

The plan adds managed global placement, quotas/accounting, SSO/SCIM, audit/compliance, hosted runners, premium retention/recovery, abuse controls, support, and measured SLOs. It must not fork canonical formats or make self-hosted correctness depend on proprietary services.

### Offline/local-first

**Status: bundles work. Exchange between independent forges is planned.**

Exact capsules, immutable bundles, local refs/forge events, and evidence can be exchanged later. Remote protected refs become observations or proposed transactions, never CRDT last-writer-wins authority.

---

## Verification doctrine

The project distinguishes:

```text
invariant > proof > bounded_model > statistical > slo > benchmark
```

Weaker evidence cannot justify a stronger claim. Every public claim names scope, evidence, assumptions, current source/toolchain/profile, and expiry/revalidation rule.

Replay completeness is explicit:

- replayable;
- structural replay;
- verifiable when named external artifacts are supplied;
- audit only.

Failed hypotheses, rejected architectures, performance regressions, and cutover failures live in an append-only negative-evidence ledger so future agents do not repeat them.

### Checked claim status

This block is generated by `fgit-registry-check claims-status`. The checker
refuses a stale block and automatically demotes a verified row when a committed
artifact no longer matches its exact digest.

<!-- franken-claims-status:begin -->
| Claim | Class | Effective status | Scope | Readiness wording |
| --- | --- | --- | --- | --- |
| CLM-001 | CLAIM-006 | verified | claim-artifact-identity-binding | artifact-change-demotes-this-narrow-claim |
| CLM-002 | CLAIM-002 | verified | fg041-lean-theorem:terminal_outcome_is_unique | machine-checked-within-the-contained-lean-model-under-three-named-boundary-assumptions-only |
| CLM-003 | CLAIM-002 | verified | fg041-lean-theorem:ref_and_forge_visibility_is_atomic | machine-checked-within-the-contained-lean-model-under-three-named-boundary-assumptions-only |
| CLM-004 | CLAIM-002 | verified | fg041-lean-theorems:accepted_publish_is_continuous,head_chain_is_continuous_and_monotone,interrupted_publication_is_anti_rollback | machine-checked-within-the-contained-lean-model-under-three-named-boundary-assumptions-only |
| CLM-005 | CLAIM-002 | verified | fg041-lean-theorems:unsealed_decision_is_not_fabricated,crash_retry_does_not_lose_or_fabricate_decision | machine-checked-within-the-contained-lean-model-under-three-named-boundary-assumptions-only |
| CLM-006 | CLAIM-006 | implemented | fg036c-multicell-read-admission-storage-and-capacity-benchmark | reproducible-benchmark-over-one-named-single-host-configuration-only-with-exact-counts-for-storage-and-admission-and-noise-floor-gated-timings |
| CLM-007 | CLAIM-003 | verified | Git OID equality and argument types in eight compiler checks | At 8c71b850 four matching cases compiled and four crossed cases returned E0308. |
| CLM-008 | CLAIM-002 | verified | fg041-lean-theorems:deterministic_tie_break_preserves_serial_equivalence,durable_epoch_survives_process_crash,retention_revalidation_forbids_live_object_reclaim | machine-checked-within-the-contained-lean-model-under-three-named-boundary-assumptions-only |
<!-- franken-claims-status:end -->

The initial local commands are:

```bash
# Choose a durable target directory unique to this verification pane.
export CARGO_TARGET_DIR=/data/frankengit-targets/verify-my-pane
./scripts/verify.sh docs
./scripts/verify.sh constitution
./scripts/verify.sh fast
./scripts/verify.sh proof
./scripts/verify.sh full
./scripts/verify.sh release-single-node
./scripts/verify.sh release
```

Build-backed lanes require that private target directory and respect Cargo/RCH
routing. Returned native checker tools run against the caller's checkout; see
the [local verification profile](docs/LOCAL_VERIFICATION_AND_RELEASE_PIPELINE.md).

The `proof` lane replays the recorded reference histories and both orders of a
two-writer publication race with the pinned Lean kernel. It also checks that a
stale vector or a changed claim artifact is refused. [FG-041 inputs and toolchain](proofs/fg041/README.md)

The documentation/constitution/fast bootstrap lanes exist today. `full` and `release` deliberately return a typed exit-3 refusal until real conformance, fault, native-target, and artifact gates land; a dormant gate never reports success.

### Reproducing a stock-client failure

When a clone fails on one machine, the first question is which two binaries
actually spoke to one another. The [first-clone suite](scripts/e2e/suites/node/first_clone.sh)
uses an explicit prebuilt `FG_BIN`. Its [launcher](scripts/e2e/oracle/suite.sh)
checks the local Git installation against the [pin and receipt](scripts/e2e/oracle/oracle.sh)
before starting the client or the server. A missing receipt yields
`FGIT_ORACLE_UNAVAILABLE` and exit 69. Installing a newer Git on `PATH` has
no effect on that prerequisite.

With a receipted Git 2.54.0 installation and a matching Linux build of `fg`,
run the following from the repository root.

```bash
export FG_BIN="$CARGO_TARGET_DIR/debug/fg"
export FGIT_ORACLE_ROOT="$HOME/.cache/frankengit/git-oracle"
scripts/e2e/suites/harness/harness_portability.sh
scripts/e2e/suites/node/first_clone.sh
```

The launcher uses Bubblewrap to put the node, the client and any helper
processes on the same private loopback interface. The source tree and client
installation are read-only. A run directory carries the output back to the
host. This lets the suite exercise protocol negotiation, compare transferred
refs, run a strict object check and compare the checked-out files. Each check
answers a different question. Two clones can have the same files at the tip
even if one lost a tag or failed to transfer part of the history.

Use the artifact path printed at exit to open `e2e.ndjson`. Compare
`fields.fg_sha256` and `fields.git_oracle_sha256` before replaying a result.
The replay command restores the seed, schedule, failpoint, attempt and
selected paths. Rebuilding a binary in place can change its bytes without
changing that command. The terminal record reports failed assertion IDs,
outstanding obligations and any children that required forced cleanup.

The portability checks also distinguish two kinds of scripts. The core
harness runs with Bash and standard system utilities. Suites that call
Python 3 declare `fge_context helper_runtime python3` so the requirement is
visible in run records. Cargo wrappers inherit the caller's offload settings
and private target directory. A standalone wrapper can allocate a private
target under its own run directory. A target resolving to the shared
repository `target/` is refused.

### Following a Rust test from the build worker to the suite

The machine compiling a test may have no access to the suite's temporary
directory. For example, the [TreeFS export suite](scripts/e2e/suites/treefs/export_crash.sh)
creates a corpus with a pinned Git oracle, then asks a Rust test to read it.
The suite also needs to observe whether a process aborted before writing its
fingerprint. Both checks depend on where the test **runs**.

Suites use [`fge_cargo_test`](scripts/e2e/lib.sh) to separate those jobs.
The [host runner](scripts/e2e/helpers/cargo_test.py) asks Cargo to build
without running tests. It matches the requested package, target kind, name
and source file against workspace metadata and Cargo's artifact records.
For a worker path it checks the native target layout under the caller's
private target directory. When RCH supplies a delivery receipt, the returned
path must belong to that delivery. The runner checks all requested programs
before launching any of them, then starts each in its package directory
with the suite's inputs.

For a step named `recovery-races`, look under
`capture/recovery-races.cargo/` in the run directory.

| File | What to check |
| --- | --- |
| `build.stdout`, `build.stderr` | Cargo records, compiler diagnostics and worker messages |
| `test.stdout`, `test.stderr` | Original test streams. A result location such as `stderr@120` is a zero-based byte offset in that file. |
| `combined` | Both test streams, grouped by program, for checking required names and forbidden text. Stream order here does not establish event timing. |
| `program.json` | For a single program, the executable path and digest used to check restarts within the suite |

A missing or stale executable gives an `environment` result. For a fresh
attempt, use a new private target directory. A test that exits successfully
without reporting any executed tests gives `no_test_output`. A filter that
matches nothing can produce this result. Check the step's filter against
the test names before retrying.

The TreeFS restart drill reuses the same checked executable bytes in fresh
processes. Each interrupted run must die by `SIGABRT` and leave no
fingerprint. Each completed restart must reproduce the baseline fingerprint.
This checks deterministic export planning across processes. Recovery of a
durable journal is a separate question.

### Reading a suite result after a retry

For a run that includes both the clone and its checks, give the
[suite runner](scripts/e2e/run_all.sh) a fresh directory. With the same
prebuilt binary and pin as above, this example keeps the first attempt
available for comparison if the second one succeeds.

```bash
out=$(mktemp -d)
scripts/e2e/run_all.sh --out "$out" --attempts 2 \
  "$PWD/scripts/e2e/suites/node/first_clone.sh"
```

Start with `$out/receipt.ndjson`. A `suite_script` record tells you how
many attempts ran, how the first one ended and which log the runner
graded. The final `suite_terminal` record reports the outcome across
scripts. A failure followed by success is `flaky`, even if the retry
happened inside the script. The runner refuses to reuse a receipt or
script directory. Otherwise a script that stopped before opening its
log could appear to have passed using yesterday's assertions.

If the release checker reports a target mismatch, compare `env.target`,
`env.profile`, `env.features` and `env.revision_dirty` in the runner and
child records. The isolated Git client receives the driver's build labels.
A null dirty flag means the caller did not establish the source tree's
state. It takes a fresh measurement to claim a clean checkout.

### What the performance lane measures

Suppose a clone gets slower after a change to pack selection. The server
could be sending more bytes, spending longer choosing objects, or waiting
on a slower client. The [performance driver](scripts/e2e/suites/benchmark/perf_targets.py)
uses separate requests to answer the first two questions a maintainer can
check locally. How long did the stock client wait, and how many HTTP bytes
did the server return for the same negotiation?

With the prebuilt `FG_BIN` and pinned client above, the shorter run is

```bash
PERF_TARGETS_SMOKE=1 ./scripts/verify.sh perf
```

Omit the smoke flag for the registered workloads. The command also runs
the [replay suite](scripts/e2e/suites/benchmark/independent_replay.py).
It repeats the measurement, recomputes byte counts and checks deliberately
altered observations against the same consumer. Both suites print artifact
paths. Open `perf_targets_report.json` next to `perf_targets_samples.ndjson`
in the first suite's work directory. The report binds the sample file by
SHA-256. Compare the two runs of the same candidate in `raw_samples_a1` and
`raw_samples_a2` to see how much the measurement moves without a code change.
Keep the revision and binary fixed throughout the run.

#### When the control itself slows down

Suppose one sweep consistently takes 100 ms per operation and the next
takes 115 ms on the same build. Both can fit under the registered latency
ceiling. The difference still makes that run a poor baseline for comparing
two builds. The driver pairs readings by iteration within each latency row
and follows two signals. One records how often the second reading is
slower. The other measures the size of the slowdown, capping each ratio
at two. Each wager depends only on earlier pairs. The implementation rounds
gains down and losses up before combining the two integer scores.

The short runs collect two pairs in smoke mode or three in a full run for
repeatable operations. Below eight pairs the statistical check reports
`insufficient_support_fallback` and the deterministic checks still apply.
To collect a longer control with prebuilt binaries and the pinned Git
oracle installed, run the [performance suite](scripts/e2e/suites/benchmark/perf_targets.sh).

```bash
FG_BIN=/path/to/fg FG_BENCH_BIN=/path/to/fgit-benchmark \
  PERF_TARGETS_SAMPLES_PER_PASS=24 bash scripts/e2e/suites/benchmark/perf_targets.sh
```

The optional count ranges from 8 to 64. Fixed-size workloads keep their
own sample counts. With `FG_BENCH_BIN` set, a missing evaluator, failed
invocation or inconsistent receipt makes the measurement incomplete.
Without it the driver uses Python integer arithmetic. The
[dual-format control](scripts/e2e/suites/benchmark/e_process_perf_gate.sh)
checks agreement against Rust with interleaved measurements of `fg doctor`.

Look for `alarm_step` under the row's `e_process_aa_gate`. Crossing the
[configured threshold](crates/fgit-benchmark/src/e_process_gate.rs) makes
the row `UNSTABLE_CONTROL`, withholds timing credit and returns a failing
exit status. Check `oracle_ok` and `threshold_ok` separately. The two
registry sweeps run back to back, so an alarm can reflect host load or cache
drift. It cannot by itself attribute a regression to a code change.

| Question | Where to look |
| --- | --- |
| Did clone latency move? | `PERF-001` times a direct clone with an empty destination and fresh server process. The OS page cache can still be warm. The client checks its refs, object set and strict fsck outside the timer. |
| Did wire cost move? | `PERF-002` meters a separate clone. It replays the same requests against pinned Git and compares HTTP bytes, including headers and transfer framing. A different client negotiation has its own control. |
| Which forge view got slower? | `PERF-007` takes the slower of each pair of issue and PR reads. Its separate `extra.paginated` observations retain `issue_page_ms` and `pr_page_ms` for each hash format. |
| Why did search fall behind? | `PERF-008` records lexical and symbol durations separately. Each pair starts at genesis, pushes one source commit and refreshes with the preceding tokens. The higher of the two lag p95s determines freshness. Query latency has a separate budget. |
| Did the backup restore what users see? | `PERF-009` times export, verification and restore. Afterward it checks a fresh clone and reads both forge collections at the original snapshot. A missing issue invalidates the sample even when every Git object survived. |

The [registered forge workload](registries/performance_targets.tsv) and the
larger pagination check have different purposes. The latter opens 128 issues
and 26 PRs in each object format. At 25 rows per page the last issue page
has three rows and the last PR page has one. This exercises a real continuation
on both surfaces. The driver checks each cursor against the seeded numbers
and compares ordered row digests before and after recovery. These checks
leave the maximum repository size untested.

Read `gzl_smoke_mode` and `threshold_enforcement_state` before interpreting a
zero exit code. In `advisory_specified` mode, `specified_threshold_exceeded`
counts misses against proposed budgets. Set `PERF_TARGETS_STRICT=1` to make
those misses fail the command. Active budgets and failed equivalence checks
already fail the lane. A smoke run remains diagnostic under either policy.
The [storage amplification result in NEG-058](docs/NEGATIVE_EVIDENCE_LEDGER.md)
is an example of why correct readback and acceptable cost need separate
verdicts.

### What stays hot during a full clone

Consider a reviewer opening the same few files while a build machine clones
the repository. Each cold object that enters a full LRU cache can displace
something the reviewer will need again. The [decoded-object cache](crates/fgit-node/src/s3_fifo.rs)
uses S3-FIFO to give frequently read objects a second chance.

* **Small** holds probationary entries. A hit increments a bounded frequency
  counter. When eviction reaches a reused entry, the cache promotes it to
  **Main**. A single-use entry can leave behind just its digest in **Ghost**.
* **Ghost** remembers recent evictions. If a digest returns, the cache can
  admit the freshly read object directly into Main. An invalidated key that
  comes back gets a new queue position. Its previous position cannot evict
  the replacement.
* **Main** gives a referenced entry another turn by decrementing its counter
  and moving it to the back. The adaptive policy uses observed promotions and
  ghost hits to adjust Small's share. A large object can bypass Small, and
  an object larger than its shard's budget bypasses storage altogether.

The [read path](crates/fgit-node/src/lib.rs) scopes a key by tenant, repository,
hash algorithm, cache purpose and object ID. It checks the cached
namespace and backing file stamp before reuse. A miss goes through the
bounded object reader. Eviction changes how much work the next request does.
It cannot publish a ref or establish permission to read it.

The [mixed workload](scripts/e2e/suites/benchmark/s3_fifo_cache_e2e.sh) uses
a prebuilt server and the pinned Git oracle. With both available, run

```bash
FG_BIN=/path/to/fg bash scripts/e2e/suites/benchmark/s3_fifo_cache_e2e.sh
```

Read the `object_decode` record even when the cache ends empty.
`bytes_resident` is the final charge. `peak_bytes_resident` tracks the
largest simultaneous charge across shards since the cache was created.
For example, if one shard holds 80 bytes and releases them before a second
shard takes 90, the peak is 90. If they overlap, the peak is 170. Clearing
an existing cache preserves that history. The driver checks the server's
`max_cache_bytes` against the requested budget on each listener. Older
listeners that omit the peak cannot establish compliance.

Charges include the payload length and a fixed allowance per entry. Process
memory also includes queue storage, allocator overhead and objects still
held by readers. For latency, compare the raw clone and source-read samples
separately. [NEG-062](docs/NEGATIVE_EVIDENCE_LEDGER.md#neg-062--more-cache-hits-alone-did-not-establish-lower-tail-latency)
records a workload where the hit rate improved while several tail latencies
got worse.

### Single-node release profile (`single-node`)

Under the 2026-12-09 owner ruling on `frankengit-epic-zy8q.2` (implemented in `frankengit-epic-zy8q.56`), `./scripts/verify.sh release-single-node` gates a **pre-1.0 single-node, single-tenant release profile** defined by [`docs/SINGLE_NODE_RELEASE_PROFILE.md`](docs/SINGLE_NODE_RELEASE_PROFILE.md), [`scripts/e2e/manifests/single-node.tsv`](scripts/e2e/manifests/single-node.tsv), and [`registries/release_profiles.tsv`](registries/release_profiles.tsv).

The profile checks 45 retained FG-091 owners. Open owners produce a dormant exit `3` when earlier checks succeed. A structural error such as an unregistered suite can fail the lane first. Graph-only diagnostics skip execution. The full FG-091 release surface remains under `./scripts/verify.sh release`.

A `single-node` release carries four explicit, published non-claims — it does **not** cover:

- **Distributed multi-region operation** (`frankengit-fg036b-distributed-faults-3ab`): multi-region replication, network partitions, and region-loss failover are excluded.
- **Networked ATP-Git transfer** (`frankengit-root-doctrine-x2mv.4.88`): multi-endpoint networked ATP-Git transfer is excluded.
- **Git LFS** (`frankengit-fg053-lfs-i3h`): Git LFS transfer and LFS payload custody are excluded.
- **Multiple tenants** (`frankengit-fg071-cross-tenant-oracle-nrpg`): multi-tenant isolation and cross-tenant existence-oracle defenses are excluded.

No invocation is evidence for a later revision. A green local crate test, a
dirty-worktree lane, a `batch_pending` bead, or an older replay artifact will not
be described as proof that current `main` is verified. The orchestrated batch
gate and the generated claim registry will remain the revision-bound sources of
truth.

See [`VERIFY_SPEC.md`](VERIFY_SPEC.md) and [`docs/NEGATIVE_EVIDENCE_LEDGER.md`](docs/NEGATIVE_EVIDENCE_LEDGER.md).

---

## Workspace progress and planned expansion

Crates appear only with a real final-abstraction slice. The prospective strict DAG contains:

- foundation: typed IDs/refusals, canonical codec, claims, evidence, resources, registry checker;
- Git/storage primitives: objects, packs, wire, authority, object fabric, RaptorQ, ATP-Git, TreeFS, crypto policy;
- canonical engines: reference model, transaction kernel, chronicle, policy, forge events, GC, repair, materialization, generation authority;
- derived systems: search, typed graphs, document lineage, agents, CI protocol, packages, projections;
- products/adapters: gateway, API, CLI, node, runner, operations, browser/WASM.

The repository now contains dozens of first-party `fgit-*` crates plus the
constitutional registry checker. Implemented crate-level slices include the
foundation, Git/storage, transaction/chronicle, embedded authority, object
fabric, TreeFS, repair, statistics, graph, forge, identity/policy, agent,
runner, release, node, and CLI layers. A crate being present means only that its
bounded final-abstraction slice exists; it does not mean the complete subsystem
or its product integration is ready. Search, issue and pull request projections,
the HTTP API and the web pages work in one-node form. A terminal UI, package
registries and several hosted-service surfaces have no implementation yet.

See the full map in [`COMPREHENSIVE_PLAN_FOR_THE_DESIGN_OF_FRANKENGIT.md`](COMPREHENSIVE_PLAN_FOR_THE_DESIGN_OF_FRANKENGIT.md#43-prospective-implementation-architecture).

---

## Repository map

| Document | Purpose |
|---|---|
| [`COMPREHENSIVE_PLAN_FOR_THE_DESIGN_OF_FRANKENGIT.md`](COMPREHENSIVE_PLAN_FOR_THE_DESIGN_OF_FRANKENGIT.md) | 53-section v3 product, system, and execution plan |
| [`docs/NORMATIVE_PROTOCOL_CONTRACTS.md`](docs/NORMATIVE_PROTOCOL_CONTRACTS.md) | Authoritative identity, authority, transaction, repair, and release laws |
| [`ARCHITECTURE.md`](ARCHITECTURE.md) | Compact component and data-flow map |
| [`docs/OBJECT_STORE_DECISION_LOG.md`](docs/OBJECT_STORE_DECISION_LOG.md) | Immutable decision batches and conditional authority head |
| [`docs/ATP_GIT_PROFILE.md`](docs/ATP_GIT_PROFILE.md) | Git-object-aware adaptive transfer profile |
| [`docs/GIT_TREE_FS.md`](docs/GIT_TREE_FS.md) | Sparse semantic COW workspace design |
| [`docs/GRAPH_INTELLIGENCE_ARCHITECTURE.md`](docs/GRAPH_INTELLIGENCE_ARCHITECTURE.md) | Typed repository graph fabrics and algorithms |
| [`docs/CALM_AND_OBLIGATIONS.md`](docs/CALM_AND_OBLIGATIONS.md) | Coordination classes and effect ownership |
| [`docs/FRANKEN_SUITE_DEEP_DIVE_SYNTHESIS.md`](docs/FRANKEN_SUITE_DEEP_DIVE_SYNTHESIS.md) | Mechanism-by-mechanism inheritance from source projects |
| [`docs/FRANKENSUITE_DEEP_AUDIT_2026-08-19.md`](docs/FRANKENSUITE_DEEP_AUDIT_2026-08-19.md) | Defects found in the first-cut architecture and v3 dispositions |
| [`docs/FRESH_EYES_AUDIT_2026-08-19.md`](docs/FRESH_EYES_AUDIT_2026-08-19.md) | Independent fresh-eyes audit of the pre-revision repository |
| [`docs/DEPENDENCY_AND_MEMORY_SAFETY_CONSTITUTION.md`](docs/DEPENDENCY_AND_MEMORY_SAFETY_CONSTITUTION.md) | Pure-Rust, safe-only, closed-dependency rules |
| [`VERIFY_SPEC.md`](VERIFY_SPEC.md) | Evidence classes, test/fault/security/performance/release gates |
| [`SECURITY_THREAT_MODEL.md`](SECURITY_THREAT_MODEL.md) | Adversaries, trust boundaries, attacks, controls, residual risks |
| [`docs/RAPTORQ_PERMEATION_MAP.md`](docs/RAPTORQ_PERMEATION_MAP.md) | Eligible immutable classes, coding profiles, repair acceptance |
| [`docs/GIT_COMPATIBILITY_MATRIX.md`](docs/GIT_COMPATIBILITY_MATRIX.md) | Decomposed Git/forge compatibility targets |
| [`docs/AGENT_PROTOCOL.md`](docs/AGENT_PROTOCOL.md) | Intent Runs, Context Packets, effects, evidence, cancellation |
| [`docs/LOCAL_VERIFICATION_AND_RELEASE_PIPELINE.md`](docs/LOCAL_VERIFICATION_AND_RELEASE_PIPELINE.md) | DSR/local lanes and root-last release manifest |
| [`docs/SINGLE_NODE_RELEASE_PROFILE.md`](docs/SINGLE_NODE_RELEASE_PROFILE.md) | Pre-1.0 `single-node` release profile manifest, 45 kept FG-091 owners, and 4 published non-claims |
| [`docs/INITIAL_ISSUE_BACKLOG.md`](docs/INITIAL_ISSUE_BACKLOG.md) | Dependency-ordered first executable slices |
| [`docs/RESEARCH_PROVENANCE.md`](docs/RESEARCH_PROVENANCE.md) | Exact source lineage and adaptations |
| [`AGENTS.md`](AGENTS.md) | Human and coding-agent contribution contract |

Machine-validated registries live under [`registries/`](registries/README.md).

---

## Near-term execution

The next integration work will prioritize capability gaps rather than crate
count:

1. The existing raw Git, smart-HTTP and SSH adapters need a supported
   authenticated deployment profile and current cross-transport, restart, fault
   and larger-repository evidence without weakening finite resource bounds.
2. The existing snapshot/history and two-ended diff paths will gain non-empty
   durable-history coverage through the actual `fg` binary, including authority
   consistency and refusal cases. Production checkpoint behavior and the wider
   snapshot contract must have revision-bound evidence before `fg at` is
   described as a complete product capability.
3. The existing atomic forge-merge path, required checks and review quorums
   need a complete protected-team workflow with current restart, race and
   original-outcome recovery evidence.
4. Identity and policy will be wired into receive, merge, transport, and
   disclosure boundaries before broader multi-tenant surfaces open.
5. Gateway, projection, web and TUI integration must reconcile the accepted
   sibling/framework contracts with the current admitted constellation and
   implemented adapters. Continued implementation does not resolve the open
   architecture decisions.
6. Workflow coordination and production hostile-execution isolation will land
   before CI is described as deployable; release publication will remain
   refused until the full/release gates and native target matrix are real.
7. Multi-cell, repair, verified-read, performance, and hosted-service claims
   will expand only from revision-bound conformance, fault, security, and
   economics evidence.

The phase plan is in [`COMPREHENSIVE_PLAN_FOR_THE_DESIGN_OF_FRANKENGIT.md`](COMPREHENSIVE_PLAN_FOR_THE_DESIGN_OF_FRANKENGIT.md#44-delivery-roadmap).

---

## What FrankenGit is not

- not a new incompatible VCS;
- not a wrapper around C Git or `libgit2`;
- not a mutable bare repository designated as canonical truth;
- not a repository-primary or home-cell architecture;
- not a relational forge database reconciled asynchronously with Git refs;
- not asynchronous multi-master ref mutation;
- not RaptorQ used as consensus, hashing, or authorization;
- not graph/model output used as hidden policy authority;
- not agent text interpreted as capabilities;
- not GitHub-hosted Actions used as release truth;
- not yet a complete multi-user production forge, hosted multi-region service,
  or releasable product;
- not yet supported by evidence broad enough to claim general Git
  compatibility, performance leadership, production readiness, or complete
  Rust-level formal verification;
- not honestly describable as OSI open source under the current license (D14
  resolved it as `LicenseRef-MIT-OpenAI-Anthropic-Rider`, whose OSI marker is
  `no`).

---

## License

The license is `LicenseRef-MIT-OpenAI-Anthropic-Rider`: the MIT licence together with the OpenAI/Anthropic rider, recorded as decision D14 by the repository owner on 2026-08-23. The full text is in [`LICENSE`](LICENSE).

The rider withholds all rights from OpenAI, Anthropic, their affiliates, and anyone acting on their behalf. Because the Open Source Definition forbids discriminating against persons or groups, these terms are **not** an OSI-approved open-source license, and the repository is described as source-available. Public wording must remain exact: name the license, and do not call it open source while the rider stands.

---

## Public design review

The architecture and its growing implementation are intentionally public so
contradictions can be found before they harden into product semantics. Useful
review will continue to focus on concrete invariants, counterexamples, protocol
compatibility, authority-store semantics, resource/security bounds,
graph/transport algorithms, dependency closure, and executable evidence—not on
whether the plan sounds ambitious or the repository contains many files.
