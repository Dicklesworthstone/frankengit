# FrankenGit

**A clean-room, pure-Rust, Git-compatible forge designed for humans, autonomous coding agents, extreme scale, and independently verifiable recovery.**

> **Status:** active implementation and pre-release integration (spec-first design, transitioning from pre-implementation). FrankenGit now contains substantial final-abstraction slices and a narrow executable one-node boundary, but it is not yet a general-purpose Git server, a production-ready forge, or a GitHub replacement.
>
> **License:** `LicenseRef-MIT-OpenAI-Anthropic-Rider` — the MIT licence plus the OpenAI/Anthropic rider. Decision D14 was resolved by the repository owner on 2026-08-23.
>
> Because that rider withholds rights from named parties, the licence is **not** OSI-approved open source; the repository is source-available and must be described that way. See [`docs/LICENSING_DECISION.md`](docs/LICENSING_DECISION.md).
>
> **Normative contract:** [`docs/NORMATIVE_PROTOCOL_CONTRACTS.md`](docs/NORMATIVE_PROTOCOL_CONTRACTS.md) governs identity, admission, publication, authority, cancellation, repair, and release-blocking invariants.

FrankenGit is not “GitHub rewritten in Rust.” It is a forge designed around a different center of gravity:

- **one immutable repository decision stream and one tiny conditional authority head, rather than a mutable bare repository plus a separately authoritative product database;**
- **a production implementation that is pure Rust, strictly memory-safe in first-party code, and never links or invokes C Git, `libgit2`, or another Git engine;**
- **parallel, per-core preparation and microbatched publication instead of forcing expensive work through one repository process;**
- **Git-object-aware adaptive transport, sparse semantic workspaces, typed graph fabrics, evidence-carrying agent changes, and locally reproducible releases;**
- **repair, checkpoints, indexes, policy promotion, and release publication that all follow the same body-first/root-last, anti-rollback discipline.**

The project is a synthesis of concrete machinery from Asupersync, FrankenSQLite, FrankenFS, FrankenSearch, franken_markdown, FrankenGraphDB, FrankenNetworkX, and Doodlestein Self-Releaser — combined with the object-store-native insight in Cursor’s “Git at Any Scale.” The initial 2026-08 stack specification named `fastapi_rust` for the gateway/API, `sqlmodel_rust`'s FrankenSQLite backend for derived projection read-models, a DOM-oriented pure-Rust/WASM primary web UI (Leptos or Dioxus with SSR and Tailwind, with a generated TypeScript client and React reference as the supported alternative), and the `frankentui` (`ftui`) kernel for a terminal TUI and optional terminal-style web surface. The detailed source-to-design map is in [`docs/FRANKEN_SUITE_DEEP_DIVE_SYNTHESIS.md`](docs/FRANKEN_SUITE_DEEP_DIVE_SYNTHESIS.md); the concrete defects found in the first-cut architecture and their dispositions are in [`docs/FRANKENSUITE_DEEP_AUDIT_2026-08-19.md`](docs/FRANKENSUITE_DEEP_AUDIT_2026-08-19.md).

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

## Current one-node integration boundary

**December 11, 2026.** At `2de0f4fc0`, the [release assessment](docs/REALITY_CHECK_AND_BRIDGE_PLAN.md) found ten outstanding single-node owners. Suite discovery also found eleven missing required entries and one unregistered suite. A prior build completed a pinned raw Git differential and a local backup and restore in both hash formats. The single-node release remains on hold.

As of November 24, a stock Git push can feed an existing pull request, and a protected fast-forward can require a successful check for the exact refreshed tip. Two Linux machines exercised this workflow in both Git hash formats. A signed repository backup restored the original Git files and issue history on a second machine. Supported team deployment, independent whole-installation recovery and release qualification remain open. The [dated reality check and bridge plan](docs/REALITY_CHECK_AND_BRIDGE_PLAN.md) records revisions, failures and remaining work.

Pinned stock Git 2.54.0 also mirrored this project’s 5.35 GB history over raw Git, smart HTTP and SSH at `f5960537`. With the expanded-object limit set to 8,192 MiB, all three transports returned the original pack and all 45,661 object IDs. Each mirror passed strict `fsck`. Raw Git took 80 seconds, smart HTTP 116 seconds and SSH 79 seconds on the Linux test host. The default size limit and a short session deadline each produced an actionable error with both quiet and ordinary clients. [Measured clone costs and flags](docs/REALITY_CHECK_AND_BRIDGE_PLAN.md)

Local RaptorQ repair validates inventories of up to 65,536 entries and then
loads repair symbols in pages bounded by both target count and decoded bytes.
It rechecks bundle custody and the selected authority head before returning a
completed report, including healthy-only walks. `fg repair run --max-pages N`
returns a content- and head-bound continuation for remaining targets; `--cursor`
resumes that selected suffix after revalidating the complete inventory. Reports
separate skipped positions, work in this call, remaining targets, peak page
allocation counters and unresolved repairs. The
[native repair guide](docs/NATIVE_RAPTORQ_REPAIR.md) explains the bounds,
cancellation, retry, and the existing 8 KiB protected-source profile.

For source search, `fg search --progressive` and the authenticated HTTP endpoint stream authorized lexical, path and symbol matches first, followed by ranked excerpts from the same snapshot. Clients retain the initial matches when refinement exhausts its budget. See [progressive source context](docs/SOURCE_CONTEXT.md#progressive-ranked-context) for the command, endpoint and response format.

Exploratory lexical search now exposes the existing native ANY-term scorer
through authenticated HTTP, MCP and the embedded browser. Choose **Ranked
content words (ANY)** or **Ranked path words (ANY)** to find files containing
some of several query terms, ordered by matched-word coverage, scoped word
rarity and raw path. Results retain current/index provenance, omissions and
finite work limits. Opening a hit verifies its Git blob and checks which query
words occur in those bytes. See [ranked browser search](docs/BROWSER_INDEXED_SEARCH.md#ranked-exploratory-search)
and [the HTTP/MCP ranking contract](docs/PERSISTENT_LEXICAL_INDEX.md#ranked-exploratory-queries).

Standalone object proofs are available through authenticated HTTP and MCP for
repositories initialized with `--root-layout authority-object-merkle-v2`.
Clients supply an independently trusted authority head and exact SHA-1 or SHA-256
object ID, then use `fg verify-object` to verify the original binary proof offline.
The result establishes membership or absence in that head's cumulative admitted
object set; it does not establish current ref reachability, stored content or
freshness. Public proof reads refuse any hidden-ref policy because closure and
absence-neighbor witnesses can reveal hidden object identities. See the
[verified-object guide](docs/VERIFIED_OBJECT_READS.md) for enablement, limits,
agent grants and the complete client flow.

The checked-in `fgit-cli` library contains a narrow, configuration-free one-node
surface for exercising the same authority, admission, and object-selection
abstractions the finished system will use. It does not consult a configuration
file: callers supply the storage directory, tenant ID, and repository ID
explicitly. The final `fg` binary exposes this surface: the `CliOutcome::At`
rendering arm (missing at the 2026-08-25 snapshot, repaired in `0f6a81b7`) is
landed. Historical checks are recorded below; no build result is implied for
the current revision. The surface remains an implementation and conformance
boundary rather than a complete server profile, and it will not by itself prove that a
selected durability epoch or broader compatibility matrix has completed.

```bash
cargo run -p fgit-cli -- init ./fgit-data \
  11111111111111111111111111111111 \
  22222222222222222222222222222222

cargo run -p fgit-cli -- doctor ./fgit-data \
  11111111111111111111111111111111 \
  22222222222222222222222222222222
```

`init` creates or re-authenticates the empty canonical authority head.
`fg branch default` reads its exact symbolic HEAD and current tip, distinguishing
absent and unborn targets. `fg branch set-default` changes it through the ordinary
sealed admission/RCR/head-CAS path with explicit old-target and new-tip
expectations. The existing target must be a verified native commit; direct
branch tips remain unchanged. Current canonical administrators authorize changes
once review protection is installed, and exact retries recover their original
outcome after later branch or policy changes. See the
[default-branch guide](docs/NATIVE_DEFAULT_BRANCH.md) for the trusted-local CLI,
raw-byte names, recovery and supported authenticated layouts.

`fg reflog <storage-root> <tenant-id> <repository-id> --trusted-local --ref refs/heads/topic`
shows native canonical creation, movement and deletion of one exact reference,
including a deleted branch's former tips. Each row names its original decision,
transaction and RCR; pages retain one authority snapshot and current hidden-ref
policy. Use `fg reflog --help` and the
[reference safety history guide](docs/REFERENCE_SAFETY_HISTORY.md) for pagination,
raw ref names, bounds and the supported native read scope.

Remote administrators can inspect and select the same canonical default at
`/ui/default-branch/` or `/api/v1/default-branch`. Writes require the explicit
`--enable-default-branch-admin` flag, a `default-branch-write` credential and an
administrator in an already installed canonical policy. The browser selects
branches from the same authenticated snapshot and retains the original command
for retry or outcome recovery. See the
[HTTP default-branch API](docs/HTTP_DEFAULT_BRANCH_API.md) for enablement,
byte-preserving requests and terminal receipts.

`import` verifies a bounded local object source composed of loose objects and
checksum-bound idx-v2/pack-v2 pairs, then publishes its source refs through the
sealed admission/RCR/head-CAS path. Sources include bare repositories, ordinary
checkouts, separate Git directories and linked worktrees. Bounded `gitdir:` and
`commondir` resolution preserves the selected worktree's private refs and HEAD
while reading shared refs and objects from the common repository; controls and
refs are checked again before verified objects leave quarantine. See
[local source import](docs/LOCAL_SOURCE_IMPORT_PROFILES.md) for source layouts,
limits and destination HEAD behavior. The pack-import focused integration target
is checked in and all 17 cases — the original 14 plus the resource-bound
expansion — pass in a local run at `e296eb3f`; orchestrated batch
verification remains the revision-bound gate. The verified-read defect that
previously kept the wider node package gate red was fixed in `7ccaf8b`
(layout-selected ref roots), and the whole `fgit-node` target set passes
locally at that revision. `doctor` authenticates the head and can re-verify
one explicitly named native object; it is not yet a complete replay, fabric,
repair, or causal-diagnosis suite. `export` writes an authority-selected pack
to a previously absent path. Newly constructed served and exported packs stream through
private scratch custody (frankengit-8xyq): the write-side envelope
(`--pack-max-expanded-mib`, 4096 MiB of objects by default) bounds work and
scratch disk, and the delta window (`git-pack-compressed-v5`: at most 32
candidates and 128 MiB of their bodies) bounds memory. A default-flag clone of a
500 MiB repository of random blobs completed with 108 MiB peak server RSS
(release fg of 25ba1840 built on ba7f09a3; one corpus, see
docs/GUARDED_GIT_DAEMON.md).
Serving commands also accept `--pack-cache-mib <0..65536>` for a shared,
process-local cache of deterministic pack computations (64 MiB by default;
zero disables retention). Independently reopened request children reuse it,
while each request still authenticates and selects its permitted objects. This
retained-entry budget is additional to the delta window and is not a total RSS
limit; the measurements above predate the cache.
Before negotiating, every upload-pack session (ls-remote, fetch, clone) proves
the complete visible graph at its exact head, charging one edge per tree entry
and per commit tree or parent header. That proof stops at 4,000,000 edges by
default, so a repository whose history is larger refuses every reader with 503
until the operator raises `--upload-max-graph-edges <1..268435456>` on the
serving command. A larger ceiling admits more work per head change; it changes
nothing about what is disclosed.
While a selected pack is prepared, the three serving commands send upload-pack
keepalives the way upstream Git's `uploadpack.keepAlive` does: once preparation
outlasts `--upload-keepalive-secs <0..300>` (default 5, zero disables), the
negotiation reply goes out and an empty sideband packet follows every interval
until the pack is ready, so a proxy's idle timeout does not cut a long clone. A
refusal after that point reaches the client as a sideband error message, and a
failed keepalive write stops the preparation. The visible-graph proof runs
before negotiation and is not covered
([serving profiles](docs/SERVING_PROFILES.md)).
The three serving commands also retain fully verified received packs under
`--received-pack-cache-mib <0..65536>` (128 MiB by default, zero disables).
When a later fetch's freshly authorized object set matches one received pack
or a disjoint combination of complete packs exactly, the clone can reuse their
compressed entries without re-reading blob bodies or recomputing deltas. This
also supports compatible thin incremental pushes when all their delta bases
are present in the selected combination. For negotiated, unfiltered full-history
thin fetches, verified client-held bases can instead satisfy external REF deltas,
even after the older received base pack is evicted. When whole packs do not fit,
selective reuse can take individual verified entries from overlapping packs,
omit unrelated objects, and convert offset deltas to identity references while
preserving their compressed data. This supports narrower branches and filtered
or have-reduced selections when their selected or proven held bases suffice.
The combined graph and aggregate limits are rechecked, and receipts distinguish
whole-run, selective, self-contained and thin responses. If native merges or
workspace changes add uncached objects, a hybrid pack can retain the reusable
closed subset and encode only its exact complement. Both parts share the same
selection and aggregate limits, and the joined pack receives a new checksum and
separate construction evidence. Reuse begins only after immutable
object publication, honors client capabilities and current limits, and carries
its own representation receipt. Native idx/pack directory imports can retain
eligible source packs through the same contract, including several packs per
import. Capture uses the original verified read and requires every entry to
match the accepted closure's actual strong placement commitment. On Unix,
optional persisted custody survives service restart; a fresh process must
revalidate its native objects and canonical payload commitments before reuse.
Cold validation still reads expanded canonical bodies. See the
[received-pack reuse guide](docs/VERIFIED_RECEIVED_PACK_REUSE.md).
Up to 64 received representations share the
same byte budget, and bounded cover selection preserves disjoint incremental
histories without enumerating every possible source combination.
Network packs also group related versions using verified raw tree-entry
basenames, improving access to delta candidates within that same bounded
window. The [ordering contract](docs/UPLOAD_PACK_VISIBILITY_AND_TAGS.md#verified-basename-grouping-for-served-packs)
preserves selection and native verification while allowing different pack
bytes. It adds no blob reads and makes no new whole-clone throughput claim.
The pre-advertisement walk reads blob headers, not blob bodies
(frankengit-8xyq), so a repository larger than the envelope is still
advertised and incrementally fetchable. A blob reached through a verified tree
or tag can also exceed the per-object serving limit without blocking ref
listing, up-to-date fetches, or filters that omit it. Requesting that blob's
body beyond the selected per-object limit still refuses before any pack bytes
are emitted; metadata parsing and storage-envelope limits remain enforced.
`--pack-max-blob-mib <non-zero>` on `serve`, `serve-http`, `serve-ssh` and `export`
sets an independent per-blob limit; values above 32 MiB select V6 pack profiles.
Larger blobs stream from a checked file through bounded compression chunks,
with exact-length, native-identity and strong-payload verification before
promotion. They are not buffered as delta candidates or cached compressed
entries. Defaults stay at 32 MiB; receive/import and buffered metadata limits
remain separate. Embedded callers use `NodeConfig::with_selected_pack_blob_limit`. A pack over the total envelope is refused
with a bounded Git `ERR` packet naming the limit and that flag before the final
negotiation or pack-section prefix. Raw Git, SSH and HTTP clients therefore
receive the cause even without sideband or with quiet progress. An expired
selected-pack session deadline names the session timeout and work-scaling controls. A repository whose commit, tree and tag bytes
alone exceed it is refused before the advertisement with one `ERR` packet
(git:// and SSH, frankengit-e6jj).

`serve` defaults to a bounded raw git-daemon run and also supports an explicit
`--continuous --stop-file <path>` lifetime. Both modes drain every admitted
session and report accepted/completed/refused counts before exiting. The
upload-pack lane is enabled by default. The receive-pack lane is available only
when the operator explicitly supplies `--receive-principal
<principal-id-hex>`; without that binding, a push is refused and publishes
nothing. Receive-pack reuses the bounded framing, quarantine, validation,
policy, sealed-admission, and exact-predecessor authority-CAS path rather than
making socket-local refs authoritative. Its compatibility default remains one
session and one in-flight client; callers explicitly opt into larger non-zero
`--max-sessions` and `--max-in-flight` bounds. The bring-up transcript below
deliberately names the one-session bound. One pushed pack is bounded by the
documented receive session envelope — size ceilings
(`--receive-max-input-mib`, `--receive-max-expanded-mib`), a 32 MiB
per-object bound and a
work-proportional ingress budget, `base + admitted bytes x rate` clamped to a
hard ceiling (`--session-timeout-secs`, `--session-secs-per-mib`,
`--session-max-extension-secs`). Processing expiry is reported within a fresh
bounded response phase; ingress expiry ends the incomplete transfer (see
[`docs/GIT_COMPATIBILITY_MATRIX.md`](docs/GIT_COMPATIBILITY_MATRIX.md)).
Ingress time cannot consume the independent server-work budget that starts
after the pack trailer. On `fg serve` that budget defaults to 300 s and is set
with `--processing-timeout-secs`. Once ingress completes, its clock no longer
bounds processing. Waiting for a writer and database admission share the
remaining processing allowance; response delivery gets one fresh finite
session allowance. A timeout cannot establish non-commit: retry the identical
commands to recover the original outcome. With batched placement and concurrent
staged-file sync (frankengit-pc9g), a 24,000-object push took 17.5 s at the
default budgets on the development host. A repository that holds a file
larger than 32 MiB cannot be pushed until the operator raises
`--receive-max-blob-mib <1..1024>` on the serving command (frankengit-8llu).
The ceiling is exact for blobs, including blobs rebuilt from deltas and the
existing blobs a thin pack builds on; commits, trees and tags keep the 32 MiB
bound. A push over it is refused with the limit and the flag named. A pack
that carries such blobs whole, not as deltas, can also need
`--receive-max-input-mib` above its 64 MiB default. Each such blob is rebuilt
in memory, and serving it back needs `--pack-max-blob-mib`.
`fg serve-http` and `fg serve-ssh` now carry stock
clone, fetch and push:
- `fg serve-http` is loopback-only and uses an operator token or a scoped
  credentials file. Its [v2 credential format](docs/HTTP_REF_WRITE_SCOPES.md)
  can restrict each token to exact refs or slash-terminated namespaces across
  Git pushes and native code publication routes. It has a `--continuous` mode
  that drains on a stop file, SIGTERM or SIGINT.
  Its [multi-repository mode](docs/MULTI_REPOSITORY_HTTP.md) uses a private
  `--repositories-file` to serve up to 64 exact `/tenant/repository` routes on
  one loopback listener, with independent live credentials and pinned
  incarnations. Optional services require both their catalog selection and
  listener flag, in addition to the requesting token's scope.
  Open the listener's `/ui/` home or query `GET /api/v1/repositories` to
  discover the routes readable by your bearer credential. Each repository's
  current credential file is checked independently; receive-only grants reveal
  no repository, and a failed credential-source check refuses the complete
  listing. The home links to enabled source browsers and keeps credentials in
  memory only.
- `fg serve-ssh` uses ed25519 deploy keys and per-session key exchange. Both
  single-repository and routed service require the complete `--identity-*`
  authority bundle, or an explicit `--unowned-repositories` assertion for a
  standalone deployment. Configured identity checks govern canonical, file and
  inline keys, including owner lifecycle. See
  [SSH ownership configuration](docs/GIT_SERVICE_LIFETIME.md#ssh-repository-ownership).
  Its
  private `--deploy-keys-file` is reloaded before each Git command, so key
  revocation, rotation and scope changes take effect without restarting the
  listener. The [v2 deploy-key format](docs/SSH_REF_WRITE_SCOPES.md) adds exact-ref
  and namespace write ceilings, checked against the entire push before any ref
  publishes. Principal and scope remain bound together for one Git command.
  [Live-key configuration](docs/GIT_SERVICE_LIFETIME.md#live-ssh-deploy-keys)
  describes the file format, atomic replacement and refusal behavior. A
  connection that has not yet started a Git command is dropped after 60 s of
  silence. Once a command runs, reads and writes use the remaining absolute
  session budget (`--session-timeout-secs`, default 300 s, plus the configured
  allowance for admitted Git bytes), so a client still compressing a large
  pack is not subject to the pre-command 60 s idle cutoff.
  Its [multi-repository mode](docs/MULTI_REPOSITORY_SSH.md) uses a private
  `--repositories-file` to serve up to 64 exact `tenant/repository` routes on
  one listener, with separate live key grants, incarnation checks, writer
  gates and cache domains. Each row selects read-only or read-write service
  and optional LFS payload enforcement. A `-` key-file field selects canonical
  credentials without a deploy-key file; configured file sources retain their
  explicit grants unless the canonical chain is separately enabled.
- `fg serve` and `fg serve-ssh` support `--continuous --stop-file <path>`, with
  SIGTERM/SIGINT requesting the same drain. The owned listener closes before
  accepted sessions settle; [service lifetime controls](docs/GIT_SERVICE_LIFETIME.md)
  describe bounds, readiness and transport receipts.

Neither is yet a multi-user production deployment:
- no transport terminates TLS;
- `fg serve-http` refuses non-loopback addresses;
- writes from the CLI and MCP carry a self-asserted principal;

See the [reality snapshot](#reality-snapshot-2026-10-21). The raw
git-daemon receive lane is the composition slice the `first_push.sh` E2E suite
exercises with a real `git` client. No command
treats local object placement, a routing hint, or a connection-local ref map
as canonical state.

[`scripts/one_node_bringup.sh`](scripts/one_node_bringup.sh) exercises the
intended empty-repository lifecycle end to end — verified at `be60ac19`,
completing in about 40 s — with a new empty storage directory, an unused
loopback address, and an absent export path:

```bash
scripts/one_node_bringup.sh "$(mktemp -d)" \
  11111111111111111111111111111111 \
  22222222222222222222222222222222 \
  127.0.0.1:9418 \
  /tmp/frankengit-one-node.pack
```

The script records the exact `fg init` → `fg doctor` → one explicitly bounded
`fg serve` session → `fg export` commands and their observed output in
`bring-up.transcript` below the supplied storage directory. Set `FG_BIN` to
the path of a prebuilt `fg` binary to avoid its default `cargo run -p fgit-cli --` launcher.

**Running `fg` in a shell.** Bash and Zsh also use `fg` for job control.
When following the CLI examples, use the executable path or, if the binary
is on PATH, run `env fg` followed by the arguments. For example,
`env fg branch list` selects the FrankenGit branch command. A message like
`fg: no job control` comes from the shell before FrankenGit starts.
It intentionally exercises an empty repository and does not claim the full Git
compatibility matrix. The non-empty clone campaign is pinned by
`first_clone.sh`; the raw receive campaign is pinned separately by
`first_push.sh`, including the disabled-by-default refusal twin, initial and
incremental pushes, retry behavior, and clone-back identity.

### Check a local import from three angles

Suppose you are moving a repository and want to answer three questions.
Did FrankenGit commit the import? Did the right names end up pointing at the
right Git objects? Can the node still read the history behind those names?
Each question has a different answer in the CLI.

| Command | What to inspect | What it tells you |
| --- | --- | --- |
| `fg import --json` | `state`, `terminal`, `tx_id`, `command_count` | The decision for this request and how many ref commands it covered |
| `fg refs` | `reference_hex`, `tip`, `snapshot_token` | The actual names and native object IDs visible at one authority head |
| `fg fsck` | `references_checked`, `objects_verified`, `payload_bytes_verified` | How much of the selected object graph the node checked |

Try this in Bash with `fg` and `jq` on your path. Set `SOURCE` to a small,
stable local Git repository with a commit on its default branch. The example
uses SHA-1 and `main`. Adjust `format` and `branch` to match your source
before running it. Initialization chooses the destination's default branch.
Importing refs preserves that choice.

```bash
(
  set -eu
  : "${SOURCE:?Set SOURCE to a local Git repository}"
  format=sha1
  branch=main
  tenant=11111111111111111111111111111111
  repo=22222222222222222222222222222222
  principal=33333333333333333333333333333333
  trial=$(mktemp -d)
  echo "Import receipts and node data in $trial"
  node="$trial/node"

  env fg init "$node" "$tenant" "$repo" "$format" --initial-branch "$branch"
  env fg import "$node" "$tenant" "$repo" "$principal" trial-import "$SOURCE" \
    --json >"$trial/import.json"
  jq -e '.terminal and .atomic and .state == "committed" and .node_closed' "$trial/import.json"

  env fg refs "$node" "$tenant" "$repo" --trusted-local --object-format "$format" \
    >"$trial/refs.json"
  snapshot=$(jq -er '.snapshot_token' "$trial/refs.json")
  env fg fsck "$node" "$tenant" "$repo" --trusted-local --object-format "$format" \
    --expected-head "$snapshot" >"$trial/fsck.json"
  jq -e --arg head "$snapshot" \
    'select(.complete and .head_revalidated and .snapshot_token == $head)
     | {references_checked, objects_verified, payload_bytes_verified}' "$trial/fsck.json"
)
```

Compare the ref names and tips in `refs.json` with your source inventory.
Hex encoding preserves names that cannot be represented as UTF-8. If
`has_more` is true, request the next page with `--after-hex` set to
`next_after_hex` and `--expected-head` set to the original `snapshot_token`.
If the head changes, restart the inventory and integrity check together.
The snapshot pins those two reads. The import receipt continues to describe
the original write even if another writer has since moved a ref.

A branch and a lightweight tag can name the same commit. If that commit has
no parents and its tree contains just one ordinary file, two refs reach three
objects — the commit, tree and blob. The payload count measures those object
bodies. Pack compression and deltas can make the transferred bytes quite
different. A full check follows the selected graph and leaves unrelated
physical objects outside its scope.

Keep the printed trial directory if the import is interrupted. Recover the
original decision with `fg outcome` using the same tenant, repository,
principal and idempotency key (`trial-import` here). Running the entire block
again creates a different destination. The [local import guide](docs/LOCAL_SOURCE_IMPORT_PROFILES.md)
covers retry semantics, size profiles and alternate object stores. This
workflow reads an existing Git directory. A hosted migration archive also
needs separate handling for its container, issues, reviews and attachments.

### Compare two ways to pack the same history

Imagine three branches that each prepend a record to the same large ledger.
The file versions share almost all their bytes. A Git delta can copy that
shared region from a base object and insert the new record. The catch is
finding a good base when unrelated files separate the versions in pack order.

`fg export`, `serve`, `serve-http` and `serve-ssh` accept
`--delta-base-mode linear` (the default) or `--delta-base-mode arborescence`.
To compare them, set `trial` to the directory printed by the import example
above. Use a populated node with no concurrent writes. Each invocation selects
its own snapshot, so a ref update between runs can change the input.

```bash
(
  set -eu
  : "${trial:?Set trial to the completed import directory}"
  tenant=11111111111111111111111111111111
  repo=22222222222222222222222222222222
  out=$(mktemp -d)
  echo "Packs in $out"
  for mode in linear arborescence; do
    env fg export "$trial/node" "$tenant" "$repo" "$out/$mode.pack" \
      --pack-compression adaptive --delta-base-mode "$mode"
  done
  wc -c "$out/linear.pack" "$out/arborescence.pack"
)
```

Both commands use adaptive compression. The **linear** planner looks back
through a bounded window of earlier objects. The **arborescence** planner
groups objects of the same type and samples fingerprints from sliding byte
windows. An insertion shifts byte positions, but matching regions can still
produce the same fingerprints. The planner uses shared fingerprints and
nearby object sizes to shortlist possible bases, then constructs real Git
delta programs for those pairs.

Two similar versions might each choose the other as a base. Neither could
then be decoded first. The [Chu–Liu/Edmonds solver](crates/fgit-pack/src/delta_arborescence.rs)
represents storing an object in full as an edge from a synthetic root.
It contracts cycles, chooses how to enter each one, and expands them to
recover a minimum-cost tree. The writer emits bases before their dependents.
It can promote a delta to a full object to respect the depth and fanout limits.

The solver counts uncompressed object bodies and delta instructions. Pack
headers, offsets, compression and promotions all affect the final byte count.
Use the measured file sizes and export times to decide whether the extra
search helps your history. Explicit `linear` restores the default policy.
An oversized cluster also falls back to a linear search. The planner's
[workspace limit](crates/fgit-pack/src/delta_arborescence.rs) covers selection
scratch. Buffered object bodies and compression buffers contribute separately
to process memory. A streamed large blob is written in full and starts a
fresh search window for subsequent objects.

The [transport benchmark](scripts/e2e/suites/transport/delta_arborescence_bench.sh)
repeats each mode, compares the default export with explicit linear mode,
and checks that pinned Git can reconstruct every source branch from either
pack. Its HTTP clone also checks the branch tips and one ledger's exact bytes.
Identical object IDs can travel in different packs. Byte-for-byte equality
is expected across repeated exports with the same inputs and settings.

### Why a commit can spell the same tree two ways

Suppose two commits differ by one letter in a `tree` header. One writes
`ab12…` and the other writes `Ab12…` (abbreviated here). Both point to the
same tree. The commits themselves have different IDs because Git hashes the
original commit bytes, including that letter. Rewriting the header during
import would also break every child that names the original commit.

FrankenGit keeps the original body and decodes each `tree` and `parent`
value separately. The repository format fixes the width at 40 hexadecimal
digits for SHA-1 or 64 for SHA-256. The decoder folds ASCII case in a
bounded copy and resolves the resulting ID in that same format. The public
`GitOid::from_hex` parser still requires lowercase. A merge keeps its parents
in header order, so following the first parent continues along the same line
of history even when the second parent's ID sorts first.

The [stock HTTP receive campaign](scripts/e2e/suites/node/stock_http_receive.sh)
checks this distinction with pinned Git. Each merge has a tree and a second
parent that only it reaches. The campaign reads the merge back both from an
export into an empty repository and from a fresh mirror clone after a push.
It compares the raw body, tree, ordered parents and reachable objects. It
also sends malformed commits directly to the receiver because a Git client
can reject one before it sends anything. The test checks that the refs stay
unchanged, then sends a valid commit through the same request path.

### How the same merge can have two useful history orders

Imagine a merge `M` whose first parent is `B` and whose second parent is
`A`. Both parents are roots, and `A` sorts before `B` by object ID.
The [native history commands](docs/SOURCE_HISTORY_COMMANDS.md) answer two
different questions about that merge.

| Read | Commits returned | Parents recorded on `M` |
| --- | --- | --- |
| `fg log` | `M`, `A`, `B` | `B`, `A` |
| `fg log --first-parent` | `M`, `B` | `B`, `A` |

The full walk emits a parent only after all its reachable children. Once
`M` has been emitted, both roots are ready and their IDs break the tie.
The first-parent walk follows the first recorded edge, which is useful for
reading the sequence of merges on a branch. Both results retain the exact
merge body, so a caller can inspect the other parent even on a short page.

Header position matters. Git reads the leading `tree` and the consecutive
`parent` lines that follow it. Moving `parent A` below the committer would
leave Git with just one parent. FrankenGit refuses that ambiguous input at
[import](docs/SOURCE_IMPORT_GRAPH_INTEGRITY.md) and
[receive](docs/RECEIVE_QUARANTINE_GRAPH_INTEGRITY.md). Text that looks like
a parent in the commit message is ordinary message data.

To check ancestry, start from the branch tip. Counting entries in a local
`fg export` pack answers a different question. The pack preserves the
authority-selected set, which can include earlier admitted objects that
current refs no longer reach.

### Checking the second parent on an embedded node

Suppose you want to know whether the work on `A` reached `M`. A first-parent
log can omit `A` even when the answer is yes. With the storage root, tenant
and repository identifiers from `fg init`, set `A` and `M` to their full
lowercase commit IDs and `FORMAT` to `sha1` or `sha256`. On a trusted local
copy with the executable on `PATH`, `env fg` bypasses shell job control.

```sh
env fg graph ancestry build "$STORE" "$TENANT" "$REPO" \
  --trusted-local --object-format "$FORMAT"
env fg graph ancestry check-ancestor "$STORE" "$TENANT" "$REPO" \
  --trusted-local --object-format "$FORMAT" \
  --ancestor "$A" --tip "$M" --verify-oracle
```

For the merge above, look for `is_ancestor: true`. Swapping the two IDs
should give `false`. Compare the `authority_head` in both reports with the
`snapshot_token` from `fg log` before combining results. A branch may have
moved between commands.

The [ancestry index](docs/COMMIT_ANCESTRY_INDEX.md) stores a generation
number for each commit. Roots have generation one. A merge gets one plus
the largest generation among its parents. This lets the search rule out
impossible directions quickly. Generation alone cannot establish that one
commit reaches another. With `--verify-oracle`, an indexed answer is checked
against a walk over the original commit objects. Look for
`path_used: "graph_001_index"`, `oracle_verified: true` and
`disagreement_detected: false`. To run just the object walk, use
`--skip-index` in place of `--verify-oracle`.

### Native workflow shells and monorepo defaults

Trusted-local workflows accept explicit `shell: bash` and `shell: sh`, plus
workflow and job `defaults.run` for the shell and working directory. Each step
inherits those fields independently and can override either; a matrix job can
select its default directory from a whole-value matrix input. Bash runs with
pipeline failure detection, while workflows with no shell selection preserve
the original native shell behavior. The selected interpreter and directory bind
the execution graph and remain recoverable through saved check evidence. See
[shell selection](docs/NATIVE_WORKFLOW_SHELLS.md) and
[run defaults](docs/NATIVE_WORKFLOW_STEP_CONTEXT.md#workflow-and-job-run-defaults)
for examples, precedence and supported limits.

[Native workflow matrices](docs/NATIVE_WORKFLOW_MATRICES.md) accept literal
`fail-fast: true` or `false`, defaulting to `true`. In the serial native scheduler,
a failed variant completes its cleanup before later unstarted variants of that
matrix are skipped; explicit `false` continues them. Independent jobs continue,
and cancellation or lost containment retains its existing global stop behavior.

### Optional native workflow steps

Trusted-local workflows can mark an individual command with literal
`continue-on-error: true`. A complete ordinary nonzero exit then permits later
success steps, dependent jobs and matrix siblings to run. The saved observation
still records the failed command, original exit code and logs, plus the explicit
policy and tolerance decision. Browser evidence labels the failure as tolerated.
Cancellation, timeouts, output limits, incomplete capture, containment loss and
cleanup failures remain unsuccessful. Existing workflows retain their graph and
report formats; the new policy selects versioned graph and execution evidence.
See [optional workflow steps](docs/NATIVE_WORKFLOW_CONTINUE_ON_ERROR.md) for
conditions, exact recovery, checks and the unsupported job-level policy.

### Native values between workflow jobs

Named steps can write bounded `NAME=VALUE` records to their private `FGIT_OUTPUT`
file. Jobs export selected values through `${{ steps.ID.outputs.NAME }}`, and
direct dependents bind them into environment variables through
`${{ needs.JOB.outputs.NAME }}`. Values remain literal data; a failed or missing
producer cannot supply a dependency. Capture and exported values share the run's
output budget, survive journal recovery, and appear in downloadable PR check
evidence. See [workflow output values](docs/NATIVE_WORKFLOW_OUTPUT_VALUES.md) for
an executable example, limits and the exact supported forms.

### Select workflow work from results and outputs

Job and step conditions can compare settled dependency results, earlier step
outcomes or conclusions, and captured output values. For example,
`if: needs.package.outputs.channel == 'preview'` selects a downstream job, and
`if: failure() && steps.compile.outcome == 'failure'` selects diagnostics after
an ordinary command failure. Comparisons are exact, bounded, and graph-bound;
an unavailable value refuses before the consumer runs. The trusted coordinator
shares the evaluator and preserves the decisions in recoverable check evidence.
Result conditions can also name a complete matrix dependency: for example,
`if: failure() && needs.build.result == 'failure'` selects diagnostics after
every build variant settles, including fail-fast skips. Each variant retains
its own execution evidence; cancelled or refused members still block consumers.
See [native workflow conditions](docs/NATIVE_WORKFLOW_CONDITIONS.md) for the
accepted syntax, default success gate, empty-value behavior, and recovery rules.

### Configure native workflow execution budgets

Workflow commands and the HTTP-owned workflow service accept explicit step and
run durations through `--workflow-step-timeout-secs` and
`--workflow-run-timeout-secs`, plus `--workflow-stream-bytes` and
`--workflow-total-output-bytes` for retained output. This lets an operator admit
longer build and test commands within finite native bounds. Direct runs,
candidate workflows, dispatch, and continuous watchers share the profile;
shorter request and YAML deadlines still apply. See
[workflow budgets](docs/NATIVE_WORKFLOW_DEADLINES.md#selecting-operator-limits)
for defaults, exact ranges, an example, and recovery behavior.

### Retrieve a build output or a failed step’s log

Two jobs can write identical bytes. An empty stderr stream is a common
example. Its content digest alone cannot tell you which step you selected.
Keep the job’s private `job-NNN-artifacts.json` or `job-NNN-logs.json`
receipt when you need to inspect the result after workspace cleanup.

`node scripts/fg_workflow_watch.mjs artifact-download` takes a selector,
that receipt, an artifact-read token file and a new output path. Select a
file by job and path, or a log by job, step index and stream. The operator
compares the returned metadata against the expected repository incarnation,
artifact ID, build capsule, check receipt and source record before requesting
the bytes. It then streams the body to a private file, checks its length and
SHA-256, and publishes it without overwriting an existing destination.

If the command loses its reply, `artifact-verify` can compare the saved
file with the receipt offline. A matching file can still be the truncated
log of a failed command. Check `log_observation.output_complete` and the
observed job outcome separately. Neither operation grants cache reuse or
publishes a check. See the [selector and download examples](docs/TRUSTED_WORKFLOW_ARTIFACTS.md#inspect-or-export-after-cleanup).

### Find an artifact by the run that produced it

If you have the original Linux watcher configuration and run directory,
you can go straight from a failed run to its output. Use the `id` from
the matching `records` entry in watcher status as `WATCH_ID`. The example
uses a private directory for the download and an independently configured
[repository URL and artifact-read credential](docs/HTTP_WORKFLOW_ARTIFACTS.md).

If you already have the commit from a pull request, you can replace
`--watch-id "$WATCH_ID"` with `--commit "$COMMIT"` on any of the watched
artifact commands below. Use the full lowercase commit ID. The lookup
uses the saved watch configuration and the commit, so it still selects
the original report after the branch moves. An unobserved commit returns
`artifact_watch_unsettled`.

```sh
node scripts/fg_workflow_watch.mjs status --config "$WATCH" --trusted-local
node scripts/fg_workflow_watch.mjs artifact-list --watch-config "$WATCH" --watch-id "$WATCH_ID"

# Set SELECTOR to the chosen items[].selector from the list.
node scripts/fg_workflow_watch.mjs artifact-download \
  --watch-config "$WATCH" --watch-id "$WATCH_ID" --select "$SELECTOR" \
  --endpoint "$REPOSITORY_URL" --token-file "$ARTIFACT_TOKEN_FILE" \
  --output "$PRIVATE_DIR/retained.bin"

node scripts/fg_workflow_watch.mjs artifact-verify \
  --watch-config "$WATCH" --watch-id "$WATCH_ID" --select "$SELECTOR" \
  --output "$PRIVATE_DIR/retained.bin"
```

The list identifies each file by its raw path in hex and each stream by
step index and channel. If two steps wrote empty streams, they have the
same payload digest. Their selectors still differ because each pins a
position in the same saved dispatch report. The operator rechecks that
report against the watcher's recorded completion before using the position.
It then matches the job receipt and the original attempt marker. This also
works after a failed step, with no need to rerun the workflow.

Use `--after` with a non-null `next_after` for the next page. For a
[bound supervisor lane](docs/OPERATOR_WORKFLOW_LOG_CUSTODY.md#select-a-saved-run),
replace `--watch-config "$WATCH"` on the artifact commands with
`--supervisor-config "$SUPERVISOR" --lane "$LANE"`. The list reports
what was captured. Only a successful download establishes that the
server still supplied those bytes, and the last command can verify your
local copy even when the server is offline.

### Feed a saved build into a later packaging job

Suppose a build produced a binary and an unrelated test failed. You can
run a packaging workflow against that exact build after reviewing the
failure. Choose a **file** from the list above. Check its producer, path,
size, digest, `executable` flag and job outcome. The producer's original
run directory must still be available when you make the selection.

`artifact-bind` writes a new watcher configuration. Start with a
[consumer watch configuration](docs/TRUSTED_WORKFLOW_WATCH.md#configure-and-run)
for a trusted branch, with its own empty state directory and separate run
parent. This example selects the `package` job in `ci/package.yml` and
places the file at `.fgit-artifacts/prior/program` in that job's workspace.
The consumer must select `ci` as its workflow directory.

```sh
node scripts/fg_workflow_watch.mjs artifact-bind \
  --watch-config "$WATCH" --watch-id "$WATCH_ID" --select "$SELECTOR" \
  --consumer-config "$CONSUMER" --artifact-root "$ARTIFACT_ROOT" \
  --workflow-path-hex 63692f7061636b6167652e796d6c --consumer-job package \
  --destination-hex 7072696f722f70726f6772616d --total-delivery-mib 16 \
  --output "$PRIVATE_DIR/package.json"
```

The command takes the manifest ID, artifact ID and original path from the
same checked receipt. The manifest identifies the build that supplied the
file. The artifact ID and path identify which output to copy. Review the
new configuration before [running the consumer](docs/TRUSTED_WORKFLOW_WATCH.md#use-an-artifact-from-an-earlier-run).
At dispatch, the native runner reopens the retained manifest and file,
checks their identities, bytes and mode, and runs the consumer with its
own inputs. The producer's workspace and run directory can be offline by
then. The artifact store must still have the objects. Only the consumer's
own execution can supply its check result.

### Find native pull requests

`fg pr search`, authenticated `GET /api/v1/pulls/search`, and the
`frankengit_pull_search` MCP tool search native PRs by literal title/body text,
open/closed/merged state, opener and exact source or target branch. The PR browser
provides the same filters. Search scans one retained snapshot under current ref
visibility, with independent result and scan limits; an empty partial page keeps
its continuation rather than claiming there are no matches. See
[pull-request search](docs/PULL_REQUEST_SEARCH.md) for commands, permissions and
pagination.

### How issue and pull request lists keep their place

Suppose a reviewer asks for two pull requests after number 40. Current branch
visibility hides 41. Of the remaining pull requests, 42, 44 and 47 carry both
requested labels. The page returns 42 and 44. Seeing 47 tells the reader to
offer a continuation after **44**. Using 47 as the cursor would skip a result.
Counting 41 toward the limit would let a hidden branch change the page size.

The [node](crates/fgit-node/src/projections/forge_read_model.rs) selects the
repository head first. A continuation carries that head along with the last
returned number. The node checks the local projection's repository, head,
generation, forge position, outbox root and schema generation. A historical
request can use an exact match. Otherwise the node reads the selected history
without rewinding the shared projection. Current visibility still governs the
result. If the history is no longer available, the caller must start a new
listing to see newer state.

The [read model](crates/fgit-projection/src/forge_read_model.rs) keeps the
watermark check and every chunk of one page in a single database transaction.
Issues use an ascending range query with one extra row. Pull requests start
with the same window and scan further chunks as needed. The reader checks
each decoded number against its database key, applies visibility to both refs
and looks up each requested label in the sorted label set. Skipped candidates
consume the scan budget. Exhausting that budget refuses the read so callers
cannot mistake a partial scan for the end of a list.

**What gets rebuilt?** The file `projections/forge_read_model.fsqlite` holds
disposable snapshots. A small gap can be filled by walking back from the
selected head to the recorded predecessor and applying the missing events in
forward order. A cold rebuild folds the same issue, pull request and PR label
streams from canonical history. Generation 2 rebuilds older local images once
because incremental maintenance previously counted unrelated events such as
review votes. A vote can advance the repository head without changing the
number of events folded into these three streams.

An ordinary list reads only the rows it needs after synchronization.
Explicit synchronization also encodes **both complete tables** in number
order and hashes the watermark and rows together. The
[outbox settlement path](crates/fgit-node/src/treefs_workspace/outbox_delivery.rs)
uses that digest in its receipt. A page on its own says nothing about the
integrity of rows outside its scan. The
[persisted-node tests](crates/fgit-node/tests/forge_50k_history_and_migration.rs)
compare incremental and rebuilt images, exercise continuation boundaries and
check the digest against the exported bytes.

### What survives a projection rebuild

An issue list can be correct even when recovery has damaged another file.
For example, an operator might keep `forge_read_model.fsqlite.operator-copy`
beside the live database. The [node's file lease](crates/fgit-node/src/projections/file.rs)
checks a fixed list of database files before clearing any of them. The copy
survives. So do FrankenSQLite's two persistent namespace locks. Replacing a
lock file while another process holds the original could give two processes
different locks for the same database.

The node serializes requests by resolved path, then takes a process lock
through connection close. Inbox files keep their `.inbox-lock` names. The
issue and PR read model and the incremental forge projection each have a
separate `.projection-lock`. Drain older node processes before upgrading a
shared storage root because they do not take these locks. A busy file leaves
the existing image alone. An issue or PR list can still replay its selected
canonical history. Explicit synchronization reports the failure for retry.

A reader can also wait behind a writer that installs a newer generation.
If the stored generation is ahead of the requested one, the node checks
authority again. A now-historical list uses its pinned history and leaves
the newer file alone. If the request still names the current head, a bad
generation counter in the disposable database cannot block a rebuild.

If the main file is missing, the writer clears orphaned data sidecars before
opening a fresh database. If the SQLite header is torn, recovery keeps the
original file identity, truncates it and reconstructs the rows from canonical
history. A storage error alone does not establish header damage. The
[migration campaign](scripts/e2e/suites/projection/forge_50k_history.sh)
checks that both repairs preserve the returned bytes, the pinned pagination
token, the operator's copy and the identity of both namespace locks.

**Why a matching row digest can still mean stale data.** A repository
checkpoint advances the authority head without adding a decision batch.
The [incremental forge projection](crates/fgit-node/src/projections/mod.rs)
can therefore have exactly the right rows and still be bound to the old
head. After verifying the intervening checkpoint edges, synchronization
updates the head and generation only if the stored watermark still matches
the predecessor. The batch position and row digest stay fixed.
`fg doctor --check-projections` checks the source binding as well as row
equality. Its reference reconstruction starts from the same authenticated
head that the report names, even if another writer publishes during the scan.
Domain queries also compare the stored repository incarnation and generation
with the node's authenticated source before returning any rows. A mismatch
at the same head requires resynchronization.

### Automatic native PR checks

On Linux, `fg serve-http --workflow-pull-requests` discovers visible open
same-repository PRs targeting the fixed `--workflow-ref` and services their
workflows in rotating order. Source-head execution is the default. Adding
`--workflow-merge-candidate-ref-prefix` and the complete merge writer/metadata
group executes each PR's actual merge or squash tree on its own stable CI ref,
with checks bound to the candidate that ran. The operator supplies the execution
inputs, trusted host acknowledgement, repository incarnation, retained-member
limit and optional canonical check publisher. Durable membership keeps each
PR's original execution and reporting responsibility across closure, visibility
changes and restart. A member with unknown execution blocks the controller;
discovery never admits a partial scan or silently drops an old member. See the
[native PR collection guide](docs/NATIVE_PULL_REQUEST_WORKFLOW_COLLECTION.md)
for setup, trust scope, capacity and recovery. The collection retains original
candidate custody across restarts and refuses configuration changes or observed
PR branches that overlap its operator-exclusive CI namespace. Fixed-PR and queue
profiles remain available for explicit selection and queue landing.

### Recover one workflow check after a lost reply

The trusted-local JavaScript publisher saves each request before it hands the
job to native admission. If the node commits a check and the publisher loses
the reply, rerunning the workflow could repeat its side effects. You can
inspect the saved jobs offline, even with the original node stopped.

1. Run `node scripts/fg_workflow_checks.mjs status --supervisor-config "$CONFIG" --lane main --trusted-local`
   and copy the relevant `runs[].id`. Repeat with `--watch-id "$WATCH_ID"`.
2. In `selected_run.jobs`, match the source commit, graph, attempt and job.
   A `committed` publication can record a failing test. An `unsent` job has
   no start record. For an `unknown` publication, copy its `request_sha256`.
3. Use [single-request recovery](docs/WORKFLOW_CHECK_OUTCOME_RECOVERY.md#recover-one-saved-job)
   to look up just that decision using the original publisher's credentials.
   The lookup leaves other jobs alone, even if an earlier job is still undecided.

The digest selects a validated local start record. The client gets the original
key from the saved plan and queries the node without running a job or sending a
publication. The summary still counts every saved run, so exit 3 can mean that
the selected job settled while another remains outstanding. Consult the current
PR checks for merge readiness.

### Reuse verified packs in bundle exports

Streaming full and incremental bundle exports accept `--reuse-verified-packs`
to preserve eligible received or imported compression and deltas. The node
verifies the exact visible selection and declared prerequisite bases before
copying a representation. Distinct receipts report a reuse hit or a fallback
to the existing deterministic encoder; the default export bytes and receipts
are unchanged. Durable custody supports revalidation after restart. See
[verified bundle representation reuse](docs/NATIVE_GIT_BUNDLE_REUSE.md) for
commands, output limits, incremental bases and the remaining cold-validation
cost.

### Complete source directory downloads

The source browser's **Download directory** action exports the whole selected
directory through `POST /api/v1/source/archive`, including entries beyond the
visible listing page. HTTP and `fg tree --output` share the same pure-Rust,
snapshot-pinned ustar collector. Downloads preserve binary and raw-name bytes,
executable modes, safe symlinks and opaque gitlink directories. Output is bounded
before assembly, and the browser offers a download only after receiving the
complete response with matching source identities. See
[source tree archives](docs/SOURCE_TREE_ARCHIVES.md) for API fields, limits,
refusal behavior and the current validation boundary.

CLI directory exports also accept `--output source.zip --archive-format zip`.
The `zip-store-source-v1` profile uses the same pinned traversal and safe-Rust
byte encoder as TreeFS, with exact UTF-8 names, executable modes and safe relative
symlink data. Its complete-output budget includes the central directory. Tar
remains the default; filenames do not select the encoding, and existing files
are never replaced.

### How generated repository pages stay consistent

A reader can open a README, follow a relative link into another directory,
and select an issue mentioned in the file. A push might land between those
clicks. An issue can also open or close while the Git tip stays exactly the
same. The [page generator](web/src/viewer/generate.ts) and the
[viewer](web/src/viewer/route.ts) keep track of both kinds of change.

```text
Native source and forge reads at one selected head
    ├── Git commit → root tree → directory entries → verified blob bytes
    └── Issues and pull requests → record numbers and link destinations
                            ↓
         Render each path in its own directory and history
                            ↓
         Store immutable page bodies, metadata and raw files
                            ↓
         Publish a frame selecting this run's entries
```

**Sharing bytes while preserving context.** Imagine that
`client/README.md` and `server/README.md` both contain the same link,
`[Setup](setup.md)`. Git stores identical content under one blob ID.
The generator can fetch those bytes once, yet the two links need to land
on `client/setup.md` and `server/setup.md` respectively. Each page also
needs its own breadcrumbs and last-change commit. A symbolic link with
the same bytes has a different mode and gets a link-target view.

The generator reconstructs each directory's Git hash from the original
name bytes, modes and object IDs. Git's comparison treats a directory name
as if it ended with a slash when ordering entries. The display can group
directories first without changing the verification order. File size is
absent from the Git tree encoding, so the generator separately checks that
paths sharing a blob agree on its length. It verifies downloaded content
against the Git object ID in the repository's own hash format.

**Planning the reads.** The generator collects the missing raw copies,
file pages and directory previews by blob ID. Each pending ID names one
path from the selected tree and a list of places that need the result.
It fetches bounded groups through the [batch source API](docs/HTTP_SOURCE_API.md),
renders those destinations and moves on to the next group. This avoids
holding every directory README in memory at once. The tree, history,
rendering work and queued writes still consume memory. A repository with
many identical files can save substantial source traffic while still
needing a distinct page for each path.

**Deciding what to reuse.** A file's bytes can stay fixed while its links
change. For example, opening issue `#7` can turn plain text into a link.
If a pull request also uses number 7, the viewer leaves the reference as
text. The [rendering code](web/src/viewer/pages.ts) includes these link
destinations in the inputs for Markdown pages. A plain-text README has no
inline record links, but its directory's last-change subject can still
mention an issue. The home page refreshes its publication time and counts
on every run.

**Publishing and reading.** The [page store](web/src/viewer/store.ts)
writes content before publishing the frame that selects it. Each selected
address binds the stored bytes and their metadata. Small page indexes fit
inside the frame. Larger ones split by the first byte of a logical key's
SHA-256 digest, so the reader can choose a single index shard directly.
Only the current run's selections enter the new index. Retained copies of
a deleted path do not bring it back into the listing.

**Restarting a preview.** Suppose a rebuild stops halfway through writing a
README page. The running viewer still needs the copy its frame selected.
Even a rebuild from scratch can choose that same address if the README
and its rendering inputs stayed the same. The generator writes each file
to a separate sibling first, then renames it into place. An open reader
can finish reading the previous file. A new reader checks the page and
its metadata together against the digest in the frame.

The generator keeps its own list of reusable results in a manifest.
Losing that list costs work on the next run. It leaves the published
frame in place. A damaged row loses its shortcut, while intact rows
can still save work. See [recovering a preview](web/README.md#recovering-a-preview)
for the difference between a missing cache entry and a failed write.

A source-bound link carries `fg_source`, derived from the repository scope,
branch, tip and forge snapshot. Regenerating the same source preserves
that link. If the selection has changed, the viewer returns HTTP 409 and
offers an explicit way to open the latest view. The Worker separately
checks current public visibility before reading stored content and again
before returning it. See [generated repository pages](web/README.md#generated-repository-pages)
for local previews, deployment order and retry behavior.

### Why an issue edit can leave every history page in place

Suppose you browse the second page of commits while someone edits an
issue. The publication now has a different source, even if the branch
has stayed put. The commit IDs, their order and the neighboring pages
can all be identical.

FrankenGit stores the list with destinations for **Newer** and **Older**.
When the Worker serves that list, it adds the current publication's
source to those links and to each row. Two publications can therefore
share the same stored bytes while giving readers different links. If you
follow a link from the earlier publication after the change, the viewer
offers to restart the list. This also works with JavaScript disabled.

The generator checks each page separately. Editing an issue title can
change its row on page two while leaving page one alone. Editing just
the description can leave both lists intact and still update the issue
itself. Adding an issue can move rows between pages and change the
totals on every page. The [list reuse rules](web/README.md#reusing-lists-across-publications)
explain what the generator checks before skipping any work.

### How the viewer knows a list has ended

Suppose the last pull request on a page is `#42`. The next visible one
could be `#57`. The generator cannot tell whether a list is complete by
counting records or looking for a missing number.

The native forge looks one record ahead. It returns `next_after=42`
only if another matching record exists. The generator asks for that
record at the same snapshot. A page starting at `#57` is fine. An
empty reply would contradict the first page, so the generator stops
and leaves the previous publication in place. A repository with no
pull requests can still return an empty first page with no continuation.

This also lets the generator change how many rows it requests mid-list.
One long discussion can require smaller replies without forcing every
later page to stay small. See [how the generator retries a page](web/README.md#retrying-a-discussion-page)
for the limits and what to do if a read stops.

### Opening a file from a diagnostic

In a generated repository view, press **t** and paste a path such as
`src/viewer/pages.ts:317:8`. If that path exists in the displayed tree,
**Enter** opens line 317. The viewer ignores the column. For a review
that spans several lines, enter `src/viewer/pages.ts#L317-L325`.

Git permits filenames that look like locations. The finder first checks
the spelling you supplied, including case and spaces. A file named
`notes:42` wins over line 42 of `notes`. Partial names still use fuzzy
matching. You can page through every result without leaving the selected
snapshot. See [how the finder orders results](web/README.md#using-go-to-file)
for shortcuts, byte names and examples.

### Finding your way back in a large directory

Directory listings follow the same snapshot as the file you open. If a
file appears on page three, its parent breadcrumb returns to page three.
The same rule works for a directory nested inside another long listing.
The **Previous** and **Next** links work without JavaScript.

The generator groups directories, submodules and files, preserving Git
name order within each group. It cuts the result into [pages of 250
entries](web/src/viewer/pages.ts) and records which entries need a link
back to a later page. This limits the number of rows the browser builds
and lets the generator repair one damaged listing independently.

There is a subtle reason a cached file page depends on its surroundings.
Inserting a sibling can move an unchanged file across a page boundary.
The blob ID stays the same, but the correct breadcrumb changes. The
generator includes the page numbers of the relevant ancestors when it
checks whether a stored page is still reusable. See [browsing a large
directory](web/README.md#browsing-a-large-directory) for how this fits
with publication and retries.

### Jumping to a line in a large file

A file full of short lines can cost more to display than to download.
Each line gets an anchor, a line number and a pair of table cells. A log
with hundreds of thousands of small records would make the browser build
millions of elements just to show the last few records.

For long text files the generator walks the blob once to index line
boundaries. It records the line number and byte offset at the start of
each section, plus the position just past the end of the file. The first
section comes with the page. Given a link ending in `#L220005`, the viewer
finds the section by binary search. Two adjacent offsets give it the
exact byte range to request. Counting bytes in the original blob keeps
the offsets correct across multibyte characters and Windows line endings.

The request carries the source of the page you opened. If the selection
has moved, your current lines stay on screen and **Open latest file**
takes you to the same line number in the new selection. That number can
now refer to different text. For a copy of the original bytes, use
**Raw** or **Download**. See [reading a file in sections](web/README.md#reading-a-file-in-sections)
for the limits and the work the Worker still does on every read.

### Why a pull request can change without a new commit

Suppose a maintainer edits a pull request's description, a reviewer adds
the label `needs tests`, and a contributor replies. All three changes
can happen while both Git tips stay fixed. The generated page reads
[PR metadata](docs/HTTP_PULL_REQUEST_API.md), [labels](docs/NATIVE_PULL_REQUEST_LABELS.md)
and [comments](docs/PR_CONVERSATION_COMMENTS.md) at one repository
snapshot. Each has its own version. Here's one possible sequence.

| Action | PR version | Label version | Discussion version |
| --- | ---: | ---: | ---: |
| Open the PR | 1 | 0 | 0 |
| Edit the description | 2 | 0 | 0 |
| Set `needs tests` | 2 | 1 | 0 |
| Post a reply | 2 | 1 | 1 |
| Clear the labels | 2 | 2 | 1 |

The last row explains why **Cleared** matters. The next label replacement
must name label version 2 even though the visible set is empty. A reader
following a link from before the clear gets a chance to reopen the latest
page when the published snapshot changes. The Git comparison can still
use exactly the same commits.

**Opened by** identifies the original contributor. **Last metadata
action** identifies the person or account responsible for the latest PR
metadata event. Closing or retargeting a PR can change that field while
leaving the description intact. The [viewer](web/README.md#reading-a-pull-request-after-a-migration)
therefore shows the current description separately. Its header names the
current forge branches, even when the PR arrived from GitHub with different
branch names and a different number.

### What an unchanged discussion can reuse

Suppose a reviewer replies to one pull request. The next publication
needs a new comment count and a new conversation. Most other discussion
pages can keep their existing HTML. The generator reads the native
histories and comparisons again, then checks which pages still have
the same rendering inputs. For a match it selects the stored page into
the new publication and skips Markdown rendering and compression.

A version number alone would miss several changes. Closing a different
issue can move the progress bar in this issue's sidebar. A newly visible
commit can turn a plain ID into a link. A comparison that exceeded the
forge's limits on the last run might now be available. The
[discussion reuse rules](web/README.md#reusing-discussion-details)
cover those cases and explain how to check a local rebuild.

The same care applies to the people in the conversation. If two native
accounts share the first eight characters of their IDs, the timeline
shows enough characters to distinguish them. Author badges still use
the full account IDs and the original import attribution where applicable.

### Following a long conversation

Open an issue or pull request at its usual address. **Next** and
**Previous** take you through the discussion in order. For example,
`/forge/demo/pulls/9?page=2` opens the second page of pull request 9
in the current publication. The links in the viewer also carry
`fg_source` so that a new publication can't silently move replies
across the boundary while you're reading. If the selection has changed,
the viewer offers a link back to the start of the current discussion.

The first page of a pull request keeps the description, commits and
available diff together. A later review comment can link straight back
to the line it discusses. In an issue, a reply can quote a comment on
an earlier page. If someone replaced the description that a reply
refers to, the viewer marks the reference as **Previous description**
and leaves out the old text.

This matters at publication time too. The generator stores each page
separately, so a busy thread can span multiple entries. The
[page boundaries and reuse rules](web/README.md#how-discussion-pages-fit-together)
explain why a page can contain fewer replies than its neighbours.

### Why lists come before conversations

Suppose the first issue mentions `#42`. A later page of the issue
list contains issue 42, and the pull request list also contains a pull
request numbered 42. Linking the first match would send readers to an
arbitrary destination. The [generator](web/src/viewer/generate.ts)
reads both numbered lists at the same snapshot before it renders any
discussion. It leaves that bare reference as text. An explicit
reference to pull request 42 can still link to the right page.

Once the destinations are known, the generator can check and stage
one conversation at a time. An issue with a long edit history no
longer has to stay in memory while the generator processes every other
thread. A later failure can leave new page data on disk, but the
previous publication still selects its original pages. Retrying with
the same state directory lets the generator reuse completed writes.

An issue description can be as large as 64 KiB. Keeping every one of
them until the last list page arrives would make memory use depend on
how much everyone wrote. Instead, the generator keeps the issue number,
state and a digest of the checked snapshot. The history response brings
back the description when the generator needs it. Each window must agree
with the list, and the events must reproduce the displayed state. This
[consistency check](web/README.md#checking-the-issue-inventory) needs no
extra round trip.

### From a changed line to the file

Open a commit or a pull request and select a linked filename above the
patch. The [viewer](web/README.md#open-a-matching-file-from-a-diff) opens
the file on the displayed default branch. This is useful when a patch
shows a small change and you need the surrounding code to understand it.

Suppose a commit edits `docs/start.md` and the next push changes only
`src/lib.rs`. The first commit still links to the guide. If someone later
replaces the guide, the old patch keeps its original text and loses the
link. The generator checks the path bytes, Git blob ID and mode against
the selected tree. It groups live files by their last change so it can
tell which commit pages need new links without rereading every patch.

The Git ID alone cannot tell a reader which forge links were visible.
For example, opening issue `#17` can turn plain text in an old commit
message into a link. Following the commit from an older history page
now checks the same repository snapshot as following the issue itself.

### Why the file and its folder can show different commits

Suppose you edit `docs/start.md` on Monday, add `docs/faq.md` on
Tuesday and merge a branch on Wednesday. The merge keeps exactly
the tree that was already on the default branch. The guide should
still point to Monday, the folder to Tuesday and the branch history
to Wednesday.

The [native history walker](crates/fgit-forge/src/history/last_changes.rs)
compares each commit with its first parent. When two directory IDs
match, it can skip everything below that directory. When a file changes,
the enclosing directories change with it. Walking backwards means the
first change found for each path wins.

The [page generator](web/README.md#checking-which-commit-changed-a-path)
uses the verified commit history to catch inconsistent answers, even
when a folder and its files arrive on separate pages. In the example,
it would reject Wednesday for the guide. It would also reject Monday
for the folder if the FAQ still points to Tuesday. Readers keep the
previous publication until a consistent refresh succeeds.

### Reading past a large commit message

Imagine two commits with large generated change logs followed by years
of short messages. A single reply might hold only the newest commit.
The generator retries the same position with fewer commits, verifies the
returned Git objects and follows the first parent. When short messages
resume, it can fetch many of them in one request again.

The [browse reader](web/README.md#recovering-the-page-size-after-a-large-reply)
keeps the snapshot and ref tip fixed while changing the amount of work
per request. You still see the same newest-first history. If the forge
moves to another snapshot during the walk, generation stops and the
previous publication stays selected.

### When a commit comparison takes several replies

The history list and the patches on individual commit pages have
different costs. A hundred short commit messages might fit easily in
one reply even if the first change rewrites a large file. The
[generator](web/src/viewer/generate.ts) groups missing comparisons by
the ref and tip through which it reached each commit. This lets the
native reader reuse the same repository selection and tree cache.

Suppose the generator asks for 100 comparisons and receives the first
12. It checks the IDs, their order, the first parents and the tree
identities against the history it already read. It can now render those
12 pages and request the remaining 88. If the forge reports a different
source on that second request, readers still see the previous
publication. Only the final frame selects the new set of pages.

### Reading a tag without guessing what it names

Suppose a release has a tag on the release commit and a separate tag on
the exact bytes of a generated file. Open **Tags** in the generated viewer
to compare them. Both names count. The file tag shows a `blob` ID, which
stays the same if someone renames the file without changing its contents.
If those bytes occur at exactly one path in the selected default tree,
the tag name opens that file. If two paths contain the same bytes, the ID
is still available to copy and the viewer leaves the name unlinked.
Directory tags use the same rule. A tag on the root tree opens the
repository home page.

An annotated tag has its own identity. For example, two release notes can
point to the same commit while having different tag IDs. The page shows
the outer ID, the number of annotations, a short preview when available,
and the final target kind and ID. The generator checks the
[native tag inspection](docs/HTTP_TAG_API.md#inspect-a-tag-and-its-nested-annotation-chain)
against the advertised ref at the selected source head. It hashes the
original bytes of each annotation in the repository's object format and
checks each link before using the next one. These checks establish object
identity. Signatures remain unverified.

Only a ref pointing directly to a commit can start a
[history read](docs/HTTP_SOURCE_API.md). A tag can link to a commit page
already obtained through such a ref. For a tagged file or directory, the
generator scans the verified default tree once, keeping matches only for
requested IDs and discarding a match when another path shares it. This
also works for Git paths without a UTF-8 spelling. Following a link from
**Tags** or **Branches** checks the same source selection as the list.

### Following a release across a long list of refs

Suppose a repository has 201 release tags and a maintainer publishes
another while you are reading page two. A new tag near the top could
move the last entry on page two onto page three. Following **Next**
would then show you the same release twice. A deletion could hide one.
In the generated viewer, **Previous** and **Next** carry the selection
you started with. If the publication changes, **View latest tags** takes
you back to the beginning so you can see the new ordering.

The [list renderer](web/src/viewer/pages.ts) sorts the whole verified
inventory before splitting it into pages of up to 100 names. The default
branch comes first. Entries with a commit page follow in descending
committer time, then entries without one. Ties keep Git's byte order,
including names that need a hex label. A new annotation on an old
commit therefore needn't put a release at the top. The count above the
list covers every page.

The [generator](web/src/viewer/generate.ts) checks the inventory again
on the next run. It can reuse one page even if a different page needs
new links. For example, adding a second copy of a tagged file makes
the old link ambiguous. The tag still names the same blob, but its row
now shows the ID without linking to either copy.

### Native milestone planning

`fg milestone` now opens, edits, closes and reopens repository milestones with
descriptions and optional due dates. Issues can join, move between or leave
milestones through explicit versioned commands. Lists and history include open
and closed issue counts from one selected authority snapshot; continuation keeps
that snapshot even as other writers change the repository. The authenticated
HTTP API and MCP expose the same operations under the existing independent issue
read/write grants. See [native milestones](docs/NATIVE_MILESTONES.md) for commands,
membership preconditions, retry behavior and the current migration boundary.

The generated viewer lets a team share a release plan before anyone has
filed the first issue. Open **Milestones** from the repository home page
or **Issues**. The [milestone index](web/README.md#browse-every-milestone)
shows due dates and progress. **Closed** on the index finds finished
milestones. Open one and choose **Open** to see which issues still need
attention. Closing the milestone leaves those issues in place.

Issue history alone misses plans that have never had an assignment. The
[generator](web/src/viewer/generate.ts) also reads the native milestone list
at the same repository snapshot. It checks each previously referenced plan
against its history and counts current members from the issues themselves.
If a release moves an issue from one plan to another, both totals and the
issue timeline therefore change together in the next published view.

Native issue archives can also retain milestones and complete membership history
with `archive_native_issues.mjs export --include-milestones`. The
[migration command](docs/NATIVE_ISSUE_IMPORT.md#preserve-milestones-with-an-explicit-number-map)
accepts an explicit milestone number map, opens the destination milestones before
importing issues, and closes source-closed milestones afterward. Preparation is
offline; interrupted execution recovers the original saved requests and keys.

### Concurrent issue label additions

`fg issue add-labels` adds labels without choosing a stale issue version or
replacing other writers' labels. The node revalidates the current bounded union
on publication, preserves unrelated changes, and recovers the original result
when a request is retried—even after a later strict label removal. Native CLI,
authenticated HTTP, MCP, the issue browser, and the remote operator share this
admission path. Archive readers retain the exact additive history. See
[native issue label additions](docs/NATIVE_ISSUE_LABELS.md) for usage, limits,
retry behavior, and the reader upgrade boundary.

### Native issue discussion controls

`fg issue` exposes canonical open, edit, comment, assignment, close/reopen and
lock/unlock operations with snapshot-bound reads and original-key recovery.
Locking works on open or closed issues and blocks both strict and append
comments. Other edits and state changes preserve the lock. Lock/unlock require
an exact positive issue version; stale or repeated state transitions refuse.
Snapshots expose boolean `locked`, including `false` for older histories.

The [native CLI](docs/NATIVE_ISSUE_COMMANDS.md),
[authenticated HTTP API](docs/HTTP_ISSUE_API.md),
[MCP tools](docs/MCP_METADATA_WRITES.md), and
[browser](docs/BROWSER_ISSUE_WORKFLOW.md) use the same canonical events. HTTP
and MCP retain their existing independent issue-write grants. Retrying an
identical command recovers its original terminal outcome even if the issue is
subsequently locked or unlocked.

### Native standalone discussions

Discussion replies now also have an explicit `append-comment` operation across
the CLI, HTTP, MCP and browser. Independent replies can replan after competing
publication with the same sealed content and retry identity. Current discussion
locks and permissions are rechecked; strict `comment`, edits and moderation keep
their exact predecessor requirements. See the
[discussion guide](docs/NATIVE_DISCUSSIONS.md) for both profiles and recovery.

`fg discussion` opens and edits repository discussions, records immutable
authored comments, and closes/reopens or locks/unlocks a conversation. Exact
predecessor versions prevent overwriting another writer, and original-key
retries recover the historical terminal outcome after restart. Bounded list
and history reads retain one authenticated repository snapshot.

The CLI, authenticated HTTP endpoints, MCP tools, and
`/{repository}/ui/discussions/` browser use the same native authority path.
Discussion read/write grants are independent of issue and PR grants. The
browser supports safe Markdown, prepared changes and saved recovery receipts.
See [native discussions](docs/NATIVE_DISCUSSIONS.md) for commands, scopes,
recovery, pagination and the initial lifecycle profile's limits.

### Collaboration event integrations

The authenticated HTTP event endpoint and `frankengit_events` MCP tool accept
an explicit `collaboration-v2` profile. It adds milestones, standalone
discussions, PR conversations and review votes to the existing issue/PR event
feed under their independent read grants. Returned frames retain the exact
canonical bytes, and resumable cursors survive restart. PR conversations and
reviews use the same selected authority and hidden-ref rules as their native
readers. Existing clients retain the default `issues-pulls-v1` response. See
[scoped collaboration events](docs/SCOPED_FORGE_EVENT_FEED.md) for profile
selection, permission mapping, polling and work bounds.

### Native issue, discussion and pull request notifications

Each principal can subscribe to, mute, or follow issue, discussion and pull request
participation, and mark an explicit observed prefix read or unread. The browser, authenticated HTTP API,
`fg inbox` and MCP use canonical preference events and the same selected-source
inbox. Pages retain their authenticated snapshot across intervening writes;
marking version N read leaves later activity unread. HTTP preference writes need
the selected thread kind's disclosure grant and the independent notification-write grant, plus exact
principal/incarnation guards. Preferences remain private to their recipient and
are excluded from shared repository event feeds and webhook delivery. See
[native notifications](docs/NATIVE_NOTIFICATIONS.md) for commands, recovery,
source limits and validation scope. Select discussions with `fg inbox list ... --kind discussion`,
MCP `kind:"discussion"`, or `/api/v1/notifications/discussions`; issue and
discussion preferences stay independent even when their numbers match.
The discussion browser links to `/{repository}/ui/discussion-notifications/`,
with unread/muted filters, observed-version actions and recoverable requests.
Pull requests use `--kind pull_request`, MCP `kind:"pull_request"`,
`/api/v1/notifications/pulls`, and `/{repository}/ui/pull-notifications/`.
Their `activity_version` orders lifecycle changes, comments and reviews together;
marking an observed prefix read preserves later unread activity. HTTP requires
both `pulls-read` and `reviews-read`, with `notifications-write` for preferences.
Current source and target ref disclosure applies to retained snapshots too.
Email and push delivery remain separate work.

### Sponsored agent source and metadata credentials

Sponsored agents can start their own scoped task branches with the independent
`source-branch-create` grant through HTTP or MCP. Creation requires an absent
destination within the credential's ref ceiling and an explicit current visible
branch tip. Normal protection and current credential checks still apply at
publication, and exact retries recover the original outcome. Combined with
independently granted candidate preparation, source publication and PR metadata,
this removes the operator's per-task branch-creation step. See
[sponsored task branches](docs/SPONSORED_AGENT_CREDENTIALS.md#create-an-independently-scoped-task-branch)
for issuance and the supported workflow.

`fg agent-credential generate-token|issue|revoke|show` manages immutable,
repository-incarnation-bound credentials with an explicit agent and human or
service sponsor. Native HTTP requests authenticate the current canonical grant
and run under finite operation scopes, byte envelopes and expiry. An independent
`source-read` grant enables current source browsing, search, reference/tag reads
and authority-bound context with the actual agent and sponsor retained. The
separate `source-history-read` grant enables bounded log, blame, historical
tree/blob reads and comparisons of visible references through HTTP and MCP.
Recent [file and directory history](docs/SOURCE_FIRST_PARENT_PATH_HISTORY.md)
can follow a bounded first-parent prefix, so a small page no longer requires
the complete ancestor DAG to fit in memory. CLI, HTTP, MCP and the history browser share exact path
comparisons and a cursor pinned to the reference, authority head, tip and path.
That history grant also supports [related-source discovery](docs/RELATED_SOURCE_CONTEXT.md):
`fg related`, `frankengit_source_related`, and the source `related` HTTP route
find current files changed alongside exact seed paths in a bounded recent
first-parent window. Each result carries its native commit witnesses, current
blob identity, deterministic rank, and snapshot pins. History-window limits and
result truncation are reported independently; these advisory relationships
grant no additional source access.
An independent `source-verified-read` grant exposes complete ref-anchored blob
proofs for independent verification against the caller's pinned authority head.
The separate `pulls-diff-read` grant enables HTTP and MCP comparison of the exact
source and target tips recorded by a PR at its required version. Both source
and PR service ceilings must be enabled; later branch writes do not replace the
recorded comparison. Existing source, history, PR metadata, and publication
grants gain neither proof disclosure nor PR-diff access.
The independent `source-candidates` scope enables HTTP exact-patch preparation
and bundle inspection, including the shipped source authoring operators. The
[MCP candidate tool](docs/MCP_SOURCE_CANDIDATES.md) exposes regular-file,
binary-refactoring, and explicit `exact-symlink-v1` patch preparation, plus
single-parent inspection under that same independent scope. HTTP preparation
accepts the same explicit symlink profile. Symlink targets remain inert Git
blob bytes and are never followed on the host.
Candidate objects stay unstaged and publication remains separately authorized.
Existing metadata and current-source credentials gain no history permission;
history APIs can include current-tip content but do not grant search, indexes
or agent context. Independent `milestones-read` and `milestones-write` scopes
enable HTTP and MCP milestone lifecycle planning and snapshot-bound issue counts;
existing issue grants gain no milestone rights, and issue membership changes
still require `issues-write`. Issue, PR metadata/conversation, discussion and individual
outcome operations are supported;
Git publication, reviews, merges and administration remain outside this profile.
`fg mcp --agent-token-file ... --expected-incarnation ...` uses the same canonical
credentials. Its independent `--allow-source` and `--allow-agent-context` ceilings
expose only their explicitly granted source/history operations and authenticated
context while preserving the actual agent/sponsor and original request lifetime
through response output.
An explicitly configured MCP process can also own the existing lexical and
symbol index-maintenance workers, allowing its indexed tools to catch up after
code changes. Workers start after successful initialization output and drain
before node shutdown; [MCP maintenance options](docs/MCP_READ_ONLY_SERVER.md#keep-source-indexes-current-during-an-mcp-session)
remain independent of every tool and credential grant.
For Initial, source-context and agent-context reads, explicit
`index_source=current-native-v1` reuses existing indexes after metadata-only
changes while retaining their original provenance and checking current visible
commit/tree identity. The CLI equivalent is `fg agent context --index-source
current-native-v1`; unchanged strict reads still require exact index positions.
Native lexical readers share a bounded cache of verified index metadata and
decoded postings across service children. Warm ordinary, scoped and ranked
queries retain fresh generation and source authorization checks and the same
logical budgets while avoiding repeated payload reads and decoding. See
[verified lexical read caching](docs/VERIFIED_LEXICAL_READ_CACHE.md) for its
32 MiB default allowance, configuration and physical-availability limits.
Revocation is rechecked at the publication CAS basis, and outcome receipts retain
the original agent/sponsor evidence across rotation and restart. See
[sponsored agent credentials](docs/SPONSORED_AGENT_CREDENTIALS.md) for private token
files, trusted-local administration, scope limits and validation status.

Native merge preparation accepts the explicit `recursive-path-merge-v1` profile
for criss-cross histories with several best ancestors. It constructs a clean
recursive comparison tree while preserving a real ancestry witness for
publication, and supports merge, squash, queue preparation, HTTP/MCP, workflow
watch, and browser review. Conflicting ancestor merges refuse without a
candidate. See [native recursive merge preparation](docs/NATIVE_RECURSIVE_MERGE.md)
for selection, evidence, bounds, and compatibility limits.

The explicit `compact-path-merge-v1` profile uses compact Myers traces for
exact-path content merges. It can construct sparse changes in larger files
within the existing trace and work budgets, with the legacy profiles unchanged.
Merge and squash preparation, queues, HTTP/MCP, workflow watch and browser
review expose the profile. See [compact merge preparation](docs/NATIVE_COMPACT_MERGE.md)
for selection, deterministic refinement rules and bounded regression coverage.

### Administrator review dismissal

`fg pr dismiss-review` lets a current canonical protection administrator retract
another reviewer's exact active decision. The original reviewer, subject and
candidate remain in immutable history; the dismissal records its administrator,
reason and current authorization epoch separately. A lost publication race
rechecks administrator membership, and an original-key retry cannot dismiss a
later replacement approval. HTTP exposes `/api/v1/pulls/N/reviews/dismiss` under
`protection-write`; the separate MCP protection-administration profile exposes
`frankengit_pull_review_dismiss`. The browser PR page includes a separate
administrator panel for selecting a review from one policy/review snapshot,
previewing the exact dismissal and retaining its request for retry or recovery
after credential rotation. See [administrator review dismissal](docs/ADMINISTRATOR_REVIEW_DISMISSAL.md)
for exact commands, permission boundaries and recovery semantics.

### Native merge queues

`fg queue enqueue|dequeue|reorder|show|list` manages durable queue membership and
order at exact native PR/ref observations. `fg queue land` fast-forwards the
first queued PR; `fg queue prepare` and `land-candidate` construct and publish a
real two-parent candidate for a divergent head. Explicit `--method squash`
preparation and `land-squash` publish a candidate with the target as its sole
parent. Each landing moves the target,
merges the PR and completes the queue entry in one Repository Commit Record.
Commands retain their original transaction outcome across retries and restart.

The [MCP queue-candidate lifecycle](docs/MCP_QUEUE_CANDIDATES.md) exposes exact
queue-head preparation through `prepare_queue_merge`, native inspection and
separate candidate review, then `frankengit_queue_land_candidate` under its
independent landing grant. Preparation returns the exact guarded landing
arguments; terminal retries retain the original key and can omit the upload.

Administrators can require canonical queue landing for an exact branch with
`fg protection set ... --require-merge-queue refs/heads/main`. Ordinary ref
publication and PR merges then refuse; queue landing still requires the selected
reviews, workflow checks and authentication policy. The local CLI, authenticated
HTTP, MCP and browser policy controls expose the same queue requirement.

Authenticated [HTTP queue operations](docs/NATIVE_HTTP_QUEUES.md) independently
grant queue reads, management and landing. Fast-forward, uploaded two-parent
merge and explicit squash landing use `queues-land`, the separate deployment
switch and the credential's target reference ceiling. Single-head HTTP
preparation accepts `method=squash` and returns the exact `/land-squash` path and
guarded command. The `/ui/queues/` browser can prepare, inspect, independently
review and land either candidate method, retaining the original method, bundle
and key for retry after a lost response. Queue membership and preparation
alone never grant publication approval. The [queue candidate CI
watcher](docs/NATIVE_MERGE_QUEUE_WORKFLOW_WATCH.md) selects the current head,
prepares and executes its actual two-parent candidate on a fixed CI branch, and
optionally publishes canonical checks. With an explicit landing principal, it
can automatically land that tested candidate after verifying complete successful
execution, original check decisions and current native protection. Missing
reviews/checks wait without consuming the landing key; durable original attempts
recover across lost responses and queue movement. Its queue-wide custody survives
head changes and restart. [Verified completed-watch recovery](docs/NATIVE_WORKFLOW_WATCH_RECOVERY.md)
can restore a missing final settlement from original closed execution records
without replaying scripts. Speculative multi-PR trains, synthetic queue refs and
the plan's hosted policy classes remain work under FG-083a.
See [Native merge queues](docs/NATIVE_MERGE_QUEUE.md) for exact commands,
[branch protection](docs/MANDATORY_REVIEW_PROTECTION.md) for queue-required
policies, and the HTTP guide for upload limits and recovery.

#### Why a queued change can need another check

Consider two pull requests that both start at the same commit. PR 9 runs
first and its merge candidate passes CI. A maintainer then puts PR 7 first.
Once PR 7 lands, the source tip of PR 9 still has the same object ID. Its
prospective merge now has a different first parent and can contain different
files. Reusing the old result would skip testing the two changes together.

The [merge queue race campaign](scripts/e2e/merge_queue_races.sh) makes this
observable. The fixture workflow reads a directory from the executed tree.
On its first run for PR 9 it sees only the change from PR 9. After a target
refresh it must see both changes. The queue driver independently prepares the
merge with the same author, timestamp and message, then compares its commit
ID with the one the watcher executed. The driver tries to land once before
publishing the new check. Protection refuses that attempt. A restarted
watcher publishes the retained result without running the job again, and a
new landing request can proceed.

PR 11 exercises a different failure. The commit stays fixed while the
required reviewer and check publisher change. An approval from the new
reviewer still leaves the check from the old publisher insufficient. The
queue needs evidence from the identities in the current policy.

On Linux with a prebuilt `fg` and the [pinned Git oracle](scripts/e2e/oracle/),
run `FG_BIN=/absolute/path/to/fg scripts/e2e/merge_queue_races.sh`.
In the printed artifact directory, compare `workflow_checks` with
`landed_transactions` in `merge_queue_races_report.json`. Each check used
for a landing must precede it in repository decision order. Compare sequence
numbers within one hash format at a time. This campaign exercises a single
node and trusted fixture scripts. The [Rust schedule tests](crates/fgit-admission/tests/merge_queue_races.rs)
separately exercise competing enqueues and flat combining.

### Release-tag workflows

Native trusted-local workflows can follow an explicit `refs/tags/*` release tag,
including lightweight, annotated, and nested tags in SHA-1 and SHA-256
repositories. Bounded `push.tags` / `tags-ignore` filters select releases; the
runner executes the verified peeled commit while retaining the raw tag identity
through dispatch, attempt custody, and restart recovery. Finite polling,
continuous watching, and the HTTP workflow controller share this selection.
Tag watches do not publish branch checks or select PR/queue candidates. See
[native tag workflows](docs/NATIVE_TAG_WORKFLOW_WATCH.md) for commands and bounds.

### Retained outcome checkpoints

`fg checkpoint outcomes` creates an authority-bound checkpoint of terminal
transaction outcomes in an existing native repository:

```text
fg checkpoint outcomes <storage-root> <tenant-id> <repository-id> --trusted-local
  [--expected-head <snapshot-token>] [--max-decisions <1..65536>]
  [--max-bytes <1..16777216>] [--timeout-secs <1..3600>]
```

The command infers the repository's persisted SHA-1 or SHA-256 format.
`--trusted-local` asserts the operator's authority over the entire repository;
it does not authenticate a remote principal. The node derives the retained
outcomes from authenticated history, stages and verifies their immutable
leaves, then activates the capsule through an exact-predecessor authority-head
replacement. Source refs, forge state and terminal outcomes stay unchanged.

Defaults are 65,536 retained decisions, 16 MiB of retained leaf payload and a
300-second maintenance deadline. The limits cover the cumulative retained set,
including a checkpoint already selected at the current head. Each invocation
uses one request deadline: the shorter of its local `--timeout-secs` and a
leading global `fg --timeout-secs` override. Raising a limit cannot exceed the
documented profile or raise another limit.

`--expected-head` fences the exact current authority head; a stale token refuses
instead of selecting newer state. After successful node shutdown, the JSON
receipt names `source_head`, `published_head`, `capsule_id`, `checkpoint_root`
and retained counts. Repeating at the already checkpointed current head verifies
the evidence and returns `published: false` without another head replacement.
Use `published_head` to fence subsequent maintenance; the original `source_head`
becomes stale after publication. A timeout, missing receipt or output failure
does not establish non-publication.

Maintenance refuses missing or corrupt newest capsule/checkpoint evidence;
it never silently replaces that evidence with an older checkpoint. Admission
independently retains its bounded genesis fallback when outcome checkpoint
leaves are unusable. Native terminal lookup and asynchronous admission reuse
the authenticated cumulative witness to resolve both historical decisions and
absence before preparing a publication. Accelerator hints are reconciled only
after rechecking the exact head, repository and outcome root. If concurrent
writes keep moving that head, terminal recovery can still use bounded replay
under the original request context. A recent terminal can also be recovered
before unavailable or over-budget older history; an undecided result cannot
replace a missing complete witness.

This `DecisionHistoryOnly` profile maintains the outcome
index; it is not a complete repository backup, restore drill, history pruning
or garbage collection. Cold object-closure and other independent history limits
remain. See the [native implementation](crates/fgit-node/src/outcome_checkpoint.rs)
and [capsule contract](docs/NORMATIVE_PROTOCOL_CONTRACTS.md#23-repository-capsules-backup-and-restore).

### Recovering retained checkpoints with a repository backup

The native source-recovery commands now carry the selected retained outcome
checkpoint alongside the portable authority image and selected Git objects:

```text
fg backup export <storage-root> <new-backup-file> <tenant-id> <repository-id>
  --trusted-local --object-format <sha1|sha256>
fg backup verify <backup-file> <new-scratch-root> --trusted-local
  --expected-sha256 <independently-saved-digest> --verification-instance <positive-integer>
fg backup restore <backup-file> <new-storage-root> --trusted-local
  --expected-sha256 <independently-saved-digest> --destination-instance <positive-integer>
```

When authority selects a retained checkpoint, export writes `FGSRC002` with
the exact original manifest, object envelopes, payloads and historical read
receipts. It preserves the current selected root, or the nearest retained root
behind an intervening capsule. Missing or corrupt selected evidence refuses
export. Exports without a selected checkpoint retain the `FGSRC001` layout;
existing source-only archives remain readable.

Verification checks the retained evidence directly against the authenticated
selection through a read-only archive view. Restore stages the exact bytes in
quarantine, obtains fresh destination readback evidence, and places objects,
manifests and WAL before publishing authority. Final reopen verifies the same
checkpoint again. The original capsule and checkpoint identities survive;
destination CAS tokens follow the existing fresh-instance import rules.
An interrupted restore can use `--resume` with the same trusted archive digest
and destination instance. It normalizes partial data moves before opening the
database and verifies an already published image without republishing it.

The retained-evidence section is bounded at 32 MiB and counts toward the total
archive budget. The manifest has an additional 8 MiB transport ceiling, and
the reconstructed retained segment keeps its 16 MiB limit. Success receipts
include `transport_version`, `retained_outcome_checkpoint_verified`, the root,
object count and payload bytes. Legacy source-only archives report that this
evidence was not verified, even if their authority metadata names a checkpoint.
This extends scoped repository recovery; full signed-capsule qualification,
external artifacts, keys, routing and historical checkpoint archives remain
outside this transport.

### Canonical reference policy activation

`fg protection set --policy-source <file>` now activates bounded repository DSL
rules through the existing administrator-controlled policy transition. The
same source or canonical frame can be supplied through the HTTP and MCP
protection APIs. Rules can constrain reference names, namespaces and
creation/deletion/update shape across ordinary publication and native merges;
unsupported actor, ancestry, time and evidence facts refuse installation.
Admission retains the selected compiled snapshot, decision and trace with the
RCR, and administrative replacement preserves historical outcomes. The
[protection guide](docs/MANDATORY_REVIEW_PROTECTION.md) describes complete
replacement, exact version/epoch requirements, inspection and examples.

### Exact pull-request candidate CI

The native watcher can opt into preparing and executing the actual merge or
squash tree for an open PR. The operator chooses a separate fixed CI branch,
publication principal and deterministic commit metadata. Candidate publication
uses ordinary exact-old admission; optional check publication binds results to
that exact admitted commit for the existing protected-merge gate. Conflicts and
stale PR metadata execute nothing, and retained custody prevents automatic
script replay after restart. See the
[exact candidate CI guide](docs/NATIVE_PULL_REQUEST_MERGE_WORKFLOW_WATCH.md) for
configuration, check selectors, recovery and focused verification entrypoints.

### Repository-side agent triage

The checked-in `scripts/bv_compat.sh` launcher is an operational compatibility
surface, not part of the future `fgit-agent` product plane. It gives pinned
`bv` versions a complete read-only graph by projecting the repository-owned
`batch_pending` state to non-claimable `review` in a private temporary file,
then verifies that the authoritative tracker hash did not change. Graph scores
remain advisory: an agent may claim a bead only when the exact ID appears in
`br ready --unassigned --no-db --json`.

### Reality snapshot: 2026-10-21

This historical snapshot describes `26c6a7f1`. The
[December 11 assessment and bridge plan](docs/REALITY_CHECK_AND_BRIDGE_PLAN.md)
maps the updated product goals to implementation evidence, known failures
and the tests needed for release.

**Progress since October 20:**

- The pending-verification queue has drained: intake is 13 `batch_pending`
  plus 9 `in_progress` (22/36), compared with 36/36 previously. The recorded
  non-author review discloses the same model family/harness and a different
  session/context/worktree; this is not human or model independence.
- Native exact-candidate required checks and review quorums remain real
  admission gates. Workflow branch filters and trusted squash-candidate
  composition have landed. Current complete protected-team acceptance still
  needs independent execution.
- `fgit-agent` now enters the node's normal dependency closure. Its new
  authority-bound ContextPacket bridge has no product call site found by this
  audit; the full sponsored agent run remains incomplete.
- The checker now rejects production `#[expect]` lint relaxations. Several
  licence/toolchain-manifest and lockfile defects were repaired. The admitted
  constellation and normative integration text still disagree.
- Receive ingress, processing and response budgets have focused native
  evidence at `7fb8cf97`. The later cancellation-timer repair is present but
  not freshly executed by this audit. Historical Tier A remains 18 rows and
  624 checks at `18f77336`, over `git://` only.

Admission closure materialization shares one authenticated history prefix across
service connections. Reused closure data is bound to the repository, store and
head slot; every intervening history transition must verify back to the exact
cached basis. Cold starts, restarts and cache misses use the full-history
fallback, which retains its 65,536 replay-step ceiling. Current refs,
configuration and delivery are refreshed separately, and other projections,
including legacy forge-position and outbox checks, can still replay history.
This improves warm closure selection; the remaining history-scaling work in
`frankengit-uxo2` stays open.

Native merge, squash and fast-forward publication also reuse the node's bounded
verified commit-metadata cache for ancestry above that selected closure. Each
lookup still requires current selected membership and the original parser,
object-size and live-request limits. Candidate and newly staged bytes take
precedence over cached history. Cold reads use the original native parser and
retain eligible metadata for later queries; cache eviction or restart restores
that same path. This shares parsing work with merge preparation without
persisting an ancestry index or making cached entries publication authority.

[Native PR rebase-and-merge](docs/NATIVE_PULL_REQUEST_REBASE.md) adds a separate
trusted-local prepare → whole-series inspect → exact-candidate review → atomic
merge workflow. It replays a bounded linear source suffix onto the target,
preserves original authors/messages, and leaves the source branch unchanged.
The target ref, PR merge event and delivery obligation publish together. Every
intermediate commit remains inspectable, and path-specific review rules cover
temporary changes even when later commits restore the final tree. Conflicts
stop for explicit original-commit/path resolution; stale subjects, multi-parent
steps and entirely dropped series refuse without an automatic alternate merge
method.

The same rebase workflow is available through the authenticated HTTP PR API and
the browser's **Rebase and merge** selection. Remote reviewers inspect every
rewritten commit and its changes, including edits removed by later commits.
Candidate receipts can be shared and reinspected; review and merge remain
explicit commands with the original retry key retained across lost responses.
The browser, HTTP, CLI and MCP clients can resolve successive conflicts while
retaining every earlier recipe and the original authority snapshot. Choices
include the original parent, accumulated rebased parent, original commit,
deletion, or exact replacement file bytes. The entire resolved series must pass
inspection before the browser enables review or merge.
The [rebase guide](docs/NATIVE_PULL_REQUEST_REBASE.md) describes the endpoints,
required scopes and bounded browser profile.

[Required checks for rebase candidates](docs/TRUSTED_REBASE_WORKFLOW.md) now
connect that workflow to the trusted-local runner. `fg workflow
run-rebase-candidate` executes the exact prepared series after verifying every
intermediate commit and object closure; `fg workflow publish-candidate --method
rebase` publishes a retained completed job for the exact PR subject and bundle.
Protected rebase merges can require those checks without staging the candidate
or creating a CI ref. Execution retains separate canonical-target and candidate
provenance, and original terminal decisions remain recoverable after restart.

Non-atomic receives now publish independent ref decisions in bounded groups:
at most 64 decisions and 1 MiB of canonical decision-batch bytes share one
exact-predecessor authority-head CAS. Every command retains its own seal,
transaction identity, terminal result and recovery selector. Earlier accepted
ref changes are visible to later commands; a refused command does not poison
its siblings. Atomic receives and native imports remain one transaction.
Non-atomic sessions admit up to 16,384 commands through a versioned recovery
carrier; atomic requests and imports retain their 4,096-command ceiling.
Original and child keys bind the complete command list before any publication,
including its original wire order. Lower caller limits and independent request,
descriptor, option-replication, response, storage and runtime budgets remain
in force. This is per-session batching; cross-session combiner scheduling and
independent full-bead acceptance remain incomplete.

Durable local imports, full-bundle imports, mapped bundle fetches and incremental
bundle imports retain verified objects in private synced batches until admission
plans a commit. Stale refs, refname conflicts, policy refusals and pre-publication
cancellation discard those private files. Standalone staging APIs still place
objects explicitly. Reviewed workspace and merge candidates still place objects
before their additional validation. Objects published before a later CAS loss
and residue after a process crash still require garbage collection.

The [native garbage collector](docs/NATIVE_GARBAGE_COLLECTION.md) now preserves
active staging custody, fences physical deletion against native publication,
and keeps bounded grace observations across restarts. It retains historically
admitted objects and unknown staging/cache entries. The wider retention and
repair acceptance remains open under `.4.10`.

**What still blocks the product:**

- Merge preparation reads only the history above the merge base (rffg) and
  merge publication validates only what a merge adds above the selected
  closure (lh8z), so 100,000-commit and 100,000-file repositories prepare and
  publish. Merge-base discovery retires already-read ancestors as soon as a
  common base dominates them, so equal or missing dates do not force a recent
  unique-base query through the whole history. Bounded FIFO service also keeps
  skewed timestamps from starving the other side. For criss-cross histories,
  the reader can return every best base once their expanded parent paths
  reach the same unexplored boundary. Wider or disconnected ancestry regions
  can still exhaust the 4,096-commit limit and refuse.
- Forge-position and outbox state have 16,384-entry bounds; the node writer
  gate is one. Required-check history scans are independently bounded.
  These do not establish sustained or extreme-scale operation.
- CLI/MCP writes remain operator-asserted, HTTP is loopback-only, and native
  TLS/general identity and hostile-runner isolation remain incomplete.
  The default webhook dispatcher remains observation-only. Explicit
  `--canonical-principal` dispatch now publishes an immutable Weak route plan,
  actual HTTP observations and terminal receipts; new sealed manual replay
  preserves the original outcome under a distinct delivery ID. These bounded
  trusted-local paths do not supply hosted identity, TLS, receiver exactly-once
  semantics or independent full-bead acceptance; see the
  [delivery contract](docs/MERGE_FORGE_EVENT_DELIVERY_CONTRACT.md#explicitly-owned-weak-dispatch-profile).
- Eight product crates remain outside `fg`'s normal dependency closure:
  ATP-Git, compaction, exchange, object-store, projection, RaptorQ, repair
  and witness. Statistics is linked but its controller is not consulted by
  production retry loops. Dependency reachability alone is not integration.
- The owned HTTP gateway and JS browser/operator paths still need reconciliation
  with accepted sibling/WASM and native Git-engine decisions. No owner
  decision is inferred from continued implementation.
- The `full` lane deliberately refuses, and the release path/native target
  matrix are incomplete. The public GitHub Releases API returned no releases
  on October 21; this assessment establishes no live deployment.

**Fresh evidence at `26c6a7f1`:** pinned Node 26.8.1 browser profile:
3,635 passed, 0 failed, 1 skipped (Chromium); scripts profile: 1,394 passed,
0 failed or skipped. The 166-file operator profile reached its ten-minute
campaign bound (exit 124) without a terminal suite aggregate; it remains a
non-pass.
These are module/peer and harness observations, not a native-server or complete
real-browser gate. All three runs report owned process-group quiescence.
Formatting failed at that SHA in the new agent bridge file (one blank line;
fixed in `4ccbe484`, after which `cargo fmt --all -- --check` reports no diffs). Strict remote syntax
execution selected a healthy worker but stopped before compilation because RCH
classified deliberately invalid checker fixtures as selected Cargo sources
(`RCH-E413`, `.4.72`). Local storage remains critical; no local compiler fallback
or current native pass is claimed.

The bridge prioritizes exact-source verification, bounded large-repository
merges, authenticated team use, exact protected PR/CI and canonical delivery,
independent restore, and a real sponsored agent run. ATP, TreeFS, graphs,
performance/economics, external adoption and the full release scope remain.
The claims registry continues to distinguish narrow artifact/model evidence
from production Rust refinement or readiness. Closed beads and test counts
are not substitutes for those outcomes.

---

## TL;DR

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

A network attempt and a logical mutation are distinct. Ingress seals one canonical semantic request under one stable transaction identity. Reusing the idempotency key with different semantics fails closed.

After sealing, the transaction eventually has one terminal result:

- committed repository record; or
- canonical typed refusal.

Connection loss and cancellation are never reported as proof of non-commit. The client queries the authenticated outcome index by transaction identity.

### 3. Per-core preparation and group publication

Object validation, policy-independent analysis, graph/search work, tests, semantic effect construction, and witness generation run in parallel. Per-core append-only lanes avoid central hot locks and allocator traffic. A flat combiner:

1. gathers a bounded microbatch;
2. constructs the transaction conflict graph;
3. chooses a deterministic admissible order;
4. evaluates intents against scratch state;
5. emits target-disjoint net effects;
6. stages one decision batch and candidate head;
7. attempts one conditional head replacement.

CAS losers do not discard all expensive work. They revalidate coarse witnesses, refine them only when the expected saved retry cost exceeds bounded refinement cost, deterministically rebase safe semantic intents, and retry the same sealed transaction.

“Different refs” is not automatically independence: branch protection, merge queues, quotas, retention, policy epochs, and forge aggregates can overlap even when ref strings do not.

### 4. ATP-Git: transport the object graph, not just a file

Asupersync’s Adaptive Transport Protocol becomes FrankenGit’s native internal and aware-client transport profile. ATP-Git can use:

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

FrankenGit maintains separate graphs for:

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
fg search --context "$STORE" "$TENANT" "$REPO" --trusted-local \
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
fg search --progressive "$STORE" "$TENANT" "$REPO" --trusted-local \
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

### 8. Repair is an authority-governed mutation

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

FrankenGit does not depend on GitHub-hosted Actions. Repository-owned commands define verification. Workflow YAML is a thin portable adapter executed locally through Doodlestein Self-Releaser/`act`, with macOS and Windows lanes on registered native hosts.

A release is authoritative only after the complete target matrix, exact asset set, checksum sidecars, SBOM, provenance, signatures, installer/extraction/version/smoke tests, and verification evidence pass. The signed local release manifest is published last. GitHub Releases is reconciled as a distribution mirror.

See [`docs/LOCAL_VERIFICATION_AND_RELEASE_PIPELINE.md`](docs/LOCAL_VERIFICATION_AND_RELEASE_PIPELINE.md).

---

## Beyond parity: what the architecture unlocks

The core innovations above are intended to make FrankenGit a correct,
economical forge. The same primitives — one authenticated head, an immutable
decision stream, content-addressed evidence, and pinned build capsules — will
also unlock five capabilities that are difficult to graft onto a mutable forge.
The repository contains bounded internal slices for several of them, but none
is yet a shipped end-user capability. Each will remain scoped by the claim
lattice, its comprehensive-plan section, and its backlog work.

### Verifiable reads, not just verifiable writes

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

Because canonical state will remain an immutable decision stream, “the entire
forge at decision N” will be a well-defined object rather than a reconstruction
heuristic over mutable tables. `fg at <decision>` will open a complete read-only
forge snapshot, and bisection will generalize from commits to forge state.
The [dated reality snapshot](#reality-snapshot-2026-10-21) above identifies the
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
fg at "$root" "$tenant" "$repo" "capsule:$capsule_id"
fg at "$root" "$tenant" "$repo" "capsule:$capsule_id" prs
fg at "$root" "$tenant" "$repo" "capsule:$capsule_id" diff "head:$published_head"
fg at "$root" "$tenant" "$repo" latest diff "capsule:$capsule_id"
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
fg at "$root" "$tenant" "$repo" "capsule:$capsule_id" reviews 1
fg at "$root" "$tenant" "$repo" latest reviews 1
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
fg at "$root" "$tenant" "$repo" "capsule:$capsule_id" issues --pin
fg at "$root" "$tenant" "$repo" "commit:$rcr" issues --pin
fg at "$root" "$tenant" "$repo" latest issues --pin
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
fg at "$root" "$tenant" "$repo" "$position" refs
fg at "$root" "$tenant" "$repo" "$position"
fg at "$root" "$tenant" "$repo" "$position" diff latest --pin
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

An agent operates through a signed `IntentRun` sponsored by a human or service principal. Authority is attenuated by repository, ref, path, object/secret/effect class, network domain, time, compute, storage, transfer, token, and monetary budget.

The run receives provenance-preserving `ContextPacket` objects and a TreeFS workspace. Network, secret, CI, publication, package, and external-service effects go through a non-textual capability broker and return immutable receipts.

An `EvidenceCarryingChange` binds:

- exact base authority state and proposed Git object closure;
- workspace intents and net effect;
- context identities, transforms, ranks, and omissions;
- tests/checks/build/tool/effect receipts;
- claimed invariants and explicit non-claims;
- graph/conflict/complexity witnesses;
- verifier attestations and independence class;
- requested publication/effects and budgets.

Prompt injection inside repository or retrieved text cannot widen capabilities, reveal secrets, suppress mandatory verification, approve itself, or alter retention/disclosure policy.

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

- one binary/node;
- FrankenSQLite authority profile and local immutable object fabric;
- same canonical formats and transaction semantics as clustered operation;
- local TreeFS/materializations/search/graph;
- portable capsule backup/export.

### Self-hosted cluster

- stateless execution cells;
- conforming conditional authority backend or future `fgit-authorityd`;
- policy-driven immutable placement;
- active-active reads/materializations/projections;
- any eligible cell may attempt canonical publication;
- no repository “home cell” correctness dependency.

### FrankenGit.com

Adds managed global placement, quotas/accounting, SSO/SCIM, audit/compliance, hosted runners, premium retention/recovery, abuse controls, support, and measured SLOs. It must not fork canonical formats or make self-hosted correctness depend on proprietary services.

### Offline/local-first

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
or its product integration is ready. Search, projection, gateway/API, web, TUI,
operations, package-registry, and several hosted-service surfaces will still
need their owning implementation and evidence slices.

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
