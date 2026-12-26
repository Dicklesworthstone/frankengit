# Integration log

This is the dated record of what was built, feature by feature, with the limits stated at the time. It stood at the top of the README until December 22, 2026 and moved here without changes to its text. Entries describe the revision they name, not today's `main`. Where a command starts with `fg`, type `env fg`, because shells use `fg` for job control. For the present state read the [current assessment](REALITY_CHECK_AND_BRIDGE_PLAN.md).

## Current one-node integration boundary

**December 11, 2026.** At `2de0f4fc0`, the [release assessment](REALITY_CHECK_AND_BRIDGE_PLAN.md) found ten outstanding single-node owners. Suite discovery also found eleven missing required entries and one unregistered suite. A prior build completed a pinned raw Git differential and a local backup and restore in both hash formats. The single-node release remains on hold.

As of November 24, a stock Git push can feed an existing pull request, and a protected fast-forward can require a successful check for the exact refreshed tip. Two Linux machines exercised this workflow in both Git hash formats. A signed repository backup restored the original Git files and issue history on a second machine. Supported team deployment, independent whole-installation recovery and release qualification remain open. The [dated reality check and bridge plan](REALITY_CHECK_AND_BRIDGE_PLAN.md) records revisions, failures and remaining work.

Pinned stock Git 2.54.0 also mirrored this project’s 5.35 GB history over raw Git, smart HTTP and SSH at `f5960537`. With the expanded-object limit set to 8,192 MiB, all three transports returned the original pack and all 45,661 object IDs. Each mirror passed strict `fsck`. Raw Git took 80 seconds, smart HTTP 116 seconds and SSH 79 seconds on the Linux test host. The default size limit and a short session deadline each produced an actionable error with both quiet and ordinary clients. [Measured clone costs and flags](REALITY_CHECK_AND_BRIDGE_PLAN.md)

Local RaptorQ repair validates inventories of up to 65,536 entries and then
loads repair symbols in pages bounded by both target count and decoded bytes.
It rechecks bundle custody and the selected authority head before returning a
completed report, including healthy-only walks. `fg repair run --max-pages N`
returns a content- and head-bound continuation for remaining targets; `--cursor`
resumes that selected suffix after revalidating the complete inventory. Reports
separate skipped positions, work in this call, remaining targets, peak page
allocation counters and unresolved repairs. The
[native repair guide](NATIVE_RAPTORQ_REPAIR.md) explains the bounds,
cancellation, retry, and the existing 8 KiB protected-source profile.

For source search, `fg search --progressive` and the authenticated HTTP endpoint stream authorized lexical, path and symbol matches first, followed by ranked excerpts from the same snapshot. Clients retain the initial matches when refinement exhausts its budget. See [progressive source context](SOURCE_CONTEXT.md#progressive-ranked-context) for the command, endpoint and response format.

Exploratory lexical search now exposes the existing native ANY-term scorer
through authenticated HTTP, MCP and the embedded browser. Choose **Ranked
content words (ANY)** or **Ranked path words (ANY)** to find files containing
some of several query terms, ordered by matched-word coverage, scoped word
rarity and raw path. Results retain current/index provenance, omissions and
finite work limits. Opening a hit verifies its Git blob and checks which query
words occur in those bytes. See [ranked browser search](BROWSER_INDEXED_SEARCH.md#ranked-exploratory-search)
and [the HTTP/MCP ranking contract](PERSISTENT_LEXICAL_INDEX.md#ranked-exploratory-queries).

Standalone object proofs are available through authenticated HTTP and MCP for
repositories initialized with `--root-layout authority-object-merkle-v2`.
Clients supply an independently trusted authority head and exact SHA-1 or SHA-256
object ID, then use `fg verify-object` to verify the original binary proof offline.
The result establishes membership or absence in that head's cumulative admitted
object set; it does not establish current ref reachability, stored content or
freshness. Public proof reads refuse any hidden-ref policy because closure and
absence-neighbor witnesses can reveal hidden object identities. See the
[verified-object guide](VERIFIED_OBJECT_READS.md) for enablement, limits,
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
[default-branch guide](NATIVE_DEFAULT_BRANCH.md) for the trusted-local CLI,
raw-byte names, recovery and supported authenticated layouts.

`fg reflog <storage-root> <tenant-id> <repository-id> --trusted-local --ref refs/heads/topic`
shows native canonical creation, movement and deletion of one exact reference,
including a deleted branch's former tips. Each row names its original decision,
transaction and RCR; pages retain one authority snapshot and current hidden-ref
policy. Use `fg reflog --help` and the
[reference safety history guide](REFERENCE_SAFETY_HISTORY.md) for pagination,
raw ref names, bounds and the supported native read scope.

Remote administrators can inspect and select the same canonical default at
`/ui/default-branch/` or `/api/v1/default-branch`. Writes require the explicit
`--enable-default-branch-admin` flag, a `default-branch-write` credential and an
administrator in an already installed canonical policy. The browser selects
branches from the same authenticated snapshot and retains the original command
for retry or outcome recovery. See the
[HTTP default-branch API](HTTP_DEFAULT_BRANCH_API.md) for enablement,
byte-preserving requests and terminal receipts.

`import` verifies a bounded local object source composed of loose objects and
checksum-bound idx-v2/pack-v2 pairs, then publishes its source refs through the
sealed admission/RCR/head-CAS path. Sources include bare repositories, ordinary
checkouts, separate Git directories and linked worktrees. Bounded `gitdir:` and
`commondir` resolution preserves the selected worktree's private refs and HEAD
while reading shared refs and objects from the common repository; controls and
refs are checked again before verified objects leave quarantine. See
[local source import](LOCAL_SOURCE_IMPORT_PROFILES.md) for source layouts,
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
([serving profiles](SERVING_PROFILES.md)).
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
[received-pack reuse guide](VERIFIED_RECEIVED_PACK_REUSE.md).
Up to 64 received representations share the
same byte budget, and bounded cover selection preserves disjoint incremental
histories without enumerating every possible source combination.
Network packs also group related versions using verified raw tree-entry
basenames, improving access to delta candidates within that same bounded
window. The [ordering contract](UPLOAD_PACK_VISIBILITY_AND_TAGS.md#verified-basename-grouping-for-served-packs)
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
[`docs/GIT_COMPATIBILITY_MATRIX.md`](GIT_COMPATIBILITY_MATRIX.md)).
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
bound. The decompression steps allowed for one blob grow with the ceiling, so a
file within it is accepted whatever it holds (frankengit-j0cs5). A push over it
is refused with the limit and the flag named. A pack that carries such blobs
whole, not as deltas, can also need
`--receive-max-input-mib` above its 64 MiB default. `fg serve-http` reads such
a push to its end, up to 1 GiB, so that Git shows the limit and the flag. Git
shows only HTTP 413 when it announces the size in advance. It does so for a push
within the client's `http.postBuffer`, 1 MiB by default. Each such blob is
rebuilt in memory, and serving it back needs `--pack-max-blob-mib`.
`fg serve-http` and `fg serve-ssh` now carry stock
clone, fetch and push:
- `fg serve-http` is loopback-only and uses an operator token or a scoped
  credentials file. Its [v2 credential format](HTTP_REF_WRITE_SCOPES.md)
  can restrict each token to exact refs or slash-terminated namespaces across
  Git pushes and native code publication routes. It has a `--continuous` mode
  that drains on a stop file, SIGTERM or SIGINT.
  Its [multi-repository mode](MULTI_REPOSITORY_HTTP.md) uses a private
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
  [SSH ownership configuration](GIT_SERVICE_LIFETIME.md#ssh-repository-ownership).
  Its
  private `--deploy-keys-file` is reloaded before each Git command, so key
  revocation, rotation and scope changes take effect without restarting the
  listener. The [v2 deploy-key format](SSH_REF_WRITE_SCOPES.md) adds exact-ref
  and namespace write ceilings, checked against the entire push before any ref
  publishes. Principal and scope remain bound together for one Git command.
  [Live-key configuration](GIT_SERVICE_LIFETIME.md#live-ssh-deploy-keys)
  describes the file format, atomic replacement and refusal behavior. A
  connection that has not yet started a Git command is dropped after 60 s of
  silence. Once a command runs, reads and writes use the remaining absolute
  session budget (`--session-timeout-secs`, default 300 s, plus the configured
  allowance for admitted Git bytes), so a client still compressing a large
  pack is not subject to the pre-command 60 s idle cutoff.
  Its [multi-repository mode](MULTI_REPOSITORY_SSH.md) uses a private
  `--repositories-file` to serve up to 64 exact `tenant/repository` routes on
  one listener, with separate live key grants, incarnation checks, writer
  gates and cache domains. Each row selects read-only or read-write service
  and optional LFS payload enforcement. A `-` key-file field selects canonical
  credentials without a deploy-key file; configured file sources retain their
  explicit grants unless the canonical chain is separately enabled.
- `fg serve` and `fg serve-ssh` support `--continuous --stop-file <path>`, with
  SIGTERM/SIGINT requesting the same drain. The owned listener closes before
  accepted sessions settle; [service lifetime controls](GIT_SERVICE_LIFETIME.md)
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

[`scripts/one_node_bringup.sh`](../scripts/one_node_bringup.sh) exercises the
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
again creates a different destination. The [local import guide](LOCAL_SOURCE_IMPORT_PROFILES.md)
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
then be decoded first. The [Chu–Liu/Edmonds solver](../crates/fgit-pack/src/delta_arborescence.rs)
represents storing an object in full as an edge from a synthetic root.
It contracts cycles, chooses how to enter each one, and expands them to
recover a minimum-cost tree. The writer emits bases before their dependents.
It can promote a delta to a full object to respect the depth and fanout limits.

The solver counts uncompressed object bodies and delta instructions. Pack
headers, offsets, compression and promotions all affect the final byte count.
Use the measured file sizes and export times to decide whether the extra
search helps your history. Explicit `linear` restores the default policy.
An oversized cluster also falls back to a linear search. The planner's
[workspace limit](../crates/fgit-pack/src/delta_arborescence.rs) covers selection
scratch. Buffered object bodies and compression buffers contribute separately
to process memory. A streamed large blob is written in full and starts a
fresh search window for subsequent objects.

The [transport benchmark](../scripts/e2e/suites/transport/delta_arborescence_bench.sh)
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

The [stock HTTP receive campaign](../scripts/e2e/suites/node/stock_http_receive.sh)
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
The [native history commands](SOURCE_HISTORY_COMMANDS.md) answer two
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
[import](SOURCE_IMPORT_GRAPH_INTEGRITY.md) and
[receive](RECEIVE_QUARANTINE_GRAPH_INTEGRITY.md). Text that looks like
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

The [ancestry index](COMMIT_ANCESTRY_INDEX.md) stores a generation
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
[shell selection](NATIVE_WORKFLOW_SHELLS.md) and
[run defaults](NATIVE_WORKFLOW_STEP_CONTEXT.md#workflow-and-job-run-defaults)
for examples, precedence and supported limits.

[Native workflow matrices](NATIVE_WORKFLOW_MATRICES.md) accept literal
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
See [optional workflow steps](NATIVE_WORKFLOW_CONTINUE_ON_ERROR.md) for
conditions, exact recovery, checks and the unsupported job-level policy.

### Native values between workflow jobs

Named steps can write bounded `NAME=VALUE` records to their private `FGIT_OUTPUT`
file. Jobs export selected values through `${{ steps.ID.outputs.NAME }}`, and
direct dependents bind them into environment variables through
`${{ needs.JOB.outputs.NAME }}`. Values remain literal data; a failed or missing
producer cannot supply a dependency. Capture and exported values share the run's
output budget, survive journal recovery, and appear in downloadable PR check
evidence. See [workflow output values](NATIVE_WORKFLOW_OUTPUT_VALUES.md) for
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
See [native workflow conditions](NATIVE_WORKFLOW_CONDITIONS.md) for the
accepted syntax, default success gate, empty-value behavior, and recovery rules.

### Configure native workflow execution budgets

Workflow commands and the HTTP-owned workflow service accept explicit step and
run durations through `--workflow-step-timeout-secs` and
`--workflow-run-timeout-secs`, plus `--workflow-stream-bytes` and
`--workflow-total-output-bytes` for retained output. This lets an operator admit
longer build and test commands within finite native bounds. Direct runs,
candidate workflows, dispatch, and continuous watchers share the profile;
shorter request and YAML deadlines still apply. See
[workflow budgets](NATIVE_WORKFLOW_DEADLINES.md#selecting-operator-limits)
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
publishes a check. See the [selector and download examples](TRUSTED_WORKFLOW_ARTIFACTS.md#inspect-or-export-after-cleanup).

### Find an artifact by the run that produced it

If you have the original Linux watcher configuration and run directory,
you can go straight from a failed run to its output. Use the `id` from
the matching `records` entry in watcher status as `WATCH_ID`. The example
uses a private directory for the download and an independently configured
[repository URL and artifact-read credential](HTTP_WORKFLOW_ARTIFACTS.md).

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
[bound supervisor lane](OPERATOR_WORKFLOW_LOG_CUSTODY.md#select-a-saved-run),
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
[consumer watch configuration](TRUSTED_WORKFLOW_WATCH.md#configure-and-run)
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
new configuration before [running the consumer](TRUSTED_WORKFLOW_WATCH.md#use-an-artifact-from-an-earlier-run).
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
[pull-request search](PULL_REQUEST_SEARCH.md) for commands, permissions and
pagination.

### How issue and pull request lists keep their place

Suppose a reviewer asks for two pull requests after number 40. Current branch
visibility hides 41. Of the remaining pull requests, 42, 44 and 47 carry both
requested labels. The page returns 42 and 44. Seeing 47 tells the reader to
offer a continuation after **44**. Using 47 as the cursor would skip a result.
Counting 41 toward the limit would let a hidden branch change the page size.

The [node](../crates/fgit-node/src/projections/forge_read_model.rs) selects the
repository head first. A continuation carries that head along with the last
returned number. The node checks the local projection's repository, head,
generation, forge position, outbox root and schema generation. A historical
request can use an exact match. Otherwise the node reads the selected history
without rewinding the shared projection. Current visibility still governs the
result. If the history is no longer available, the caller must start a new
listing to see newer state.

The [read model](../crates/fgit-projection/src/forge_read_model.rs) keeps the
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
[outbox settlement path](../crates/fgit-node/src/treefs_workspace/outbox_delivery.rs)
uses that digest in its receipt. A page on its own says nothing about the
integrity of rows outside its scan. The
[persisted-node tests](../crates/fgit-node/tests/forge_50k_history_and_migration.rs)
compare incremental and rebuilt images, exercise continuation boundaries and
check the digest against the exported bytes.

### What survives a projection rebuild

An issue list can be correct even when recovery has damaged another file.
For example, an operator might keep `forge_read_model.fsqlite.operator-copy`
beside the live database. The [node's file lease](../crates/fgit-node/src/projections/file.rs)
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
[migration campaign](../scripts/e2e/suites/projection/forge_50k_history.sh)
checks that both repairs preserve the returned bytes, the pinned pagination
token, the operator's copy and the identity of both namespace locks.

**Why a matching row digest can still mean stale data.** A repository
checkpoint advances the authority head without adding a decision batch.
The [incremental forge projection](../crates/fgit-node/src/projections/mod.rs)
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
[native PR collection guide](NATIVE_PULL_REQUEST_WORKFLOW_COLLECTION.md)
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
3. Use [single-request recovery](WORKFLOW_CHECK_OUTCOME_RECOVERY.md#recover-one-saved-job)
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
[verified bundle representation reuse](NATIVE_GIT_BUNDLE_REUSE.md) for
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
[source tree archives](SOURCE_TREE_ARCHIVES.md) for API fields, limits,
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
same. The [page generator](../web/src/viewer/generate.ts) and the
[viewer](../web/src/viewer/route.ts) keep track of both kinds of change.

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
It fetches bounded groups through the [batch source API](HTTP_SOURCE_API.md),
renders those destinations and moves on to the next group. This avoids
holding every directory README in memory at once. The tree, history,
rendering work and queued writes still consume memory. A repository with
many identical files can save substantial source traffic while still
needing a distinct page for each path.

**Deciding what to reuse.** A file's bytes can stay fixed while its links
change. For example, opening issue `#7` can turn plain text into a link.
If a pull request also uses number 7, the viewer leaves the reference as
text. The [rendering code](../web/src/viewer/pages.ts) includes these link
destinations in the inputs for Markdown pages. A plain-text README has no
inline record links, but its directory's last-change subject can still
mention an issue. The home page refreshes its publication time and counts
on every run.

**Publishing and reading.** The [page store](../web/src/viewer/store.ts)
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
can still save work. See [recovering a preview](../web/README.md#recovering-a-preview)
for the difference between a missing cache entry and a failed write.

A source-bound link carries `fg_source`, derived from the repository scope,
branch, tip and forge snapshot. Regenerating the same source preserves
that link. If the selection has changed, the viewer returns HTTP 409 and
offers an explicit way to open the latest view. The Worker separately
checks current public visibility before reading stored content and again
before returning it. See [generated repository pages](../web/README.md#generated-repository-pages)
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
totals on every page. The [list reuse rules](../web/README.md#reusing-lists-across-publications)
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
later page to stay small. See [how the generator retries a page](../web/README.md#retrying-a-discussion-page)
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
snapshot. See [how the finder orders results](../web/README.md#using-go-to-file)
for shortcuts, byte names and examples.

### Finding your way back in a large directory

Directory listings follow the same snapshot as the file you open. If a
file appears on page three, its parent breadcrumb returns to page three.
The same rule works for a directory nested inside another long listing.
The **Previous** and **Next** links work without JavaScript.

The generator groups directories, submodules and files, preserving Git
name order within each group. It cuts the result into [pages of 250
entries](../web/src/viewer/pages.ts) and records which entries need a link
back to a later page. This limits the number of rows the browser builds
and lets the generator repair one damaged listing independently.

There is a subtle reason a cached file page depends on its surroundings.
Inserting a sibling can move an unchanged file across a page boundary.
The blob ID stays the same, but the correct breadcrumb changes. The
generator includes the page numbers of the relevant ancestors when it
checks whether a stored page is still reusable. See [browsing a large
directory](../web/README.md#browsing-a-large-directory) for how this fits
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
**Raw** or **Download**. See [reading a file in sections](../web/README.md#reading-a-file-in-sections)
for the limits and the work the Worker still does on every read.

### Why a pull request can change without a new commit

Suppose a maintainer edits a pull request's description, a reviewer adds
the label `needs tests`, and a contributor replies. All three changes
can happen while both Git tips stay fixed. The generated page reads
[PR metadata](HTTP_PULL_REQUEST_API.md), [labels](NATIVE_PULL_REQUEST_LABELS.md)
and [comments](PR_CONVERSATION_COMMENTS.md) at one repository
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
leaving the description intact. The [viewer](../web/README.md#reading-a-pull-request-after-a-migration)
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
[discussion reuse rules](../web/README.md#reusing-discussion-details)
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
[page boundaries and reuse rules](../web/README.md#how-discussion-pages-fit-together)
explain why a page can contain fewer replies than its neighbours.

### Why lists come before conversations

Suppose the first issue mentions `#42`. A later page of the issue
list contains issue 42, and the pull request list also contains a pull
request numbered 42. Linking the first match would send readers to an
arbitrary destination. The [generator](../web/src/viewer/generate.ts)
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
[consistency check](../web/README.md#checking-the-issue-inventory) needs no
extra round trip.

### From a changed line to the file

Open a commit or a pull request and select a linked filename above the
patch. The [viewer](../web/README.md#open-a-matching-file-from-a-diff) opens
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

The [native history walker](../crates/fgit-forge/src/history/last_changes.rs)
compares each commit with its first parent. When two directory IDs
match, it can skip everything below that directory. When a file changes,
the enclosing directories change with it. Walking backwards means the
first change found for each path wins.

The [page generator](../web/README.md#checking-which-commit-changed-a-path)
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

The [browse reader](../web/README.md#recovering-the-page-size-after-a-large-reply)
keeps the snapshot and ref tip fixed while changing the amount of work
per request. You still see the same newest-first history. If the forge
moves to another snapshot during the walk, generation stops and the
previous publication stays selected.

### When a commit comparison takes several replies

The history list and the patches on individual commit pages have
different costs. A hundred short commit messages might fit easily in
one reply even if the first change rewrites a large file. The
[generator](../web/src/viewer/generate.ts) groups missing comparisons by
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
[native tag inspection](HTTP_TAG_API.md#inspect-a-tag-and-its-nested-annotation-chain)
against the advertised ref at the selected source head. It hashes the
original bytes of each annotation in the repository's object format and
checks each link before using the next one. These checks establish object
identity. Signatures remain unverified.

Only a ref pointing directly to a commit can start a
[history read](HTTP_SOURCE_API.md). A tag can link to a commit page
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

The [list renderer](../web/src/viewer/pages.ts) sorts the whole verified
inventory before splitting it into pages of up to 100 names. The default
branch comes first. Entries with a commit page follow in descending
committer time, then entries without one. Ties keep Git's byte order,
including names that need a hex label. A new annotation on an old
commit therefore needn't put a release at the top. The count above the
list covers every page.

The [generator](../web/src/viewer/generate.ts) checks the inventory again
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
read/write grants. See [native milestones](NATIVE_MILESTONES.md) for commands,
membership preconditions, retry behavior and the current migration boundary.

The generated viewer lets a team share a release plan before anyone has
filed the first issue. Open **Milestones** from the repository home page
or **Issues**. The [milestone index](../web/README.md#browse-every-milestone)
shows due dates and progress. **Closed** on the index finds finished
milestones. Open one and choose **Open** to see which issues still need
attention. Closing the milestone leaves those issues in place.

Issue history alone misses plans that have never had an assignment. The
[generator](../web/src/viewer/generate.ts) also reads the native milestone list
at the same repository snapshot. It checks each previously referenced plan
against its history and counts current members from the issues themselves.
If a release moves an issue from one plan to another, both totals and the
issue timeline therefore change together in the next published view.

Native issue archives can also retain milestones and complete membership history
with `archive_native_issues.mjs export --include-milestones`. The
[migration command](NATIVE_ISSUE_IMPORT.md#preserve-milestones-with-an-explicit-number-map)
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
[native issue label additions](NATIVE_ISSUE_LABELS.md) for usage, limits,
retry behavior, and the reader upgrade boundary.

### Native issue discussion controls

`fg issue` exposes canonical open, edit, comment, assignment, close/reopen and
lock/unlock operations with snapshot-bound reads and original-key recovery.
Locking works on open or closed issues and blocks both strict and append
comments. Other edits and state changes preserve the lock. Lock/unlock require
an exact positive issue version; stale or repeated state transitions refuse.
Snapshots expose boolean `locked`, including `false` for older histories.

The [native CLI](NATIVE_ISSUE_COMMANDS.md),
[authenticated HTTP API](HTTP_ISSUE_API.md),
[MCP tools](MCP_METADATA_WRITES.md), and
[browser](BROWSER_ISSUE_WORKFLOW.md) use the same canonical events. HTTP
and MCP retain their existing independent issue-write grants. Retrying an
identical command recovers its original terminal outcome even if the issue is
subsequently locked or unlocked.

### Native standalone discussions

Discussion replies now also have an explicit `append-comment` operation across
the CLI, HTTP, MCP and browser. Independent replies can replan after competing
publication with the same sealed content and retry identity. Current discussion
locks and permissions are rechecked; strict `comment`, edits and moderation keep
their exact predecessor requirements. See the
[discussion guide](NATIVE_DISCUSSIONS.md) for both profiles and recovery.

`fg discussion` opens and edits repository discussions, records immutable
authored comments, and closes/reopens or locks/unlocks a conversation. Exact
predecessor versions prevent overwriting another writer, and original-key
retries recover the historical terminal outcome after restart. Bounded list
and history reads retain one authenticated repository snapshot.

The CLI, authenticated HTTP endpoints, MCP tools, and
`/{repository}/ui/discussions/` browser use the same native authority path.
Discussion read/write grants are independent of issue and PR grants. The
browser supports safe Markdown, prepared changes and saved recovery receipts.
See [native discussions](NATIVE_DISCUSSIONS.md) for commands, scopes,
recovery, pagination and the initial lifecycle profile's limits.

### Collaboration event integrations

The authenticated HTTP event endpoint and `frankengit_events` MCP tool accept
an explicit `collaboration-v2` profile. It adds milestones, standalone
discussions, PR conversations and review votes to the existing issue/PR event
feed under their independent read grants. Returned frames retain the exact
canonical bytes, and resumable cursors survive restart. PR conversations and
reviews use the same selected authority and hidden-ref rules as their native
readers. Existing clients retain the default `issues-pulls-v1` response. See
[scoped collaboration events](SCOPED_FORGE_EVENT_FEED.md) for profile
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
[native notifications](NATIVE_NOTIFICATIONS.md) for commands, recovery,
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
[sponsored task branches](SPONSORED_AGENT_CREDENTIALS.md#create-an-independently-scoped-task-branch)
for issuance and the supported workflow.

`fg agent-credential generate-token|issue|revoke|show` manages immutable,
repository-incarnation-bound credentials with an explicit agent and human or
service sponsor. Native HTTP requests authenticate the current canonical grant
and run under finite operation scopes, byte envelopes and expiry. An independent
`source-read` grant enables current source browsing, search, reference/tag reads
and authority-bound context with the actual agent and sponsor retained. The
separate `source-history-read` grant enables bounded log, blame, historical
tree/blob reads and comparisons of visible references through HTTP and MCP.
Recent [file and directory history](SOURCE_FIRST_PARENT_PATH_HISTORY.md)
can follow a bounded first-parent prefix, so a small page no longer requires
the complete ancestor DAG to fit in memory. CLI, HTTP, MCP and the history browser share exact path
comparisons and a cursor pinned to the reference, authority head, tip and path.
That history grant also supports [related-source discovery](RELATED_SOURCE_CONTEXT.md):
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
[MCP candidate tool](MCP_SOURCE_CANDIDATES.md) exposes regular-file,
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
before node shutdown; [MCP maintenance options](MCP_READ_ONLY_SERVER.md#keep-source-indexes-current-during-an-mcp-session)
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
[verified lexical read caching](VERIFIED_LEXICAL_READ_CACHE.md) for its
32 MiB default allowance, configuration and physical-availability limits.
Revocation is rechecked at the publication CAS basis, and outcome receipts retain
the original agent/sponsor evidence across rotation and restart. See
[sponsored agent credentials](SPONSORED_AGENT_CREDENTIALS.md) for private token
files, trusted-local administration, scope limits and validation status.

Native merge preparation accepts the explicit `recursive-path-merge-v1` profile
for criss-cross histories with several best ancestors. It constructs a clean
recursive comparison tree while preserving a real ancestry witness for
publication, and supports merge, squash, queue preparation, HTTP/MCP, workflow
watch, and browser review. Conflicting ancestor merges refuse without a
candidate. See [native recursive merge preparation](NATIVE_RECURSIVE_MERGE.md)
for selection, evidence, bounds, and compatibility limits.

The explicit `compact-path-merge-v1` profile uses compact Myers traces for
exact-path content merges. It can construct sparse changes in larger files
within the existing trace and work budgets, with the legacy profiles unchanged.
Merge and squash preparation, queues, HTTP/MCP, workflow watch and browser
review expose the profile. See [compact merge preparation](NATIVE_COMPACT_MERGE.md)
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
after credential rotation. See [administrator review dismissal](ADMINISTRATOR_REVIEW_DISMISSAL.md)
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

The [MCP queue-candidate lifecycle](MCP_QUEUE_CANDIDATES.md) exposes exact
queue-head preparation through `prepare_queue_merge`, native inspection and
separate candidate review, then `frankengit_queue_land_candidate` under its
independent landing grant. Preparation returns the exact guarded landing
arguments; terminal retries retain the original key and can omit the upload.

Administrators can require canonical queue landing for an exact branch with
`fg protection set ... --require-merge-queue refs/heads/main`. Ordinary ref
publication and PR merges then refuse; queue landing still requires the selected
reviews, workflow checks and authentication policy. The local CLI, authenticated
HTTP, MCP and browser policy controls expose the same queue requirement.

Authenticated [HTTP queue operations](NATIVE_HTTP_QUEUES.md) independently
grant queue reads, management and landing. Fast-forward, uploaded two-parent
merge and explicit squash landing use `queues-land`, the separate deployment
switch and the credential's target reference ceiling. Single-head HTTP
preparation accepts `method=squash` and returns the exact `/land-squash` path and
guarded command. The `/ui/queues/` browser can prepare, inspect, independently
review and land either candidate method, retaining the original method, bundle
and key for retry after a lost response. Queue membership and preparation
alone never grant publication approval. The [queue candidate CI
watcher](NATIVE_MERGE_QUEUE_WORKFLOW_WATCH.md) selects the current head,
prepares and executes its actual two-parent candidate on a fixed CI branch, and
optionally publishes canonical checks. With an explicit landing principal, it
can automatically land that tested candidate after verifying complete successful
execution, original check decisions and current native protection. Missing
reviews/checks wait without consuming the landing key; durable original attempts
recover across lost responses and queue movement. Its queue-wide custody survives
head changes and restart. [Verified completed-watch recovery](NATIVE_WORKFLOW_WATCH_RECOVERY.md)
can restore a missing final settlement from original closed execution records
without replaying scripts. Speculative multi-PR trains, synthetic queue refs and
the plan's hosted policy classes remain work under FG-083a.
See [Native merge queues](NATIVE_MERGE_QUEUE.md) for exact commands,
[branch protection](MANDATORY_REVIEW_PROTECTION.md) for queue-required
policies, and the HTTP guide for upload limits and recovery.

#### Why a queued change can need another check

Consider two pull requests that both start at the same commit. PR 9 runs
first and its merge candidate passes CI. A maintainer then puts PR 7 first.
Once PR 7 lands, the source tip of PR 9 still has the same object ID. Its
prospective merge now has a different first parent and can contain different
files. Reusing the old result would skip testing the two changes together.

The [merge queue race campaign](../scripts/e2e/merge_queue_races.sh) makes this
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

On Linux with a prebuilt `fg` and the [pinned Git oracle](../scripts/e2e/oracle/),
run `FG_BIN=/absolute/path/to/fg scripts/e2e/merge_queue_races.sh`.
In the printed artifact directory, compare `workflow_checks` with
`landed_transactions` in `merge_queue_races_report.json`. Each check used
for a landing must precede it in repository decision order. Compare sequence
numbers within one hash format at a time. This campaign exercises a single
node and trusted fixture scripts. The [Rust schedule tests](../crates/fgit-admission/tests/merge_queue_races.rs)
separately exercise competing enqueues and flat combining.

### Release-tag workflows

Native trusted-local workflows can follow an explicit `refs/tags/*` release tag,
including lightweight, annotated, and nested tags in SHA-1 and SHA-256
repositories. Bounded `push.tags` / `tags-ignore` filters select releases; the
runner executes the verified peeled commit while retaining the raw tag identity
through dispatch, attempt custody, and restart recovery. Finite polling,
continuous watching, and the HTTP workflow controller share this selection.
Tag watches do not publish branch checks or select PR/queue candidates. See
[native tag workflows](NATIVE_TAG_WORKFLOW_WATCH.md) for commands and bounds.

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
remain. See the [native implementation](../crates/fgit-node/src/outcome_checkpoint.rs)
and [capsule contract](NORMATIVE_PROTOCOL_CONTRACTS.md#23-repository-capsules-backup-and-restore).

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
[protection guide](MANDATORY_REVIEW_PROTECTION.md) describes complete
replacement, exact version/epoch requirements, inspection and examples.

### Exact pull-request candidate CI

The native watcher can opt into preparing and executing the actual merge or
squash tree for an open PR. The operator chooses a separate fixed CI branch,
publication principal and deterministic commit metadata. Candidate publication
uses ordinary exact-old admission; optional check publication binds results to
that exact admitted commit for the existing protected-merge gate. Conflicts and
stale PR metadata execute nothing, and retained custody prevents automatic
script replay after restart. See the
[exact candidate CI guide](NATIVE_PULL_REQUEST_MERGE_WORKFLOW_WATCH.md) for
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
[December 11 assessment and bridge plan](REALITY_CHECK_AND_BRIDGE_PLAN.md)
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

[Native PR rebase-and-merge](NATIVE_PULL_REQUEST_REBASE.md) adds a separate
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
The [rebase guide](NATIVE_PULL_REQUEST_REBASE.md) describes the endpoints,
required scopes and bounded browser profile.

[Required checks for rebase candidates](TRUSTED_REBASE_WORKFLOW.md) now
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

The [native garbage collector](NATIVE_GARBAGE_COLLECTION.md) now preserves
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
  [delivery contract](MERGE_FORGE_EVENT_DELIVERY_CONTRACT.md#explicitly-owned-weak-dispatch-profile).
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

