# Bounded automatic source-index maintenance

`fg-index-maintain` and the opt-in HTTP maintenance service reconcile explicitly
configured references against canonical current source. They share one bounded
native controller, operator-owned durable progress, anti-rollback checkpoints
and cooperative stop/drain. Polling does not consume outbox events: several
source writes may coalesce into one refresh, and intermediate revisions need
not be indexed. Repository refs/events/decisions and outbox acknowledgements
are untouched. Search requests remain read-only. FG-032 remains open.

## Run an explicit scope

The worker opens an EXISTING node. Its progress directory must already exist,
be a real private directory (0700), and be protected from other writers. The
progress-storage profile is Unix-only and uses SHA-256 generation identities
at canonical codec v1; unsupported profiles refuse instead of falling back.

```bash
cargo build --locked -p fgit-node --bin fg-index-maintain
mkdir -m 700 "$PROGRESS_DIR"
fg-index-maintain "$NODE_ROOT" "$TENANT_HEX" "$REPOSITORY_HEX" sha1 \
  "$PROGRESS_DIR" init 60 10 refs/heads/main refs/heads/release
```

For an existing store with large blobs, append `--pack-max-blob-mib N`
after the last reference on both `init` and `resume`. Both foreground
profiles accept the [same storage allowance](SCOPED_INDEX_COMMAND.md#when-one-selected-blob-exceeds-the-local-storage-allowance).
The in-process HTTP worker already uses the server's node configuration.
Lexical `Budget("index files")` and symbol `Budget("files")` indicate an
aggregate file limit. Increasing the blob allowance cannot resolve either.
An operator can still [search selected paths](SCOPED_INDEX_COMMAND.md#when-the-snapshot-exceeds-whole-tree-limits)
through a separate scoped lexical index.

This runs at most 60 passes with a 10-second delay AFTER each completed pass,
in raw reference order. Use `sha256` for that repository format. A single pass
uses `1 0`. Limits remain 32 unique refs, 3600 passes, 3600 seconds per delay and
24 hours of configured inter-pass waits. These are schedule/work bounds, not a
total-runtime guarantee. Every attempt uses one original finite node-owned
BackgroundController context; a draining attempt never renews its context.

Use `resume` with the same directory and EXACT ref set after a clean stop.
Namespace binding includes tenant, repository, incarnation and object format.
Missing, malformed, foreign, reordered or truncated progress refuses; `init`
refuses an existing checkpoint. No repository is created or reset.

### Maintain a Unicode index

Without a token selector the worker creates an ASCII index on an uninitialized
ref and preserves the authenticated profile of every existing index. To require
Unicode on every selected ref, put the selector before the node root.

```bash
env fg index maintain --token-profile unicode-word-postings-v1 \
  "$NODE_ROOT" "$TENANT_HEX" "$REPOSITORY_HEX" sha1 \
  "$PROGRESS_DIR" init 1 0 refs/heads/main
env fg index maintain --token-profile unicode-word-postings-v1 \
  "$NODE_ROOT" "$TENANT_HEX" "$REPOSITORY_HEX" sha1 \
  "$PROGRESS_DIR" resume 1 0 refs/heads/main
```

For `fg serve-http` and `fg mcp`, add
`--index-token-profile unicode-word-postings-v1` to the existing
`--index-profile lexical` or `--index-profile both` options. The other
supported value is `ascii-word-postings-v1`. Only the lexical controller
gets this requirement. Symbol-only workers refuse a token selector. A read
still needs its own authorization and matching [query profile](UNICODE_SOURCE_SEARCH.md).

An explicit selector also applies when the index is already current. If the
active generation uses another profile, the attempt refuses before staging.
For a migration, stop the owner, resolve any pending publication and
[rebuild against the exact predecessor](UNICODE_SOURCE_SEARCH.md#build-or-rebuild-explicitly).
An existing unpinned worker can resume unchanged and inherit the new profile.

Repeat the original selector (or its absence) on every resume. Pinned workers
append a space and `ascii1` or `unicode1` to the lexical progress binding.
Unpinned and symbol checkpoint bytes keep their original format. A different
binding refuses without changing the checkpoint. Never discard progress to
switch profiles. These options leave whole-tree limits, scoped heads and the
generation authority unchanged.

Create `$PROGRESS_DIR/stop` for cooperative stop. Neither its contents nor any
symlink target is read. The controller checks between attempts, during runtime
waits, and while a native future is pending. It cancels the original context,
continues polling the same future, and explicitly shuts down the node. It never
drops an active operation. Confirmed publication wins over a later stop. The
250 ms timer is not a latency SLO: bounded synchronous work is not preemptible.
SIGKILL/default OS termination is not this drain protocol.

## Maintain indexes while serving HTTP

The HTTP server can own lexical and Rust-symbol controllers throughout its
serving lifetime. Enable one profile or both, with a fixed set of refs. Each
controller opens a separate node-owned database/request lane against the same
existing repository, using the listener's exact repository incarnation and
inherited runtime policy. The examples use `env fg` to run the executable
on PATH even in shells where `fg` controls background jobs.

```bash
mkdir -m 700 "$PROGRESS_DIR"
env fg serve-http "$NODE_ROOT" "$TENANT_HEX" "$REPOSITORY_HEX" 127.0.0.1:8080 \
  --trusted-local --credentials-file "$CREDENTIALS_FILE" \
  --allow-source --allow-receive --continuous --stop-file "$HTTP_STOP_FILE" \
  --index-state-dir "$PROGRESS_DIR" --index-state init \
  --index-profile lexical --index-format sha1 \
  --index-ref refs/heads/main --index-ref refs/heads/release \
  --index-interval-secs 5 --index-attempt-timeout-secs 300
```

Use `--index-profile symbols` for Rust declarations, and `sha256` for that
repository's object format. The source grant and scoped credential table remain
required. This configuration does not grant remote index writes. Use
`--index-state resume` after a clean stop, with the same directory, profile,
format and exact ref set. Do not reuse one progress directory for another
profile or run a second live maintenance owner against it.

### Keep combined lexical and symbol queries current

Select `--index-profile both` to maintain both channels in the same HTTP
service. Supply a separate existing private directory for each profile:

```bash
mkdir -m 700 "$LEXICAL_PROGRESS_DIR" "$SYMBOL_PROGRESS_DIR"
env fg serve-http "$NODE_ROOT" "$TENANT_HEX" "$REPOSITORY_HEX" 127.0.0.1:8080 \
  --trusted-local --credentials-file "$CREDENTIALS_FILE" \
  --allow-source --allow-receive --continuous --stop-file "$HTTP_STOP_FILE" \
  --index-profile both --index-format sha1 --index-state init \
  --index-state-dir "$LEXICAL_PROGRESS_DIR" \
  --index-symbol-state-dir "$SYMBOL_PROGRESS_DIR" \
  --index-ref refs/heads/main --index-interval-secs 5
```

To accept a push with a 45 MiB blob, add `--receive-max-blob-mib 64` to the
HTTP command on both initial startup and restart. The workers inherit that
node's stored-object allowance. The per-file indexing limit still applies.
In a combined search, check each channel's `coverage_complete` and
`omissions` even when both indexes name the requested commit. A large Rust
file can be omitted from both channels while another file with too many
declarations remains searchable by content.
The [native search campaign](../scripts/e2e/suites/search/initial_retrieval_cli.sh)
checks these cases after two pushes and a restart in both object formats.

`--index-state-dir` owns lexical progress in this mode, and
`--index-symbol-state-dir` owns symbol progress. The extra symbol directory is
required for `both` and rejected for a single profile. Neither directory is
created, cleared or repurposed by the server. The two controllers share the
explicit ref set, object format, init/resume choice, interval and attempt timeout;
their generation floors, pending candidates and ownership locks remain separate.
Resume uses the same two directories and the same scope.

To add symbols to an existing lexical deployment, stop the server, retain its
lexical progress and create the new private symbol directory. Initialize only
that missing profile with the finite worker, using the same object format and
complete ref set (this example has one SHA-1 ref):

```bash
fg-index-maintain --symbols "$NODE_ROOT" "$TENANT_HEX" "$REPOSITORY_HEX" sha1 \
  "$SYMBOL_PROGRESS_DIR" init 1 0 refs/heads/main
```

Then start HTTP with `--index-profile both --index-state resume`. If group
startup created one checkpoint before another profile refused, keep the existing
checkpoint, correct the refusal and initialize only the profile whose checkpoint
is missing. Omit `--symbols` when that missing profile is lexical. Existing
checkpoints, generation floors and pending candidates remain intact; `init`
continues to refuse an existing checkpoint.

Both controllers must authenticate and acquire their progress ownership before
the HTTP readiness callback runs. A launch barrier holds every controller until
that callback succeeds. Invalid second-profile progress or a readiness-output
failure therefore cannot start an index build in the first profile. Startup
failure and stop signal all owned controllers before joining them, and cleanup
errors remain visible alongside the original failure. A runtime failure stays
with its own profile; see [trouble while serving](#trouble-while-serving).

The generations still publish independently. During catch-up, a required-symbol
Initial query can refuse until both indexes match its selected source. The
service does not combine mismatched generations or turn readiness into a
freshness promise. Once both have caught up, combined search and agent-context
reads use the existing exact-source query contracts. A later source change
requires another pass.

The first pass starts after successful service readiness. The configured delay
follows a completed pass; `--index-interval-secs` accepts whole seconds from
1 through 3600 and defaults to 5. Each pass visits at most 32 references in
raw-byte order, one finite native attempt at a time. This is not a freshness
SLA: source movement, ordinary native refusals, index size/resource limits and
unresolved publication candidates may delay or prevent an index becoming
current. Queries never initiate builds themselves.

Each native attempt has a 300-second timeout ceiling by default. Use
`--index-attempt-timeout-secs` with a whole number from 1 through 3600 to select
another ceiling. The effective timeout is the smaller of that ceiling and the
inherited background-controller timeout, further met with the node root.
Existing poll, cost, priority, root and other-class limits remain unchanged.
Native checkpoints and drain observe the same original request context. A later
retry receives a new context only after the previous owner has returned.

One runtime-owned blocking child opens and runs each configured profile, with
at most two maintenance children. HTTP readiness is announced only after
repository authentication, profile/ref binding, exclusive progress ownership
and checkpoint loading succeed for every child, or after storage trouble has
prevented that for a child. A missing or foreign resume checkpoint, a progress
directory that others can read, a live second owner, a legacy unresolved attempt
or an existing stop marker prevents readiness: waiting repairs none of them, and
they cannot silently disable a requested worker. Ordinary bounded reconcile
refusals are observations that permit a later independent pass.
The runtime must have capacity for every long-lived controller plus at least
one HTTP request lane; insufficient capacity refuses before starting workers.
The existing blocking-pool ceiling is never increased implicitly.

HTTP stop requests signal the controller, cancel its original active context
and continue polling the same future until its owner returns. The server joins
the controller before returning. Node shutdown precedes progress release, just
as in the finite command. Clean stop may retain an unresolved original candidate
for a later guarded recovery; it does not imply rollback. Service observations
use stderr so they do not corrupt the HTTP command's stdout receipt.

### Trouble while serving

An index is derived state. Clones, fetches, pushes and reads without an index do
not need it, so trouble with its maintenance never ends the service:

- When a run fails, for example because its progress file cannot be written on a
  full disk, the node of that run shuts down and the progress keeps its last
  saved state. The next run starts one interval later. The pause doubles with
  every further failure, up to 60 seconds or the interval, whichever is longer.
- The other profile and all requests go on. A query of the index that stays
  behind is refused as stale, as always. Its `detail` then says that maintenance
  is interrupted.
- The first complete pass ends the interruption. No restart is needed.
- The operator sees one line on stderr for each new cause and one for the
  recovery. [Two metrics](METRICS.md#metric-families) show the state of each index.
- If a native node does not confirm its shutdown, its progress stays locked until
  the process ends. That profile is not maintained again before a restart; the
  service goes on.

A stop file in a progress directory ends the maintenance of that profile only.
A restart of the service then refuses until the operator has removed the file.

Embedded callers can use `fgit_node::index_maintenance::MaintenanceConfig::try_new`,
optionally select a tighter ceiling with `with_attempt_timeout`, and run
`run_service_with_ready` on their own runtime-owned blocking lane. It returns the
first failure. `supervise_service` adds the restarts described above and reports
through a `MaintenanceStatus`.
`MaintenanceControl::request_stop` is irreversible and cooperative; the owner
must still join the service result. The callback acknowledges startup before
any index attempt. It must not wait for this same lane to perform work.
`run_service` offers the same lifecycle without a startup callback.
`MaintenanceReceipt` counts started passes, attempts, current observations,
recoveries and refusals, plus references still pending at clean stop. These
observations are not a durable history or a promise of current source at return.
For HTTP, `MaintenanceGroup::try_new` accepts one or two configurations with
distinct profiles, separate progress directories and one object format. Existing
single-profile HTTP entrypoints accept a `MaintenanceConfig` or a group. The
`serve_repository_http_with_workflow_and_index_services_bounded` and
`serve_repository_http_with_workflow_and_index_services_until_stopped` methods
also compose a group with the native workflow controller; the original
single-profile workflow methods retain their signatures.

## Maintain indexes while serving MCP

`fg mcp` and `fg-mcp` accept the same explicit profile, format, ref, progress,
interval and attempt-timeout options. The
[MCP launch guide](MCP_READ_ONLY_SERVER.md#keep-source-indexes-current-during-an-mcp-session)
shows a complete sponsored-agent example. The operator must enable source or
agent-context reads and pin the repository incarnation. These controllers are
independent of remote tool permissions; read calls never create or renew them.

The shared `fgit_node::SourceIndexService` owns the existing durable controllers
for HTTP and MCP. `start` authenticates all configured progress owners and keeps
their launch gates closed; `activate` releases them after service readiness;
`status` shows whether each profile is maintained; `finished` observes a terminal
child; `finish` stops and joins the complete group and returns its maintenance
receipts before parent-node shutdown.
The parent runtime reserves room for the children and at least one request lane.
This owner adds no index publication, checkpoint, recovery or scheduling protocol.

MCP activation follows successful initialization-response output and flush.
Initial EOF or output failure cannot start indexing. Subsequent EOF, framing or
output failure, and message exhaustion drain original active attempts before
node shutdown. A controller that fails or ends stops neither its sibling nor the
session. Native cancellation still polls each original future through its
terminal result, preserving pending candidates and checkpoint floors.

## Candidate recording BEFORE publication

Lexical maintenance calls `reconcile_source_index_with_metadata_local_in`, which carries
one write-ahead barrier through both native build and refresh. After complete
verified preparation, and BEFORE any successor index put or root write, the
barrier durably records the ORIGINAL candidate. A failed barrier prevents those
native effects and ends this run, preserving the last saved checkpoint.
The existing explicit build/refresh/query APIs and HTTP permissions are unchanged.

The progress codec is `frankengit-index-worker-v2`. It retains the same namespace,
ordered references, exact generation floor and original position, and separates:

* **Preparing (`p`)**: the guarded attempt has not passed its durable candidate
  barrier. After exclusive process ownership is independently recovered, resume
  may abandon this phase without lowering the floor, report
  `preparation_recovered`, and begin a fresh bounded attempt.
* **Pending candidate**: the candidate was synchronized before the first possible
  index effect. A lost activation reply therefore cannot lose its recovery ID.
  Direct success must name that exact candidate; verified recovery may instead
  acknowledge a newer head substantiating its superseded membership.
* **Legacy running (`1`)**: an older unguarded attempt may already have published
  without recording a candidate. It remains blocked for operator inspection,
  never reclassified as safe preparation. Idle remains marker `0` without a
  pending candidate. Contradictory states are refused.

Strict v1 checkpoints are accepted without changing their floor, pending ID or
legacy-running meaning. The next successful save emits v2. Old readers refuse
that new version; downgrading cannot silently reinterpret guarded preparation.
No repository or lexical-index wire schema changes are involved.

Before native work, the worker saves Preparing. Within the native barrier it
replaces that marker with Pending and synchronizes the replacement file and its
directory before returning success. Only then can native staging/publication
begin. After confirmed publication or a no-op, it saves the verified checkpoint
before emitting the JSON acknowledgement. A failed save ends the run and is not a
normal refusal permitting further work. The next run starts from the last saved
checkpoint. Output/shutdown failures never imply rollback.

A returned definitive failed-precondition/CAS result can clear this invocation's
matching candidate, preserving its floor. Other publication failures keep the
already durable pending ID; they no longer depend on saving an ID after an
error returns. Unexpected failures after candidate recording also retain it.

Later passes look the pending candidate up, read-only, in the history of the
index. Active or superseded membership permits checkpoint advancement and clearing
Pending. What a negative answer (uninitialized, or not in the selected history)
means depends on who recorded the candidate:

- **An earlier owner** recorded it, and this owner found it when it opened the
  progress. It was not published. The worker clears it, reports
  `unpublished_candidate_cleared`, and builds the index in the next pass. The
  floor stays, so an index never goes back behind an acknowledged generation.
- **This owner** recorded it. Its own write may still be on its way, so the answer
  proves nothing: Pending remains and that ref receives no new build. Inside a
  service the run then ends, and the next run opens the progress again as a new
  owner. The finite command ends with a failing status; the next `resume` settles
  the candidate.

The first rule is safe because ownership changes hands only through the exclusive
lock on `owner.lock`. The previous owner gives it up when its process ends, or
after its native node has confirmed its shutdown. None of its work can publish
after that, so a lookup made after opening sees the final result. If the database
later restores a commit of a killed process, nothing is lost: every publication
replaces an exact predecessor. The next build follows that generation or loses the
race against it and is tried again.

The lookup reads at most 4,096 generations and ends at the floor. Without a floor,
a history longer than that gives `recovery_unavailable`, and the candidate stays.
Recovery and fresh native publication are separate attempts.

## Ownership, freshness and remaining deployment limits

`owner.lock` is a permanent anchor with an exclusive nonblocking OS file lock;
`run.lock` is an inode-bound marker for that owner. Neither is an index lease or
repository authority. A matching crash marker can be resumed only after the
kernel grants exclusive ownership of the original anchor. Legacy, foreign or
corrupt markers still require inspection. The anchor is never unlinked, stolen
or expired. After a controller error and a confirmed native shutdown the lock is
closed and the run marker stays, as after a process death; without that shutdown
the locked descriptor stays until process termination. Normal release removes
only the run marker after native shutdown.

A save writes `checkpoint.next` and renames it over `checkpoint`. It reports
success only after the rename, so a `checkpoint.next` that is still there belongs
to a save that failed or was cut off, and nothing was published on the strength
of it. The next owner discards it, with a line on stderr, once it holds the lock
and has authenticated `checkpoint`. It touches nothing if `checkpoint` is foreign
or corrupt, or if the leftover is not a small private regular file. Preparing
semantics do not authorize deleting a live owner's marker or resetting a floor.
The directory is trusted operator state, not a hostile same-user filesystem
sandbox. Live HTTP maintenance uses the same durable backend and recovery path
as the standalone worker; neither receives a second publication authority.

Current canonical visibility precedes index disclosure. A verified current index
is a no-op, without source-blob or posting scans or an index-root advance; it is
not a full segment-integrity scrub. An uninitialized index builds; a stale one
refreshes with exact path/blob posting reuse. Source movement or a conflicting
checkpoint refuses rather than selecting a new basis inside that attempt. A
changed Git source remains stale for indexed HTTP queries until maintenance
catches up. Default revalidated search may continue across forge-only authority
changes after it proves the indexed commit is still current; explicit exact
queries retain their stricter source-head pin. `observed_current` describes the
selected observation, not guaranteed freshness when the observation is emitted.

For a Unicode index, `observed_current` names the actual `token_profile`
and returns schema 3 with complete coverage or schema 4 with omissions.
This also applies to inherited profiles and no-op observations after restart.
ASCII and symbol observations keep their original fields for complete coverage
and use schema 2 for omissions. Partial observations include
`coverage_complete: false`, `omitted_files` and `omitted_source_bytes`.
Read the corresponding generation for individual omission reasons.

Output is bounded JSON per result, with raw reference hex and available source/
index identities. `preparation_recovered` and `unpublished_candidate_cleared` are
not themselves index-freshness claims. The finite command yields nonzero exit
status on refusal, unresolved candidate, a cleared candidate that no later pass
rebuilt, controller or shutdown failure. The continuous service instead retains ordinary
refusals for the next bounded pass and starts a failed run again.
Holding a checkpoint does not pin source/index payloads against GC.

## Verification

`scripts/e2e/suites/operator/index_kill_recovery.sh` pushes to eight real servers,
kills each one with SIGKILL while it publishes both indexes, and starts it again,
at least 200 times in all. Every index must answer for the new commit after every
kill. The suite also requires that both cases occurred: a published candidate that
was recovered and an unpublished one that was cleared.

The standalone command executes the actual std-only production progress module:
12 retained tests plus 8 new tests for v1 migration, guarded phases, exact
candidate acknowledgement, all prefix truncations, synchronized arm/reopen,
failed checkpoint writes and independent ref progress. Six native barrier tests
and four new operator-restart tests cover native lost replies, restartable
preparation, legacy refusal and candidates that were never published. The latter
reuse real node/TreeFS/Fsqlite and progress-file implementations; lost replies
are explicit simulations, not a power-loss or hostile-filesystem campaign.

The in-process service has scope, budget and lifecycle cases for exact
profile/format readiness, bad or foreign resume refusal, effect-free startup
failure, and cancellation that keeps polling the original owner. Group cases
cover conflicting owners, blocking-pool capacity and startup stop with pending
recovery preserved. Timeout coverage checks inherited shorter, longer and absent
time limits without replacing other budget dimensions or classes. The HTTP
integration lane exercises both profiles simultaneously through required-symbol
Initial queries in both Git formats, native source changes, resume without
generation churn, a live second owner and global readiness-output failure before
either index can publish. CLI cases cover explicit dual-profile scope and reject
missing, duplicate, conflicting or ignored progress options.

The original standalone-worker implementation recorded no local native build
or execution. Native compilation, runtime drain, durable-backend, Clippy and
full-workspace/release claims require their own revision-bound results. The
repository-owned standalone progress lane can run independently on the pinned
nightly; its result is not a native-node/full-system pass.

```bash
./scripts/verify_index_maintenance.sh
cargo test --locked -p fgit-node --test source_index_checkpoint --test source_index_worker_checkpoint
cargo test --locked -p fgit-node --bin fg-index-maintain
cargo test --locked -p fgit-node --lib index_maintenance::service
cargo test --locked -p fgit-node --test source_index_service_http
cargo test --locked -p fgit-cli --bin fg smart_http_server::tests
cargo test --locked -p fgit-node --test source_index_reconcile --test source_index_worker
cargo check --locked -p fgit-node --all-targets
```
