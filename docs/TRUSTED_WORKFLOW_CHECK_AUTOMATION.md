# Publish watched workflow observations

`scripts/fg_workflow_checks.mjs` connects the trusted branch watcher to the
existing Rust `fg workflow recover` and `fg workflow publish` commands. A
completed local job can now reach the repository's canonical workflow-check
stream without an operator manually copying its journal, batch and fact selectors.
The existing PR checks API/browser can display those observations for the matching
recorded source ref and commit. Its existing source-freshness rules still apply.

This is an external **trusted-local Linux operator**, not another Git engine,
workflow executor, check authority, or hostile-code sandbox. The Rust node still
verifies original custody and evidence, selects repository authority, decides
admission and publishes the observation and outbox obligation. This tool never
runs a workflow, changes a ref, acknowledges the proposal journal or grants merge
permission. It requires Node.js 22 or later and the matching native `fg`
executable with exact ref lookup.

## Run the execution-to-publication loop

Configure the branch watcher as described in [TRUSTED_WORKFLOW_WATCH.md](TRUSTED_WORKFLOW_WATCH.md).
Keep that configuration unchanged: it selects the native binary, store,
repository incarnation, object format, ref bytes, inputs, execution directories
and trusted-host profile. Every selected revision must be trusted with the host
user's privileges. Use a dedicated operator account.

Create a separate, initially empty, owner-private 0700 publication directory.
It must not overlap the watcher state, native store, run parent or executable.
Choose the original local publisher's 32-character lowercase hexadecimal principal
ID explicitly. This is the native trusted-local actor selection, not a remote
bearer token or an account-enrolment mechanism.

Run the watcher and publisher as separate foreground services under the same
trusted operator, with separate owner locks:

```sh
node scripts/fg_workflow_watch.mjs serve \
  --config /srv/watch.json --trusted-local \
  --poll-millis 1000 --max-polls 86400
```

```sh
node scripts/fg_workflow_checks.mjs serve \
  --watch-config /srv/watch.json \
  --state /srv/workflow-publication \
  --principal-id 55555555555555555555555555555555 \
  --trusted-local --poll-millis 1000 --max-polls 86400 \
  --max-publications 128
```

Replace the example paths and principal with the actual deployment. Invoking
`serve` explicitly authorizes publication of matching completed observations as
that local principal. It does not authorize arbitrary new workflow execution.
The publisher can also be invoked once after execution:

```sh
node scripts/fg_workflow_checks.mjs once \
  --watch-config /srv/watch.json --state /srv/workflow-publication \
  --principal-id 55555555555555555555555555555555 --trusted-local
```

Ordinary publisher passes read completed watcher records only. Queued or uncertain execution
is not treated as complete. A safely stopped dispatch can contribute observations
for its settled, executed children; selected but unstarted workflows produce no
synthetic checks. A dispatch with no matching definitions produces no check.

For a completed native dispatch whose watcher lost its reply, add
`--reconcile-completed` to `once` using the original watcher and publisher
configuration. This runs the existing bounded watcher reconciliation before
preparing new publication plans. With a retained watcher owner, the original
native finalization record must match the saved report. The watcher lock stays
in place, and the publisher uses the original run identity, evidence and
publication keys. An execution still unresolved after reconciliation gives
exit 3. A lost publication reply still requires explicit `resume` or outcome
recovery with the original key.

## Exact preparation and publication

Before its first publication for a watched run, the operator verifies the saved
watcher intent and completion against the original native dispatch report. It
matches each executed child's original `attempt.json` to the selected source,
workflow and empty execution plan. The exact raw marker SHA-256 becomes the
retained native journal ID.

Native `shared_inputs` statistics describe the cache after it drains; they are
absent from the original start marker and cannot change its journal identity.
When present in the completed report they must use the exact
`verified-reflink-or-copy-v1` profile, report a closed cache with zero resident
bytes/entries, and carry bounded nonnegative counters. Source, read selection,
capture contract and compiled-plan comparisons remain mandatory. Unknown input
extensions still refuse.

The existing native recovery command enumerates the saved proposal history.
Pagination carries one exact journal snapshot, including already acknowledged
batches. Every completed job must have exactly one matching completed fact with
its evidence commitment. Source, authority basis, graph, execution limits,
trust domain, run and attempt identities remain fixed.

A complete private publication plan is synced before any job is submitted. It
retains every job's original directory, marker digest, minimum journal pin,
batch digest, fact index, evidence digest, source commit and stable publication
key. The publisher then syncs a per-job start record **before** launching native
publication. Finishing or restarting the operator never regenerates these keys.

The native publisher validates the selected saved evidence and performs its own
admission. A new observation must describe the branch's current source commit.
Source movement can therefore cause a canonical refusal. An identical retry can
recover its historical decision after source movement; the operator never edits
an old request to make it fit a new tip.

## Published conclusions and authority

| Actual native job outcome | Published conclusion |
| --- | --- |
| Succeeded, with original evidence verified by the native publisher | `success` |
| Skipped | `action_required` |
| Failed, refused or output limit | `failure` |
| Cancelled | `cancelled` |
| Timed out | `timed_out` |

The native custody journal still reports `action_required` for succeeded and
skipped jobs. The operator checks that original proposal separately from the
published conclusion: only the native verifier can establish that its retained
evidence describes a succeeded job and publish `success`. It preserves the
original journal bytes, exact job identity and publication key.

`success` describes the verified trusted-local job outcome. It is not independent
runner attestation or merge authority. A committed publication records the
observation; external delivery and protected-branch policy are separate
boundaries. Required-check enforcement and hostile runner attestation remain
incomplete. An old pending publication plan that called a succeeded job
`action_required` cannot be silently reinterpreted or assigned a new key after an
upgrade; use the original key's outcome recovery to resolve any prior publication.

## Restart and uncertain publication

A valid committed or refused terminal is saved before the next job starts.
Already retained terminals are not resubmitted during ordinary polling. If a
reply is lost or malformed after the start record, automatic publication stops.
Status remains available without the native executable or source store:

```sh
node scripts/fg_workflow_checks.mjs status \
  --watch-config /srv/watch.json --state /srv/workflow-publication \
  --principal-id 55555555555555555555555555555555 --trusted-local
```

`status` is a read-only historical view of local custody, not a fresh canonical
outcome lookup. An absent terminal does not prove non-commit. Resume explicitly:

```sh
node scripts/fg_workflow_checks.mjs resume \
  --watch-config /srv/watch.json --state /srv/workflow-publication \
  --principal-id 55555555555555555555555555555555 --trusted-local
```

`resume` processes only saved plans. It can send a previously unsent planned job
or retry an uncertain original publication through the native exact-key path.
It does not rediscover another run, refresh journal pins or rerun any workflow.
Original native markers, journals and referenced evidence must remain available.
The original principal and watcher/publication configuration must remain stable.
Changing them cannot silently create another retry namespace.

For a supervised lane, select the original saved supervisor configuration and
lane directly. The publisher acquires its own lock and uses the lane's retained
principal, plans and journal pins.

```sh
node scripts/fg_workflow_checks.mjs resume \
  --supervisor-config /srv/ci/supervisor.json --lane main --trusted-local
```

A held publisher lock blocks this operation. If only outcome-read credentials
are available, use the [read-only recovery command](WORKFLOW_CHECK_OUTCOME_RECOVERY.md).

Use the same bound lane to inspect each saved run's pending, unknown and
settled publication counts.

```sh
node scripts/fg_workflow_checks.mjs status \
  --supervisor-config /srv/ci/supervisor.json --lane main --trusted-local
```

The read works with held owner locks and with the native executable and store
offline. It reports local custody, including an unknown count when the terminal
reply is missing. Use outcome recovery to establish the canonical decision.

A multi-job publication is not atomic: earlier jobs may be committed while later
jobs remain unsent, unknown or refused. Status retains these distinctions. A
known canonical terminal wins over late cancellation or native cleanup failure.
Failure to save or print that terminal is reported separately; inspect retained
custody and use the original request rather than constructing a replacement.

## Publish an older check after a branch advances

The default publisher requires the executed commit to be the current branch
tip. Use `--allow-ancestor` with a standalone publisher to ask native admission
to verify the original executed commit in the same branch's current ancestry.

```sh
node scripts/fg_workflow_checks.mjs once --allow-ancestor \
  --watch-config /srv/watch.json --state /srv/historical-checks \
  --principal-id 55555555555555555555555555555555 --trusted-local
```

In a supervisor lane, set `"source_policy": "reachable_branch_ancestor"` in
its `publisher` object. Commands using `--supervisor-config` inherit the bound
lane policy. Standalone `status`, `resume` and `recover` require the same
selection as the original publisher. Start with an empty publication directory
when choosing a different policy. For a supervisor, stop the existing service
and choose a new supervisor custody directory too. The original directories
keep their keys and outcomes.

The native admission proof still requires the exact executed commit on the
selected branch. Publication uses the original native journal and evidence.
The check belongs to the commit that ran. A newer PR source needs checks
for its own commit.

## Ownership and limits

One exclusive owner covers discovery, publication, polling and progress output.
SIGTERM/SIGINT stop new jobs at the checkpoint before writing a start record.
An admitted native journal read drains within its original deadline. After
that read, a requested stop prevents further discovery and new publication
plans. The publisher reports a stopped sweep and releases its owner lock. A
restart can publish the original completed jobs from the retained journals.

A stop while writing a start record drains the admitted publication using the original key
and the sweep's remaining deadline. A final
watchdog enforces the selected whole-operation deadline; forced termination
retains the owner lock and makes no process-containment claim. SIGKILL can leave
the native process alive. No PID-based lock stealing or automatic lock removal
is provided. Independently reconcile the original process before operator repair.
If the native publisher dies by signal, its original publication remains
unknown and the publisher retains the owner lock.
Never delete old custody to cause a replay.

Each sweep has one 660-second cooperative deadline, at most 128 publication
calls and at most 128 jobs per plan. The deadline covers the publisher and
watcher custody scans. A stop after a saved terminal prevents another watcher
scan. If the deadline expires while reporting that terminal, the error carries
the saved decision. Each history-discovery pass is bounded to
128 pages, 1024 batches and 16 MiB of aggregate JSON. Native recovery calls are
limited to 30 seconds; native publication retains the shared remaining deadline.
The Rust publisher independently limits each selected evidence body to 1 MiB;
an oversized observation refuses rather than being reduced to a success flag.

For a supervised lane, `once --supervisor-config /srv/ci/supervisor.json
--lane main --trusted-local` selects the publisher from the original saved
supervisor binding. It takes the normal publisher owner lock and processes
completed watcher observations. See the
[post-crash procedure](WORKFLOW_SUPERVISOR_RECONCILIATION.md#publish-a-recovered-run).

A publication directory retains at most 128 watcher-run plans. Plans are bounded
to 1 MiB each and all custody reads to 32 MiB. Admission of a new plan reserves
room for its worst-case start and terminal records inside that same 32 MiB
ceiling. Large plans can therefore reach capacity before the run-count limit.
No history is evicted. These are allocation/metadata bounds, not an OS disk quota
or a guarantee against storage failure. Parent directories must remain stable
and operator-owned; hostile same-UID replacement is outside this local profile.

`serve` defaults to one-second polls and at most one million polls. Any recovery,
custody, publication or output error stops it; only another explicit command can
retry an uncertain submission. Output is NDJSON: a progress row for each observed
terminal followed by a final run/service summary. CLI writes have a ten-second
bound and a 4 MiB per-row ceiling.

Exit 0 means selected publications are committed, or there was no selected work;
1 means at least one retained canonical refusal; 2 means input or read failure;
3 means pending/unknown publication or a reached publication-work limit;
4 means a terminal or complete operation was observed but local cleanup/output
failed. No exit code independently authorizes a merge.
The executable exits explicitly after `main` has awaited its owners, output
callbacks and finalizers. This prevents failed stdout or stderr writes from
keeping Node alive after the existing ten-second deadline. The exported `main`
function still returns its selected code; retained terminal custody is preserved.

## Verification boundary

```sh
node --test tests/operator/workflow_watch.test.mjs \
  tests/operator/workflow_check_publish.test.mjs
```

The tests execute the real operator modules with private files, spawned CLI
processes, exact-key restart, multiple jobs, paginated history, both native hash
formats, full-width decision counters, cancellation, concurrency and output
failure. Their native executable peers are explicitly **contract fixtures**, not
Rust `fg`. They do not establish real-node Git selection, evidence decoding,
authorization/CAS, hardware power-loss, live deployment or a full-workspace pass.
The broader `frankengit-root-doctrine-x2mv.4.12` CI product loop remains partial.

The separately discovered native lane runs both actual JavaScript entrypoints:

```sh
FG_BIN=/absolute/path/to/fg FGE_NODE=/absolute/path/to/pinned/node \
  ./scripts/e2e/run_all.sh --out /private/workflow-evidence --timeout 480 \
  scripts/e2e/suites/operator/workflow.sh
```

At source **`9714e183d99ec6ea69842585e6180196cd502232`**, it completes **15
assertions, zero failures or skips**, using the explicitly older native
`a9d65885fde8a996c229827b3a86e136b2583bba`, binary SHA-256
`95d06ddd1e10f696f4212df08c0c6d0e11b3e3e0a495cd435afb05f44633f2d1`, and pinned
Node 26.8.1. Pinned sandboxed Git 2.54.0 checks independently encoded fixture
objects. Fixed, secret-free trusted-host jobs produce actual success, failure
and dependent-skip observations; Rust PR reads verify their exact check IDs,
publisher, run/attempt/graph, source and evidence commitments. Execution alone
leaves authority unchanged. Repeated publication does not dispatch again.
Removing only private fixture terminal receipts tests denied outcome access
followed by permitted original-key recovery; scripts and repository authority
remain unchanged and both HTTP services drain normally.

Receipt: `/data/frankengit-targets/noble_workflow_9714e183_20261102/receipt.ndjson`,
SHA-256 `60f3dcd97664ce7bae9c9366711cdf371f3c0346f28b3247982e1a6dc219e921`.
The separate predeclared 17-file Node corpus executes **522 tests, zero failures
or skips**, at the same source in a read-only-source Bubblewrap process with
private temporary files and no external network. Those process/schema-peer
tests remain a different proof class from the native lane.

This native receipt selects top-level inputs. Requiring nested inputs with
`FGE_WORKFLOW_NESTED_INPUTS=1` fails on the older binary's explicit top-level-only
refusal. The watcher retains `execution_unknown`, does not execute jobs, change
authority, broaden selection or automatically replay. That negative receipt is
not a positive native nested result. Original `.4.59` current-source binary,
every-entrypoint matrix, route/stand-in negatives, historical runtime triage and
independent acceptance remain open; so do hostile-code isolation, required-check
policy, TLS, full-workspace and release qualification.
