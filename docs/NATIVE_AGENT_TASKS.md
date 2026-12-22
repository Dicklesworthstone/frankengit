# Native agent task coordination

The `native-single-task-journal-v1` scheduler gives a trusted local controller a
durable task claim, an exact retry identity, and an owner-bound cleanup path.
The coordination operations under `fg agent task native` expose creation,
inspection, preparation, claiming, and release. The scheduler uses the existing Agent Control Plane
plan, task persistence, and activation checks.

A claimed task can also prepare and durably retain a real Git patch candidate.
See [Native task patch candidates](NATIVE_AGENT_TASK_PATCHES.md) for the
`prepare-patch` and `recover-patch` commands, independent path grants, one-attempt
budget lifecycle, and exact original-outcome recovery. Optional
[source context for native tasks](NATIVE_AGENT_TASK_CONTEXT.md) binds real indexed
source and its generation/span/omission evidence into that same original claim
and later candidate. The `context` command inspects the saved observation using
the original request/run pins.

Each explicitly selected private directory holds **one task** in
`task.journal`. Native tasks are separate from Beads. They do not update a Beads
issue or provide a Beads lease. The journal is derived collaboration state: it
cannot move refs, change repository authority, grant a new permission, or
establish that code, checks, processes, or external effects have completed.

## Task input and operator grant

Creation accepts a bounded JSON definition with exactly these fields:

```json
{
  "name": "bounded-event-feed",
  "objective": "Make event-feed extension independent of the retained prefix size.",
  "acceptance": "Preserve exact canonical pages and interruption behavior.",
  "paths": ["crates/fgit-admission/src/merge/native/feed/index.rs"],
  "checks": ["Run the focused canonical-page and interruption regressions."]
}
```

`paths` contains exact relative repository paths; it does not select arbitrary
host paths or authorize access to them. Both arrays require 1–64 unique entries.
Definitions are bounded to 64 KiB, reject duplicate or unknown JSON members,
and retain one canonical encoding. Text and check descriptions remain untrusted
planning inputs. Required checks are future obligations, not executed evidence.

The trusted-local operator separately supplies sponsorship, a finite run scope,
byte/CPU budgets, a lifetime, and an approval evidence commitment. Those exact
inputs supply the plan's operation classes, budget, and granted-approval root.
Task text cannot supply or widen them. Sponsorship is local operator
attribution; this interface does not authenticate a remote account or mint a
bearer credential.

The source repository is authenticated through the selected native node. The
claim's coordination situation includes the actual journal generation. Its nine
other situation components remain explicitly `not_configured`. Optional retained
ContextPackets enter the plan directly; they do not invent source-graph,
test-result, peer-activity, or obligation collectors.
One-task eligibility and the plan's declared conflict surface do not establish
exclusive ownership of files across other task directories or controllers.

## Prepare before mutation

All commands select the same native repository and explicit task directory:

```text
fg agent task native OPERATION STORAGE TENANT REPOSITORY /absolute/task-directory
  --trusted-local --sponsor PRINCIPAL --expected-incarnation INCARNATION
```

The CLI's file-custody profile requires Unix. The node already exists; these
commands open it with the explicitly expected repository incarnation. The task
directory and the request artifact's parent directory must already exist with
no group or other permissions, ordinarily mode `0700`. Storage, task,
definition, and request paths are absolute. The artifact must be outside the
task directory. The command resolves its parent and reports the canonical
destination in `request.file`; retain and use that returned path.

The operation-specific inputs are:

| Operation | Additional arguments |
| --- | --- |
| `create` | `--definition /absolute/task-definition.json` |
| `show` | Optional exact prefix: `--expected-tail-entries N --expected-tail-bytes N --expected-tail-digest HEX` |
| `prepare-claim` | The three exact prefix flags, `--expected-generation HEX`, `--allow-operations CLASS,CLASS`, `--budget-bytes N`, `--budget-cpu-micros N`, `--lease-secs N`, `--approval-root HEX`, and `--request-file /absolute/original-request`; optional `--context-spec /absolute/private-context.json` |
| `context` | `--request-file /absolute/original-request --expected-request HEX --expected-run HEX`; reads the retained original context without repeating retrieval |
| `claim` | `--request-file /absolute/original-request --expected-request HEX --expected-run HEX` |
| `release` | The same request/run pins and `--disposition open` or `--disposition rework` |

For example, a planning grant can explicitly name
`treefs_workspace,submit_evidence,consume_budget`. The request artifact preserves
exactly the chosen classes and finite budgets. The preparation command reports
the request and complete-run commitments needed by the subsequent commands.
The approval root is an operator-supplied commitment to retained approval
evidence; this command does not independently authenticate an external approver.

`--context-spec` additionally requires explicit `read_canonical_object` and
`read_derived_generation` grants, existing strict source indexes, and a 25 MiB /
30,000,000 CPU-microsecond preparation allowance. Source bytes, native lineage,
operator selection, limits and omissions are saved in the private `FGTREQ02`
request. Requests without context keep the original `FGTREQ01` encoding and plan
identities. See the [context guide](NATIVE_AGENT_TASK_CONTEXT.md) for the JSON
specification, combined patch budget, and passive inspection after expiry or
source advancement.

Every command also accepts `--object-format sha1|sha256` (default `sha1`) and
`--max-output-bytes N` (default 262,144, range 65,536–1,048,576). The object format
must match the selected native repository. Byte budgets range from 1 to
1,073,741,824, CPU budgets from 1 to 3,600,000,000 microseconds, and leases from
1 to 86,400 seconds. Other resource grades remain zero in this CLI profile.

The command has a separate finite lifetime of at most 30 seconds, shortened by
the global `--timeout-secs` option. A newly prepared run's lease starts at
preparation time. Subsequent commands retain that original expiry instead of
refreshing it. An expired run can still use a fresh bounded **cleanup command**
to release its exact lease; that command lifetime does not reopen the run or
authorize new work.

For example, after selecting the real repository identifiers and creating the
private directories, use the same explicit coordinates throughout. The shell
variables below stand for operator-selected values, not values read from task
text:

```sh
frankengit agent task native create "$TASK_STORAGE" "$TASK_TENANT" "$TASK_REPOSITORY" "$TASK_DIRECTORY" \
  --trusted-local --sponsor "$TASK_SPONSOR" --expected-incarnation "$TASK_INCARNATION" \
  --definition "$TASK_DEFINITION"

frankengit agent task native show "$TASK_STORAGE" "$TASK_TENANT" "$TASK_REPOSITORY" "$TASK_DIRECTORY" \
  --trusted-local --sponsor "$TASK_SPONSOR" --expected-incarnation "$TASK_INCARNATION"
```

Independently retain the returned `snapshot.generation` and all three
`journal_position` values. Supply those exact values when preparing a claim,
together with the intended local grant and a new artifact path:

```sh
frankengit agent task native prepare-claim "$TASK_STORAGE" "$TASK_TENANT" "$TASK_REPOSITORY" "$TASK_DIRECTORY" \
  --trusted-local --sponsor "$TASK_SPONSOR" --expected-incarnation "$TASK_INCARNATION" \
  --expected-tail-entries "$TASK_ENTRIES" --expected-tail-bytes "$TASK_BYTES" \
  --expected-tail-digest "$TASK_TAIL_DIGEST" --expected-generation "$TASK_GENERATION" \
  --allow-operations treefs_workspace,submit_evidence,consume_budget \
  --budget-bytes 1048576 --budget-cpu-micros 1000000 --lease-secs 300 \
  --approval-root "$TASK_APPROVAL_ROOT" --request-file "$TASK_NEW_REQUEST_FILE"
```

The numbers in this example are an explicit small grant, not recommended
defaults for every task. Independently retain the preparation response, then
set `TASK_REQUEST_FILE`, `TASK_REQUEST_ID`, and `TASK_RUN` from its
`request.file`, `request.request_id`, and `request.expected_run`. Claim and
cleanup use that original artifact and those same pins:

```sh
frankengit agent task native claim "$TASK_STORAGE" "$TASK_TENANT" "$TASK_REPOSITORY" "$TASK_DIRECTORY" \
  --trusted-local --sponsor "$TASK_SPONSOR" --expected-incarnation "$TASK_INCARNATION" \
  --request-file "$TASK_REQUEST_FILE" --expected-request "$TASK_REQUEST_ID" --expected-run "$TASK_RUN"

frankengit agent task native release "$TASK_STORAGE" "$TASK_TENANT" "$TASK_REPOSITORY" "$TASK_DIRECTORY" \
  --trusted-local --sponsor "$TASK_SPONSOR" --expected-incarnation "$TASK_INCARNATION" \
  --request-file "$TASK_REQUEST_FILE" --expected-request "$TASK_REQUEST_ID" --expected-run "$TASK_RUN" \
  --disposition open
```

Use `--disposition rework` when the remaining work requires repair. Neither
disposition asserts completed implementation or verification.

The command sequence is:

1. `create` creates a new journal in an existing private directory. It refuses
   an existing journal instead of resetting its history.
2. `show` authenticates the repository basis and reads the complete bounded
   journal. It reports the task generation, any lease, and the journal position.
3. `prepare-claim` compares the operator's expected generation, builds the
   actual situation, frontier, pulse and plan, and freezes the claim request.
   It writes an immutable request artifact outside the task directory and emits
   independent request/run and journal-position pins before any task mutation.
4. `claim` checks those pins, restores the original run through the real
   authority backend, and performs the ordinary exact-predecessor persistence
   protocol. Only a confirmed claim followed by a fresh task observation can
   produce an `ActiveTaskClaim`.
5. `release` uses the original independently retained request and pins to
   release that exact lease. It can return the task to open work or require
   rework. It does not close the task or assert completed verification.

Retain the original preparation output independently of the journal and request
files. Recovery pins must not be guessed or copied from files whose identity is
in question. A decoded `RunCheckpoint` remains untrusted until the native
authority backend authenticates its original issuance receipt and its complete
run matches the supplied pin. Recovery preserves the original time, scope,
budget, source basis and expiry.

New claims require the original source head to remain current. The CLI checks
again before exposing activation. A changed or unavailable source after a
confirmed task mutation does not erase that mutation: the result retains the
confirmed lease and journal position while withholding activation. Historical
cleanup can authenticate the original receipt after the current head advances.

The coordination commands described here do not launch an agent, execute the listed checks, mount a
workspace, start a broker, or resume an arbitrary process. The returned claim
is a real load-bearing coordination input to the existing Agent Control Plane;
repository effects still need their ordinary capabilities, current revocation
checks, obligations and admission.

For separately approved workflow execution over an acknowledged patch candidate,
see [native task candidate checks](NATIVE_AGENT_TASK_CHECKS.md). The new check
operation keeps the original task run and its consumed budget in recovery-only
custody; it does not interpret task check descriptions as commands.

## Results and retry decisions

Coordination responses use JSON with `type: "native_agent_task"`, `schema_version: 1`, the
profile, operation, completion status, selected repository/incarnation, and
operator-attributed sponsor. They explicitly report
`publication_authorized: false` and `agent_execution_started: false`. Opening
the native node for authentication does not start a task executor.

Creation and inspection report the exact snapshot and journal position.
Preparation also reports the immutable request identity, original complete-run
commitment, predecessor position, and predicted claimed position. Retain all
of those fields independently before claiming. A task's generation is an exact
commitment; do not substitute a timestamp, run number, assignment string, or a
newly observed generation when retrying an old request.

Claim responses separate `persistence` from `activation`. A confirmed claim can
have `activation: null` because its run expired, its source advanced, or its
request/cleanup could not settle. The persisted lease still exists. An exposed
activation contains receipt identities and `receipt_only: true`; it does not
resume an executing controller. The signal observer drains before final
liveness is checked, and activation is withheld if the original lease or the
independent command deadline expires before response settlement.

| Exit | Meaning | Next action |
| --- | --- | --- |
| `0` | The requested operation completed. | Retain the returned facts and pins. A claim's activation remains a bounded receipt, not running work. |
| `2` | Refusal, incomplete activation, incomplete cleanup, or incomplete response. | Inspect the full JSON and any confirmed persistence; do not infer rollback. |
| `3` | An exact task-state conflict. | Inspect the observed generation and the original request; do not replace the original retry identity. |
| `4` | Persistence needs reconciliation. | Reopen using the original artifact and independent pins to determine whether the exact transition became durable. |

Cleanup or response errors preserve an already established conflict or
reconciliation exit (`3` or `4`). JSON also retains known persistence, request
pins, journal positions, and cleanup errors. If output delivery itself fails,
there may be no complete JSON response: recover using the independently saved
preparation artifact and pins. A nonzero exit never proves an absence of writes.

`show` can include the untrusted definition. If it exceeds the operator's output
budget, the command omits that document, preserves the bounded snapshot and
position, and reports incomplete output. Create and mutation responses omit
the definition so task prose cannot crowd out recovery facts.

An exact claim retry against its predicted current claimed position confirms
the existing lease without another transition, including when the source head
has subsequently advanced. That historical confirmation withholds activation.
A new claim mutation still requires the original source head to be current.
Use the independently retained predecessor position for an anchored `show`, or
the saved request for exact claim/release recovery; never synthesize new pins
from a journal whose identity is in question.


## Recover an earlier claim or release

Use the original request file and independently retained request/run pins even
after another run has acquired the task. These commands authenticate the original
run through the repository authority backend, verify the complete bounded journal,
and observe the exact original transition:

```sh
frankengit agent task native recover-claim "$TASK_STORAGE" "$TASK_TENANT" "$TASK_REPOSITORY" "$TASK_DIRECTORY" \
  --trusted-local --sponsor "$TASK_SPONSOR" --expected-incarnation "$TASK_INCARNATION" \
  --request-file "$TASK_REQUEST_FILE" --expected-request "$TASK_REQUEST_ID" --expected-run "$TASK_RUN"

frankengit agent task native recover-release "$TASK_STORAGE" "$TASK_TENANT" "$TASK_REPOSITORY" "$TASK_DIRECTORY" \
  --trusted-local --sponsor "$TASK_SPONSOR" --expected-incarnation "$TASK_INCARNATION" \
  --request-file "$TASK_REQUEST_FILE" --expected-request "$TASK_REQUEST_ID" --expected-run "$TASK_RUN" \
  --disposition open
```

Use the original release disposition: `open` or `rework`. Recovery accepts no
replacement scope, budget, lease, or approval. It remains available after source
advancement and original lease expiry. It never persists a claim or release,
activates a controller, or certifies that processes or other effects were cleaned
up. Both commands emit `task_mutated: false`, `recovery_only: true`, and
`activation: null`.

A successful response uses `status: "recovered"` and exit 0. Its
`original_outcome` contains the exact envelope ID, original before/after
snapshots, and the journal position immediately after that transition.
`recover-release` also includes `original_claim`. The top-level `snapshot`
and `journal_position` describe the current task observation, which may belong
to a later run. `original_is_current` compares the exact task row only; it does
not establish an unexpired lease, a current repository grant, or execution
permission.

A prepared request may never have won its claim. An exact release may not have
been recorded, or may have used a different disposition. These cases return
`status: "not_observed"`, `original_outcome: null`, and exit 2. This observation
does not authorize repeating an uncertain mutation or substituting a new request.
Altered pins, a missing independently pinned prefix, and corrupt or incomplete
journals refuse without fabricating an outcome.

The library exposes `NativeTaskStore::recover_claim` and
`NativeTaskStore::recover_release` with explicit request/run pins. Their
historical receipt types deliberately contain no `ActiveTaskClaim` or
current-state persistence confirmation. Recovery uses the existing journal
format and bounds; it needs no migration and appends no new frame.

## Persistence and interruption

The store holds an operating-system lock on the journal descriptor for the
whole operation. A second writer receives `Busy`; process death releases the
lock without a stale lock-file override. Unix directories must be private,
and journal files must be private regular files with one link. Symlinks and
unsupported directory-sync behavior refuse.

Normal guard destruction explicitly unlocks its descriptor before closing it.
An unrelated child that briefly inherits a duplicate descriptor cannot prolong
writer custody after the owner finishes. The regression test exercises this
with an actual child holding a duplicate, without sleeps or serialized tests.

Each frame commits the exact preceding frame, its sequence number, the complete
semantic predecessor and successor, the mutation envelope, both transition
identities, the evidence contract, and the original transition time. A write
compares the complete semantic predecessor under the held lock. Equal numeric
run IDs, wall-clock timestamps, or equal assignment strings are insufficient.

The journal is bounded to 8 MiB and 1,024 transitions; individual records are
bounded to 32 KiB. Exhaustion refuses before a new frame is written. Reads,
replay, and writes check the caller's finite cancellation context. An in-flight
filesystem syscall is drained; the profile does not claim it can preempt an
arbitrary kernel filesystem call.

A complete append is synchronized before confirmation. A new process acquires
the old writer's lock, strictly replays the bytes, and synchronizes the file and
directory before treating a previously visible complete frame as durable. The
ordinary store protocol then rereads and reconciles the complete successor.
The store has no separate collaborative export to flush.

Once a write may have started, a failed write, durability barrier, or subsequent
interruption is an uncertain outcome. The response preserves reconciliation
debt. It never reports that the task remained unclaimed merely because output
or cancellation failed. Reopening the exact request can confirm a complete
previous result without applying it again. A torn frame, checksum mismatch,
missing expected prefix, or truncated journal refuses; this profile does not
silently truncate, repair, or overwrite damaged history.

## Cleanup when activation never happened

A controller can disappear after the claim becomes durable but before it
receives or records activation. Expiration must not make this lease impossible
to release.

Native cleanup reconstructs the original pulse, plan, request and claim receipt
from the independently pinned request and authenticated original run. It proves
that the exact claim frame exists in the journal, then compares every current
lease field: task, plan, complete run, assignee, predecessor and claimed
generations, claim time, expiry, and reservation surface. Only that complete
match can produce a cleanup release through the normal exact-predecessor CAS.

This path does not fabricate an `ActiveTaskClaim` or an active-claim cancellation
proof. It returns only persistence evidence for removing the coordination
lease. It remains usable after run or lease expiry and does not establish
process quiescence or external-effect settlement.

If the original release response was lost, the same request and disposition
can recognize the exact retained release using its original transition time.
No second release is appended. A later different claim is never released by
that retry. A different disposition or mismatched run/request/history refuses.

## Verification scope

The actual `fgit-agent` native-task tests use private files, ordinary OS locks,
the production task control and persistence APIs, authenticated model authority,
and the real request codec. They exercise reopen, exact retries, competing
claims, separate-process lock custody, expiry, a confirmed claim with no prior
activation, substituted leases and reads, interrupted confirmation, damaged
tails, and byte limits. They do not qualify a distributed scheduler, hostile
host filesystem, autonomous executing agent, or the complete Beads integration.

The normal parallel `cargo test --locked -p fgit-agent --all-targets` passed
332 tests for backend commit
`c025ee2ca689b6235eb2df84e507e533beb0fc5c`. The CLI options, file-custody, and
result-format modules also have focused tests that compile their actual source
against the real dependencies. The full subprocess integration target is:

```sh
cargo test --locked -p fgit-cli --test native_task_smoke -- --nocapture
```

That target invokes `scripts/e2e/native_task_smoke.py` against the actual built
`fg` binary. Its campaign uses fresh processes and native persistent authority
for both SHA-1 and SHA-256 repositories, including real source-head advancement,
original-request retries, historical cleanup, expired unclaimed requests, and
damaged-journal refusal. It has been authored and source-reviewed, but **has not
executed in this session**: the compiler was terminated with SIGKILL while
building the pinned Asupersync dependency, before node/CLI type checking
completed. Complete CLI/`OneNode` integration therefore remains unqualified.
The passing module results do not substitute for this gate.

## Publish a successfully checked candidate

Use [native task publication](NATIVE_AGENT_TASK_PUBLICATION.md) for an explicitly
approved source update of the exact checked candidate. `publish-patch` uses
ordinary native admission; `recover-publication` resolves the original decision
without rerunning checks or requiring the old execution artifacts. This separate
operator approval does not resume the original run or close the task.
