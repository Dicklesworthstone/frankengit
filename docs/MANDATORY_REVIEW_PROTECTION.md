# Mandatory exact-candidate review protection

This implementation adds a repository-selected review policy to the embedded
`OneNode` publication paths. It is no longer necessary for a writer to choose
`merge apply-reviewed` in order for the selected requirements to be enforced.
The source and tests are implementation candidates: the full native build and
runtime verification are separate gates, not implied by this document.

## Scope and deployment boundary

The supported policy names exact `refs/heads/*` references and requires the
configured eligible-reviewer quorum to approve the exact native merge candidate.
[Path review ownership](PATH_REVIEW_OWNERSHIP.md) adds independently required
quorums for exact paths and subtrees, derived from the actual candidate delta. It supports current
policy administrators, replacement, disabling, and ownership rotation. The
[required workflow check profile](REQUIRED_WORKFLOW_CHECK_PROTECTION.md) also
lets these administrators require exact-candidate results from explicitly named
publishers, source branches, workflow graphs and jobs. Administrators may also
require an authenticated canonical merge queue landing for an exact protected
branch. Queue requirements combine with every configured review, check and DSL
gate; they do not authorize a landing by themselves. Administrators may also
activate a bounded compiled DSL over reference names, scopes and
creation/deletion/update shape. The separate `reference_actor_id_v1` profile
also permits `actor.id` selectors over the exact sealed admission principal.
Actor kind/snapshot/membership, authentication strength, ancestry, time,
generic evidence, signed-commit, merge-queue and metadata ACL predicates remain
outside that profile. Stored bytes become selected policy only through this
administrator-authorized canonical transition.

The actor-ID profile retains the existing identity boundary: HTTP uses its
credential-established principal, while trusted local CLI/MCP use the operator's
principal assertion. This feature does not establish general remote identity
or MFA. A path without a principal cannot evaluate an actor-ID policy.

**Upgrade every writer before activating this profile.** Enforcement is in this
version of the embedded node. Arbitrary application-supplied lower-level authority
writers, old binaries, or a process that controls the authority database can
bypass application-level checks. No mixed-version writer compatibility, downgrade
barrier, or remote authorization guarantee is claimed. A trusted local caller must
supply the actually authenticated principal; an arbitrary principal ID is not a
credential. The first installation is authorized by that existing operator trust
boundary, not by a newly introduced remote administrator service.

## Read and replace the policy

```sh
frankengit protection show "$STORAGE_ROOT" "$TENANT_ID" "$REPOSITORY_ID" \
  --trusted-local

frankengit protection set "$STORAGE_ROOT" "$TENANT_ID" "$REPOSITORY_ID" \
  --trusted-local --principal "$ADMIN_ID" \
  --idempotency-key protection-install-1 \
  --expected-version 0 --expected-epoch 1 \
  --admin "$ADMIN_ID" \
  --require-reviewer "refs/heads/main:$REVIEWER_A" \
  --require-reviewer "refs/heads/main:$REVIEWER_B"
```

The example version and epoch apply only to a first installation at epoch one.
Read the actual values rather than refreshing or guessing a predecessor during
an uncertain retry. Add `--object-format sha256` for a SHA-256 node.

`set` replaces the complete policy. Repeated administrators, reviewer entries
and workflow check selectors are sorted before sealing; duplicates refuse rather
than silently disappearing. At most 32 administrators, 64 exact branches, 32
reviewers and 32 workflow checks per branch are accepted. Each protected branch
requires at least one reviewer, path rule, check or merge queue requirement. The first administrator set must contain the installing principal.
Subsequent changes are authorized by the **old** administrator set. Supplying a
new administrator list cannot authorize its own installation.

### Require queue landing

Add `--require-merge-queue refs/heads/main` to the complete policy replacement
to prohibit ordinary PR merges and direct updates to that branch. The option
can repeat for distinct branches; duplicate requirements refuse. A queue-only
branch needs no reviewers or workflow checks and has zero required approvals.
For example, after inspecting the actual current version and epoch:

```sh
frankengit protection set "$STORAGE_ROOT" "$TENANT_ID" "$REPOSITORY_ID" \
  --trusted-local --principal "$ADMIN_ID" \
  --idempotency-key require-queue-main-1 \
  --expected-version "$POLICY_VERSION" --expected-epoch "$POLICY_EPOCH" \
  --admin "$ADMIN_ID" --require-merge-queue refs/heads/main
```

This example replaces every previous branch, review, check and DSL requirement.
Include all requirements and administrators that should remain. Inspection
returns a `require_merge_queue` boolean for every branch. Omission in a new
replacement means false; it does not inherit an earlier true value. Removing
the requirement still requires current administrator authorization and advances
the policy epoch.

Any authenticated native queue targeting that exact branch can satisfy the
requirement. The policy does not select a queue number. Enqueuing a PR, naming a
queue, supplying a forged event or calling an ordinary merge with the same
candidate does not satisfy it: the native landing must validate the exact queue
head and atomically publish its formed/merged/landed transition with the target
ref change. Fast-forward and validated two-parent candidate landings retain their
own guards and must satisfy all current reviews and checks. See
[NATIVE_MERGE_QUEUE.md](NATIVE_MERGE_QUEUE.md) for those commands and exact retry
semantics. Re-read the current epoch when preparing new work after a policy change;
retain the original command and key when recovering an earlier outcome.

### Activate a compiled reference policy

`--policy-source <file>` compiles a regular UTF-8 file of at most 64 KiB.
`--policy-frame <file>` installs the exact bounded canonical snapshot bytes.
The options are mutually exclusive and can be combined with reviewer/check
requirements, or used alone. For example, this policy prevents deletion of
release tags while allowing other reference transitions subject to the other
canonical gates:

```text
policy release_tags {
  rule keep_release {
    when ref.name matches "refs/tags/release-*" and ref.update == delete
    then deny "release tags are retained"
  }
  default allow
}
```

Pass the policy file to the same exact-version command:

```sh
frankengit protection set "$STORAGE_ROOT" "$TENANT_ID" "$REPOSITORY_ID" \
  --trusted-local --principal "$ADMIN_ID" \
  --idempotency-key install-reference-policy-1 \
  --expected-version "$POLICY_VERSION" --expected-epoch "$POLICY_EPOCH" \
  --admin "$ADMIN_ID" --policy-source ./release-tags.policy
```

This is a complete replacement, including branch requirements and the optional
DSL. Omitted components are removed; supply every review/check/queue selector you
intend to retain. Inspection includes the selected DSL identity and canonical
frame as `ref_policy.frame_hex`. Source spelling and rule order do not replace
canonical snapshot identity. Unsupported facts, malformed source, noncanonical
frames and resource-limit violations refuse before publication. `--clear`
removes both branch requirements and the DSL, while preserving ownership.

Disabling is explicit and retains administrative ownership:

```sh
frankengit protection set "$STORAGE_ROOT" "$TENANT_ID" "$REPOSITORY_ID" \
  --trusted-local --principal "$ADMIN_ID" \
  --idempotency-key protection-disable-1 \
  --expected-version "$POLICY_VERSION" --expected-epoch "$POLICY_EPOCH" \
  --admin "$ADMIN_ID" --clear
```

An empty branch list disables review and check requirements but does not reset the stream,
forget its administrators, or turn the next replacement into a first install.
A replacement may rotate all administrators, but only a currently authorized
administrator may perform it. Every successful change, including an otherwise
identical replacement, increments the repository policy epoch. Approvals from
older epochs consequently cannot satisfy the new policy. There is no implicit
refresh of PR coordinates, reviewer versions or candidate identities.

The separate [MCP administration profile](MCP_REVIEW_PROTECTION.md) exposes this
same local operator workflow with independent read, write and outcome grants.
The opt-in [HTTP protection API](HTTP_PROTECTION_API.md) supports inspection and
replacement of an already installed policy with dedicated credential scopes.
HTTP cannot bootstrap ownership. Both adapters use existing native admission
and recovery; transport permissions do not replace current policy administrator
authorization.

`show` returns the selected head, epoch, singleton version and complete policy.
It distinguishes never-installed from explicitly disabled. `ref_hex` always
preserves exact reference bytes; `ref` is null for a non-UTF-8 name. CLI input
accepts UTF-8 names, while the library retains the native raw-reference type.

## Canonical publication and recovery

A policy change is a required `ReviewProtectionChanged` event in the singleton
`review-protection` aggregate. It uses existing forge-position state, immutable
batches, outbox obligations, transaction seals, and repository-head CAS. There
is no mutable side database, on-disk policy toggle, special branch, or reuse of
the hidden-ref configuration's `policy_root`.

The canonical event binds actor, expected policy epoch, administrators, the
entire required-reviewer map, every workflow check selector and each branch's
merge queue requirement. Its aggregate version binds the exact predecessor.
The request's existing stable transaction identity therefore distinguishes every
material change without including a mutable current-head value.

The policy-authorizing RCR names the **old** policy epoch; the successor head
names the incremented epoch. Native history loading permits this difference only
for the exact checked singleton transition: one decision and RCR, one epoch
increment, unchanged ref/retention roots, the authenticated event batch, the old
administrator authorization, and the matching selected successor policy. A
supported configuration without capability-revocation state keeps its exact
configuration root. When a generation is selected, publication carries its entire
revoked-ID set into the next epoch, links the predecessor generation, binds the
committed policy event, and changes only the configuration's revocation root.
History loading independently reidentifies both generations and configurations
and checks that exact carry-forward, including permanent repository facts. An
enabled generation left at the old epoch, unreadable bodies, or other epoch
mismatches still refuse.

Terminal recovery precedes new-publication quota/service checks. Retrying the
same command recovers its original committed or refused decision, even after
another policy replacement or a shutdown/reopen. A changed command under an
existing key is not a retry. Policy changes never move Git refs and an enqueued
outbox obligation is not evidence of external delivery. Publication JSON names
`proposed_policy`, not a purported fresh policy read; a canonical refusal reports
no committed policy epoch. Output and shutdown failures retain the known terminal
transaction identity. Artifact-free recovery continues to use `fg outcome`.

## Mandatory checks on mutation paths

The shared durable ref materializer checks the actual folded ref effects against
the policy selected at that attempt's authenticated head, before staging decision
evidence. This covers ordinary receive, source import, local branch operations,
workspace publication, and rebase publication that use that materializer.
Creation of a named unborn protected branch is protected too. An unprotected
branch remains available; a no-ref metadata operation does not become a code
change. A legacy merge materializer cannot bypass the direct-update guard.
A branch with required reviewers still refuses direct updates. A branch protected
by a required merge queue also refuses direct updates, including branch creation
and deletion, regardless of whether checks or reviews would otherwise pass.
Ordinary PR merges refuse a queue-required target; only the authenticated native
queue landing context can satisfy that requirement. A branch protected
only by workflow checks permits a direct set only after all exact-candidate
checks pass; deletion remains refused. The check profile also guards an atomic
update from moving its configured CI source away from the checked candidate.

Native two-parent merges use the existing candidate-review gate after native
object validation. The required reviewer list comes from current policy, not
from the invoking command. The existing gate checks latest canonical decisions,
exact candidate/base/source/target coordinates, PR version, current epoch, and
reviewer independence from PR opener and submitter. Merely supplying a smaller
list to `apply-reviewed` cannot weaken policy, because both requirements apply.

Policy selection and review validation run on each CAS preparation attempt.
A concurrent policy change or withdrawal replaces the same authority head, so
a losing writer must revalidate. A direct update may commit before activation;
it may not commit after activation by relying on a predecessor's disabled policy.
Known historical outcomes remain historical outcomes, never retroactive refusals.

Unavailable or corrupt selected policy/review bodies are errors, not implicit
allow or synthesized terminal policy decisions. Evaluation refusals use the
existing canonical refusal path. Request cancellation and resource failures
remain distinct from evidence that a transaction did not commit.

## Encoding compatibility

Policies with `require_merge_queue: true` use required branch-policy kind 19,
including the boolean, approval threshold and checks for every branch. Existing
DSL wrappers retain their factual profiles and carry that new base kind. A kind-19
policy with no true queue requirement refuses as a noncanonical encoding.
Historical policy kinds decode the missing boolean as false. Policies with no
queue requirement retain their exact historical event, seal and retry bytes.
Older readers reject the new required kind rather than silently dropping it.
Browser and remote operator receipts likewise omit false when normalizing policy
objects, preserving previously saved request bytes and keys.

Ref-only DSL policies retain required event kind 16 and policy evidence 1.2.
Policies containing `actor.id` require kind 17 and evidence 1.3; older readers
refuse them. Neither a new reader nor a relabelled payload can extend the
facts available to an old record. Inspection names the actual factual profile
alongside the exact snapshot identity and frame.

Existing forge-event tags 1–8 retain their exact meanings and bytes. Review-only
policies keep their original tag-9 bytes. A policy with any required workflow
check uses required tag 13, which includes each branch's check vector; tag 13
with no checks is refused as a noncanonical spelling. Both forms use singleton
aggregate kind 5 and reference-transaction normal-form kind 7. Unknown required
kinds are not treated as optional extensions. Upgrade every reader and writer
before selecting check-bearing policies. No dependency, lockfile,
configuration-carrier schema, alternate runtime or production Git subprocess was
introduced.

## Verification entrypoints and recorded limits

```sh
cargo test --locked -p fgit-forge --all-targets
cargo test --locked -p fgit-txn --test review_protection_effects
cargo check --locked -p fgit-cli --all-targets
cargo test --locked -p fgit-node --lib mandatory_protection
cargo test --locked -p fgit-cli --bin fg protection::tests
cargo test --locked -p fgit-cli --test native_protection_smoke
```

The new tests include codec/identity limits and refusal twins, administrator
rotation and disabled-policy ownership, actual normal-form/outbox folding,
mandatory native merge versus weaker opt-in requirements, direct receive/import
publication, stale reviews after epoch replacement, cancelled requests,
shutdown/reopen recovery, and overlapping activation/publication. The Python
campaign uses fresh real `fg` processes in both native hash formats and constructs
its Git fixture mechanically rather than invoking an external Git implementation.

During development in a 4 GiB container, a source-isolated harness executed all
26 actual forge event/aggregate tests, including six new policy tests, plus the
two new normal-form tests against the real production transaction/reference
crates. The harness copied the unchanged event/aggregate sources and real error
vocabulary but excluded unrelated forge snapshot/chronicle/runtime modules. This
is not execution of the complete forge, admission, node or CLI packages.

Full CLI all-target checking was attempted with the retained pinned
`nightly-2026-08-31` toolchain and locked offline dependencies. Rustc was killed
by the memory limit while checking Asupersync, before reaching the node. A
single-threaded next-solver attempt also failed there. Thus native enforcement,
crash/retry/race tests, the real-process campaign and release gates have not been
executed by these development checks. Test presence is not a passing gate and
no Bead is closed by this document.
