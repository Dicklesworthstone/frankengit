# Trusted workflow observations in canonical forge history

FG-095b's `fgit-forge::event::workflow_check` defines an immutable job
observation. It records what an authenticated reporting principal submits,
not independently attested execution. The native publisher verifies the exact
completed job against its original retained execution evidence before publishing
`Success`. Skipped jobs remain `ActionRequired`; unsuccessful jobs retain
`Failure`, `Cancelled` or `TimedOut`. A conclusion alone grants no merge
permission. An administrator can explicitly select a publisher and exact
workflow subject through the
[required workflow check profile](REQUIRED_WORKFLOW_CHECK_PROTECTION.md).
The observation remains a trusted-host report, never an independent runner
attestation or review approval.

## Publish a saved result after the branch advances

`fg workflow publish` normally requires the reporting branch to name the exact
commit that ran. A trusted local operator can select `--allow-ancestor` to
publish a saved job after that same branch advances:

```bash
frankengit workflow publish NODE TENANT REPOSITORY refs/heads/main \
  --trusted-local --allow-ancestor \
  --run-directory /private/runs/workflow-RUN \
  --journal-id ORIGINAL_MARKER_SHA256 --batch SAVED_BATCH_SHA256 --fact-index 0 \
  --principal-id PUBLISHER --idempotency-key HISTORICAL_PUBLICATION_KEY
```

Select the batch and completed fact with `fg workflow recover`, retaining the
original marker and minimum journal pin independently. The new option does not
execute a job or infer success from a report file. Publication still verifies the
original retained evidence, source commit, run, attempt, graph, job and repository.
It records the same immutable observation through normal sealed admission and
authority-head replacement.

At each publication basis, the branch must still exist and be visible. Its
verified commit ancestry must reach the exact executed commit. Reachability only
from another branch is insufficient, and a force push that removes the source
from this branch refuses publication. The proof uses the existing bounded native
ancestor reader: at most 4,096 commits, 16,384 parent edges, 16 MiB of commit bodies
and 64 KiB per commit. Missing or invalid source data, exhausted work and
cancellation remain explicit failures rather than permission to publish.

The source policy is part of the sealed request. Existing current-tip requests
keep their original bytes and identities. Preserve the original flag selection
on retry; reusing its idempotency key with a different source policy is rejected.
To make an explicit historical submission after a current-tip refusal, choose a
new key. The earlier refusal remains its original terminal decision. A recorded
check cannot be overwritten: publisher, run, attempt and job still identify one
immutable observation, regardless of publication policy.

The JSON receipt names `source_policy` as `current_tip` or
`reachable_branch_ancestor`. A committed older check does not satisfy a required
check for a newer commit. PR checks and protected publication continue to select
the exact candidate, publisher, workflow graph and job. This policy applies to
standalone branch check requests, including those from the explicitly configured
[JavaScript publisher](TRUSTED_WORKFLOW_CHECK_AUTOMATION.md#publish-an-older-check-after-a-branch-advances).
Ordered native branch watchers can also opt in with
[`--allow-ancestor-checks`](NATIVE_WATCH_CHECK_PUBLICATION.md#historical-checks-for-ordered-branch-replay),
or `--workflow-allow-ancestor-checks` for the HTTP-owned controller. Those modes
require ordered plain branch selection and an explicit check publisher. Their
durable publisher custody binds the original policy across restarts; an
established automatic publisher cannot switch modes. Default current-tip and
candidate publication retain their existing source and identity rules.

Custody history and canonical publication have different result contracts.
`fg workflow recover` preserves the original proposal: succeeded and skipped
jobs both have an `action_required` custody conclusion. `fg workflow publish`
decodes and verifies the saved execution evidence, then maps only an actually
succeeded job to canonical `success`. Recovery never rewrites the journal to
match the published result, and publication never acknowledges or reruns it.

## Identity and compatibility

Each publisher/run/attempt/exact UTF-8 job name has one full 256-bit identity.
The stream label is `check/` followed by 52 lowercase base32hex characters with
canonical zero padding. No invocation or job digest is truncated to fit the
existing 64-byte forge label. Different evidence, source or conclusion for the
same identity does not create a second stream; publication must reject a second
terminal report. A deliberate new execution requires its own attempt identity.

The event adds required aggregate kind 7 (zero u64 escape, u32 kind, raw 32-byte
identity) and payload kind 11 to the existing forge-event codec. The aggregate
version is exactly 1. The payload binds reporting principal, canonical branch,
native source commit, run/attempt/graph commitments, exact job name, conclusion,
and original evidence bytes. `workflow_check.rs` is the byte-layout authority.
Existing aggregate and event tags, schema versions, and body encodings remain
unchanged. `Success` uses conclusion value 5; the existing values 1–4 retain
their meanings. Older readers reject the new required kind or conclusion rather
than ignoring an authority-selected event they cannot interpret. Upgrade readers
before publishing these records; do not write them into a mixed-version deployment.

Job names are nonempty UTF-8 without controls, at most 1,024 bytes. Evidence is
nonempty and bounded to 1 MiB, checked before copying or encoding. Evidence
bytes are inside the event, so a later forge publication retains them under the
same immutable event/batch commitments instead of an untracked local file.
This original subject profile names canonical branches. The additive
[unpublished PR candidate profile](UNPUBLISHED_CANDIDATE_CHECKS.md) uses required
kind 20 and explicit candidate selectors without changing these historical bytes.
Tag peeling and signed independent runner attestations remain separate boundaries.

## Current scope

The event and batch encoders/decoders implement these identity, framing and
resource checks. `OneNode::admit_trusted_workflow_check_in` verifies evidence and
publishes the observation through ordinary admission and authority-head CAS.
The native PR checks APIs select canonical observations for the exact recorded
source ref and commit; stale source observations do not apply to a moved source.
The legacy digest-valued PR projection does not reinterpret observations as PR
rows. Canonical protection can now require a named publisher, current source
branch, graph and exact job for the proposed new commit. That separate admission
gate selects the latest matching canonical conclusion and requires `Success`;
review requirements still apply independently. No check gains authority merely
by appearing in the PR checks API, and normal merges must check the merge
candidate itself rather than an unrelated source-tip commit.

## Verification

The Rust codec tests in `event/workflow_check/tests.rs` cover both native hash
domains, admitted conclusions, full check identities, canonical labels,
conflicting bodies, aggregate/version corruption, exact bounds, truncation,
unknown conclusions and legacy-byte preservation. Node publication and HTTP
tests assert canonical `Success` after verified execution, including reopen and
source movement; custody tests retain `ActionRequired` for the same local job.

`scripts/e2e/workflow_publication_smoke.py` and
`scripts/e2e/workflow_dispatch_smoke.py` exercise fresh real `fg` processes,
original custody recovery, exact evidence publication and terminal retries in
both Git hash formats. The publication campaign also refuses a protected branch
update while its successful check is visible, then admits the same update under
an explicitly disabled policy. Those campaigns cover review-only protection.
The configured workflow gate has separate native tests for exact candidates,
trusted publisher selection, later failures, source movement and direct updates,
described in [the check profile](REQUIRED_WORKFLOW_CHECK_PROTECTION.md).

Run `./scripts/verify.sh pull-request-checks` with the pinned toolchain for the
owning integration lane. The listed coverage describes test assertions, not a
passing gate at an unspecified revision.
