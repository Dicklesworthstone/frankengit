# Publish a checked native task candidate

The native task CLI can publish an explicitly approved, successfully checked
patch candidate through the existing repository admission path:

- `fg agent task native publish-patch` verifies the retained candidate and its
  completed native check, then submits the exact source update.
- `fg agent task native recover-publication` observes the original canonical
  transaction outcome without submitting work or opening old execution files.

This is a separate trusted-local **operator publication**. Preparing a candidate
and running its checks do not grant publication authority. The original agent
run remains spent, and the task's descriptive text cannot supply approval.

## Publication preserves native repository rules

Fresh publication verifies the original acknowledged candidate and the pinned
check receipt against the actual completed native execution owner and journal.
The source ref, expected base, candidate commit and tree, bundle hash and check
receipt must all match the independently approved publication specification.
The complete workflow must have succeeded, workspaces must have closed, and no
containment debt may remain.

The existing native workspace publisher then validates the bundle in quarantine
and uses ordinary sealed admission, current policy and exact-old ref semantics.
The candidate has the original base as its sole parent. There is no force or
ref-retargeting option. Only the canonical authority-head transition publishes
the source change.

Configured protections may refuse this operation. A locally successful task
check does not replace required canonical checks, reviews, queue membership or
authentication policy. See [workspace publication](WORKSPACE_PUBLICATION.md)
for the underlying admission contract.

## Independently approve the exact publication

Create a private, operator-controlled regular file. The closed JSON schema has
exactly these ten fields:

| Field | Meaning |
| --- | --- |
| `schema` | `native-task-publication-v1` |
| `publisher` | Independently authorized native principal, as 32 lowercase hex characters |
| `source_ref_hex` | Exact branch bytes as lowercase hex, decoding to at most 1024 bytes |
| `expected_base` | Original nonzero native commit OID |
| `candidate_commit` | Exact nonzero checked candidate OID, distinct from the base |
| `candidate_tree` | Exact nonzero checked tree OID |
| `bundle_sha256` | SHA-256 of the original retained candidate bundle |
| `check_receipt_sha256` | Independently retained successful check receipt SHA-256 |
| `dispatch_before_unix_nanos` | Latest permitted time to dispatch a new publication, as unsigned Unix nanoseconds |
| `idempotency_nonce` | Independently chosen nonzero 32-byte nonce, encoded as 64 lowercase hex characters |

The three native OIDs must use the repository's selected SHA-1 or SHA-256
domain. The file is bounded to 64 KiB and rejects duplicate, unknown and
missing fields. JSON whitespace is part of its independently pinned hash.

The dispatch cutoff is checked again after candidate and check verification.
It authorizes starting the native publication operation before that instant.
An accepted operation settles under the original command deadline and ordinary
native cancellation rules; the cutoff does not assert that its authority
transition must finish before that instant. A timeout or lost response never
proves rollback.

For example, after independently reviewing the values from candidate preparation
and checking, create the file once. These environment variables must contain
those reviewed values; `PUBLICATION_PRINCIPAL` is an explicit operator choice:

~~~sh
python3 - "$PUBLICATION_SPEC" <<'PY'
import hashlib
import json
import os
import secrets
import sys
import time

spec = {
    "schema": "native-task-publication-v1",
    "publisher": os.environ["PUBLICATION_PRINCIPAL"],
    "source_ref_hex": os.environ["SOURCE_REF_HEX"],
    "expected_base": os.environ["SOURCE_BASE"],
    "candidate_commit": os.environ["CANDIDATE_COMMIT"],
    "candidate_tree": os.environ["CANDIDATE_TREE"],
    "bundle_sha256": os.environ["BUNDLE_SHA256"],
    "check_receipt_sha256": os.environ["CHECK_RECEIPT_SHA256"],
    "dispatch_before_unix_nanos": time.time_ns() + 300_000_000_000,
    "idempotency_nonce": secrets.token_hex(32),
}
document = (json.dumps(spec, separators=(",", ":")) + "\n").encode()
fd = os.open(sys.argv[1], os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
with os.fdopen(fd, "wb") as stream:
    stream.write(document)
    stream.flush()
    os.fsync(stream.fileno())
print(hashlib.sha256(document).hexdigest())
PY
~~~

Retain the exact file, its printed SHA-256 as `PUBLICATION_SPEC_SHA256`, and
the separate approval evidence root as `PUBLICATION_APPROVAL_ROOT`. The approval
root is an explicit local operator assertion, not an authenticated remote
signature or independent verifier attestation.

The specification hash and approval root, together with tenant, repository,
repository incarnation and sponsor, derive one native idempotency key. Repeating
the same selection or relocating its directories preserves that key. Changing
the file, nonce, approval or identity selects another operation; that is not
recovery of the original attempt.

## Publish the checked candidate

Use the original selectors from [candidate preparation](NATIVE_AGENT_TASK_PATCHES.md)
and [native checking](NATIVE_AGENT_TASK_CHECKS.md), plus the separate approval:

~~~sh
frankengit agent task native publish-patch \
  "$TASK_STORAGE" "$TASK_TENANT" "$TASK_REPOSITORY" "$TASK_DIRECTORY" \
  --trusted-local --sponsor "$TASK_SPONSOR" \
  --expected-incarnation "$TASK_INCARNATION" \
  --object-format "$TASK_OBJECT_FORMAT" \
  --request-file "$TASK_REQUEST_FILE" \
  --expected-request "$TASK_REQUEST_ID" --expected-run "$TASK_RUN_COMMITMENT" \
  --expected-input "$CANDIDATE_INPUT" \
  --expected-effect-entries "$EFFECT_ENTRIES" \
  --expected-effect-bytes "$EFFECT_BYTES" \
  --expected-effect-digest "$EFFECT_DIGEST" \
  --check-spec "$CHECK_SPEC" --expected-check-spec "$CHECK_SPEC_SHA256" \
  --check-approval-root "$CHECK_APPROVAL_ROOT" \
  --expected-check-receipt "$CHECK_RECEIPT_SHA256" \
  --publication-spec "$PUBLICATION_SPEC" \
  --expected-publication-spec "$PUBLICATION_SPEC_SHA256" \
  --publication-approval-root "$PUBLICATION_APPROVAL_ROOT"
~~~

The original task, candidate and check custody remain held and verified through
the consumer. The command neither runs another process nor refunds or resumes
the original agent budget. A failed candidate or failed check cannot reach
fresh source publication.

Both publication commands retain the native task CLI's 30-second command
ceiling; a smaller global timeout shortens it.

## Recover a lost or interrupted result

Use the same base identities and independently retained publication selection:

~~~sh
frankengit agent task native recover-publication \
  "$TASK_STORAGE" "$TASK_TENANT" "$TASK_REPOSITORY" "$TASK_DIRECTORY" \
  --trusted-local --sponsor "$TASK_SPONSOR" \
  --expected-incarnation "$TASK_INCARNATION" \
  --object-format "$TASK_OBJECT_FORMAT" \
  --publication-spec "$PUBLICATION_SPEC" \
  --expected-publication-spec "$PUBLICATION_SPEC_SHA256" \
  --publication-approval-root "$PUBLICATION_APPROVAL_ROOT"
~~~

Recovery needs the original publication specification and its pins. It does not
open the positional task directory, original request, candidate bundle, check
specification or workflow custody. Those old artifacts may be unavailable.
The dispatch cutoff may have passed and the source may have advanced.

The native owner derives the same ordinary source transaction, observes its
authenticated canonical outcome, and checks the exact retained immutable seal.
It never binds a key, creates a seal, stages candidate objects, submits a
transaction or runs a workflow. An unknown outcome stays unresolved.

Repeating `publish-patch` also resolves the same historical outcome before
requiring old execution artifacts or applying the dispatch cutoff. The explicit
`recover-publication` command additionally keeps receive intake unactivated.

## Interpret the canonical outcome

| Status | Exit | Meaning |
| --- | --- | --- |
| `patch_published` | 0 | The native publication adapter returned a committed canonical decision |
| `publication_recovered` | 0 | Passive lookup returned the original committed decision |
| `publication_refused` | 2 | Preflight refused, or native admission returned a canonical refusal |
| `refused_publication_recovered` | 2 | Passive lookup returned the original canonical refusal |
| `publication_needs_reconciliation` | 4 | No complete outcome was established, or custody needs reconciliation |

Inspect `publication_outcome_known` and `publication_terminal` to distinguish a
preflight error from an actual canonical refusal. The terminal record carries
the exact transaction ID, decision sequence and repository commit record or
refusal record/code. `repository_published` is true only for an observed
canonical commit, false only for an observed canonical refusal, and null while
unknown.

`publication_dispatched` means this invocation called the existing publication
adapter. Its internal idempotency recovery can still return an earlier decision;
the field does not prove a new authority transition occurred.
`publication_recovered` identifies the passive historical lookup path.
`publication_authorized` is true only after fresh operator approval and
successful candidate/check verification. Recovery needs no new publication grant.

A later task-directory, check-directory, signal, shutdown or response-output
failure does not erase a known canonical decision. A nonzero exit can accompany
a retained committed outcome; recover the same operation instead of changing
the key or recreating the candidate.

## Scope and verification

This publishes source through separate operator authority. It does not create
an agent Evidence-Carrying Change, publish canonical workflow checks, declare
all task acceptance criteria satisfied, or complete the task. Existing
[canonical workflow-check publication](TRUSTED_WORKFLOW_CHECK_PUBLICATION.md)
remains a separate operation with its own native admission decisions.

The native API tests cover passive committed/refused recovery and unknown
lookups without key reservation. The task campaign covers both Git hash formats,
actual candidate process execution, exact checked publication, preflight
refusals, stale-base admission, source advancement and recovery without the old
execution artifacts:

~~~sh
cargo test --locked -p fgit-node --test workspace_publication -- --nocapture
cargo test --locked -p fgit-cli --test native_task_check_smoke -- --nocapture
python3 scripts/e2e/native_task_check_smoke.py --fg /absolute/path/to/fg
~~~

Source review and test source do not establish a successful native build or
execution. Report results against the actual source, compiler and build profile.
