# Admission interruption and integrity failures

Bridge work: `frankengit-root-doctrine-x2mv.4.51`.

During asynchronous admission preparation, authority reads and immutable staging
can be cancelled by a caller or an expired runtime deadline. Previously several
projection adapters discarded the underlying error: protection and review reads
reported `AuthorityReceiptInvalid`, forge delivery reads reported `EvidenceInvalid`,
and direct frame or decision-history reads reported `EvidenceMissing`. A healthy
repository could therefore appear corrupt solely because the request ran out of
time.

The shared `AdmissionError::into_projection_unavailable` conversion preserves a
typed infrastructure reason through direct authority, seal, outcome-history and
capability-revocation epoch-transition wrappers. Protection, candidate reviews,
default merge basis resolution, durable node materialization and PR preparation
use that conversion. Hidden-ref policy publication and replay also retain the
underlying cause when reading or staging revocation generations. Cancellation,
timeout or a lost immutable-write response is not malformed revocation evidence.

| Underlying reason | Nonterminal projection code |
| --- | --- |
| Cancelled or expired authority operation | `CancellationInProgress` |
| Lost authority response without a known cancellation cause | `ExternalEffectIndeterminate` |
| Explicit authority throttling or capacity/body-size limit | `ResourceBudgetExceeded` |
| Decision-history replay bound exhausted | `ResourceBudgetExceeded` |
| Unavailable or unsupported authority service, or custody-fence I/O failure (retryable) | `DurabilityProfileUnavailable` |
| Already classified projection error | Its existing code |
| Actual malformed receipt, invalid evidence or absent selected body | The existing boundary-specific integrity code |

When physical GC (`gc --apply`) holds an exclusive local custody fence to
revalidate and unlink real unretained orphan objects (`object-publication-v1.lock`)
or sweep abandoned staging entries (`staging-owner-v1.lock`, `frankengit-i4ot`),
GC pre-warms its authority projection before acquiring the exclusive object
publication lease and concurrent durable writers wait cooperatively for shared
custody within their own request deadline (plus a bounded fallback ceiling when
no request deadline is attached) instead of failing immediately with
`DurabilityProfileUnavailable`. If a writer's request deadline expires or is
cancelled while waiting, it returns `CancellationInProgress` without advancing
the authority head; real custody-fence I/O failures (or exhaustion of a
deadline-less fallback bound) fail closed with retryable
`DurabilityProfileUnavailable`, and receive transports surface the same
retryable client-visible cause for both `ReceiveError::AuthoritativeRefusal`
and `AdmissionError::AsyncProjectionUnavailable` durability failures.

The conversion inspects the error that actually occurred. It does not poll the
current clock to relabel a detected corrupt frame as cancellation. Exact native
budget dimensions already translated by their owning adapter remain unchanged.

Canonical object reads use the shared `ProjectionFailure::from_object_read`
conversion at native PR, review, merge, sparse-bundle and workflow-check
preparation boundaries. `PackError::ObjectSizeLimit` and `AllocationFailed`
remain `ResourceBudgetExceeded`; `DeadlineExceeded` remains
`CancellationInProgress`. A valid selected commit that exceeds a bounded reader
is not missing evidence. The adapters retain their request-context and native
budget checks before this conversion, so a source that stops at a runtime
checkpoint does not replace the more precise context reason. An actual absent
canonical object keeps its existing `EvidenceMissing` classification.

## Read-only candidate tools

The MCP source-candidate adapters preserve the same work classifications during
PR merge and queue preparation, PR rebase, explicit conflict resolution, and
source patch or initial-commit preparation. Native pack output/parse limits and
selected-validation resource refusals return `resource_limit`. Cancellation
returns the operation's existing `preparation_cancelled`,
`resolution_cancelled`, or `rebase_cancelled` code. Nested content and graph
preparation failures use their typed predicates, including combined-input and
conflict-marker output limits.

The shared candidate classifier handles only read-only construction variants.
It does not inspect error text or expose private paths, object IDs or storage
details. Missing/corrupt source data retains the existing generic error, and
moved or unavailable refs keep their existing public classes. Publication
wrappers are excluded so a lost write response retains outcome recovery rather
than acquiring a claim of non-commit.

## Publication and retry

This conversion applies only while preparing a projection, before a new head CAS.
It returns `ProjectionFailure::Unavailable`, never a terminal policy refusal. A
cancelled attempt cannot publish a permanent cancellation decision or turn an
uncertain immutable write into proof of absence. The stable sealed request can
be retried through normal transaction-outcome lookup.

The publisher's CAS error path is unchanged. A cancelled or lost response after
the CAS may have run retains `AuthorityFailure::Ambiguous` and its effect-unknown
guidance. Recovery still resolves the original transaction identity, and a
recovered terminal decision takes precedence over a new preparation attempt.

## Regression coverage

The deterministic node tests inject cancellation or an already expired native
deadline inside the actual FrankenSQLite read, after the production materializer
or protection evaluator has entered. They cover ref frames, configuration/history
reads, forge delivery and mandatory protection for both native hash domains.
Every interrupted read is followed by a live retry against the same authority
basis. Planted invalid receipts, corrupt forge frames and absent selected ref
frames retain their distinct integrity codes.

The reference-store policy tests also interrupt revocation carry-forward before
and after immutable dependency writes, including a write whose bytes were stored
before its ambiguous reply. Hidden-ref publication and replay exercise both
predecessor and successor generations in SHA-1 and SHA-256 configurations.
Cancellation and timeout retain `CancellationInProgress`; an unknown response
retains `ExternalEffectIndeterminate`. Missing and corrupt generation twins keep
`EvidenceInvalid`. The same unchanged authority transition succeeds on a live
retry, and replay never changes the head. These are deterministic conformance
backend tests, not a claim of disk crash recovery or loaded-host qualification.

The reference-store admission test interrupts the post-fold materializer, checks
that the head remains unchanged, retries the same request to a commit, and
checks that another retry returns that one original decision. The existing
native merge fault campaign independently covers lost requests and responses
around head CAS.

The file-backed native PR, candidate-review and workflow-check tests import
valid Git objects in both hash domains, then lower the node's object-read
ceiling below the selected commit size. Each attempt returns nonterminal
`ResourceBudgetExceeded` without advancing the authority head or publishing
metadata. Restoring the ceiling lets the same command and idempotency key
commit once; another retry recovers that original outcome. The workflow case
uses the existing trusted local execution fixture and verifies that refusal
preserves the retained check journal. The shared mapper also covers allocation
failure, interruption and genuinely missing source objects without allocating
an intentionally oversized buffer.

Relevant repository-owned tests are:

```sh
cargo test --locked -p fgit-admission --lib projection_failure
cargo test --locked -p fgit-admission --lib revocation_interruption_tests
cargo test --locked -p fgit-admission --lib policy_configuration::tests
cargo test --locked -p fgit-admission --test async_admission_equivalence
cargo test --locked -p fgit-admission --test native_merge_delivery_faults
cargo test --locked -p fgit-node --lib tests::admission_projection
cargo test --locked -p fgit-node --lib object_read_limit
```

These tests are native and reference-store regression coverage, not an
end-to-end CLI or loaded-host campaign. Acceptance of the bead also requires
the batch verifier's revision-bound `fgit-node` run under load. Test definitions
alone do not establish that gate or close the bead.
