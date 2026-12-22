# Administrator review dismissal

A current canonical protection administrator can dismiss another reviewer's
exact latest active decision. This implements the `dismiss` operation in plan
§25.4 for the native review stream. The original reviewer, PR subject and
optional candidate remain intact; the successor event separately records the
authenticated administrator, current authorization epoch and reason.

The canonical encoding and admission rules are owned by
[normative §20.3.1](NORMATIVE_PROTOCOL_CONTRACTS.md#2031-administrator-dismissal-of-exact-native-reviews).

## Before submitting

Read the latest review and current complete protection policy. Dismissal needs
two distinct versions and two potentially distinct policy epochs:

| Input | Meaning |
| --- | --- |
| PR version | Original reviewed PR version, copied from the old subject |
| Review version | Positive version of the target reviewer's latest active decision |
| Subject policy epoch | Original review's policy epoch |
| Authorization policy epoch | Current canonical protection epoch |

Copy the old source/target refs, native tips and optional candidate exactly.
Do not refresh them to current branch tips. The operation rechecks the latest
reviewer predecessor and current administrator membership inside publication.
No installed protection policy means no dismissal authority, even for an
operator permitted to install the first policy. The target must be an active
approval or request-changes decision. A withdrawn or already dismissed decision
cannot be dismissed again. A stale decision can be dismissed after PR closure,
retarget, branch deletion or policy change. The reason is required, nonblank,
NUL-free UTF-8, bounded to 16 KiB.

## Browser

The pull-request page at the repository route's `/ui/pulls/` includes a separate
administrator dismissal panel. It keeps its credential and pending request
independent from ordinary reviewing and protection-policy replacement.

1. Connect the dismissal panel with the administrator principal and a Bearer
   token granted `protection-read`, `reviews-read` and `protection-write`.
   Add `outcomes-read` to recover a request whose response was lost. These grants
   remain independent; protection administration does not grant review access.
2. Load the current policy and the selected PR's reviews. Review pages are pinned
   to the policy's repository head. Select the exact active review to dismiss;
   withdrawn and dismissed rows cannot be selected for another dismissal.
3. Enter the reason and prepare the request. The preview shows the selected
   reviewer and review version, original PR/ref/tip/candidate coordinates,
   administrator and current authorization epoch. The panel copies the epoch
   from the loaded policy without asking the administrator to transcribe it.
4. Confirm the preview and send. The native node rechecks administrator membership
   and the exact predecessor at publication, including after a lost head CAS.

Preparing a request freezes its body and idempotency key. A retry sends those
same bytes; refreshing policy or reviewing a newer decision cannot retarget
the pending dismissal. Export the request receipt before leaving a request
whose outcome is unknown. Receipts contain the exact command and credential
fingerprint, never the Bearer token, and are bound to the repository incarnation
and original administrator.

After token rotation, reconnect for outcome lookup with a current credential for
the same principal and restore the original receipt. Recovery mode can look up
the original outcome but cannot resend the dismissal or prepare a new mutation.
An absent or undecided outcome retains the pending request; it is not evidence
that the original operation did not commit. A receipt from protection-policy
replacement cannot be imported as a dismissal, or conversely.

## Local CLI

For a candidate-bound old review:

```sh
frankengit pr dismiss-review "$STORAGE_ROOT" "$TENANT_ID" "$REPOSITORY_ID" 17 \
  --trusted-local --principal "$ADMINISTRATOR_ID" \
  --reviewer "$REVIEWER_ID" --idempotency-key "dismiss-pr17-review3" \
  --review-version 3 --expected-version 2 \
  --source-ref refs/heads/topic --target-ref refs/heads/main \
  --source-tip "$OLD_SOURCE_OID" --target-tip "$OLD_TARGET_OID" \
  --merge-base "$OLD_MERGE_BASE_OID" --candidate "$OLD_CANDIDATE_OID" \
  --policy-epoch 4 --expected-policy-epoch 7 \
  --reason "Approval removed from merge eligibility after administrator review"
```

The local principal is an explicit operator assertion, as with existing local
protection administration; it cannot bypass canonical administrator membership.
For a historical source-only review, omit both `--merge-base` and `--candidate`.
Supplying just one is invalid. No bundle or merge-method selection is accepted.
The receipt distinguishes the target reviewer from the acting administrator.
CLI exit 0 means a committed terminal outcome; 3 means a canonical refusal;
2 means an input, infrastructure or output error and does not prove non-commit.

## Authenticated HTTP

Send a form-encoded POST to the repository route followed by
`/api/v1/pulls/17/reviews/dismiss`. Both the native-pulls deployment ceiling and
the explicit HTTP protection-administration opt-in must be enabled. The Bearer credential needs independent `protection-write`
scope. Ordinary review, PR, merge or source write grants are insufficient.
Canonical administrator authorization is checked again by the node.

Use the existing mutation idempotency header and these fields:

| Field | Required value |
| --- | --- |
| `object_format` | Repository `sha1` or `sha256` |
| `pull_request_version` | Original subject's PR version |
| `review_version` | Positive latest target-reviewer version |
| `reviewer` | Target reviewer principal, 32 lowercase hex characters |
| `policy_epoch` | Old subject policy epoch |
| `expected_policy_epoch` | Current authorization epoch |
| `source_ref`, `target_ref` | Original subject refs |
| `source_tip`, `target_tip` | Original native object IDs |
| `merge_base`, `candidate_commit` | Both original candidate fields, or neither |
| `reason` | Required bounded explanation |

Existing mutually exclusive `source_ref_hex` and `target_ref_hex` forms support
raw ref bytes. Duplicate fields, caller actor/principal fields, upload bodies,
unknown fields, zero review version and incomplete candidate pairs refuse.
The acting principal comes only from the authenticated credential.

## MCP

Launch the separate protection-administration profile with its explicit write
grant, pinned repository incarnation and operator principal:

```sh
fg-mcp --protection-admin "$STORAGE_ROOT" "$TENANT_ID" "$REPOSITORY_ID" \
  --trusted-local --expected-incarnation "$INCARNATION_ID" \
  --object-format sha256 --principal "$ADMINISTRATOR_ID" \
  --allow-read --allow-write --allow-outcomes
```

`frankengit_pull_review_dismiss` is discovered only with `--allow-write` in this
profile. Ordinary reviewer-writing profiles do not acquire it. Arguments use
existing MCP coordinate names: `number`, `expected_version` (old PR version),
`source_reference`/`source_reference_hex`, `target_reference`/`target_reference_hex`,
`expected_source`, `expected_target`, optional paired `merge_base`/`candidate_commit`,
and old `policy_epoch`. Add `reviewer`, positive `review_version`, current
`expected_policy_epoch`, `reason` and the original `idempotency_key`.

Independent read and outcome grants retain their existing meaning. This local
administration process is not a remote identity service and must not be proxied
to untrusted clients. The launch principal owns the actor.

## Results, races and retry

Review pages keep the original reviewer, subject and candidate, reporting
`decision: "dismiss"`, `freshness: "dismissed"`, `actor` and
`dismissal_policy_epoch`. Current merge gates give the decision zero approval
credit. It introduces no independent veto if sufficient other eligible reviewers
still approve. Additional named-reviewer requirements remain mandatory. A new
ordinary vote by the original reviewer can restore approval at the next stream
version after normal current-candidate validation.

Notification activity belongs to the administrator. The reviewer sees the
dismissal as another actor's activity. Historical source/target refs remain
part of disclosure checks after retarget. Retained snapshot pages still show
their original state and cannot authorize a current merge.

A concurrent administrator rotation or policy change makes an undecided command
revalidate its original epoch and fail rather than silently refresh. A concurrent
reviewer replacement makes the predecessor stale. Unrelated metadata can be
retried through the same CAS driver without changing the command. Dismissal and
merge share the authority head, so a losing merge reevaluates current approvals.

After a lost response, retry the exact original actor/key and command or recover
its original transaction. A recorded terminal outcome survives restart, stopped
intake, later policy changes and administrator rotation. Recovering an old
successful dismissal cannot dismiss a later replacement vote. Changed semantics
under the original key refuse. A new attempt needs a new key and explicitly
reviewed current preconditions; never infer non-commit from an output error.

## Verification scope

Forge tests cover the additive codec, literal historical profile bytes, both
hash formats, source-only and candidate decisions, exact transitions, malformed
frames, resource bounds and ordinary-command bypass. Native fixtures exercise
file-backed authority, lost CAS, revocation and its permitted twin, cancellation,
restart, old-subject retention, approval loss/renewal and quorum independence.
Transport fixtures cover independent grants and actor injection; notification
tests check administrator attribution and historical disclosure.

These test definitions are not a claim that the native runtime suite executed.
Execution evidence must identify the source revision and actual gate. Dismissal
neither grants reviews to sponsored agents nor waives checks, path quorums,
queue requirements or any other merge protection.
