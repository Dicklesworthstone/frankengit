# Reference safety history

Owning backlog: **FG-098**, `frankengit-fg098-planned-git-compat-l9w4`.
This native read slice leaves that broader planned compatibility cohort open.

## Read an exact reference

The local operator command shows how a reference changed through FrankenGit's
canonical decisions. It can answer which tip a branch had before an update or
deletion, even when the branch no longer exists.

```bash
frankengit reflog /srv/frankengit <tenant-id> <repository-id> \
  --trusted-local --ref refs/heads/topic --limit 25
```

Supply the repository's actual IDs. `--trusted-local` asserts that the local
operator is authorized to read this repository. Current canonical hidden-ref
rules still apply; this flag does not override them. The embedding native API,
`OneNode::ref_history_in`, requires its caller to authenticate repository read
access and supply a `RefVisibility` policy that can only narrow canonical
disclosure.

Names stay exact bytes. `--ref-hex` accepts lowercase hex when a reference cannot
be represented losslessly by the command-line text encoding. Use exactly one of
`--ref` and `--ref-hex`, and supply a full `refs/` name. Symbolic `HEAD`, revision
expressions, wildcard selection and Git `@{...}` selectors are unsupported.

The native object hash domain is resolved from the stored incarnation
configuration. Optional `--object-format sha1|sha256` adds an explicit expectation;
a mismatch refuses before historical results are returned.

## Interpret the receipt

The successful JSON document has `type: "reference_history_page"` and
`schema_version: 1`. `entries` are ordered by descending canonical
`decision_sequence`, independently of Git commit timestamps.

| Field | Meaning |
| --- | --- |
| `old` / `new` | Exact native Git OIDs before and after one committed change. Creation has `old: null`; deletion has `new: null`. |
| `decision_sequence` | Position of the terminal canonical decision, including intervening decisions that refused or changed other state. |
| `repository_sequence` | Position in the committed RCR chain. |
| `repository_commit_id` / `tx_id` | The authenticated source RCR and transaction. These are not Git commit IDs. |
| `source_head` / `snapshot_token` | Authority observation selecting the page. Use the algorithm-qualified `snapshot_token` for continuation. |
| `source_generation` | Generation of the selected authority head. |
| `repository_incarnation` | Canonical incarnation; delete/recreate must not reconnect historical rows to another repository instance. |
| `reference_hex` | Lossless exact queried name. |
| `next_before_decision` | Exclusive position for continuing the same query. |
| `history_complete` | Whether reconstruction exhausted the requested visible history. |
| `node_closed` | The command completed node shutdown before emitting its success document. |

Each RCR is inspected separately. Several changes to one reference inside one
decision batch remain several rows even when the batch's final tip equals its
initial tip. Refusal-only decisions, checkpoint activation and identity changes
produce no ref-history entry. A native import is one importing decision; no
external Git reflog or inferred pre-import timeline is added. Renaming is observed
as changes to the exact old and new names, without alias inference.

A currently hidden reference returns an empty complete page whether it still
exists, was deleted, or never existed. Current caller and canonical policy are
evaluated for every page, before ref-history reads. Authority is authenticated
again before returning a result; movement during reconstruction refuses the
whole page.

## Continue a snapshot

If `next_before_decision` is non-null, retain that value and the exact
`snapshot_token`, then repeat the same repository and reference query:

```bash
frankengit reflog /srv/frankengit <tenant-id> <repository-id> \
  --trusted-local --ref refs/heads/topic --limit 25 \
  --before-decision <next-before-decision> \
  --expected-head <snapshot-token>
```

The cursor identifies unexamined older history, not a guarantee of another
matching change. A final empty page with `history_complete: true` is valid.
Omitting the snapshot token for a continuation refuses. If authority or policy
moves between pages, restart from the newest current page.

The default hard bounds are 100 returned changes, 4,096 predecessor edges,
65,536 terminal decisions and 64 MiB of decoded historical ref-state frames.
The default page size is 50. Checkpoint edges, refusals and skipped cursor
prefixes count toward work limits. A one-entry verified-tip cache avoids rereading
the shared state between adjacent RCRs. Current authority materialization has
its own existing bounds before this historical scan.

`--max-history-edges`, `--max-decisions` and `--max-ref-state-bytes` can narrow
those work limits. Exhaustion, cancellation, missing or corrupt selected
evidence, unsupported layout transitions, and incarnation/hash-domain changes
return a failure with no partial success document. Bounds do not silently turn
an incomplete scan into an empty history.

## Authenticated HTTP and trusted-local MCP

The same native reader is available at
`POST /<repository>/api/v1/source/ref-history`. Enable the existing source
service with `--allow-source` and authenticate with an ordinary repository
`read` credential. The request uses `application/x-www-form-urlencoded`:

```text
ref=refs/heads/topic&limit=25
```

Use exactly one of `ref` and `ref_hex`; hex is lowercase and preserves arbitrary
native name bytes. Both spellings enforce the native 1,024-byte name limit.
The reference need not exist now. No current-tip selector is required, and
`expected_ref_tip`, `at_commit`, actor overrides and mutation fields refuse.
An optional `object_format=sha1` or `object_format=sha256` adds an expectation.

The other optional fields are `limit`, `before_decision`, `expected_head`,
`max_history_edges`, `max_decisions` and `max_ref_state_bytes`, with the same
defaults and hard bounds as the native query above. `before_decision` is a
positive canonical decimal u64 and requires the original `expected_head`.
The original connection deadline covers intake, reconstruction and response
encoding. A read rejects `Idempotency-Key`, creates no transaction, and returns
no partial page when work, framing, response size or currentness checks fail.

The HTTP document retains the `reference_history_page` type and schema version
1. For lossless browser transport, `source_generation`, each entry's
`decision_sequence` and `repository_sequence`, and a non-null
`next_before_decision` are **decimal strings**. OIDs remain lowercase native hex;
creation and deletion keep their explicit null endpoints. `source_head`,
`repository_commit_id` and `tx_id` retain their native domain-qualified identity
strings. The separate `snapshot_token` is the algorithm-qualified continuation
token. `read_only` is true; `node_closed` is absent because the serving node stays
open. The existing local CLI receipt encoding is unchanged. A complete remote
page is bounded to 128 KiB, or the smaller configured transport response limit.

The branch browser at `/ui/branches/` uses this read to inspect an exact name,
including deleted names, and continue the same snapshot. It does not offer
automatic restoration or grant access to the old objects.

Trusted-local MCP sessions launched with `--allow-source` expose
`frankengit_source_ref_history`. Tool arguments use `reference` instead of the
HTTP field `ref`, or the same `ref_hex`; other selector and bound names match
HTTP. Small limits are JSON integers and `before_decision` remains a decimal
string. Results use the same lossless field encoding and snapshot rules.

```json
{"name":"frankengit_source_ref_history","arguments":{"reference":"refs/heads/topic","limit":25}}
```

### Authority boundary

Authenticated ordinary repository `read` is deliberately required for HTTP,
including public repositories. Anonymous public-source access does not grant
reference safety history and receives `401` before a history page is read.
`source-read`,
`source-history-read`, Git receive and metadata-only grants do not substitute
for it. Existing sponsored history credentials authorize a closed set of
currently visible-ref ancestry operations. Safety history can disclose tips
after deletion or force movement, so silently adding it to those grants would
expand an existing credential's authority. Sponsored HTTP credentials are
refused, and sponsored MCP sessions neither enumerate nor execute this tool.
No existing sponsored operation bit or grant definition changes.

The source-service or trusted-local launch ceiling still applies independently.
Every read retains the native current hidden-reference checks, authenticated
incarnation and selected head. Hidden and never-existing names both produce an
empty complete page. A page reveals historical reference changes only; it does
not authorize arbitrary-object reads, retention, ref writes or restoration.

| HTTP status | Meaning |
| --- | --- |
| `400` | Invalid or ambiguous name, cursor, bound, format expectation, extra field, or supplied transaction key. |
| `401` / `403` | Missing/invalid credentials, insufficient ordinary repository read, sponsored credential, or disabled source service. |
| `408` | The original request deadline expired or native work was cancelled. |
| `409` (`source_snapshot_moved`) | Authority changed; restart the read from the current head. |
| `413` | A native work or complete-response bound was exceeded; no partial history is returned. |
| `503` (`ref_history_unavailable`) | Selected canonical history could not be authenticated or reconstructed. |

## Scope and recovery limits

This is a read-only native safety view. It does not create a mutable reflog,
change references, expire rows, add legal holds or retention pins, decide garbage
collection, or guarantee that an old OID's object remains retrievable. Recovery
still uses ordinary authorized, validated branch or ref publication with exact
expected-old conditions. A displayed old tip alone is not authorization to
restore or disclose its object graph.

The profile does not claim Git reflog selector or file compatibility, actor
identity or wall-clock attribution, imported legacy reflogs, full retention or
legal-hold semantics, or complete FG-098 implementation. Canonical incarnation
configuration schemas 2.0–2.2 and their authenticated supported ref-root layouts
are required. No protocol schema, object identity, authority head or GC rule is
changed by this feature.

