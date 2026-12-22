# Remote lexical source context

`node scripts/fg_source_context.mjs` acquires a bounded set of exact source
excerpts from an existing FrankenGit node and exports a self-contained local
bundle for scripts, investigation, or an agent's **untrusted data** input.
It does not execute repository code, initialize or update indexes, write refs,
publish forge events, follow symlinks, or create an Agent Protocol ContextPacket.

By default the client calls the authenticated `POST /api/v1/source/context-initial`
operation once. Native joined retrieval, source selection, and TreeFS hydration
remain in Rust. The client validates the returned coordinates, query, coverage,
budgets, and excerpt layout in that one response. The default selection is
`raw-path-prefix`. Both strict and current-source queries can opt into ranking
with `"selection": "context-weighted-rrf-q16-v1"`.
For a set chosen under both a file limit and a path feature budget, use
[`context-celf-v1`](#select-excerpts-with-a-path-feature-budget).

The saved `capture.json` and its retained `capture_sha256` can feed the existing
[source package command](SELECTED_SOURCE_PACKAGE_OPERATOR.md) directly. It
understands the native joined source envelopes and declared excerpt lineage,
rechecks the selected full source bytes through current commit/tree/blob reads,
and accepts the same sponsored `source-read` credential for ordinary package
capture. For the optional Rust `verify-read` mode, follow the package guide's
[separate proof grant and head pin requirements](SELECTED_SOURCE_PACKAGE_OPERATOR.md#native-authority-head-verification-at-capture).
Use the portable package to create a sparse source workspace. Opaque context
labels grant no effects and are not retained as authority proofs. Both Node
acquisition clients send an explicit FrankenGit project User-Agent.

## Requirements

Use Node 22.16 or later on a POSIX host with owner-private files/directories.
The server must expose its source-read API and have a persisted lexical index
applicable to the selected reference. A stale, uninitialized, unsupported or
unavailable index is an error, not an empty successful context. This client
never repairs that state or retries with weaker source expectations.

Supply an ordinary 64-character lowercase hexadecimal read token or a native
`fgagent_` token with an explicit `source-read` grant. Metadata grants do not
imply source access. Capture, continuation and session commands accept both
spellings and retain their existing source pins and budgets. Keep the token in
a regular, owner-owned `0600` file whose immediate
parent is an owner-owned `0700` directory. Query and optional CA files have the
same requirements. Symlink components and multiply linked files are refused.
Stable operator-controlled ancestors and a non-hostile same UID are assumed;
these checks are not a sandbox against the operator or filesystem administrator.

HTTPS performs ordinary certificate and hostname verification. `--ca-file`
selects a bounded private PEM trust file. Plain HTTP is accepted only for
numeric loopback addresses, not a DNS name such as `localhost`. There is no TLS
downgrade, redirect following, ambient credential lookup, cookie jar or retry.
An HTTPS deployment may use the node's existing operator-managed TLS gateway;
this tool does not supply or attest that gateway.

## Capture

Create private input and output-parent directories, then write a query. These
example IDs must be replaced with the intended repository's independently known
tenant, repository and incarnation IDs. Do not learn an expected scope from the
very response it is intended to constrain.

```sh
umask 077
mkdir -p /srv/context-inputs /srv/context-exports
chmod 700 /srv/context-inputs /srv/context-exports
cat > /srv/context-inputs/query.json <<'JSON'
{
  "schema": "frankengit-source-context-query-v1",
  "scope": {
    "tenant_id": "11111111111111111111111111111111",
    "repository_id": "22222222222222222222222222222222",
    "repository_incarnation": "33333333333333333333333333333333",
    "object_format": "sha1"
  },
  "reference": "refs/heads/main",
  "terms": ["recover"],
  "prefixes_hex": ["637261746573"],
  "limits": {
    "context_max_files": 8,
    "context_radius_bytes": 128,
    "context_max_excerpt_bytes": 262144
  }
}
JSON
```

Place the existing read token in `/srv/context-inputs/source.token` without
putting it in argv or the query. One optional final LF or CRLF is accepted.
Then select a previously absent bundle directory:

```sh
node scripts/fg_source_context.mjs capture \
  --endpoint https://forge.example/team/repo.git \
  --query-file /srv/context-inputs/query.json \
  --token-file /srv/context-inputs/source.token \
  --output /srv/context-exports/investigation-001 \
  --timeout-ms 30000
```

The command emits a compact JSON receipt with the selected source, completeness,
file counts and `manifest_sha256`. It writes three owner-private files:

* `capture.json`: the checked native response, normalized query, source and index
  identities, explicit local verification limits, and original wire-response
  SHA-256. Source excerpts and paths retain their original lowercase hex bytes.
* `context.txt`: a bounded textual projection with source metadata and JSON-quoted
  excerpts. Control/directional characters are escaped; non-UTF-8 excerpts stay
  hex. Embedded role labels, shell commands, HTML and Markdown remain data.
* `manifest.json`: a last-written marker containing exact payload lengths and
  hashes. Payload files are synced and read back before this marker is written;
  the marker and directories are synced before success is returned.

No file is overwritten. A failed/terminated export can leave a partial directory;
retain and inspect it rather than deleting it to make the command succeed. A
new explicit capture needs a different output directory and may select a newer
source unless the original pins are supplied. Repeating a capture is a new read,
not resumption of a prior snapshot.

## Select excerpts with a path feature budget

Keep the same scope, reference and terms as in the capture example. Merge
the following fields into the query file. Both strict and
`current-native-v1` reads accept this selection.

```json
{
  "selection": "context-celf-v1",
  "limits": {
    "context_max_files": 2,
    "celf_token_budget": 128,
    "refine_budget_ms": 50,
    "context_max_source_bytes": 16777216,
    "context_max_excerpt_bytes": 32768
  }
}
```

The node considers up to 32 distinct authorized paths from weighted
content, path and optional symbol hits. Only the selected paths consume
the hydration allowance. The client sends both refinement limits explicitly.

| Limit | Default | Accepted values | Meaning |
| --- | --- | --- | --- |
| `celf_token_budget` | 8192 | 1–1048576 | Sum of the selected paths' word and trigram feature counts |
| `refine_budget_ms` | 50 | 0–60000 | Native refinement work allowance. Zero requests deterministic lexical selection |

These limits apply only to `context-celf-v1`. Keep the source and excerpt
byte caps as well. A path with few features can name a large blob, and
the feature count cannot predict the size of a language model prompt.
The HTTP timeout covers the whole read independently.

With `--progressive`, the first record identifies the weighted preview
in `selection` and the pending packet in `requested_selection`. The final
files can differ. The second record's `packet` gives the actual mode,
feature cost, budget and fallback reasons. A completed read can contain
a deterministic fallback after the node ran out of refinement work.
An outer `RefinementFailed` record ends the request without a bundle.
If hits exist but no file fits, expect an empty partial result and exit 3.
Use `--require-complete` to keep such a result off disk.

In `capture.json`, `summary.packet.selected_paths_hex` gives priority
order. The native `files` array remains in raw path order. Read
`context.txt` for the prioritized excerpts. Inspection recalculates
weighted candidates from the returned hits, checks rank and blob joins,
and rebuilds the path features and neighborhood coverage. For greedy
selection it scores every remaining alternative, checks the trace and
the best singleton, then recomputes the integer upper bound and ratio.
For top-K fallback it checks which ranked candidates fit in order.
See [native packet selection](SOURCE_CONTEXT.md#packet-selection-and-read-limits)
for the file and read rules.

Capture and offline inspection both recompute `certificate_digest` from
the native selection fields, ordered raw paths and greedy trace. A mismatch
returns `context_packet_certificate_changed` even when the bundle matches
its manifest pin. The digest excludes the count of lazy reevaluations,
which the reader checks separately at each step.

The graph and semantic boosts, Initial frame and generation vector digests,
and total refinement work remain server claims. The client checks score
arithmetic and selection consistency. It cannot authenticate the certificate,
grade relevance or verify search completeness. A follow-up can opt into this profile.
Once selected, the chain retains the profile and both budget ceilings
so a later step cannot reset them. Start a new capture to switch back.

### Comparing budgets on a saved packet

For a pinned `context-celf-v1` bundle, ask the offline reader which files
would fit a different path feature allowance. For example, try five tokens.

```sh
node scripts/fg_source_context.mjs inspect \
  --bundle /srv/context-exports/investigation-001 \
  --expected-sha256 "$RETAINED_MANIFEST_SHA256" \
  --preview-tokens 5
```

The reader verifies the original capture before computing `budget_preview`.
It holds the original scores, refinement outcome, candidate pool and file
cap fixed. Enter a whole number from 1 to 1048576. The comparison needs no
credentials, writes no files and cannot increase a continuation's budget.
The top-level receipt and exit status still describe the captured files.

Read `budget_preview.candidates` in initial weighted rank order.
`captured_position` and `preview_position` are one-based, with `null`
for a file outside that selection. Sort by the non-null preview positions
to see the proposed order. `token_cost` counts path features. A
`greedy_step` can belong to a losing alternative when the best single
file wins. For paths longer than 256 bytes, the inspection receipt
sets `path_hex` to `null` and gives `path_sha256` over the original
path bytes to keep the JSON line bounded. The full paths remain in
the pinned retrieval hits.

### Requesting the smaller packet

For the `recover` example above, suppose the preview at five tokens
selects the files you want. Start from the original packet bundle with
its 128-token allowance. Put only the terms and the tighter limit in
a new private follow-up file. The command inherits the endpoint, source
pins, path restrictions and other limits from the checked parent.

```sh
(
  set -eC
  umask 077
  printf '%s\n' '{"terms":["recover"],"limits":{"celf_token_budget":5}}' \
    > /srv/context-inputs/smaller.json
  node scripts/fg_source_context.mjs continue \
    --bundle /srv/context-exports/investigation-001 \
    --expected-sha256 "$RETAINED_MANIFEST_SHA256" \
    --followup-file /srv/context-inputs/smaller.json \
    --token-file /srv/context-inputs/source.token \
    --output /srv/context-exports/investigation-002
)
```

Read `continued_from.manifest_sha256` in the printed receipt to identify
the parent. Retain the child's own `manifest_sha256` separately. Exit 3
with `type: "source_context_export"` means you have a usable partial
bundle. Adding `--require-complete` instead leaves the destination absent
on a partial read. The [continuation contract](SOURCE_CONTEXT_CONTINUATION.md)
explains why a larger offline preview cannot raise the parent limit.

## See ranked hits while excerpts are loading

Append `--progressive` to the capture command above or to `continue`. This
uses one authenticated `POST /api/v1/source/search-progressive` request and
selects `context-weighted-rrf-q16-v1` when selection is omitted. An explicit
`raw-path-prefix` selection is incompatible, including one inherited from a
parent. Set the ranked selection in the follow-up to change it.

Read stdout one JSON line at a time. The first line has `phase: "Initial"`.
It identifies the pinned source, observed index generations and up to four
whole hits from the ranked prefix. Each hit gives the raw path in hex, blob,
integer score, contributions and first match with its byte domain and opaque
label. `omitted_preview_files` counts all candidates absent from this preview.
The hits are untrusted data. They carry no source excerpts or authority.
`retrieval_complete` describes retrieval alone. Check `coverage` even when
there are no hits. Its `lexical` and available `symbols` entries count omitted
files by reason. The content and path channels share one lexical inventory.
A file can be absent from both indexes, so keep the two counts separate.
An unavailable optional symbol index carries its reason. The
`truncated_channels` list identifies result limits independently of the file
selection and preview caps.

Wait for the second line and process exit before using a bundle.

* `Refined` adds the phase to the usual receipt. The client checks that both
  phases contain identical retrieval evidence and validates the selected
  files and excerpts. Partial coverage still exits 3. With `--require-complete`
  that result has `exported: false` and leaves the output directory absent.
* `RefinementFailed` carries the native refusal code and exits 2. The preview
  remains usable for navigation. No automatic retry or export occurs.

Transport errors, interrupted streams, inconsistent responses and failed
preview writes can leave stdout without a terminal line. Check stderr. The
8 MiB limit covers both records together. The response hash covers the original
two lines, including their line endings. Only the checked refined answer is
saved as `native_response`, so ordinary offline inspection and packaging work
unchanged.

In JavaScript, pass `onInitial(preview)` in the options to `acquire` or
`continueCapture`. It receives the selected prefix up to `context_max_files`
before hydration is required. Continuation checks the parent source first.
The callback must finish within the acquisition deadline. A native refinement
refusal rejects with `context_refinement_failed` and the native `refinement_code`.

## Reuse indexes after metadata changes

Add `"index_source": "current-native-v1"` to the query to use existing lexical
and symbol generations after an unrelated metadata change, such as a credential
rotation or issue comment. The native reader authenticates the current visible
source and requires the original indexes to describe the same namespace, ref,
Git commit and tree. A changed source still needs an applicable index.

The client checks the distinct revalidated response profiles and their complete
source records. `summary.source` continues to describe the current selection;
`summary.current_source` retains its full native coordinates, and
`summary.index_sources` retains the original lexical and optional symbol
coordinates. The native response, `context.txt`, export receipt, and each query
in a merged session preserve that distinction. Original generations, row labels,
anchor lineage, omissions and resource accounting remain checked.

Omit `index_source` for strict reads. To prioritize corroborated matches after
a metadata change, add both `"index_source": "current-native-v1"` and
`"selection": "context-weighted-rrf-q16-v1"` to the query file. Unknown
selectors refuse before dispatch. The client recomputes document scores over
the returned channel hits and checks the winners against the file limit.
`context.txt` presents priority order while `capture.json` retains the native
raw-path inventory and the separate ranking receipt. Omitted files and
partial channel coverage still count against completeness.

Continuation inherits both settings. A raw or weighted follow-up may change
`selection` while retaining the original index mode. It pins the **current source
observed by the saved capture** together with its strongest observed generation
floors. It cannot replace that pin with an index's older head or move to a
newer authority head. A subsequent metadata change therefore requires a new
capture. A refusal leaves existing session reservations in force.

Saved revalidated captures and raw native responses also feed the source package
and byte-proof commands with an ordinary read or sponsored `source-read` credential.
They independently verify the selected current commit, paths, complete blobs and
saved excerpt bytes. Index provenance remains untrusted search evidence; accepting
the new profile does not turn a source-only proof into an authority or search
verification receipt.

## Query and source constraints

Supply 1–32 whole words of at most 128 UTF-8 bytes each. The default
`ascii-word-postings-v1` accepts ASCII letters, digits and underscores. Its
wire spelling remains lowercase. Each lexical channel requires all the terms.

For a [Unicode index](UNICODE_SOURCE_SEARCH.md), replace the terms in the
query above and include the matching profile, even for ASCII input.

```json
{
  "token_profile": "unicode-word-postings-v1",
  "terms": ["東京", "İSTANBUL"]
}
```

Use the Node version in `tests/node-version` for Unicode queries. The client
requires Unicode 17.0 data and lowercases each scalar independently. It sorts
and deduplicates by lowercase UTF-8 bytes and sends the bytewise first input
spelling for each word. This preserves the input limit when lowercase expands.
The client checks the normalized terms against the response. Anchors and
windows still count original bytes. The operator checks the first complete
occurrence of each term in every returned path hit, including paths outside
the hydration limit. For content hits, the operator checks the first
occurrence when the returned bytes cover the file from byte zero through
the match. It also rejects an earlier complete word anywhere in the retained
windows, including one returned for a different query term. Declaration
excerpts count even when the file falls outside the hydration limit. A later
window cannot rule out an earlier match in an unseen prefix. A clipped word
or UTF-8 scalar cannot establish a boundary in missing bytes.

Captures and receipts retain the explicit profile. Continuations and session
steps inherit it from the pinned capture. Omit `token_profile` from follow-up
files. A mismatched index or response fails without retry.

Prefixes are optional raw path-component prefixes in lowercase hex.
The limit is 128 prefixes and 32 KiB decoded in aggregate.
Names retain native byte identity and are never used as local output paths.

Both SHA-1 and SHA-256 repositories are supported. Optional query fields add
constraints rather than granting authority:

```json
{
  "expected_head": "alg:2:<64-lowercase-hex-digest>",
  "expected_commit": "<native-commit-id>",
  "minimum_lexical": {
    "token": "alg:2:<64-lowercase-hex-digest>",
    "number": "18446744073709551615"
  }
}
```

The example above shows field shapes, not actual usable pins. Copy real values
from independently retained observations/configuration. The minimum generation
is a decimal string so all u64 bits survive. A queried generation and the newest
observed maintenance checkpoint are recorded separately: maintenance may advance
an observed head without changing which generation answered the query. Conflicting
or regressed heads are rejected. Source refs, commits, trees, incarnations, corpus
counts and document identities must agree across the joined response. Strict
mode also requires matching source authority positions; explicit revalidation
retains and checks each original index position separately from the current one.

## Native read-result labels

When the Initial response declares `source-read-result-labels-v1`, the client
requires its whole-repository descriptor, original content/path/symbol row
labels and position domains. It checks each selected file's ordered original
label references, each anchor's originating row and each excerpt's reference to
the file's opaque lineage commitment. Path anchors address raw path bytes;
content/symbol anchors and excerpts address source blob bytes. The declaration
row itself retains its distinct declaration-byte domain.

The original retained-result limit covers both Initial rows/labels and the
separately reported `lineage_metadata_bytes`. The client independently reproduces
that metadata reservation from the selected witnesses and origin references;
an unexplained excess, missing field or mixed labelled/unlabelled result fails.
The normalized summary records the declared descriptor and metadata count;
`capture.json` retains all original wire labels and references in
`native_response`.

The sponsored HTTP descriptor retains the native
`http-sponsored-agent-source-read-credential` host and nonzero agent principal.
It remains opaque read-result evidence, not client authentication, a reusable
grant or an Agent Protocol ContextPacket.

Older schema-1 responses without a descriptor are explicitly handled as legacy,
unlabelled data. Their summary representation remains unchanged so independently
pinned existing bundles can still be inspected. Absence of a descriptor never
implies labelled evidence, and partial declarations are rejected.

These checks establish structure and reference membership. The client does not
recompute the native label or lineage digests, authenticate a principal from a
descriptor, prove source authenticity, or acquire permission from a saved label.
The existing independent full-blob hash check below keeps its original scope.

## Bounds and incomplete coverage

Defaults are 100 results per channel, 16 Mi work units, 32 MiB index payload,
2 MiB retained retrieval data, 8 hydrated files, 128 bytes of context radius,
64 MiB source-read budget and 256 KiB total excerpt bytes. Each is explicitly
sent and checked. The client maxima are 32 hydrated files, 4096 anchors,
128 merged excerpt windows, 4096 radius bytes and 1 MiB excerpt bytes. Source
shares match the native rule: `min(8 MiB, source budget / selected file count)`;
a selected file exceeding its share fails the whole operation, not just that file.

At most 8 MiB of wire response is accepted. The acquisition and validation share
one monotonic timeout (1–300000 ms) and cancellation signal. File operations and
stdout have separate lifecycle handling; no hard filesystem latency guarantee is
claimed. Saved captures have a 12 MiB bound because normalizing u64 numbers to
quoted decimal strings and adding the query/summary can enlarge the representation.
Text exports are bounded separately at 8 MiB.

The native `complete` flag requires complete channel coverage and hydration of
all returned candidate paths. It **does not mean every file is present in full**.
Result-limit truncation, lexical omission inventories and the deliberate file
selection cap remain visible. Path-only matches get a bounded preamble; path
byte offsets are never treated as content offsets. A zero context radius retains
only matched bytes, or the native small preamble for path-only hits.

Partial context is exported by default with exit **3**, so callers can use it
without mistaking it for complete coverage. Add `--require-complete` to return
exit 3 without creating an export whenever coverage is incomplete. A genuine
complete no-match result is an empty export with exit 0; an API failure is not.

## Offline inspection and verification limits

Keep the emitted manifest hash independently, then inspect without any token,
network connection, source checkout or `fg` executable:

```sh
node scripts/fg_source_context.mjs inspect \
  --bundle /srv/context-exports/investigation-001 \
  --expected-sha256 "$RETAINED_MANIFEST_SHA256"
```

Inspection checks the exact manifest pin, fixed filenames, file lengths/hashes,
source/query/coverage consistency and regenerated text projection. It makes no
new acquisition and cannot widen a read scope. The retained wire-response hash
identifies the original response but is not independently rechecked offline:
`capture.json` normalizes u64 counters rather than storing original wire framing.

For an excerpt covering an entire blob, the client independently verifies the
native Git blob hash. For partial excerpts it checks coordinates and included
query bytes, but does not claim a full-blob hash, omitted boundary bytes,
complete search correctness, tree membership, ancestry or authority signatures.
An independently retained manifest hash detects bundle changes; it does not
create server authentication or upgrade source text to trusted instructions.
Source may contain secrets already present in the authorized repository; this
is not a secret-redaction or prompt-injection-proofing service.

Exit codes: **0** complete context/inspection; **3** explicit partial coverage or
`--require-complete` refusal; **2** input, API, validation or export failure;
**4** export completed but receipt output failed. A failed inspection output
exits **2** because inspection creates no export. A broken output pipe does not
erase a saved bundle. SIGTERM/SIGINT abort and close active reads without a retry.
No mutation outcome, merge approval, workflow success or policy authority is claimed.

## Validation

```sh
node --test tests/operator/source_context.test.mjs \
  tests/operator/source_context_progressive.test.mjs \
  tests/operator/source_context_packet.test.mjs \
  tests/operator/source_context_export.test.mjs
```

The tests use real HTTP/TLS sockets, ephemeral private certificates, files, CLI
processes and signals. Their peer is an explicitly labelled native-schema fixture,
**not the Rust `fg` server**. OpenSSL is used only to generate test certificates.
These tests do not establish native index/admission/TreeFS correctness, live TLS
deployment security, hardware-power-loss durability, or a full-workspace pass.
Separate native cases in `scripts/tests/source_package_native.test.mjs`
exercise progressive capture, inspection and source-budget refusal against
the supplied `fg` executable for both Git object formats.
To check packet selection specifically, use a build with native
`context-celf-v1` support and the pinned Node version.

```sh
FG_NATIVE_BIN=/absolute/path/to/fg node --test \
  --test-name-pattern='remote packet skips' scripts/tests/source_package_native.test.mjs
```

The case uses two paths with one shared blob. Only the second fits
the four-token budget. It checks ordinary and progressive capture and
compares the selected excerpt with a fresh pinned read.

The [live graph suite](../scripts/e2e/suites/node/graph_refinement_live.sh)
also exercises the 32-candidate greedy selector. It starts with a
progressive capture, inspects two budgets offline and requests each
selection from the same parent. It compares the predicted priority
order, costs and objective bounds with the native answers, checks the
actual blob reads and confirms that the three parent files stayed
byte-identical. It covers both index settings and both object formats.
Use the [pinned oracle](../scripts/e2e/oracle/) and the Node version
from `tests/node-version`.

```sh
FG_BIN=/absolute/path/to/fg FGE_NODE="$(command -v node)" \
  bash scripts/e2e/suites/node/graph_refinement_live.sh
```
