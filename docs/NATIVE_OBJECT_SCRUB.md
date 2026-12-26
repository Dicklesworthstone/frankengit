# Native selected-object scrub

This is the read-only object-inventory slice of
`frankengit-root-doctrine-x2mv.4.10`, not completion of its GC, repair,
RaptorQ, compaction, or independent batch-verification requirements.

`fg scrub` uses `OneNode::scrub_selected_objects_local_in`, the existing
request-owned admission materialization, real object-fabric verified reads,
and exact authenticated authority revalidation. It does not call the
JavaScript backup/scrub plane or run an external Git implementation.

The operation inspects every selected native object in its requested page,
including admitted history no longer reachable from current references.
Membership comes from the authenticated selected closure, never a directory
listing or a derived reachability index. Objects outside that closure are
not read. This trusted-local interface requires whole-repository inspection
authority; it is not a remote disclosure endpoint.

## Use and continuation

```sh
frankengit scrub ./fgit-data \
  11111111111111111111111111111111 \
  22222222222222222222222222222222 \
  --trusted-local --max-page-objects 1000 --max-findings 100
```

For the next page, preserve the storage root, tenant, repository and object
format, and supply `next_cursor.snapshot_token` as `--expected-head` and
`next_cursor.after` as `--resume-after`. A cursor must name an actual selected
member under the exact current head. Changed authority refuses and requires
a fresh audit. Continuation seeks directly in the selected sorted set rather
than enumerating physical storage or rescanning the previous prefix.

A cursor is an untrusted position hint, **not evidence of previous work**.
Every page reports its start, checked/verified counts, findings and continuation.
`page_complete` means that page finished and the node shut down successfully.
`complete` requires starting at the beginning, exhausting the entire
selection in that invocation, and leaving no object out because of its size.
`all_selected_object_bytes_verified` additionally requires no findings. Even an empty resumed suffix cannot set either of those
whole-selection flags. A consumer aggregating pages must retain and inspect
every page; the last page cannot certify pages the consumer did not observe.

Exit 0 means all selected object bytes were verified in one fresh complete
page; exit 3 means this page contains findings; exit 5 means no findings, but
at least one object above the size limit was not checked; exit 4 means a clean
page without a whole-selection certificate. Exit 2 is a parse, authority,
request, resource, shutdown or output failure. Findings take precedence over
exit 5, and exit 5 over exit 4. `fg scrub --all` and `fg scrub lfs` use the same
codes.

## Failure and resource boundaries

An individual unreadable or invalid object becomes an `object_unverifiable`
finding, carrying its native OID and the original typed node refusal in the
library API. Diagnostics are not a claim of corruption: missing bytes,
permissions and failed commitments differ. An object above the size limit is
not a finding; see "Larger objects".
The CLI bounds diagnostic text and marks truncation. Other selected objects
continue until the page's object, finding or payload bound is reached.

Native identity, exact payload length, namespace and independent payload
commitments are checked through bounded object-fabric streaming reads. Scrub
does not buffer a complete native payload. The node's per-object ceiling
still limits which objects may be verified, while the streaming buffer stays
bounded independently of that ceiling. Selection materialization retains its
existing bounds; the query's selection-count limit is checked before native
object inspection.

The next object's bounded envelope is inspected before reading its payload.
An object that does not fit the remaining page allowance is left for the next
page without reading its body. An object exceeding an otherwise empty page's
byte budget causes a typed resource refusal, not an infinite zero-progress
cursor. The query counts verified payload included in the page, not total
physical I/O: envelope probes and failed verification attempts remain work
under the request's deadline. A boundary probe never skips that object in
the continuation cursor.

Cancellation, deadline and authority failure never turn into object findings
or a successful partial report. The same request controls selection, reads and
final head authentication. Cancellation and timeout checks occur between
streaming chunks, but cannot interrupt a blocking OS read before it returns.
Head revalidation is an observation, not a lock against later writes or later
physical corruption. The CLI emits no page before successful shutdown.

This command does not repair, delete, create retention roots, check local graph
connectivity, validate signatures, or certify orphan files. `fg fsck` retains its
existing complete, all-or-error graph audit without implicit fallback.

## Larger objects

The default per-object ceiling remains 32 MiB. `--max-object-bytes` accepts
an explicit positive byte count up to 1 TiB, matching the existing maximum
page and whole-sweep payload allowances. This changes only the read-only
scrub invocation's storage ceiling; it does not change serving, import or
other node defaults, and it does not allocate a buffer of that size.

The per-object, per-page and whole-sweep allowances are independent. Raising
`--max-object-bytes` alone leaves the default 64 MiB page budget unchanged.
To verify a larger object, explicitly allow it in `--max-bytes` too. A sweep
also needs sufficient remaining `--max-sweep-bytes`; no option silently
widens another. For example, permit objects up to 4 GiB, pages up to 8 GiB,
and at most 16 GiB of verified payload across the complete sweep:

```sh
frankengit scrub ./fgit-data \
  11111111111111111111111111111111 \
  22222222222222222222222222222222 \
  --trusted-local --all \
  --max-object-bytes 4294967296 \
  --max-bytes 8589934592 \
  --max-sweep-bytes 17179869184
```

An object above `--max-object-bytes` is healthy as far as anyone knows: it was
not read. It is not listed under `findings`. The receipt counts it in
`objects_not_checked` and lists its ID, size and limit under `not_checked`;
`not_checked_detail` names the first one and the options that would include
all of them, for example:

```text
2 objects are above the size limit and were not checked; the first: object
1192... has 52428800 bytes; the limit is 33554432; run again with
--max-object-bytes 52428800 --max-bytes 125829478
```

The same text goes to standard error. Findings and unchecked objects share
`--max-findings`. The limit applies to the size of the file in Git, so a file
of exactly the limit is checked. An insufficient page allowance remains a page
boundary, or a refusal that names `--max-bytes` or `--max-sweep-bytes` with a
sufficient value.

`fg fsck` and `fg backup export` certify the whole repository or nothing, so
they refuse instead. Their message names the first object above the limit, its
size, the limit, and options that are enough for the whole repository. When no
accepted value is enough, for example for a commit, tree or tag above 256 MiB,
the message says so and proposes no command.

## Complete graph audit with larger blobs

`fg fsck` verifies the complete authority-selected object set and, by default,
its local graph. It accepts an independent `--max-blob-bytes` allowance up to
1 TiB. Omitting that option preserves the existing `--max-object-bytes`
ceiling for every object. Explicitly allowing a larger blob does not raise the
commit, tree or tag limit, the total `--max-bytes` allowance, object count,
graph edge count, or timeout.

Blob bodies stream through bounded chunks while the native Git identity and
the independent stored payload commitment are checked. The blob stream checks
its kind and size allowance using the retained file descriptor before payload
reads. Metadata reads retain an independent allocation bound, and both paths
check the remaining total allowance before reading a body. Final verified-kind
checks ensure every successful receipt satisfies blob, metadata and total
payload limits. Metadata parsing remains bounded by
`--max-object-bytes` (32 MiB by default, maximum 256 MiB). For example,
audit a repository containing blobs up to 4 GiB while retaining the default
metadata bound and allowing up to 8 GiB of verified payload:

```sh
frankengit fsck ./fgit-data \
  11111111111111111111111111111111 \
  22222222222222222222222222222222 \
  --trusted-local \
  --max-blob-bytes 4294967296 \
  --max-bytes 8589934592
```

Both the default graph audit and explicit `--objects-only` mode use the
same node-owned selection, integrity checks, request budget and final exact-head
authentication. The latter continues to report `object_graph_verified=false`;
it does not parse metadata or claim graph connectivity. Any size, integrity,
deadline or source-fence failure prevents a success receipt. Successful receipt
fields and the requirement to finish node shutdown before output are unchanged.

## Complete bounded sweep

`fg scrub ... --trusted-local --all` drives native pages in one process, under
one request context and one exact authority head. `--max-page-objects`,
`--max-findings` and `--max-bytes` remain per-page limits. `--max-pages` (default
10,000, maximum 1,000,000) and `--max-sweep-bytes` (default 16 GiB, maximum 1 TiB)
bound the whole operation. `--timeout-secs` is one cooperative sweep deadline,
not a renewable per-page allowance. The same inherited runtime budget owns all
materializations, object reads and final authentication.

Each page is streamed as a `repository_scrub_sweep_page` JSON line with
`page_complete`, `complete`, `all_selected_object_bytes_verified` and
`node_closed` false. These are provisional observations, not successful
closed-node receipts. A single terminal `repository_scrub_sweep` line is
emitted only after exact coverage, final head revalidation and successful node
shutdown. It aggregates every page's findings; a clean last page never erases
earlier corruption or unreadable objects. Exit 0 means the whole selection's
object bytes verified. Exit 3 means a complete sweep with findings. Exit 2
means an incomplete operation, including exhausted aggregate budgets, an
oversized next object, output failure, changed authority or failed shutdown.
No terminal certificate is emitted after an operation failure. Consumers must
require the terminal record and successful output delivery, not infer success
from a page or a truncated stream. A terminal record cannot guarantee delivery
if the output sink fails while writing or flushing it; the process then fails.

`--all` refuses `--resume-after`: caller-supplied cursors do not prove coverage
of an earlier prefix. The existing single-page mode and explicit cursor
continuation remain available unchanged. This sweep does not repair storage,
verify graph edges or enumerate orphan files.

The sweep uses `OneNode::begin_selected_object_scrub_local_in` to retain one
authenticated selection for its entire request. Ref membership and object
selection are materialized once; every page still authenticates current
repository authority before and after its native object reads. A changed head
refuses even if its selected object identities happen to be identical. The
session never caches object health: newly damaged bytes remain detectable.

`SelectedObjectScrubSession::next_page` preserves the original request and
absolute deadline. Its payload allowance may be tightened, not widened, for a
sweep's remaining cumulative budget. A failed or interrupted page makes the
session unusable rather than resetting its cursor or minting a fresh budget.
The session owns no write authority or retention pin. Its per-page reports
cannot certify an unobserved prefix; only the CLI's completed full-sweep
accounting and successful shutdown permit the terminal receipt.

## Referenced LFS payload scrub

`fg scrub lfs` inventories multiple missing, damaged or otherwise unverifiable
LFS payloads in one bounded operation:

```sh
frankengit scrub lfs /srv/node "$TENANT_ID" "$REPOSITORY_ID" \
  --trusted-local --lfs-root /srv/lfs \
  --object-format sha256 --max-findings 100
```

The custody root must already exist and satisfy the private local artifact
store's path and ownership requirements. The command does not create or repair
it. The API is
`OneNode::audit_selected_lfs_local_in`, with `LfsAuditQuery` and
`SelectedLfsAudit` in `source_retrieval::integrity::scrub::lfs`.
This interface is available on Unix and requires authorization to inspect the
entire repository, including hidden objects and retained admitted history.
It is not a remotely filtered disclosure endpoint.

The operation selects the authenticated native closure once and streams each
selected native object through its identity and payload-commitment checks.
Only verified native blob bytes can supply LFS pointers. Pointer recognition
shares the receive admission classifier, including legacy version candidates,
leading whitespace and extension-before-version forms. The strict native
profile still accepts only supported canonical, extension-free pointers.
Client-recognizable unsupported syntax becomes a finding; it cannot silently
disappear from the inventory.

Each unique supported LFS object is verified in the selected repository's
actual incarnation and custody namespace. Presence of a file with the expected
name is insufficient: framing, scope, exact size and the full SHA-256 must
verify. Reads stream into a sink without copying complete payloads to a
temporary file. Duplicate pointers with the same identity are checked once.
Conflicting size declarations become findings and prevent a complete pointer
inventory. The per-object size cap applies to every declaration, including
conflicting declarations, before deduplication.

Unlike the all-or-error `fg lfs verify` command, this scrub continues after an
individual object failure until it reaches its finding ceiling or exhausts the
selection. Stable finding codes distinguish native-object verification or
framing failures, unsupported or conflicting pointers, and missing or
unverifiable LFS payloads. They identify the native pointer object and, when
known, the LFS identity. A finding is an observation of failed verification, not
necessarily a diagnosis of corruption.

### Coverage and exit status

The `repository_lfs_scrub` receipt keeps three distinct statements:

- `complete`: the bounded scan reached the end without finding-limit
  truncation.
- `pointer_inventory_complete`: all selected native bytes needed for pointer
  discovery were verified and every recognized pointer was supported and
  unambiguous.
- `healthy` and `all_referenced_lfs_payloads_verified`: the scan and pointer
  inventory are complete, and no finding remains.

A complete scan can still report missing payloads. A native object that cannot
be read or verified makes the pointer inventory incomplete, since it might
conceal another pointer. A clean suffix or a clean subset cannot certify the
whole selection. The receipt includes selected, attempted and verified object
counts, payload accounting, findings, the exact selected head and incarnation,
and whether coverage was complete.

Exit 0 requires healthy complete coverage. Exit 3 means findings were observed,
including a scan stopped at its finding ceiling. Exit 4 is reserved for
incomplete coverage without findings. Exit 2 means invalid input, an authority,
request or resource refusal, unsafe custody root, shutdown failure, or output
failure. No receipt is emitted before exact-head revalidation and successful
node shutdown. Failed output delivery also fails the command.

`--expected-head` accepts the native snapshot token, and
`--expected-generation` optionally pins its generation. Authority movement
during the operation refuses the receipt, even if object identities are
unchanged. The `fg lfs inventory` head-body SHA-256 is a different label; do not
pass it as a native snapshot token.

### Bounds

The limits are independent; increasing one never increases another.

| Option | Default | Maximum |
| --- | ---: | ---: |
| `--max-selected-objects` | 1,000,000 | 1,000,000 |
| `--max-lfs-objects` | 4,096 | 1,000,000 |
| `--max-findings` | 100 | 1,000 |
| `--max-native-bytes` | 4 GiB | 1 TiB |
| `--max-object-bytes` | 32 MiB | 1 TiB |
| `--max-lfs-object-bytes` | 512 MiB | 512 MiB |
| `--max-lfs-bytes` | 16 GiB | 1 TiB |
| `--timeout-secs` | 300 seconds | 86,400 seconds |

Native payload accounting reserves a bounded object length before its body
read, including reads that subsequently fail verification. LFS payload
accounting reserves each unique declared size before custody verification.
These are conservative work bounds, not a measurement of physical storage I/O.
Exhausting an aggregate budget is a typed refusal, not a successful partial
certificate. A native object over the node's per-object read ceiling becomes
an unverifiable-object finding and prevents complete pointer discovery.

One inherited request and one cooperative operation deadline cover selection,
native reads, LFS verification and final authority authentication. An optional
global command timeout can narrow that deadline. Chunk-boundary cancellation
cannot interrupt an OS read until the read returns.

The LFS scrub has no cursor, `--all`, or native page/sweep options. Re-run it
with sufficient bounds after restoring custody or resolving findings. It
does not repair or delete objects, inspect physical orphans, prove native graph
connectivity, install retention roots, or authorize garbage collection.
