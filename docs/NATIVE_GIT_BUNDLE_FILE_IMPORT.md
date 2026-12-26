# Native file-backed full-bundle import and fetch

`fg bundle import --file-backed` imports a self-contained Git bundle into an
initialized FrankenGit node while keeping large blob bodies in private files.
It uses the native bundle, pack, delta and typed graph validators, followed by
the same atomic source-import admission and authority publication as other
native imports. `fg bundle fetch --file-backed` uses the same bounded custody to
select and update existing refs with explicit exact-old mappings. No external
Git executable participates.

## Import a full bundle

Initialize the destination in the bundle's hash format. The following SHA-256
example permits a 512 MiB input, 1 GiB of expanded bodies, 256 MiB individual
blobs and 1 MiB individual metadata bodies:

```bash
frankengit init "$DESTINATION_ROOT" "$TENANT" "$REPOSITORY" sha256
printf '%s' 'full-transfer-001' | fg bundle import \
  "$DESTINATION_ROOT" "$TENANT" "$REPOSITORY" source.bundle \
  --file-backed --trusted-local --object-format sha256 \
  --principal "$PRINCIPAL" --key-stdin \
  --max-input-mib 512 --max-expanded-mib 1024 \
  --max-object-mib 1 --max-blob-mib 256 --timeout-secs 600
```

Use `sha1` for a SHA-1 repository. The command is a trusted-local operator
surface. Its Unix input must be a nonempty ordinary file with non-symlink path
components, held stable under the operator's control. One descriptor is used
throughout, and its identity/version is checked at completed source EOF.
Scratch is created privately under the node's existing fabric staging directory;
there is no caller-supplied scratch path or reuse of a previous process's files.

Every advertised direct reference is an expected-absent creation. All updates
belong to one atomic transaction. Any existing destination name refuses the
whole update, even if it already points at the same object. A HEAD advertisement
does not change destination HEAD configuration. Current policy, exact leases
and authenticated authority checks still decide admission.

This profile accepts full V2/SHA-1 and V3 native bundles, internal OFS and REF
deltas, and forward REF bases. Large blob bases/results use chunked scratch
reads; delta programs and commit/tree/tag bodies retain their bounded allocation
profile. Prerequisites, external delta bases, filtered bundles and implicit force
remain unsupported. Missing objects cannot be borrowed from destination storage.
Every supplied object is verified; only the selected reference closure and its
required transport delta bases are staged for admission. Gitlinks remain external
repository dependencies.

For prerequisite-aware reception, use [`sync-import --file-backed`](INCREMENTAL_GIT_BUNDLES.md#file-backed-incremental-import)
or [`fetch --file-backed --incremental`](INCREMENTAL_GIT_BUNDLES.md#fetch-selected-refs-from-an-incremental-bundle).
Both authenticate the complete declared original closure under a separate byte
allowance and bind that evidence to the selecting authority head. Full import
and the default mapped-fetch profile continue to require their native dependencies
in the input.

## Fetch into selected destinations

Use `fetch --file-backed` for repeatable offline updates, including repositories
with blobs larger than the buffered intake limit. Supply each advertised source,
destination, and exact expected old tip explicitly:

```bash
printf '%s' 'mapped-update-002' | fg bundle fetch \
  "$DESTINATION_ROOT" "$TENANT" "$REPOSITORY" updated.bundle \
  --file-backed --trusted-local --object-format sha256 \
  --principal "$PRINCIPAL" --key-stdin \
  --map refs/heads/main refs/remotes/upstream/main "$EXPECTED_OLD" \
  --map refs/heads/main refs/heads/review absent \
  --max-input-mib 512 --max-expanded-mib 1024 \
  --max-object-mib 1 --max-blob-mib 256 --timeout-secs 600
```

For a first fetch into an absent destination, use `absent` instead of an object
ID. For an existing destination, use its exact native-format tip, such as the
`tip` returned by `fg refs`. One source can feed multiple destinations. Duplicate
destinations are refused. `--map-hex` accepts complete hexadecimal byte pairs for
source and destination names, preserving non-UTF-8 refs.

All mappings belong to one atomic transaction. Branches and remote-tracking refs
must target commits, including absent and already-equal destinations. Existing
tips must be ancestors through authenticated native commit-parent edges; every
parent of a merge can participate. Presence in a tree or in the pack is not
ancestry. Tags may be created or reasserted at the same ID, but never overwritten.
There is no force, wildcard, prune, implicit old-tip lookup, or HEAD rewrite.

The full artifact is verified, including unselected objects. Only the mapped
native closures and transport delta bases needed to reconstruct them are staged.
Unselected advertisements do not become updates, and exclusive unselected
objects are not placed in the destination. Missing dependencies cannot be
borrowed from existing destination objects. Hidden destinations are checked
before payload intake; current hidden-ref policy, authenticated principal facts,
protection and exact-old leases are checked again during ordinary admission.

Header-record limits and destination-command limits are independent: one header
record can feed several destinations, and a single mapping can select from a
larger advertisement. Mapping count remains bounded by ordinary atomic admission
and receive-command limits. The additional commit-ancestry walk shares one finite
work allowance across the entire batch; it reads authenticated metadata without
buffering blob bodies.

The output uses the existing `git_bundle_fetch` receipt. Buffered and file-backed
fetch share the canonical destination/expected-old/new identity, including
reordered mappings. An exact retry can recover the same committed or refused
terminal decision across profiles before fresh payload, serving, and quota
checks. A bounded semantic header still has to identify the operation; recovery
does not verify its body anew.

Embedding callers use `OneNode::fetch_full_git_bundle_reader_durable_in` or
`fetch_full_git_bundle_reader_controlled_in`, passing `BundleRefMapping` values
and the same `StreamBundleImportQuery` described below. The full source supplies
all candidate and ancestry bytes. The source-import admission path therefore
does not borrow a previous head's object evidence; it can replan after an
unrelated head advance while rechecking current leases and policy.

For an incremental artifact, add `--incremental` and its independent
`--max-original-mib` allowance. The [incremental mapped-fetch profile](INCREMENTAL_GIT_BUNDLES.md#fetch-selected-refs-from-an-incremental-bundle)
uses the same mappings, receipt, fast-forward rules and tag protections, while
borrowing only physically verified declared prerequisite history. Its evidence
is bound to the selecting authority head. When another transaction is published
first, the declared prerequisites, destinations and leases are checked again at
the newer head. The ordinary profile above continues to refuse prerequisites and
external delta bases.

## Independent limits

| Option | Default | Accepted range and scope |
| --- | --- | --- |
| `--max-input-mib` | 128 | 1..1048576 MiB for the whole bundle and pack input |
| `--max-expanded-mib` | 128 | 1..1048576 MiB for aggregate expanded object bodies |
| `--max-blob-mib` | 32 | 1..1048576 MiB for each streamed blob, including blob delta bases/results |
| `--max-object-mib` | 32 | 1..32 MiB for buffered metadata and delta programs |
| `--max-objects` | 100000 | 1..1000000 included objects and bounded inventory entries |
| `--max-refs` | 4096 | 1..4096 header records, including optional HEAD |
| `--max-edges` | 134217728 | 1..134217728 links between objects: tree entries, parents, trees of commits, tag targets |
| `--timeout-secs` | 300 | 1..86400 seconds of native processing; an explicit global timeout can narrow it |

Exact stdin credentials are collected before installing cooperative cancellation
handlers and starting the native-processing timeout. The preliminary stdin read
retains ordinary process signal behavior. The timeout then covers source opening,
node opening, verification, staging and admission.

The work for deltas has no option of its own. It follows `--max-expanded-mib` and
`--max-objects`: four bytes of copying for each byte of content that the limit
allows, plus one step for each object and pass. Six real histories with 4 to 187
GiB of content needed between 0.8 and 2 bytes for each byte. Before
frankengit-48u0z the limit was 256 MiB whatever the content, and ordinary
histories from about 130 MiB of content upwards were refused. It is never less
than those 256 MiB, because an incremental bundle can build on large files that
the repository has already and that `--max-expanded-mib` does not count.

A history has many more links than objects: 13 to 77 for each object in seven
repositories that were counted. The whole import accepts the same 134,217,728 as
the option, and each takes 8 bytes of memory while the graph is checked. An
incremental import also reads the links of the borrowed history and keeps about
40 bytes for each.

An import takes about a minute for each GiB of content on a local disk, so a
large history needs a larger `--timeout-secs` too.

Raising the blob limit does not raise metadata, aggregate bytes, graph work or
delta resolution work. Only the decompression steps for one blob grow with it:
they stay at 16 for each byte that the limit allows, so a blob within the limit is
read whatever it holds. The steps for a whole bundle are bounded by its length, at
about three for each bit. These are independent resource ceilings, not a promise
about total process RSS or every possible delta layout.

A refusal by one of these limits names its option. For a blob it also gives the
value that is enough:

```text
bundle_pack: a file of 94371840 bytes is larger than the 32 MiB that --max-blob-mib allows; it needs --max-blob-mib 90
```

Allow disk space for verified scratch plus private staged objects during
preparation. A blob over 256 KiB is authenticated through bounded chunks and
synced alone. Smaller blobs, commits,
trees and tags are read whole and synced together in groups of at most 1,024
objects and 4 MiB; a single larger metadata body forms its own group. A group of
64 objects or more is one segment file, as for a push. Each group is read back
and checked against its original commitments before it gets a permanent name.

Embedding callers use `StreamBundleImportQuery` and
`OneNode::import_full_git_bundle_reader_durable_in`, or its controlled variant
with a sticky cancellation probe. Configure `NodeConfig::with_bundle_import_blob_limit`
to permit larger imported blobs. This setting does not widen receive-pack,
metadata parsing, source browsing or selected-pack serving limits. The node
intersects each query with its configured policy. Callers retain responsibility
for their reader's blocking I/O and source stability.

## Private custody, publication and retry

Verification retains the original authenticated object inventory and span
checksums. Each selected blob is independently checked against its native ID and
the fabric's registered strong payload commitment while it is streamed into a
private synced file. The owner retains the original envelope and file identity.
Later publication reauthenticates that original custody; a substituted
self-consistent file or a healthy permanent copy cannot repair a corrupt private
candidate. Existing immutable names are compared with bounded reads.

Raw verification scratch is removed before admission starts. Private object
custody is linked into permanent storage only when ordinary admission prepares
a commit, and durability precedes its authority-head CAS. A canonical refusal
before commit preparation abandons the private objects. A failure after placement
starts, or a lost CAS followed by refusal, can leave unreferenced immutable
objects; their existence does not establish repository authority.

The output is the existing `git_bundle_import` JSON receipt. Exit 0 means a
committed terminal decision, 3 means a canonical refusal, and 2 means an input,
infrastructure, output or cleanup failure. A returned terminal decision remains
authoritative if later shutdown or receipt output fails. When no terminal outcome
is available, retry the original semantic commands and exact key or use
`fg outcome`; an error does not prove non-commit. The one exception says so
itself: `not decided: ...; no refs were changed` means that
[other transactions were published during every check](NATIVE_GIT_BUNDLES.md#when-another-transaction-is-published-first).

Buffered and file-backed imports share semantic transaction identity. The same
principal, exact key and advertised command set recover the same terminal result
before fresh payload, quota or serving gates. Reordered advertisements or a
different encoding of the same native commands do not create another operation.
The bounded semantic header still has to parse. Recovery of a known decision is
not a fresh verification of the artifact body. Stdin keys preserve exact bytes,
including newlines, and receipts never print the key.

## Preserve verified compression for later transfers

Eligible full and incremental file-backed imports and mapped fetches retain the
original verified pack in the node's existing received-pack cache. Git serving
can reuse those compressed entries, and streaming bundle exports can request
them with [`--reuse-verified-packs`](NATIVE_GIT_BUNDLE_REUSE.md). This is optional
representation custody; the default deterministic export bytes and ordinary
import decision do not change.

Capture tees the actual native verification read and requires its exact EOF,
native trailer and full-byte SHA-256 receipt. Every captured raw member must
belong to the selected upload, and its strong payload commitment must match the
actual staged metadata or streamed blob. A mapped subset with extra raw entries
skips capture without placing those extras. Incremental prerequisite bodies
remain borrowed originals, with their existing basis and visibility checks.

The shared cache reserves raw bytes and metadata before allocation. The original
pack must fit the configured per-representation ceiling (64 MiB by default) and available cache budget;
the optional resident reparse also keeps the existing object and inflation
bounds. A larger streamed blob or any other ineligible representation still
imports through ordinary file custody. Zero cache capacity disables capture.
Pending representations activate only after verification scratch cleanup and
all final immutable placement/collision checks. Failed validation, cancellation
or pre-publication refusal releases them. Disposable cache failure is a miss;
source, staging, cleanup and authority errors retain their normal meaning.

The source file can be removed after successful import. A fresh node must
revalidate persisted pack custody against canonical objects before reusing it;
this does not promise pack-proportional cold-open performance. See the complete
[received-pack contract](VERIFIED_RECEIVED_PACK_REUSE.md#capture-from-file-backed-full-and-incremental-bundles)
for selection, thin-base, reservation and restart details.

## Focused validation targets

These commands select the regression coverage; listing them is not a claim that
a particular checkout has run them successfully. Use the pinned repository
toolchain and the repository's normal build runner:

```bash
cargo test --locked -p fgit-pack --test full_bundle
cargo test --locked -p fgit-object-fabric --lib local::synced_blob
cargo test --locked -p fgit-node --lib source_retrieval::integrity::bundle_verify::file::tests::import_tests
cargo test --locked -p fgit-node --lib treefs_workspace::full_bundle::tests::file_import_tests
cargo test --locked -p fgit-node --lib treefs_workspace::full_bundle::tests::file_fetch_tests
cargo test --locked -p fgit-node --test file_bundle_pack_reuse
cargo test --locked -p fgit-cli --bin fg bundle::stream_import
cargo test --locked -p fgit-cli --bin fg bundle::fetch::file_backed
cargo test --locked -p fgit-cli --test bundle_stream_export_large_blobs -- --test-threads=1
```

The cases cover both native hash formats, real file readers and node reopen,
internal blob deltas, exact closure selection, corrupt/missing typed dependencies,
limits, source or scratch substitution, cancellation during private staging,
same-key retry, atomic name collisions and cleanup. The process fixture uses a
real 33 MiB blob with an empty `PATH`, verifies the actual imported node's exact
closure and streamed body, and compares receipts across both import profiles.
Mapped-fetch cases add selective placement, a real large-blob branch update,
raw-byte fanout, exact-old atomic refusal, native fast-forward refusal, and
cross-profile terminal recovery. Node tests also cover a second-parent ancestor,
independent header/command limits, authenticated policy evidence, source changes,
and cancellation after private staging has begun.
The dedicated pack-custody target additionally compares original compressed
bytes after warm and cold serving, exercises both full and incremental/mapped
intake, and checks fallback, cancellation/retry and source-replacement twins.
An actual staged-payload corruption twin verifies that unchanged source evidence
cannot authorize a changed private candidate or activate its raw pack.
