# Local source import layouts and size profiles

`fg import` uses bounded disk-backed quarantine for reachable native object
bodies. The complete required-kind graph validates before the first fabric
placement. Exact spool bytes are re-identified before immutable placement;
source object paths are never reread after validation. Ref publication still
uses the original sealed admission and authority-head compare-and-swap path.

For repeatable updates to an existing repository, supply explicit source,
destination and expected-old mappings to the same command. The
[mapped local fetch guide](LOCAL_GIT_FETCH.md) covers fast-forward tracking refs,
atomic multiple-ref updates, immutable tags and original-key recovery. With no
mappings, the initial-import behavior and receipt stay unchanged.

## Bare repositories, checkouts and linked worktrees

The source argument accepts a bare Git directory, a checkout with a `.git`
directory, or a checkout with a `gitdir: <path>` file. This includes Git's
separate administrative directories and linked worktrees; the administrative
directory itself is also an accepted source. The importer follows the
[Git repository layout](https://git-scm.com/docs/gitrepository-layout) and
[worktree ref rules](https://git-scm.com/docs/git-worktree):

| Input | Read from |
| --- | --- |
| `HEAD` | The selected worktree's administrative directory |
| Loose objects and native `.idx`/`.pack` pairs | The shared directory's `objects/` and its bounded local alternates on Unix |
| Ordinary loose refs and `packed-refs` | The shared directory |
| `refs/bisect/`, `refs/rewritten/`, `refs/worktree/` | The selected worktree's administrative directory |

A `gitdir:` path is relative to the directory containing the gitfile unless
absolute. An optional `commondir` path is relative to the administrative
directory unless absolute. Paths are literal, including spaces and native
non-UTF-8 path bytes on Unix. No shell, environment variable, tilde, hook, or
configuration expansion runs. The destination's configured object format
continues to determine native identity verification. Shared repository config
and worktree config are not executed or used to add object sources.

For example, a worktree created by `git worktree add ../feature-checkout feature`
can be imported directly:

```sh
frankengit import ./fgit-data \
  11111111111111111111111111111111 \
  22222222222222222222222222222222 \
  33333333333333333333333333333333 \
  import-feature-checkout ../feature-checkout --json
```

This imports the repository's shared refs and the selected worktree's
private refs, not just the checked-out branch. Other worktrees' private
refs do not become source refs. The same ref-count budget covers shared and
private refs. Initial import requires a symbolic branch HEAD. [Mapped fetch](LOCAL_GIT_FETCH.md)
also accepts a detached source and can select the worktree's exact HEAD commit. Import changes destination refs only, so choose the
destination's initial branch as described below.

### Symbolic refs become direct snapshot refs

An ordinary checkout can contain `refs/remotes/origin/HEAD` pointing to
`refs/remotes/origin/main`. Import resolves these aliases, including bounded
alias chains, after selecting the complete source namespace. Loose refs override
same-name packed refs, and linked worktrees resolve against their own private
ref namespaces together with the shared refs. An alias cannot cause a read from
another worktree, a pseudoref such as `FETCH_HEAD`, or a filesystem path.

Each imported alias becomes an independent **direct ref at the resolved native
object ID**. Later changes to its source target do not move the destination's
alias. This is a snapshot import; it does not create persistent symbolic refs
in canonical state. Replacing source aliases with those same direct IDs leaves
the imported ref map and sealed retry identity unchanged. Source and destination
`HEAD` retain their separate rules below.

Every target must be a canonical `refs/` name present in the selected namespace.
Missing targets, cycles and chains over 32 aliases refuse the complete import
before object placement. All aliases count toward the existing ref-count
ceiling. Packed ref names and symbolic targets preserve their exact Git name bytes,
including non-UTF-8 names. On Unix, loose ref filenames preserve the same bytes,
so packing or unpacking a ref leaves its import identity unchanged.
Other hosts refuse loose filenames that cannot be represented as UTF-8 rather
than replacing bytes. Packed names do not need to be representable as local
filenames. The same Git name and resource limits apply to all representations.
A direct loose ref keeps its native hex-line byte bound; a symbolic
line may contain `ref: `, at most 1,024 target-name bytes, and one final LF. The
same caller cancellation control covers file reads and every resolution step.
Normal target-kind validation still applies to the resulting refs: a symbolic
`refs/heads/*` alias cannot make a blob, tree or annotated tag a branch tip.

Each gitfile and commondir is limited to 16 KiB and one nonempty path; a path is
limited to 256 components. LF, CRLF, or no terminal newline is accepted. NULs,
embedded newlines, symlinks in source-selected directory paths, nonregular
control files, self-reference and chained commondir files
refuse before object placement. Directory indirection does not weaken object,
pack, ref, graph, or caller cancellation limits.

Keep the source stable during import. After the reachable graph verifies and
before placement, the importer resolves the source directory again and compares
its HEAD target and selected ref names and IDs with those used to validate the
graph. This applies to bare repositories, ordinary checkouts and linked
worktrees. The same check compares any gitfile and commondir. On Unix it also
checks the complete pinned inventory of object directories, `info` directories,
and exact alternates control bytes and file identities. If the observations differ, retry once the
source is stable. Writers can still change the source between or after these
observations. Placement reads object bytes from the verified quarantine.
Equivalent source paths and control-file spellings used in separate completed
attempts do not change transaction identity or the original idempotency result.

## Shared and reference clones

On Unix, local repositories created by `git clone --shared` or `git clone
--reference` can be imported or fetched directly. The importer follows local
`objects/info/alternates` files recursively using the same native loose-object
and `.idx`/`.pack` decoders. No extra command option is needed. The resulting
validated closure is copied into destination custody, so a successful import
does not depend on the continued presence of the borrower or donor repositories.

Each alternates entry is one literal object-directory path. Relative paths are
resolved from the object directory containing `info/alternates`; absolute paths
are accepted. Blank lines and lines starting with `#` are ignored. Git's quoted
path spelling supports C escapes and three-digit octal byte escapes, including
native non-UTF-8 bytes. Invalid quoting, NULs, URL entries, missing donors,
non-directory donors and symlinks refuse the attempt. Literal whitespace is
preserved; a trailing CR is part of an alternate path. No shell, tilde,
environment-variable or configuration expansion runs. `GIT_ALTERNATE_OBJECT_DIRECTORIES`
and `http-alternates` are not consulted, and no network requests are issued.

The primary object directory is searched first, then alternates in first-seen
depth-first order. Within each directory a loose object precedes its indexed
packs. A selected corrupt object or pack causes a refusal; it cannot be masked
by another copy in a later donor. Normalized duplicate paths and cycles are
visited once. Only the selected source repository contributes refs and HEAD;
donor refs cannot enter the import or change a mapped fetch's destinations.

| Resource | Bound across one source inventory |
| --- | --- |
| Distinct object directories, including the primary | 64 |
| First-seen alternate depth, with the primary at depth zero | 8 |
| One alternates file | 16 KiB |
| All alternates control bytes retained for an observation | 256 KiB |
| Native pack/index pairs | 128 |
| All native index bytes | 64 MiB |
| Entries scanned across all pack directories | 1,000,000 |

Existing total-object, expanded-byte, compressed-pack-input, decoder and delta
work limits cover the whole operation. Adding another donor never creates a new
decoder-work allowance or body budget. Discovery, every read, validation and
pre-placement revalidation use the original caller cancellation control.

The importer retains open descriptors for every selected object directory,
existing `info` directory and alternates file until graph validation is complete.
Before promoting quarantine bytes it checks their device/inode identities and
the exact control contents, including newly introduced or removed controls.
Changed controls are refused before following new donor paths. Keep all source
repositories stable during the operation: these checks detect differing
observations but do not provide hostile-host filesystem snapshot isolation.
Non-Unix hosts retain the typed `ObjectAlternatesUnsupported` refusal until
equivalent directory and control-file identity pinning is available.

## Reachable-object byte profiles

The default reachable-body ceiling remains **512 MiB**. A trusted local operator
may explicitly choose a ceiling from 1 to 1,048,576 MiB:

```sh
frankengit import ./fgit-data \
  11111111111111111111111111111111 \
  22222222222222222222222222222222 \
  33333333333333333333333333333333 \
  migration-20261016 ./source.git --max-expanded-mib 1024 --json
```

The principal and idempotency key have their existing trusted-local semantics.
The byte limit does not become part of transaction identity: equivalent source
refs retried under another sufficient profile resolve the same terminal result.
A smaller limit can refuse before publication and leaves canonical refs unchanged.
An interruption during publication remains ambiguous; recover using `fg outcome`
or the original source and key, rather than assuming rollback.

`--max-expanded-mib` bounds the sum of the reachable bodies. The directory
importer still buffers each object under a separate **32 MiB** ceiling.
If the refusal says `object exceeds 33554432-byte limit`, increasing the
total allowance alone cannot admit that object.

For an oversized **blob** in a self-contained full bundle, use
[file-backed bundle import](NATIVE_GIT_BUNDLE_FILE_IMPORT.md). For example,
with an initialized SHA-1 destination and absent destination refs, this
allows individual blobs up to 64 MiB while retaining the metadata limit.

```bash
env fg bundle import "$NODE_ROOT" "$TENANT_HEX" "$REPOSITORY_HEX" source.bundle \
  --file-backed --trusted-local --object-format sha1 --principal "$PRINCIPAL_HEX" \
  --idempotency-key "$BUNDLE_KEY" --max-blob-mib 64
```

Use the destination's actual object format and a key for this bundle operation.
Check the advertised ref set first. For existing destinations use the mapped
fetch procedure in the bundle guide. The blob allowance cannot admit oversized
trees, tags or commits. A later [scoped index build](SCOPED_INDEX_COMMAND.md#when-one-selected-blob-exceeds-the-local-storage-allowance)
has its own storage allowance.

Directory import reserves one finite deadline/poll/cost allowance before source I/O,
using the existing receive work-scaling policy. `--timeout-secs` is a strict
wall-clock ceiling, not a base that the larger profile extends. No phase mints a
replacement context. The library exposes `import_request_context_with_byte_limit`
and `import_loose_git_directory_with_byte_limit_durable_in`; callers pass the same
byte ceiling to both, and smaller or cancelled caller contexts are still honored.

Packed sources use private disk custody too, and each pack is **streamed**
(frankengit-855v): it is never read whole into memory. One pass inflates each
member in turn and binds it to its idx row, by offset and, for version 2 indexes, CRC. Import also accepts the
unversioned index written by Git with `pack.indexVersion=1`. Its rows carry
32-bit offsets and native IDs. The importer verifies its checksum, fanout,
ID order, exact pack-member offsets, pack trailer and every reconstructed ID. A base member
is verified against its idx identity and spooled at once. A delta whose base is
already reconstructed is resolved at once, from the spooled and re-identified
base. Any other delta program, such as a REF_DELTA written before its base,
waits in a separate unverified spool. It is resolved after the trailer is
authenticated against the idx, in bounded passes that never fetch an outside
base. Resident memory is one inflated member, or one delta base, program and
result, whatever the pack size. Each verified pack retains offsets and native
types, never a map of resident bodies. A pack installs nothing unless all of
it verifies.

Git's [incremental multi-pack-index layout](https://git-scm.com/docs/multi-pack-index)
adds an `objects/pack/multi-pack-index.d/` directory alongside the ordinary
`.idx`/`.pack` pairs. Import accepts this exact name only as a real directory,
and skips its contents without traversing, reading or trusting them. A stale,
corrupt or incomplete MIDX chain therefore does not prevent import when the
ordinary pairs contain a valid reachable graph. Ordinary index/pack validation,
including checksum, CRC, native-identity and resource-bound checks, is unchanged;
MIDX files cannot replace a missing index or pack. Other directories, symlinks (including
one named `multi-pack-index.d`), and unsupported file types retain their typed
refusals. The existing flat `multi-pack-index` file remains disposable too.

Cumulative inflated and retained native bytes are bounded by the selected
import profile. One reconstruction-work witness spans every pack, so opening
another pack never renews its delta-work allowance. That allowance follows the
profile too (frankengit-kxew): twice its bytes plus one unit per object. Each
member is reconstructed once and charged its base and result bytes. The former
fixed 256 MiB refused ordinary histories whose deltas fit the profile. Every decoded member
counts, including members not reachable from the selected refs. Compressed pack
input, per pack and in total, is bounded by **twice the selected profile, never
less than 128 MiB**: 1 GiB under the default 512 MiB profile. A pack whose
objects fit the profile exceeds it only through framing and DEFLATE expansion
of incompressible members. Independent limits remain: 64 MiB per `.idx` file,
64 MiB of indexes in total, the existing per-object limit, finite object and ref
counts, and 134,217,728 links between objects (tree entries, parents, trees of
commits and tag targets), the same number as for a push and every other command.
Before frankengit-p95tk it was 4,000,000. The 1 TiB ceiling is an operator bound, not a
tested repository-size guarantee.

Quarantine uses one reachable-closure file plus at most one private file per
loaded pack (the existing maximum is 128 packs), never one file per object.
A pack with deltas that must wait for their base also holds one transient
program file while it loads.
Packed custody closes before placement starts. On Unix each exclusive 0600 file
is unlinked before payload writes; the owned descriptor survives until cleanup.
An interruption between creation and unlink can leave an empty name. Other
platforms remove exclusive filenames on normal cleanup without claiming crash
cleanup or isolation from a malicious local host. Scratch custody is not a
backup, resumable import or durability receipt. Disk exhaustion, damaged retained
bytes and failed cleanup refuse rather than publishing partially verified data.

## HEAD and the default branch

As on a Git server, a repository's HEAD is fixed when it is created.
`fg init` stages an unborn HEAD naming `refs/heads/main`.
`fg init ... --initial-branch <name>` names `refs/heads/<name>` instead, as
`git init -b` does. Import and push publish refs only and never change HEAD. A
source whose default branch is not `main` should therefore be imported into a
repository initialized with that branch, or clones of it check nothing out:

```sh
frankengit init ./fgit-data 11111111111111111111111111111111 22222222222222222222222222222222 \
  --initial-branch trunk
```

The name is a short branch name. It is checked more strictly than
`git init -b` checks it: `HEAD` and a leading `-` are refused, as `git branch`
refuses them, and a `refs/` prefix is refused rather than nested under
`refs/heads/`.

`--initial-branch` is refused together with `--creation-idempotency-key`. The
creation record does not seal the branch, so a retry could not detect a changed
one. A HEAD that names a branch which does not exist yet is served as upstream
serves it: no HEAD line in protocol v0, and `unborn HEAD symref-target:` in v2.

## Executable coverage

```sh
cargo test -p fgit-node --lib loose_import:: -- --test-threads=2
cargo test -p fgit-node --test packed_import worktrees:: -- --test-threads=2
cargo test -p fgit-node --test import_symbolic_refs -- --test-threads=2
cargo test -p fgit-node --test local_alternate_sources -- --test-threads=2
cargo test -p fgit-cli --bin fg import_command:: -- --test-threads=2
cargo test -p fgit-node --test large_loose_import -- --test-threads=1
FG_BIN=/path/to/fg bash scripts/e2e/suites/admission/import_profiles.sh
FG_BIN=/path/to/fg bash scripts/e2e/suites/admission/import_recovery.sh
```

The large integration target contains a 288 MiB default-profile round trip and
an explicit-profile 576 MiB round trip. Both use real durable admission, remove
the source directory, reopen the node, and re-verify exact native objects and refs.
The binary suite pairs a 1 MiB refusal with a 4 MiB admission for the same 2 MiB
source in SHA-1 and SHA-256, then checks larger-profile and default-profile replay
and source-free outcome recovery. Test presence is not a completed batch gate;
executed results remain revision-bound.

The worktree cases cover SHA-1 and SHA-256 loose, mixed and delta-packed sources,
the selected private ref namespaces and HEAD, exact stored native objects,
unchanged retry identity, and cold reopen after source removal. Malformed,
oversized, cyclic and symlinked directory controls, changed source controls and
refs and cancellation have refusal cases.

Alternate-source cases cover shared loose and real delta-packed SHA-1/SHA-256
histories, mapped fetch, exact aggregate body boundaries, duplicate and cyclic
donors, C-quoted paths, bounded depth and source counts, corrupt preferred copies,
and cold reopen after both borrower and donors are removed. Module tests cover
native path bytes, aggregate control-byte boundaries, changed control bytes,
same-content inode substitution, directory substitution and sticky cancellation.
These are authored cases; test execution remains revision-bound.

Symbolic-ref cases cover both native hash domains, packed/loose overrides,
selected-worktree private refs, exact alias-depth boundaries, typed cycle and
missing-target refusals, per-file bounds and cancellation. Durable import tests
compare alias and direct-ref retries, remove the original source, reopen the
node and export the exact snapshot into a fresh node. These are authored cases;
their execution must be reported separately at the tested source revision.

The raw-name cases also cover exact source revalidation, unchanged transaction
identity after repacking, cancellation before publication, duplicate and invalid
name refusals, source deletion, full-bundle byte preservation and source-free
outcome recovery in both Git hash formats. These cases are checked in but require
execution on the source revision being qualified.

## Packed-source regression campaign

```sh
cargo test -p fgit-node --test packed_import incremental_midx:: -- --test-threads=2
FG_BIN=/path/to/fg bash scripts/e2e/suites/admission/packed_import_profiles.sh
FG_BIN=/path/to/fg FG_PACKED_LARGE=1 bash scripts/e2e/suites/admission/packed_import_profiles.sh
```

The default campaign constructs three native packs in each hash format and tests
an insufficient limit, admitted refs, source removal, cold integrity and original
key recovery. The opt-in cases contain 144 MiB of blob payload in three compressed
packs, and 72 MiB of incompressible blobs in ONE git-written pack over the former
64 MiB per-pack wall (frankengit-855v). An optional `FG_PACKED_BASELINE_BIN`
records the pre-custody implementation's 128 MiB refusal of the first, and
`FG_PACKED_SINGLE_BASELINE_BIN` the pre-streaming 64 MiB refusal of the second,
using the identical sources. This script's presence is not evidence
that it has run. The module tests independently exercise disk-custody reuse after
source deletion, complete-pack charging, per-pack bounds, a corrupt later pack,
and preservation of operation-wide reconstruction work.

The incremental-MIDX integration cases compare exact imported refs, closure and
stored object bytes with and without a corrupt accelerator directory in SHA-1
and SHA-256. They also exercise cancellation, the exact native-byte limit,
unchanged retry identity after removing the accelerator, invalid directory/file
kinds, symlinks on Unix, FIFOs on Linux, and pack/index damage with the accelerator
present. Refused attempts leave canonical authority unchanged.
