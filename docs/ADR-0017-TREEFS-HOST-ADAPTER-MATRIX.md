# ADR-0017: D7 TreeFS Host Adapters Are an Explicit Support Matrix

- **Status:** proposed
- **Date:** 2026-08-23
- **Decision owners:** TreeFS and Git-materialization architecture
- **Scope:** plan decision D7 — direct API, sparse-directory, and FrankenFS/FUSE
  host-adapter profiles
- **Binds:** `frankengit-fg026-treefs-y3p`,
  `frankengit-fg052-materializers-gy4`, and `frankengit-fg076-treefs-crash-matrix-mnmu`
- **Spec sections:** plan §§17.1–17.3 and D7; `docs/GIT_TREE_FS.md`
  §§10 and 14; `AGENTS.md` §§3.1–3.3, 4, 5.4, 6, and 9

## Context

TreeFS is a direct, pure-Rust workspace model over an immutable Git tree and a
copy-on-write overlay.  Its direct API is the reference semantics.  The plan
also names two optional host-adapter families: a deterministic sparse
directory for tools which need pathnames, and a FrankenFS/FUSE mount on
supported systems.

At the original 2026-08-23 proposal, the repository had two adjacent, narrower
capabilities:
`SparseManifest` computes the immutable, capability-checked manifest that a
sparse-directory writer must consume, while `UstarArchive` and
`ZipArchive` return deterministic bytes.  Neither writes a host directory,
mounts a filesystem, imports host outputs, or gains authority.  Treating
either as a FUSE or sparse-directory implementation would make fixtures and
preparation formats look like live host proof.

`fgit-treefs` therefore deliberately exposes no FUSE host adapter today. The
original
direct-API crash matrix records FUSE and host import as structurally absent.
The Linux candidate below now has separate real directory/import crash tests
in fgit-runner; FUSE remains absent. The candidate does not silently promote
the earlier structural-absence cells to accepted host-profile evidence.

## Decision (proposed)

1. **Direct TreeFS API is the normative and supported host-independent
   profile.** It is the only profile allowed to define workspace semantics,
   path-capability checks, overlay state, or publication proposals.
2. **Archive bytes and sparse manifests are supported derived products, not
   host adapters.** They are safe to rebuild from their source coordinate and
   must retain their receipts.  A caller may inspect or persist their bytes,
   but neither result authorizes a ref move, a host write, or a filesystem
   scan.
3. **Sparse-directory support requires independent host-profile acceptance.**
   The candidate below consumes the manifest, which is not a substitute for
   the writer. A supported writer owns
   descriptor-relative creation, generated-parent handling, alias tracking,
   symlink refusal, bounds-before-I/O, output reconciliation through the
   manifest, cancellation, and cleanup. A profile without that acceptance
   remains unavailable for a release claim.
4. **No FrankenFS/FUSE mount is currently advertised on any target.** There is
   no first-party unsafe exception, FFI shim, native-library dependency, or
   hidden mount helper.  A missing adapter is not a successful no-op and must
   not be represented as one; consumers use the direct profile or do not offer
   a mount operation.
5. **Future profiles are additive and target-scoped.** A proposed FUSE or
   directory-writer profile must name its target triples, toolchain, exact
   dependency/unsafe/FFI audit, authority boundary, Asupersync region-owned
   lifecycle, cancellation/reap behavior, resource limits before host I/O,
   and a compatibility matrix.  It may not alter direct API semantics.

## Alternatives and why they are rejected

**A. Call `SparseManifest` a sparse-directory adapter.** Rejected: it does not
perform host I/O or output reconciliation.  That label would present a
preparation artifact as live filesystem evidence.

**B. Use a system FUSE helper or native library behind a Rust wrapper.**
Rejected: it contradicts the pure-Rust, no-FFI construction boundary and
creates an unreviewed second lifecycle owner.

**C. Add a mock mount solely to make the FUSE crash matrix execute.** Rejected:
the resulting test would establish mock behavior, not kernel-visible path
security or teardown.  The current structural-absence cells are falsifiable
and name exactly what must change.

**D. Let a host adapter publish workspace output directly.** Rejected: an
adapter is derived and cannot bypass the normal sealed transaction and
authority-head transition.

## Admission evidence for a future host adapter

- A real, safe-only adapter over a declared target matrix, with no alternate
  async runtime or foreign Git/FS helper.
- The `fg026b` path-security corpus exercised through the real mount or real
  directory writer, including traversal, symlink, case/Unicode, and
  capability-denial cases.
- A crash/cancellation matrix covering the newly reachable §14 points, with
  region-owned child/credential/lease cleanup and typed containment failure.
- Receipt linkage to the source authority coordinate and a proof that
  delete-and-rebuild does not change the derived bytes for a fixed profile.
- A dependency-policy row and target/unsafe/FFI audit for every newly admitted
  crate, plus a pinned compatibility evidence row if any external host
  interface is claimed.

## Migration and rollback

The direct API remains stable.  A new adapter is opt-in by explicit profile
and target selection; its cache or host outputs are derived and may be
discarded and rebuilt.  Disabling a profile stops new host work, drains its
region, reaps its resources, and leaves canonical repository state untouched.

## Non-claims

- This ADR does **not** claim that a FUSE mount exists or that the candidate
  sparse-directory implementation has independent batch acceptance.
- It does not claim that archive bytes constitute a working tree or prove
  host-path behavior.
- It does not establish compatibility with a particular kernel, FUSE ABI, or
  upstream Git client.
- `SparseManifest`, USTAR, and ZIP tests establish their declared bounded
  in-repository properties only; they are not live adapter conformance tests.

## Supersession rule

Only an ADR accepted by the TreeFS/materialization owners may add a host
profile.  It must retain direct API normativity, pass the admission evidence
above, and identify the preceding structural-absence test cells that become
real drills.  A convenience wrapper, feature flag, or undocumented helper
cannot supersede this matrix.

## Linux sparse-directory implementation candidate (2026-09-08)

The owner-requested bridge work in `frankengit-audit-treefs-host-zb0q` adds
[`fgit-runner::sparse_workspace`](../crates/fgit-runner/src/sparse_workspace.rs).
It is a concrete directory writer and importer, pending independent batch
verification of the full bead. It does not reopen the FUSE decision or grant
release credit to library tests.

`OneNode::sparse_workspace_manifest_in` supplies the production source
connection: it selects a currently visible ref from authenticated authority,
derives its commit/tree/RCR coordinates, restricts reads to the admitted
closure, and uses the node's existing verified fabric reader and request
checkpoints. Its private ObjectSource cannot be constructed by callers to
pair an unrelated OID with a path grant. The host adapter receives the same
SparseManifest that this method returns. Output remains an ordinary intent
log for admission, with no local-directory authority shortcut.

| Profile | Candidate behavior | Applicability / acceptance |
| --- | --- | --- |
| Direct TreeFS | Existing reference semantics | Host independent |
| Linux sparse directory v2 | Verified manifest to actual files; declared outputs to ordinary TreeFS intents | Linux openat2 and /proc; byte-preserving local filesystem; tests authored for x86_64-unknown-linux-gnu and nightly-2026-08-31; independent batch acceptance pending |
| FrankenFS/FUSE | No adapter | No supported target |

The broker supplies a private 0700 parent directory descriptor and a
`ReservedObligation<SparseDirectoryLease>` from its region. The plan commits
to repository/RCR/commit/tree coordinates, workspace ID, exact input and
output paths, native object identities, modes, and limits. The caller must
reconstruct this plan from authenticated source coordinates when reopening;
the local marker is only a consistency check. It never grants authority.

Creation uses `openat2(BENEATH | NO_SYMLINKS | NO_XDEV)`, exclusive creates,
0600 regular files and 0700 executable files, and distinct inode checks.
Directory creation and cleanup stay relative to owned descriptors. Existing
final/staging names are never overwritten. Files and descendant directories
are synced before a no-replace root rename; parent sync then establishes the
declared durable boundary. A marker-bound interrupted stage can be explicitly
discarded. A crash before its marker exists is an explicit incomplete root
requiring the broker's creation receipt, never a successful no-op.

The completed directory has an exclusive advisory lease. Tools are bounded
trusted processes whose execution/reaping belongs to the runner. Before
import or close, the broker must quiesce them and prevent other principals
from renaming the private parent. This is not a hostile execution boundary.
Import reauthorizes the plan, opens only declared files without following
symlinks, bounds reads before allocation, checks inode/mode/link counts and
mutation metadata, and returns the complete edit log only after all reads
succeed. Read-only input changes refuse. Undeclared outputs never become
edits; cleanup removes them under the declared entry/depth ceiling or reports
containment. A failed cleanup leaves the region obligation unsettled.

Tool output modes map the owner's executable bit to Git's regular/executable
mode. Ordinary umask-dependent group/other permissions are not Git metadata;
the private broker parent still prevents disclosure. Setuid, setgid, sticky
and owner-unreadable modes remain refused.

The profile preserves case and Unicode byte distinctions when the host does;
exclusive creation/alias checks refuse collisions. Host symlink creation,
special files, cross-mount traversal, and shared host hardlinks are
unsupported. The immutable `Arc<SparseManifest>` is shared between runs;
each host workspace copies its input payloads and has private changes. Under
this `sparse_copy` baseline profile, the receipt reports copied bytes and **zero
shared host bytes** (an explicit reflink copy-on-write profile is reported
separately where supported by the host filesystem). Neither profile claims
FUSE performance or million-workspace scale.

Opaque gitlink inputs are a supported extension of the same sparse-directory
writer. Their exact source OID and distinct entry kind remain in the manifest
and plan identity; the host representation is an empty uninitialized directory.
No foreign object is read and no credentials or recursive authorization are
delegated. Declared outputs and artifacts cannot overlap a gitlink. Directory
emptiness, mode, confinement and current-lease identity are checked before
accepting output; reopen requires the same source-bound plan and empty
representation. Ordinary edits preserve the untouched Git pointer. These
checks add no host gitlink-edit or recursive checkout capability; see
[`GIT_TREE_FS.md` §10.4](GIT_TREE_FS.md#104-opaque-submodules-in-sparse-directories)
for the lifecycle and executable test boundaries.

`selected-file-link-copies-v1` explicitly projects a selected Git file link as a
distinct read-only ordinary file containing an independently selected and
read-authorized regular target. Resolution uses verified manifest metadata;
it performs no host symlink traversal or additional source lookup. The original
Git link text, mode and OID remain the export basis. No directory link, chain,
foreign or missing target, escape, or writable alias is admitted. Both alias
and target are immutable for the lease, and outputs/artifacts cannot overlap
either. Exact bytes/modes and pinned inode identity are checked at output
acceptance and recovery. The explicit policy and alias inventory enter the
plan/cache identities; expanded copied payload and retained descriptors must
fit finite reservations before creation. Existing default APIs retain symlink
refusal and unchanged identity encoding. This is a content-copy profile for
trusted single-tool invocations, without POSIX symlink identity or an amendment
to the normative no-host-traversal rule. See
[`GIT_TREE_FS.md` §10.5](GIT_TREE_FS.md#105-explicit-selected-file-copies-for-git-link-inputs)
for exact semantics and the `sparse_file_links` executable test boundary.

### Consumable resource accounting and interruption (v2, 2026-09-08)

The v1 candidate incorrectly replaced its import counter on each call and
settled bytes with `max(copied, imported)`. It also charged objects from the
remaining cleanup entries, which can omit previously created/deleted files.
Those are undercounts for the consumable grades in `fgit-resource`, not
memory-capacity accounting. The host bead was returned from batch_pending
for correction; earlier functional tests did not establish conservation.

V2 keeps the retained-footprint limits and separately reserves initial writes
plus a finite import allowance for the entire lease. `SparseWorkspacePlan::budget()`
is the caller's required reservation: bytes fund input payloads, the local
plan marker and at most `max_payload_bytes` of returned changed payloads;
objects fund created entries inside the root (including the marker) and at
most `max_entries` returned edit intents. Each successful import accumulates
both counters; a zero-byte deletion still consumes an intent. A cancelled or
refused import returns no log and admits nothing. Unchanged reads remain
permitted after import credit is spent. Tool execution has its own runner
obligation; these counters do not measure total process memory or CPU use.

The close receipt separates copied, marker and admitted payload bytes;
created and admitted entries; and observed cleanup entries. Settlement sums
the consumable work, rather than using a maximum or a current footprint.
Reopening requires a new broker reservation. It does not charge prior
creation again, erase the previous owner's containment, or reconcile an
unknown prior import outcome; the broker's durable effect journal owns that
recovery. Repeated imports and lost returned logs are not automatically
idempotent. This derived adapter never publishes a repository decision.

The union of input/output paths, generated parents and the marker is checked
before each new retained entry. Directory creation and child-before-parent
sync poll `CreatingParent` and `SyncingParent` checkpoints; cancellation
still drains the owned staging root before returning. The real subprocess
crash matrix includes both windows.

The local plan/marker domain is now `linux-openat2/v2`. A v1 marker is refused
with `IdentityMismatch`; it is not silently interpreted with v2 resource
semantics. Reap an existing v1 derived workspace through its owning broker's
creation receipt and compatible adapter before rebuilding under v2. There is
no in-place marker rewrite or canonical Git/ref migration. Both versions are
pre-release candidates, not independently accepted host profiles.

### DEP-118 direct-use admission

The required capability is race-resistant descriptor-relative filesystem
access, unavailable in safe std path APIs. The inspected FrankenFS checkout
uses Asupersync 0.3.9 and a local patched fuser edge, and supplies image/VFS
operations rather than this host-directory contract. Importing that closure
conflicted with the then-selected Asupersync 0.4.9 constellation (subsequently
advanced to `asupersync 0.5.0` in `constellation.lock`).

The adapter directly uses the already locked rustix 1.1.4 with default
features disabled, std and fs. DEP-118 is reclassified in place under
ADR-0003 Amendment 1's single-winning-row rule; no duplicate row can shadow
it. No package version or checksum is added. The existing runtime closure
already enables these APIs. Its transitive unsafe OS-ABI implementation and
compile-probing build script remain ledgered; no proc macro, native engine,
alternate runtime, network-fetching build script, or first-party unsafe is
introduced. Licensing is Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT.

The oracle is direct TreeFS export identity plus real host operations and
fresh-process interruption tests in
[`sparse_workspace.rs`](../crates/fgit-runner/tests/sparse_workspace.rs).
Replacing rustix with an admitted FrankenFS descriptor API changes only the
physical adapter; it does not change canonical repository bytes. Independent
constitution, target, unsafe/linkage and host tests remain required for
admission evidence. This paragraph does not assert a new vulnerability audit.

The Linux local object-fabric adapter also uses this exact pinned dependency
and its existing `fs` feature to request a single page of an authorized,
pending immutable object with `POSIX_FADV_WILLNEED`. Safe std has no
equivalent advisory operation. The adapter opens one regular file at a time
with no-follow and nonblocking flags, retains no descriptor, and returns no
data, evidence, or status. A missing file, unsupported filesystem, or ignored
hint is diagnosed only by the ordinary ordered verifier. Other targets use
the normal verifier directly. Removing the advice preserves its exact
permissions, identity checks, resource charges, traversal and wire order.
