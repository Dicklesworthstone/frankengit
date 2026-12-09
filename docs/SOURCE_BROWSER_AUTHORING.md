# Native source authoring browser

## Implemented boundary

The source-enabled repository HTTP gateway serves `<repository-route>/ui/source/`.
This is a bounded authoring surface over the existing native source APIs, not a
new repository store, authority, parser backend, listener, or runtime. Source
read permission permits selection, preparation and inspection; publication also
requires the existing receive grant and operator Git-write switch. The public
static shell includes no repository content or credentials. PR and issue
profile enablement is not widened by its shared JavaScript helpers.

The implemented workflow is: select an existing branch and immutable native
commit; load complete files; queue explicit edits, import local files or a directory,
or upload a Git patch; prepare
and inspect the native candidate; prepare a local publication request; separately
confirm and send it. Native admission still owns quarantine, object validation,
policy, sealed request identity and exact-predecessor authority CAS. This is a
bounded interface slice of comprehensive-plan sections 17, 24 and 31, not
completion of the forge, `frankengit-asa3`, or the release compatibility matrix.

## Exact file changes and preparation

The editor supports create, modify, delete, explicit file rename, and
regular/executable mode changes for up to 64 touched paths, including binary regular files containing NUL and arbitrary
byte values. A complete file is limited to 256 KiB. Retained before/after images
are limited to 4 MiB and the generated patch to 1 MiB, with an additional
65,536-line combined-input budget (lines are delimited by LF bytes).
Ancestor/descendant conflicts and duplicate paths are refused. Paths are exact
bytes, including non-UTF-8 names; the browser emits Git C-quoted path headers
and full-file hunks. File content is not normalized by patch construction.
CRLF and missing final newlines are preserved. Empty-file and mode-only changes
use native header-only patch forms.

Loaded bytes are verified against their Git blob identity and must be complete,
not a first page masquerading as a file. Unedited editor content retains the
original bytes. Editing text deliberately applies the selected LF/CRLF policy;
an exact replacement-file upload performs no conversion. File sizes are checked
before asynchronous reads and again after completion. Selection changes and
disconnects invalidate late file reads and candidate preparation.

The native regular-file literal-hunk parser and applier already compare payloads
as byte slices, including NUL. The source editor explicitly opts into those byte
semantics; it does not encode or decode Git's compressed `GIT binary patch`
format. That compressed format, symlinks, gitlinks, copies and directory moves
remain unsupported. Explicit regular-file renames are supported as described
below. Shared patch-helper defaults stay text-only
unless callers explicitly request binary bytes; the separate initial-history
browser is not widened by this change. Existing-branch source authoring still
requires an existing commit-valued branch and does not initialize a repository,
rewrite history or implement directory moves. Unsupported work refuses rather
than calling Git in production or silently changing semantics.

### Save and restore editable drafts

**Save editable draft** downloads `frankengit-source-draft.json`, preserving the
complete queued changes, explicit rename pairs and current author, committer,
timestamp and message fields. The checkpoint includes the original and edited
bytes and modes, raw path bytes, exact branch commit/tree, repository incarnation,
and repository origin/route. Empty files, binary bytes, executable-bit changes,
deletions, CRLF and missing final newlines survive without text conversion.
Unfinished metadata may be saved; ordinary preparation still requires valid,
complete commit metadata before creating a candidate.

Queue the current file before saving if its action, bytes or mode differ from
the queued effect. An unchanged loaded original needs no additional queued edit.
The page refuses to save while an unapplied patch, batch/directory import or LFS
file selection remains, so a downloaded checkpoint cannot silently omit that
work. Save performs no repository request and leaves the current queue intact.
There is no automatic browser-storage copy; retain the downloaded file before
closing the page. It contains source data, but no access token, inspected bundle,
publication request or idempotency key.

To resume, connect an ordinary repository credential, choose the file under
**Saved editable draft (10 MiB maximum)** and select **Restore editable draft**.
Existing local work or metadata requires explicit discard confirmation. The
client checks the complete file before adopting any restored edit. It reads the
current selected branch and requires the exact saved commit, root tree, hash
domain, tenant, repository and incarnation at the same origin/route. Unrelated
authority changes are permitted when that branch base is unchanged; subsequent
reads use the newly selected authority snapshot consistently.

Every saved original image is compared with complete native blob bytes, identity
and mode. New files and rename destinations require proven absence from complete,
hash-verified directory inventories. A missing listing row, partial page, HTTP
error or missing permission cannot establish absence. Restoring a draft cannot
overwrite a directory or follow a symlink/gitlink. The complete restored queue,
rename grouping and metadata replace the current view only after these checks
succeed. Failed validation, interrupted reads and cancellation preserve existing
work; a disconnect still clears the live view and credentials as usual.

Checkpoints share the 64-path, 256 KiB/file, 4 MiB retained-image, 65,536-line and
1 MiB generated-patch bounds. Each rename uses two path slots. The encoded JSON
has a separate 10 MiB ceiling because its byte images use hex. Restore shares the
source inventory's 128-page, 2 MiB metadata and 60-second inventory/read limits.
Unknown fields, malformed bytes, duplicate/overlapping paths, incomplete rename
pairs and unsupported modes refuse before adoption.

A successful restore invalidates any earlier inspected candidate. Prepare and
inspect the restored edits, then separately prepare and confirm their publication
through the ordinary exact-base native command. A pending original publication
blocks checkpoint save and restore; retain its original-request recovery receipt
instead. A draft is not evidence of publication, and restoring it neither sends
a write nor resumes a potentially submitted request.

Changing branch-selector text retains current work until an explicit selection
is confirmed. Selecting another base asks before replacing local work. Restoration
refuses a moved branch tip; it does not silently refresh or merge saved edits onto
new history. Use the explicit refresh preview below to reconcile those edits.

### Refresh a draft after the branch moves

**Preview refresh of current draft** compares the complete queued draft with the
current tip of its original branch. Queue all current file changes first, using
the same completeness checks as checkpoint saving. To resume a checkpoint whose
branch has advanced, choose it in **Saved editable draft** and use **Preview
refresh of saved draft**. This reads the checkpoint as editing input without
first requiring exact-base restoration. Both operations keep the active base,
queue and inspected candidate intact while the preview is being prepared.

The preview shows the saved and current branch commits and root trees, then each
path's saved original image, intended local image and verified current image,
including exact bytes and modes. All current images and absences come from one
pinned native snapshot with complete directory and blob checks. Saved originals
are local draft assertions; the checkpoint is not authenticated historical proof.
Refresh does not prove that the old commit is an ancestor of the current tip or
that a clean textual result is semantically correct. Repository identity, origin,
route, hash format and the original branch reference remain fixed.

The default comparison preserves a local change when the current source still
matches the saved original, and drops an edit when local and current results
already agree. It reconciles file content and executable mode independently, so
a local content change can survive a current-source chmod, and a local chmod can
survive a current-source content change. This exact byte comparison also applies
to binary files. Different changes to the same content, differing simultaneous
creations, and deletion against a content or mode change remain visible conflicts.

Opt into **Merge nonoverlapping text changes with the bounded line merge** to
combine disjoint changes within a file. All three content images must be valid
UTF-8 suitable for the editor's text view. NUL, other non-text control bytes and
directional display controls remain conflicts. TAB, LF, CR, BOM and missing-final-
newline bytes are preserved exactly. Identical edits occur once. Different
insertions at one boundary, insertions touching a replacement boundary, and
overlapping changes remain conflicts. It never normalizes whitespace, adds
conflict markers or calls Git. Work and input-line allowances are shared across
the complete refresh; unsupported bytes or exhausted limits remain conflicts.
The preview reports the selected profile and its work witness.

Each explicit rename remains one two-endpoint unit. If either current endpoint
differs from its saved original, the move conflicts unless both intended effects
have already converged. This prevents an independently reconciled source deletion
from discarding an upstream source change. A rename conflict takes one whole-pair
choice: **Keep my draft** applies both intended endpoint results, while **Use
current branch** retains both current endpoints. The refreshed queue retains a
rename group only when its remaining effects still delete an existing source
and create an absent destination. A completed move disappears; an already
deleted source or occupied destination may leave ordinary creation, modification
or deletion effects after the explicit choice.

For a single-file conflict, **Write resolved text** opens an editor with the
local text when available. Choose the regular or executable mode and LF or CRLF.
For binary data, mixed line endings or an exact copy of an external merge,
choose **Upload resolved file bytes**. **Review resolved file** shows the exact
result, including an empty file, before adoption. Changing the input, mode or
line endings requires another review. Cancelling an upload read keeps the
preview available. Resolved files use the ordinary 256 KiB file limit and
share a 4 MiB manual-input budget. Adoption still checks the complete queue
and encoded patch. A result matching the verified current image drops the edit.

Choose a result for every conflict, review the complete result and select
**Adopt reviewed refresh**. Saved-draft adoption asks before replacing existing
live work. Adoption sends no publication request. It replaces the base and queue
only after every choice and the combined result validate, retains commit metadata,
and invalidates the earlier inspected candidate. Empty results are allowed when
all intended changes have converged or all conflicts select the current branch.
After adoption, prepare and inspect a new candidate, then separately prepare and
confirm its exact publication request. That request pins the reviewed new commit;
another branch movement must be handled through native refusal and a new explicit
refresh, never an automatic replacement of its precondition or idempotency key.

**Discard refresh preview** leaves the active draft untouched. During reads the
control becomes **Cancel refresh read**; cancellation drains outstanding work
before unlocking the editor. Read failures, incomplete data, structural path
collisions and cancellation do not adopt a successful prefix. Editing files,
queue entries, metadata, the selected checkpoint or the merge option invalidates
the preview and requires another review. A preview identifier cannot be reused
after adoption, replacement, disconnect or explicit invalidation, and caller
changes to a displayed preview cannot rewrite the retained byte plan. Pending
publication and recovery-only sessions cannot preview or adopt refreshed drafts.

The preview limits saved original, local and current images to 8 MiB together,
with the same 64-path, 256 KiB/file and bounded native inventory rules. Adoption
rechecks the ordinary 4 MiB retained-image, 65,536-line and 1 MiB generated-patch
limits after all merges and choices. Individually valid results can exceed a
combined limit; that refusal preserves the prior draft and the reviewed preview,
so a different complete set of conflict choices can be evaluated safely.

### Import local files or a directory into existing history

After selecting the branch base, use **Import files into this branch** to add or
update several files in one candidate. Select individual files or one directory,
optionally enter a destination directory, and import the selection into the queue.
The destination accepts UTF-8 text or exact lowercase hex path bytes. Individual
files use their basenames. Directory selection preserves each path inside the
chosen directory and omits the chosen directory's own name. Empty directories
have no Git tree entry and are not imported. A browser without directory-path
metadata must use individual files; the editor refuses to flatten a directory
selection silently.

The default mode policy preserves each existing regular or executable mode and
creates new files as `100644`. Explicit `100644` and `100755` policies apply to
every selected file, including otherwise unchanged files. Local filenames and
browser file metadata do not infer executable permission. Bytes, including NUL,
CRLF and missing final newlines, pass through unchanged. Equal bytes and mode
are skipped and listed as unchanged; the queue displays each resulting path,
size and before/after mode. Unselected repository files are never deleted.

Before reading local file bytes, the client completes and verifies each required
native source-tree inventory against the selected immutable tree identity. It
then checks complete existing-file bytes, blob identities and modes. A missing
listing row, failed page, HTTP error or stale read cannot become evidence that
a path is absent. The import refuses symlinks, gitlinks, Git control paths,
duplicate destinations and ancestor/descendant conflicts. Imported paths cannot
replace or overlap a previously queued edit or either endpoint of a queued
rename. Remove the conflicting queued edit explicitly before importing it.

The selected files and retained queue share the existing 64-path limit. Each
file is bounded to 256 KiB; retained edits, existing file bytes and incoming bytes
share the 1 MiB combined draft budget, with the same patch and line ceilings.
Native directory inventory also has a whole-operation 60-second deadline,
128-page ceiling and 2 MiB metadata ceiling. Hitting any ceiling refuses the
whole import, without adopting an earlier successful prefix.

Only a completely validated import updates the queue. It preserves prior queued
edits, rename grouping and the current unqueued file draft. **Cancel import**,
selection changes and disconnect invalidate outstanding work; a local file read
that cannot be aborted must drain before another operation starts. Cancellation
or any read/validation failure preserves the prior queue and draft. Disconnect
clears source data and local file selections as usual, without allowing late
results to restore them.

Import itself performs only source reads. Review the queue, prepare and inspect
the native candidate, then prepare the publication and separately confirm its
send. A pending original publication disables further imports and retains its
exact original key, including after a lost reply. Recovery-only connections
cannot read selected files or start import requests.

### Explicit file renames in one candidate

Select **Rename existing file**, load its complete native source bytes at the
selected base, and enter a destination using UTF-8 or exact hex bytes. The loaded
content and mode are preserved unless explicitly edited or replaced. Binary,
empty and executable regular files use the same inspection/publication workflow.

The editor represents one move as two paired native effects: delete the original
source and create the absent destination. Both are included in the same patch,
checked against their expected blob identities and modes, and published through
one ordinary source command only after separate confirmation. Preparation must
refuse an occupied destination even if its contents already match. The browser
never assumes that lack of a listing row proves absence.

The queue shows the two effects as one rename. Removing it removes both. Editing
or replacing either queued endpoint separately refuses until the move is removed;
chains, swaps, duplicate endpoints and ancestor overlaps cannot be assembled by
application order. Two path slots are reserved before reading a replacement
file, and the same combined before/after byte and line budgets apply. Changing
the destination invalidates a candidate but does not rewrite queued effects or
an already frozen publication. Lost replies use unchanged source-retry receipts,
with no attempt to refresh the now-deleted source path before retrying.

Uploaded Git patches with explicit `rename from` / `rename to` metadata also
reach the existing native rename parser. The node checks both endpoint rights,
original source presence, destination absence, exact hunks/modes/index IDs and
complete directory disclosure before exporting the atomic two-path result.
The browser's queued moves use ordinary paired delete/create hunks, not similarity
inference. [Native relocation semantics and tests](NATIVE_PATCH_RENAMES.md) describe
the boundary; no directory rename or new publication endpoint is introduced.

### Binary uploads, hex editing and exact downloads

#### Store a payload with Git LFS

On the source authoring page, select the branch base, enter the destination path
and choose **Create absent file** or **Edit existing file**. For an edit, load
the existing Git file first. Open **Store a file with Git LFS**, select a local
file up to 64 MiB and enter a token with this repository's `lfs-write` grant.
**Upload payload and use verified pointer** hashes the selected bytes with
SHA-256, uploads them to the native repository's LFS object endpoint, and asks
that endpoint to verify the stored object. After both requests succeed, the
editor displays the canonical three-line pointer.

For an interrupted or larger transfer, select **Use resumable upload** before
choosing **Upload / resume and use verified pointer**. The browser rehashes the
complete selected file, negotiates native Tus custody, reads the server's durable
offset, and sends the remaining bytes in chunks of at most 4 MiB. Progress shows
the exact payload identity, acknowledged bytes and bytes reused from custody.
The same 64 MiB browser limit applies. Final native SHA-256 and length
verification must succeed before the pointer enters the editor.

**Cancel LFS upload** leaves the current editor and queued changes intact. The
server may retain a prefix beyond the last acknowledgement the browser received.
Enter an LFS write token and explicitly upload the same payload again to resume;
after a page reload, also reselect the local file and resumable option. Each
attempt reads and hashes the file again and obtains a fresh server offset. No
credential, local filename or saved browser counter authorizes a resume. There
is no automatic retry or fallback to a whole-file upload. See
[resumable browser uploads](BROWSER_RESUMABLE_LFS_UPLOADS.md) for the precise
custody, cancellation and test boundaries.

Review the pointer, queue the edit and publish it through the ordinary candidate
inspection and confirmation flow. The payload may already be stored even if
verification is interrupted or you discard the Git draft. Selecting the same
payload again uses its original object identity. The repository token and the
separate LFS write token are scoped to their respective requests.

Git LFS clients use `.gitattributes` to decide which paths to materialize on
checkout. If the path is new to LFS, include the appropriate tracking rule in
the same candidate. For example, `*.bin filter=lfs diff=lfs merge=lfs -text`
tracks files ending in `.bin`. See the [server setup and grant details](GIT_LFS_BASIC_TRANSFER.md).

#### Edit regular Git blob bytes

The same existing source page can load, create, replace, delete or change the
executable bit of a binary file. No additional endpoint or privilege is needed.
NUL, invalid UTF-8, non-text controls and directional display controls select
hex view automatically instead of being passed through a lossy text decoder.
The full bounded hex editor accepts exact byte pairs with ASCII spacing. An
empty hex value means an empty file, not deletion; deletion is a separate action
retaining the original verified blob and mode. Path labels retain raw hex
identities and escape directional display controls.

Switching between text and hex views preserves the complete original or edited
bytes, including a BOM, CRLF, bare CR and a missing final newline. Switching
binary/non-text bytes to text refuses. Only an explicit subsequent text edit
applies the selected LF/CRLF policy. Hex editing and exact replacement uploads
never perform that conversion. The browser bounds hex text to 786,432 characters
and decoded bytes to 256 KiB before queueing. A permitted many-line patch is
assembled iteratively rather than exceeding JavaScript's argument-count limit.

Replacement-file size and the remaining combined draft budget are checked
before reading its bytes. Failed, truncated or superseded file reads invalidate
the selected replacement: queueing or downloading cannot silently reuse a previous
successful replacement or original blob. The user must explicitly reselect,
clear the failed selection, or edit the draft. Late file and native-read results
cannot repopulate a cleared or disconnected view. Local draft changes invalidate
an earlier candidate without modifying an already frozen publication request.

Download exact draft bytes saves an `application/octet-stream` file with the
fixed name `frankengit-file.bin`. Repository names never choose executable markup
or a download path, and neither download nor hex editing sends an API request.
Download object URLs are released after use and on disconnect/page exit. The
page warns before losing unqueued modified/uploaded bytes as well as queued
edits or pending publication responsibility. Downloads contain repository data,
not independently authenticated evidence of native publication.

Preparation sends only the existing closed native form: ref, object format,
expected commit, author, committer, timestamp and message, plus exact patch
bytes. Commit identity and time are explicit. A changed branch tip is not
silently refreshed. Unrelated authority-head changes need not alter the native
commit precondition; the native service revalidates current authority and policy.

## Candidate verification and publication

Preparation responses carry the native bundle and bounded metadata. The client
checks the exact multipart envelope, patch digest, bundle SHA-256, parent,
repository incarnation, paths and modes. For queued edits it also independently
checks expected old/new Git blob identities. Browser bundles are limited to
16 MiB, deliberately below the broader native profile.

The actual returned bundle then passes native read-only inspection. The browser
checks its SHA-1 or SHA-256 native commit-object identity, single ordered parent,
tree identity, complete changed-path report and prepared effects. It also
reconstructs the complete commit body from the originally captured author,
committer, explicit timestamp in UTC and literal message bytes. Coherent replies
with a different attribution, timestamp, timezone, message or extra header
cannot become a selectable candidate merely by supplying a matching new hash.
Unicode, a leading message BOM, CRLF and the presence or absence of a final
newline are retained exactly. These are declared commit identities, not proof
that the author controls the named email address. A failed or
cancelled preparation cannot retain an older selectable candidate. WebCrypto
hash checks detect identity mismatches; they do not substitute for native
validation, transport trust, verified-read proofs, or authorization.

Preparing publication has no network effect. A separate confirmation sends the
frozen native command, candidate bundle and idempotency key. Editing the page
cannot rewrite that saved request. Native `source_publication` replies use
HTTP 200 for committed decisions and HTTP 409 for canonical refusals; ordinary
HTTP errors do not become terminal decisions. Delivery acknowledgement is not
inferred from canonical visibility.

## Ambiguity and original-request recovery

Before dispatch, the client acquires responsibility for the original request.
Lost, malformed or mismatched replies leave that request unresolved. There is
no automatic retry, new-key retry, implicit rollback, or pre-retry branch-tip
refresh. Outcome lookup sends the original key and no mutation body. Missing
keys, missing seals and undecided observations do not prove non-commit.

A token-free receipt retains the complete candidate and original request.
Its key commits to the exact route, origin, repository incarnation, object
format, credential fingerprint, command, nonce, MIME boundary and request bytes.
Import reconstitutes the same request rather than trusting it as a new inspected
candidate. This is a consistency commitment, not a signature or authority grant;
native admission remains mandatory. Receipt files contain repository data and
must be handled accordingly.

Ordinary retry requires the original token fingerprint. After token rotation,
select **Recovery only** and enter the independently retained original principal
before connecting with its replacement credential. An old receipt can then be
restored without a ref listing or possession of the revoked token. Its original
fingerprint, exact request bytes and key remain unchanged; the replacement
credential does not create a new request identity.

Recovery mode permits only a bodyless original-key outcome lookup, with the
independent `outcomes-read` grant. The shared transport checks the selected
principal on every response, including absent/nonterminal observations. Ordinary
reads, edits, inspection, preparation, sends and discarding responsibility are
disabled. Saving the original receipt remains available. A terminal result does
not promote this connection to ordinary work; reconnect explicitly to do that.
The library API is `connect(token, { recoveryOnly: true, originalPrincipal })`.

A sent or exported request cannot be discarded as locally unsent. Disconnect
clears source data and the credential but retains unresolved request responsibility
for receipt export. No token is stored in URLs, browser persistent storage, or
receipts. See [the native outcome contract](HTTP_OUTCOME_API.md) for principal
namespaces, independent grants and the meaning of missing observations.

## Local checks and non-claims

Run client/DOM contract tests with:

```sh
node --test tests/browser/*.test.mjs
```

The focused existing-history import checks are:

```sh
node --test tests/browser/source-import.test.mjs tests/browser/source-import-view.test.mjs
```

They exercise the production client and view together with HTTP/DOM/File doubles,
real native tree/blob identity hashes, both SHA object formats, atomic queue
adoption, binary bytes, mode policy, cancellation and retained drafts. The view
cases also drive imported edits through native preparation/inspection response
validation, separate confirmed publication and original-key outcome recovery.
Those responses are fixtures, not execution of a live native server or a real
browser.

The focused source/initial credential-rotation checks are
`tests/browser/source-initial-credential-recovery.test.mjs` and
`tests/browser/source-initial-credential-view.test.mjs`, alongside
`tests/browser/recovery-transport.test.mjs`. These exercise the real controllers,
transport restrictions and view handlers with explicit HTTP/DOM doubles; they
do not establish a live native-server or real-browser gate.

An explicitly non-production Git differential lane applies generated patches in
fresh disposable SHA-1/SHA-256 repositories. It requires the exact chosen Git
binary path, version string and SHA-256 before invocation:

```sh
node tests/browser/source-edit-git-oracle.mjs \
  /absolute/path/to/git 'git version <pinned-version>' <binary-sha256>
```

Its cases cover quoted byte paths, whitespace and separator-like names, empty
creation/deletion, executable bits, CRLF, missing final newline, and non-UTF-8
NUL-free content. The lane reports the concrete binary identity. It is a local
patch-format differential check, not native Rust conformance or a release gate.
No production browser code invokes Git.

The binary-authoring lane exercises the same production browser encoder, not a
parallel patch implementation:

```sh
node --test tests/browser/source-binary.test.mjs tests/browser/source-binary-view.test.mjs
node tests/browser/source-binary-git-oracle.mjs \
  /absolute/path/to/git 'git version <pinned-version>' <binary-sha256>
cargo test --locked -p fgit-diff --test patch_binary_bytes
```

The binary-authoring implementation run passed 296 JavaScript tests: 232 retained
regressions, 35 new binary client/encoder cases and 29 new UI cases, with no
failures, cancellations or skips. UI tests exercise text-area newline normalization,
exact hex/byte downloads, mixed text/binary drafts, failed/superseded uploads,
pre-read aggregate bounds, cancellation, explicit publication confirmation and
unchanged original-key recovery. HTTP/DOM/File fixtures are test doubles.

Pinned non-production Git 2.47.3 passed 192 binary cases across both hash domains,
all 256 byte values, unusual raw paths, create/delete/replace/mode changes,
empty-versus-absent files, CRLF and missing newlines. Each case checks actual
forward and reverse index application, exact blob bytes/modes/native identities,
untouched siblings and restoration of the original tree. The retained NUL-free
Git lane was rerun and passed its 144 cases. Both logs identify the exact Git
executable SHA-256. These are patch-format interoperability checks, not execution
of the native Rust source HTTP/admission pipeline or a signature check.

Eight new Rust integration tests pin existing literal-byte hunk behavior,
including differing context after NUL, control-looking payloads, limits and
refusals. They were not executed because Rust/Cargo was unavailable. There is
no native production Rust change or new route in this binary-authoring batch.
The tests ran in a selected-file browser fixture, not a complete current
workspace checkout. Native compilation, native-node interoperability, real-browser
rendering, Clippy, full-workspace verification and release acceptance remain
unverified; JavaScript or Git-oracle success does not establish those gates.

## Rename implementation checks

```sh
node --test tests/browser/source-rename.test.mjs
node tests/browser/source-rename-git-oracle.mjs \
  /absolute/path/to/git 'git version <pinned-version>' <binary-sha256>
cargo test --locked -p fgit-node --test workspace_patch
```

The rename implementation passed 31 new JavaScript cases together with 232
restored source/issue/PR/authoring regressions (263 passed, zero failures/skips).
This is a selected-file fixture, not every current browser suite; the later
branch/tag/replay/search/transfer/initial and binary-specific suites were not
all present. Core source helper, client, view, HTML and source HTTP-fixture bytes
were refreshed to their exact named upstream baseline before modifications.
The interface preserves the additional binary-editor guard at `4fc65a48`.
The retained shared transport and other helper modules came from the earlier
authoring delivery, so this is not full-current-head integration validation.

Pinned non-production Git 2.47.3 passed 144 forward/inverse generated-move
scenarios and 32 occupied-destination refusals across both hash formats. It
checks exact blob identities, bytes, modes, untouched siblings and complete
before/after trees. The inverse is another explicitly generated rename patch,
not a claim about `git apply -R`: a separate diagnostic reproduced an executable
mode mismatch under `-R` even with that pinned Git's own deletion patch.
Native rename composition and its integration tests landed concurrently before
this interface increment; they are preserved rather than replaced by the local
native draft. This increment adds no native code or Rust tests. Rust/Cargo is
unavailable: native compilation, live HTTP/browser interoperability, full workspace
and release acceptance remain unverified.

## Draft checkpoint and refresh checks

```sh
node --test tests/browser/source-draft.test.mjs \
  tests/browser/source-draft-view.test.mjs \
  tests/browser/source-draft-merge.test.mjs \
  tests/browser/source-draft-refresh.test.mjs \
  tests/browser/source-draft-refresh-view.test.mjs
```

These suites exercise the production client, byte merger and UI handlers.
Source fixtures independently construct real SHA-1/SHA-256 blob/tree/commit
identities while HTTP, DOM and browser file objects remain explicit test doubles.
The client cases cover complete checkpoint revalidation, pair-level rename
choices, binary/mode/deletion reconciliation, aggregate result limits, stale
previews, cancellation and original publication ownership. A refreshed draft
also traverses the real client preparation/inspection logic, checking the new
parent, exact patch and staged request before any write is sent. This establishes
client behavior against the supplied protocol fixtures; it does not execute or
qualify native authorization, source admission, CAS or a real browser.
