# Resumable Git LFS uploads from source authoring

The source editor can upload and resume a Git LFS payload using the existing
native Tus service. This completes browser access to the durable upload contract
documented in [Git LFS basic transfer](GIT_LFS_BASIC_TRANSFER.md#resume-an-upload-with-tus).
It does not introduce a second object store, an alternate credential scope or a
new publication endpoint. The comprehensive plan's §12.8 keeps conversion to an
LFS pointer explicit; immutable payload custody and Git publication remain
separate operations.

## Using it

Select the branch base and destination path on the source authoring page. Choose
**Create absent file** or **Edit existing file**; an edit requires loading the
existing Git file at that base. In **Store a file with Git LFS**, select the local
payload, enter the repository's `lfs-write` token, and select **Use resumable
upload**. Choose **Upload / resume and use verified pointer**.

The progress report identifies the payload by SHA-256 and byte length. It shows
the confirmed upload offset and any bytes reused from server custody. Reading,
hashing and negotiation are displayed separately from acknowledged progress.
After native verification succeeds, the editor displays the canonical pointer.
Review it, queue the edit, prepare and inspect the candidate, and confirm the
ordinary Git publication separately. An appropriate `.gitattributes` tracking
rule is still required for automatic LFS checkout by Git LFS clients.

The resumable checkbox starts unchecked. Leaving it unchecked retains the
existing whole-object basic PUT and verify flow. An unsupported or refused Tus
negotiation does not silently switch to basic.

## Cancellation, lost responses and restart

**Cancel LFS upload** stops the current attempt. Any local file read already in
progress must return before the editor permits another operation. No pointer is
installed on cancellation, failed verification, changed source selection or a
lost response. Existing edited bytes and queued changes are preserved. Ordinary
source-editor disconnect/page-exit behavior still clears its in-memory draft.

The server may have stored bytes whose acknowledgement never reached the
browser. The displayed last acknowledgement therefore does not establish the
server's current offset. To continue, enter an LFS write token and explicitly
choose upload again. After a page reload, reselect the payload and the resumable
option too. Every attempt reads and hashes the complete selected file, performs
a new Batch negotiation, and reads the durable offset with HEAD before sending
any PATCH. A changed file has a different object identity; matching filenames
are never used to associate uploads.

Native sessions are bound to the authenticated principal, repository scope and
incarnation, SHA-256 OID and declared length. A rotated credential for the same
principal can resume its session if current authorization allows it. Another
principal cannot inspect that principal's incomplete prefix. Once immutable
payload custody exists, Batch may report the object as already present; the
browser still performs final native verification before returning its pointer.

No token or resumable checkpoint is stored in browser persistence or exported
as a file. The native session is the source of the durable offset. Cancelling or
closing the page does not delete server custody. The browser has no reset,
termination or cleanup operation for poisoned or abandoned native sessions;
those retain the service's existing operator cleanup rules.

## Exact wire and resource boundaries

`source-edit-lfs.mjs` preserves its existing basic transfer API and adds explicit
`transfer: 'tus'` and an optional `onProgress` callback. The callback receives a
frozen, credential-free `{phase, oid, size, offset, resumedBytes}` record. The
browser view uses its existing single 120-second attempt deadline. Expiry
requires another explicit attempt; it does not create an automatic retry loop.

The browser retains the 64 MiB maximum and hashes one bounded in-memory file
buffer using WebCrypto. Tus sends views of that buffer in at most sixteen
4 MiB PATCHes. A non-aligned durable offset is valid: only the exact remaining
suffix is sent. There is no new dependency, worker, persistent local cache or
unbounded hashing path.

| Step | Required binding |
| --- | --- |
| Batch | One `upload` object, SHA-256, only the explicitly offered `tus` transfer, exact OID and length, bounded 4 KiB reply |
| Actions | Exactly upload and verify; each action contains only the exact same-origin repository/object `href`; no delegated authorization headers or URL credentials |
| HEAD | Tus 1.0.0, exact selected length, canonical decimal durable offset no larger than the file |
| PATCH | At most 4 MiB from that offset; exact successor offset, empty completed acknowledgement and Tus 1.0.0 |
| Verify | Exact OID and length; native success with the existing exact `{}` acknowledgement |
| Pointer | Inserted only after verification and unchanged source/file-selection checks |

All requests omit ambient credentials, reject redirects, use the explicit LFS
Bearer credential, and require uncacheable acknowledgements. Response URLs and
action URLs cannot change origin, repository, payload or length. Unknown action
headers, extra actions, multiple objects, changed transfer profiles, malformed
offsets and ambiguous acknowledgements refuse. Server-controlled error messages
are not echoed into the editor.

## Evidence and applicability

The browser transport and view tests are:

- `tests/browser/source-edit-lfs.test.mjs`: retained basic upload behavior;
- `tests/browser/source-edit-lfs-tus.test.mjs`: exact resumed ranges, empty and
  already-stored payloads, refusal matrices, cancellation and a real loopback
  HTTP peer that retains a prefix across server restart and lost replies;
- `tests/browser/source-edit-lfs-tus-view.test.mjs`: explicit UI choice,
  progress, cancellation, fresh-file selection, preserved editor/queue, and
  ordinary candidate preparation and confirmed publication in both Git hash
  formats;
- the existing source editor, draft, binary, rename and recovery suites, which
  continue to exercise the shared view.

The loopback peer and DOM fixtures exercise the production JavaScript against
independently constructed protocol responses. They do not execute the native
Rust server, provide a browser-engine conformance claim or extend the service's
existing native crash/recovery evidence. The wire contract and native custody
tests remain owned by the LFS subsystem.
