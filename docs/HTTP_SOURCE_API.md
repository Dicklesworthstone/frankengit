# Repository source browsing and literal search over HTTP

The bounded repository gateway exposes the selected current commit, tree
listing, file byte ranges, complete source directory archives and literal-byte
code search through the native source readers. A client can search a repository, open a matching path and acquire the
commit bytes needed to verify source membership, without opening local node
storage.

These are read-only operations. They do not import objects, bind retry keys,
seal transactions, move refs, change forge metadata or publish outbox work.
The implementation uses the native TreeFS/object-fabric readers and source
search engine, not a checkout, another Git engine, index or database.

For complete blob bytes cryptographically bound to an independently supplied
authority head, use the separate authenticated binary
[`verified-blob` endpoint and `fg verify-read`](VERIFIED_BLOB_READS.md).
That endpoint requires an ordinary repository-read credential and an explicit
Merkle ref layout. Canonical sponsored `source-read` credentials do not grant
`verified-blob` access; the source responses described here are not authority-head
proofs.

This describes implementation interfaces, not a passing Rust build, completed
compatibility campaign or production release. The full fastapi_rust/OpenAPI,
projection, search-index and browser integration remain separate boundaries.

## Enable source access deliberately

```sh
fg serve-http "$STORAGE" "$TENANT" "$REPOSITORY" 127.0.0.1:8080 \
  --trusted-local --credentials-file /secure/http-grants --allow-source
```

The repository must already exist. The readiness record includes `source_enabled`
and its canonical repository URL. Use that URL as `REPO_URL` below.

An ordinary credential must explicitly grant `read`, the existing repository
Git-fetch permission. A [canonical sponsored agent credential](SPONSORED_AGENT_CREDENTIALS.md)
instead requires the independent `source-read` operation. Both profiles grant
repository-level source access subject to canonical hidden-ref policy; request
paths narrow the selection. Metadata and receive permissions do not imply source
access. The source deployment switch does not enable mutations or other native
APIs. Other APIs retain their own switches and grants. Static-token and older
node serving entry points leave source endpoints disabled.

Provision ordinary tokens in the private, incarnation-bound credential file
using `--print-credentials-header`. The private file is reloaded for each
authentication; token rotation can retain the same principal, while removal
revokes later authentications. Existing in-flight requests retain their bounded
grant. A file that is missing, malformed
or bound to another incarnation does not fall back to cached permissions.

Sponsored tokens have the form `fgagent_` followed by 64 lowercase hexadecimal
characters. Their grants, expiry and revocation are authenticated from canonical
repository state on every request. Source work and response disclosure retain
the original bounded request lifetime and byte reservation. These tokens permit
the closed current-source read routes, including `commit`, `tree`, `blob` and
`archive`;
they do not permit `source/log`, historical browsing, Git transport or
`verified-blob`. A missing or invalid canonical grant cannot fall back to an
ordinary token with a matching digest.

Every request carries `Authorization: Bearer <token>`. Forwarded-user headers,
request paths, OIDs and search text never supply an authenticated identity.
Current canonical hidden-ref rules still apply. These endpoints do not provide
TLS, hosted account management, team IAM or per-path authorization. The listener
remains loopback-only; any nonlocal deployment needs a separately managed secure
gateway that preserves real authentication rather than trusting client headers.

## Common read envelope and source selection

```text
POST {REPO_URL}/api/v1/source/commit
POST {REPO_URL}/api/v1/source/tree
POST {REPO_URL}/api/v1/source/blob
POST {REPO_URL}/api/v1/source/archive
POST {REPO_URL}/api/v1/source/search
POST {REPO_URL}/api/v1/source/search-batch
```

These are body-bearing reads, not mutations. POST keeps paths and search
needles out of the URL. Send a complete `application/x-www-form-urlencoded`
body, optionally declaring `charset=utf-8`. Fixed-length and chunked framing
are supported. Query parameters and `Git-Protocol` are not accepted.

Do not send `Idempotency-Key`: the endpoint rejects it rather than pretending
that a read creates a mutation or durable search session. Repeating a query
repeats a read and cannot reexecute a previous publication.

The common source-selection fields are:

| Field | Meaning |
|---|---|
| `ref` or `ref_hex` | Supply exactly one spelling of a full current ref that selects a native commit. Use `ref=refs/heads/main` for text, or `ref_hex=726566732f68656164732fff` for the exact bytes `refs/heads/` followed by `ff`. Hex uses two lowercase hexadecimal digits per byte. |
| `object_format` | Exactly `sha1` or `sha256`, matching the repository. |
| `expected_head` | Optional exact `snapshot_token` from an earlier source response; required for directory/file continuation. |
| `expected_commit` | Optional nonzero lowercase commit OID in the declared native hash domain. |

The same exact-one-reference spelling is accepted by regex, indexed lexical,
live and indexed symbol search, Initial/progressive retrieval, hydrated context,
and agent-context requests. Use `ref_hex` to select a native name that is not
UTF-8; text and hex inputs select the same bytes without Unicode normalization.
All existing visibility, snapshot, query and resource checks still apply. The
agent-context profile retains its separate ban on `expected_commit`.

An OID is a precondition on the selected ref, not an arbitrary-object lookup.
There is no `object_id` request field. Annotated tags are not silently peeled;
a ref that does not select a commit returns a typed error. Use a commit-valued
branch or lightweight tag under the supported native reader profile.

A successful JSON response includes tenant, repository, incarnation, object format,
ref, exact `source_head`, algorithm-qualified `snapshot_token`, `source_rcr`,
`source_commit`, root-tree OID and explicit read-only/non-publication flags.
Search's snapshot token is taken from the same native materialization that
supplies the scan, not a separate preliminary head read.
The selected `ref` retains UTF-8 text or is null for a non-UTF-8 native name;
authoritative lowercase `ref_hex` always preserves the exact reference bytes.

**Source pins are strict current-head comparisons, not retained pagination.**
An intervening publication, even an unrelated issue edit, makes an old
`expected_head` fail with HTTP 409 `source_snapshot_moved`. Nothing silently
mixes old and new pages or substitutes the latest head. The same token works
after reopening only while that head is still current. `expected_commit` can
separately require the same ref tip, but does not replace the head requirement
for nonzero cursors. Restart a walk explicitly after a moved-snapshot error.

## Selected current commit

`POST /api/v1/source/commit` accepts only the common source-selection
fields. The current visible ref must select a commit; `expected_commit` compares
that tip and cannot select an ancestor or another admitted object. Path, object
ID, pagination and history fields are refused. Annotated tags are not peeled.

```sh
curl --fail-with-body --header @/secure/source-reader.headers \
  --data-urlencode 'object_format=sha256' \
  --data-urlencode 'ref=refs/heads/main' \
  --data-urlencode "expected_commit=$INDEPENDENT_COMMIT" \
  "$REPO_URL/api/v1/source/commit"
```

A `source_commit` response retains the common source envelope and adds
`object_id` (equal to `source_commit`), `body_hex`, `parents`, and
`author_identity_verified:false`. `body_hex` is the complete original native
commit body, including its headers and message, with a fixed **65,536-byte raw
body ceiling**. `parents` contains native identities in original header order;
it does not imply that parent bodies were read or that ancestry was walked.
The reader verifies only the selected commit body and reads no tree body.
Commit messages, signature headers and author fields remain untrusted data.

The body ceiling is enforced before fabric body allocation. Oversized bodies
refuse with 413 rather than returning a truncated commit. Current authority
materialization, original request lifetime, server output and source quotas
retain their independent bounds. This endpoint removes the history walk from
current commit acquisition; later source-tree traversal remains separately
bounded.

[Source packages](SELECTED_SOURCE_PACKAGE_OPERATOR.md),
[context byte proofs](SPARSE_SOURCE_PROOFS.md) and
[verified source archives](VERIFIED_SOURCE_ARCHIVE.md) use this endpoint before
their pinned tree/blob reads. They independently hash the original commit and
its selected source. The response itself is not an authority-head, authorship
or freshness proof, and it grants no execution or publication rights.

## Tree listing

Optional fields are `path_hex`, `limit` and `after_hex`. Omit `path_hex` to list
the root; an empty string is not a synthetic root path. `path_hex` names the
exact raw Git path bytes. `after_hex` is one immediate child name, not a full
path. Results are ordered by raw child-name bytes, including directory names.

`limit` defaults to 100 and must be 1 through 1000. A `source_tree` response
contains `object_id`, `path_hex`, `after_hex`, `limit`, `next_after_hex` and an
`entries` array. Each entry has `name_hex`, `object_id` and a native kind:
`file`, `executable`, `directory`, `symlink` or `gitlink`.

```sh
curl --fail-with-body --header @/secure/source-reader.headers \
  --data-urlencode 'object_format=sha256' \
  --data-urlencode 'ref=refs/heads/main' \
  --data-urlencode 'limit=100' \
  "$REPO_URL/api/v1/source/tree"
```

Continue with the returned `next_after_hex` and the original `snapshot_token`
as `expected_head`, retaining the same ref, path and limit. A null next cursor
means that selected directory has no further disclosed entries in this page
walk. It does not assert anything about other directories or hidden refs.

## Byte-exact file reads

`path_hex` is required. `offset` defaults to zero; `limit` defaults to 65,536
bytes and is bounded to 1 through 1,048,576 bytes. A nonzero offset requires
`expected_head`. These are JSON-level byte ranges, not HTTP Range semantics.

A `source_blob` response contains the selected `object_id`, path, kind,
`total_bytes`, `offset`, `returned_bytes`, `next_offset` and `content_hex`.
No UTF-8 decoding, newline conversion, terminal rendering or HTML execution is
performed. Binary files and non-UTF-8 paths retain their exact bytes. At exact
EOF the returned content is empty; an offset beyond EOF is an error.

The following reads `README.md`, whose UTF-8/ASCII path bytes are shown in hex:

```sh
curl --fail-with-body --header @/secure/source-reader.headers \
  --data-urlencode 'object_format=sha256' \
  --data-urlencode 'ref=refs/heads/main' \
  --data-urlencode 'path_hex=524541444d452e6d64' \
  --data-urlencode 'limit=65536' \
  "$REPO_URL/api/v1/source/blob"
```

To continue, supply `offset=NEXT_OFFSET` and the original `expected_head`.
`content_hex` is the returned slice, not necessarily the entire object; native
object identity cannot be checked by hashing one partial slice alone.

Symlink payloads are link-text data, never followed into the repository or host
filesystem. Traversing through a symlink is refused. Gitlinks remain opaque
identities and cannot be read as files. Returned source text is not safe to
insert into HTML or terminals without the consumer's proper data rendering.

## Complete source archives

`POST /api/v1/source/archive` exports the complete current directory under the
same source-read grant. It accepts the common ref, format and snapshot fields
plus optional lowercase `path_hex` for a selected subtree. Pagination, ranges,
caller-supplied limits and arbitrary object selectors are refused.

Success is a binary `application/x-tar` attachment named `source.tar`, with exact
`Content-Length` and no-store headers. The `ustar-source-v1` profile preserves raw
source names and bytes, executable modes, safe relative symlinks and opaque
gitlink directories. Every page and file range must retain one authority head,
RCR, commit and root tree. Output is assembled completely within the smaller of
128 MiB and the configured response ceiling before success headers are sent.
The original HTTP request lifetime also bounds assembly and delivery.

`X-FrankenGit-Snapshot-Token`, `X-FrankenGit-Source-Head`,
`X-FrankenGit-Source-Rcr`, `X-FrankenGit-Source-Commit`,
`X-FrankenGit-Root-Tree` and `X-FrankenGit-Selected-Tree` identify the selection.
These are source comparisons, not independent authority proofs. A truncated
transfer is not a complete archive: clients must check the full response length
before exposing a download. The source browser does this for its **Download
directory** action.

See [source tree archives](SOURCE_TREE_ARCHIVES.md) for an HTTP example, exact
encoding rules, bounded refusals and the CLI export interface.

## Literal-byte code search

`needle_hex` is required: 1 through 256 bytes with no LF. NUL and non-UTF-8 bytes
are supported. `case` is `exact` by default, or `ascii-insensitive`; this is not
Unicode folding, regex, semantic ranking or an indexed search language.

Repeated `path_prefix_hex` fields narrow the scan by slash-delimited path
components. For example `src` includes `src/file.rs`, not `src2/file.rs`.
At most 128 prefixes and 32 KiB total decoded prefix bytes are accepted.
No prefix means all visible regular files in this selected source tree.
Symlinks and gitlinks are counted as non-regular entries but never searched.
Binary regular files are searched, without an implicit binary exclusion.

```sh
curl --fail-with-body --header @/secure/source-reader.headers \
  --data-urlencode 'object_format=sha256' \
  --data-urlencode 'ref=refs/heads/main' \
  --data-urlencode 'needle_hex=706f6c696379' \
  --data-urlencode 'case=ascii-insensitive' \
  --data-urlencode 'max_matches=200' \
  "$REPO_URL/api/v1/source/search"
```

This example searches for the bytes `policy`. Optional `max_matches` is bounded
to 1 through 4096. Optional `max_bytes` and `max_file_bytes` can narrow, not
increase, the native 64 MiB total searched-file read envelope and 8 MiB per-file
ceiling. Native tree/object, depth, work and capability bounds still apply.

`source_search` reports `completion`, `complete`, returned match count and
selected/read/searched-byte counters. `completion: complete` covers all selected
regular files. `completion: match_limit` means at least one additional match
was observed beyond the returned prefix; `complete` is false. Exactly filling
the limit does not automatically imply truncation: the engine uses lookahead.
There is no invented total-hit count or resumable search cursor. Narrow the
query or deliberately increase the limit within the supported envelope.

Matches are ordered by raw path bytes and byte offset. Each carries `path_hex`,
blob OID, zero-based `byte_offset`, one-based `line` and `byte_column`, match
length, `excerpt_offset` and `excerpt_hex`. Overlapping matches are retained.
Line boundaries use LF; excerpts stop before the following LF while preserving
any preceding CR. Excerpts are at most 416 original bytes and do not normalize
binary data or Unicode. Use the source token and commit as preconditions on a
subsequent blob read to inspect a matching file at consistent coordinates.

## Errors, ownership and resource bounds

Unknown/inapplicable or duplicate scalar fields, invalid hex, unsafe structural
paths, wrong object domains, invalid limits and incomplete HTTP bodies are
refused. Authentication, deployment/grant checks, declared body limits and the
source-specific principal quota precede `100 Continue` and body intake.

Errors use `source_error` with `outcome_unknown: false`, because these endpoints
attempt no mutation. Missing refs or user paths are 404. Missing or corrupt
required native objects are errors, not empty directories or no-match answers.
Snapshot/commit movement and non-file/non-directory operations are 409; invalid
requests/ranges are 400, permissions 401/403, resource ceilings 413, unsupported
media 415, throttling 429 and unavailable evidence/infrastructure 503. A bounded
native source read can surface an unavailable-object error rather than a size
classification; callers must not interpret either as a complete search.

Forms are at most 256 KiB. JSON replies are completely constructed before
success and capped at 8 MiB plus the configured server ceiling, whichever is
smaller. File slices are bounded but the native reader may verify/decompress the
whole object under its separate 16 MiB object and 64 MiB aggregate browse-read
limits. This is not unbounded random-access or disk-spooled streaming. Source
queries use an independent quota from mutation intake and outcome recovery,
while sharing the existing bounded connection pool and owned child shutdown.
No detached search, persistent cursor or alternate executor is introduced.

## Verification entry points

```sh
cargo test -p fgit-node --lib smart_http::server::source
cargo test -p fgit-node --lib treefs_workspace::source_search
cargo test -p fgit-node --test source_http --test smart_http_server \
  --test smart_http_credentials --test issue_http --test outcome_http
cargo test -p fgit-cli --bin fg smart_http_server::tests
```

The TCP tests import real native objects, exercise the listener and reopen the
embedded node. They cover both native hash formats, exact directory/range
continuations, binary/overlapping search, real match-limit lookahead, intervening
publication, rotation/revocation, isolated scopes, denial before body intake,
truncated framing, symlink refusal and unchanged authority after reads. Tests
being present is not evidence that they ran at this revision. Browser UI,
retained historical browsing, indexed/global search, archives and richer query
languages remain separate work.
