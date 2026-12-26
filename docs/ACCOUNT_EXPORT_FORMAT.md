# Account Export Format

`fg account export` writes a self-contained, read-only snapshot of every
repository owned by a FrankenGit account directly from `fg`'s canonical stores.
It works identically on a single-node self-hosted installation and on a hosted
deployment, requires a credential with live read access to every exported
repository, and succeeds even when the account or repositories are read-only
(`CellState::VerifiedReadOnly` or an HTTP listener without `--allow-receive`).

Every directory in the export is created with mode `0700` and every file with
mode `0600`. No credential, token, session secret, or credential fingerprint is
written into any exported file.

## Directory Layout

Every complete export produces the following directory tree under `<export-dir>`:

```text
<export-dir>/
  manifest.json
  repositories/
    <repository-id-32hex>/
      git.bundle                                (present when visible refs > 0)
      issues/
        page-000001.json
        page-000002.json
        ...
        archive.json
      pulls/
        page-000001.json
        ...
        archive.json
      discussions/
        page-000001.json
        ...
        archive.json
      releases_attachments/
        sidecar.json
        assets/
          releases/
            <sha256-64hex>
          attachments/
            <sha256-64hex>
```

Every relative path recorded in `manifest.json` uses forward slashes (`/`) with
no leading slash and no `.` or `..` segments:

- `manifest.json` — root commitment manifest (written last)
- `repositories/<repository-id>/git.bundle` — full Git bundle (absent when the
  repository has zero visible refs, recorded as schema `git-empty-v1`)
- `repositories/<repository-id>/issues/page-NNNNNN.json` — paginated milestone
  and issue list/history observations
- `repositories/<repository-id>/issues/archive.json` — issue archive v2 manifest
- `repositories/<repository-id>/pulls/page-NNNNNN.json` — paginated pull-request
  list, show, review, and conversation comment observations
- `repositories/<repository-id>/pulls/archive.json` — pull-request archive
  manifest
- `repositories/<repository-id>/discussions/page-NNNNNN.json` — paginated
  standalone discussion list/history observations
- `repositories/<repository-id>/discussions/archive.json` — discussion archive
  manifest
- `repositories/<repository-id>/releases_attachments/sidecar.json` — release and
  attachment metadata manifest
- `repositories/<repository-id>/releases_attachments/assets/releases/<sha256>` —
  immutable content-addressed release asset payloads
- `repositories/<repository-id>/releases_attachments/assets/attachments/<sha256>` —
  immutable content-addressed attachment payloads

## Root-Last Completeness Guarantee

Every part writes its data files before its root commitment (`archive.json`,
`sidecar.json`, or atomically renamed `git.bundle`). The top-level
`manifest.json` is written last, only after every owned repository and every
part has completed within all resource bounds.

If an export is interrupted, exceeds any resource bound, loses read access, or
encounters an I/O error:

- `manifest.json` is not created;
- the export exits with a typed refusal naming the cause (and exact bound when a
  bound was exceeded);
- offline verification (`fg account verify-export`) refuses any directory
  missing `manifest.json` or containing partial/extra/modified files.

An existing `<export-dir>` is never overwritten.

## Root Manifest (`manifest.json`)

Encoded as canonical single-line ECMA-262 JSON plus one trailing newline (`\n`).
Floating-point numbers are never emitted.

Top-level fields:

| Field | Type | Description |
| --- | --- | --- |
| `schema` | string | Always `"frankengit.account-export-manifest.v1"` |
| `tenant_id` | 32-hex string | Canonical tenant identifier |
| `account_number` | integer (`>= 1`) | Canonical account number |
| `account_principal` | 32-hex string | Canonical principal ID bound to the account |
| `identity_repository_id` | 32-hex string | Identity authority repository ID |
| `identity_snapshot` | string | Exact `RepositoryAuthorityHead` ID at which account ownership and access were read |
| `identity_snapshot_token` | string | Snapshot token (`alg:<code_point>:<hex>`) for `identity_snapshot` |
| `total_files` | integer | Exact count of every file entry listed across all repository parts (excluding `manifest.json` itself) |
| `total_bytes` | integer | Exact sum of `byte_length` across every file entry listed across all repository parts |
| `repositories` | array | One object per exported repository, sorted deterministically by `repository_id` ascending |

Each entry in `repositories` contains:

| Field | Type | Description |
| --- | --- | --- |
| `repository_id` | 32-hex string | Canonical repository identifier |
| `repository_incarnation` | 32-hex string | Canonical repository incarnation identifier |
| `object_format` | `"sha1"` or `"sha256"` | Native Git object hash domain |
| `route` | string | Sanitized repository route path (`/<route>`) |
| `parts` | object | Five named part objects: `git`, `issues`, `pulls`, `discussions`, `releases_attachments` |

Each object under `parts` (`git`, `issues`, `pulls`, `discussions`,
`releases_attachments`) contains:

| Field | Type | Description |
| --- | --- | --- |
| `part` | string | One of `"git"`, `"issues"`, `"pulls"`, `"discussions"`, `"releases_attachments"` |
| `schema` | string | Format identifier for this part (see sections below) |
| `snapshot` | string | Exact `RepositoryAuthorityHead` ID that this part was read at |
| `snapshot_token` | string | Snapshot token (`alg:<code_point>:<hex>`) matching `snapshot` |
| `records` | integer | Part record count (refs for `git`, milestones + issues for `issues`, PRs for `pulls`, discussions for `discussions`, live releases + live attachments for `releases_attachments`) |
| `bytes_out` | integer | Exact sum of `byte_length` across every entry in `files` |
| `root_file` | string or `null` | Relative path to the part's root commitment file (`null` only for `git-empty-v1`) |
| `root_sha256` | 64-hex string or `null` | Lowercase SHA-256 digest of `root_file` (`null` only for `git-empty-v1`) |
| `files` | array | Deterministically sorted list of `{ "path", "byte_length", "sha256" }` binding every file belonging to this part |

## Per-Part Formats

### 1. Git Data (`git`)

- **Schema:** `"git-bundle-v2"` (SHA-1 repositories), `"git-bundle-v3"` (SHA-256
  repositories), or `"git-empty-v1"` when the repository has zero visible refs.
- **File:** `repositories/<repository-id>/git.bundle`
- Produced by FrankenGit's streaming native bundle exporter at one authenticated
  authority head. Standard Git tools (`git bundle verify`, `git clone`) and
  `fg bundle import` read it directly. Standard Git tags remain native
  `refs/tags/*` inside the bundle.

### 2. Issues and Milestones (`issues`)

- **Schema:** `"frankengit-issue-read-archive-v2"`
- **Files:** `repositories/<repository-id>/issues/page-NNNNNN.json` and
  `repositories/<repository-id>/issues/archive.json`
- Conforms byte-for-byte to [NATIVE_ISSUE_ARCHIVE.md](NATIVE_ISSUE_ARCHIVE.md)
  archive v2 (`--include-milestones`). All milestones (list and complete action
  histories) precede all issues (list and complete action/comment/membership
  histories) at one pinned `RepositoryAuthorityHead`.
- Accepted offline by `node scripts/archive_native_issues.mjs inspect` and for
  destination preparation by `node scripts/migrate_native_issues.mjs prepare`.

### 3. Pull Requests, Reviews, and Conversation Comments (`pulls`)

- **Schema:** `"frankengit-pull-read-archive-v1"`
- **Files:** `repositories/<repository-id>/pulls/page-NNNNNN.json` and
  `repositories/<repository-id>/pulls/archive.json`
- Conforms byte-for-byte to [NATIVE_PULL_ARCHIVE.md](NATIVE_PULL_ARCHIVE.md).
  Traverses `list`, `show`, `reviews`, and `comments` pages in deterministic
  order at one pinned `RepositoryAuthorityHead`.
- Accepted offline by `node scripts/archive_native_pulls.mjs inspect` and for
  destination preparation by `node scripts/migrate_native_pulls.mjs prepare`.
- Captured review records are historical observations; re-importing them into a
  fresh node preserves them as provenance notes and never synthesizes
  destination merge approvals.

### 4. Standalone Discussions (`discussions`)

- **Schema:** `"frankengit-discussion-read-archive-v1"`
- **Files:** `repositories/<repository-id>/discussions/page-NNNNNN.json` and
  `repositories/<repository-id>/discussions/archive.json`
- Conforms byte-for-byte to
  [NATIVE_DISCUSSION_ARCHIVE.md](NATIVE_DISCUSSION_ARCHIVE.md). Traverses
  discussion list pages and complete versioned action/comment histories at one
  pinned `RepositoryAuthorityHead`.
- Accepted offline by `node scripts/archive_native_discussions.mjs inspect` and
  for destination preparation by
  `node scripts/migrate_native_discussions.mjs prepare`.

### 5. Releases and Attachments (`releases_attachments`)

- **Schema:** `"frankengit.forge-records-sidecar.v1"`
- **Files:**
  - `repositories/<repository-id>/releases_attachments/sidecar.json`
  - `repositories/<repository-id>/releases_attachments/assets/releases/<sha256>`
  - `repositories/<repository-id>/releases_attachments/assets/attachments/<sha256>`
- Captures every live release (tag name, title, body, draft/prerelease flags,
  asset metadata), every live attachment (target issue/PR/comment, filename,
  media type, byte length, SHA-256), exact custody byte totals, and every
  verified immutable payload byte stream at one pinned
  `RepositoryAuthorityHead`.
- Deduplicates identical `(domain, sha256)` payload files by content digest.

## Credentials and Read-Only Operation

`fg account export` authenticates a live credential against the canonical
identity authority before creating `<export-dir>` or reading any repository
payload:

- `--token-file <0600-file>` containing a canonical `fg_pat_<64hex>` personal
  access token (must be active, unexpired, grant `read` or `source-read` scope,
  and hold read access on every target repository); or
- `--session-token-file <0600-file>` containing a canonical `fg_sess_<64hex>`
  account session token whose principal holds read access on every target
  repository.

Credentials lacking read access on any target repository are refused with
`read_access_denied`. Unknown, malformed, revoked, or expired credentials are
refused with `unauthenticated`.

Every repository node opened by `fg account export` transitions only to
`CellState::VerifiedReadOnly`; canonical storage is never modified.

## Explicit Resource Bounds and Refusals

Streaming page-by-page and bundle-streaming writes raise the legacy single-pass
script ceilings while keeping memory bounded. Every ceiling may be lowered or
adjusted explicitly via CLI flags:

| Bound | Default | CLI Flag | Typed Refusal Cause |
| --- | --- | --- | --- |
| `page_size` | `10` (`1..=100`) | `--page-size` | `bound_exceeded:page_size` |
| `max_issues` | `65,536` | `--max-issues` | `bound_exceeded:max_issues` |
| `max_milestones` | `65,536` | `--max-milestones` | `bound_exceeded:max_milestones` |
| `max_pulls` | `65,536` | `--max-pulls` | `bound_exceeded:max_pulls` |
| `max_reviews` | `262,144` | `--max-reviews` | `bound_exceeded:max_reviews` |
| `max_comments` | `262,144` | `--max-comments` | `bound_exceeded:max_comments` |
| `max_discussions` | `65,536` | `--max-discussions` | `bound_exceeded:max_discussions` |
| `max_events` | `1,048,576` | `--max-events` | `bound_exceeded:max_events` |
| `max_pages_per_part` | `131,072` | `--max-pages-per-part` | `bound_exceeded:max_pages_per_part` |
| `max_page_bytes` | `1 MiB` | `--max-page-bytes` | `bound_exceeded:max_page_bytes` |
| `max_part_bytes` | `512 MiB` | `--max-part-bytes` | `bound_exceeded:max_part_bytes` |
| `max_total_bytes` | `4 GiB` | `--max-total-bytes` | `bound_exceeded:max_total_bytes` |
| `max_git_bundle_bytes` | `2 GiB` | `--max-git-bundle-bytes` | `bound_exceeded:max_git_bundle_bytes` |
| `max_git_content_bytes` | `16 GiB` | `--max-git-content-bytes` | `bound_exceeded:max_git_content_bytes` |
| `max_git_objects` | `1,000,000` | `--max-git-objects` | `bound_exceeded:max_git_objects` |
| `max_git_links` | `16,000,000` | `--max-git-links` | `bound_exceeded:max_git_links` |
| `max_git_refs` | `65,536` | `--max-git-refs` | `bound_exceeded:max_git_refs` |
| `max_releases` | `65,536` | `--max-releases` | `bound_exceeded:max_releases` |
| `max_attachments` | `262,144` | `--max-attachments` | `bound_exceeded:max_attachments` |

The bounds of the Git part:

- `max_git_bundle_bytes` counts the finished file.
- `max_git_content_bytes` counts all objects before compression. Each version of
  a file counts in full, so a long history of one large file needs far more
  than its last version. The content passes through as a stream: this bound
  limits work and time, not memory. A single file has no smaller limit. The
  bundle stores no differences between versions, so it can be much larger than
  a stock Git clone.
- `max_git_links` counts folder entries, parents, the trees of commits and the
  targets of tags. A history has far more of them than objects, 23 to 67 for
  each object in two repositories that were counted. Each takes about 16 bytes
  of memory during the export.
- `max_git_refs` counts `HEAD` as one ref.

A single folder, commit or tag may have at most 32 MiB. No option changes that.

A refusal names the bound, its value and the option that sets it.

## Time

Each repository may take 300 seconds, all of its parts together. The account as
a whole has no time limit. `fg --timeout-secs <seconds> account export ...` sets
another time per repository, and the same holds for `verify-export`. The Git
part of one repository takes at most one hour.

When the time runs out, the command ends with exit code 2 and the cause
`deadline_exceeded`. It names the part it was working on. As with every refusal,
no `manifest.json` is written, so nothing can mistake the folder for a complete
export.

## Limits of the Test Import

`fg account verify-export --fresh-storage-root` imports with the default bounds
above, whatever the export was made with. It accepts at most 4,096 refs for each
repository. `--offline-only` has no such limits; it checks every file against
the manifest.

Note on Node oracle ceilings: `scripts/archive_native_issues.mjs`,
`scripts/archive_native_pulls.mjs`, and `scripts/archive_native_discussions.mjs`
impose lower built-in limits during offline inspection (4,096 records, 65,536
events, 64 MiB per archive). Repositories within those counts are directly
inspectable by both `fg account verify-export` and the Node operator scripts;
larger repositories remain exportable and verifiable by `fg account export` and
`fg account verify-export` up to the streaming bounds above.

## Exporting and Verifying

```sh
# 1. Export every repository owned by account #1 (read-only).
frankengit account export <identity-storage-root> <tenant-id> <identity-repo-id> \
  --account 1 \
  --token-file /srv/operator/read.pat \
  --out /srv/exports/account-1 \
  [--repo-storage-root <storage-root>] \
  [--repo-storage <repo-id>=<storage-root>] \
  [--ndjson-log /srv/exports/account-1.ndjson]

# 2. Verify offline custody + SHA-256s AND re-import into a fresh node,
#    comparing every Git ref byte-for-byte and every forge record field-by-field.
frankengit account verify-export /srv/exports/account-1 \
  --confirm <manifest-sha256> \
  --fresh-storage-root /tmp/verify-fresh-node \
  --principal <import-principal-32hex> \
  --idempotency-prefix verify-001
```

## Non-Claims

- An account export is a portable data snapshot of canonical Git objects/refs,
  issues, milestones, pull requests, reviews, discussions, releases, and
  attachments. It is not a raw database replica, does not export credentials,
  sessions, SSH keys, or webhook secrets, and does not grant destination actor
  identity or merge authority.
- File integrity checks verify local custody against an independently retained
  `manifest_sha256`; they are not a cryptographic signature from a remote host
  or a hardware power-loss proof.
