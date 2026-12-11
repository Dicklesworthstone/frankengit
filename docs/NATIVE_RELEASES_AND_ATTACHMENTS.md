# Native Release and Attachment Records

Status: Implemented (`frankengit-epic-zy8q.32`)

## 1. Purpose and Authority Model

FrankenGit represents software releases and issue/pull-request/comment file
attachments as first-class canonical forge events admitted through ordinary
conditional replacement of `RepositoryAuthorityHead` (identical to issues,
milestones, pull requests, and discussions):

- **Release records** (`AggregateId::Release(ReleaseNumber)`, kind `33`):
  bound to an existing canonical Git tag (`refs/tags/*`) verified on the
  deciding `PublicationBasis`, carrying `name`, `body`, `draft`, `prerelease`,
  and an immutable list of `ReleaseAssetMeta` commitments (`name`,
  `media_type`, `byte_length`, `sha256`).
- **Attachment records** (`AggregateId::Attachment(AttachmentNumber)`, kind `34`):
  bound to an existing canonical issue or pull request verified on the deciding
  `PublicationBasis` (`issue:<n>`, `pull:<n>`, `issue-comment:<n>:<idx>`,
  `pull-comment:<n>:<idx>`), carrying `filename`, `media_type`, `byte_length`,
  and `sha256`.

No second database is introduced. Canonical records contain commitments only;
raw payload bytes live in private content-addressed custody.

## 2. Custody Store Choice and Operational Bounds

Asset and attachment payload bytes are stored in
`fgit_object_fabric::artifact::storage::LocalArtifactStore`
(see [`docs/LOCAL_ARTIFACT_STORAGE.md`](LOCAL_ARTIFACT_STORAGE.md)) under
`<storage_root>/forge-custody` (private `0700` directory, `0600` regular files,
no symlinks), isolated by `(tenant_id, repository_id, incarnation_id, trust_domain)`
across two separate trust domains:

- `forge-release-assets-v1` (release assets)
- `forge-attachments-v1` (issue/PR/comment attachments)

### Why `LocalArtifactStore`

- Reuses the existing pure-Rust, `#![forbid(unsafe_code)]`, crash-safe
  stage-sync-verify-hardlink custody engine already used by workflow artifacts
  and Git LFS.
- Preserves atomic publication semantics, exact length and SHA-256 verification
  on both write and readback, and strict incarnation isolation without
  introducing a second storage engine or database.
- Inside custody, `ArtifactIdentity` fixes the envelope media type to
  `application/octet-stream` and `ArtifactPayloadKind::ReleaseAsset` so the
  content-addressed `artifact_id` is a deterministic 1-to-1 function of
  `(sha256, byte_length)` within each trust domain. The caller-supplied media
  type is validated and stored in the canonical forge event.

### Two Operational Bounds Recorded Explicitly

1. **Payload ceiling vs. GitHub 2 GiB release assets:**
   `LocalArtifactStore` enforces a default ceiling of **64 MiB**
   (`DEFAULT_MAX_CUSTODY_BYTES`) and a hard maximum of **512 MiB**
   (`HARD_MAX_CUSTODY_BYTES`), whereas GitHub accepts release assets up to
   2 GiB. Operators may configure a ceiling in `1..=512 MiB` via
   `NodeConfig::with_forge_custody_max_bytes` or `--max-asset-bytes`. Any
   upload declaring or streaming bytes above the active ceiling is refused
   before canonical publication with typed cause
   `payload_ceiling_exceeded` (HTTP `413 Payload Too Large`) naming both the
   observed size and the active ceiling.
2. **Garbage collection (`fg gc`):**
   `LocalArtifactStore` previously did not reclaim deleted payloads.
   `frankengit-epic-zy8q.32` adds bounded `list_entries` and
   `delete_unretained` to `LocalArtifactStore` and wires
   `sweep_unretained_forge_custody_in` into `OneNode::run_gc_in` / `fg gc`.
   Deletion publishes a canonical `Delete` event; custody bytes become
   unreachable and are physically unlinked **only** by `fg gc --apply`,
   holding the exclusive publication fence (`try_object_gc_lease`) across final
   async root revalidation against live canonical releases and attachments at
   `RepositoryAuthorityHead` (`AGENTS.md` §5.5). Concurrent uploads hold the
   shared publication custody fence (`try_object_publication_custody`) across
   custody staging and canonical head admission so GC cannot race with
   in-flight uploads.

## 3. Stored-Byte Totals and Capacity Accounting

`OneNode::custody_byte_totals_in` (exposed via `fg release totals`,
`fg attachment totals`, `GET .../api/v1/releases/totals`, and
`GET .../api/v1/attachments/totals`) reads all live canonical releases and
attachments at `RepositoryAuthorityHead` and returns exact `CustodyByteTotals`:

- `release_asset_bytes`: exact sum of `byte_length` across all live release assets.
- `attachment_bytes`: exact sum of `byte_length` across all live attachments.
- `total_bytes`: `release_asset_bytes + attachment_bytes`.
- `unique_custody_bytes`: deduplicated physical payload sum across distinct
  `(domain, sha256, byte_length)` tuples.

Deleted records contribute zero bytes immediately upon `Delete` commit.

## 4. Independent Authorization Grants and Read Policy

Release and attachment endpoints inherit the repository's existing read policy
(including hidden-ref filtering for releases bound to hidden `refs/tags/*`) and
require explicit, strictly independent grants:

| Capability | HTTP Credential Scope | Agent Operation Bit |
| --- | --- | --- |
| Release read / list / export / asset download | `releases-read` | `RELEASES_READ` (`1 << 18`) |
| Release create / asset upload / delete | `releases-write` | `RELEASES_WRITE` (`1 << 19`) |
| Attachment read / list / export / content download | `attachments-read` | `ATTACHMENTS_READ` (`1 << 20`) |
| Attachment upload / delete | `attachments-write` | `ATTACHMENTS_WRITE` (`1 << 21`) |

No grant implies any other grant: `read`, `receive`, `issues-read`,
`artifact-read`, `releases-write`, and `attachments-read` never imply
`releases-read`, and vice versa.

## 5. HTTP Endpoints (`fg serve-http`) and CLI (`fg release` / `fg attachment`)

### HTTP Routes under `<repository-route>`

- `GET  .../api/v1/releases` (`releases-read`)
- `GET  .../api/v1/releases/export` (`releases-read`)
- `GET  .../api/v1/releases/totals` (`releases-read`)
- `GET  .../api/v1/releases/<n>` (`releases-read`)
- `GET  .../api/v1/releases/<n>/assets/<name>` (`releases-read`)
- `POST .../api/v1/releases` (`releases-write`, `Idempotency-Key` required)
- `POST .../api/v1/releases/<n>/assets` (`releases-write`, `Idempotency-Key` required, raw binary body verified against `sha256` + `byte_length`)
- `DELETE .../api/v1/releases/<n>?expected_version=<v>` or `POST .../api/v1/releases/<n>/delete` (`releases-write`, `Idempotency-Key` required)
- `GET  .../api/v1/attachments` (`attachments-read`)
- `GET  .../api/v1/attachments/export` (`attachments-read`)
- `GET  .../api/v1/attachments/totals` (`attachments-read`)
- `GET  .../api/v1/attachments/<n>` (`attachments-read`)
- `GET  .../api/v1/attachments/<n>/content` (`attachments-read`)
- `POST .../api/v1/attachments` (`attachments-write`, `Idempotency-Key` required, raw binary body verified against `sha256` + `byte_length`)
- `DELETE .../api/v1/attachments/<n>?expected_version=<v>` or `POST .../api/v1/attachments/<n>/delete` (`attachments-write`, `Idempotency-Key` required)

Every HTTP request emits one structured NDJSON audit record to stderr
(`frankengit.release-attachment-audit.v1`) carrying:
`sha`, `repository`, `record_kind`, `record_id`, `asset_bytes`, `asset_sha256`,
`grant`, `http_status`, `outcome`, `refusal_cause`, and `elapsed_ms`.

### Sidecar Export and Import (`frankengit.forge-records-sidecar.v1`)

Standard Git tags remain native `refs/tags/*`. `fg release export-sidecar` (and
`fg attachment export-sidecar`) writes:

- `<out>/sidecar.json` — canonical deterministic manifest of all live releases,
  live attachments, asset digests, and byte totals
- `<out>/assets/releases/<sha256>` — verified release asset files (`0600`)
- `<out>/assets/attachments/<sha256>` — verified attachment files (`0600`)

`fg release import-sidecar` verifies every payload file's ceiling, exact byte
length, and SHA-256 BEFORE staging custody or publishing any canonical record
into a target repository whose tags and parent issues/PRs exist.

## 6. Explicit Non-Claims and Limits

- Single-node local custody only; cross-region replication and object-store
  tiering for release assets are out of scope for this slice.
- Release assets larger than 512 MiB (including 513 MiB–2 GiB GitHub release
  assets) are refused with `payload_ceiling_exceeded`; multi-part streaming
  above `LocalArtifactStore::MAX_PAYLOAD_BYTES` is not claimed.
- Mapping GitHub archive bundles onto these native records is handled by
  `frankengit-epic-zy8q.33`, and full account-level export bundling is handled
  by `frankengit-epic-zy8q.41`.
- Private repository ACLs arrive with repository privacy work; these records
  inherit the repository's existing read policy and hidden-ref rules.
