# Signed Entitlement File (`frankengit-entitlement-v1`)

`frankengit-entitlement-v1` is FrankenGit's offline, Ed25519 DSSE v1 file format
for identifying a self-hosted installation's support entitlement.

## Display-only invariant

Support entitlements (`EntitlementKind::SupportDisplay`, bead
`frankengit-epic-zy8q.65`) are **strictly display-only**:

- They never enable, disable, or gate any repository, transport, merge,
  admission, upgrade, quota, or maintenance behaviour.
- An installation with no entitlement file (`absent`), an expired file
  (`expired`), a tampered file (`tampered`), a malformed file (`malformed`), or
  an unconfigured root (`root_not_configured`) behaves identically to one with a
  `valid` file.
- Verification performs zero network I/O and never contacts an external server.
- The `support_level` label is an opaque UTF-8 string displayed verbatim and
  never interpreted by `fg`.

## Domain separation with hosted capacity entitlements

The delegation certificate and DSSE verification engine in
`crates/fgit-identity/src/entitlement.rs` (`verify_delegated_envelope`) is
shared with hosted capacity entitlements (`frankengit-epic-zy8q.39`), with
hard domain separation:

| Kind | Delegation DSSE `payloadType` | Body DSSE `payloadType` | Pinned root |
| --- | --- | --- | --- |
| Support (display-only) | `application/vnd.frankengit.support-entitlement-delegation.v1+json` | `application/vnd.frankengit.support-entitlement.v1+json` | `PINNED_SUPPORT_ENTITLEMENT_ROOT` |
| Hosted capacity (`zy8q.39`) | `application/vnd.frankengit.capacity-entitlement-delegation.v1+json` | `application/vnd.frankengit.capacity-entitlement.v1+json` | `PINNED_CAPACITY_ENTITLEMENT_ROOT` |

Each verifier refuses the other kind's `payloadType` before root lookup. A
display-only support file can never set hosted capacity caps.

## File format and private-file rules

- Maximum file size: **65,536 bytes (64 KiB)**.
- Filesystem rules: regular file only, opened with
  `O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK`, `(dev, ino)` identity
  verified before and after open, Unix mode `0600` or stricter (group/other
  bits must be zero). Symlinks, FIFOs, directories, world/group-readable files,
  and files exceeding 64 KiB fail closed as `malformed`.
- Outer JSON document (strict parser: no duplicate keys, no unknown keys, no
  trailing bytes):

```json
{
  "format": "frankengit-entitlement-v1",
  "delegation": {
    "payloadType": "application/vnd.frankengit.support-entitlement-delegation.v1+json",
    "payload": "<standard-base64>",
    "signatures": [{ "keyid": "<root_key_id>", "sig": "<standard-base64-64-bytes>" }]
  },
  "entitlement": {
    "payloadType": "application/vnd.frankengit.support-entitlement.v1+json",
    "payload": "<standard-base64>",
    "signatures": [{ "keyid": "<signing_key_id>", "sig": "<standard-base64-64-bytes>" }]
  }
}
```

- Delegation payload JSON (`<= 4096` bytes, DSSE v1 PAE signed by the pinned
  root Ed25519 key):
  - `signing_public_key`: 64 lowercase hex chars (32-byte raw Ed25519 public key)
  - `key_id`: delegated key identifier (`[A-Za-z0-9._:-]{1..=128}`)
  - `not_before`, `not_after`: positive Unix seconds (`not_after > not_before`;
    short-lived, e.g. 90 days)
  - `root_key_id`: pinned root key identifier
- Support body payload JSON (`<= 4096` bytes, DSSE v1 PAE signed by the
  delegated Ed25519 key):
  - `holder_id`, `installation_id`, `support_level`: non-empty UTF-8 strings
    (`<= 256` bytes, no control characters; `support_level` is opaque)
  - `valid_from`, `valid_until`: positive Unix seconds (`valid_until > valid_from`)
  - `issued_at`: positive Unix seconds; must lie inside `[not_before, not_after]`
  - `signing_key_id`: must equal delegation `key_id`

## Root pinning

`PINNED_SUPPORT_ENTITLEMENT_ROOT` is compiled into source (`None` until the
owner supplies the production root public key and key ID). While `None`, every
well-formed `frankengit-entitlement-v1` support file reports
`root_not_configured`. Release builds expose **no** CLI flag, configuration
option, or environment variable to substitute the pinned root.

## Statuses

| Status | Meaning | Authenticated display fields returned? |
| --- | --- | --- |
| `valid` | Delegation, body signature, issuance window, and validity window verified | Yes |
| `expired` | Signatures and delegation verified, `now > valid_until` | Yes |
| `not_yet_valid` | Signatures and delegation verified, `now < valid_from` | Yes |
| `wrong_key` | Unknown root or signing key ID, or delegation signature failed | No |
| `delegation_expired` | Signatures verified, `issued_at` outside `[not_before, not_after]` | No |
| `tampered` | Delegation verified, body signature failed | No |
| `malformed` | Private-file violation, `> 64 KiB`, parse error, or wrong entitlement kind | No |
| `root_not_configured` | Well-formed file, no root key pinned in this build | No |
| `absent` | No entitlement file configured or path does not exist | No |

## Surfaces

1. `fg entitlement show <file> [--json]` — inspects one file directly.
2. `fg doctor --installation <config-dir> [--json]` — inspects the installation
   config directory (`installation.conf` key `entitlement_file = <path>`, or
   default `<config-dir>/entitlement.json` when present) and runs installation
   checks, starting with the entitlement display check.
3. `GET /api/v1/installation/entitlement` (authenticated with the 64-hex
   operator bearer credential) and the `/ui/` deployment home page after
   Connect, when `fg serve-http` is started with `--entitlement-file <path>`.

Structured observation logs include: `sha`, `file_digest`, `status`, `key_id`,
`root_key_id`, `surface`, `outcome`, and `elapsed_ms`.
