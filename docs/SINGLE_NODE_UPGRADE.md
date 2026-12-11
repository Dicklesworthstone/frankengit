# Single-Node Upgrade, Rollback, and Mixed-Version Recovery

This document defines the normative upgrade, rollback, and mixed-version recovery
contract for the single-node, single-tenant FrankenGit release profile
(`frankengit-root-doctrine-x2mv.4.62`, DoD item 14; exit test
`frankengit-epic-zy8q.14` / `CG2c`).

## 1. Upgrade Classes for Canonical Format Changes

Every canonical body in FrankenGit is framed with the `FGC1` envelope
([`crates/fgit-codec/src/wire.rs`](../crates/fgit-codec/src/wire.rs)) carrying an
explicit `(schema_family, schema_major, schema_minor)` triple:

- **Unknown `codec_major` or unknown `schema_major`** MUST fail closed with a
  typed codec refusal (`CodecRefusal::UnsupportedSchemaMajor` / exit `2`). No
  build may silently misread or reinterpret a future major version.
- **Higher `schema_minor`** is additive and preserves trailing fields in
  `DecodedBody::unknown_suffix` when read through preserving decoders, or fails
  closed on strict exact-minor decoders when silent omission would weaken a
  security guard (e.g., hidden-ref visibility rules).

Any commit that changes a production `CanonicalBody`'s `SCHEMA_MAJOR` MUST
declare its upgrade class in
[`scripts/upgrade_schema_policy.json`](../scripts/upgrade_schema_policy.json)
(`major_transitions`):

| Upgrade Class | Normative Behavior Across `(old_fg, new_fg)` |
| --- | --- |
| `compatible` | `new_fg` opens `old_fg` storage in place; rolling back to `old_fg` reads both pre-upgrade and post-upgrade state in place without misreading, passing `fg fsck`, `fg doctor`, and stock `git clone`. |
| `migrate-forward` | `new_fg` opens `old_fg` storage and may write forward-migrated canonical bodies; `old_fg` refuses newer bodies with a typed error (exit `2`) without misreading, and downgrade uses an explicit backup restore. |
| `refuse-older` | `new_fg` introduces a breaking schema major; `old_fg` MUST refuse newer bodies with a typed error (exit `2`) naming the unsupported format/schema version and never misread. |

If any production canonical body family's `SCHEMA_MAJOR` changes between
`sha_old` and `sha_new` without an explicit declaration in
[`scripts/upgrade_schema_policy.json`](../scripts/upgrade_schema_policy.json),
`./scripts/verify.sh upgrade` fails closed (`undeclared_schema_major_change`,
exit `2`).

## 2. Canonical Verification Entrypoint (`LANE-013`)

Run the repository-owned two-binary upgrade campaign via:

```bash
./scripts/verify.sh upgrade
```

Optional overrides for release verification (`EXIT TEST CG2c` /
`frankengit-epic-zy8q.14`):

- `FG_OLD_SHA` / `FG_OLD_BIN` / `FG_OLD_SHA_SELECTION`: select the exact older
  release candidate or live deployed binary (and record how `old_sha` was
  chosen). Defaults to the pinned pre-commercial baseline recorded in
  [`scripts/upgrade_schema_policy.json`](../scripts/upgrade_schema_policy.json)
  until the first tagged single-node release candidate is cut.
- `FG_NEW_SHA` / `FG_NEW_BIN`: select the candidate binary at the verified
  commit SHA (defaults to `HEAD`).
- **Two builds of the same SHA or identical binary digests are refused**
  (`same_sha_refused` / `same_binary_digest_refused`, exit `2`).
- When building `old_fg` from source, [`scripts/verify_upgrade.py`](../scripts/verify_upgrade.py)
  exports an isolated `git archive <old_sha>` tree outside the checkout — it
  never creates a `git worktree` or side branch.

## 3. Campaign Stages (SHA-1 and SHA-256)

For both `sha1` and `sha256` repositories, `./scripts/verify.sh upgrade` runs:

1. **Schema-family major-version audit:** extracts all production
   `CanonicalBody` families at both `sha_old` and `sha_new`, records every
   `SCHEMA_MAJOR` change with its declared upgrade class, and fails closed on
   any undeclared major change.
2. **Stage 1 (`old_create`):** populates a real repository with `old_fg`
   (`fg init`, `fg import`, `fg issue open` + `comment`, `fg protection set`,
   real `fg workflow run` -> `recover` -> `publish`, `fg backup export`,
   `fg fsck`, `fg doctor`, and baseline `fg bundle export`).
3. **Stage 2 (`upgrade_in_place`):** stops `old_fg` and opens the exact same
   storage root with `new_fg`; verifies `fg fsck`, `fg doctor`, issue &
   protection visibility, byte-identical baseline `fg bundle export`, live
   `fg serve-http --allow-receive` + stock `git clone` + stock `git push`, and a
   post-upgrade `fg issue open`.
4. **Stage 3 (`rollback_to_old`):** stops `new_fg` and re-opens the upgraded
   storage with `old_fg` under the declared rollback rule (`compatible`
   forward-compatible read + `fg fsck` + `fg doctor` + stock `git clone`, or
   typed exit-2 refusal for `migrate-forward` / `refuse-older`).
5. **Stage 4 (`planted_future_major`):** mutates ONLY `schema_major` of the
   `authority-head` `FGC1` frame in `authority.fsqlite` (`fgit_head_slot` and
   matching `fgit_version_issuance`) to unknown future major `99`; verifies BOTH
   `old_fg` and `new_fg` refuse `fg fsck` and `fg doctor` with exit `2` and a
   typed schema/major error, while an unmodified permitted twin passes on both.
6. **Stage 5 (`mixed_version_restore`):** restores `old_fg`'s backup archive
   into a fresh storage root (`--destination-instance 2`) using `new_fg backup
   restore` and verifies `new_fg doctor`, `new_fg fsck`, preserved issues and
   branch protection, and byte-identical `fg bundle export`.

Every run writes:

- Per-step NDJSON (`steps.ndjson`) with `sha_old`, `sha_new`, `repo`, `stage`,
  `step`, `elapsed_ms`, `outcome`, and `refusal_cause`.
- Machine-readable receipt (`upgrade_receipt.json`, schema
  `frankengit.upgrade_campaign.v1`) carrying both SHAs, both binary SHA-256
  digests, `old_sha_selection`, and the full schema-family audit.

## 4. Explicit Non-Claims

- This contract and `LANE-013` cover **single-node, single-tenant** upgrades,
  rollback, and mixed-version recovery only.
- Hosted multi-node rolling upgrades (`frankengit-fg036b-distributed-faults-3ab`)
  and multi-region mixed-version operation are explicitly excluded.

## 5. Licence

FrankenGit is licensed under `LicenseRef-MIT-OpenAI-Anthropic-Rider` (the MIT
licence plus the OpenAI/Anthropic rider; **not** OSI-approved open source — see
[`docs/LICENSING_DECISION.md`](LICENSING_DECISION.md)).
