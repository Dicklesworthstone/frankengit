# Capacity Quotas and Stored-Byte Accounting (`frankengit-epic-zy8q.38`)

This document is the normative definition of **stored bytes**, **per-account capacity caps**, **two-phase admission reservations**, **warning hysteresis**, and **operator-only daily usage records** in FrankenGit.

All terms in this repository are governed by `LicenseRef-MIT-OpenAI-Anthropic-Rider` (non-OSI; see [`LICENSING_DECISION.md`](LICENSING_DECISION.md)).

## 1. Normative Definition of Stored Bytes

A repository's **stored bytes** (`total_stored_bytes`) is the exact sum of four explicitly counted durable categories and excludes five explicitly uncounted categories:

```text
total_stored_bytes =
    objects_bytes
  + forge_records_bytes
  + release_attachments_bytes
  + lfs_payloads_bytes
```

| Storage Category | Counted? | Exact Accounting Rule | Reconcile Source |
| :--- | :--- | :--- | :--- |
| **Git objects** (`objects_bytes`) | **Counted** | Exact on-disk byte length (`metadata.len()`) of every committed regular file under `<storage_root>/objects/`, `<storage_root>/segments/`, and `<storage_root>/compacted/`. Today `fg` stores objects whole and uncompressed (plus fixed `FGOB`/segment envelope framing), so `objects_bytes` tracks expanded object sizes; once delta/compressed storage lands, the exact same physical-byte rule automatically reflects delta-encoded sizes. | Directory walk over `objects/`, `segments/`, and `compacted/`. |
| **Forge records** (`forge_records_bytes`) | **Counted** | Exact canonical encoded byte length (`fgit_codec::wire::encode_body`) of every unique committed `ForgeEventBatch` reachable from the repository's authenticated `RepositoryAuthorityHead` (forge position entries and outbox entries). Measuring canonical batch bytes rather than SQLite database file size prevents WAL/SHM/B-tree slack from introducing spurious reconcile drift. | Replay of unique committed `ForgeEventBatch` roots from `RepositoryAuthorityHead`. |
| **Release assets & attachments** (`release_attachments_bytes`) | **Counted** | Exact payload byte length of committed live native release assets and issue/PR/comment attachments stored in `<storage_root>/forge-custody` (matching `compute_custody_totals`). | Canonical live releases + attachments custody totals at `RepositoryAuthorityHead`. |
| **LFS payloads** (`lfs_payloads_bytes`) | **Counted** | Exact on-disk byte length (`metadata.len()`) of every committed regular file under the repository's configured `http_lfs_root` / `receive_lfs_root` (deduplicated when both point to the same directory), excluding ephemeral `.tmp` staging files. | Directory walk over configured LFS root(s). |
| **Derived indexes** | **Excluded** | `<storage_root>/derived-index-generations/` (commit-graph and upload-visibility snapshots), lexical index directories, and symbol index directories are rebuildable non-authoritative projections (`AGENTS.md` §5.1) and are never charged against account quota. | Explicitly excluded. |
| **Quarantine & staging** | **Excluded** | `<storage_root>/staging/` holds unpublished, sync-in-flight or rejected push bytes that are removed on refusal/drop (`frankengit-tz5z`). | Explicitly excluded. |
| **Caches & packs** | **Excluded** | `<storage_root>/received-packs/` is a bounded operator cache. | Explicitly excluded. |
| **Authority WAL / locks / manifests** | **Excluded** | `authority.fsqlite*` (`-wal`, `-shm`, `-wal-cert`, migration state), `retention/`, `manifests/`, and `*.lock` files are database engine / concurrency overhead. | Explicitly excluded. |
| **Operator config & telemetry** | **Excluded** | Per-route credential tables, HTTP repository catalogs, capacity ledger files, and `daily-usage/YYYY-MM-DD.ndjson` belong to operator administration. | Explicitly excluded. |

An account's **account stored bytes** is the exact sum of `total_stored_bytes` across every repository owned by that account (plus active in-flight reservations during admission checks).

## 2. Four Operator-Configured Per-Account Caps

Each account (keyed by its canonical `PrincipalId`) may carry four independent hard caps configured by the operator (and, in `frankengit-epic-zy8q.39`, pushed by signed capacity entitlements):

1. **`account_stored_bytes_cap`**: maximum total stored bytes across all repositories owned by the account.
2. **`repo_stored_bytes_cap`**: maximum stored bytes in any single repository owned by the account.
3. **`writes_per_window_cap` + `write_window_secs`**: maximum accepted writes per sliding window (default 60 seconds) summed across the account principal **and** every sponsored `fgagent_` credential it sponsors.
4. **`active_agent_credentials_cap`**: maximum number of currently active (non-revoked, non-expired) sponsored `fgagent_` credentials for the account.

Boundary rule:
- A write landing **strictly below or exactly on** a cap (`usage + request <= cap`) is **admitted**.
- The **first** write that would exceed a cap (`usage + request > cap`) is **refused** before publication with a typed `CapacityCapRefusal` carrying `cap_kind`, `account_id`, `repository`, `cap_value`, `current_usage`, `request_size`, and stable `refusal_cause`. A refused push publishes nothing.

| `cap_kind` | Stable `refusal_cause` |
| :--- | :--- |
| `account_stored_bytes` | `account_stored_bytes_exceeded` |
| `repository_size` | `repository_size_cap_exceeded` |
| `write_ceiling` | `account_write_ceiling_exceeded` |
| `active_agent_credentials` | `agent_credential_cap_exceeded` |

## 3. Two-Phase Admission Reservation Protocol

To prevent concurrent writes (including pushes to two different repositories of the same account on two different `fg serve-http` listeners) from overshooting a cap, admission enforces a cross-process file-locked (`advisory-lock`) two-phase reservation protocol stored in the operator's private `--capacity-state-dir` (`0700` directory, `0600` atomic `sync_all` ledger + parent directory `sync_all`):

1. **Phase 1 — Pre-quarantine reservation:**
   - Reap any stale reservations held by affirmatively dead PIDs (using Linux PID + PID-namespace verification; foreign PID namespaces fail safe via TTL).
   - Check `writes_per_window_cap` (`writes_in_window + 1 <= cap`). If exceeded, refuse immediately before retaining any pack bytes.
   - Compute available headroom for both account and repository:
     - `account_headroom = account_cap.saturating_sub(account_used + account_reserved)`
     - `repo_headroom = repo_cap.saturating_sub(repo_used + repo_reserved)`
   - Reserve `phase1_bytes = receive_envelope_bytes.min(account_headroom).min(repo_headroom)` under a unique `reservation_id`. (When headroom is `0`, `phase1_bytes = 0` so a 0-byte ref deletion can still proceed while any positive stored-byte delta is refused in Phase 2.)
2. **Phase 2 — Post-quarantine refinement:**
   - After quarantine validation succeeds and BEFORE linking any staged objects, compute the exact stored-byte delta (`exact_delta_bytes = staging.staged_physical_bytes()`) for objects not already present in the repository store.
   - Under the cross-process ledger lock, verify:
     - `account_used + other_account_reservations + exact_delta_bytes <= account_cap`
     - `repo_used + other_repo_reservations + exact_delta_bytes <= repo_cap`
   - If either check fails, release the reservation immediately and return the typed `CapacityCapRefusal` (publishing nothing; dropping `ReceiveStaging` deletes all staged files).
   - Otherwise, update the reservation in place from `phase1_bytes` to `exact_delta_bytes`, immediately returning unused headroom to concurrent writers.
3. **Phase 3 — Commit or Release:**
   - On canonical `RepositoryAuthorityHead` publication commit: atomically remove the reservation, add the exact committed delta to the repository's stored-byte counters, append one accepted write timestamp to the sponsor account's sliding window, evaluate warning hysteresis, and update the daily operator usage record.
   - On any refusal, cancellation, timeout, CAS loss, or drop: the RAII reservation guard atomically removes `reservation_id`, leaving zero leaked reserved bytes.

## 4. Warning Hysteresis (`80%` and `100%`)

For every configured cap, two warning thresholds are evaluated using exact integer cross-multiplication (`u128`, zero floating point):

- **`80%` warning:** crossed when `usage * 100 >= cap * 80` (with `cap > 0`).
- **`100%` warning:** crossed when `usage >= cap` (with `cap > 0`).

Hysteresis rule:
- Each threshold starts **armed**.
- When an upward transition crosses an armed threshold, the warning fires **once** and **disarms**.
- Further writes while usage remains at or above the threshold do **not** refire the warning.
- The threshold **re-arms** only after usage falls strictly below it (`usage * 100 < cap * 80` for 80%, `usage < cap` for 100%), after which a subsequent upward crossing fires once again.

## 5. Usage Views, Daily Operator Records, and Privacy Invariant

- **HTTP Usage API:**
  - `GET <route>/api/v1/account/usage` (authenticated via account session `fg_ses_` or canonical PAT `fg_pat_`): returns JSON with account caps, total stored bytes, active reservations, write-window count, active agent credentials count, emitted warnings, and per-repository breakdown.
  - `GET <route>/api/v1/usage` (authenticated with route read authorization): returns JSON with repository stored-byte breakdown, per-repository cap, active warnings, and owning-account summary.
- **HTML Usage Page:**
  - `GET <route>/ui/usage` (and `<route>/ui/usage/`): strict-CSP (`default-src 'none'`) HTML view displaying account & repository capacity usage, caps, utilization percentages, breakdown by storage category, and active warnings.
  - All usage endpoints pass through `smart_http/server/access.rs`: unauthorized callers on private repositories receive byte-for-byte absent responses (`frankengit-epic-zy8q.28`).
- **Operator-Only Daily Records:**
  - Written inside `<capacity-state-dir>/daily-usage/YYYY-MM-DD.ndjson` (`0600` atomic updates) with per-account stored bytes (broken down by category) and accepted daily writes.
- **Metrics Privacy Invariant:**
  - `/metrics` exposition NEVER contains any account ID, principal ID, or repository name/ID.

## 6. Resilience, Bounded Ledger Compaction, and Operator Recovery

- **Failed-Release Retry:** If a reservation guard drops while the capacity ledger cannot be locked or written (e.g., transient `ENOSPC`, `EMFILE`, or lock-file I/O error), its reservation ID is recorded in the process-wide coordinator for that `--capacity-state-dir` and automatically drained on that process's next successful ledger access (matching `(pid, start_ticks, pid_ns_inode)`) before headroom or write counts are evaluated, preventing account lockout.
- **Write-Time 4 MiB Bound & Compaction:** `capacity-ledger.v1` is strictly bounded to `4 MiB` on both read and write. Before persisting, if serialization exceeds `4 MiB`, the store automatically compacts expired write-window timestamps, trims old warning-event history (preserving hysteresis `warning_states`), and drops empty default account entries; if irreducible state still exceeds `4 MiB`, the write refuses cleanly before writing an unreadable file.
- **Corrupt or Oversized Ledger Recovery:** Normal admission paths fail closed if `capacity-ledger.v1` is corrupt or exceeds `4 MiB`. Operators can recover without losing the forensic artifact via either:
  - `fg quota reconcile <storage_root> <tenant_hex> <repo_hex> --state-dir <dir> --account <32hex> --apply` (atomically quarantines the unreadable file to `capacity-ledger.v1.corrupt-*`, rebuilds a clean ledger populated with the live store measurement, and emits `ledger_rebuilt: true`); or
  - `fg quota repair-ledger --state-dir <dir>` (idempotently quarantines an undecodable/oversized ledger and installs a fresh empty ledger so caps and reconciled usage can be re-applied).
- **Single-Host Scope:** Cross-process PID + PID-namespace liveness applies to processes sharing one Linux host and one `--capacity-state-dir`. Multi-host shared storage roots are outside the single-node edition.
