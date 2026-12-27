# Joint Budget Ledger and Operator Recovery (`frankengit-6cyf`)

This document describes the single-host cross-process joint budget ledger governing foreground Git/forge operations alongside background repair, checkpoint, and outbox work, plus operator inspection and recovery procedures (Plan A4, O2, O5).

All terms in this repository are governed by `LicenseRef-MIT-OpenAI-Anthropic-Rider` (non-OSI; see [`LICENSING_DECISION.md`](LICENSING_DECISION.md)).

## 1. Conserved Budget and On-Disk Ledger

All four service classes (`foreground`, `repair`, `checkpoint`, `outbox`) share one conserved finite resource pool per repository, coordinated across OS processes (`fg serve-http`, `fg repair`, `fg checkpoint`, `fg webhook`, `fg doctor`) through:

- `<storage_root>/maintenance/joint-budget.v1` — private (`0600`) conserved ledger serialized atomically via `0600` temp file + `sync_all` + `rename` + parent directory `sync_all`.
- `<storage_root>/maintenance/joint-budget.v1.lock` — private (`0600`) exclusive `flock(2)` coordinator inside `<storage_root>/maintenance/` (`0700`).

Each class has a guaranteed share, its service floor. No other class can use it. What is left over is shared headroom, and a class that takes more than its share bursts into it.

`fg serve-http` starts with `--budget-controller lyapunov`. When foreground work is under pressure and the load does not fall, this governor holds back bursts of repair, checkpoint and outbox work. It never holds back work within the guaranteed share, so a busy server still repairs, checkpoints and delivers. A burst that it holds back is refused with "already uses its guaranteed share, and foreground work is under pressure". The caller can try again later. With `--budget-controller static` only the shares count, and bursts use free headroom at any time.

The ledger is strictly non-authoritative coordination state: it never replaces `RepositoryAuthorityHead`, never introduces a second executor or truth store, and never weakens publication durability or cancellation semantics.

## 2. Single-Host Constraint and Liveness Semantics

- **Single-host only:** Cross-process liveness uses Linux `/proc/<pid>/stat` start ticks and `/proc/self/ns/pid` PID-namespace inodes. PID-namespace inodes are local to a single kernel and are **not** unique across distinct hosts (for example, the initial PID namespace shares the same inode across Linux hosts). Do **not** share one `<storage_root>` across multiple hosts for joint-budget coordination; multi-host coordination belongs to hosted operations (`FG-065`).
- **Same PID namespace (Linux):** Affirmatively `Alive` processes retain active leases regardless of wall-clock duration. Affirmatively `Dead` processes (absent PID, zombie/dead state, or recycled start ticks) are reclaimed immediately on the next lock acquisition.
- **Foreign PID namespace (e.g., separate containers sharing one host volume) or non-Linux hosts:** Liveness evaluates as `Unknown`, protected by a conservative `300 s` fallback safety TTL (`LEASE_TTL_MS`). Long-running repair walks, repository checkpoints, and outbox drains automatically renew active leases every `30 s` (`ScopedJointPermit::maybe_renew()`) so multi-minute maintenance loops never expire or double-grant capacity across container boundaries.
- **Failed-settlement retry:** If a permit settles while the lock or ledger cannot be written (for example, transient `ENOSPC`, `EMFILE`, or lock-file I/O error), the pending settlement `(lease_id, pid, pid_start_ticks, pid_ns_inode, outcome, actual_consumed)` is retained in-process and drained automatically on the next successful ledger access for that `<storage_root>/maintenance` directory before admission or diagnostics compute headroom.

## 3. Inspection and Corrupt-Ledger Recovery

If `maintenance/joint-budget.v1` is truncated, corrupt, or undecodable, admission fails closed with `JointBudgetRefusal::Closed` (`joint budget controller is closed ...`) rather than silently dropping active leases or over-admitting work.

### Inspecting Live Joint-Budget Diagnostics

```bash
frankengit doctor <storage-root> <tenant-id-hex> <repository-id-hex> --joint-budget
```

Reports `pool_conserved`, `closed`, total/available/granted slots, outstanding permits, queued waiters, per-class completions, total refusals, and queue ages. When the ledger is unreadable or closed (`closed=true` or `pool_conserved=false`), `fg doctor --joint-budget` also prints a `joint_budget_recovery_hint:` line naming the exact repair command below.

### Quarantining and Rebuilding an Undecodable Ledger

```bash
frankengit doctor <storage-root> <tenant-id-hex> <repository-id-hex> --repair-joint-budget
```

(May also be combined with `--joint-budget` to print full post-recovery diagnostics.)

Recovery guarantees:

1. **Idempotent on healthy ledgers:** If `maintenance/joint-budget.v1` decodes cleanly, `--repair-joint-budget` returns `status=healthy` without dropping any active leases or counters.
2. **Forensic quarantine before rebuild:** If the ledger is empty, truncated, or undecodable (and is a regular non-symlink file), it is renamed atomically to `<storage_root>/maintenance/joint-budget.v1.corrupt.<unix_ms>.<pid>.<seq>` before a fresh `sync_all`'d ledger is written.
3. **No stale-ID collision after rebuild:** Rebuilt ledgers seed `next_lease_id` and `next_waiter_id` monotonically from wall-clock milliseconds, and every settlement/renewal matches `(lease_id, pid, pid_start_ticks, pid_ns_inode)`, so any still-running process holding a pre-rebuild permit cannot evict a newly issued post-rebuild lease.
