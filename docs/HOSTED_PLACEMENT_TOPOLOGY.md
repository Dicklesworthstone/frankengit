# Hosted Placement and Listener Supervision (`fg supervise`)

This document specifies FrankenGit's single-host hosted placement supervisor
(`fg supervise`, `frankengit-epic-zy8q.44`), its non-authority boundaries, its
Git SSH and whole-host recovery stance, and empirical measurements on 200
synthetic accounts comparing live catalog reload against isolated per-account
listener restarts.

## 1. Authority and Naming Boundaries

- **Non-authoritative routing hint (`AGENTS.md` §5.1):** The placement spec
  (`frankengit-hosted-placement-v1`), generated `frankengit-http-repositories-v1`
  catalogs, and published `frankengit.hosted-dispatch.v1` dispatch table are
  strictly operator routing hints. They carry zero repository authority and
  never alter canonical `RepositoryAuthorityHead` state. Every `fg serve-http`
  listener authenticates each repository's canonical `(tenant_id, repository_id,
  repository_incarnation_id)` before readiness and reloads `0600` credential
  tables on every request.
- **Immutable account and repository names (`frankengit-b5ph` Option C):**
  Account slugs and repository slugs are immutable for v1. Adding or removing a
  repository is admitted cleanly; renaming an existing `(tenant_id,
  repository_id, incarnation_id)` to a different route is refused with
  `route_rename_unsupported` while preserving every running listener.
- **Loopback-only listener ownership:** Every managed `fg serve-http` child
  binds a numeric loopback address (`127.0.0.1:<port>`). The Cloudflare Worker
  tunnel ingress or host-side reverse-proxy dispatcher reads the atomically
  published `dispatch.json` (`authority: "hint_only"`) to map each account and
  route to its current `http://127.0.0.1:<port>` listener.

## 2. Placement Model and OS Resource Limits

- **Dedicated accounts (`isolation = dedicated`):** Each dedicated account owns
  isolated `fg serve-http` listener process(es) (`acct-<account>`, automatically
  sharded as `shard-<n>-<account>` at `MAX_HTTP_REPOSITORY_ROUTES = 64` routes per
  listener). Noisy traffic on one dedicated account saturates only its own
  `--max-in-flight` slots and OS resource ceilings.
- **Shared-pool accounts (`isolation = shared`):** Small accounts are
  deterministically bin-packed into `pool-<n>` listeners up to
  `shared_max_routes` (`1..=64`).
- **Atomic private operator files:** Per-generation catalogs (`gen-<generation>.catalog`),
  credentials (`fg supervise write-credentials`), and `dispatch.json` are
  written to unique sibling temp files with mode `0600` (`O_EXCL`), `fsync`ed,
  and atomically `rename()`d into place; symlinks and non-private parents are
  refused.
- **OS resource limits (Linux `prlimit64`, `#![forbid(unsafe_code)]`):**
  Immediately after spawning each child, the supervisor applies configured
  per-listener `RLIMIT_AS` (`--rlimit-memory-mib`, minimum 64 MiB floor),
  `RLIMIT_NOFILE` (`--rlimit-nofile`, minimum 64), and `RLIMIT_NPROC`
  (`--rlimit-nproc`, minimum 8) via `rustix::process::prlimit` (`DEP-118`).
- **Child ownership, crash recovery, and cancellation reaping:** The Asupersync
  supervisor polls child health, detects unexpected listener exits (`SIGKILL`),
  restarts crashed listeners automatically with their exact catalog and OS
  limits (leaving previously committed canonical mutations recoverable via
  `/api/v1/outcomes`), and on cancellation (`--stop-file`, `SIGTERM`, `SIGINT`,
  or `Drop`) triggers every child's `--stop-file`, waits for
  `smart_http_drained`, escalates to `SIGTERM` -> `SIGKILL` if needed, and
  reaps every child PID (`live_children: 0`).

## 3. Git SSH (`fg serve-ssh`) Scope Decision for v1

`fg serve-ssh` provides pure-Rust encrypted non-loopback Git transport
(Curve25519 + ChaCha20-Poly1305 + Ed25519 host key + live-reloading deploy-key
files) without TLS dependencies. For the v1 hosted topology, `fg supervise`
explicitly scopes its managed process pool to **HTTP loopback listeners
(`fg serve-http`) only**. Multi-account Git SSH routing for account SSH keys
from `frankengit-epic-zy8q.26` is explicitly out of scope for v1 and requires a
dedicated follow-on SSH multiplexer/routing bead so account SSH keys are never
silently stranded or confused with per-repository deploy keys.

## 4. Whole-Host Recovery Boundary

Single-repository `fg backup` covers one repository's canonical source objects
and authority state only; it excludes canonical account/ownership/entitlement
state, SSH host keys, credential tables, and supervisor placement state.
Whole-host disaster recovery requires:

1. Restoring canonical repository storage roots (via per-repository `fg backup`
   capsules) and host-level operator state (`/etc/frankengit` credentials,
   account state, SSH host keys).
2. Running `fg supervise rebuild --accounts-root <dir> --output-spec <file>`,
   which opens every canonical repository via `OneNode::open_existing`, reads
   its true canonical `RepositoryIncarnationId` from authority (never trusting
   a stale text hint), and deterministically regenerates
   `frankengit-hosted-placement-v1`.
3. Starting `fg supervise run` on the rebuilt spec.

## 5. Empirical Measurements (200 Synthetic Accounts): Live Reload vs Per-Account Restart

Measured via `scripts/bench/hosted_topology_bench.sh` against debug `fg`
(`sha256:79cd49b6e383739fe02404020967330b938e7ab615bb2a1359d33a685a4dff42`) on
a 64-CPU Linux host (`5df711bc65f628ac63fc47e4519acecd37217b14` + `zy8q.44`
working tree; 200 synthetic accounts = 4 dedicated + 196 shared across 8 live
loopback `fg serve-http` listeners, `--max-in-flight 4`, `--rlimit-nofile 1024`):

| Metric | Live Catalog Reload (`--update-mode reload`) | Per-Account Restart (`--update-mode restart`) |
| --- | --- | --- |
| Active listeners for 200 accounts | 8 (4 dedicated + 4 shared pools) | 8 (4 dedicated + 4 shared pools) |
| Idle RSS per dedicated 1-route listener | 41.6–42.0 MB | 41.8–42.2 MB |
| Idle RSS per 64-route shared pool listener | 42.4–44.9 MB | 42.3–45.3 MB |
| Loaded RSS per dedicated listener | 46.8–56.6 MB | 47.0–56.1 MB |
| Loaded RSS per shared pool listener | 43.5–58.5 MB | 43.4–59.1 MB |
| Total host RSS for 200 accounts (idle / loaded) | 340.5 MB / 391.0 MB | 341.9 MB / 390.7 MB |
| Add-repo reconcile elapsed (`ded-000`) | 644 ms (0 PID change, 0 listener drop) | 600 ms (listener drain: 38 ms) |
| Unaffected accounts failed requests during add-repo | **0 / 65** (`p50=216 ms`, `p99=247 ms`) | **0 / 69** (`p50=205 ms`, `p99=239 ms`) |
| A-A control unaffected p99 (window 1 / window 2 / delta) | 226 ms / 236 ms (`Δ=10 ms`) | 226 ms / 249 ms (`Δ=23 ms`) |
| Saturation isolation (16x flood on `ded-000`, unaffected p99) | **243 ms** (`0 / 57` failed; `+7 ms` vs A-A max, within `10 ms` noise band) | **243 ms** (`0 / 56` failed; within `226..249 ms` A-A band) |
| Full supervisor shutdown & drain (all 8 listeners) | 158 ms (`live_children=0`) | 181 ms (`live_children=0`) |

### Design Decision

The measurements establish that **combining both mechanisms is strictly
superior to choosing only one**:

- **Live catalog reload (`--update-mode reload`, default)** handles routine
  repository additions and removals on both dedicated listeners and shared
  pools with zero PID/port churn and zero interruption to in-flight requests on
  that same listener (~644 ms end-to-end, dominated by opening and
  authenticating the new canonical repository before catalog swap).
- **Per-account dedicated listeners + isolated drain/restart fallback** provide
  hard noisy-neighbor saturation isolation (unaffected p99 remained inside the
  A-A noise band under 16x concurrent flood on `ded-000`) and cleanly apply
  listener-wide option changes (`--max-in-flight`, OS `prlimit64` ceilings, or
  `--allow-*` service flags) in ~600 ms (38 ms drain) with zero failed requests
  on unaffected accounts.

### Explicit Non-Claims and Applicability Limits

- Measurements above used a debug `fg` binary on one 64-CPU Linux host over
  loopback with empty initialized synthetic repositories; absolute latencies
  and RSS differ under `release-perf` builds, larger pack workloads, or
  remote TLS/tunnel hops.
- This document makes no claim about multi-host placement, distributed
  consensus, dynamic DNS/tunnel provisioning, or multi-account Git SSH
  multiplexing.
