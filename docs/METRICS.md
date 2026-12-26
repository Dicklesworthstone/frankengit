# FrankenGit Operator Metrics, Alert Rules, and Status Probes

`fg serve-http` exposes Prometheus text-format (`0.0.4`) operational metrics
written by a first-party, pure-Rust, zero-floating-point encoder (no external
metrics crate). Metrics are strictly non-disclosing: every label comes from a
closed enumeration and **no label ever carries a route, repository name or ID,
tenant ID, account, principal, token, or filesystem path**.

## Endpoints and access control

1. **Main listener (`GET /metrics`):**
   - Always available on `fg serve-http` behind the exact same 64-lowercase-hex
     operator bearer credential and read-scope check used by
     `/api/v1/repositories` and `/api/v1/installation/entitlement`.
   - Unauthenticated requests (including any non-loopback peer without a valid
     bearer token) are refused with `401 Unauthorized`
     (`WWW-Authenticate: Bearer realm="frankengit"`) before emitting any metric
     bytes.
   - Valid tokens lacking read scope are refused with `403 Forbidden`.
   - Non-`GET` methods return `405 Method Not Allowed` (`Allow: GET`); query
     strings or unexpected framing return `400 Bad Request`.
2. **Dedicated loopback listener (`--metrics-address 127.0.0.1:<port>` or `[::1]:<port>`):**
   - Refuses any non-loopback bind address at startup.
   - Allows loopback peers to scrape `GET /metrics` without a bearer credential.
   - Refuses any non-loopback peer without a valid operator bearer credential
     with `401 Unauthorized`.
   - Drains cleanly alongside the main listener on `--stop-file` or bounded
     session completion.

Optional operator sampling flags on `fg serve-http` (single-repository and
multi-repository catalog modes):

- `--metrics-address <numeric-loopback-address>`: bind a dedicated loopback
  `/metrics` listener (use `:0` for an ephemeral port; the bound endpoint is
  reported via the `smart_http_metrics_listening` JSON event on `stderr`, and
  also as `metrics_url` on `smart_http_listening` when startup binds the
  metrics listener before readiness).
- `--import-receipts-dir <directory>`: directory holding JSON `fg import`
  receipts sampled off-path for `frankengit_imports_total{outcome}`.
- `--backup-receipt-file <path>`: path to the latest backup receipt file (or
  directory of receipt files) sampled off-path for
  `frankengit_backup_latest_age_seconds` and
  `frankengit_backup_receipt_present`.

## Off-path sampling guarantee

Storage-root byte accounting, `rustix::fs::statvfs` data-volume free-space
probing (`DEP-118`, no new crate or feature), import-receipt scanning, and
backup-receipt age checks execute exclusively on a dedicated background sampler
thread on a fixed interval (default 30 seconds). The sampler publishes its
results through lock-free atomics, so request threads never wait on disk walks
or `statvfs`, and blocked storage sampling adds zero latency to Git or HTTP
request handling.

## Metric families

| Metric family | Type | Labels (closed enumerations) | Description |
| --- | --- | --- | --- |
| `frankengit_http_requests_total` | counter | `service_class` (`git_upload`, `git_receive`, `native_api`, `discovery`, `browser`, `lfs`, `outcomes`, `artifacts`, `metrics`, `unknown`), `outcome` (`ok`, `refused`) | Completed HTTP requests by coarse service class and outcome. |
| `frankengit_http_refusals_total` | counter | `cause` (`bad_request`, `unauthorized`, `forbidden`, `not_found`, `conflict`, `precondition`, `too_large`, `header_too_large`, `media_type`, `range_not_satisfiable`, `method_not_allowed`, `expectation_failed`, `timeout`, `rate_limited`, `unavailable`, `cross_site`) | Typed HTTP refusals mapped exhaustively from `Status`. |
| `frankengit_http_in_flight_requests` | gauge | *(none)* | Current number of in-flight HTTP requests on the main listener. |
| `frankengit_writer_gate_wait_seconds` | histogram | `le` (`0.001`, `0.005`, `0.01`, `0.025`, `0.05`, `0.1`, `0.25`, `0.5`, `1`, `2.5`, `5`, `10`, `+Inf`) | Time spent waiting to acquire a repository `WriterGate` admission slot (`_bucket`, `_sum`, `_count`). |
| `frankengit_git_pushes_accepted_total` | counter | *(none)* | Git Smart HTTP `git-receive-pack` RPCs that completed with ref commands. Flush-only probes count as HTTP requests only. |
| `frankengit_http_bytes_in_total` | counter | *(none)* | Total HTTP request bytes read by the gateway. |
| `frankengit_http_bytes_out_total` | counter | *(none)* | Total HTTP response bytes written by the gateway. |
| `frankengit_pack_cache_hits_total` | counter | *(none)* | Aggregate disposable pack-computation cache hits across served routes. |
| `frankengit_pack_cache_misses_total` | counter | *(none)* | Aggregate disposable pack-computation cache misses across served routes. |
| `frankengit_process_uptime_seconds` | gauge | *(none)* | Whole seconds elapsed since the listener started. |
| `frankengit_build_info` | gauge | `build_sha` (compile-time build revision string) | Constant `1` identifying the running build SHA. |
| `frankengit_storage_root_bytes` | gauge | `component` (`authority`, `objects`, `indexes`, `other`) | Sampled bytes on disk across configured storage roots by coarse component. |
| `frankengit_data_volume_free_bytes` | gauge | *(none)* | Non-root available bytes on the data volume (`statvfs` `f_bavail * f_frsize`). |
| `frankengit_data_volume_total_bytes` | gauge | *(none)* | Total bytes on the data volume (`statvfs` `f_blocks * f_frsize`). |
| `frankengit_imports_total` | gauge | `outcome` (`ok`, `failed`) | Count of observed `fg import` receipts in `--import-receipts-dir` by outcome. |
| `frankengit_backup_latest_age_seconds` | gauge | *(none)* | Age in whole seconds of the latest valid backup receipt observed at `--backup-receipt-file`. |
| `frankengit_backup_receipt_present` | gauge | *(none)* | `1` when a valid backup receipt is present and readable, `0` otherwise. |
| `frankengit_backup_complete` | gauge | *(none)* | `1` when the latest backup receipt explicitly reports `"complete": true`, `0` when incomplete, legacy/unknown, missing, or malformed. |
| `frankengit_backup_completeness_state` | gauge | `state` (`complete`, `incomplete`, `unknown`, `missing`) | One-hot completeness classification of the latest backup receipt (`unknown` for legacy v1 receipts lacking `"complete"`). |
| `frankengit_backup_complete_present` | gauge | *(none)* | `1` when a verified complete backup timestamp is present (current complete receipt or preserved `last_complete_created_at_unix`), `0` otherwise. |
| `frankengit_backup_latest_complete_age_seconds` | gauge | *(none)* | Age in whole seconds since the newest **complete** backup; does not reset when an incomplete backup publishes a fresh receipt. |
| `frankengit_backup_restore_drill_status` | gauge | `status` (`passed`, `failed`, `skipped_scratch_space`, `unknown`) | One-hot status of the latest scheduled restore drill recorded in the receipt. |
| `frankengit_backup_restore_drill_failed_repositories` | gauge | *(none)* | Count of repositories whose latest restore drill detected a damaged or unrestorable archive. |
| `frankengit_backup_restore_drill_unproven_repositories` | gauge | *(none)* | Count of repositories whose archive has not been proven restored within the configured proof window. |
| `frankengit_backup_restore_drill_repository_status` | gauge | `route`, `status` (`failed`, `unproven`) | Emitted **only** for repositories with a failed or unproven restore drill (all affected routes on the loopback operator listener; strictly caller-authorized routes on the authenticated main listener so no cross-tenant existence oracle is created). |
| `frankengit_index_maintenance_running` | gauge | `index` (`lexical`, `symbols`) | `1` while the server maintains this search index, `0` while maintenance is interrupted (it is tried again by itself) or has ended. Present only for profiles configured with `--index-profile`. It does not say that the index is current. |
| `frankengit_index_maintenance_interruptions_total` | counter | `index` (`lexical`, `symbols`) | Runs of index maintenance that failed since the listener started. |
| `frankengit_workflow_service_running` | gauge | *(none)* | `1` while the server looks for new workflow events, `0` while that is interrupted (it is tried again by itself) or has ended. Present only with `--workflow-trusted-local`. It says nothing about the result of a workflow. |
| `frankengit_workflow_service_interruptions_total` | counter | *(none)* | Runs of the workflow service that failed since the listener started. A value that keeps growing usually means an event without a result: see `fg workflow events list`. |
| `frankengit_metrics_samples_total` | counter | *(none)* | Completed off-path background sampler passes. |
| `frankengit_metrics_sample_errors_total` | counter | *(none)* | Background sampler passes that encountered a filesystem or receipt read error. |

### Explicit non-disclosure boundary

Per-repository, per-tenant, per-account, and per-principal traffic/storage
metrics remain **out of scope** on shared listeners because any label naming a
route, repository, tenant, or principal would become an existence oracle. The
sole exception is `frankengit_backup_restore_drill_repository_status`, which is
emitted only when a repository's backup archive has failed or gone unproven in
the restore drill, is restricted to the caller's authorized routes on the main
listener (and loopback-only on `--metrics-address`), and never emits raw
tenant/repository IDs, tokens, or filesystem paths.

## Repository outcome-checkpoint headroom & auto-scheduler (`fg doctor --json`, `frankengit-sv9k`)

Long-lived `fg serve-http --continuous` nodes run an Asupersync region-owned
automatic `DecisionHistoryWithAdmissionClosureV1` outcome-checkpoint scheduler
under `fgit-resource` conserved joint foreground/maintenance budgets so
pre-layout-6 repositories never stall at `MAX_REPLAY_BATCHES = 65_536`.

Operator tuning flags on `fg serve-http --continuous --stop-file <path>`:

- `--auto-checkpoint-threshold <1..65535>`: soft uncheckpointed decision depth watermark (default `8192`).
- `--auto-checkpoint-priority <1..65535>`: priority-escalation watermark (default `max(32768, threshold)`).
- `--auto-checkpoint-poll-ms <10..60000>`: idle poll interval in ms (default `250`).
- `--auto-checkpoint-max-decisions <1..65536>`: retained decision ceiling per automatic pass (default `65536`).
- `--disable-auto-checkpoint`: opt out to manual `fg checkpoint outcomes` only.

Per-repository checkpoint health is exposed strictly via local trusted
`fg doctor <storage-root> <tenant> <repo> --json` (under the
`"outcome_checkpoint"` object in `frankengit.repo-doctor.v1`, never disclosed on
unauthenticated HTTP `/metrics`):

| Field | Type | Description |
| --- | --- | --- |
| `latest_decision_sequence` | integer | Latest canonical terminal decision sequence at authority head. |
| `last_checkpoint_sequence` | integer | Latest terminal decision sequence covered by the newest verified checkpoint capsule. |
| `last_checkpoint_generation` | integer \| null | Authority head generation of the newest verified checkpoint capsule. |
| `uncheckpointed_depth` | integer | Current uncheckpointed decision depth (`latest_decision_sequence - last_checkpoint_sequence`). |
| `remaining_headroom_before_65536` | integer | Remaining terminal decisions before `MAX_REPLAY_BATCHES = 65_536`. |
| `newest_checkpoint_corrupt_or_missing` | boolean | `true` when the newest acknowledged checkpoint capsule or retained leaf evidence fails verification (fail-closed; never silently rolls back). |
| `debt_age_secs` | integer | Whole seconds elapsed since uncheckpointed depth first became non-zero (`0` when clean). |
| `backoff_head_generation` | integer \| null | Authority head generation currently cached in deterministic refusal pause or joint-budget backoff. |
| `backoff_refusal_class` | string \| null | Closed refusal class (`corrupt_newest_checkpoint`, `limit_exceeded`, `joint_budget_pressure`, `authority_or_selection_fault`). Deterministic classes pause at `<= 1` attempt per unchanged head generation (zero CPU spin / zero fsync storm) until head advances or operator clears the fault. |
| `backoff_attempts_on_head` | integer | Attempts performed on `backoff_head_generation`. |
| `backoff_next_retry_ms` | integer | Next exponential backoff delay in ms (`0` when paused on an unchanged deterministic head or clean). |
| `auto_checkpoints_published` | integer | Cumulative automatic outcome checkpoints published root-last. |
| `cas_conflicts_yielded` | integer | Transient head-CAS / publication-custody conflicts yielded cleanly to foreground pushes. |
| `priority_escalated` | boolean | `true` when `uncheckpointed_depth >= 32_768`. |

## Alert rules (`ops/metrics/alerts.yml`)

| Alert | Severity | Condition | Duration |
| --- | --- | --- | --- |
| `FrankenGitDataVolumeLowSpace` | `warning` | `10% <= free / total < 20%` | `5m` |
| `FrankenGitDataVolumeCriticalSpace` | `critical` | `free / total < 10%` | `2m` |
| `FrankenGitHighRefusalRate` | `warning` | `sum by (cause) (rate(frankengit_http_refusals_total[5m])) > 0.5` | `5m` |
| `FrankenGitImportFailed` | `critical` | `frankengit_imports_total{outcome="failed"} > 0` or `increase(...[15m]) > 0` | `0m` |
| `FrankenGitBackupStale` | `critical` | `frankengit_backup_complete_present == 0` or `frankengit_backup_latest_complete_age_seconds > 93600` (26 h) | `5m` |
| `FrankenGitBackupRestoreDrillFailed` | `critical` | `frankengit_backup_restore_drill_failed_repositories > 0` | `0m` |
| `FrankenGitBackupRestoreDrillUnproven` | `warning` | `frankengit_backup_restore_drill_unproven_repositories > 0` | `5m` |
| `FrankenGitListenerDown` | `critical` | `up{job="frankengit"} == 0` | `1m` |

Validate and unit-test alert rules locally with Prometheus `promtool`:

```bash
promtool check rules ops/metrics/alerts.yml
promtool test rules ops/metrics/alerts_test.yml
```

## External status probes (`scripts/ops/status_probe.py`)

Run from outside the host against a dedicated probe repository:

```bash
python3 scripts/ops/status_probe.py \
  --repo-url https://git.example.com/22222222222222222222222222222222.git \
  --ui-url https://git.example.com/ui/ \
  --metrics-url https://git.example.com/metrics \
  --token-file /etc/frankengit/probe-token
```

Each probe (`git_clone_push`, `ui_shell`, `metrics_health`, and `import_queue`)
emits one NDJSON line carrying `sha`, `metric_family`, `injected_failure`,
`alert`, `probe`, `peer_class`, `outcome`, `refusal_cause`, and `elapsed_ms`.
Exits `0` when every configured probe succeeds and `1` otherwise.

## Licence

FrankenGit is licensed under `LicenseRef-MIT-OpenAI-Anthropic-Rider` (the MIT
licence plus the OpenAI/Anthropic rider; not OSI-approved open source — see
[`docs/LICENSING_DECISION.md`](LICENSING_DECISION.md)).
