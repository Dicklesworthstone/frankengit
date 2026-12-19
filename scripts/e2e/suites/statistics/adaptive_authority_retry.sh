#!/usr/bin/env bash
# e2e: first production consumer of fgit-statistics — adaptive vs fixed
# authority-CAS contention retry across live concurrent-writer HTTP campaigns.
# Bead: frankengit-root-doctrine-x2mv.4.37
#
# Drives the prebuilt `fg` binary through scripts/e2e/concurrent_writers_smoke.py
# in four interleaved runs:
#   1. fixed-1    (baseline, --authority-retry-policy fixed)
#   2. adaptive-1 (candidate, --authority-retry-policy adaptive)
#   3. fixed-2    (A-A control, --authority-retry-policy fixed)
#   4. adaptive-2 (candidate repeat, --authority-retry-policy adaptive)
#
# Verifies:
#   AC1: identical terminal decision classes across adaptive and fixed policies.
#   AC2: raw loser latency distributions (p50/p95/p99/max) and exact store
#        attempt / retry counters recorded in a retained JSON artifact.
#   AC3: fixed mode never admits candidate bounds; adaptive mode starts on the
#        pinned 2..=512 ms fallback until warmup support is satisfied and only
#        admits 1..=256 ms when gated clean (any evidence-gap/regime-alarm
#        reverts to 2..=512 ms).
#   AC4: every fg serve-http process emits statistical_policy_epoch JSON lines
#        carrying all seven AGENTS.md §8 evidence bindings plus summary counters.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/../../oracle/suite.sh"

E2E_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=../../lib.sh
. "${FGE_LIB:-$E2E_ROOT/lib.sh}"

fge_init adaptive-authority-retry
fge_context helper_runtime python3
fge_kind e2e-binary
fge_context bead frankengit-root-doctrine-x2mv.4.37
fge_context evidence_class e2e_binary_stock_client
fge_context git_version "$("$GIT_ORACLE_BIN" --version)"
fge_context non_claim 'Single-host loopback concurrent-writer campaign (2 fixed A-A + 2 adaptive runs). Verifies outcome equivalence, live statistical policy epochs, and honest single-host latency/attempt measurements; does not claim multi-node throughput or cross-host contention improvements.'

fge_phase setup
FG_BIN="${FG_BIN:-}"
fge_assert_cmd X2MV437-001 'FG_BIN names a prebuilt fg binary' test -n "$FG_BIN"
[ -x "$FG_BIN" ] || fge_die 'FG_BIN must name a prebuilt executable'

WORK="$(fge_tempdir adaptive-authority-retry)"

# Refusal twin paired with the permitted adaptive/fixed runs below:
# an unsupported --authority-retry-policy value must fail closed before opening a listener.
fge_phase action
fge_capture invalid-retry-policy \
  "$FG_BIN" serve-http "$WORK/unused-node" \
    11111111111111111111111111111111 22222222222222222222222222222222 \
    127.0.0.1:0 --trusted-local --token-file "$WORK/unused-token" \
    --principal 33333333333333333333333333333333 \
    --authority-retry-policy invalid-mode || true
fge_assert_ne X2MV437-002 0 "$FGE_LAST_EXIT" \
  'unsupported --authority-retry-policy value is refused with non-zero exit'
fge_assert_contains X2MV437-003 "$FGE_LAST_STDERR" 'unsupported --authority-retry-policy' \
  'unsupported --authority-retry-policy refusal explains the permitted values on stderr'

run_one() {
  local label="$1"
  local policy="$2"
  local aid="$3"
  local summary_file="$WORK/${label}.json"
  fge_run_timeout 1800 "campaign-${label}" \
    python3 "$E2E_ROOT/concurrent_writers_smoke.py" \
      --fg "$FG_BIN" \
      --authority-retry-policy "$policy" \
      --summary "$summary_file" || true
  fge_assert_exit "$aid" 0 "$FGE_LAST_EXIT" \
    "concurrent_writers_smoke.py (${label}, policy=${policy}) completed cleanly"
  if [[ -f "$summary_file" ]]; then
    fge_artifact "$summary_file" "summary-${label}"
  fi
}

run_one fixed-1    fixed    X2MV437-010
run_one adaptive-1 adaptive X2MV437-011
run_one fixed-2    fixed    X2MV437-012
run_one adaptive-2 adaptive X2MV437-013

REPORT="$WORK/campaign-report.json"
python3 - "$WORK" "$REPORT" <<'PY'
import json
import sys
from pathlib import Path

work = Path(sys.argv[1])
report_path = Path(sys.argv[2])

runs = {}
for label in ("fixed-1", "adaptive-1", "fixed-2", "adaptive-2"):
    p = work / f"{label}.json"
    runs[label] = json.loads(p.read_text())

def percentile(values: list[float], pct: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    idx = min(len(ordered) - 1, int(round((pct / 100.0) * (len(ordered) - 1))))
    return round(ordered[idx], 3)

def summarize_latencies(values: list[float]) -> dict:
    return {
        "count": len(values),
        "min_ms": round(min(values), 3) if values else None,
        "p50_ms": percentile(values, 50.0),
        "p95_ms": percentile(values, 95.0),
        "p99_ms": percentile(values, 99.0),
        "max_ms": round(max(values), 3) if values else None,
        "raw_ms": sorted(values),
    }

EXPECTED_OUTCOMES = {
    "push_winners": 1,
    "push_typed_refusals": 7,
    "push_unknown": 0,
    "main_is_the_winner": True,
    "committed_push_reported_refused": 0,
    "edit_winners": 1,
    "edit_typed_refusals": 7,
    "edit_unknown": 0,
    "issue_title_is_the_winner": True,
    "issue_version": 2,
    "issue_events": 2,
    "edit_retries_identical": True,
    "push_retry_outcomes_stable": True,
    "main_unchanged_by_retries": True,
    "unknown_edits_resolved_by_retry": True,
    "unknown_pushes_resolved_by_retry": True,
    "main_survives_restart": True,
    "issue_survives_restart": True,
    "edit_retries_identical_after_restart": True,
    "comment_committed": 8,
    "comment_refused": 0,
    "comment_unknown": 0,
    "comment_transactions_unique": True,
    "issue_version_after_comments": 10,
    "issue_events_after_comments": 10,
    "issue_comment_count": 8,
    "comment_history_exact": True,
    "comments_preserve_issue_fields": True,
    "comment_retries_identical": True,
    "comments_unchanged_by_retries": True,
    "comment_retries_identical_after_restart": True,
    "comments_unchanged_after_restart_retries": True,
    "label_committed": 8,
    "label_refused": 0,
    "label_unknown": 0,
    "label_transactions_unique": True,
    "issue_version_after_labels": 18,
    "issue_events_after_labels": 18,
    "issue_labels_exact": True,
    "labels_preserve_issue_fields": True,
    "label_retries_identical": True,
    "labels_unchanged_by_retries": True,
    "label_retries_identical_after_restart": True,
    "labels_unchanged_after_restart_retries": True,
    "planted_lost_reply_committed": True,
    "planted_lost_reply_logged": True,
    "planted_lost_outcome_exit": 0,
    "planted_lost_outcome_kind": "committed",
}

def is_sha256_digest(val) -> bool:
    if not isinstance(val, str) or not val.startswith("alg:2:"):
        return False
    hex_part = val[len("alg:2:"):]
    return len(hex_part) == 64 and all(c in "0123456789abcdef" for c in hex_part)

outcome_mismatches = []
latency_sample_errors = []
fixed_policy_errors = []
adaptive_policy_errors = []
evidence_identity_errors = []
per_run_stats = {}

for label, data in runs.items():
    expected_mode = "fixed" if label.startswith("fixed-") else "adaptive"
    for k, want in EXPECTED_OUTCOMES.items():
        if data.get(k) != want:
            outcome_mismatches.append(f"{label}.{k}={data.get(k)!r} != {want!r}")

    push_losers = data.get("push_loser_latencies_ms") or []
    edit_losers = data.get("edit_loser_latencies_ms") or []
    all_losers = data.get("all_loser_latencies_ms") or []
    if len(push_losers) != 7 or len(edit_losers) != 7 or len(all_losers) != 14:
        latency_sample_errors.append(
            f"{label}: push={len(push_losers)} edit={len(edit_losers)} all={len(all_losers)}"
        )

    s1 = data.get("server_1_retry_summary")
    s2 = data.get("server_2_retry_summary")
    e1 = data.get("server_1_retry_epochs") or []
    e2 = data.get("server_2_retry_epochs") or []
    if not isinstance(s1, dict) or not isinstance(s2, dict):
        evidence_identity_errors.append(f"{label}: missing authority_retry_summary on server-1 or server-2")
        continue
    if int(data.get("total_store_attempts", 0)) <= 0 or int(data.get("total_observations", 0)) <= 0:
        latency_sample_errors.append(f"{label}: zero store attempts or observations")

    for ordinal, s, epochs in ((1, s1, e1), (2, s2, e2)):
        if s.get("policy_mode") != expected_mode:
            (fixed_policy_errors if expected_mode == "fixed" else adaptive_policy_errors).append(
                f"{label}.server-{ordinal}.policy_mode={s.get('policy_mode')!r} != {expected_mode!r}"
            )
        if not epochs:
            evidence_identity_errors.append(f"{label}.server-{ordinal}: zero statistical_policy_epoch lines")
        if int(s.get("epochs_emitted", -1)) != len(epochs):
            evidence_identity_errors.append(
                f"{label}.server-{ordinal}: epochs_emitted={s.get('epochs_emitted')} != len(epochs)={len(epochs)}"
            )
        for idx, ep in enumerate(epochs):
            if ep.get("type") != "statistical_policy_epoch":
                evidence_identity_errors.append(f"{label}.s{ordinal}.ep{idx}: bad type")
            if ep.get("metric") != "authority-cas-contention-backoff-ms":
                evidence_identity_errors.append(f"{label}.s{ordinal}.ep{idx}: bad metric")
            if ep.get("population") != "authority-store-whole-txn-attempts":
                evidence_identity_errors.append(f"{label}.s{ordinal}.ep{idx}: bad population")
            if ep.get("selection") != "all-admitted-store-operations":
                evidence_identity_errors.append(f"{label}.s{ordinal}.ep{idx}: bad selection")
            wf, wl = ep.get("window_first"), ep.get("window_last")
            if not (isinstance(wf, int) and isinstance(wl, int) and 1 <= wf <= wl):
                evidence_identity_errors.append(f"{label}.s{ordinal}.ep{idx}: bad window {wf}..{wl}")
            if not isinstance(ep.get("regime_epoch"), int) or ep["regime_epoch"] < 1:
                evidence_identity_errors.append(f"{label}.s{ordinal}.ep{idx}: bad regime_epoch")
            if ep.get("candidate_policy_id") != "eprocess-adaptive-cas-backoff-v1":
                evidence_identity_errors.append(f"{label}.s{ordinal}.ep{idx}: bad candidate_policy_id")
            if ep.get("fallback_policy_id") != "pinned-exponential-jitter-2ms-512ms-v1":
                evidence_identity_errors.append(f"{label}.s{ordinal}.ep{idx}: bad fallback_policy_id")
            assumptions = ep.get("assumptions")
            if not isinstance(assumptions, list) or len(assumptions) != 3:
                evidence_identity_errors.append(f"{label}.s{ordinal}.ep{idx}: bad assumptions {assumptions!r}")
            if not is_sha256_digest(ep.get("toolchain_fingerprint")):
                evidence_identity_errors.append(f"{label}.s{ordinal}.ep{idx}: bad toolchain_fingerprint")
            if not is_sha256_digest(ep.get("evidence_canonical_sha256")):
                evidence_identity_errors.append(f"{label}.s{ordinal}.ep{idx}: bad evidence_canonical_sha256")
            ps = ep.get("policy_selection")
            if ps == "candidate":
                if ep.get("selected_policy_id") != "eprocess-adaptive-cas-backoff-v1" or ep.get("advisory_backoff_micros") != 1000:
                    evidence_identity_errors.append(f"{label}.s{ordinal}.ep{idx}: inconsistent candidate backoff")
            elif isinstance(ps, str) and ps.startswith("fallback:"):
                if ep.get("selected_policy_id") != "pinned-exponential-jitter-2ms-512ms-v1" or ep.get("advisory_backoff_micros") != 2000:
                    evidence_identity_errors.append(f"{label}.s{ordinal}.ep{idx}: inconsistent fallback backoff")
            else:
                evidence_identity_errors.append(f"{label}.s{ordinal}.ep{idx}: unknown policy_selection {ps!r}")

        if expected_mode == "fixed":
            if s.get("active_base_ms") != 2 or s.get("active_ceiling_ms") != 512:
                fixed_policy_errors.append(
                    f"{label}.s{ordinal}: bounds {s.get('active_base_ms')}..={s.get('active_ceiling_ms')} != 2..=512"
                )
            if s.get("selected_policy_id") != "pinned-exponential-jitter-2ms-512ms-v1":
                fixed_policy_errors.append(f"{label}.s{ordinal}: selected_policy_id={s.get('selected_policy_id')!r}")
            if any(ep.get("policy_selection") == "candidate" for ep in epochs):
                fixed_policy_errors.append(f"{label}.s{ordinal}: fixed mode admitted candidate epoch")

    if expected_mode == "adaptive":
        all_epochs = e1 + e2
        if not any(ep.get("policy_selection") == "candidate" for ep in all_epochs):
            adaptive_policy_errors.append(
                f"{label}: adaptive mode never admitted candidate epoch across servers (epochs={[ep.get('policy_selection') for ep in all_epochs]})"
            )
        if not any(ep.get("policy_selection") == "fallback:support-failure" for ep in e1):
            adaptive_policy_errors.append(
                f"{label}: server-1 did not start with warmup fallback:support-failure epoch"
            )

    per_run_stats[label] = {
        "policy_mode": expected_mode,
        "push_losers": summarize_latencies(push_losers),
        "edit_losers": summarize_latencies(edit_losers),
        "all_losers": summarize_latencies(all_losers),
        "push_winner_latency_ms": data.get("push_winner_latency_ms"),
        "edit_winner_latency_ms": data.get("edit_winner_latency_ms"),
        "total_store_attempts": data.get("total_store_attempts"),
        "total_retry_attempts": data.get("total_retry_attempts"),
        "total_observations": data.get("total_observations"),
        "total_contended_observations": data.get("total_contended_observations"),
        "total_dropped_observations": data.get("total_dropped_observations"),
        "server_1_summary": s1,
        "server_2_summary": s2,
        "server_1_epoch_selections": [ep.get("policy_selection") for ep in e1],
        "server_2_epoch_selections": [ep.get("policy_selection") for ep in e2],
    }

fixed_all_losers = (runs["fixed-1"].get("all_loser_latencies_ms") or []) + (runs["fixed-2"].get("all_loser_latencies_ms") or [])
adaptive_all_losers = (runs["adaptive-1"].get("all_loser_latencies_ms") or []) + (runs["adaptive-2"].get("all_loser_latencies_ms") or [])

report = {
    "type": "adaptive_authority_retry_campaign_report",
    "schema_version": 1,
    "outcome_equivalent": len(outcome_mismatches) == 0,
    "outcome_mismatches": outcome_mismatches,
    "latency_samples_valid": len(latency_sample_errors) == 0,
    "latency_sample_errors": latency_sample_errors,
    "fixed_policy_valid": len(fixed_policy_errors) == 0,
    "fixed_policy_errors": fixed_policy_errors,
    "adaptive_policy_valid": len(adaptive_policy_errors) == 0,
    "adaptive_policy_errors": adaptive_policy_errors,
    "evidence_identity_valid": len(evidence_identity_errors) == 0,
    "evidence_identity_errors": evidence_identity_errors,
    "aggregates": {
        "fixed_pooled_all_losers": summarize_latencies(fixed_all_losers),
        "adaptive_pooled_all_losers": summarize_latencies(adaptive_all_losers),
        "aa_fixed_1_p95_ms": per_run_stats["fixed-1"]["all_losers"]["p95_ms"],
        "aa_fixed_2_p95_ms": per_run_stats["fixed-2"]["all_losers"]["p95_ms"],
        "fixed_total_store_attempts": [
            runs["fixed-1"].get("total_store_attempts"),
            runs["fixed-2"].get("total_store_attempts"),
        ],
        "adaptive_total_store_attempts": [
            runs["adaptive-1"].get("total_store_attempts"),
            runs["adaptive-2"].get("total_store_attempts"),
        ],
        "fixed_total_retry_attempts": [
            runs["fixed-1"].get("total_retry_attempts"),
            runs["fixed-2"].get("total_retry_attempts"),
        ],
        "adaptive_total_retry_attempts": [
            runs["adaptive-1"].get("total_retry_attempts"),
            runs["adaptive-2"].get("total_retry_attempts"),
        ],
    },
    "runs": per_run_stats,
}

report_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
print(json.dumps(report["aggregates"], sort_keys=True))
PY

fge_artifact "$REPORT" adaptive-authority-retry-report

report_field() {
  python3 -c 'import json, sys; print(json.load(open(sys.argv[1]))[sys.argv[2]])' \
    "$REPORT" "$1" 2>/dev/null || echo missing
}

fge_phase assert
fge_assert_eq X2MV437-020 True "$(report_field outcome_equivalent)" \
  'AC1: adaptive and fixed policies produce identical terminal decision classes across all 4 concurrent-writer runs'
fge_assert_eq X2MV437-030 True "$(report_field latency_samples_valid)" \
  'AC2: raw loser latency samples and positive store-attempt counters were captured for baseline, adaptive, and A-A runs'
fge_assert_eq X2MV437-031 True "$(report_field fixed_policy_valid)" \
  'AC2/AC3: fixed baseline and A-A runs remain pinned to 2..=512 ms fallback without admitting candidate bounds'
fge_assert_eq X2MV437-032 True "$(report_field adaptive_policy_valid)" \
  'AC3: adaptive runs warm up on pinned fallback and admit candidate 1..=256 ms once support is established'
fge_assert_eq X2MV437-040 True "$(report_field evidence_identity_valid)" \
  'AC4: every fg serve-http statistical_policy_epoch log binds all seven AGENTS.md §8 evidence identity fields'

fge_phase teardown
