#!/usr/bin/env bash
# e2e: FG-036b DISTRIBUTED FAULT MATRIX (bead frankengit-fg036b-distributed-faults-3ab).
#
# Root-level stable entry point registered in scripts/e2e/run_all.sh
# (RA_ROOT_CAMPAIGNS). Exercises BOTH:
#   1. Product multi-process campaign (`FG_BIN`): two live `fg serve-http` cell
#      OS processes sharing one durable repository root across SHA-1 and SHA-256,
#      with barrier-synchronized cross-cell concurrent push races, real OS
#      SIGSTOP/SIGCONT pause verified via /proc/<pid>/stat == 'T', stale-push
#      refusal on resume, cross-cell idempotent issue replay, real abrupt SIGKILL
#      cell loss + surviving cell + cold restart + `git fsck --strict` + `fg outcome`
#      exact-key recovery, under primary and alternate seeds.
#   2. Durable multi-process `FsqliteAuthorityStore` + FG-004b `LinearizabilityChecker`
#      campaign (`crates/fgit-authority-fsqlite/tests/distributed_fault_matrix.rs`):
#      spawns >=2 OS child processes per scenario against a shared file-backed
#      SQLite WAL `authority.db` across partitions, real SIGSTOP/SIGCONT pause,
#      3-process barrier CAS races, SIGKILL cell loss + impaired placement durability,
#      conflicting authority / adversarial receipts, clock skew/rollback, rolling
#      mixed-version schema-minor upgrade, seeded replay determinism/sensitivity,
#      and a planted double-success negative control.
#
# Zero `RCH_CARGO_WRAPPER_BYPASS=1`: when `FG_DISTRIBUTED_FAULT_BIN` is not
# prebuilt and supplied by the caller, compilation offloads cleanly through
# `scripts/run_host_integration_test.py`.
set -euo pipefail
E2E_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
REPO_ROOT="$(cd "$E2E_ROOT/../.." && pwd -P)"
# shellcheck source=scripts/e2e/lib.sh
. "${FGE_LIB:-$E2E_ROOT/lib.sh}"

# A missing stock client invalidates the whole matrix. Stop before either
# product seed and before the independent database build can acquire work.
"$E2E_ROOT/oracle/oracle.sh" verify git-2.54.0
fge_init distributed_fault_matrix
fge_context helper_runtime python3
fge_cargo_target
fge_kind e2e-binary
fge_context bead frankengit-fg036b-distributed-faults-3ab
fge_context evidence_class multiprocess_durable_fsqlite_and_live_fg
fge_context non_claim 'Multi-process local host over one durable FrankenSQLite WAL authority store and two live fg serve-http cell processes; proves multi-process linearizability, OS SIGSTOP/SIGCONT pause safety, and SIGKILL survival, not cross-host network consensus or power-loss fsync durability.'

SEED_A=${FG_DISTRIBUTED_FAULT_SEED:-0xF036B0000000A001}
SEED_B=${FG_DISTRIBUTED_FAULT_ALT_SEED:-0xF036B0000000B002}

FSQLITE_SOURCE="$REPO_ROOT/crates/fgit-authority-fsqlite/tests/distributed_fault_matrix.rs"
FSQLITE_SCENARIOS=(
  multiprocess_seeded_partition_and_reconnect_preserve_linearizability
  multiprocess_real_sigstop_pause_around_cas_rejects_stale_head
  multiprocess_concurrent_cas_race_has_exactly_one_winner
  multiprocess_sigkill_region_loss_and_impaired_placement_durability
  multiprocess_conflicting_authority_and_adversarial_receipts_fail_closed
  multiprocess_clock_skew_and_rollback_do_not_alter_head_history
  multiprocess_rolling_mixed_version_upgrade_refuses_newer_schema_without_rollback
  multiprocess_seeded_replay_is_deterministic_and_seed_sensitive
  planted_double_success_violation_is_caught_by_fg004b_checker
)
# 9 scenarios + 1 child-worker entrypoint no-op when FG_DFM_CHILD_DB is unset.
EXPECTED_FSQLITE_TESTS=10

fge_phase setup
fge_context seed_primary "$SEED_A"
fge_context seed_alternate "$SEED_B"

FG_BIN="${FG_BIN:-}"
fge_assert_cmd FG-036B-SETUP-001 'FG_BIN names a prebuilt executable fg binary' test -x "$FG_BIN"
if [[ ! -x "$FG_BIN" ]]; then
  fge_die 'set FG_BIN to a prebuilt executable fg binary'
fi
fge_context fg_digest "$(fge_digest_file "$FG_BIN")"
fge_context fg_revision "${FG_SOURCE:-unspecified}"
fge_assert_file FG-036B-SETUP-002 "$FSQLITE_SOURCE" \
  'durable multi-process FsqliteAuthorityStore linearizability suite source exists'

PROD_SUMMARY_A="$(fge_artifact_path "evidence/product-seed-a.json")"
PROD_SUMMARY_B="$(fge_artifact_path "evidence/product-seed-b.json")"
FSQLITE_NDJSON_A="$(fge_artifact_path "evidence/fsqlite-seed-a.ndjson")"
FSQLITE_NDJSON_B="$(fge_artifact_path "evidence/fsqlite-seed-b.ndjson")"
mkdir -p "$(dirname "$PROD_SUMMARY_A")"

# ---------------------------------------------------------------------------
# Phase 1: Real multi-process `fg` product campaign (SHA-1 & SHA-256)
# ---------------------------------------------------------------------------
fge_phase action

FGE_RUN_DIR="$FGE_ARTIFACT_DIR" fge_run_timeout 300 product-seed-a bash "$E2E_ROOT/oracle/suite.sh" distributed-faults \
  --fg "$FG_BIN" --seed "$SEED_A" --summary "$PROD_SUMMARY_A" || true
PROD_RC_A=$FGE_LAST_EXIT
if [[ -f "$PROD_SUMMARY_A" ]]; then
  fge_artifact "$PROD_SUMMARY_A"
fi

FGE_RUN_DIR="$FGE_ARTIFACT_DIR" fge_run_timeout 300 product-seed-b bash "$E2E_ROOT/oracle/suite.sh" distributed-faults \
  --fg "$FG_BIN" --seed "$SEED_B" --summary "$PROD_SUMMARY_B" || true
PROD_RC_B=$FGE_LAST_EXIT
if [[ -f "$PROD_SUMMARY_B" ]]; then
  fge_artifact "$PROD_SUMMARY_B"
fi

# ---------------------------------------------------------------------------
# Phase 2: Real multi-process durable FsqliteAuthorityStore + FG-004b checker
# ---------------------------------------------------------------------------
run_fsqlite_campaign() {
  local label=$1 seed=$2
  if [[ -n "${FG_DISTRIBUTED_FAULT_BIN:-}" && -x "${FG_DISTRIBUTED_FAULT_BIN}" ]]; then
    fge_capture "$label" env \
      "FG_DISTRIBUTED_FAULT_SEED=$seed" \
      "$FG_DISTRIBUTED_FAULT_BIN" --nocapture --test-threads=1 || true
  else
    fge_capture "$label" env \
      "FG_DISTRIBUTED_FAULT_SEED=$seed" \
      "${PYTHON_BIN:-python3}" "$REPO_ROOT/scripts/run_host_integration_test.py" \
      fgit-authority-fsqlite distributed_fault_matrix -- --nocapture --test-threads=1 || true
  fi
}

EVIDENCE_MARKER='{"schema":"fgit.authority.distributed-fault-matrix.v1"'
extract_ndjson() {
  grep -o "${EVIDENCE_MARKER}.*" "$1" | LC_ALL=C sort >"$2" || true
}

run_fsqlite_campaign fsqlite-seed-a "$SEED_A"
FSQLITE_RC_A=$FGE_LAST_EXIT
FSQLITE_OUT_A=$FGE_LAST_STDOUT_FILE
extract_ndjson "$FSQLITE_OUT_A" "$FSQLITE_NDJSON_A"
fge_artifact "$FSQLITE_OUT_A"
fge_artifact "$FSQLITE_NDJSON_A"

run_fsqlite_campaign fsqlite-seed-b "$SEED_B"
FSQLITE_RC_B=$FGE_LAST_EXIT
FSQLITE_OUT_B=$FGE_LAST_STDOUT_FILE
extract_ndjson "$FSQLITE_OUT_B" "$FSQLITE_NDJSON_B"
fge_artifact "$FSQLITE_OUT_B"
fge_artifact "$FSQLITE_NDJSON_B"

# ---------------------------------------------------------------------------
# Assertions
# ---------------------------------------------------------------------------
fge_phase assert

fge_assert_exit FG-036B-PROD-001 0 "$PROD_RC_A" \
  'two-cell live fg product distributed fault matrix passes under primary seed (SHA-1 & SHA-256)'
fge_assert_exit FG-036B-PROD-002 0 "$PROD_RC_B" \
  'two-cell live fg product distributed fault matrix passes under alternate seed (SHA-1 & SHA-256)'

prod_field() {
  python3 - "$1" "$2" "$3" <<'PY'
import json, sys
data = json.load(open(sys.argv[1]))
val = data["formats"][sys.argv[2]][sys.argv[3]]
if isinstance(val, bool):
    print("true" if val else "false")
elif isinstance(val, list):
    print(len(set(val)))
else:
    print(val)
PY
}

if [[ "$PROD_RC_A" -eq 0 && "$PROD_RC_B" -eq 0 ]]; then
  for fmt in sha1 sha256; do
    fge_assert_eq "FG-036B-PROD-${fmt}-PIDS" 3 "$(prod_field "$PROD_SUMMARY_A" "$fmt" cell_pids)" \
      "$fmt: three distinct OS PIDs ran across live Cell 1, live Cell 2, and cold Cell 3"
    fge_assert_eq "FG-036B-PROD-${fmt}-WINNERS" 1 "$(prod_field "$PROD_SUMMARY_A" "$fmt" race_winners)" \
      "$fmt: strictly one concurrent push winner across two live fg serve-http cells"
    fge_assert_eq "FG-036B-PROD-${fmt}-LOSERS" 3 "$(prod_field "$PROD_SUMMARY_A" "$fmt" race_typed_refusals)" \
      "$fmt: all three concurrent push losers receive typed refusals with zero unknown errors"
    if [[ -d /proc ]]; then
      fge_assert_eq "FG-036B-PROD-${fmt}-SIGSTOP" true "$(prod_field "$PROD_SUMMARY_A" "$fmt" sigstop_kernel_t_verified)" \
        "$fmt: Cell 1 entered real kernel-stopped state T under SIGSTOP"
    fi
    fge_assert_eq "FG-036B-PROD-${fmt}-STALE" true "$(prod_field "$PROD_SUMMARY_A" "$fmt" stale_push_refused_after_sigcont)" \
      "$fmt: resumed SIGSTOPped cell refuses stale push"
    fge_assert_eq "FG-036B-PROD-${fmt}-REPLAY" true "$(prod_field "$PROD_SUMMARY_A" "$fmt" idempotent_issue_replay_ok)" \
      "$fmt: cross-cell idempotent issue replay returns exact original tx_id, decision_sequence, and RCR"
    fge_assert_eq "FG-036B-PROD-${fmt}-OUTCOME" true "$(prod_field "$PROD_SUMMARY_A" "$fmt" fg_outcome_recovered)" \
      "$fmt: fg outcome recovers exact committed cross-cell tx_id, decision_sequence, and RCR after SIGKILL"
    fge_assert_eq "FG-036B-PROD-${fmt}-FSCK" true "$(prod_field "$PROD_SUMMARY_A" "$fmt" survivor_fsck_strict)" \
      "$fmt: surviving cell clone passes git fsck --strict after Cell 1 SIGKILL"
    fge_assert_eq "FG-036B-PROD-${fmt}-COLD" true "$(prod_field "$PROD_SUMMARY_A" "$fmt" cold_restart_fsck_strict)" \
      "$fmt: cold-restarted Cell 3 passes git fsck --strict with zero acknowledged-write loss"
  done
  DIGEST_PROD_A="$(prod_field "$PROD_SUMMARY_A" sha1 schedule_digest)"
  DIGEST_PROD_B="$(prod_field "$PROD_SUMMARY_B" sha1 schedule_digest)"
  fge_assert_ne FG-036B-PROD-SEED "$DIGEST_PROD_A" "$DIGEST_PROD_B" \
    'distinct seeds vary the product fault schedule digest (seeding is non-vacuous)'
fi

fge_assert_exit FG-036B-FSQLITE-001 0 "$FSQLITE_RC_A" \
  'durable multi-process FsqliteAuthorityStore linearizability matrix passes under primary seed'
fge_assert_exit FG-036B-FSQLITE-002 0 "$FSQLITE_RC_B" \
  'durable multi-process FsqliteAuthorityStore linearizability matrix passes under alternate seed'

passed_count=$(grep -oE '^test result: ok\. [0-9]+ passed; 0 failed; 0 ignored; 0 measured; 0 filtered out' "$FSQLITE_OUT_A" | grep -oE '[0-9]+' | head -1 || true)
fge_assert_eq FG-036B-FSQLITE-003 "$EXPECTED_FSQLITE_TESTS" "${passed_count:-none}" \
  'exact expected count of durable multi-process tests executed and passed'

declared_count=$(grep -c '^#\[test\]' "$FSQLITE_SOURCE" || true)
fge_assert_eq FG-036B-FSQLITE-004 "$EXPECTED_FSQLITE_TESTS" "${declared_count// /}" \
  'declared #[test] count matches explicit expectation (no untracked or silently dropped tests)'

idx=100
for scenario in "${FSQLITE_SCENARIOS[@]}"; do
  id=$(printf 'FG-036B-FSQLITE-%03d' "$idx")
  fge_assert_cmd "$id" "durable multi-process scenario ran: $scenario" \
    grep -qF "$scenario" "$FSQLITE_OUT_A"
  idx=$((idx + 1))
done

fge_assert_ndjson FG-036B-FSQLITE-005 "$FSQLITE_NDJSON_A" \
  'every durable multi-process linearizability record is valid NDJSON'

fge_assert_cmd FG-036B-FSQLITE-006 \
  'all multi-process scenarios report backend=fsqlite, >=2 distinct PIDs, linearizable verdict, and planted control reports not_linearizable' \
  python3 -B "$E2E_ROOT/helpers/distributed_fault_matrix.py" --verify-fsqlite-ndjson "$FSQLITE_NDJSON_A"

DIGEST_FS_A="$(fge_digest_file "$FSQLITE_NDJSON_A")"
DIGEST_FS_B="$(fge_digest_file "$FSQLITE_NDJSON_B")"
fge_assert_ne FG-036B-FSQLITE-007 "$DIGEST_FS_A" "$DIGEST_FS_B" \
  'distinct seeds change durable multi-process NDJSON evidence digests (seeding is non-vacuous)'
