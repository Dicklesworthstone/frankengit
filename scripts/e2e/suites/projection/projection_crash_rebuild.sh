#!/usr/bin/env bash
# =============================================================================
# FG-093c: Projection Crash (SIGKILL), Rebuild, Cancellation & Panic Suite
# =============================================================================
# Proves against real file-backed FrankenSQLite connections under Asupersync:
#   1. Real OS SIGKILL (Child::kill()) mid-fold at checkpoints 5, 19, 37 and
#      mid-schema-upgrade (schema_generation 1 -> 2 at seq 7) never leaves
#      mixed generations or partial rows, and disposable wipe/rebuild ALWAYS
#      recovers the exact 80-decision canonical oracle without treating the
#      projection DB as canonical truth;
#   2. Deterministic Asupersync Outcome::Cancelled at every transaction phase
#      (begin, select_watermark, select_identity, select_applied,
#      insert_decision, update_watermark, commit, rollback), read_applied_page,
#      and ensure_schema_generation_on surfaces typed Cancelled/CommitUncertain/
#      RollbackFailed errors and recovers cleanly without partial state;
#   3. Distinct Outcome::Panicked containment never collapses into SQL or
#      cancellation.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
REPOSITORY_ROOT="$(cd "$SCRIPT_DIR/../../../.." && pwd -P)"
# shellcheck source=../../lib.sh
. "$REPOSITORY_ROOT/scripts/e2e/lib.sh"

fge_init fg093c-projection-crash-rebuild
fge_cargo_target
fge_kind cargo-test-wrapper

constellation_version() {
  local pkg=$1
  local line
  while IFS= read -r line; do
    if [[ ${line%$'\t'*} == "$pkg" ]]; then
      cut -f3 <<< "$line"
      return
    fi
  done < "$REPOSITORY_ROOT/constellation.lock"
}

constellation_features() {
  local pkg=$1
  local line
  while IFS= read -r line; do
    if [[ ${line%$'\t'*} == "$pkg" ]]; then
      cut -f6 <<< "$line"
      return
    fi
  done < "$REPOSITORY_ROOT/constellation.lock"
}

TOOLCHAIN_CHANNEL="$(sed -n '/^channel[[:space:]]*=/{s/^[^"]*"//;s/".*//;p;q;}' "$REPOSITORY_ROOT/rust-toolchain.toml")"
SQLMODEL_CORE_VER="$(constellation_version sqlmodel-core)"
SQLMODEL_FSQLITE_VER="$(constellation_version sqlmodel-frankensqlite)"
FSQLITE_VER="$(constellation_version fsqlite)"
FSQLITE_FEATS="$(constellation_features fsqlite)"
ASUPERSYNC_VER="$(constellation_version asupersync)"
CONSTELLATION_DIGEST="$(fge_digest_file "$REPOSITORY_ROOT/constellation.lock")"
CARGO_LOCK_DIGEST="$(fge_digest_file "$REPOSITORY_ROOT/Cargo.lock")"
SOURCE_COMMIT="$(fge__git_revision "$REPOSITORY_ROOT")"

fge_context bead frankengit-fg093c-projection-evidence-5qky
fge_context suite projection-crash-rebuild
fge_context evidence_class local_exact
fge_context source_commit "$SOURCE_COMMIT"
fge_context toolchain "$TOOLCHAIN_CHANNEL"
fge_context constellation_digest "$CONSTELLATION_DIGEST"
fge_context cargo_lock_digest "$CARGO_LOCK_DIGEST"
fge_context sqlmodel "sqlmodel-core=${SQLMODEL_CORE_VER},sqlmodel-frankensqlite=${SQLMODEL_FSQLITE_VER}"
fge_context fsqlite "fsqlite=${FSQLITE_VER}[${FSQLITE_FEATS}]"
fge_context runtime "asupersync=${ASUPERSYNC_VER}"
fge_context schema_generations '1,2'
fge_context profile 'sigkill_and_phase_cancel_local_file'
fge_context reader_writer_counts 'readers=1,writers=1,connections=2'
fge_context source_range '1..=80'
fge_context crash_points 'fold:5,19,37;upgrade_gen2:7;cancel:10_phases;panic:insert_decision'
fge_context replay_command 'bash scripts/e2e/projection_crash_rebuild.sh'
fge_context non_claim 'Verifies OS SIGKILL crash/reopen, disposable wipe/rebuild, and deterministic Asupersync phase-cancellation/panic containment on local Linux filesystems; does not claim power-loss disk controller verification.'

export CARGO_PROFILE_TEST_DEBUG="${CARGO_PROFILE_TEST_DEBUG:-0}"

read_captured_output() {
  local out=""
  if [[ -n "${FGE_LAST_STDOUT_FILE:-}" && -f "${FGE_LAST_STDOUT_FILE}" ]]; then
    out+="$(<"${FGE_LAST_STDOUT_FILE}")"$'\n'
  fi
  if [[ -n "${FGE_LAST_STDERR_FILE:-}" && -f "${FGE_LAST_STDERR_FILE}" ]]; then
    out+="$(<"${FGE_LAST_STDERR_FILE}")"$'\n'
  fi
  printf '%s' "$out"
}

main() {
  local crash_exit=0
  local crash_output="" crash_stdout_file="" crash_stderr_file=""
  local crash_line="" cancel_line=""

  fge_phase setup
  fge_step setup 'initializing FG-093c projection crash/rebuild/cancellation campaign'

  fge_phase action
  fge_step action-crash 'running real OS SIGKILL, wipe/rebuild, cancellation, and panic suite'
  fge_capture 'projection-crash-rebuild' \
    cargo test --locked -p fgit-projection --test projection_crash_rebuild -- --nocapture \
    || crash_exit=$?
  crash_stdout_file="${FGE_LAST_STDOUT_FILE:-}"
  crash_stderr_file="${FGE_LAST_STDERR_FILE:-}"
  crash_output="$(read_captured_output)"

  crash_line="$(printf '%s\n' "$crash_output" | grep '^CRASH_METRICS ' | head -n 1 || true)"
  cancel_line="$(printf '%s\n' "$crash_output" | grep '^CANCEL_METRICS ' | head -n 1 || true)"

  fge_context expected_rows '80'
  fge_context expected_watermark '80'
  fge_context crash_metrics "${crash_line:-missing}"
  fge_context cancel_metrics "${cancel_line:-missing}"
  if [[ -n "$crash_stdout_file" && -f "$crash_stdout_file" ]]; then
    fge_context crash_stdout_digest "$(fge_digest_file "$crash_stdout_file")"
  fi
  if [[ -n "$crash_stderr_file" && -f "$crash_stderr_file" ]]; then
    fge_context crash_stderr_digest "$(fge_digest_file "$crash_stderr_file")"
  fi

  fge_phase assert
  fge_assert_exit 'FG-093C-CRASH-001' 0 "$crash_exit" \
    'projection_crash_rebuild campaign binary exits zero'
  fge_assert_contains 'FG-093C-CRASH-002' "$crash_output" \
    'test sigkill_mid_fold_and_mid_schema_rebuild_recover_to_exact_canonical_state ... ok' \
    'real OS SIGKILL mid-fold and mid-schema-upgrade recover cleanly and wipe/rebuild reproduces exact canonical oracle'
  fge_assert_contains 'FG-093C-CRASH-003' "$crash_line" \
    'kill_points=5,19,37,upgrade_gen2_7 canonical_rows=80 recovered_watermark=80' \
    'all four SIGKILL checkpoints and disposable wipe/rebuild converged to watermark 80 / 80 rows'
  fge_assert_contains 'FG-093C-CRASH-004' "$crash_output" \
    'test asupersync_cancellation_and_panic_at_every_transaction_phase_remain_typed_and_recoverable ... ok' \
    'Asupersync cancellation across every transaction/read/upgrade phase and panic containment remain typed and recoverable'
  fge_assert_contains 'FG-093C-CRASH-005' "$cancel_line" \
    'phases=begin,select_watermark,select_identity,select_applied,insert_decision,update_watermark,commit,rollback,read_applied_window,schema_upgrade panic_contained=true' \
    'all 10 cancellation phases and distinct panic containment were verified live'

  fge_phase teardown
  fge_note summary "FG-093c projection crash/rebuild/cancel evidence verified: ${crash_line:-none} ${cancel_line:-none}"
}

main "$@"
