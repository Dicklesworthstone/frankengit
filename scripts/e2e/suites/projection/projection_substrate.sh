#!/usr/bin/env bash
# =============================================================================
# FG-093c: Projection Substrate Rebuild, Watermark, Resource & Planted-Defect Suite
# =============================================================================
# Proves against the admitted sqlmodel-frankensqlite + Asupersync stack:
#   1. Genesis, chunked, checkpoint+suffix, and schema-migration rebuilds yield
#      identical ordered rows, pagination across page sizes, watermark, and
#      receipt root;
#   2. Snapshot reads, concurrent catch-up, and bounded pagination never mix
#      watermarks;
#   3. Lag/degraded watermark states are explicit and cannot authorize mutations;
#   4. Bounded reader/writer connection matrix (4r_1w) and resource-exhaustion
#      bounds (sequence overflow, conflict, gap, InboxSession RowLimit/PageLimit)
#      refuse cleanly paired with permitted twins;
#   5. Explicit close + runtime shutdown leak zero FDs, threads, or open
#      transactions (verified in an isolated single-threaded OS subprocess with
#      planted FD and worker-thread leak negatives);
#   6. All planted defects (raw SQL bypass, missing/wrong watermark, mixed
#      generation, projection-as-authority, forbidden backend/runtime,
#      statement-only retry, dropped transaction, unbounded pool, leaked worker)
#      are causally detected.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
REPOSITORY_ROOT="$(cd "$SCRIPT_DIR/../../../.." && pwd -P)"
# shellcheck source=../../lib.sh
. "$REPOSITORY_ROOT/scripts/e2e/lib.sh"

fge_init fg093c-projection-substrate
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
fge_context suite projection-substrate
fge_context evidence_class local_exact
fge_context source_commit "$SOURCE_COMMIT"
fge_context toolchain "$TOOLCHAIN_CHANNEL"
fge_context constellation_digest "$CONSTELLATION_DIGEST"
fge_context cargo_lock_digest "$CARGO_LOCK_DIGEST"
fge_context sqlmodel "sqlmodel-core=${SQLMODEL_CORE_VER},sqlmodel-frankensqlite=${SQLMODEL_FSQLITE_VER}"
fge_context fsqlite "fsqlite=${FSQLITE_VER}[${FSQLITE_FEATS}]"
fge_context runtime "asupersync=${ASUPERSYNC_VER}"
fge_context schema_generations '1,2'
fge_context profile '4r_1w_local_file_bounded'
fge_context reader_writer_counts 'readers=4,writers=1,connections=5'
fge_context source_range '1..=60'
fge_context schedules 'genesis_1x,chunked_11x,checkpoint_23_overlap_suffix,schema_upgrade_1to2'
fge_context replay_command 'bash scripts/e2e/projection_substrate.sh'
fge_context non_claim 'Verifies local file-backed FrankenSQLite projection substrate determinism, watermark isolation, bounded 4r/1w matrix, zero-leak close, and planted-defect detection on this host target; does not claim multi-host replication or non-Linux FD inspection.'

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
  local campaign_exit=0
  local campaign_output="" campaign_stdout_file="" campaign_stderr_file=""
  local rebuild_line="" matrix_line="" leak_line=""
  local receipt_root="" leak_fds_delta="" leak_threads_delta=""

  fge_phase setup
  fge_step setup 'initializing FG-093c projection substrate evidence campaign'

  fge_phase action
  fge_step action-campaign 'running fgit-projection unit, boundary, inbox, and substrate campaign suites'
  fge_capture 'projection-substrate-campaign' \
    cargo test --locked -p fgit-projection --lib --test projection_substrate_campaign -- --nocapture \
    || campaign_exit=$?
  campaign_stdout_file="${FGE_LAST_STDOUT_FILE:-}"
  campaign_stderr_file="${FGE_LAST_STDERR_FILE:-}"
  campaign_output="$(read_captured_output)"

  rebuild_line="$(printf '%s\n' "$campaign_output" | grep '^REBUILD_METRICS ' | head -n 1 || true)"
  matrix_line="$(printf '%s\n' "$campaign_output" | grep '^MATRIX_METRICS ' | head -n 1 || true)"
  leak_line="$(printf '%s\n' "$campaign_output" | grep '^LEAK_METRICS ' | head -n 1 || true)"
  receipt_root="$(printf '%s\n' "$rebuild_line" | sed -n 's/.*receipt_root=\([0-9a-f]\{64\}\).*/\1/p')"
  leak_fds_delta="$(printf '%s\n' "$leak_line" | sed -n 's/.*fds_delta=\([0-9][0-9]*\).*/\1/p')"
  leak_threads_delta="$(printf '%s\n' "$leak_line" | sed -n 's/.*threads_delta=\([0-9][0-9]*\).*/\1/p')"

  fge_context expected_rows '60'
  fge_context actual_rebuild_metrics "${rebuild_line:-missing}"
  fge_context receipt_root "${receipt_root:-missing}"
  fge_context matrix_metrics "${matrix_line:-missing}"
  fge_context resource_deltas "${leak_line:-missing}"
  if [[ -n "$campaign_stdout_file" && -f "$campaign_stdout_file" ]]; then
    fge_context campaign_stdout_digest "$(fge_digest_file "$campaign_stdout_file")"
  fi
  if [[ -n "$campaign_stderr_file" && -f "$campaign_stderr_file" ]]; then
    fge_context campaign_stderr_digest "$(fge_digest_file "$campaign_stderr_file")"
  fi

  fge_phase assert
  fge_assert_exit 'FG-093C-SUB-001' 0 "$campaign_exit" \
    'fgit-projection unit, boundary, inbox, and projection_substrate_campaign suites exit zero'
  fge_assert_contains 'FG-093C-SUB-002' "$campaign_output" \
    'boundary::tests::manifest_admits_no_truth_process_dependencies ... ok' \
    'authority-negative manifest boundary tripwire passed'

  fge_assert_contains 'FG-093C-SUB-003' "$campaign_output" \
    'test genesis_and_checkpoint_suffix_rebuilds_yield_identical_ordered_pages_and_receipt_roots ... ok' \
    'genesis, chunked, checkpoint+suffix, and schema-migration rebuilds yield identical ordered pages and receipt roots'
  fge_assert_contains 'FG-093C-SUB-004' "$rebuild_line" \
    'watermark=60 rows=60 receipt_root=' \
    'rebuild metrics confirm exact 60-row watermark and canonical receipt root'
  fge_assert_eq 'FG-093C-SUB-005' 64 "${#receipt_root}" \
    'canonical projection receipt root is a full 64-hex SHA-256 digest'

  fge_assert_contains 'FG-093C-SUB-006' "$campaign_output" \
    'test snapshot_read_concurrent_catchup_and_bounded_pagination_never_mix_watermarks ... ok' \
    'snapshot reads, concurrent catch-up, and bounded pagination never mix watermarks'
  fge_assert_contains 'FG-093C-SUB-007' "$campaign_output" \
    'test lag_and_degraded_watermark_states_are_explicit_and_cannot_authorize_mutations ... ok' \
    'lag and degraded watermark states are explicit and refuse head mismatch or tip regression'

  fge_assert_contains 'FG-093C-SUB-008' "$campaign_output" \
    'test bounded_reader_writer_matrix_and_resource_exhaustion_refuse_cleanly ... ok' \
    'bounded 4r/1w connection matrix and resource-exhaustion limits refuse cleanly with permitted twins'
  fge_assert_contains 'FG-093C-SUB-009' "$matrix_line" \
    'readers=4 writers=1' \
    'admitted 4-reader/1-writer FrankenSQLite connection matrix was exercised live'

  fge_assert_contains 'FG-093C-SUB-010' "$campaign_output" \
    'test explicit_close_and_runtime_shutdown_leak_zero_fds_threads_or_transactions ... ok' \
    'explicit close and runtime shutdown leak zero FDs, threads, or open transactions'
  fge_assert_eq 'FG-093C-SUB-011' '0' "$leak_fds_delta" \
    'isolated subprocess FD delta across 12 open/fold/read/close cycles is exactly zero'
  fge_assert_eq 'FG-093C-SUB-012' '0' "$leak_threads_delta" \
    'isolated subprocess thread delta across 12 open/fold/read/close cycles is exactly zero'
  fge_assert_contains 'FG-093C-SUB-013' "$leak_line" \
    'planted_fd_delta=1 planted_thread_delta=1' \
    'planted FD leak and planted leaked-worker negatives both tripped the live detector'

  fge_assert_contains 'FG-093C-SUB-014' "$campaign_output" \
    'test planted_defects_are_all_detected_causally ... ok' \
    'all planted substrate defects (raw SQL bypass, wrong watermark, mixed generation, authority breach, forbidden backend/runtime, statement retry, dropped tx, commit uncertainty, rollback failure) were causally caught'

  fge_phase teardown
  fge_note summary "FG-093c projection substrate evidence verified: receipt_root=${receipt_root:-none} ${matrix_line:-} ${leak_line:-}"
}

main "$@"
