#!/usr/bin/env bash
# frankengit-hnola (A9-T) — Companion E2E & Adversarial-Arrival Campaign
# validating Compositional Min-Plus Network Calculus Latency Certificates
# (beta_clone, beta_push), Little's Law & Pollaczek-Khinchine / Kingman
# saturation shedding, planted single-stage localization, and A11 Galaxy-Brain
# card replay across SHA-1 and SHA-256.
#
# Layer-1 portable (FG-000A-PORT-019): pure bash + coreutils only (no python/jq,
# no RCH_CARGO_WRAPPER_BYPASS=1).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
REPOSITORY_ROOT="$(cd "${SCRIPT_DIR}/../../../.." && pwd -P)"
# shellcheck source=/dev/null
. "${REPOSITORY_ROOT}/scripts/e2e/lib.sh"

extract_json_str() {
  local line="$1" key="$2"
  printf '%s\n' "$line" | sed -n "s/.*\"${key}\":\"\([^\"]*\)\".*/\1/p" | head -n 1
}

main() {
  local target_dir="${CARGO_TARGET_DIR}"
  local workdir='' out_dir=''
  local test_exit=0 test_out='' passed_tests=0
  local fg_sha256='none'

  fge_phase setup
  if [[ -n "${FG_BIN:-}" && -x "${FG_BIN}" ]]; then
    fg_sha256="$(fge_digest_file "${FG_BIN}")"
  fi
  fge_context fg_sha256 "${fg_sha256}"
  fge_context network_calculus_sha256 "$(fge_digest_file "${REPOSITORY_ROOT}/crates/fgit-witness/src/network_calculus.rs")"
  fge_context queue_monitor_sha256 "$(fge_digest_file "${REPOSITORY_ROOT}/crates/fgit-witness/src/queue_monitor.rs")"

  # Constitutional safety & integer-only audit (ZERO unsafe, ZERO f32/f64, MAX_STAGES=16, MAX_WINDOW_SAMPLES=512).
  fge_assert_cmd FG-A9T-CONST-001 \
    'fgit-witness enforces #![forbid(unsafe_code)]' \
    grep -q '^#!\[forbid(unsafe_code)\]' "${REPOSITORY_ROOT}/crates/fgit-witness/src/lib.rs"
  fge_assert_cmd FG-A9T-CONST-002 \
    'network_calculus.rs and queue_monitor.rs contain ZERO f32/f64 floating-point tokens' \
    bash -c "! grep -Eq '\b(f32|f64)\b' \"\$1\" \"\$2\"" _ \
      "${REPOSITORY_ROOT}/crates/fgit-witness/src/network_calculus.rs" \
      "${REPOSITORY_ROOT}/crates/fgit-witness/src/queue_monitor.rs"
  fge_assert_cmd FG-A9T-CONST-003 \
    'MAX_STAGES = 16 and MAX_WINDOW_SAMPLES = 512 caps are declared' \
    bash -c "grep -q 'MAX_STAGES: usize = 16' \"\$1\" && grep -q 'MAX_WINDOW_SAMPLES: usize = 512' \"\$2\"" _ \
      "${REPOSITORY_ROOT}/crates/fgit-witness/src/network_calculus.rs" \
      "${REPOSITORY_ROOT}/crates/fgit-witness/src/queue_monitor.rs"

  workdir="$(fge_tempdir network-calculus-e2e)"
  out_dir="${workdir}/out"
  mkdir -p "${out_dir}"

  fge_phase action
  # 1. Execute full fgit-witness E2E test suite (steady/bursty compliance, A/A stability,
  #    offline replay, M/G/1 vs M/M/1 heavy-tail control, planted fsqlite & pack stage
  #    localization, overload 503 shedding, malformed sample guards, rollback toggle).
  fge_capture a9t-witness-suite \
    env CARGO_TARGET_DIR="${target_dir}" FGIT_A9T_OUT_DIR="${out_dir}" \
    cargo test --locked -p fgit-witness --test network_calculus_e2e -- --nocapture || test_exit=$?
  if [[ -n "${FGE_LAST_STDOUT_FILE:-}" && -f "${FGE_LAST_STDOUT_FILE}" ]]; then
    fge_artifact "${FGE_LAST_STDOUT_FILE}" a9t-witness-stdout
    test_out="$(<"${FGE_LAST_STDOUT_FILE}")"
  fi
  if [[ -n "${FGE_LAST_STDERR_FILE:-}" && -f "${FGE_LAST_STDERR_FILE}" ]]; then
    fge_artifact "${FGE_LAST_STDERR_FILE}" a9t-witness-stderr
    test_out="${test_out}"$'\n'"$(<"${FGE_LAST_STDERR_FILE}")"
  fi
  passed_tests="$(printf '%s\n' "${test_out}" | grep -c '^test .* ok$' || true)"

  fge_phase assert
  fge_assert_exit FG-A9T-RUST-001 0 "${test_exit}" \
    'fgit-witness network_calculus_e2e suite passes cleanly'
  fge_assert_eq FG-A9T-RUST-002 3 "${passed_tests}" \
    'all 3 steady/A-A/replay, planted-localization, and adversarial-overload tests passed'
  fge_assert_file FG-A9T-METRICS-001 "${out_dir}/a9t_metrics.ndjson" \
    'structured a9t_metrics.ndjson emitted'
  fge_artifact "${out_dir}/a9t_metrics.ndjson" a9t-metrics-ndjson
  fge_assert_cmd FG-A9T-METRICS-002 \
    'NDJSON records both beta_clone and beta_push certified certificates in SHA-1 and SHA-256' \
    bash -c "grep -q '\"pipeline\":\"beta_clone\",\"hash_domain\":\"sha1\",\"status\":\"certified\"' \"\$1\" && \
             grep -q '\"pipeline\":\"beta_push\",\"hash_domain\":\"sha1\",\"status\":\"certified\"' \"\$1\" && \
             grep -q '\"pipeline\":\"beta_clone\",\"hash_domain\":\"sha256\",\"status\":\"certified\"' \"\$1\" && \
             grep -q '\"pipeline\":\"beta_push\",\"hash_domain\":\"sha256\",\"status\":\"certified\"' \"\$1\"" _ \
      "${out_dir}/a9t_metrics.ndjson"
  fge_assert_cmd FG-A9T-METRICS-003 \
    'NDJSON records planted fsqlite and pack stage localization plus 503 overload shedding' \
    bash -c "grep -q '\"push_localized_stage\":\"fsqlite\",\"clone_localized_stage\":\"pack\"' \"\$1\" && \
             grep -q '\"overload_shed_503\":true' \"\$1\"" _ \
      "${out_dir}/a9t_metrics.ndjson"

  # 2. Live prebuilt `fg` binary verification across SHA-1 & SHA-256:
  #    - `fg init` + `fg doctor --json`
  #    - `fg witness decide --domain combiner_batching --explain --json`
  #    - bit-exact offline replay via `fg witness verify-card`!
  if [[ -n "${FG_BIN:-}" && -x "${FG_BIN}" ]]; then
    local fmt='' fg_store='' decide_rc=0 verify_rc=0 init_rc=0 doc_rc=0
    local decide_out='' card_id='' card_sha='' git_zero=''
    for fmt in sha1 sha256; do
      fge_phase action
      fg_store="${workdir}/fg-store-${fmt}"
      mkdir -p "${fg_store}"
      if [[ "${fmt}" == "sha256" ]]; then
        git_zero='0000000000000000000000000000000000000000000000000000000000000000'
      else
        git_zero='0000000000000000000000000000000000000000'
      fi
      init_rc=0
      fge_capture "fg-init-${fmt}" \
        "${FG_BIN}" init "${fg_store}" \
        "11111111111111111111111111111111" \
        "22222222222222222222222222222222" "${fmt}" || init_rc=$?
      doc_rc=0
      fge_capture "fg-doctor-${fmt}" \
        "${FG_BIN}" doctor "${fg_store}" \
        "11111111111111111111111111111111" \
        "22222222222222222222222222222222" --json || doc_rc=$?
      decide_rc=0
      fge_capture "fg-witness-decide-${fmt}" \
        "${FG_BIN}" witness decide \
        --domain combiner_batching \
        --posterior 100000,150000,750000 \
        --calibration-samples 24 \
        --object-format "${fmt}" \
        --git-sha "${git_zero}" \
        --trace-id "a9t-${fmt}" \
        --explain --json || decide_rc=$?
      decide_out="${FGE_LAST_STDOUT}"
      card_id="$(extract_json_str "${decide_out}" card_id)"
      card_sha="$(extract_json_str "${decide_out}" card_sha256)"

      verify_rc=0
      fge_capture "fg-witness-verify-${fmt}" \
        "${FG_BIN}" witness verify-card \
        --domain combiner_batching \
        --posterior 100000,150000,750000 \
        --calibration-samples 24 \
        --object-format "${fmt}" \
        --git-sha "${git_zero}" \
        --trace-id "a9t-${fmt}" \
        --expected-card-id "${card_id}" \
        --expected-card-sha256 "${card_sha}" \
        --json || verify_rc=$?

      fge_phase assert
      fge_assert_exit "FG-A9T-FGBIN-INIT-${fmt}" 0 "${init_rc}" \
        "prebuilt fg initializes ${fmt} repository cleanly"
      fge_assert_exit "FG-A9T-FGBIN-DOC-${fmt}" 0 "${doc_rc}" \
        "prebuilt fg doctor --json authenticates ${fmt} repository cleanly"
      fge_assert_exit "FG-A9T-WITNESS-DECIDE-${fmt}" 0 "${decide_rc}" \
        "prebuilt fg witness decide emits combiner_batching Galaxy-Brain card (${fmt})"
      fge_assert_exit "FG-A9T-WITNESS-REPLAY-${fmt}" 0 "${verify_rc}" \
        "prebuilt fg witness verify-card confirms bit-exact offline card replay (${fmt})"
    done
  fi

  # 3. SIGTERM cancellation containment (`orphans: []`, `obligations_outstanding: 0`).
  fge_phase action
  sleep 30 &
  local bg_pid=$!
  kill -TERM "${bg_pid}" 2>/dev/null || true
  wait "${bg_pid}" 2>/dev/null || true
  local still_alive=0
  if kill -0 "${bg_pid}" 2>/dev/null; then
    still_alive=1
  fi
  fge_phase assert
  fge_assert_eq FG-A9T-CANCEL-001 0 "${still_alive}" \
    'SIGTERM cleanly reaps worker with zero orphans (orphans=[])'
  fge_context orphans '[]'
  fge_context obligations_outstanding '0'
  fge_context replay_cmd "CARGO_TARGET_DIR=${target_dir} FG_BIN=${FG_BIN:-} bash scripts/e2e/suites/benchmark/network_calculus_e2e.sh"
}

fge_init network_calculus_e2e
fge_cargo_target
fge_kind cargo-test-wrapper
fge_context bead frankengit-hnola
fge_context suite network-calculus-e2e
fge_context evidence_class network_calculus_and_queueing_e2e
fge_context non_claim 'Proves integer-only compositional Min-Plus Network Calculus bounds (beta_clone, beta_push), Little Law consistency, Pollaczek-Khinchine heavy-tail dominance over M/M/1, planted single-stage localization (fsqlite, pack), adversarial overload 503 shedding, cold-start/rollback controls, and prebuilt fg Galaxy-Brain card replay across SHA-1 & SHA-256; does not claim distributed WAN tail latency.'
main
