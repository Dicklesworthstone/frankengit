#!/usr/bin/env bash
# frankengit-6tv6 — Shift-invariant Robust Winnowing + Adaptive Huffman pack
# writer differential, determinism, bounded-RAM, and interleaved A/A + A/B
# wire-reduction E2E campaign against pinned git-2.54.0.
#
# Pure bash plus coreutils (FG-000A-PORT-019); every upstream Git invocation
# executes through scripts/e2e/oracle/oracle.sh inside the Bubblewrap sandbox.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
REPOSITORY_ROOT="$(cd "${SCRIPT_DIR}/../../../.." && pwd -P)"
readonly ORACLE="${REPOSITORY_ROOT}/scripts/e2e/oracle/oracle.sh"
readonly PIN_ID='git-2.54.0'
# shellcheck source=/dev/null
. "${REPOSITORY_ROOT}/scripts/e2e/lib.sh"

extract_json_uint() {
  local line="$1" key="$2"
  printf '%s\n' "$line" | sed -n "s/.*\"${key}\":\([0-9][0-9]*\).*/\1/p" | head -n 1
}

extract_json_str() {
  local line="$1" key="$2"
  printf '%s\n' "$line" | sed -n "s/.*\"${key}\":\"\([^\"]*\)\".*/\1/p" | head -n 1
}

main() {
  local target_dir="${CARGO_TARGET_DIR}"
  local workdir=''
  local out_dir=''
  local oracle_exit=0
  local test_exit=0
  local test_out=''
  local passed_tests=0

  fge_phase setup
  fge_assert_file FG-6TV6-ORACLE-000 "${ORACLE}" \
    'pinned external Git oracle entrypoint exists'
  fge_capture oracle-verify "${ORACLE}" verify "${PIN_ID}" || oracle_exit=$?
  fge_assert_exit FG-6TV6-ORACLE-001 0 "${oracle_exit}" \
    "pinned upstream Git oracle ${PIN_ID} verifies cleanly"

  workdir="$(fge_tempdir pack-delta-winnowing)"
  out_dir="${workdir}/packs"
  mkdir -p "${out_dir}"

  fge_phase action
  # 1. Execute the full Rust unit + integration + property + 48 MiB RAM-cap +
  #    interleaved A/A & A/B pack-generation suite, exporting real Git v2 packs
  #    (baseline COMPRESSED_V6 + candidate ADAPTIVE_WINNOWED_V1) in SHA-1 & SHA-256.
  fge_capture pack-winnow-rust-tests \
    env CARGO_TARGET_DIR="${target_dir}" FGIT_WINNOW_E2E_OUT_DIR="${out_dir}" \
    cargo test --locked -p fgit-pack --test pack_delta_winnowing -- --nocapture || test_exit=$?
  if [[ -n "${FGE_LAST_STDOUT_FILE:-}" && -f "${FGE_LAST_STDOUT_FILE}" ]]; then
    fge_artifact "${FGE_LAST_STDOUT_FILE}" pack-winnow-rust-stdout
    test_out="$(<"${FGE_LAST_STDOUT_FILE}")"
  fi
  if [[ -n "${FGE_LAST_STDERR_FILE:-}" && -f "${FGE_LAST_STDERR_FILE}" ]]; then
    fge_artifact "${FGE_LAST_STDERR_FILE}" pack-winnow-rust-stderr
    test_out="${test_out}"$'\n'"$(<"${FGE_LAST_STDERR_FILE}")"
  fi
  passed_tests="$(printf '%s\n' "${test_out}" | grep -c '^test .* ok$' || true)"

  fge_phase assert
  fge_assert_exit FG-6TV6-RUST-001 0 "${test_exit}" \
    'fgit-pack pack_delta_winnowing suite passes cleanly'
  fge_assert_eq FG-6TV6-RUST-002 5 "${passed_tests}" \
    'all 5 winnowing property, 48 MiB RAM-cap, cancellation, streaming, and A/B tests executed'
  fge_assert_file FG-6TV6-METRICS-001 "${out_dir}/metrics.ndjson" \
    'interleaved A/A + A/B metrics NDJSON artifact emitted'
  fge_artifact "${out_dir}/metrics.ndjson" pack-winnow-metrics

  # 2. Verify every exported pack (baseline rollback control & candidate) in
  #    SHA-1 and SHA-256 via pinned git-2.54.0 index-pack --strict, fsck
  #    --full --strict, and exact rev-list --objects count!
  local fmt='' kind='' line='' tip='' expected_objs='' base_bytes='' cand_bytes=''
  local run_dir='' idx_rc=0 fsck_rc=0 walk_rc=0 listed=0
  for fmt in sha1 sha256; do
    line="$(grep "\"format\":\"${fmt}\"" "${out_dir}/metrics.ndjson" | head -n 1 || true)"
    tip="$(extract_json_str "${line}" tip_commit)"
    expected_objs="$(extract_json_uint "${line}" object_count)"
    base_bytes="$(extract_json_uint "${line}" baseline_bytes)"
    cand_bytes="$(extract_json_uint "${line}" candidate_bytes)"

    fge_assert_cmd "FG-6TV6-REDUCTION-${fmt}" \
      "${fmt}: ADAPTIVE_WINNOWED_V1 achieves >=2x wire reduction (${cand_bytes} B vs ${base_bytes} B baseline)" \
      test "$((cand_bytes * 2))" -le "${base_bytes}"
    fge_assert_contains "FG-6TV6-AA-${fmt}" "${line}" '"aa_identical":true' \
      "${fmt}: A/A baseline rollback control is byte-deterministic"
    fge_assert_contains "FG-6TV6-BB-${fmt}" "${line}" '"bb_identical":true' \
      "${fmt}: B/B adaptive winnowed candidate is byte-deterministic"

    for kind in baseline candidate; do
      fge_phase action
      local pack_file="${out_dir}/${kind}-${fmt}.pack"
      fge_assert_file "FG-6TV6-PACK-${fmt}-${kind}" "${pack_file}" \
        "${fmt} ${kind} pack file emitted"

      run_dir="$("${ORACLE}" create-run "${PIN_ID}" "winnow-${fmt}-${kind}")"
      mkdir -p "${run_dir}/work/repo"
      if [[ "${fmt}" == "sha256" ]]; then
        "${ORACLE}" run "${PIN_ID}" "${run_dir}" . -- init --quiet --bare --object-format=sha256 repo
      else
        "${ORACLE}" run "${PIN_ID}" "${run_dir}" . -- init --quiet --bare repo
      fi
      mkdir -p "${run_dir}/work/repo/objects/pack"
      cp -- "${pack_file}" "${run_dir}/work/repo/objects/pack/pack-${kind}.pack"

      idx_rc=0
      fge_capture "git-index-pack-${fmt}-${kind}" \
        "${ORACLE}" run "${PIN_ID}" "${run_dir}" repo -- \
        index-pack --strict "objects/pack/pack-${kind}.pack" || idx_rc=$?

      fsck_rc=0
      fge_capture "git-fsck-${fmt}-${kind}" \
        "${ORACLE}" run "${PIN_ID}" "${run_dir}" repo -- \
        fsck --full --strict || fsck_rc=$?

      walk_rc=0
      fge_capture "git-rev-list-${fmt}-${kind}" \
        "${ORACLE}" capture "${PIN_ID}" "${run_dir}" repo "walk-${fmt}-${kind}" -- \
        rev-list --objects "${tip}" || walk_rc=$?

      listed=0
      if [[ -f "${run_dir}/transcripts/walk-${fmt}-${kind}/stdout.bin" ]]; then
        listed="$(wc -l < "${run_dir}/transcripts/walk-${fmt}-${kind}/stdout.bin" | tr -d ' ')"
      fi

      fge_phase assert
      fge_assert_exit "FG-6TV6-GIT-INDEX-${fmt}-${kind}" 0 "${idx_rc}" \
        "pinned ${PIN_ID} index-pack --strict accepts ${fmt} ${kind} pack"
      fge_assert_exit "FG-6TV6-GIT-FSCK-${fmt}-${kind}" 0 "${fsck_rc}" \
        "pinned ${PIN_ID} fsck --full --strict accepts ${fmt} ${kind} pack"
      fge_assert_exit "FG-6TV6-GIT-WALK-${fmt}-${kind}" 0 "${walk_rc}" \
        "pinned ${PIN_ID} rev-list --objects traverses ${fmt} ${kind} tip commit"
      fge_assert_eq "FG-6TV6-GIT-OBJCOUNT-${fmt}-${kind}" "${expected_objs}" "${listed}" \
        "pinned ${PIN_ID} enumerates exact ${expected_objs} packed objects (${fmt} ${kind})"
    done
  done

  # 3. Planted negative control: flip one byte in the middle of candidate-sha1.pack
  #    and prove pinned git-2.54.0 index-pack --strict REFUSES it!
  fge_phase action
  local corrupt_src="${out_dir}/candidate-sha1.pack"
  local corrupt_run='' corrupt_size=0 corrupt_mid=0 corrupt_byte=0 corrupt_rc=0
  corrupt_run="$("${ORACLE}" create-run "${PIN_ID}" 'winnow-corrupt-neg')"
  mkdir -p "${corrupt_run}/work/pack"
  cp -- "${corrupt_src}" "${corrupt_run}/work/pack/corrupt.pack"
  corrupt_size="$(wc -c < "${corrupt_src}" | tr -d ' ')"
  corrupt_mid=$((corrupt_size / 2))
  corrupt_byte="$(od -An -tu1 -j "${corrupt_mid}" -N1 "${corrupt_src}" | tr -d ' ')"
  # shellcheck disable=SC2059
  printf "$(printf '\\%03o' "$((corrupt_byte ^ 255))")" |
    dd of="${corrupt_run}/work/pack/corrupt.pack" bs=1 seek="${corrupt_mid}" \
      conv=notrunc status=none
  fge_capture git-index-pack-corrupt-neg \
    "${ORACLE}" run "${PIN_ID}" "${corrupt_run}" pack -- \
    index-pack --strict corrupt.pack || corrupt_rc=$?

  fge_phase assert
  fge_assert_cmd FG-6TV6-CORRUPT-NEG \
    "pinned ${PIN_ID} index-pack --strict refuses bit-flipped candidate pack (rc=${corrupt_rc})" \
    test "${corrupt_rc}" -ne 0
}

fge_init pack_delta_winnowing
fge_cargo_target
fge_kind cargo-test-wrapper
fge_context bead frankengit-6tv6
fge_context suite pack-delta-winnowing
fge_context oracle_pin "${PIN_ID}"
fge_context evidence_class differential_benchmark
fge_context non_claim 'Proves deterministic SHA-1/SHA-256 pack validity against pinned git-2.54.0, shift-invariant winnowing (<2% delta on 4 MiB & 48 MiB shifted JSONL), hard <=16 MiB index RAM cap, and >=2x wire reduction on shifted large-blob corpora; does not claim WAN network throughput.'
main
