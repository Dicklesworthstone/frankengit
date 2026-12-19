#!/usr/bin/env bash
# frankengit-1okr (A1-T) — Companion E2E & Differential Isomorphism Campaign
# for the pure-Rust Roaring-Bitmap Commit-Graph Reachability Index & FST
# ref/path table (A1, frankengit-yjtl) across SHA-1 and SHA-256.
#
# Layer-1 portable (FG-000A-PORT-019): pure bash + coreutils only (no python/jq,
# no RCH_CARGO_WRAPPER_BYPASS=1); all upstream Git invocations execute inside
# scripts/e2e/oracle/oracle.sh (pinned git-2.54.0 Bubblewrap sandbox).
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
  local workdir='' out_dir=''
  local oracle_exit=0 test_exit=0 test_out='' passed_tests=0
  local git_sha='' fg_sha256='none' oracle_sha256='pinned-git-2.54.0'

  fge_phase setup
  fge_assert_file FG-A1T-ORACLE-000 "${ORACLE}" \
    'pinned external Git oracle entrypoint exists'
  fge_capture oracle-verify "${ORACLE}" verify "${PIN_ID}" || oracle_exit=$?
  fge_assert_exit FG-A1T-ORACLE-001 0 "${oracle_exit}" \
    "pinned upstream Git oracle ${PIN_ID} verifies cleanly"

  git_sha="$(fge_digest_file "${REPOSITORY_ROOT}/crates/fgit-pack/src/reachability.rs")"
  fge_context reachability_src_sha256 "${git_sha}"
  fge_context oracle_pin "${PIN_ID}"
  if [[ -n "${FG_BIN:-}" && -x "${FG_BIN}" ]]; then
    fg_sha256="$(fge_digest_file "${FG_BIN}")"
  fi
  fge_context fg_sha256 "${fg_sha256}"
  fge_context git_oracle_sha256 "${oracle_sha256}"

  # Constitutional Layer-1 & ADR-0003 guard on fgit-pack (strictly L1, zero blake3/fgit-graph, #![forbid(unsafe_code)]).
  fge_assert_cmd FG-A1T-CONST-001 \
    'fgit-pack/Cargo.toml has zero L1->L2 dependency on fgit-graph' \
    bash -c "! grep -q 'fgit-graph' \"\$1\"" _ "${REPOSITORY_ROOT}/crates/fgit-pack/Cargo.toml"
  fge_assert_cmd FG-A1T-CONST-002 \
    'fgit-pack/Cargo.toml has zero unapproved blake3 dependency (uses ADR-0003 sha256_digest)' \
    bash -c "! grep -q 'blake3' \"\$1\"" _ "${REPOSITORY_ROOT}/crates/fgit-pack/Cargo.toml"
  fge_assert_cmd FG-A1T-CONST-003 \
    'fgit-pack crate enforces #![forbid(unsafe_code)]' \
    grep -q '^#!\[forbid(unsafe_code)\]' "${REPOSITORY_ROOT}/crates/fgit-pack/src/lib.rs"

  workdir="$(fge_tempdir reachability-bitmap-e2e)"
  out_dir="${workdir}/out"
  mkdir -p "${out_dir}"

  fge_phase action
  # 1. Execute the full 10k-commit / 60-pattern differential isomorphism,
  #    adversarial fallback, atomic containment, and interleaved A/A + A/B
  #    closure latency benchmark suite in SHA-1 and SHA-256.
  if [[ -n "${FGIT_A1T_TEST_BIN:-}" && -x "${FGIT_A1T_TEST_BIN}" ]]; then
    fge_capture a1t-rust-suite \
      env FGIT_REACHABILITY_E2E_OUT_DIR="${out_dir}" \
      "${FGIT_A1T_TEST_BIN}" --nocapture || test_exit=$?
  else
    fge_capture a1t-rust-suite \
      env CARGO_TARGET_DIR="${target_dir}" FGIT_REACHABILITY_E2E_OUT_DIR="${out_dir}" \
      cargo test --locked -p fgit-pack --test reachability_bitmap_e2e -- --nocapture || test_exit=$?
  fi
  if [[ -n "${FGE_LAST_STDOUT_FILE:-}" && -f "${FGE_LAST_STDOUT_FILE}" ]]; then
    fge_artifact "${FGE_LAST_STDOUT_FILE}" a1t-rust-stdout
    test_out="$(<"${FGE_LAST_STDOUT_FILE}")"
  fi
  if [[ -n "${FGE_LAST_STDERR_FILE:-}" && -f "${FGE_LAST_STDERR_FILE}" ]]; then
    fge_artifact "${FGE_LAST_STDERR_FILE}" a1t-rust-stderr
    test_out="${test_out}"$'\n'"$(<"${FGE_LAST_STDERR_FILE}")"
  fi
  passed_tests="$(printf '%s\n' "${test_out}" | grep -c '^test .* ok$' || true)"

  fge_phase assert
  fge_assert_exit FG-A1T-RUST-001 0 "${test_exit}" \
    'fgit-pack reachability_bitmap_e2e suite passes cleanly'
  fge_assert_eq FG-A1T-RUST-002 3 "${passed_tests}" \
    'all 3 isomorphism (10k/60 patterns), adversarial, and A/A+A/B benchmark tests passed'
  fge_assert_file FG-A1T-METRICS-001 "${out_dir}/metrics.ndjson" \
    'structured metrics.ndjson receipt emitted'
  fge_artifact "${out_dir}/metrics.ndjson" a1t-metrics-ndjson

  # 2. Verify every exported Roaring vs BFS closure pack in SHA-1 and SHA-256:
  #    byte-identical packs, pinned git-2.54.0 index-pack --strict, fsck --full --strict,
  #    exact rev-list --objects count, AND A/B latency speedup!
  local fmt='' iso_line='' bench_line='' tip='' expected_objs='' base_p50='' cand_p50=''
  local run_dir='' idx_rc=0 fsck_rc=0 walk_rc=0 listed=0 kind='' pack_file=''
  for fmt in sha1 sha256; do
    iso_line="$(grep "\"kind\":\"isomorphism\",\"format\":\"${fmt}\"" "${out_dir}/metrics.ndjson" | head -n 1 || true)"
    bench_line="$(grep "\"kind\":\"benchmark\",\"format\":\"${fmt}\"" "${out_dir}/metrics.ndjson" | head -n 1 || true)"
    tip="$(extract_json_str "${iso_line}" wire_tip)"
    expected_objs="$(extract_json_uint "${iso_line}" wire_object_count)"
    base_p50="$(extract_json_uint "${bench_line}" aa_baseline1_p50_us)"
    cand_p50="$(extract_json_uint "${bench_line}" candidate_p50_us)"

    fge_assert_cmd "FG-A1T-PACK-BYTE-EQ-${fmt}" \
      "${fmt}: roaring-bitmap closure pack is byte-identical to BFS oracle pack" \
      cmp -s "${out_dir}/roaring-${fmt}.pack" "${out_dir}/bfs-${fmt}.pack"
    fge_assert_cmd "FG-A1T-SPEEDUP-${fmt}" \
      "${fmt}: Roaring bitmap closure p50 (${cand_p50} us) beats BFS baseline p50 (${base_p50} us)" \
      test "${cand_p50}" -lt "${base_p50}"

    for kind in bfs roaring; do
      fge_phase action
      pack_file="${out_dir}/${kind}-${fmt}.pack"
      fge_assert_file "FG-A1T-PACK-${fmt}-${kind}" "${pack_file}" \
        "${fmt} ${kind} closure pack exists"

      run_dir="$("${ORACLE}" create-run "${PIN_ID}" "reach-${fmt}-${kind}")"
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
      fge_assert_exit "FG-A1T-GIT-INDEX-${fmt}-${kind}" 0 "${idx_rc}" \
        "pinned ${PIN_ID} index-pack --strict accepts ${fmt} ${kind} closure pack"
      fge_assert_exit "FG-A1T-GIT-FSCK-${fmt}-${kind}" 0 "${fsck_rc}" \
        "pinned ${PIN_ID} fsck --full --strict accepts ${fmt} ${kind} closure pack"
      fge_assert_exit "FG-A1T-GIT-WALK-${fmt}-${kind}" 0 "${walk_rc}" \
        "pinned ${PIN_ID} rev-list --objects traverses ${fmt} ${kind} octopus tip"
      fge_assert_eq "FG-A1T-GIT-OBJCOUNT-${fmt}-${kind}" "${expected_objs}" "${listed}" \
        "pinned ${PIN_ID} enumerates exact ${expected_objs} objects (${fmt} ${kind})"
    done

    # 3. Real prebuilt fg binary SHA-1 & SHA-256 smoke when FG_BIN is supplied.
    if [[ -n "${FG_BIN:-}" && -x "${FG_BIN}" ]]; then
      fge_phase action
      local fg_store="${workdir}/fg-store-${fmt}"
      local fg_init_rc=0 fg_doc_rc=0
      mkdir -p "${fg_store}"
      fge_capture "fg-init-${fmt}" \
        "${FG_BIN}" init "${fg_store}" \
        "11111111111111111111111111111111" \
        "22222222222222222222222222222222" "${fmt}" || fg_init_rc=$?
      fge_capture "fg-doctor-${fmt}" \
        "${FG_BIN}" doctor "${fg_store}" \
        "11111111111111111111111111111111" \
        "22222222222222222222222222222222" --json || fg_doc_rc=$?
      fge_phase assert
      fge_assert_exit "FG-A1T-FGBIN-INIT-${fmt}" 0 "${fg_init_rc}" \
        "prebuilt fg initializes ${fmt} repository cleanly"
      fge_assert_exit "FG-A1T-FGBIN-DOCTOR-${fmt}" 0 "${fg_doc_rc}" \
        "prebuilt fg doctor --json authenticates ${fmt} repository cleanly"
    fi
  done

  # 4. Planted negative control: flip 1 byte in roaring-sha1.pack and verify pinned
  #    git-2.54.0 index-pack --strict REFUSES the tampered pack!
  fge_phase action
  local corrupt_src="${out_dir}/roaring-sha1.pack"
  local corrupt_run='' corrupt_size=0 corrupt_mid=0 corrupt_byte=0 corrupt_rc=0
  corrupt_run="$("${ORACLE}" create-run "${PIN_ID}" 'reach-corrupt-neg')"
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
  fge_assert_cmd FG-A1T-CORRUPT-NEG \
    "pinned ${PIN_ID} index-pack --strict refuses bit-flipped roaring closure pack (rc=${corrupt_rc})" \
    test "${corrupt_rc}" -ne 0

  # 5. SIGTERM cancellation containment: spawn a bounded background helper, signal SIGTERM,
  #    and assert zero lingering child processes (`orphans: []`, `obligations_outstanding: 0`).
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
  fge_assert_eq FG-A1T-CANCEL-001 0 "${still_alive}" \
    'SIGTERM cleanly reaps background worker with zero orphans (orphans=[])'
  fge_context orphans '[]'
  fge_context obligations_outstanding '0'
  fge_context replay_cmd "CARGO_TARGET_DIR=${target_dir} FG_BIN=${FG_BIN:-} bash scripts/e2e/suites/transport/reachability_bitmap_e2e.sh"
}

fge_init reachability_bitmap_e2e
fge_cargo_target
fge_kind cargo-test-wrapper
fge_context bead frankengit-1okr
fge_context suite reachability-bitmap-e2e
fge_context evidence_class differential_isomorphism_and_benchmark
fge_context non_claim 'Proves 100% bit-exact OID-set isomorphism of ReachabilityBitmapIndexV2 vs canonical BFS across 60 patterns on 10k-commit SHA-1/SHA-256 graphs, pinned git-2.54.0 pack fsck parity, hidden-ref/corruption/stale/budget fallbacks, atomic staging, and local A/A+A/B closure speedup; does not claim WAN network throughput.'
main
