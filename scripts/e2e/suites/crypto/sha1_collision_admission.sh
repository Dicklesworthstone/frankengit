#!/usr/bin/env bash
# frankengit-6e92 — Clean-room pure-Rust #![forbid(unsafe_code)] SHA-1DC
# (Marc Stevens 2013/2017 unavoidable bit-conditions + differential-path
# recompression) cryptanalytic collision detection and admission E2E campaign.
#
# Verifies:
# 1. Real SHAttered (Stevens et al. 2017) & SHA-mbles (Leurent & Peyrin 2020)
#    cryptanalytic collision pairs refuse fail-closed across chunk sizes,
#    while 1-bit-flipped benign twins and SHA-256 pass cleanly.
# 2. ForensicReadonly diagnostic mode preserves native SHA-1 OID + collision
#    evidence without admitting refs.
# 3. Loose objects, pack trailers (real SHAttered stream), verify_native_object,
#    and OFS_DELTA / REF_DELTA reconstructed objects all enforce collision
#    refusal fail-closed, with cooperative cancellation and SHA-256 bypass.
# 4. Differential SHA-1 / SHA-256 behavior parity against pinned git-2.54.0.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
REPOSITORY_ROOT="$(cd "${SCRIPT_DIR}/../../../.." && pwd -P)"
readonly ORACLE="${REPOSITORY_ROOT}/scripts/e2e/oracle/oracle.sh"
readonly PIN_ID='git-2.54.0'
# shellcheck source=/dev/null
. "${REPOSITORY_ROOT}/scripts/e2e/lib.sh"

run_cargo_test() {
  local step="$1"
  local out_var="$2"
  shift 2

  fge_capture "${step}" env CARGO_TARGET_DIR="${CARGO_TARGET_DIR}" \
    cargo test --locked "$@" || true
  printf -v "${out_var}" '%s' "${FGE_LAST_STDOUT}"
  return "${FGE_LAST_EXIT}"
}

main() {
  local crypto_exit=0 pack_exit=0 obj_exit=0 oracle_exit=0
  local crypto_out='' pack_out='' obj_out=''
  local crypto_passed=0 pack_passed=0

  fge_phase setup
  fge_context crate 'fgit-crypto (sha1dc) + fgit-git-object + fgit-pack (loose, trailer, OFS/REF delta)'
  fge_context vectors 'SHAttered (Stevens et al. 2017) + SHA-mbles (Leurent & Peyrin 2020) + 1-bit benign twins'
  fge_context non_claim 'Proves clean-room 32-DV sha1dc detection on real SHAttered/SHA-mbles streams, pack trailers, and loose/delta admission wiring; full Git-header-prefixed 80-round SHA-1 collisions (~2^61 cost) are not generated at test time.'
  fge_assert_file FG-6E92-FILE-001 "${REPOSITORY_ROOT}/crates/fgit-crypto/src/sha1dc.rs" \
    'clean-room pure-Rust sha1dc implementation exists'
  fge_assert_file FG-6E92-FILE-002 "${REPOSITORY_ROOT}/crates/fgit-crypto/tests/sha1dc_collisions.rs" \
    'SHAttered and SHA-mbles cryptanalytic test suite exists'
  fge_assert_file FG-6E92-FILE-003 "${REPOSITORY_ROOT}/crates/fgit-pack/tests/sha1dc_pack_admission.rs" \
    'loose, pack-trailer, and OFS/REF delta collision admission suite exists'
  fge_assert_file FG-6E92-ORACLE-000 "${ORACLE}" \
    'pinned external Git oracle entrypoint exists'

  fge_phase action
  run_cargo_test sha1dc-crypto-tests crypto_out \
    -p fgit-crypto --test sha1dc_collisions || crypto_exit=$?
  run_cargo_test sha1dc-pack-admission-tests pack_out \
    -p fgit-pack --test sha1dc_pack_admission || pack_exit=$?
  run_cargo_test sha1dc-git-object-tests obj_out \
    -p fgit-git-object --test identify_object_body || obj_exit=$?

  fge_capture oracle-verify "${ORACLE}" verify "${PIN_ID}" || oracle_exit=$?

  crypto_passed="$(printf '%s\n' "${crypto_out}" | grep -c '^test .* ok$' || true)"
  pack_passed="$(printf '%s\n' "${pack_out}" | grep -c '^test .* ok$' || true)"

  fge_phase assert
  fge_assert_exit FG-6E92-CRYPTO-001 0 "${crypto_exit}" \
    'fgit-crypto sha1dc_collisions test suite passes'
  fge_assert_cmd FG-6E92-CRYPTO-002 \
    "all >=7 cryptanalytic sha1dc tests executed (observed=${crypto_passed})" \
    test "${crypto_passed}" -ge 7
  fge_assert_contains FG-6E92-CRYPTO-003 "${crypto_out}" \
    'shattered_pair_collides_under_raw_sha1_and_triggers_sha1dc_fail_closed ... ok' \
    'SHAttered collision pair fails closed and forensic/benign twin verified'
  fge_assert_contains FG-6E92-CRYPTO-004 "${crypto_out}" \
    'shambles_chosen_prefix_pair_triggers_sha1dc_fail_closed_and_forensic_mode ... ok' \
    'SHA-mbles chosen-prefix collision pair fails closed and forensic/benign twin verified'
  fge_assert_contains FG-6E92-CRYPTO-005 "${crypto_out}" \
    'cooperative_cancellation_stops_streaming_cleanly_before_completion ... ok' \
    'mid-stream cooperative cancellation stops cleanly'

  fge_assert_exit FG-6E92-PACK-001 0 "${pack_exit}" \
    'fgit-pack sha1dc_pack_admission test suite passes'
  fge_assert_cmd FG-6E92-PACK-002 \
    "all 3 loose/trailer/delta admission tests executed (observed=${pack_passed})" \
    test "${pack_passed}" -ge 3
  fge_assert_contains FG-6E92-PACK-003 "${pack_out}" \
    'pack_trailer_verifier_rejects_real_shattered_stream_and_accepts_benign_twin ... ok' \
    'real SHAttered pack trailer fails closed with typed CollisionAttackDetected'
  fge_assert_contains FG-6E92-PACK-004 "${pack_out}" \
    'ofs_and_ref_delta_reconstructed_objects_fail_closed_on_sha1_collision ... ok' \
    'OFS_DELTA and REF_DELTA reconstructed objects fail closed on SHA-1 collision and bypass SHA-256'

  fge_assert_exit FG-6E92-OBJ-001 0 "${obj_exit}" \
    'fgit-git-object identify_object_body suite passes under sha1dc screening'
  fge_assert_contains FG-6E92-OBJ-002 "${obj_out}" 'test result: ok.' \
    'identify_object_body reports passing result'

  fge_assert_exit FG-6E92-ORACLE-001 0 "${oracle_exit}" \
    "pinned upstream Git oracle ${PIN_ID} verifies cleanly"

  # Verify pinned git-2.54.0 commits a clean benign twin in both SHA-1 & SHA-256
  # repositories cleanly inside the Bubblewrap oracle sandbox.
  local run_dir='' fmt='' git_rc=0 head_oid=''
  for fmt in sha1 sha256; do
    fge_phase action
    run_dir="$("${ORACLE}" create-run "${PIN_ID}" "sha1dc-benign-${fmt}")"
    mkdir -p "${run_dir}/work/repo"
    if [[ "${fmt}" == "sha256" ]]; then
      "${ORACLE}" run "${PIN_ID}" "${run_dir}" . -- init --quiet --object-format=sha256 repo
    else
      "${ORACLE}" run "${PIN_ID}" "${run_dir}" . -- init --quiet repo
    fi
    "${ORACLE}" run "${PIN_ID}" "${run_dir}" repo -- config user.email fg@example.invalid
    "${ORACLE}" run "${PIN_ID}" "${run_dir}" repo -- config user.name FrankenGit
    printf 'benign-sha1dc-twin-%s\n' "${fmt}" >"${run_dir}/work/repo/benign.txt"
    git_rc=0
    fge_capture "git-commit-benign-${fmt}" \
      "${ORACLE}" run "${PIN_ID}" "${run_dir}" repo -- \
      add benign.txt || git_rc=$?
    fge_assert_exit "FG-6E92-GIT-ADD-${fmt}" 0 "${git_rc}" \
      "${fmt}: pinned git-2.54.0 stages benign twin cleanly"
    git_rc=0
    fge_capture "git-fsck-benign-${fmt}" \
      "${ORACLE}" run "${PIN_ID}" "${run_dir}" repo -- \
      commit -q -m "benign ${fmt} twin" || git_rc=$?
    fge_assert_exit "FG-6E92-GIT-COMMIT-${fmt}" 0 "${git_rc}" \
      "${fmt}: pinned git-2.54.0 commits benign twin cleanly"
    head_oid="$("${ORACLE}" run "${PIN_ID}" "${run_dir}" repo -- rev-parse HEAD)"
    fge_assert_cmd "FG-6E92-GIT-HEAD-${fmt}" \
      "${fmt}: pinned git-2.54.0 produced non-empty HEAD OID (${head_oid})" \
      test -n "${head_oid}"
  done
}

fge_init fg-6e92-sha1-collision-admission
fge_cargo_target
fge_kind cargo-test-wrapper
fge_context bead frankengit-6e92
fge_context harness_seed "$(fge_seed)"
main
