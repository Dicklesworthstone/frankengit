#!/usr/bin/env bash
# FG-084a: byte-level notes evidence from the separately pinned upstream-Git
# oracle (frankengit-pbui). E3 corpus evidence only; a passing finite corpus
# is explicitly not a general Git-compatibility claim.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
REPOSITORY_ROOT="$(cd "${SCRIPT_DIR}/../../../.." && pwd -P)"
# shellcheck source=../../lib.sh
. "${REPOSITORY_ROOT}/scripts/e2e/lib.sh"

readonly ORACLE="${REPOSITORY_ROOT}/scripts/e2e/oracle/oracle.sh"
readonly CORPUS_GENERATOR="${REPOSITORY_ROOT}/scripts/e2e/oracle/notes_corpus.sh"
readonly PIN_ID='git-2.54.0'

run_algorithm() {
  local algorithm="$1"
  local corpus_root="$2"
  local generation_exit="$3"
  local corpus_directory="${corpus_root}/corpus-${algorithm}"

  if [[ "${generation_exit}" -ne 0 ]]; then
    fge_fail "FG084A-E2E-${algorithm}-001" \
      "pinned ${algorithm} notes corpus unavailable; no ambient Git fallback is permitted"
    return 0
  fi
  fge_assert_file "FG084A-E2E-${algorithm}-002" \
    "${corpus_directory}/receipt.tsv" \
    "the ${algorithm} notes corpus carries its oracle attestation receipt"
  # The generator asks Git for the format of the repository. The names of its
  # objects show the format a second time, without asking anybody.
  local width=40
  if [[ "${algorithm}" == sha256 ]]; then width=64; fi
  fge_assert_match "FG084A-E2E-${algorithm}-004" \
    "$(tr -d '\n' < "${corpus_directory}/transcripts/snap257-oid/stdout.bin")" \
    "^[0-9a-f]{${width}}$" \
    "the ${algorithm} corpus has objects whose names are ${width} digits long"

  # Captured, not left to `set -e`: a failing differential must reach the
  # assertion below instead of ending the script before it is recorded.
  local test_exit=0
  fge_cargo_test "notes-$algorithm" \
    FGIT_NOTES_DIFFERENTIAL_CORPUS="${corpus_directory}" \
    -p fgit-git-object --test notes_differential -- --ignored || test_exit=$?
  fge_assert_exit "FG084A-E2E-${algorithm}-003" 0 "${test_exit}" \
    "differential test matches the pinned ${algorithm} oracle"
}

if [[ "${1:-}" == "--list-cases" ]]; then
  printf 'FG084A-E2E-oracle-001\nFG084A-E2E-sha1-001..004\nFG084A-E2E-sha256-001..004\n'
  exit 0
fi

fge_init
fge_context helper_runtime python3
fge_cargo_target python3 -IB "$FGE_REPO_ROOT/scripts/e2e/helpers/cargo_test.py"
fge_kind pinned-oracle

ORACLE_RUN_DIR="${FGIT_NOTES_ORACLE_RUN_DIR:-}"
if [[ -z "${ORACLE_RUN_DIR}" ]]; then
  create_exit=0
  fge_capture create-pinned-oracle-run "${ORACLE}" create-run "${PIN_ID}" notes-differential || create_exit=$?
  fge_assert_exit FG084A-E2E-oracle-001 0 "${create_exit}" \
    'the pinned upstream-Git oracle is verified and supplies a private notes run directory'
  if [[ "${create_exit}" -ne 0 ]]; then
    exit 0
  fi
  ORACLE_RUN_DIR="$(tr -d '\r\n' < "${FGE_LAST_STDOUT_FILE}")"
else
  fge_assert_cmd FG084A-E2E-oracle-001 \
    'caller-supplied FGIT_NOTES_ORACLE_RUN_DIR names an existing oracle run directory' \
    test -d "${ORACLE_RUN_DIR}"
  if [[ ! -d "${ORACLE_RUN_DIR}" ]]; then
    exit 0
  fi
fi

if [[ $# -gt 0 ]]; then
  ALGORITHMS=("$@")
else
  ALGORITHMS=(sha1 sha256)
fi
CORPUS_ROOT="${FGIT_NOTES_CORPUS_ROOT:-$(fge_tempdir notes-corpus)}"
mkdir -p "${CORPUS_ROOT}"

# One corpus takes about four minutes, nearly all of it a Git container for each
# note. The formats share nothing in the run directory, so both are made at once.
declare -A GENERATORS=()
for algorithm in "${ALGORITHMS[@]}"; do
  (fge_capture "${algorithm}-notes-corpus" "${CORPUS_GENERATOR}" generate \
    "${PIN_ID}" "${algorithm}" "${CORPUS_ROOT}" "${ORACLE_RUN_DIR}") &
  GENERATORS[${algorithm}]=$!
done
for algorithm in "${ALGORITHMS[@]}"; do
  generation_exit=0
  wait "${GENERATORS[${algorithm}]}" || generation_exit=$?
  run_algorithm "${algorithm}" "${CORPUS_ROOT}" "${generation_exit}"
done
