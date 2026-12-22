#!/usr/bin/env bash
# Differential E2E suite for pushing from shallow clones (frankengit-push-from-shallow-clone-7e4pl).
#
# Drives the real `fg` binary (`serve-http` and `serve-ssh`) and stock `git`
# across SHA-1 and SHA-256, comparing every case against stock Git's own server
# on the same history.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
REPOSITORY_ROOT="$(cd "${SCRIPT_DIR}/../../../.." && pwd -P)"
# shellcheck source=../../lib.sh
. "${REPOSITORY_ROOT}/scripts/e2e/lib.sh"

fge_init wire-shallow-clone-push-differential
fge_cargo_target
fge_kind e2e-binary
fge_context bead frankengit-push-from-shallow-clone-7e4pl
fge_context helper_runtime python3
fge_context scope 'Stock Git shallow-clone pushes (depth 1 and depth 3, create, fast-forward, force, tag, two-ref, delete without pack, alien shallow refusal, mixed non-atomic/atomic) over HTTP and SSH in SHA-1 and SHA-256 compared against stock Git server'
fge_context non_claim 'Single-node loopback HTTP and SSH with stock Git; server-side shallow storage (receive.shallowUpdate=true) is deliberately unsupported and refused with shallow update not allowed.'

FG_BIN_RESOLVED="${FG_BIN:-}"
if [ -z "${FG_BIN_RESOLVED}" ]; then
  if [ -x "${CARGO_TARGET_DIR}/debug/fg" ]; then
    FG_BIN_RESOLVED="${CARGO_TARGET_DIR}/debug/fg"
  elif [ -x "${CARGO_TARGET_DIR}/release/fg" ]; then
    FG_BIN_RESOLVED="${CARGO_TARGET_DIR}/release/fg"
  else
    fge_capture build-fg cargo build --locked -p fgit-cli --bin fg || true
    fge_assert_eq build-fg-ok 0 "${FGE_LAST_EXIT}" 'cargo build -p fgit-cli --bin fg succeeds'
    FG_BIN_RESOLVED="${CARGO_TARGET_DIR}/debug/fg"
  fi
fi

fge_assert_eq fg-bin-executable 0 "$(test -x "${FG_BIN_RESOLVED}" && echo 0 || echo 1)" \
  'resolved fg binary is executable'

WORK_DIR="$(fge_tempdir shallow-push-e2e)"
NDJSON_LOG="$(fge_artifact_path shallow_push_cases.ndjson)"
SUMMARY_JSON="$(fge_artifact_path shallow_push_summary.json)"

fge_capture shallow-push-matrix \
  python3 -IB "${REPOSITORY_ROOT}/scripts/e2e/helpers/shallow_clone_push_differential.py" \
  --fg "${FG_BIN_RESOLVED}" \
  --work "${WORK_DIR}" \
  --ndjson "${NDJSON_LOG}" \
  --summary "${SUMMARY_JSON}" \
  --seed "${FGE_SEED:-shallow-push-e2e-v1}" || true

fge_assert_eq shallow-push-matrix-exit 0 "${FGE_LAST_EXIT}" \
  'SHA-1 and SHA-256 HTTP and SSH shallow-clone push matrix matches stock Git oracle and atomic/non-atomic contracts'

fge_assert_eq ndjson-log-nonempty 0 "$(test -s "${NDJSON_LOG}" && echo 0 || echo 1)" \
  'per-case NDJSON log is non-empty'

fge_assert_eq ndjson-no-repo-id-leak 1 "$(grep -q '22222222222222222222222222222222' "${NDJSON_LOG}" && echo 0 || echo 1)" \
  'per-case NDJSON log contains no repository id'

fge_assert_eq ndjson-has-36-cases 0 "$(test "$(wc -l < "${NDJSON_LOG}")" -eq 36 && echo 0 || echo 1)" \
  'per-case NDJSON log records all 36 matrix cases (9 cases x 2 formats x 2 transports)'

fge_phase teardown
fge_note 'Verified 36/36 live shallow-clone push differential cases across SHA-1 and SHA-256 over HTTP and SSH.'
