#!/usr/bin/env bash
# Live E2E suite for frankengit-first-use-error-messages-1cdtn:
#   - Dispatch-table-generated `fg --help`, short `fg`, and exit-0 `<cmd> --help`
#   - All four first-use error cases + permitted twins across SHA-1 and SHA-256
#   - Planted secret zero-leak audit + NDJSON zero-secret/zero-repo-id audit
#
# Usage:
#   FG_BIN=/path/to/fg bash scripts/e2e/suites/cli/first_use_error_messages.sh

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
REPOSITORY_ROOT="$(cd "${SCRIPT_DIR}/../../../.." && pwd -P)"
# shellcheck source=scripts/e2e/lib.sh
. "${REPOSITORY_ROOT}/scripts/e2e/lib.sh"

fge_init cli-first-use-error-messages
# shellcheck disable=SC2119
fge_cargo_target
fge_kind e2e-binary
fge_context bead frankengit-first-use-error-messages-1cdtn
fge_context helper_runtime python3
fge_context scope 'Dispatch-table-generated fg --help, short fg starter, all subcommand --help exit 0 with distinct help, all four first-use error cases with permitted twins across SHA-1 and SHA-256, and zero-secret/zero-repo-id NDJSON audit'
fge_context non_claim 'Covers single-node local CLI and loopback HTTP surfaces; does not exercise distributed multi-node transport or remote TLS termination.'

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
  'resolved FG_BIN is executable'

WORK_DIR="$(fge_tempdir first-use-error-messages)"
NDJSON_LOG="$(fge_artifact_path first_use_error_messages.ndjson)"
SUMMARY_JSON="$(fge_artifact_path first_use_error_messages_summary.json)"
GIT_SHA="$(git -C "${REPOSITORY_ROOT}" rev-parse HEAD 2>/dev/null || echo unknown)"

fge_capture first-use-error-messages-matrix \
  python3 -IB "${REPOSITORY_ROOT}/scripts/e2e/helpers/first_use_error_messages.py" \
  --fg-bin "${FG_BIN_RESOLVED}" \
  --work-dir "${WORK_DIR}" \
  --ndjson-log "${NDJSON_LOG}" \
  --summary-json "${SUMMARY_JSON}" \
  --git-sha "${GIT_SHA}" || true

fge_assert_eq first-use-error-messages-exit 0 "${FGE_LAST_EXIT}" \
  'first-use error messages E2E matrix passed across SHA-1 and SHA-256'

fge_assert_eq ndjson-log-nonempty 0 "$(test -s "${NDJSON_LOG}" && echo 0 || echo 1)" \
  'per-step NDJSON log is non-empty'

fge_assert_eq summary-json-nonempty 0 "$(test -s "${SUMMARY_JSON}" && echo 0 || echo 1)" \
  'summary JSON artifact is non-empty'

fge_assert_eq ndjson-no-secret-leak 1 "$(grep -Eq 'SUPERSECRET_CANARY_987654321|fg_pat_cafebabe|deadbeefdeadbeef' "${NDJSON_LOG}" && echo 0 || echo 1)" \
  'per-step NDJSON log contains no secret canary'

fge_assert_eq ndjson-no-repo-id-leak 1 "$(grep -q '22222222222222222222222222222222' "${NDJSON_LOG}" && echo 0 || echo 1)" \
  'per-step NDJSON log contains no repository id'

fge_assert_eq ndjson-no-tenant-id-leak 1 "$(grep -q '11111111111111111111111111111111' "${NDJSON_LOG}" && echo 0 || echo 1)" \
  'per-step NDJSON log contains no tenant id'

fge_phase teardown
fge_note 'Verified dispatch-table fg --help, all subcommand --help exit 0, four first-use error cases with permitted twins across SHA-1 and SHA-256, and zero-secret/zero-repo-id NDJSON logs.'
