#!/usr/bin/env bash
# E2E suite for authenticated storage-feature rollback guard
# (`frankengit-rollback-after-bulk-push-015yy`).
#
# Drives real `fg` (`FG_BIN` and optional `FG_OLD_BIN`) across SHA-1 and
# SHA-256, proving:
# - Small pushes (< 64 objects) stay compatible with no post-baseline features.
# - Bulk pushes (>= 64 objects), bulk imports (>= 64 objects), and `fg compact --apply`
#   record authenticated `storage-features.v1` and appear in `fg doctor`.
# - A planted unknown storage feature is refused (exit 2, naming feature &
#   oldest release) by serve, serve-http, serve-ssh, clone, export, fsck,
#   doctor, backup, gc, and compact with ZERO bytes modified in the store.
# - `scripts/verify_upgrade.py` policy audit fails on planted undeclared file kinds.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
REPOSITORY_ROOT="$(cd "${SCRIPT_DIR}/../../../.." && pwd -P)"
# shellcheck source=../../lib.sh
. "${REPOSITORY_ROOT}/scripts/e2e/lib.sh"

fge_init release-storage-feature-rollback
fge_cargo_target
fge_kind e2e-binary
fge_context bead frankengit-rollback-after-bulk-push-015yy
fge_context helper_runtime python3
fge_context scope 'Authenticated storage-features.v1 rollback guard across SHA-1 and SHA-256 for bulk push (>=64 objects), bulk import (>=64 objects), compact --apply, planted unknown feature across all 10 store-opening commands with zero-mutation proof, doctor output, and verify_upgrade.py policy audit'
fge_context non_claim 'Single-node repositories only; converting batch segments or compacted generations back into loose single-file objects is out of scope (rollback uses a pre-upgrade backup restore).'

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

WORK_DIR="$(fge_tempdir storage-feature-rollback)"
NDJSON_LOG="$(fge_artifact_path storage_feature_rollback.ndjson)"

HELPER_ARGS=(
  --fg "${FG_BIN_RESOLVED}"
  --work "${WORK_DIR}"
  --ndjson "${NDJSON_LOG}"
  --seed "${FGE_SEED:-storage-feature-rollback-v1}"
)
if [ -n "${FG_OLD_BIN:-}" ]; then
  HELPER_ARGS+=(--fg-old "${FG_OLD_BIN}")
fi

fge_capture storage-feature-rollback-matrix \
  python3 -IB "${REPOSITORY_ROOT}/scripts/e2e/helpers/storage_feature_rollback.py" \
  "${HELPER_ARGS[@]}" || true

fge_assert_eq storage-feature-rollback-exit 0 "${FGE_LAST_EXIT}" \
  'storage-feature rollback E2E matrix passed across SHA-1 and SHA-256'

fge_assert_eq ndjson-log-nonempty 0 "$(test -s "${NDJSON_LOG}" && echo 0 || echo 1)" \
  'per-step NDJSON log is non-empty'

fge_assert_eq ndjson-no-repo-id-leak 1 "$(grep -q '22222222222222222222222222222222' "${NDJSON_LOG}" && echo 0 || echo 1)" \
  'per-step NDJSON log contains no repository id'

fge_assert_eq ndjson-no-tenant-id-leak 1 "$(grep -q '11111111111111111111111111111111' "${NDJSON_LOG}" && echo 0 || echo 1)" \
  'per-step NDJSON log contains no tenant id'

fge_phase teardown
fge_note 'Verified authenticated storage-features.v1 guard, zero-mutation unknown-feature refusal across all 10 commands, doctor output, and policy audit.'
