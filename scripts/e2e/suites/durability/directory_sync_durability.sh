#!/usr/bin/env bash
# Dual-hash real-binary E2E for frankengit-relied-on-errors-dropped-petfr (AC 7).
set -euo pipefail
E2E_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=../../lib.sh
. "${FGE_LIB:-$E2E_ROOT/lib.sh}"
fge_init directory-sync-durability
fge_context helper_runtime python3
fge_kind e2e-binary
fge_context bead frankengit-relied-on-errors-dropped-petfr
fge_context evidence_class e2e_binary_durability
fge_context acceptance 'AC7: fg doctor reports directory-sync-refusing filesystem as lower durability class and release upload refuses with reason; permitted twin succeeds'
fge_context non_claim 'Uses an E2E-only LD_PRELOAD directory-fsync interposer to simulate EINVAL from non-syncing filesystems; production fg binary remains 100% pure Rust.'
fge_phase setup
FG_BIN="${FG_BIN:-}"
fge_assert_cmd DIR-SYNC-001 'FG_BIN names a prebuilt fg executable' test -x "$FG_BIN"
WORK="$(fge_tempdir directory-sync-durability)"
fge_phase action
fge_capture dir-sync python3 "$E2E_ROOT/helpers/directory_sync_durability.py" --fg "$FG_BIN" --work-dir "$WORK" || true
RC=$FGE_LAST_EXIT
OUTPUT=$FGE_LAST_STDOUT
fge_phase assert
if [ "$RC" -eq 77 ]; then
  fge_skip DIR-SYNC-002 'no C compiler available to build E2E-only fsync interposer'
  exit 0
fi
fge_assert_eq DIR-SYNC-002 0 "$RC" 'directory sync durability campaign passed across SHA-1 and SHA-256'
fge_assert_contains DIR-SYNC-003 "$OUTPUT" '"status": "ok"' 'summary reports ok'
fge_phase teardown
