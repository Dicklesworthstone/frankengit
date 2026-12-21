#!/usr/bin/env bash
# Opt-in cross-repository object deduplication E2E suite (Plan §12.5, frankengit-pj3v).
# Drives real prebuilt `fg` + pinned `git-2.54.0` across SHA-1 & SHA-256 through:
# - Default-disabled 0 sharing baseline,
# - TenantScoped >= 40% physical disk savings across same-tenant forks,
# - Zero cross-tenant sharing & cross-tenant/hash/encryption/corrupt refusals,
# - Quarantine existence-oracle indistinguishability,
# - Authenticated multi-repo retention-root GC deletion ordering + git fsck --strict parity.
set -euo pipefail

E2E_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
REPO_ROOT="$(cd "$E2E_ROOT/../.." && pwd -P)"

# shellcheck source=../../lib.sh
. "${FGE_LIB:-$E2E_ROOT/lib.sh}"

fge_init storage-cross-repo-dedup
fge_kind e2e-binary
fge_context bead frankengit-pj3v
fge_context helper_runtime python3
fge_context evidence_class e2e_binary_cross_repo_dedup
fge_context non_claim 'Verifies single-node Plan §12.5 opt-in tenant-scoped cross-repository deduplication, fail-closed tenant/hash/encryption/corruption refusals, quarantine existence-oracle indistinguishability, and authenticated multi-repo retention-root GC with pinned git-2.54.0 fsck --strict parity across SHA-1 and SHA-256; does not claim multi-region replication.'

fge_phase setup
FG_BIN="${FG_BIN:-}"
if [ -z "$FG_BIN" ] && [ -n "${CARGO_TARGET_DIR:-}" ] && [ -x "${CARGO_TARGET_DIR}/debug/fg" ]; then
  FG_BIN="${CARGO_TARGET_DIR}/debug/fg"
fi

fge_assert_cmd PJ3V-001 'FG_BIN names a prebuilt executable fg binary' \
  test -n "$FG_BIN" -a -x "$FG_BIN"
fge_assert_cmd PJ3V-002 'python3 stdlib runtime is available' \
  command -v python3
fge_assert_cmd PJ3V-003 'cross_repo_dedup_e2e fail-closed unit tests pass' \
  env PYTHONDONTWRITEBYTECODE=1 python3 -IB "$REPO_ROOT/scripts/e2e/helpers/test_cross_repo_dedup_e2e.py"

fge_context fg_digest "$(fge_digest_file "$FG_BIN")"

WORK="$(fge_tempdir storage-cross-repo-dedup)"
SUMMARY_REL="cross_repo_dedup_summary.json"
NDJSON_REL="cross_repo_dedup_receipts.ndjson"
SUMMARY_JSON="${FGE_ARTIFACT_DIR}/${SUMMARY_REL}"
NDJSON_LOG="${FGE_ARTIFACT_DIR}/${NDJSON_REL}"

fge_phase action
fge_run_timeout 360 cross-repo-dedup-driver \
  env PYTHONDONTWRITEBYTECODE=1 python3 -IB "$REPO_ROOT/scripts/e2e/helpers/cross_repo_dedup_e2e.py" \
    --repo-root "$REPO_ROOT" \
    --fg "$FG_BIN" \
    --work "$WORK/run" \
    --summary "$SUMMARY_JSON" \
    --ndjson "$NDJSON_LOG" || true
DRIVER_RC=$FGE_LAST_EXIT

if [ -f "$SUMMARY_JSON" ]; then
  fge_artifact "$SUMMARY_REL" cross_repo_dedup_summary
fi
if [ -f "$NDJSON_LOG" ]; then
  fge_artifact "$NDJSON_REL" cross_repo_dedup_receipts
fi

fge_phase assert
fge_assert_exit PJ3V-004 0 "$DRIVER_RC" \
  'Cross-repo dedup E2E driver verified >=40% savings, 0 cross-tenant sharing, oracle indistinguishability, all refusals, GC deletion ordering, and git-2.54.0 fsck --strict parity in SHA-1 & SHA-256'
fge_assert_file PJ3V-005 "$SUMMARY_JSON" 'cross_repo_dedup_summary.json artifact emitted'
fge_assert_file PJ3V-006 "$NDJSON_LOG" 'cross_repo_dedup_receipts.ndjson artifact emitted'
fge_assert_cmd PJ3V-007 'summary passes strict fail-closed validator with zero binary drift and zero orphans' \
  env PYTHONDONTWRITEBYTECODE=1 python3 -IB -c '
import json, pathlib, sys
sys.path.insert(0, str(pathlib.Path(sys.argv[1]).resolve()))
import cross_repo_dedup_e2e as drv
drv.validate_summary(json.loads(pathlib.Path(sys.argv[2]).read_text(encoding="utf-8")))
' "$REPO_ROOT/scripts/e2e/helpers" "$SUMMARY_JSON"

fge_phase teardown
fge_note cross-repo-dedup-complete 'Completed Plan §12.5 opt-in cross-repository deduplication E2E suite across SHA-1 and SHA-256.'
