#!/usr/bin/env bash
# Companion E2E & Partition-Conservation suite for A14 (frankengit-saguw):
# Merkle-Interval O(d log(N/d)) Anti-Entropy & Escrow Bounded-Counter Quotas
# under 3-cell WAN partition, real OS SIGKILL/SIGTERM recovery, fallback toggle,
# planted oversubscription mutant control, and Galaxy-Brain transparency cards
# across BOTH SHA-1 and SHA-256.
set -euo pipefail

E2E_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
REPO_ROOT="$(cd "$E2E_ROOT/../.." && pwd -P)"

# shellcheck source=../../lib.sh
. "${FGE_LIB:-$E2E_ROOT/lib.sh}"

fge_init suites-authority-merkle_escrow_partition_e2e
fge_kind e2e-binary
fge_context bead frankengit-saguw
fge_context helper_runtime python3
fge_context evidence_class e2e_binary_merkle_escrow_partition
fge_context non_claim 'Verifies A14 Merkle-Interval O(d log(N/d)) <1% bandwidth on 100k keys (d=10) with anti-rollback, 3-cell partitioned Escrow conservation (sum <= 100) across real OS SIGKILL/SIGTERM durable FsqliteAuthorityStore recovery, direct fallback parity, planted oversubscription mutant rejection, Galaxy-Brain escrow_ledger cards, and strict L0/ADR-0003 hygiene across SHA-1 & SHA-256; does not claim WAN RTT SLOs.'

fge_phase setup
TEST_BIN="${FGIT_SAGUW_TEST_BIN:-}"
if [ -z "$TEST_BIN" ] && [ -n "${CARGO_TARGET_DIR:-}" ]; then
  TEST_BIN="$(find "${CARGO_TARGET_DIR}/debug" -maxdepth 6 -type f -perm -u+x -name 'merkle_escrow_partition_e2e-*' ! -name '*.d' 2>/dev/null | head -n 1 || true)"
fi

fge_assert_cmd SAGUW-001 'FGIT_SAGUW_TEST_BIN names an executable prebuilt merkle_escrow_partition_e2e binary' \
  test -n "$TEST_BIN" -a -x "$TEST_BIN"
fge_assert_cmd SAGUW-002 'python3 stdlib runtime is available' \
  command -v python3
fge_assert_cmd SAGUW-003 'merkle_escrow_partition_e2e fail-closed validator unit tests pass' \
  env PYTHONDONTWRITEBYTECODE=1 python3 -IB "$REPO_ROOT/scripts/e2e/helpers/test_merkle_escrow_partition_e2e.py"

fge_context test_bin_digest "$(fge_digest_file "$TEST_BIN")"

WORK="$(fge_tempdir authority-merkle-escrow-partition)"
SUMMARY_REL="merkle_escrow_summary.json"
NDJSON_REL="merkle_escrow_receipts.ndjson"
SUMMARY_JSON="${FGE_ARTIFACT_DIR}/${SUMMARY_REL}"
NDJSON_LOG="${FGE_ARTIFACT_DIR}/${NDJSON_REL}"

fge_phase action
fge_run_timeout 360 merkle-escrow-partition-driver \
  env PYTHONDONTWRITEBYTECODE=1 python3 -IB "$REPO_ROOT/scripts/e2e/helpers/merkle_escrow_partition_e2e.py" \
    --repo-root "$REPO_ROOT" \
    --test-bin "$TEST_BIN" \
    --work "$WORK/run" \
    --summary "$SUMMARY_JSON" \
    --ndjson "$NDJSON_LOG" || true
DRIVER_RC=$FGE_LAST_EXIT

if [ -f "$SUMMARY_JSON" ]; then
  fge_artifact "$SUMMARY_REL" merkle_escrow_summary
fi
if [ -f "$NDJSON_LOG" ]; then
  fge_artifact "$NDJSON_REL" merkle_escrow_receipts
fi

fge_phase assert
fge_assert_exit SAGUW-004 0 "$DRIVER_RC" \
  'Merkle-Interval 100k <1% bandwidth, anti-rollback, 3-cell SIGKILL/SIGTERM partition conservation, fallback parity, planted mutant catch, and L0/ADR-0003 checks passed in SHA-1 & SHA-256'
fge_assert_file SAGUW-005 "$SUMMARY_JSON" 'merkle_escrow_summary.json artifact emitted'
fge_assert_file SAGUW-006 "$NDJSON_LOG" 'merkle_escrow_receipts.ndjson artifact emitted'
fge_assert_cmd SAGUW-007 'summary passes strict fail-closed validator with zero binary drift, zero orphans, and zero leaked obligations' \
  env PYTHONDONTWRITEBYTECODE=1 python3 -IB -c '
import json, pathlib, sys
sys.path.insert(0, str(pathlib.Path(sys.argv[1]).resolve()))
import merkle_escrow_partition_e2e as drv
drv.validate_summary(json.loads(pathlib.Path(sys.argv[2]).read_text(encoding="utf-8")))
' "$REPO_ROOT/scripts/e2e/helpers" "$SUMMARY_JSON"

fge_phase teardown
fge_note merkle-escrow-partition-complete 'Completed A14 Merkle-Interval & Escrow Partition-Conservation E2E suite across SHA-1 and SHA-256.'
