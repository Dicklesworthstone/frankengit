#!/usr/bin/env bash
# Two fetches that exited 0 with a wrong result, compared with stock Git's own
# server: --deepen without a shallow boundary (kv3ag) and tag following over
# protocol 0 and 1 when tag names extend each other (nmozk).

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
REPOSITORY_ROOT="$(cd "${SCRIPT_DIR}/../../../.." && pwd -P)"
# shellcheck source=../../lib.sh
. "${REPOSITORY_ROOT}/scripts/e2e/lib.sh"

# Per object format: 15 deepening rows for each of 3 protocols over HTTP and
# again over git:// (90), 6 rows for each protocol and each of 2 tag families
# (36), 6 rows with 2,000 more tags, and 6 rows by the pinned client. A dropped
# case must not go unnoticed.
readonly EXPECTED_COMPARISONS=276
readonly ORACLE="${REPOSITORY_ROOT}/scripts/e2e/oracle/oracle.sh"
readonly ORACLE_PIN=git-2.54.0

fge_init wire-fetch-edge-differential
fge_kind e2e-binary
fge_context helper_runtime python3
fge_context bead frankengit-deepen-hides-history-kv3ag
fge_context related_bead frankengit-peeled-tag-order-nmozk
fge_context evidence_class differential
fge_context non_claim 'one client at a time on loopback HTTP and git://; SSH shares the git:// session code and is not driven here'

FG_BIN=${FG_BIN:-}
fge_phase setup
[[ -f "${FG_BIN}" && -x "${FG_BIN}" ]] || fge_die 'FG_BIN must name a prebuilt executable'
fge_assert_cmd FETCH-EDGE-001 'the supplied fg binary is executable' test -x "${FG_BIN}"
fge_context fg_digest "$(fge_digest_file "${FG_BIN}")"
fge_context oracle_pin "${ORACLE_PIN}"
fge_run oracle-verify "${ORACLE}" verify "${ORACLE_PIN}" || true
fge_assert_eq FETCH-EDGE-005 0 "${FGE_LAST_EXIT}" 'the pinned Git is installed and matches its receipt'
[[ "${FGE_LAST_EXIT}" -eq 0 ]] || fge_die 'the pinned Git is unavailable; set FGIT_ORACLE_ROOT'
WORK="$(fge_tempdir fetch-edge)"
RECORDS="$(fge_artifact_path fetch_edge_cases.ndjson)"

fge_phase action
matrix_exit=0
fge_capture fetch-edge-matrix python3 -IB "${REPOSITORY_ROOT}/scripts/e2e/helpers/fetch_edge_differential.py" \
  --fg "${FG_BIN}" --work "${WORK}/cases" --ndjson "${RECORDS}" \
  --oracle "${ORACLE}" --pin "${ORACLE_PIN}" \
  --source-sha "${FGE_REVISION:-unknown}" || matrix_exit=$?

fge_phase assert
fge_assert_exit FETCH-EDGE-002 0 "${matrix_exit}" \
  'fg and the reference agree on exit code, refs, history, shallow list and objects in every case'
fge_assert_eq FETCH-EDGE-003 "${EXPECTED_COMPARISONS}" "$(wc -l < "${RECORDS}")" \
  'every planned comparison was made'
fge_assert_cmd FETCH-EDGE-004 'the log holds no repository id' \
  bash -c '! grep -q "$1" "$2"' _ 22222222222222222222222222222222 "${RECORDS}"
fge_artifact "${RECORDS}" fetch-edge-comparisons

fge_phase teardown
