#!/usr/bin/env bash
# Replay with FG_BIN=/absolute/path/to/fg bash scripts/e2e/suites/node/leapfrog_provenance_e2e.sh
set -euo pipefail
E2E_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
# shellcheck source=scripts/e2e/lib.sh
. "${FGE_LIB:-$E2E_ROOT/lib.sh}"

fge_init node-leapfrog-provenance
fge_kind e2e-binary
fge_context bead frankengit-ma1jb
fge_context helper_runtime python3
fge_context non_claim 'Compares ordered answers excluding join_engine and seeks. Checks edge IDs for issue triangles, small diamonds and both fan-out sizes. Raw hashes, p95 wall times and process exit are observations. No internal obligation drain or release qualification claimed.'

fge_phase setup
fge_assert_cmd A10-001 'FG_BIN points to a prebuilt executable' test -x "${FG_BIN:-}"
fge_assert_cmd A10-002 'Python 3 is available' command -v python3
check_graph_crate_roots() {
    local source
    for source in "$@"; do
        grep -Fqx '#![forbid(unsafe_code)]' "$source" || return 1
    done
}
fge_assert_cmd A10-003 'graph, node and CLI crate roots forbid unsafe code' check_graph_crate_roots \
    "$E2E_ROOT"/../../crates/fgit-{graph,node,cli}/src/lib.rs "$E2E_ROOT/../../crates/fgit-cli/src/main.rs"
fge_context fg_digest "$(fge_digest_file "$FG_BIN")"

fge_phase action
work="$(fge_tempdir leapfrog)"
fge_run_timeout 600 graph-joins python3 -IB "$E2E_ROOT/helpers/leapfrog_provenance_e2e.py" \
    --fg "$FG_BIN" --work "$work" --summary "$FGE_ARTIFACT_DIR/joins.json" \
    --archive "$FGE_ARTIFACT_DIR/replies.ndjson.gz" || true
status=$FGE_LAST_EXIT
fge_phase assert
fge_assert_exit A10-004 0 "$status" \
    'Both formats agree on triangles, deletion, private diamonds, revocation, fan-out work, strict join limits and post-signal replay'
if [ -f "$FGE_ARTIFACT_DIR/replies.ndjson.gz" ]; then
    fge_artifact replies.ndjson.gz first_stdout_per_case_and_engine
fi
if [ -f "$FGE_ARTIFACT_DIR/joins.json" ]; then
    fge_artifact joins.json join_samples
fi
