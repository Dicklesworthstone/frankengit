#!/usr/bin/env bash
# x2mv.4.9. A/A on disjoint refs over separate connections to a single node.
# WRITER_COUNT=64 starts 64 clients against the existing 16-session limit.
# WRITER_SYNC_COUNTS=1 counts fsync
# and fdatasync in a separately timed, strace-instrumented Linux run.
# WRITER_COMPARE=1 adds serial and single non-atomic multi-ref controls
# and checks persisted decisions, cache-disabled restart and physical placement.
# At 64 it also checks single pushes at both object and decision boundaries.
set -euo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd -P)
# shellcheck source=../../lib.sh
source "$root/lib.sh"
fge_init disjoint-writers
fge_context helper_runtime python3
fge_kind benchmark
fge_context bead frankengit-root-doctrine-x2mv.4.9
fge_phase setup
: "${FG_BIN:?prebuilt fg required}" "${FG_SOURCE:?binary source revision required}"
[[ -x $FG_BIN && $FG_SOURCE =~ ^[0-9a-f]{40}$ ]] || fge_die 'expected executable fg and full revision'
pin=git-2.54.0
fge_run pin "$root/oracle/oracle.sh" verify "$pin" || fge_die 'Git pin verification failed'
git_bin="${FGIT_ORACLE_ROOT:-$HOME/.cache/frankengit/git-oracle}/installs/$pin/bin/git"
fge_context binary_revision "$FG_SOURCE"
fge_context binary_sha256 "$(fge_digest_file "$FG_BIN")"
fge_context scope 'Disjoint refs, one server per trial. No multiwriter database or cross-session batching claim.'
fge_context writer_compare "${WRITER_COMPARE:-0}"
fge_context writer_count "${WRITER_COUNT:-8}"
fge_context writer_sync_counts "${WRITER_SYNC_COUNTS:-0}"
fge_context driver_sha256 "$(fge_digest_file "$root/suites/benchmark/disjoint_writers.py")"
fge_context git_sha256 "$(fge_digest_file "$git_bin")"
work=$(fge_tempdir writers)
fge_phase action
rc=0
python3 -IB "$root/suites/benchmark/disjoint_writers.py" "$FG_BIN" "$git_bin" "$work" \
  "${WRITER_COUNT:-8}" "${WRITER_SYNC_COUNTS:-0}" "${WRITER_COMPARE:-0}" || rc=$?
fge_phase assert
if [[ -s $work/trials.ndjson ]]; then
  fge_artifact work/writers/trials.ndjson writer-samples
fi
fge_assert_exit DISJOINT-001 0 "$rc" 'all pushes match stock Git after restart in both hash formats on both A/A trials'
fge_phase teardown
