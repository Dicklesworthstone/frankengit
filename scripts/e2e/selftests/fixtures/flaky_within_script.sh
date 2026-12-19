#!/usr/bin/env bash
# The command succeeds on the retry. The script exits cleanly but records
# its first failure in the terminal for the runner to classify.
set -euo pipefail
# shellcheck source=../../lib.sh
. "${FGE_LIB:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)/lib.sh}"
fge_init selftest-flaky-within-script
fge_phase action
marker="$FGE_RUN_DIR/attempted"
fge_retry 2 transient bash -c '[[ -e $1 ]] || { touch "$1"; exit 1; }' _ "$marker"
fge_phase assert
fge_assert_file FG-000A-RETRY-MARKER "$marker" 'command reached its second attempt'
