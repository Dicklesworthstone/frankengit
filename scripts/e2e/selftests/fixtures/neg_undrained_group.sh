#!/usr/bin/env bash
# A child outside the library's spawn table inherits both output streams.
# The runner must detect it even after a clean terminal and zero exit.
set -euo pipefail
# shellcheck source=../../lib.sh
. "${FGE_LIB:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)/lib.sh}"
fge_init selftest-neg-undrained-group
fge_phase action
(
  trap '' TERM
  sleep 5
  printf 'child completed after its parent exited\n' >>"$FGE_RUN_DIR/undrained"
) &
child=$!
fge_phase assert
fge_assert_cmd FG-000A-GROUP-LIVE 'background writer started' kill -0 "$child"
