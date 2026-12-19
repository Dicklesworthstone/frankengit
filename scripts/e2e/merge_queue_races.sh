#!/usr/bin/env bash
# FG-083b direct entrypoint. run_all.sh discovers the same suite under workflow/.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
exec "$here/suites/workflow/merge_queue_races.sh" "$@"
