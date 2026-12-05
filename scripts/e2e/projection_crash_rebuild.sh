#!/usr/bin/env bash
# FrankenGit projection crash/rebuild/cancellation e2e suite driver (FG-093c)
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
exec "$SCRIPT_DIR/suites/projection/projection_crash_rebuild.sh" "$@"
