#!/usr/bin/env bash
# FrankenGit offline capsule snapshot & bisection e2e suite driver (FG-038c)
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
exec "$SCRIPT_DIR/suites/bisection/forge_snapshot_offline.sh" "$@"
