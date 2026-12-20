#!/usr/bin/env bash
# Alias entrypoint for frankengit-o9j7 delegating to the canonical Layer-1
# portable suite `scripts/e2e/suites/security/capability_chain_e2e.sh`.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
exec bash "${SCRIPT_DIR}/capability_chain_e2e.sh" "$@"
