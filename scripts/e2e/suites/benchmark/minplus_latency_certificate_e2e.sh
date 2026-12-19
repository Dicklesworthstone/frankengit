#!/usr/bin/env bash
# Alias entrypoint for frankengit-hnola (A9-T) delegating to the canonical
# Layer-1 portable suite `scripts/e2e/suites/benchmark/network_calculus_e2e.sh`.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
exec bash "${SCRIPT_DIR}/network_calculus_e2e.sh" "$@"
