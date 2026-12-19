#!/usr/bin/env bash
# Alias entrypoint for frankengit-83jl5 (A12-T) delegating to the canonical
# Layer-1 portable suite `scripts/e2e/suites/benchmark/celf_surf_entropy_e2e.sh`.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
exec bash "${SCRIPT_DIR}/celf_surf_entropy_e2e.sh" "$@"
