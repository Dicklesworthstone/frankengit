#!/usr/bin/env bash
# Pre-deploy / post-deploy qualification oracle and read-only live health probe
# for FrankenGit dogfood services (`frankengit-znx5`).
#
# Layer-1 portable wrapper: delegates all JSON/HTTP/oracle checks to stdlib-only
# `scripts/e2e/helpers/dogfood_qualify.py` (zero jq/awk/perl, zero ambient git).
#
# Usage:
#   scripts/dogfood_qualify.sh <slot-dir>
#   scripts/dogfood_qualify.sh --fg /path/to/fg --web /path/to/web [--object-format sha1|sha256] [--receipt-out PATH]
#   scripts/dogfood_qualify.sh --check-live [--live-fixture-json PATH] [--receipt-out PATH]
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd -P)"
exec python3 -IB "$REPO_ROOT/scripts/e2e/helpers/dogfood_qualify.py" --repo-root "$REPO_ROOT" "$@"
