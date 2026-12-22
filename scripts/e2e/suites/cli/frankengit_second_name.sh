#!/usr/bin/env bash
# Live E2E suite for frankengit-fg-shell-builtin-second-name-wu1kh:
#   AC 1: Interactive bash, zsh, dash (and fish when installed) on a real PTY
#         run `frankengit --help` and print FrankenGit help; bare `fg --help`
#         hits shell job control instead.
#   AC 2: Installed `fg` and `frankengit` symlink point to one inode, and an
#         upgrade replacing `fg` updates both names together.
#   AC 3: `frankengit issue` prints `usage: frankengit issue`; `./fg issue`
#         prints `usage: fg issue`; custom symlink `./my-forge issue` prints
#         `usage: my-forge issue`; `frankengit setup --help` prints `frankengit setup`.
#   AC 4: `fgit-registry-check docs` passes on the repo, fails on a planted
#         bare `fg ` line naming file:line, and passes on the `env fg` twin.
#   AC 5: `scripts/convert_doc_fg_commands.py` rewrites shell block command
#         lines only, leaving prose, output samples, and historical logs intact.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/../../oracle/suite.sh"

E2E_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
REPO_ROOT="$(cd "$E2E_ROOT/../.." && pwd -P)"
# shellcheck source=../../lib.sh
. "${FGE_LIB:-$E2E_ROOT/lib.sh}"

fge_init cli-frankengit-second-name
fge_kind e2e-binary
fge_context bead frankengit-fg-shell-builtin-second-name-wu1kh
fge_context helper_runtime python3
fge_context non_claim 'Verifies interactive PTY shells installed on this host (bash, zsh, dash, and fish when present), symlink install/upgrade atomicity, argv[0] usage rendering, and fgit-registry-check docs bare-fg enforcement.'

fge_phase setup
FG_BIN="${FG_BIN:-}"
if [ -z "$FG_BIN" ] && [ -n "${CARGO_TARGET_DIR:-}" ] && [ -x "${CARGO_TARGET_DIR}/debug/fg" ]; then
  FG_BIN="${CARGO_TARGET_DIR}/debug/fg"
fi
CHECKER_BIN="${FGIT_REGISTRY_CHECK_BIN:-}"
if [ -z "$CHECKER_BIN" ] && [ -n "${CARGO_TARGET_DIR:-}" ] && [ -x "${CARGO_TARGET_DIR}/debug/fgit-registry-check" ]; then
  CHECKER_BIN="${CARGO_TARGET_DIR}/debug/fgit-registry-check"
fi

fge_assert_cmd SECOND-001 'FG_BIN names a prebuilt executable fg binary' test -n "$FG_BIN" -a -x "$FG_BIN"
fge_assert_cmd SECOND-002 'python3 is available' command -v python3
fge_context fg_digest "$(fge_digest_file "$FG_BIN")"

WORK="$(fge_tempdir cli-frankengit-second-name)"
SUMMARY_REL="frankengit_second_name_summary.json"
NDJSON_REL="frankengit_second_name_receipts.ndjson"
SUMMARY_JSON="${FGE_ARTIFACT_DIR}/${SUMMARY_REL}"
NDJSON_LOG="${FGE_ARTIFACT_DIR}/${NDJSON_REL}"

checker_args=()
if [ -n "$CHECKER_BIN" ] && [ -x "$CHECKER_BIN" ]; then
  checker_args+=(--checker "$CHECKER_BIN")
fi

fge_phase action
fge_run_timeout 180 frankengit-second-name-driver \
  env PYTHONDONTWRITEBYTECODE=1 python3 -IB "$REPO_ROOT/scripts/e2e/helpers/frankengit_second_name.py" \
    --fg "$FG_BIN" \
    --repo-root "$REPO_ROOT" \
    --work "$WORK/run" \
    --summary "$SUMMARY_JSON" \
    --ndjson "$NDJSON_LOG" \
    "${checker_args[@]}" || true
DRIVER_RC=$FGE_LAST_EXIT

if [ -f "$SUMMARY_JSON" ]; then
  fge_artifact "$SUMMARY_REL" frankengit_second_name_summary
fi
if [ -f "$NDJSON_LOG" ]; then
  fge_artifact "$NDJSON_REL" frankengit_second_name_receipts
fi

fge_phase assert
fge_assert_exit SECOND-003 0 "$DRIVER_RC" \
  'interactive shells, symlink install/upgrade, argv[0] usage, doc guard, and converter tests passed'
fge_assert_file SECOND-004 "$SUMMARY_JSON" 'frankengit_second_name_summary.json artifact emitted'
fge_assert_file SECOND-005 "$NDJSON_LOG" 'frankengit_second_name_receipts.ndjson artifact emitted'

fge_phase teardown
fge_note frankengit-second-name-complete 'Completed frankengit second-name E2E verification.'
