#!/usr/bin/env bash
# e2e: the README quickstart, extracted from README.md and run as printed.
#
# CONSUMER: readers who paste the commands, and the release owner (bead
# frankengit-readme-quickstart-suite-0javs). Documentation commands rot without
# notice; this runs the text a reader sees, not a copy of it.
#
# Each session has an empty HOME and environment and a PATH that holds stock
# Git and the few utilities the README may use. The helper compares results: a
# second stock clone has the pushed commit, the repeated write returns the
# first decision, and the past read differs from the present one.
#
# NOT COVERED: the clone-and-build block above the markers, and SHA-256, which
# the README does not offer.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/../../oracle/suite.sh"
E2E_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=../../lib.sh
. "${FGE_LIB:-$E2E_ROOT/lib.sh}"
fge_init readme-quickstart
fge_context helper_runtime python3
fge_kind e2e-binary
fge_phase setup
FG_BIN="${FG_BIN:-}"
fge_assert_cmd README-QS-001 'an already-built fg binary is executable' test -x "$FG_BIN"
[[ -x "$FG_BIN" ]] || fge_die 'the README quickstart requires FG_BIN; no build is run'
fge_context fg_digest "$(fge_digest_file "$FG_BIN")"
fge_context object_format sha1
README="$(cd "$E2E_ROOT/../.." && pwd)/README.md"
HELPER="$E2E_ROOT/helpers/readme_quickstart.py"
WORK="$(fge_tempdir readme-quickstart)"
REVISION="$(fge__git_revision "$FGE_REPO_ROOT")"

fge_phase action
for shell in bash dash; do
  fge_capture "quickstart-$shell" python3 "$HELPER" run --readme "$README" --fg "$FG_BIN" \
      --git "$GIT_ORACLE_BIN" --shell "$shell" --commit "$REVISION" \
      --work "$WORK/$shell" --transcript "$WORK/$shell.json" || true
  fge_assert_eq "README-QS-RUN-$shell" 0 "$FGE_LAST_EXIT" "the printed commands work in $shell and give the described results"
  fge_note "README-QS-TIME-$shell" "$(tail -n 1 <<<"$FGE_LAST_STDOUT")"
done
fge_assert_file README-QS-002 "$WORK/bash.json" 'a transcript exists for a demonstration on the website'

fge_phase assert
fge_capture quickstart-selftest python3 "$HELPER" selftest --readme "$README" --fg "$FG_BIN" \
    --git "$GIT_ORACLE_BIN" --work "$WORK/selftest" --transcript "$WORK/bash.json" --timeout 20 || true
fge_assert_eq README-QS-003 0 "$FGE_LAST_EXIT" 'every one-character break is refused at the changed command'
fge_assert_eq README-QS-004 14 "$(grep -c '"refused_as_required": true' <<<"$FGE_LAST_STDOUT")" 'all fourteen broken twins ran'
