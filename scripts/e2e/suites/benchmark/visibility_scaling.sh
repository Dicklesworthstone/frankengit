#!/usr/bin/env bash
# cr3p. Repeat with VISIBILITY_ADVANCE=8 to vary the delta at each fixed base.
# Full uses >10M tree edges. Smoke is a harness and correctness check only.
# VISIBILITY_PROFILE=checkpoint tests both sides of bounded checkpoint reuse
# across restart, cumulative advances and a rewind on generated repositories.
# Compare fresh and populated clients before and at checkpoint rollover.
# merged and merged-top delete a still-reachable branch before a real rewind.
# second-parent repeats the deletion on the side of a two-parent merge.
# VISIBILITY_COLD_BASE=absent leaves only the incremental pack at restart.
set -euo pipefail
root=$(cd "$(dirname "$0")/../../../.." && pwd -P)
# shellcheck source=../../lib.sh
source "$root/scripts/e2e/lib.sh"

fge_init visibility-scaling
fge_context helper_runtime python3
fge_kind benchmark
fge_context bead frankengit-cr3p
profile="${VISIBILITY_PROFILE:-full}"
advance="${VISIBILITY_ADVANCE:-1}"
layout="${VISIBILITY_LAYOUT-shared}"
[[ $advance == 1 || $advance == 8 ]] || fge_die 'expected VISIBILITY_ADVANCE=1 or 8'
case "$layout" in
  shared|grouped|alternating|distinct) ;;
  *) fge_die 'expected VISIBILITY_LAYOUT=shared, grouped, alternating or distinct' ;;
esac
fge_context profile "$profile"
fge_context advance "$advance"
fge_context layout "$layout"
fge_context cold_base "${VISIBILITY_COLD_BASE-ordinary}"
fge_context non_claim 'Loopback measurements. Internal durations are available only when emitted by the supplied server. Missing events do not establish zero cost.'
fge_phase setup
: "${FG_BIN:?prebuilt fg required}" "${FG_SOURCE:?supply source SHA}"
[[ $FG_SOURCE =~ ^[0-9a-f]{40}$ ]] || fge_die 'provide a full source revision for the supplied binary'
[[ -x "$FG_BIN" ]] || fge_die 'supply an executable fg binary'
pin=git-2.54.0
oracle="$root/scripts/e2e/oracle/oracle.sh"
fge_run pin "$oracle" verify "$pin" || fge_die 'stock client pin verification failed'
prefix="${FGIT_ORACLE_ROOT:-$HOME/.cache/frankengit/git-oracle}/installs/$pin"
fge_context binary_revision "$FG_SOURCE"
fge_context binary_sha256 "$(fge_digest_file "$FG_BIN")"
work=$(fge_tempdir visibility-scaling)
fge_phase action
rc=0
python3 -B "$root/scripts/e2e/suites/benchmark/visibility_scaling.py" \
  "$FG_BIN" "$FG_SOURCE" "$prefix" "$work" "$profile" "$advance" "$layout" || rc=$?
fge_phase assert
if [[ -s "$work/observations.ndjson" ]]; then
  fge_artifact work/visibility-scaling/observations.ndjson visibility-samples
fi
fge_assert_exit VIS-SCALE-001 0 "$rc" 'both hash formats, persistence off/on and A/A repeat match pinned stock clients and drain'
fge_phase teardown
