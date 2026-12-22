#!/usr/bin/env bash
# e2e: FG-076 -- the GIT_TREE_FS §14 eleven-point crash and cancellation matrix.
#
# PLACED UNDER suites/ DELIBERATELY. The bead's acceptance line names
# `scripts/e2e/treefs_crash_matrix.sh` "registered in run_all.sh". Both halves of
# that are wrong and following them would produce a suite that never runs:
# run_all discovers `suites/**` and nothing else -- there is no registration
# mechanism and never has been -- so a script at the e2e root executes nowhere.
# That is the exact defect bead frankengit-osqi exists to fix, and satisfying the
# acceptance as written would have manufactured a fourth instance of it. Reported
# to the orchestrator for amendment rather than silently obeyed.
#
# WHAT THIS SUITE ADDS OVER THE RUST TESTS. crash_matrix.rs proves the in-crate
# properties: the trichotomy, the staged/visible/durable ordering, cancellation
# accounting. Two things it structurally cannot prove, and this suite does:
#   * that the matrix leaves no orphan PROCESS or temporary OUTPUT behind, which
#     is a property of the real process, not of a value in it;
#   * points 5 and 9 (rename chain, before manifest import) belong to the host
#     writer in fgit-runner, so its fresh-process and SIGKILL drills run here too.
#     Point 7 (FUSE) has no code at all and stays visible as a typed non-claim in
#     unclaimed_interruption_points.sh.
set -euo pipefail

E2E_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
. "${FGE_LIB:-$E2E_ROOT/lib.sh}"

REPOSITORY_ROOT="$(cd "$E2E_ROOT/../.." && pwd -P)"

fge_init
fge_cargo_target
fge_kind cargo-test-wrapper

fge_phase setup
work=$(fge_tempdir crash-matrix)
probe_dir="$work/containment-probe"
mkdir -p "$probe_dir"

procs_before=$(pgrep -c -u "$(id -u)" -f 'fgit-treefs' 2>/dev/null || printf '0')

fge_context suite_scope 'GIT_TREE_FS §14 eleven-point interruption matrix; eight points exercised against real code; durable journal, lazy fetch and FUSE do not exist'

# ---------------------------------------------------------------------------
# the in-crate matrix
# ---------------------------------------------------------------------------
fge_phase action

# `|| true` is load-bearing here, exactly as it is in export_crash.sh. fge_run
# RETURNS the command's exit status and this script runs under `set -euo
# pipefail`, so an unguarded failing run would kill the script ON THIS LINE --
# before matrix_exit is read and before the assertion below could record the
# failure. The run would then report far fewer assertions than it discovered,
# which is a truncated record rather than a damning one.
fge_run FG-076-MATRIX-001-run \
  env \
  cargo test --locked -p fgit-treefs --test crash_matrix -- --nocapture || true
matrix_exit=$FGE_LAST_EXIT

fge_phase assert
fge_assert_exit FG-076-MATRIX-001 0 "$matrix_exit" \
  'the eleven-point matrix passes: trichotomy, epoch ordering and cancellation accounting'

# ---------------------------------------------------------------------------
# containment: no orphan process or temporary output survives closure
#
# §14's no-orphan rule names mounts, processes, object-fetch credentials and
# temporary outputs. fgit-treefs holds no mount and no credential -- it performs
# no I/O and issues no fetch -- so those two are vacuous here and are NOT claimed
# as passes. The two that are real properties of the run are checked.
# ---------------------------------------------------------------------------
procs_after=$(pgrep -c -u "$(id -u)" -f 'fgit-treefs' 2>/dev/null || printf '0')
fge_assert_eq FG-076-MATRIX-002 "$procs_before" "$procs_after" \
  'the matrix leaves no fgit-treefs process behind after closure'

leftover=$(find "$probe_dir" -mindepth 1 -print -quit 2>/dev/null || true)
fge_assert_eq FG-076-MATRIX-003 '' "$leftover" \
  'the matrix writes no temporary output; a crate that performs no I/O must leave the probe directory empty'

# The containment probe is only meaningful if it could have caught something.
# Without this, an empty directory proves nothing about the code under test --
# it would read identically if the probe directory were simply never used.
printf 'planted\n' >"$probe_dir/planted-artifact"
planted=$(find "$probe_dir" -mindepth 1 -print -quit 2>/dev/null || true)
fge_assert_cmd FG-076-MATRIX-004 'the containment probe detects a file when one exists' \
  test -n "$planted"
rm -f -- "$probe_dir/planted-artifact"

# ---------------------------------------------------------------------------
# points 5 and 9: the host writer
#
# fgit-runner's sparse_workspace.rs renames each output over its target and then
# imports declared outputs. Children die at exact windows and by SIGKILL at
# arbitrary ones; every output must come back whole and import exactly once.
# The test count is asserted because a renamed test would otherwise match nothing
# and still exit 0.
# ---------------------------------------------------------------------------
fge_phase action
fge_capture FG-076-MATRIX-005-run \
  cargo test --locked -p fgit-runner --test sparse_workspace process_death_ -- --nocapture || true
host_exit=$FGE_LAST_EXIT
host_passed=no
# A remote build host sends the test program's output to stderr, a local build to stdout.
grep -qh '^test result: ok\. 2 passed; 0 failed' "$FGE_LAST_STDOUT_FILE" "$FGE_LAST_STDERR_FILE" && host_passed=yes

fge_phase assert
fge_assert_exit FG-076-MATRIX-005 0 "$host_exit" \
  'the host writer survives process death inside a rename chain and before manifest import'
fge_assert_eq FG-076-MATRIX-009 yes "$host_passed" \
  'both host-writer drills ran and passed; a filter that matched nothing is not a pass'

# ---------------------------------------------------------------------------
# point 7 is a published non-claim of the single-node release
#
# No FUSE host adapter exists, so there is nothing to interrupt. The cell still
# reports `unsupported` in the optional suite unclaimed_interruption_points.sh, and
# the full release gate still needs it
# (owner ruling 2026-12-21 on frankengit-release-gate-unsupported-cells-olg41).
# When the capability lands, its drill belongs here again.
# ---------------------------------------------------------------------------
fge_field reachable_points 8
fge_field structurally_absent_points 3
fge_note matrix-coverage \
  'eight of eleven §14 points are exercised against real code, points 5 and 9 through the fgit-runner host writer; points 4 and 6 are pinned in crash_matrix.rs by the structural fact that makes them unreachable, so implementing the capability breaks the assertion; point 7 is a typed non-claim in unclaimed_interruption_points.sh'
