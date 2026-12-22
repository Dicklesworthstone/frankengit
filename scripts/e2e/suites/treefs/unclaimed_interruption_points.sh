#!/usr/bin/env bash
# e2e: TreeFS interruption points that the single-node release does not claim.
#
# docs/GIT_TREE_FS.md §14 names eleven points. The required suites crash_matrix.sh
# and export_crash.sh drive the ones that real code can reach. The cells below need
# capability that does not exist, so this optional suite always ends non-pass.
# It is the record of the gap: the full release gate still needs every cell, and
# docs/SINGLE_NODE_RELEASE_PROFILE.md states each one in plain words
# (owner ruling 2026-12-21 on frankengit-release-gate-unsupported-cells-olg41).
#
# DELETION CONDITION: when a capability lands, its cell becomes a real drill in the
# required suite and its lines here go. When the last cell goes, so does this file.
set -euo pipefail

E2E_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
. "${FGE_LIB:-$E2E_ROOT/lib.sh}"

fge_init treefs-unclaimed-interruption-points
fge_kind static-check
fge_context bead frankengit-release-gate-unsupported-cells-olg41
fge_context spec 'docs/GIT_TREE_FS.md#14'

fge_phase assert
fge_unsupported FG-076-MATRIX-007 \
  'GIT_TREE_FS §14 "during FUSE read/writeback": no FUSE host adapter exists in fgit-treefs; frankengit-audit-treefs-fuse-mwck owns that surface and it is not yet built'
fge_unsupported FG-026D-SPEC-VISIBLE \
  'GIT_TREE_FS §14 "after visible, before durable journal": TreeFS has no durable session journal — ExportJournal is an in-memory value with no encoder, and assert_durable()/assert_visible() always refuse'
fge_unsupported FG-026D-SPEC-FUSE \
  'GIT_TREE_FS §14 "during FUSE read/writeback": no FUSE host adapter exists in fgit-treefs'
fge_unsupported FG-026D-SPEC-LAZYFETCH \
  'GIT_TREE_FS §14 "while lazy fetch is in flight": no lazy object fetch exists; ObjectSource reads are synchronous and local'
