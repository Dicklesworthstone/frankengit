#!/usr/bin/env bash
# e2e: the one authority-store support-matrix cell the single-node release does not claim.
#
# sqlite_crash_equivalence.sh stays required and pins what a caller sees when it
# cancels (FG-005B-E2E-025). Seeing the ENGINE cancel a statement it is stepping is
# not reachable through the published store surface, so this optional suite always
# ends non-pass. The full release gate still needs the cell
# (owner ruling 2026-12-21 on frankengit-release-gate-unsupported-cells-olg41).
#
# DELETION CONDITION: when the capability exists, the cell becomes a real assertion
# in sqlite_crash_equivalence.sh and this file goes.
set -euo pipefail

E2E_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
. "${FGE_LIB:-$E2E_ROOT/lib.sh}"

fge_init authority-engine-cancellation-unclaimed
fge_kind static-check
fge_context bead frankengit-release-gate-unsupported-cells-olg41

fge_phase assert
fge_unsupported FG-005B-E2E-021 \
  'cancellation of a statement the VDBE is ACTIVELY STEPPING, i.e. observing the ENGINE-SIDE cancellation rather than the caller-side one. Not reachable through this store published surface, and the reason is structural rather than a matter of effort. CORRECTED: this cell previously said the store statements are too short to reach a VDBE opcode checkpoint, and stamped that MEASURED. It is false. The guard is opcode_count & (4096-1) == 0 with opcode_count initialised to 0 and incremented AFTER the test, so the checkpoint fires on opcode 0 of EVERY statement however short. Length was never the barrier. The real barrier is preemption: the caller await observes cancellation first and returns, so the VDBE Abort never becomes the caller-visible answer. Measured by FG-005B-E2E-025, which pins an after-dispatch cancel surfacing as Interrupt (caller-side) and not Abort (engine-side). This was the third correction to this cell and the worst of them, because a false mechanism carrying a MEASURED label is exactly what the labelling was introduced to prevent'
