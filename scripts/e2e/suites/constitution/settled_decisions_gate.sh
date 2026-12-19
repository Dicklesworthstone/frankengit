#!/usr/bin/env bash
# e2e: check the governing amendments, current lock and registry together.
set -euo pipefail
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../../../.." && pwd)
# shellcheck source=../../lib.sh
. "${FGE_LIB:-$ROOT/scripts/e2e/lib.sh}"
fge_init settled-decisions
fge_context helper_runtime python3
fge_kind static-check
fge_context bead frankengit-root-doctrine-x2mv.4.85
fge_context evidence_class document_and_dependency_consistency
fge_context non_claim 'Checks named amendments and lock edges. Compiled native linkage and live gateway behavior require their own campaigns.'
fge_phase setup
work=$(fge_tempdir decisions)
check="$ROOT/scripts/e2e/helpers/settled_decisions.py"
fge_phase action
fge_capture current python3 "$check" "$ROOT" || :
fge_assert_exit OD-001 0 "$FGE_LAST_EXIT" 'active OD-1 and OD-4 claims match the lock and registries'

# Each private tree differs from the admitted tree by exactly one stale claim.
stale() {
  local label=$1 file=$2 old=$3 replacement=$4 expected=$5 id=$6
  local fixture="$work/$label"
  mkdir -p "$fixture/docs" "$fixture/registries"
  cp "$ROOT"/{AGENTS.md,README.md,COMPREHENSIVE_PLAN_FOR_THE_DESIGN_OF_FRANKENGIT.md,Cargo.lock} "$fixture/"
  cp "$ROOT"/docs/{ADR-0011-WEB1-GATEWAY-FRAMEWORK,ADR-0013-WEB3-PRIMARY-WEB-UI,ASUPERSYNC_AND_FRANKENSQLITE_INTEGRATION_PROFILE,DEPENDENCY_AND_MEMORY_SAFETY_CONSTITUTION}.md "$fixture/docs/"
  cp "$ROOT"/registries/{dependency_policy,verification_lanes}.tsv "$fixture/registries/"
  python3 - "$fixture/$file" "$old" "$replacement" <<'PY'
from pathlib import Path
import sys
p, old, new = sys.argv[1:]
text = Path(p).read_text()
if old not in text:
    sys.exit(f"missing stale-case input {old}")
Path(p).write_text(text.replace(old, new, 1))
PY
  fge_capture "$label" python3 "$check" "$fixture" || :
  fge_assert_exit "$id" 1 "$FGE_LAST_EXIT" "refuse $label"
  fge_assert_contains "$id-CAUSE" "$FGE_LAST_STDERR" "$expected" "identify $label"
}
stale gateway docs/ADR-0011-WEB1-GATEWAY-FRAMEWORK.md 'is not linked' 'is linked' 'OD-1 inconsistent in docs/ADR-0011' OD-002
stale stack docs/ASUPERSYNC_AND_FRANKENSQLITE_INTEGRATION_PROFILE.md 'psm 0.1.32' 'psm 0.1.31' 'OD-4 inconsistent in docs/ASUPERSYNC' OD-003
stale registry registries/dependency_policy.tsv $'DEP-262\tpsm\t' $'DEP-262\tother\t' 'OD-4 inconsistent DEP-262' OD-004
stale lane registries/verification_lanes.tsv $'./scripts/verify.sh proof\t' $'./scripts/verify.sh other\t' 'missing or repeated active lane proof' OD-005
fge_phase teardown
