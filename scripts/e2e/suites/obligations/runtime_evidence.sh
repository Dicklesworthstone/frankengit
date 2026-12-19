#!/usr/bin/env bash
# e2e: distinguish owned LabRuntime AppSpec tests from live executor outcomes.
set -euo pipefail
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../../../.." && pwd)
# shellcheck source=../../lib.sh
. "${FGE_LIB:-$ROOT/scripts/e2e/lib.sh}"
fge_init runtime-evidence
fge_cargo_target
fge_kind cargo-test-wrapper
fge_context bead frankengit-fg011b-runtime-evidence-ng0l
fge_context evidence_class runtime_lifecycle_mechanism
fge_context app_spec 'Owned LabRuntime::state with a production NodeRuntime Cx factory'
fge_context live_outcome 'RuntimeProfile::production task cancellation in live_outcomes'
fge_context non_claim 'The production executor outcome does not establish AppSpec startup on the production executor or OS process containment.'

fge_phase setup
work=$(fge_tempdir runtime-evidence)
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$work/target}"
cd "$ROOT"
fge_phase action
fge_obligation_open runtime-tests RunnerSlot
fge_capture runtime-tests cargo test -p fgit-runtime --all-targets --locked -- --test-threads=1 --color=never || :
fge_obligation_close runtime-tests
rc=$FGE_LAST_EXIT
stdout=$FGE_LAST_STDOUT_FILE
stderr=$FGE_LAST_STDERR_FILE
fge_artifact "$stdout" runtime-test-output
fge_artifact "$stderr" runtime-build-output

# A clean Cargo exit (or an ignored or filtered test) cannot stand in for
# either half of the cancellation experiment. Require each terminal once.
fge_phase assert
fge_assert_exit RUNTIME-CX-001 0 "$rc" 'fgit-runtime all targets complete'
require_case() {
  local id=$1 name=$2 detail=$3 count capture result
  count=0
  for capture in "$stdout" "$stderr"; do
    while IFS= read -r result || [[ -n $result ]]; do
      if [[ $result == "test $name ... ok" ]]; then count=$((count + 1)); fi
    done < "$capture"
  done
  fge_assert_eq "$id" 1 "$count" "$detail"
}
require_case RUNTIME-CX-002 live_ledger_service_drains_before_its_long_work_completes \
  'owned LabRuntime AppSpec drains mid-flight and reaches quiescence'
require_case RUNTIME-CX-003 supervisor_cx_is_a_planted_negative_for_child_cancellation \
  'a child observes cancellation through its own Cx while the supervisor Cx cannot'
require_case RUNTIME-CX-004 a_cancelled_task_yields_a_runtime_produced_cancelled_outcome \
  'a live production task produces its own cancelled outcome'
require_case RUNTIME-CX-005 a_runtime_cancellation_after_an_observed_effect_carries_commit_ambiguity \
  'the deterministic runtime retains commit ambiguity after an observed effect'
fge_phase teardown
