#!/usr/bin/env bash
# FG-051b: Doctor causal-fixture and live evidence campaign.
#
# Drives real prebuilt `fg` (zero Cargo invocations) across:
# 1. Headless CLI verb contract and typed refusal checks (with secret-safe argv digests);
# 2. SHA-1 & SHA-256 repository `fg doctor` clean controls + independent on-disk
#    object/authority/incarnation/format mutations + projection-only wipe distinction;
# 3. `fg doctor --joint-budget` read-only non-auto-repair proof + explicit opt-in
#    `--repair-joint-budget` quarantine-and-rebuild recovery;
# 4. All 7 operational `fg doctor --installation --json` checks (clean baseline twin,
#    independent causal fault + safe recovery for each check, display-only entitlement
#    isolation, and strict secret token non-disclosure);
# 5. Live concurrent `fg serve-http` HTTP publication + `fg doctor` inspection before,
#    during, and after push and clean stop-file restart (zero orphan processes).
set -euo pipefail

E2E_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
REPO_ROOT="$(cd "${E2E_ROOT}/../.." && pwd -P)"
# shellcheck source=../../lib.sh
. "${FGE_LIB:-$E2E_ROOT/lib.sh}"

fge_init recovery-doctor-evidence
fge_context helper_runtime python3
fge_kind e2e-binary
fge_context bead frankengit-fg051b-doctor-evidence-hpw5
fge_context evidence_class doctor_causal_matrix
fge_context rust_conformance crates/fgit-cli/tests/doctor_causal_matrix.rs
fge_context non_claim "Single-host live causal-fixture campaign exercising real prebuilt fg (CLI contract, SHA-1/SHA-256 repo doctor, joint-budget non-auto-repair & explicit opt-in recovery, all 7 operational fg doctor --installation checks with clean twins and secret non-disclosure, and live concurrent serve-http push + restart). Rust library-level causal tests live in crates/fgit-cli/tests/doctor_causal_matrix.rs rather than spawning nested cargo builds inside this e2e-binary suite."

FG_BIN=${FG_BIN:-}
fge_phase setup
fge_assert_cmd FG-051B-PREBUILT 'FG_BIN names an executable prebuilt fg binary' \
  test -n "${FG_BIN}" -a -x "${FG_BIN}"
[[ -f "$FG_BIN" && -x "$FG_BIN" ]] || fge_die 'FG_BIN must name a prebuilt executable'

fge_assert_file FG-051B-RUST-TEST "${REPO_ROOT}/crates/fgit-cli/tests/doctor_causal_matrix.rs"
fge_assert_file FG-051B-HELPER "${REPO_ROOT}/scripts/e2e/helpers/doctor_evidence.py"

WORK="$(fge_tempdir recovery-doctor-evidence)"
REPORT="${WORK}/fg051b_doctor_report.json"

fge_phase action
unit_rc=0
fge_capture fg051b-unit \
  env PYTHONPATH="${REPO_ROOT}" python3 -B -m unittest \
  scripts/e2e/helpers/test_doctor_evidence.py -v || unit_rc=$?
fge_assert_exit FG-051B-UNIT-EXIT 0 "${unit_rc}" \
  'doctor_evidence.py unit tests (secret redaction, contract validator, planted defects) pass'

live_rc=0
fge_capture fg051b-live \
  env PYTHONPATH="${REPO_ROOT}" python3 -B \
  "${REPO_ROOT}/scripts/e2e/helpers/doctor_evidence.py" \
  --fg-bin "${FG_BIN}" \
  --workdir "${WORK}/campaign" \
  --report-out "${REPORT}" || live_rc=$?
fge_assert_exit FG-051B-LIVE-EXIT 0 "${live_rc}" \
  'live FG-051b doctor causal-fixture and recovery campaign passed'
fge_assert_file FG-051B-REPORT "${REPORT}"

fge_phase assert
eval_lines="$(
  python3 -B - "${REPORT}" <<'PY'
import json, shlex, sys
rep = json.load(open(sys.argv[1], encoding="utf-8"))
print("FG_SHA=" + shlex.quote(rep["fg_sha256"]))
print("GIT_VER=" + shlex.quote(rep["git_version"]))
print("ALL_OK=" + ("1" if rep["all_passed"] else "0"))
print("FINDING_COUNT=" + shlex.quote(str(rep["finding_count"])))
for f in rep["findings"]:
    code = f["code"]
    ok = "1" if f["passed"] else "0"
    basis = f["observed_basis"]
    print(f"fge_assert_eq {shlex.quote(code)} 1 {shlex.quote(ok)} {shlex.quote(basis)}")
PY
)"
eval "${eval_lines}"

fge_context fg_sha256 "${FG_SHA}"
fge_context git_version "${GIT_VER}"
fge_context finding_count "${FINDING_COUNT}"

fge_assert_eq FG-051B-ALL-PASSED '1' "${ALL_OK}" \
  'all FG-051b doctor causal fixtures, clean twins, secret non-disclosure, and live concurrent checks passed'

fge_preserve "${WORK}" 'FG-051b doctor causal-fixture report and live campaign traces'
