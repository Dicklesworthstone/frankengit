#!/usr/bin/env bash
# Whole-tree differential merge corpus against pinned Git 2.54.0 (`oracle.sh`).
# Bead: frankengit-merge-pinned-git-corpus-lzcdj.
#
# Never invokes an ambient `git` binary: pinned Git 2.54.0 runs through
# `scripts/e2e/oracle/oracle.sh` (Bubblewrap sandbox with explicit, recorded
# `merge.renames`, `merge.renameLimit`, and `merge.directoryRenames`).
# Fails closed on any `DIFFERENT_CLEAN_TREE` across synthetic dual-hash cases
# or real-history merge replays.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../../../.." && pwd -P)"
# shellcheck source=../../lib.sh
. "${FGE_LIB:-$REPO_ROOT/scripts/e2e/lib.sh}"

fge_init diff-merge-pinned-git-corpus
fge_context helper_runtime python3
fge_kind e2e-binary
fge_context bead frankengit-merge-pinned-git-corpus-lzcdj
fge_context evidence_class E3
fge_context oracle_pin git-2.54.0
fge_context non_claim "Finite seeded whole-tree differential corpus (SHA-1 and SHA-256 across all 7 fg merge prepare profiles) plus bounded real-history merge replay shard against pinned Git 2.54.0; records observed profile outcomes honestly without marking known divergences as passing."

FG_BIN="${FG_BIN:-}"
ORACLE_SH="${REPO_ROOT}/scripts/e2e/oracle/oracle.sh"
ORACLE_ROOT="${FGIT_ORACLE_ROOT:-${HOME}/.cache/frankengit/git-oracle}"
CORPUS_SEED="${LZCDJ_SEED:-20261225}"
REAL_REPO="${LZCDJ_REAL_REPO:-${REPO_ROOT}}"
MAX_REAL_MERGES="${LZCDJ_MAX_REAL_MERGES:-2}"

fge_phase setup
fge_assert_cmd LZCDJ-PREBUILT 'FG_BIN names an executable prebuilt fg binary' \
  test -n "${FG_BIN}" -a -x "${FG_BIN}"
[[ -f "${FG_BIN}" && -x "${FG_BIN}" ]] || fge_die 'FG_BIN must name a prebuilt executable'

fge_assert_file LZCDJ-ORACLE-SCRIPT "${ORACLE_SH}"
fge_assert_file LZCDJ-HELPER "${REPO_ROOT}/scripts/e2e/helpers/merge_pinned_git_corpus.py"
fge_assert_file LZCDJ-UNIT-TEST "${REPO_ROOT}/scripts/e2e/helpers/test_merge_pinned_git_corpus.py"

WORK="$(fge_tempdir diff-merge-pinned-git-corpus)"
NDJSON="${WORK}/steps.ndjson"
REPORT="${WORK}/corpus_report.json"
MARKDOWN="${WORK}/corpus_summary.md"
GIT_SHA="$(fge__git_revision "${REPO_ROOT}" 2>/dev/null || printf 'unknown')"

fge_phase action
unit_rc=0
fge_capture lzcdj-unit \
  env PYTHONPATH="${REPO_ROOT}" python3 -B -m unittest \
  scripts/e2e/helpers/test_merge_pinned_git_corpus.py -v || unit_rc=$?
fge_assert_exit LZCDJ-UNIT-EXIT 0 "${unit_rc}" \
  'merge_pinned_git_corpus.py unit tests (determinism, parser, planted DIFFERENT_CLEAN_TREE guard, metrics) pass'

verify_rc=0
fge_capture lzcdj-oracle-verify \
  env FGIT_ORACLE_ROOT="${ORACLE_ROOT}" bash "${ORACLE_SH}" verify git-2.54.0 || verify_rc=$?
fge_assert_exit LZCDJ-ORACLE-VERIFY 0 "${verify_rc}" \
  'pinned Git 2.54.0 oracle is verified before running differential merge corpus'

corpus_rc=0
real_args=()
if [[ -n "${REAL_REPO}" && -d "${REAL_REPO}" && "${MAX_REAL_MERGES}" -gt 0 ]]; then
  real_args+=(--real-repo "${REAL_REPO}" --max-real-merges "${MAX_REAL_MERGES}")
fi
fge_capture lzcdj-corpus \
  env PYTHONPATH="${REPO_ROOT}" python3 -B \
  "${REPO_ROOT}/scripts/e2e/helpers/merge_pinned_git_corpus.py" \
  --fg-bin "${FG_BIN}" \
  --oracle-sh "${ORACLE_SH}" \
  --oracle-root "${ORACLE_ROOT}" \
  --workdir "${WORK}/run" \
  --ndjson "${NDJSON}" \
  --report-out "${REPORT}" \
  --markdown-out "${MARKDOWN}" \
  --git-sha "${GIT_SHA}" \
  --seed "${CORPUS_SEED}" \
  "${real_args[@]}" || corpus_rc=$?
fge_assert_exit LZCDJ-CORPUS-EXIT 0 "${corpus_rc}" \
  'whole-tree differential merge corpus exited 0 with zero DIFFERENT_CLEAN_TREE outcomes'
fge_assert_file LZCDJ-REPORT "${REPORT}"
fge_assert_file LZCDJ-MARKDOWN "${MARKDOWN}"
fge_assert_ndjson LZCDJ-STEPS-NDJSON "${NDJSON}"

fge_phase assert
eval_lines="$(
  python3 -B - "${REPORT}" <<'PY'
import json, shlex, sys
rep = json.load(open(sys.argv[1], encoding="utf-8"))
print("FG_SHA=" + shlex.quote(rep["fg_sha256"]))
print("DIFF_CLEAN=" + shlex.quote(str(rep["different_clean_tree_count"])))
print("SYN_COUNT=" + shlex.quote(str(rep["synthetic"]["record_count"])))
print("REAL_COUNT=" + shlex.quote(str(rep["real_history"]["record_count"])))
print("PASSED=" + ("1" if rep["passed"] else "0"))
PY
)"
eval "${eval_lines}"

fge_context fg_sha256 "${FG_SHA}"
fge_context synthetic_record_count "${SYN_COUNT}"
fge_context real_history_record_count "${REAL_COUNT}"

fge_assert_eq LZCDJ-ZERO-DIFFERENT-CLEAN-TREE '0' "${DIFF_CLEAN}" \
  'zero DIFFERENT_CLEAN_TREE divergences across all synthetic dual-hash and real-history cases'
fge_assert_eq LZCDJ-SYNTHETIC-NONEMPTY '1' "$( (( SYN_COUNT >= 266 )) && echo 1 || echo 0 )" \
  'all 19 synthetic cases x 2 object formats x 7 profiles (>= 266 comparisons) executed'
fge_assert_eq LZCDJ-ALL-PASSED '1' "${PASSED}" \
  'whole-tree differential corpus report passed all invariants'

fge_artifact "${REPORT}" merge-pinned-git-corpus-report
fge_artifact "${MARKDOWN}" merge-pinned-git-corpus-summary
fge_artifact "${NDJSON}" merge-pinned-git-corpus-steps
fge_preserve "${WORK}" 'whole-tree differential merge corpus report, markdown table, and steps NDJSON'
