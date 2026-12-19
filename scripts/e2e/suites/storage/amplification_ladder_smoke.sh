#!/usr/bin/env bash
# End-to-end smoke (and optional --full) verification of the FrankenGit storage
# amplification ladder (frankengit-epic-zy8q.49).
#
# Usage:
#   FG_BIN=/abs/path/to/fg scripts/e2e/suites/storage/amplification_ladder_smoke.sh
#   FG_BIN=/abs/path/to/fg scripts/e2e/suites/storage/amplification_ladder_smoke.sh --full
#   FG_BIN=/abs/path/to/fg scripts/e2e/suites/storage/amplification_ladder_smoke.sh --offline --bare-cache-dir DIR
set -euo pipefail

FULL_MODE=0
OFFLINE=0
LOCAL_MIRRORS=/data/projects
BARE_CACHE=
while (( $# )); do
  case "$1" in
    --full) FULL_MODE=1 ;;
    --offline) OFFLINE=1 ;;
    --local-mirror-dir) LOCAL_MIRRORS=${2:?expected mirror directory}; shift ;;
    --bare-cache-dir) BARE_CACHE=${2:?expected bare cache directory}; shift ;;
    *)
      printf 'amplification_ladder_smoke: unknown argument %s\n' "$1" >&2
      exit 2
      ;;
  esac
  shift
done

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../../.." && pwd)"
# shellcheck source=../../lib.sh
source "$REPO_ROOT/scripts/e2e/lib.sh"

fge_init storage-amplification-ladder-smoke
fge_context helper_runtime python3
fge_kind e2e-binary
fge_context bead "frankengit-epic-zy8q.49"
fge_context evidence_class "e2e_binary_storage_measurement"
fge_context mode "$(if [[ "$FULL_MODE" -eq 1 ]]; then echo full; else echo smoke; fi)"
fge_context non_claim "Smoke mode exercises the real fg binary on synthetic + two small pinned ladder entries (thiserror, anyhow) with A-A exact object-byte verification and planted unknown-path refusal; full 12-repo baseline evidence is committed under docs/evidence/amplification-ladder-2026-12-10.ndjson and reproducible via --full."

fge_phase setup
FG_BIN="${FG_BIN:-}"
fge_assert_cmd AMP-001 "FG_BIN names an executable prebuilt fg binary" \
  test -n "$FG_BIN" -a -x "$FG_BIN"
fge_context binary_sha256 "$(sha256sum "$FG_BIN" | cut -d' ' -f1)"
fge_context offline "$OFFLINE"

WORK="$(fge_tempdir storage-amplification-ladder)"
RUN_A="$FGE_ARTIFACT_DIR/run_a.ndjson"
RUN_B="$FGE_ARTIFACT_DIR/run_b.ndjson"
AA_JSON="$FGE_ARTIFACT_DIR/aa.json"
UNIT_LOG="$WORK/unittest.log"

fge_phase action
# 1. Unit + real-fg synthetic integration tests (classifier, planted unknown path,
#    arithmetic, verify-pack histograms, manifest schema, A-A, and over-profile refusal).
set +e
PYTHONDONTWRITEBYTECODE=1 FG_BIN="$FG_BIN" python3 -m unittest -v \
  "$REPO_ROOT/scripts/bench/test_amplification_ladder.py" >"$UNIT_LOG" 2>&1
UNIT_RC=$?
set -e
fge_assert_exit AMP-002 0 "$UNIT_RC" "amplification_ladder unit and real-fg synthetic integration tests pass"

# 2. Live ladder measurement on two small pinned public entries (or all 12 with --full).
LADDER_ARGS=(
  --manifest "$REPO_ROOT/scripts/bench/amplification_ladder.tsv"
  --fg-bin "$FG_BIN"
  --mirror-cache-dir "$WORK/mirrors"
)
if [[ -d "$LOCAL_MIRRORS" ]]; then
  LADDER_ARGS+=(--local-mirror-dir "$LOCAL_MIRRORS")
fi
if [[ -n "$BARE_CACHE" ]]; then
  LADDER_ARGS+=(--bare-cache-dir "$BARE_CACHE")
fi
if [[ -n "${FG_SHA:-}" ]]; then
  LADDER_ARGS+=(--fg-sha "$FG_SHA")
fi
if [[ "$OFFLINE" -eq 1 ]]; then
  LADDER_ARGS+=(--offline)
fi
if [[ "$FULL_MODE" -eq 0 ]]; then
  LADDER_ARGS+=(--repos thiserror anyhow)
fi

set +e
PYTHONDONTWRITEBYTECODE=1 python3 "$REPO_ROOT/scripts/bench/amplification_ladder.py" run \
  "${LADDER_ARGS[@]}" \
  --work-dir "$WORK/work-a" \
  --output "$RUN_A" >"$WORK/run_a.log" 2>&1
RUN_A_RC=$?
set -e
fge_assert_exit AMP-003 0 "$RUN_A_RC" "first amplification ladder measurement run succeeded on real pinned repos"
fge_context git_version "$(python3 -c 'import json,sys; print(json.loads(sys.stdin.readline())["git_version"])' <"$RUN_A")"

# 3. Second independent run at the exact same fg binary (A-A reproducibility check).
set +e
PYTHONDONTWRITEBYTECODE=1 python3 "$REPO_ROOT/scripts/bench/amplification_ladder.py" run \
  "${LADDER_ARGS[@]}" \
  --work-dir "$WORK/work-b" \
  --output "$RUN_B" >"$WORK/run_b.log" 2>&1
RUN_B_RC=$?
set -e
fge_assert_exit AMP-004 0 "$RUN_B_RC" "second A-A amplification ladder run succeeded"

set +e
PYTHONDONTWRITEBYTECODE=1 python3 "$REPO_ROOT/scripts/bench/amplification_ladder.py" check-aa \
  "$RUN_A" "$RUN_B" >"$AA_JSON" 2>"$WORK/aa.err"
AA_RC=$?
set -e
fge_assert_exit AMP-005 0 "$AA_RC" "A-A comparison reproduced object and packed bytes identically and non-object bytes within tolerance"

# 4. Planted unknown path inside a real fg storage root fails closed, paired with clean twin passing.
REAL_ROOT="$WORK/work-a/storage-thiserror"
if [[ ! -d "$REAL_ROOT" ]]; then
  REAL_ROOT="$(find "$WORK/work-a" -maxdepth 1 -type d -name 'storage-*' | head -n 1)"
fi
PLANTED_ROOT="$WORK/planted-storage-root"
cp -a "$REAL_ROOT" "$PLANTED_ROOT"
printf 'planted-unclassified-state\n' >"$PLANTED_ROOT/rogue-unclassified.bin"
set +e
PYTHONDONTWRITEBYTECODE=1 python3 "$REPO_ROOT/scripts/bench/amplification_ladder.py" measure-root \
  "$REAL_ROOT" >"$WORK/clean_root.json" 2>&1
CLEAN_ROOT_RC=$?
PYTHONDONTWRITEBYTECODE=1 python3 "$REPO_ROOT/scripts/bench/amplification_ladder.py" measure-root \
  "$PLANTED_ROOT" >"$WORK/planted_root.log" 2>&1
PLANTED_ROOT_RC=$?
set -e
fge_assert_exit AMP-006 0 "$CLEAN_ROOT_RC" "clean real fg storage root passes strict component classifier"
fge_assert_ne AMP-007 0 "$PLANTED_ROOT_RC" "planted unknown file in real fg storage root is refused fail-closed"

fge_artifact "$RUN_A" amplification-ladder-run-a
fge_artifact "$RUN_B" amplification-ladder-run-b
fge_artifact "$AA_JSON" amplification-ladder-aa-report
fge_phase teardown
