#!/usr/bin/env bash
# FrankenOS UCR-13 end-to-end differential qualification script for the exported
# `fgit-porcelain` client Git crate family
# (bead: frankengit-fos-ucr-13-d7z; downstream consumer: frankenos/fos-e2i7z).
#
# Runs:
# 1. Verifies the repository's pinned, sandboxed upstream Git oracle via
#    `scripts/e2e/oracle/oracle.sh verify <pin>` (default pin: `git-2.54.0`).
#    Fails closed with a typed refusal (exit 69 on unavailable, never falling
#    back to ambient `git` on PATH).
# 2. Focused unit & integration tests on `fgit-porcelain` (or accepts prebuilt
#    `UCR13_CONSUMER_BIN` + `UCR13_SKIP_CARGO_TEST=1` when tests already ran).
# 3. Exported-boundary consumer fixture (`examples/ucr13_consumer.rs`) across
#    BOTH SHA-1 and SHA-256 repositories inside the oracle's run workspace:
#    clone -> index mutation -> commit -> concurrent remote advance -> stale
#    expected ref rejection -> fetch -> push.
# 4. Differential oracle checks exclusively through `oracle.sh run <pin> ...`
#    (Bubblewrap sandboxed pinned Git) on the exact worktree, `.git/index`, and
#    bare remote written by `fgit-porcelain`:
#    - `status --porcelain=v1 -uall` byte-for-byte parity
#    - `ls-files --stage` byte-for-byte parity
#    - `rev-parse HEAD`, `refs/remotes/origin/main`, and bare remote `refs/heads/*`
#    - `fsck --strict` on both client and bare remote
# 5. Failing control (`--failing-control`) proving digest mismatch exits != 0.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../../../.." && pwd -P)"
cd "$REPO_ROOT"
. "$REPO_ROOT/scripts/e2e/lib.sh"

ORACLE="$REPO_ROOT/scripts/e2e/oracle/oracle.sh"
PIN_ID="${FGIT_ORACLE_PIN:-git-2.54.0}"

if [ ! -x "$ORACLE" ]; then
  echo "UCR13_ORACLE_UNAVAILABLE: pinned oracle script missing or non-executable: $ORACLE" >&2
  exit 69
fi

set +e
VERIFY_OUT="$("$ORACLE" verify "$PIN_ID" 2>&1)"
VERIFY_STATUS=$?
set -e
printf '%s\n' "$VERIFY_OUT" >&2
if [ "$VERIFY_STATUS" -eq 69 ]; then
  echo "UCR13_ORACLE_UNAVAILABLE: pinned oracle $PIN_ID is unavailable (refusing ambient git fallback)" >&2
  exit 69
fi
if [ "$VERIFY_STATUS" -ne 0 ] || ! printf '%s\n' "$VERIFY_OUT" | grep -q 'FGIT_ORACLE_OK'; then
  echo "UCR13_ORACLE_REFUSED: pinned oracle $PIN_ID failed verification (exit=$VERIFY_STATUS)" >&2
  if [ "$VERIFY_STATUS" -ne 0 ]; then
    exit "$VERIFY_STATUS"
  fi
  exit 64
fi

ORACLE_RUN_DIR=""
cleanup() {
  if [ -n "$ORACLE_RUN_DIR" ] && [ -d "$ORACLE_RUN_DIR" ]; then
    rm -rf "$ORACLE_RUN_DIR"
  fi
}
trap cleanup EXIT

set +e
ORACLE_RUN_DIR="$("$ORACLE" create-run "$PIN_ID" fgit-porcelain-ucr13)"
CREATE_STATUS=$?
set -e
if [ "$CREATE_STATUS" -ne 0 ] || [ -z "$ORACLE_RUN_DIR" ] || [ ! -d "$ORACLE_RUN_DIR/work" ]; then
  echo "UCR13_ORACLE_REFUSED: failed to create pinned oracle run directory (exit=$CREATE_STATUS)" >&2
  exit "${CREATE_STATUS:-64}"
fi

WORK_ROOT="$ORACLE_RUN_DIR/work"
PINNED_GIT_VERSION="$("$ORACLE" run "$PIN_ID" "$ORACLE_RUN_DIR" . -- version)"
PINNED_GIT_VERSION="${PINNED_GIT_VERSION//$'\r'/}"

REVISION="$(fge__git_revision "$REPO_ROOT")"
TARGET_TRIPLE="$(rustc -vV 2>/dev/null | sed -n 's/^host: //p' || echo unknown)"
FEATURES="default"
FIXTURE_FILE="crates/fgit-porcelain/examples/ucr13_consumer.rs"
FIXTURE_DIGEST="$(sha256sum "$FIXTURE_FILE" | cut -d' ' -f1)"
FGE_REPO_ROOT=$REPO_ROOT
CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-$WORK_ROOT/cargo-target}
fge_cargo_target

echo "=== UCR-13 Qualification Run (frankengit-fos-ucr-13-d7z) ==="
echo "revision=$REVISION"
echo "target=$TARGET_TRIPLE"
echo "oracle_pin=$PIN_ID"
echo "pinned_git=$PINNED_GIT_VERSION"
echo "features=$FEATURES"
echo "fixture_file=$FIXTURE_FILE"
echo "fixture_sha256=$FIXTURE_DIGEST"

FOCUSED_PASSED=0
if [ "${UCR13_SKIP_CARGO_TEST:-0}" != "1" ]; then
  echo "--- [1/4] Focused fgit-porcelain unit & integration tests ---"
  set +e
  TEST_OUT="$(cargo test --locked -j 2 -p fgit-porcelain --all-targets 2>&1)"
  TEST_STATUS=$?
  set -e
  printf '%s\n' "$TEST_OUT"
  if [ "$TEST_STATUS" -ne 0 ]; then
    exit "$TEST_STATUS"
  fi
  FOCUSED_PASSED=0
  FOCUSED_FAILED=0
  while read -r test result verdict passed _ failed _; do
    [[ $test == test && $result == result: && $passed =~ ^[0-9]+$ && $failed =~ ^[0-9]+$ ]] || continue
    if [[ $verdict == ok. ]]; then FOCUSED_PASSED=$((FOCUSED_PASSED + passed)); fi
    FOCUSED_FAILED=$((FOCUSED_FAILED + failed))
  done <<< "$TEST_OUT"
  if [ "$FOCUSED_PASSED" -le 0 ] || [ "$FOCUSED_FAILED" -ne 0 ]; then
    echo "ERROR: unexpected focused test tally (passed=$FOCUSED_PASSED failed=$FOCUSED_FAILED)" >&2
    exit 1
  fi
else
  FOCUSED_PASSED="${UCR13_FOCUSED_PASSED:-0}"
fi

CONSUMER_BIN="${UCR13_CONSUMER_BIN:-}"
if [ -z "$CONSUMER_BIN" ]; then
  echo "--- [2/4] Building exported ucr13_consumer binary ---"
  cargo build --locked --target "$TARGET_TRIPLE" -j 2 -p fgit-porcelain --example ucr13_consumer
  CONSUMER_BIN="$CARGO_TARGET_DIR/$TARGET_TRIPLE/debug/examples/ucr13_consumer"
fi
if [ ! -x "$CONSUMER_BIN" ]; then
  echo "ERROR: ucr13_consumer binary not executable: $CONSUMER_BIN" >&2
  exit 1
fi
CONSUMER_DIGEST="$(sha256sum "$CONSUMER_BIN" | cut -d' ' -f1)"

oracle_git() {
  local rel_workdir="$1"
  shift
  "$ORACLE" run "$PIN_ID" "$ORACLE_RUN_DIR" "$rel_workdir" -- "$@"
}

DIFF_PASSED=0
run_differential_case() {
  local label="$1"
  local extra_flag="$2"
  local case_dir="$WORK_ROOT/$label"
  echo "--- [3/4:$label] Running exported consumer + pinned oracle ($PIN_ID) differential check ---"
  set +e
  if [ -n "$extra_flag" ]; then
    POS_OUT="$("$CONSUMER_BIN" --workdir "$case_dir" "$extra_flag" 2>&1)"
  else
    POS_OUT="$("$CONSUMER_BIN" --workdir "$case_dir" 2>&1)"
  fi
  POS_STATUS=$?
  set -e
  printf '%s\n' "$POS_OUT"
  if [ "$POS_STATUS" -ne 0 ]; then
    exit "$POS_STATUS"
  fi
  POS_CLEAN="$(printf '%s\n' "$POS_OUT" | tr -d '\r')"
  printf '%s\n' "$POS_CLEAN" | grep -qx 'verdict=PASS'
  printf '%s\n' "$POS_CLEAN" | grep -qx 'stale_ref_rejected=true'
  if printf '%s\n' "$POS_CLEAN" | grep -q 'DO_NOT_LEAK'; then
    echo "ERROR: secret leaked in consumer output" >&2
    exit 1
  fi

  local c_client c_peer fixture_digest
  c_client="$(printf '%s\n' "$POS_CLEAN" | sed -n 's/^c_client=//p' | head -n 1)"
  c_peer="$(printf '%s\n' "$POS_CLEAN" | sed -n 's/^c_peer=//p' | head -n 1)"
  fixture_digest="$(printf '%s\n' "$POS_CLEAN" | sed -n 's/^fixture_digest=//p' | head -n 1)"
  if [ -z "$c_client" ] || [ -z "$c_peer" ] || [ -z "$fixture_digest" ]; then
    echo "ERROR: missing consumer telemetry fields for $label" >&2
    exit 1
  fi

  local client_rel="$label/client"
  local remote_rel="$label/remote.git"

  # 1. Pinned oracle status --porcelain=v1 -uall MUST equal fgit-porcelain byte-for-byte.
  oracle_git "$client_rel" status --porcelain=v1 -uall > "$case_dir/git_status.txt"
  if ! diff -u "$case_dir/porcelain_status.txt" "$case_dir/git_status.txt"; then
    echo "ERROR: status --porcelain=v1 divergence vs pinned oracle $PIN_ID ($label)" >&2
    exit 1
  fi
  DIFF_PASSED=$((DIFF_PASSED + 1))

  # 2. Pinned oracle ls-files --stage MUST equal fgit-porcelain DIRC index byte-for-byte.
  oracle_git "$client_rel" ls-files --stage > "$case_dir/git_ls_files.txt"
  if ! diff -u "$case_dir/porcelain_ls_files.txt" "$case_dir/git_ls_files.txt"; then
    echo "ERROR: ls-files --stage divergence vs pinned oracle $PIN_ID ($label)" >&2
    exit 1
  fi
  DIFF_PASSED=$((DIFF_PASSED + 1))

  # 3. Pinned oracle rev-parse HEAD & refs/remotes/origin/main & bare remote refs match exactly.
  local git_head git_origin_main git_remote_main git_remote_topic
  git_head="$(oracle_git "$client_rel" rev-parse HEAD)"
  git_head="${git_head//$'\r'/}"
  git_origin_main="$(oracle_git "$client_rel" rev-parse refs/remotes/origin/main)"
  git_origin_main="${git_origin_main//$'\r'/}"
  git_remote_main="$(oracle_git "$remote_rel" rev-parse refs/heads/main)"
  git_remote_main="${git_remote_main//$'\r'/}"
  git_remote_topic="$(oracle_git "$remote_rel" rev-parse refs/heads/client-topic)"
  git_remote_topic="${git_remote_topic//$'\r'/}"
  if [ "$git_head" != "$c_client" ] \
    || [ "$git_origin_main" != "$c_peer" ] \
    || [ "$git_remote_main" != "$c_peer" ] \
    || [ "$git_remote_topic" != "$c_client" ]; then
    echo "ERROR: ref mismatch vs pinned oracle $PIN_ID ($label): head=$git_head origin_main=$git_origin_main remote_main=$git_remote_main remote_topic=$git_remote_topic" >&2
    exit 1
  fi
  DIFF_PASSED=$((DIFF_PASSED + 1))

  # 4. Pinned oracle fsck --strict passes on BOTH client and bare remote.
  oracle_git "$client_rel" fsck --strict
  oracle_git "$remote_rel" fsck --strict
  DIFF_PASSED=$((DIFF_PASSED + 2))

  echo "diff_case_${label}_digest=$fixture_digest"
  echo "diff_case_${label}_verdict=MATCH"
}

run_differential_case "sha1" ""
run_differential_case "sha256" "--sha256"

echo "--- [4/4] Exported consumer fixture (failing control) ---"
set +e
NEG_OUT="$("$CONSUMER_BIN" --workdir "$WORK_ROOT/failing_control" --failing-control 2>&1)"
NEG_STATUS=$?
set -e
printf '%s\n' "$NEG_OUT"
if [ "$NEG_STATUS" -eq 0 ]; then
  echo "ERROR: failing control unexpectedly succeeded" >&2
  exit 1
fi
printf '%s\n' "$NEG_OUT" | tr -d '\r' | grep -qx 'verdict=EXPECTED_FAILURE'

TOTAL_CASES=$((FOCUSED_PASSED + DIFF_PASSED + 3))

echo "=== UCR-13 Qualification Summary ==="
echo "revision=$REVISION"
echo "target=$TARGET_TRIPLE"
echo "oracle_pin=$PIN_ID"
echo "pinned_git=$PINNED_GIT_VERSION"
echo "features=$FEATURES"
echo "fixture_sha256=$FIXTURE_DIGEST"
echo "consumer_binary_sha256=$CONSUMER_DIGEST"
echo "focused_tests_passed=$FOCUSED_PASSED"
echo "differential_checks_passed=$DIFF_PASSED"
echo "consumer_positive_cases=2"
echo "consumer_failing_control_passed=1"
echo "total_cases_passed=$TOTAL_CASES"
echo "positive_outcome=PASS"
echo "failing_control_exit=$NEG_STATUS"
echo "sensitive_inputs=redacted"
echo "first_divergence=none"
echo "failed_cells=0"
echo "unrun_cells=0"
echo "replay_command=bash scripts/e2e/suites/porcelain/fgit_porcelain_ucr13.sh"
