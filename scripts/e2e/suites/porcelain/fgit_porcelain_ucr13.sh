#!/usr/bin/env bash
# FrankenOS UCR-13 end-to-end differential qualification script for the exported
# `fgit-porcelain` client Git crate family
# (bead: frankengit-fos-ucr-13-d7z; downstream consumer: frankenos/fos-e2i7z).
#
# Runs:
# 1. Focused unit & integration tests on `fgit-porcelain` (or accepts prebuilt
#    `UCR13_CONSUMER_BIN` + `UCR13_SKIP_CARGO_TEST=1` when tests already ran).
# 2. Exported-boundary consumer fixture (`examples/ucr13_consumer.rs`) across
#    BOTH SHA-1 and SHA-256 repositories: clone -> index mutation -> commit ->
#    concurrent remote advance -> stale expected ref rejection -> fetch -> push.
# 3. Differential oracle checks against pinned upstream `git` on the exact
#    worktree, `.git/index`, and bare remote written by `fgit-porcelain`:
#    - `git status --porcelain=v1 -uall` byte-for-byte parity
#    - `git ls-files --stage` byte-for-byte parity
#    - `git rev-parse HEAD` & `refs/remotes/origin/main` & remote `refs/heads/*`
#    - `git fsck --strict` on both client and bare remote
# 4. Failing control (`--failing-control`) proving digest mismatch exits != 0.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../../../.." && pwd -P)"
cd "$REPO_ROOT"

REVISION="$(git rev-parse HEAD 2>/dev/null || echo unknown)"
TARGET_TRIPLE="$(rustc -vV 2>/dev/null | awk '/^host:/{print $2}' || echo unknown)"
GIT_VERSION="$(git --version 2>/dev/null || echo unknown)"
FEATURES="default"
FIXTURE_FILE="crates/fgit-porcelain/examples/ucr13_consumer.rs"
FIXTURE_DIGEST="$(sha256sum "$FIXTURE_FILE" | awk '{print $1}')"
CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-/data/frankengit-targets/fgit_porcelain_ucr13}"
export CARGO_TARGET_DIR

WORK_ROOT="$(mktemp -d -t fgit-ucr13-e2e-XXXXXX)"
cleanup() {
  rm -rf "$WORK_ROOT"
}
trap cleanup EXIT

echo "=== UCR-13 Qualification Run (frankengit-fos-ucr-13-d7z) ==="
echo "revision=$REVISION"
echo "target=$TARGET_TRIPLE"
echo "pinned_git=$GIT_VERSION"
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
  FOCUSED_PASSED="$(printf '%s\n' "$TEST_OUT" | tr -d '\r' | awk '/^test result: ok\./ { sum += $4 } END { print sum + 0 }')"
  FOCUSED_FAILED="$(printf '%s\n' "$TEST_OUT" | tr -d '\r' | awk '/^test result:/ { sum += $6 } END { print sum + 0 }')"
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
CONSUMER_DIGEST="$(sha256sum "$CONSUMER_BIN" | awk '{print $1}')"

DIFF_PASSED=0
run_differential_case() {
  local label="$1"
  local extra_flag="$2"
  local case_dir="$WORK_ROOT/$label"
  echo "--- [3/4:$label] Running exported consumer + pinned git differential check ---"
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

  local client_dir="$case_dir/client"
  local remote_dir="$case_dir/remote.git"

  # 1. Pinned git status --porcelain=v1 -uall MUST equal fgit-porcelain byte-for-byte.
  git -C "$client_dir" status --porcelain=v1 -uall > "$case_dir/git_status.txt"
  if ! diff -u "$case_dir/porcelain_status.txt" "$case_dir/git_status.txt"; then
    echo "ERROR: status --porcelain=v1 divergence vs pinned git ($label)" >&2
    exit 1
  fi
  DIFF_PASSED=$((DIFF_PASSED + 1))

  # 2. Pinned git ls-files --stage MUST equal fgit-porcelain DIRC index byte-for-byte.
  git -C "$client_dir" ls-files --stage > "$case_dir/git_ls_files.txt"
  if ! diff -u "$case_dir/porcelain_ls_files.txt" "$case_dir/git_ls_files.txt"; then
    echo "ERROR: ls-files --stage divergence vs pinned git ($label)" >&2
    exit 1
  fi
  DIFF_PASSED=$((DIFF_PASSED + 1))

  # 3. Pinned git rev-parse HEAD & refs/remotes/origin/main & bare remote refs match exactly.
  local git_head git_origin_main git_remote_main git_remote_topic
  git_head="$(git -C "$client_dir" rev-parse HEAD)"
  git_origin_main="$(git -C "$client_dir" rev-parse refs/remotes/origin/main)"
  git_remote_main="$(git -C "$remote_dir" rev-parse refs/heads/main)"
  git_remote_topic="$(git -C "$remote_dir" rev-parse refs/heads/client-topic)"
  if [ "$git_head" != "$c_client" ] \
    || [ "$git_origin_main" != "$c_peer" ] \
    || [ "$git_remote_main" != "$c_peer" ] \
    || [ "$git_remote_topic" != "$c_client" ]; then
    echo "ERROR: ref mismatch vs pinned git ($label): head=$git_head origin_main=$git_origin_main remote_main=$git_remote_main remote_topic=$git_remote_topic" >&2
    exit 1
  fi
  DIFF_PASSED=$((DIFF_PASSED + 1))

  # 4. Pinned git fsck --strict passes on BOTH client and bare remote.
  git -C "$client_dir" fsck --strict
  git -C "$remote_dir" fsck --strict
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
echo "pinned_git=$GIT_VERSION"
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
