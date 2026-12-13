#!/usr/bin/env bash
# FrankenOS UCR-22 end-to-end qualification script for exported `fgit-ssh` boundary
# (bead: frankengit-fos-ucr-22-0ht; downstream consumer: frankenos/fos-o1u9m).
#
# Runs:
# 1. Focused unit & integration tests on `fgit-ssh` (existing + UCR-22 tests).
# 2. Exported-boundary consumer fixture (`examples/ucr22_consumer.rs`) in positive
#    mode (comparing against an independent expected digest) AND `--failing-control`
#    mode (verifying tampered external host signatures fail closed with exit != 0).
# 3. Emits a redacted qualification record naming revision, target, features,
#    fixture digest, expected/observed outcomes, case counts, first divergence,
#    and replay command.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../../../.." && pwd -P)"
cd "$REPO_ROOT"

REVISION="$(git rev-parse HEAD 2>/dev/null || echo unknown)"
TARGET_TRIPLE="$(rustc -vV 2>/dev/null | awk '/^host:/{print $2}' || echo unknown)"
FEATURES="default"
FIXTURE_FILE="crates/fgit-ssh/examples/ucr22_consumer.rs"
FIXTURE_DIGEST="$(sha256sum "$FIXTURE_FILE" | awk '{print $1}')"
CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-/data/frankengit-targets/fgit_ssh_ucr22}"
export CARGO_TARGET_DIR

echo "=== UCR-22 Qualification Run (frankengit-fos-ucr-22-0ht) ==="
echo "revision=$REVISION"
echo "target=$TARGET_TRIPLE"
echo "features=$FEATURES"
echo "fixture_file=$FIXTURE_FILE"
echo "fixture_sha256=$FIXTURE_DIGEST"

echo "--- [1/3] Focused fgit-ssh unit & integration tests ---"
set +e
TEST_OUT="$(cargo test --locked -j 2 -p fgit-ssh --all-targets 2>&1)"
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

echo "--- [2/3] Exported consumer fixture (positive path) ---"
set +e
POS_OUT="$(cargo run --locked -j 2 -p fgit-ssh --example ucr22_consumer 2>&1)"
POS_STATUS=$?
set -e
printf '%s\n' "$POS_OUT"
if [ "$POS_STATUS" -ne 0 ]; then
  exit "$POS_STATUS"
fi
POS_CLEAN="$(printf '%s\n' "$POS_OUT" | tr -d '\r')"
printf '%s\n' "$POS_CLEAN" | grep -qx 'verdict=PASS'
OBSERVED_SHA256="$(printf '%s\n' "$POS_CLEAN" | sed -n 's/^observed_sha256=//p' | head -n 1)"
EXPECTED_SHA256="$(printf '%s\n' "$POS_CLEAN" | sed -n 's/^expected_sha256=//p' | head -n 1)"
if [ -z "$OBSERVED_SHA256" ] || [ "$OBSERVED_SHA256" != "$EXPECTED_SHA256" ]; then
  echo "ERROR: positive consumer digest mismatch (observed=$OBSERVED_SHA256 expected=$EXPECTED_SHA256)" >&2
  exit 1
fi

echo "--- [3/3] Exported consumer fixture (failing control) ---"
set +e
NEG_OUT="$(cargo run --locked -j 2 -p fgit-ssh --example ucr22_consumer -- --failing-control 2>&1)"
NEG_STATUS=$?
set -e
printf '%s\n' "$NEG_OUT"
if [ "$NEG_STATUS" -eq 0 ]; then
  echo "ERROR: failing control unexpectedly succeeded" >&2
  exit 1
fi
printf '%s\n' "$NEG_OUT" | tr -d '\r' | grep -q 'verdict=EXPECTED_FAILURE'

TOTAL_CASES=$((FOCUSED_PASSED + 2))

echo "=== UCR-22 Qualification Summary ==="
echo "revision=$REVISION"
echo "target=$TARGET_TRIPLE"
echo "features=$FEATURES"
echo "fixture_sha256=$FIXTURE_DIGEST"
echo "expected_sha256=$EXPECTED_SHA256"
echo "observed_sha256=$OBSERVED_SHA256"
echo "focused_tests_passed=$FOCUSED_PASSED"
echo "consumer_positive_passed=1"
echo "consumer_failing_control_passed=1"
echo "total_cases_passed=$TOTAL_CASES"
echo "positive_outcome=PASS"
echo "failing_control_exit=$NEG_STATUS"
echo "sensitive_inputs=redacted"
echo "first_divergence=none"
echo "failed_cells=0"
echo "unrun_cells=0"
echo "replay_command=bash scripts/e2e/suites/transport/fgit_ssh_ucr22.sh"
