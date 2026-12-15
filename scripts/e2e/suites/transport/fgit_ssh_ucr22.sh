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
#    and replay command, wrapped in standard scripts/e2e/lib.sh NDJSON logging.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../../../.." && pwd -P)"
# shellcheck source=scripts/e2e/lib.sh
. "${FGE_LIB:-$REPO_ROOT/scripts/e2e/lib.sh}"

fge_init fgit-ssh-ucr22
fge_kind cargo-test-wrapper
fge_context bead frankengit-fos-ucr-22-0ht
fge_context crates 'fgit-ssh'
fge_context non_claim 'Cargo-level exported fgit-ssh UCR-22 library/consumer qualification for downstream frankenos/fos-o1u9m; distinct from live fg serve-ssh multi-repository routing and single-node transport security evidence.'

cd "$REPO_ROOT"

fge_phase setup
REVISION="$(git rev-parse HEAD 2>/dev/null || echo unknown)"
TARGET_TRIPLE="$(rustc -vV 2>/dev/null | awk '/^host:/{print $2}' || echo unknown)"
FEATURES="default"
FIXTURE_FILE="crates/fgit-ssh/examples/ucr22_consumer.rs"
fge_assert_file UCR22-SETUP-001 "$REPO_ROOT/$FIXTURE_FILE" \
  'exported UCR-22 consumer fixture source exists'
FIXTURE_DIGEST="$(fge_digest_file "$REPO_ROOT/$FIXTURE_FILE")"
fge_context target_triple "$TARGET_TRIPLE"
fge_context features "$FEATURES"
fge_context fixture_file "$FIXTURE_FILE"
fge_context fixture_sha256 "$FIXTURE_DIGEST"

if [[ -z "${CARGO_TARGET_DIR:-}" ]]; then
  CARGO_TARGET_DIR="/data/frankengit-targets/fgit_ssh_ucr22"
  export CARGO_TARGET_DIR
fi

fge_phase action
TEST_STATUS=0
fge_capture fgit-ssh-tests cargo test --locked -j 2 -p fgit-ssh --all-targets || TEST_STATUS=$?
TEST_OUT="$(cat "${FGE_LAST_STDOUT_FILE:-/dev/null}" "${FGE_LAST_STDERR_FILE:-/dev/null}")"
FOCUSED_PASSED="$(printf '%s\n' "$TEST_OUT" | tr -d '\r' | awk '/^test result: ok\./ { sum += $4 } END { print sum + 0 }')"
FOCUSED_FAILED="$(printf '%s\n' "$TEST_OUT" | tr -d '\r' | awk '/^test result:/ { sum += $6 } END { print sum + 0 }')"

POS_STATUS=0
fge_capture ucr22-consumer-positive cargo run --locked -j 2 -p fgit-ssh --example ucr22_consumer || POS_STATUS=$?
POS_CLEAN="$(cat "${FGE_LAST_STDOUT_FILE:-/dev/null}" "${FGE_LAST_STDERR_FILE:-/dev/null}" | tr -d '\r')"
OBSERVED_SHA256="$(printf '%s\n' "$POS_CLEAN" | sed -n 's/^observed_sha256=//p' | head -n 1)"
EXPECTED_SHA256="$(printf '%s\n' "$POS_CLEAN" | sed -n 's/^expected_sha256=//p' | head -n 1)"

NEG_STATUS=0
fge_capture ucr22-consumer-failing-control cargo run --locked -j 2 -p fgit-ssh --example ucr22_consumer -- --failing-control || NEG_STATUS=$?
NEG_CLEAN="$(cat "${FGE_LAST_STDOUT_FILE:-/dev/null}" "${FGE_LAST_STDERR_FILE:-/dev/null}" | tr -d '\r')"

SUMMARY_PATH="$(fge_artifact_path "evidence/ucr22-qualification.txt")"
mkdir -p "$(dirname "$SUMMARY_PATH")"
TOTAL_CASES=$((FOCUSED_PASSED + 2))
cat >"$SUMMARY_PATH" <<EOF
revision=$REVISION
target=$TARGET_TRIPLE
features=$FEATURES
fixture_sha256=$FIXTURE_DIGEST
expected_sha256=$EXPECTED_SHA256
observed_sha256=$OBSERVED_SHA256
focused_tests_passed=$FOCUSED_PASSED
focused_tests_failed=$FOCUSED_FAILED
consumer_positive_exit=$POS_STATUS
consumer_failing_control_exit=$NEG_STATUS
total_cases=$TOTAL_CASES
sensitive_inputs=redacted
replay_command=bash scripts/e2e/suites/transport/fgit_ssh_ucr22.sh
EOF
fge_artifact "$SUMMARY_PATH" ucr22-qualification-summary

fge_phase assert
fge_assert_exit UCR22-TEST-001 0 "$TEST_STATUS" 'focused fgit-ssh unit & integration tests exited 0'
fge_assert_eq UCR22-TEST-002 0 "$FOCUSED_FAILED" 'zero failing fgit-ssh tests'
fge_assert_cmd UCR22-TEST-003 'at least one focused fgit-ssh test passed' test "$FOCUSED_PASSED" -gt 0
fge_assert_exit UCR22-POS-001 0 "$POS_STATUS" 'exported consumer positive fixture exited 0'
fge_assert_contains UCR22-POS-002 "$POS_CLEAN" 'verdict=PASS' 'exported consumer emitted verdict=PASS'
fge_assert_ne UCR22-POS-003 '' "$OBSERVED_SHA256" 'observed positive consumer digest is non-empty'
fge_assert_eq UCR22-POS-004 "$EXPECTED_SHA256" "$OBSERVED_SHA256" 'positive consumer digest matches independent expected digest'
fge_assert_ne UCR22-NEG-001 0 "$NEG_STATUS" 'tampered external host signature failing control exited non-zero'
fge_assert_contains UCR22-NEG-002 "$NEG_CLEAN" 'verdict=EXPECTED_FAILURE' 'failing control emitted verdict=EXPECTED_FAILURE'

fge_phase teardown
