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
cargo test --locked -j 2 -p fgit-ssh --all-targets

echo "--- [2/3] Exported consumer fixture (positive path) ---"
POS_OUT="$(cargo run --locked -j 2 -p fgit-ssh --example ucr22_consumer)"
echo "$POS_OUT"
echo "$POS_OUT" | grep -q '^verdict=PASS$'

echo "--- [3/3] Exported consumer fixture (failing control) ---"
set +e
NEG_OUT="$(cargo run --locked -j 2 -p fgit-ssh --example ucr22_consumer -- --failing-control 2>&1)"
NEG_STATUS=$?
set -e
echo "$NEG_OUT"
if [ "$NEG_STATUS" -eq 0 ]; then
  echo "ERROR: failing control unexpectedly succeeded" >&2
  exit 1
fi
echo "$NEG_OUT" | grep -q 'verdict=EXPECTED_FAILURE'

echo "=== UCR-22 Qualification Summary ==="
echo "revision=$REVISION"
echo "target=$TARGET_TRIPLE"
echo "features=$FEATURES"
echo "fixture_sha256=$FIXTURE_DIGEST"
echo "positive_outcome=PASS"
echo "failing_control_exit=$NEG_STATUS"
echo "first_divergence=none"
echo "failed_cells=0"
echo "unrun_cells=0"
echo "replay_command=bash scripts/e2e/suites/transport/fgit_ssh_ucr22.sh"
