#!/usr/bin/env bash
# FG-090. Keep the full release registry pinned. Exercise genuine row promotion,
# failed first attempts and withdrawn evidence even when the release is blocked.
set -euo pipefail
E2E_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
REPO_ROOT="$(cd "$E2E_ROOT/../.." && pwd -P)"
# shellcheck source=../../lib.sh
. "${FGE_LIB:-$E2E_ROOT/lib.sh}"

fge_init release-compat-ledger
fge_context helper_runtime python3
fge_kind e2e-binary
fge_context bead frankengit-fg090-compat-ledger-u9y9
fge_context evidence_class compatibility_ledger_gate
fge_context release_profile single-node
fge_context rust_conformance crates/fgit-evidence/tests/compat_ledger.rs
fge_context non_claim 'Seven live producers and an import refusal exercise a subset of the pinned matrix. A blocked profile must emit no release claims. Complete FG-055 framing is covered separately by Rust tests.'
fge_phase setup
FG_BIN=${FG_BIN:-}
fge_assert_cmd FG-090-PREBUILT 'FG_BIN names an executable prebuilt fg binary' \
  test -n "$FG_BIN" -a -x "$FG_BIN"
[[ -f "$FG_BIN" && -x "$FG_BIN" ]] || fge_die 'FG_BIN must name a prebuilt executable'
FG_BIN=$(realpath -- "$FG_BIN")
FG_SHA=$(fge_digest_file "$FG_BIN")
fge_context fg_sha256 "$FG_SHA"
candidate=$(fge__git_revision "$REPO_ROOT")
registry="$REPO_ROOT/registries/compatibility_ledger.tsv"
fge_assert_file FG-090-REGISTRY "$registry"
fge_assert_file FG-090-MATRIX "$REPO_ROOT/docs/GIT_COMPATIBILITY_MATRIX.md"
fge_assert_file FG-090-RUST-SRC "$REPO_ROOT/crates/fgit-evidence/src/compat_ledger.rs"
fge_assert_file FG-090-RUST-TEST "$REPO_ROOT/crates/fgit-evidence/tests/compat_ledger.rs"

WORK="$(fge_tempdir release-compat-ledger)"
fge_preserve "$WORK" 'FG-090 original producer logs, generated bundles and planted controls'
campaign="$WORK/campaign"
oracle_root=${FGIT_ORACLE_ROOT:-$HOME/.cache/frankengit/git-oracle}
pin="$oracle_root/installs/git-2.54.0"
fge_phase action
fge_capture fg090-pin env FGIT_ORACLE_ROOT="$oracle_root" "$E2E_ROOT/oracle/oracle.sh" verify git-2.54.0 \
  || fge_die 'FG-090 requires the repository Git 2.54.0 oracle'
fge_context oracle_pin git-2.54.0
# The Tier A reader test inspects checkout metadata. Isolate that invocation
# separately so the producer scripts can each create their own namespace.
unit_rc=0
fge_capture fg090-unit bwrap --die-with-parent --new-session --unshare-all --clearenv \
  --ro-bind /usr /usr --symlink usr/bin /bin --symlink usr/lib /lib --symlink usr/lib64 /lib64 \
  --proc /proc --dev /dev --tmpfs /tmp --ro-bind "$pin" /prefix --ro-bind "$REPO_ROOT" /repo \
  --ro-bind /etc/hosts /etc/hosts --ro-bind /etc/passwd /etc/passwd \
  --setenv PATH /prefix/bin:/prefix/libexec/git-core:/usr/bin:/bin --setenv LC_ALL C \
  --setenv HOME /tmp --setenv GIT_OPTIONAL_LOCKS 0 --chdir /repo -- \
  python3 -B -m unittest scripts/e2e/helpers/test_compat_ledger.py -v || unit_rc=$?
fge_assert_exit FG-090-UNIT-EXIT 0 "$unit_rc" 'Tier A reader binds the exact run and child bytes'

live_rc=0
fge_capture fg090-live python3 -IB "$E2E_ROOT/helpers/compat_ledger.py" \
  --repo-root "$REPO_ROOT" --fg-bin "$FG_BIN" --workdir "$campaign" --oracle-root "$oracle_root" || live_rc=$?
fge_assert_exit FG-090-LIVE-EXIT 0 "$live_rc" 'all real producer runs completed including the seeded refusal'
if (( live_rc != 0 )); then
  fge_die "producer collection failed. Inspect $FGE_LAST_STDERR_FILE"
fi
fge_assert_eq FG-090-NATIVE-BINARY "$FG_SHA" "$(fge_digest_file "$FG_BIN")" \
  'the native ledger uses the same binary as the producer campaign'
for selection in partial regressed withdrawn; do
  native_args=(--profile single-node --revision "$candidate" --receipts "$campaign/$selection"
    --registry "$registry" --out "$campaign/ledger-$selection")
  for operation in generate verify; do
    code=0
    fge_capture "native-$selection-$operation" "$FG_BIN" compat-ledger "$operation" "${native_args[@]}" || code=$?
    fge_assert_exit "FG-090-$selection-$operation" 1 "$code" \
      "native $operation must report blocked rows for the $selection selection"
    fge_assert_contains "FG-090-$selection-$operation-reason" "$FGE_LAST_STDOUT" '"release_gate_blocked"' \
      'a launch failure or a mismatched projection cannot stand in for a blocked release'
  done
done
fge_phase assert
native_rc=0
fge_capture native-rows python3 -IB "$E2E_ROOT/helpers/test_compat_ledger.py" \
  --live "$FG_BIN" "$campaign" "$candidate" || native_rc=$?
fge_assert_exit FG-090-NATIVE-ROWS 0 "$native_rc" \
  'full matrix, real promotions, planted failure, removed evidence, stale pins, zero runs and edited projections'
fge_assert_eq FG-090-CANDIDATE "$candidate" "$(fge__git_revision "$REPO_ROOT")" \
  'producer and consumer checkout revisions agree'
fge_assert_eq FG-090-FINAL-BINARY "$FG_SHA" "$(fge_digest_file "$FG_BIN")" \
  'candidate remained unchanged through verification'
