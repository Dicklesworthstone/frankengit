#!/usr/bin/env bash
# Consumer: the constitution/release verifier. Observed defect: the pinned
# Cargo run/stdout layout was invisible even after a real build. Retire this
# layout-specific cell when the supported Cargo layouts are superseded.
set -euo pipefail
E2E_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
. "$E2E_ROOT/lib.sh"
fge_init native-linkage-observation
fge_context helper_runtime python3
fge_kind cargo-test-wrapper
fge_context bead frankengit-audit-native-linkage-l0xt
fge_context non_claim 'cached build-script inspection is not a current release attestation'

fge_phase setup
CARGO_TARGET_DIR="$(fge_tempdir native-linkage-target)"
export CARGO_TARGET_DIR
EMPTY_TARGET_DIR="$(fge_tempdir native-linkage-empty)"
export CARGO_NET_OFFLINE=true
export FGIT_LINKAGE_PROFILE=debug
unset CARGO_BUILD_TARGET

# Build real admitted dependencies in the private target. No fixture build.rs
# or production registry relaxation supplies the positive result.
fge_capture dependency-build cargo check --locked -p fgit-object-store -p fgit-authority-fsqlite || true
fge_assert_exit FG-AUDIT-LINKAGE-001 0 "$FGE_LAST_EXIT" 'real dependencies compile in a fresh private target'
CHECKER="${FGIT_REGISTRY_CHECK_BIN:-}"
if [[ -z "$CHECKER" ]]; then
  fge_capture checker-build bash -c '
    set -euo pipefail
    cd "$1"
    # shellcheck source=/dev/null
    . "$1/scripts/verify_native_tools.sh"
    verified_tool_path fgit-registry-check fgit-registry-check
  ' _ "$(cd "$E2E_ROOT/../.." && pwd -P)" || true
  fge_assert_exit FG-AUDIT-LINKAGE-002 0 "$FGE_LAST_EXIT" 'the assessed checker binary builds'
  CHECKER="$(tail -n 1 "$FGE_LAST_STDOUT_FILE" | tr -d '\r\n')"
fi

fge_phase action
# Unbuilt empty target directory MUST fail closed under --require-observed-linkage.
fge_capture empty-target-strict env CARGO_TARGET_DIR="$EMPTY_TARGET_DIR" \
  "$CHECKER" constitution --require-observed-linkage || true
fge_assert_exit FG-AUDIT-LINKAGE-002B 1 "$FGE_LAST_EXIT" \
  'unbuilt target directory fails closed under --require-observed-linkage'
fge_assert_contains FG-AUDIT-LINKAGE-002C "$(cat "$FGE_LAST_STDOUT_FILE" "$FGE_LAST_STDERR_FILE")" \
  'IncompleteObservedLinkage' 'unbuilt refusal emits IncompleteObservedLinkage'

fge_capture current-observation "$CHECKER" constitution --require-observed-linkage || true
fge_assert_exit FG-AUDIT-LINKAGE-003 0 "$FGE_LAST_EXIT" 'the admitted dependency graph satisfies constitution with --require-observed-linkage'
fge_assert_contains FG-AUDIT-LINKAGE-004 "$(cat "$FGE_LAST_STDOUT_FILE" "$FGE_LAST_STDERR_FILE")" \
  'native-linkage policy evaluated against cached build-script observations' \
  'actual build output reaches linkage policy evaluation'

# AC 6 (frankengit-strict-linkage-in-release-lanes-p8ei0): verify one NDJSON line
# per enabled build script carrying crate, version, linked_item, policy_row, verdict,
# with DEP-262 (psm -> psm_s) allowed and DEP-181 (blake3 -> none) allowed.
fge_capture current-ndjson-check python3 - "$FGE_LAST_STDERR_FILE" <<'PY' || true
import json, sys
lines = [l for l in open(sys.argv[1], encoding="utf-8").read().splitlines() if l.startswith('{"type":"native_linkage_build_script"')]
assert lines, "expected native_linkage_build_script NDJSON lines on stderr"
seen = {}
for line in lines:
    rec = json.loads(line)
    for key in ("crate", "version", "linked_item", "policy_row", "verdict"):
        assert isinstance(rec.get(key), str) and rec[key], f"missing {key} in {rec}"
    assert rec["crate"] not in seen, f"duplicate NDJSON line for {rec['crate']}"
    seen[rec["crate"]] = rec
assert "psm" in seen and seen["psm"]["policy_row"] == "DEP-262" and seen["psm"]["verdict"] == "allowed", seen.get("psm")
assert "rustc-link-lib=static=psm_s" in seen["psm"]["linked_item"], seen["psm"]
assert "blake3" in seen and seen["blake3"]["policy_row"] == "DEP-181" and seen["blake3"]["verdict"] == "allowed", seen.get("blake3")
assert seen["blake3"]["linked_item"] == "none", seen["blake3"]
print(f"ndjson_build_scripts={len(seen)}")
PY
fge_assert_exit FG-AUDIT-LINKAGE-004B 0 "$FGE_LAST_EXIT" \
  'NDJSON log emits one valid line per build script with DEP-262 (psm) and DEP-181 (blake3) allowed'

# Only this suite's private output is altered. The parser and policy are the
# production implementation, and the original positive case precedes it.
find_build_output() {
  local pkg=$1
  python3 - "$CARGO_TARGET_DIR" "$pkg" <<'PY'
import pathlib, sys
root = pathlib.Path(sys.argv[1]) / 'debug' / 'build'
pkg = sys.argv[2]
paths = sorted(root.glob(f'{pkg}/*/run/stdout'))
paths += sorted(root.glob(f'{pkg}/*/output'))
paths += sorted(root.glob(f'{pkg}-*/output'))
if not paths:
    raise SystemExit(f'real {pkg} build-script output was not produced')
print(paths[0])
PY
}

OUTPUT=$(find_build_output crc32c)
ORIG_CRC=$(fge_tempdir crc32c-backup)/output
cp "$OUTPUT" "$ORIG_CRC"
printf '\ncargo::rustc-link-lib=static=fgit_planted_foreign_engine\n' >> "$OUTPUT"
fge_capture forbidden-observation "$CHECKER" constitution --require-observed-linkage || true
fge_assert_exit FG-AUDIT-LINKAGE-005 1 "$FGE_LAST_EXIT" 'a forbidden emission from the same enabled package is refused'
fge_assert_contains FG-AUDIT-LINKAGE-006 "$(cat "$FGE_LAST_STDOUT_FILE" "$FGE_LAST_STDERR_FILE")" \
  'fgit_planted_foreign_engine' 'the refusal identifies the planted foreign linkage'
cp "$ORIG_CRC" "$OUTPUT"

# Planted blake3 pure-Rust override breach MUST fail closed under exhaustive FfiPolicy.
BLAKE3_OUT=$(find_build_output blake3)
ORIG_BLAKE3=$(fge_tempdir blake3-backup)/output
cp "$BLAKE3_OUT" "$ORIG_BLAKE3"
printf '\ncargo::rustc-link-lib=static=blake3_c\n' >> "$BLAKE3_OUT"
fge_capture blake3-forbidden "$CHECKER" constitution --require-observed-linkage || true
fge_assert_exit FG-AUDIT-LINKAGE-007 1 "$FGE_LAST_EXIT" 'blake3 native C link emission fails closed'
fge_assert_contains FG-AUDIT-LINKAGE-008 "$(cat "$FGE_LAST_STDOUT_FILE" "$FGE_LAST_STDERR_FILE")" \
  'blake3_c' 'blake3 refusal identifies planted static C library'
fge_assert_contains FG-AUDIT-LINKAGE-009 "$(cat "$FGE_LAST_STDOUT_FILE" "$FGE_LAST_STDERR_FILE")" \
  'FORBIDDEN_NATIVE_LINKAGE' 'blake3 refusal carries structured FORBIDDEN_NATIVE_LINKAGE code'
fge_capture blake3-refused-ndjson python3 - "$FGE_LAST_STDERR_FILE" <<'PY' || true
import json, sys
lines = [l for l in open(sys.argv[1], encoding="utf-8").read().splitlines() if l.startswith('{"type":"native_linkage_build_script"')]
blake = next((json.loads(l) for l in lines if json.loads(l)["crate"] == "blake3"), None)
assert blake is not None and blake["verdict"] == "refused" and "blake3_c" in blake["linked_item"], blake
PY
fge_assert_exit FG-AUDIT-LINKAGE-009B 0 "$FGE_LAST_EXIT" \
  'planted forbidden blake3 linkage emits refused NDJSON line naming crate and linked_item'

# Truncated mid-line output (simulating SIGKILL mid-build) fails closed with IncompleteObservedLinkage.
printf 'cargo:rustc-link-lib=static=partial_sigkill' > "$BLAKE3_OUT"
fge_capture truncated-observation "$CHECKER" constitution --require-observed-linkage || true
fge_assert_exit FG-AUDIT-LINKAGE-010 1 "$FGE_LAST_EXIT" 'truncated build-script output fails closed'
fge_assert_contains FG-AUDIT-LINKAGE-011 "$(cat "$FGE_LAST_STDOUT_FILE" "$FGE_LAST_STDERR_FILE")" \
  'IncompleteObservedLinkage' 'truncated output emits typed IncompleteObservedLinkage diagnostic'
cp "$ORIG_BLAKE3" "$BLAKE3_OUT"
fge_phase assert
