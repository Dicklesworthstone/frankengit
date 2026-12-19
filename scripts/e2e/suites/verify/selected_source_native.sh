#!/usr/bin/env bash
# Actual source-package CLI/API and native HTTP/proof consumers, no Cargo build.
set -euo pipefail
E2E_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
ROOT="$(cd "$E2E_ROOT/../.." && pwd -P)"
. "${FGE_LIB:-$E2E_ROOT/lib.sh}"
fge_init selected-source-native
fge_kind e2e-binary
fge_context bead frankengit-root-doctrine-x2mv.4.59
fge_context non_claim 'One operator entrypoint with a supplied binary, four peer/provider controls and ten native scenarios. Six scenarios use native Unicode search. No Rust build, independent search oracle, retained authority proof or full operator qualification.'
fge_phase setup
FG_BIN="${FG_BIN:-}"
NODE="${FGE_NODE:-$(command -v node || true)}"
fge_assert_cmd NATIVE-PACKAGE-001 'FG_BIN is a supplied executable' test -x "$FG_BIN"
[[ "$FG_BIN" = /* && -x "$FG_BIN" && -x "$NODE" ]] || fge_die 'Absolute qualified FG_BIN and pinned Node are required'
fge_assert_eq NATIVE-PACKAGE-002 "v$(cat "$ROOT/tests/node-version")" "$("$NODE" --version)" 'Node matches the repository pin'
[[ "$("$NODE" --version)" = "v$(cat "$ROOT/tests/node-version")" ]] || fge_die 'Node version differs from the repository pin'
fge_context fg_digest "$(fge_digest_file "$FG_BIN")"
WORK="$(fge_tempdir native-package)"
# Source-package custody deliberately refuses symlink aliases, including a
# configured artifact root. Give its private fixtures the canonical directory.
WORK="$(cd "$WORK" && pwd -P)"
fge_phase action
FGE_MAX_CAPTURE=16384 fge_capture native-package-tap fge_run_timeout 480 native-package env FG_NATIVE_BIN="$FG_BIN" TMPDIR="$WORK" \
  "$NODE" --test --test-reporter=tap "$ROOT/scripts/tests/source_package_native.test.mjs" || true
RC=$FGE_LAST_EXIT
# Check the complete TAP stream even when retained fixture paths make the
# diagnostic preview longer than the inline capture limit.
OUTPUT=$FGE_LAST_STDOUT_FILE
fge_phase assert
fge_assert_eq NATIVE-PACKAGE-003 0 "$RC" 'Actual native capture/refusal/cancellation scenarios and owned server drains complete'
tap_count() {
  local marker key value rest
  while read -r marker key value rest; do
    if [[ $marker == '#' && $key == "$1" && -n $value && -z $rest ]]; then printf '%s\n' "$value"; fi
  done < "$OUTPUT"
}
fge_assert_eq NATIVE-PACKAGE-004 14 "$(tap_count pass)" 'All fourteen declared scenarios passed'
fge_assert_eq NATIVE-PACKAGE-005 0 "$(tap_count fail)" 'No test scenario failed'
fge_assert_eq NATIVE-PACKAGE-006 0 "$(tap_count skipped)" 'Every native scenario executed'
require_case() {
  local passed=0 line
  while IFS= read -r line; do
    if [[ $line =~ ^ok\ [0-9]+\ -\ (.*)$ && ${BASH_REMATCH[1]} == "$2" ]]; then
      passed=$((passed + 1))
    fi
  done < "$OUTPUT"
  fge_assert_eq "$1" 1 "$passed" "$2"
}
require_case NATIVE-PACKAGE-007 'sha1: real native proofs gate package publication and offline interchange'
require_case NATIVE-PACKAGE-008 'sha256: real native proofs gate package publication and offline interchange'
require_case NATIVE-PACKAGE-009 'sha1: real native proofs capture non-UTF-8 branch bytes'
require_case NATIVE-PACKAGE-010 'sha256: real native proofs capture non-UTF-8 branch bytes'
require_case NATIVE-PACKAGE-011 'sha1: real partial Unicode context binds package and byte proof'
require_case NATIVE-PACKAGE-012 'sha256: real partial Unicode context binds package and byte proof'
require_case NATIVE-PACKAGE-013 'native capture requires an independent head before any source request'
require_case NATIVE-PACKAGE-014 'native capture refuses unsupported URL and proof-call budget before network'
require_case NATIVE-PACKAGE-015 'successful wrong provider cannot substitute an empty-file native receipt'
require_case NATIVE-PACKAGE-016 'unknown scratch from an explicit stand-in is retained and reported'
fge_assert_eq NATIVE-PACKAGE-017 14 "$(tap_count tests)" 'Exactly fourteen declared tests were discovered'
require_case NATIVE-PACKAGE-018 'sha1: a real issue write allows explicit Initial reuse and keeps navigation current'
require_case NATIVE-PACKAGE-019 'sha256: a real issue write allows explicit Initial reuse and keeps navigation current'
require_case NATIVE-PACKAGE-020 'sha1: native Unicode verification and package capture cross the maximum blob page'
require_case NATIVE-PACKAGE-021 'sha256: native Unicode verification and package capture cross the maximum blob page'
