#!/usr/bin/env bash
# FG-032b requires this root entry point. run_all.sh includes it in the
# default corpus. The exact model-absence terminal lives in fgit-graph's
# d10_lexical_first_no_model_and_disabled_policies_preserve_initial_and_emit_typed_fallback.
# The HTTP terminal here tests budget exhaustion during ranked hydration.
set -euo pipefail
E2E_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
# shellcheck source=scripts/e2e/lib.sh
. "${FGE_LIB:-$E2E_ROOT/lib.sh}"
fge_init search_generation_campaign
fge_kind e2e-binary
fge_context bead frankengit-fg032b-search-evidence-9gd
fge_context scope 'Native index worker restart from replayed pending state, pinned HTTP reads and a synthetic lexical quality corpus.'

fge_phase setup
if [[ ! -f "${FG_BIN:-}" || ! -x "$FG_BIN" ]]; then
  fge_fail FG-032B-BINARY 'set FG_BIN to the prebuilt fg executable'
  exit 1
fi
fge_context fg_digest "$(fge_digest_file "$FG_BIN")"
fge_context fg_revision "${FG_SOURCE:-unspecified}"
oracle="$E2E_ROOT/oracle/oracle.sh"
pin=git-2.54.0
fge_run search-oracle "$oracle" verify "$pin" || true
if [[ "$FGE_LAST_EXIT" == 69 ]]; then
  fge_unsupported FG-032B-ORACLE 'pinned Git oracle unavailable'
  exit 0
fi
fge_assert_exit FG-032B-ORACLE 0 "$FGE_LAST_EXIT"
[[ "$FGE_LAST_EXIT" == 0 ]] || exit 1

work=$(fge_tempdir search-generation)
fge_phase action
for fmt in sha1 sha256; do
  report=$(fge_artifact_path "generation-$fmt.json")
  fge_run_timeout 240 "generation-$fmt" python3 -B "$E2E_ROOT/helpers/search_generation.py" \
    "$FG_BIN" "$oracle" "$pin" "$work/$fmt" "$fmt" "$report" || true
  fge_assert_exit "FG-032B-$fmt" 0 "$FGE_LAST_EXIT" \
    'lost acknowledgement, floor, mixed reads, exact refusals, Initial quality and restart'
  if [[ -s "$report" ]]; then
    fge_artifact "$report" search_generation
  else
    fge_fail "FG-032B-REPORT-$fmt" 'missing generation results'
  fi
done
fge_phase teardown
