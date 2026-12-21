#!/usr/bin/env bash
# Wave 4 Companion Ecosystem E2E Campaign (frankengit-zyut).
# Jointly verifies all four Wave 4 capabilities across SHA-1 & SHA-256 against
# ONE immutable candidate bundle (`fg`, `fgit-authorityd`, `fgit-schema-gen`,
# built D-WEB TS SDK & React 19 reference app):
#   1. rs36: Clustered fgit-authorityd 3-node failover + WAL rejoin + fg doctor parity
#   2. pj3v: Opt-in cross-repo dedup tenant isolation + >=40% savings + GC + git-2.54.0 fsck --strict
#   3. tapj: D-WEB TS SDK + React 19 reference app live Chrome browser E2E
#   4. ckw6: Policy-gated autonomous merge adversarial revocation/target-move race suite
set -euo pipefail

E2E_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
REPO_ROOT="$(cd "$E2E_ROOT/../.." && pwd -P)"

# shellcheck source=../../lib.sh
. "${FGE_LIB:-$E2E_ROOT/lib.sh}"

fge_init ecosystem-wave4-companion
fge_kind e2e-binary
fge_context bead frankengit-zyut
fge_context helper_runtime python3
fge_context evidence_class e2e_binary_wave4_ecosystem_companion
fge_context non_claim 'Jointly verifies Wave 4 ecosystem capabilities (rs36 clustered fgit-authorityd failover, pj3v opt-in cross-repo dedup + GC, tapj D-WEB TS SDK/React live Chrome E2E, and ckw6 autonomous merge revocation/target-move races) across SHA-1 and SHA-256 on one loopback candidate bundle; does not claim multi-region WAN consensus or peer mTLS while TlsTransportNotAdmitted holds.'

fge_phase setup
FG_BIN="${FG_BIN:-}"
AUTHORITYD_BIN="${AUTHORITYD_BIN:-}"
SCHEMA_GEN_BIN="${SCHEMA_GEN_BIN:-}"

if [ -z "$FG_BIN" ] && [ -n "${CARGO_TARGET_DIR:-}" ] && [ -x "${CARGO_TARGET_DIR}/debug/fg" ]; then
  FG_BIN="${CARGO_TARGET_DIR}/debug/fg"
fi
if [ -z "$AUTHORITYD_BIN" ] && [ -n "${CARGO_TARGET_DIR:-}" ] && [ -x "${CARGO_TARGET_DIR}/debug/fgit-authorityd" ]; then
  AUTHORITYD_BIN="${CARGO_TARGET_DIR}/debug/fgit-authorityd"
fi
if [ -z "$SCHEMA_GEN_BIN" ] && [ -n "${CARGO_TARGET_DIR:-}" ] && [ -x "${CARGO_TARGET_DIR}/debug/fgit-schema-gen" ]; then
  SCHEMA_GEN_BIN="${CARGO_TARGET_DIR}/debug/fgit-schema-gen"
fi

CHROME="${FGE_CHROME:-$(command -v google-chrome || command -v google-chrome-stable || command -v chromium || true)}"
NODE="${FGE_NODE:-$(command -v node || true)}"
BUN="${FGE_BUN:-$(command -v bun || true)}"
TSC="${FGE_TSC:-$(command -v tsc || true)}"

fge_assert_cmd ZYUT-001 'FG_BIN names a prebuilt executable fg binary' \
  test -n "$FG_BIN" -a -x "$FG_BIN"
fge_assert_cmd ZYUT-002 'AUTHORITYD_BIN names a prebuilt executable fgit-authorityd binary' \
  test -n "$AUTHORITYD_BIN" -a -x "$AUTHORITYD_BIN"
fge_assert_cmd ZYUT-003 'SCHEMA_GEN_BIN names a prebuilt executable fgit-schema-gen binary' \
  test -n "$SCHEMA_GEN_BIN" -a -x "$SCHEMA_GEN_BIN"
fge_assert_cmd ZYUT-004 'Chrome, Node, Bun, tsc, and python3 are available for live D-WEB browser verification' \
  bash -c 'test -x "$1" && test -x "$2" && test -x "$3" && test -x "$4" && command -v python3 >/dev/null' \
    _ "$CHROME" "$NODE" "$BUN" "$TSC"
fge_assert_cmd ZYUT-005 'wave4_ecosystem_companion fail-closed driver unit tests pass' \
  env PYTHONDONTWRITEBYTECODE=1 python3 -IB "$REPO_ROOT/scripts/e2e/helpers/test_wave4_ecosystem_companion.py"

fge_context fg_digest "$(fge_digest_file "$FG_BIN")"
fge_context authorityd_digest "$(fge_digest_file "$AUTHORITYD_BIN")"

WORK="$(fge_tempdir ecosystem-wave4-companion)"
SUMMARY_REL="wave4_ecosystem_summary.json"
NDJSON_REL="wave4_ecosystem_receipts.ndjson"
SUMMARY_JSON="${FGE_ARTIFACT_DIR}/${SUMMARY_REL}"
NDJSON_LOG="${FGE_ARTIFACT_DIR}/${NDJSON_REL}"

fge_phase action
fge_run_timeout 900 wave4-ecosystem-driver \
  env PYTHONDONTWRITEBYTECODE=1 python3 -IB "$REPO_ROOT/scripts/e2e/helpers/wave4_ecosystem_companion.py" \
    --repo-root "$REPO_ROOT" \
    --fg "$FG_BIN" \
    --authorityd "$AUTHORITYD_BIN" \
    --schema-gen "$SCHEMA_GEN_BIN" \
    --chrome "$CHROME" \
    --node "$NODE" \
    --bun "$BUN" \
    --tsc "$TSC" \
    --work "$WORK/run" \
    --summary "$SUMMARY_JSON" \
    --ndjson "$NDJSON_LOG" || true
DRIVER_RC=$FGE_LAST_EXIT

if [ -f "$SUMMARY_JSON" ]; then
  fge_artifact "$SUMMARY_REL" wave4_ecosystem_summary
fi
if [ -f "$NDJSON_LOG" ]; then
  fge_artifact "$NDJSON_REL" wave4_ecosystem_receipts
fi

fge_phase assert
fge_assert_exit ZYUT-006 0 "$DRIVER_RC" \
  'Wave 4 ecosystem campaign verified rs36 failover, pj3v cross-repo dedup + GC, tapj D-WEB live Chrome E2E, and ckw6 autonomous merge revocation races across SHA-1 & SHA-256'
fge_assert_file ZYUT-007 "$SUMMARY_JSON" 'wave4_ecosystem_summary.json artifact emitted'
fge_assert_file ZYUT-008 "$NDJSON_LOG" 'wave4_ecosystem_receipts.ndjson artifact emitted'
fge_assert_cmd ZYUT-009 'summary passes strict fail-closed campaign validator with zero binary drift, zero browser errors, and zero orphans' \
  env PYTHONDONTWRITEBYTECODE=1 python3 -IB -c '
import json, pathlib, sys
sys.path.insert(0, str(pathlib.Path(sys.argv[1]).resolve()))
import wave4_ecosystem_companion as drv
drv.validate_summary(json.loads(pathlib.Path(sys.argv[2]).read_text(encoding="utf-8")))
' "$REPO_ROOT/scripts/e2e/helpers" "$SUMMARY_JSON"

fge_phase teardown
fge_note wave4-ecosystem-complete 'Completed Wave 4 Companion Ecosystem E2E Campaign (rs36 + pj3v + tapj + ckw6) across SHA-1 and SHA-256.'
