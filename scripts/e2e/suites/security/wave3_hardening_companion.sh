#!/usr/bin/env bash
# Wave 3 Security, Formal & Adversarial Companion E2E Campaign (`frankengit-89ax`).
#
# Jointly verifies ALL SIX Wave 3 hardening capabilities on ONE immutable
# prebuilt candidate bundle (`fg`, `fg-mcp`, `fgit-benchmark`,
# `fgit-proof-bridge-gen`) across SHA-1 and SHA-256 against pinned `git-2.54.0`
# and pinned `leanprover/lean4:v4.32.0`:
#   1. `6e92` — `sha1dc` SHAttered/SHA-mbles loose/trailer/delta collision refusal
#   2. `h12z` — ATP `Noise_IK`/`XChaCha20-Poly1305` AEAD + Merkle anti-pollution
#   3. `15zs` — Anytime-valid Ramdas e-process performance gate (A/A + planted A/B + fallback)
#   4. `3wzm` — Lean 4 `HIST-06..08` + DPOR + 3 planted mutants + stale-bridge guard
#   5. `6f16` — Live `fgit-graph::refinement` permutation & cross-tenant non-interference
#   6. `8j8t` — Live `fgit-runner::output_store` capsule integrity & fork isolation
#
# Usage:
#   FG_BIN=/abs/path/to/fg FG_MCP_BIN=/abs/path/to/fg-mcp \
#   FG_BENCH_BIN=/abs/path/to/fgit-benchmark \
#   FGIT_PROOF_BRIDGE_BIN=/abs/path/to/fgit-proof-bridge-gen \
#   FGIT_ORACLE_ROOT=/abs/path/to/oracle-root \
#     bash scripts/e2e/suites/security/wave3_hardening_companion.sh
set -euo pipefail

E2E_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
REPO_ROOT="$(cd "$E2E_ROOT/../.." && pwd -P)"
# shellcheck source=../../lib.sh
. "${FGE_LIB:-$E2E_ROOT/lib.sh}"

fge_init security-wave3-hardening-companion
fge_kind e2e-binary
fge_context bead frankengit-89ax
fge_context helper_runtime python3
fge_context evidence_class e2e_binary_wave3_hardening_companion
fge_context non_claim 'Jointly verifies single-node Wave 3 sha1dc collision refusal, authenticated ATP Noise_IK/XChaCha20-Poly1305 + Merkle anti-pollution, anytime-valid integer e-process gates, Lean 4.32.0 HIST-06..08 + DPOR + stale-bridge refusal, live fgit-graph::refinement non-interference, and fgit-runner::output_store capsule custody on ONE immutable candidate bundle across SHA-1 and SHA-256; does not claim external HSM custody or multi-region replication.'

fge_phase setup
FG_BIN="${FG_BIN:-}"
FG_MCP_BIN="${FG_MCP_BIN:-}"
FG_BENCH_BIN="${FG_BENCH_BIN:-}"
FGIT_PROOF_BRIDGE_BIN="${FGIT_PROOF_BRIDGE_BIN:-}"
ORACLE_ROOT="${FGIT_ORACLE_ROOT:-}"

if [ -z "$FG_BIN" ] && [ -n "${CARGO_TARGET_DIR:-}" ] && [ -x "${CARGO_TARGET_DIR}/debug/fg" ]; then
  FG_BIN="${CARGO_TARGET_DIR}/debug/fg"
fi
if [ -z "$FG_MCP_BIN" ] && [ -n "$FG_BIN" ] && [ -x "$(dirname "$FG_BIN")/fg-mcp" ]; then
  FG_MCP_BIN="$(dirname "$FG_BIN")/fg-mcp"
fi
if [ -z "$FG_BENCH_BIN" ] && [ -n "$FG_BIN" ] && [ -x "$(dirname "$FG_BIN")/fgit-benchmark" ]; then
  FG_BENCH_BIN="$(dirname "$FG_BIN")/fgit-benchmark"
fi
if [ -z "$FGIT_PROOF_BRIDGE_BIN" ] && [ -n "$FG_BIN" ] && [ -x "$(dirname "$FG_BIN")/fgit-proof-bridge-gen" ]; then
  FGIT_PROOF_BRIDGE_BIN="$(dirname "$FG_BIN")/fgit-proof-bridge-gen"
fi

fge_assert_cmd W3-001 'FG_BIN names a prebuilt executable fg binary' test -n "$FG_BIN" -a -x "$FG_BIN"
fge_assert_cmd W3-002 'FG_MCP_BIN names a prebuilt executable fg-mcp binary' test -n "$FG_MCP_BIN" -a -x "$FG_MCP_BIN"
fge_assert_cmd W3-003 'FG_BENCH_BIN names a prebuilt executable fgit-benchmark binary' test -n "$FG_BENCH_BIN" -a -x "$FG_BENCH_BIN"
fge_assert_cmd W3-004 'FGIT_PROOF_BRIDGE_BIN names a prebuilt executable proof-bridge binary' test -n "$FGIT_PROOF_BRIDGE_BIN" -a -x "$FGIT_PROOF_BRIDGE_BIN"
fge_assert_cmd W3-005 'python3 and pinned git-2.54.0 oracle verify cleanly' \
  bash -c 'command -v python3 >/dev/null && bash "$1" verify git-2.54.0 >/dev/null' \
  _ "$REPO_ROOT/scripts/e2e/oracle/oracle.sh"
fge_assert_cmd W3-006 'Wave 3 companion driver fail-closed unit tests pass' \
  env PYTHONDONTWRITEBYTECODE=1 python3 -IB "$REPO_ROOT/scripts/e2e/helpers/test_wave3_hardening_companion.py"

fge_context fg_digest "$(fge_digest_file "$FG_BIN")"
fge_context fg_mcp_digest "$(fge_digest_file "$FG_MCP_BIN")"
fge_context fgit_benchmark_digest "$(fge_digest_file "$FG_BENCH_BIN")"
fge_context fgit_proof_bridge_digest "$(fge_digest_file "$FGIT_PROOF_BRIDGE_BIN")"

WORK="$(fge_tempdir security-wave3-hardening-companion)"
SUMMARY_REL="wave3_hardening_companion_summary.json"
NDJSON_REL="wave3_hardening_companion_receipts.ndjson"
SUMMARY_JSON="${FGE_ARTIFACT_DIR}/${SUMMARY_REL}"
NDJSON_LOG="${FGE_ARTIFACT_DIR}/${NDJSON_REL}"

EXTRA_ARGS=()
if [ -n "$ORACLE_ROOT" ]; then
  EXTRA_ARGS+=(--oracle-root "$ORACLE_ROOT")
fi
if [ -n "${CARGO_TARGET_DIR:-}" ]; then
  EXTRA_ARGS+=(--cargo-target-dir "$CARGO_TARGET_DIR")
fi

fge_phase action
fge_run_timeout 900 wave3-hardening-driver \
  env PYTHONDONTWRITEBYTECODE=1 python3 -IB "$REPO_ROOT/scripts/e2e/helpers/wave3_hardening_companion.py" \
    --repo-root "$REPO_ROOT" \
    --fg "$FG_BIN" \
    --fg-mcp "$FG_MCP_BIN" \
    --fgit-benchmark "$FG_BENCH_BIN" \
    --proof-bridge "$FGIT_PROOF_BRIDGE_BIN" \
    --work "$WORK/run" \
    --summary "$SUMMARY_JSON" \
    --ndjson "$NDJSON_LOG" \
    "${EXTRA_ARGS[@]}" || true
DRIVER_RC=$FGE_LAST_EXIT

if [ -f "$SUMMARY_JSON" ]; then
  fge_artifact "$SUMMARY_REL" wave3_hardening_companion_summary
fi
if [ -f "$NDJSON_LOG" ]; then
  fge_artifact "$NDJSON_REL" wave3_hardening_companion_receipts
fi

fge_phase assert
fge_assert_exit W3-007 0 "$DRIVER_RC" \
  'Wave 3 companion verified all 6 hardening stages (6e92, h12z, 15zs, 3wzm, 6f16, 8j8t) across SHA-1 & SHA-256 on one immutable bundle'
fge_assert_file W3-008 "$SUMMARY_JSON" 'wave3_hardening_companion_summary.json artifact emitted'
fge_assert_file W3-009 "$NDJSON_LOG" 'wave3_hardening_companion_receipts.ndjson artifact emitted'
fge_assert_cmd W3-010 'summary passes strict fail-closed Wave 3 validator with zero orphans and zero binary drift' \
  env PYTHONDONTWRITEBYTECODE=1 python3 -IB -c '
import json, pathlib, sys
sys.path.insert(0, str(pathlib.Path(sys.argv[1]).resolve()))
import wave3_hardening_companion as drv
drv.validate_wave3_summary(json.loads(pathlib.Path(sys.argv[2]).read_text(encoding="utf-8")))
' "$REPO_ROOT/scripts/e2e/helpers" "$SUMMARY_JSON"

fge_phase teardown
fge_note wave3-hardening-complete 'Completed Wave 3 Security, Formal & Adversarial Companion Campaign (6e92, h12z, 15zs, 3wzm, 6f16, 8j8t) on ONE immutable candidate bundle across SHA-1 and SHA-256.'
