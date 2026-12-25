#!/usr/bin/env bash
# Real-browser E2E suite for frankengit-tapj (Plan §47 D-WEB / ADR-0013):
#   1. Schema-to-TypeScript SDK drift gate (`fgit-schema-gen check`).
#   2. Strict TypeScript typecheck (`tsc --noEmit`) + unit tests (`bun test`) on `web/sdk`.
#   3. Strict TypeScript typecheck on `web/react-reference`.
#   4. Real Google Chrome driving the React 19 reference app against live
#      `fg serve-http` in BOTH SHA-1 and SHA-256 (unauthorized 401 refusal,
#      tree/blob browse + RepositoryAuthorityHead watermark, offline WebCrypto
#      Merkle + native Git verified-blob acceptance & bit-flip tamper rejection,
#      issue open + dropped reply + browser reload + identical-key idempotent
#      retry, and API schema_version mismatch read-only fallback).
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../../.." && pwd)"
# shellcheck source=../../lib.sh
source "$REPO_ROOT/scripts/e2e/lib.sh"

fge_init suites-browser-react_reference_client
fge_cargo_target
fge_kind real-browser
fge_context bead "frankengit-tapj"
fge_context helper_runtime python3
fge_context evidence_class "e2e_binary_real_browser"
fge_context git_sha "$(fge__git_revision "$REPO_ROOT")"
fge_context non_claim "Exercises generated TS SDK + React 19 reference client in real headless Chrome against live loopback fg serve-http (SHA-1 & SHA-256); does not claim full multi-tenant internet deployment."

HELPER="$REPO_ROOT/scripts/e2e/helpers/react_reference_e2e.py"
WORK_DIR="$(fge_tempdir tapj-react-ref)"
REPORT_JSON="$WORK_DIR/react_reference_report.json"

fge_phase setup
FG_BIN="${FG_BIN:-}"
if [[ -z "$FG_BIN" && -n "${CARGO_TARGET_DIR:-}" && -x "$CARGO_TARGET_DIR/debug/fg" ]]; then
  FG_BIN="$CARGO_TARGET_DIR/debug/fg"
fi
fge_assert_cmd TAPJ-SETUP-001 "FG_BIN names an executable prebuilt fg binary" \
  bash -c 'test -n "$1" && test -x "$1"' _ "$FG_BIN"

CHROME="${FGE_CHROME:-$(command -v google-chrome || command -v google-chrome-stable || command -v chromium || true)}"
NODE="${FGE_NODE:-$(command -v node || true)}"
BUN="${FGE_BUN:-$(command -v bun || true)}"
TSC="${FGE_TSC:-$(command -v tsc || true)}"

if [[ -z "$CHROME" || -z "$NODE" || -z "$BUN" || -z "$TSC" ]]; then
  fge_skip TAPJ-SETUP-002 "Chrome, Node, Bun, or tsc not installed in this environment"
  exit 0
fi
fge_context browser "$("$CHROME" --version 2>&1 | head -1)"

# Refuse before building if web or React reference packages are missing or mislinked
# (e.g. a symlink whose resolved directory is not named `node_modules`, which breaks
# transitive `react-dom` -> `react`/`scheduler` resolution in Bun).
WEB_PW_DIR="$REPO_ROOT/web/node_modules/playwright-core"
REACT_NM="$REPO_ROOT/web/react-reference/node_modules"
REACT_NM_REAL=""
if [[ -e "$REACT_NM" ]]; then
  REACT_NM_REAL="$(cd "$REACT_NM" 2>/dev/null && pwd -P || true)"
fi
if [[ ! -d "$WEB_PW_DIR" ]] \
  || [[ ! -d "$REACT_NM/react" ]] \
  || [[ ! -d "$REACT_NM/react-dom" ]] \
  || [[ ! -d "$REACT_NM/scheduler" ]] \
  || [[ "$(basename "${REACT_NM_REAL:-invalid}")" != "node_modules" ]]; then
  fge_fail TAPJ-SETUP-DEPS \
    "Missing or mislinked web/react-reference dependencies (need web/node_modules/playwright-core and web/react-reference/node_modules resolving to a real 'node_modules' directory with react, react-dom, and scheduler). Install them with: web/scripts/site.sh setup"
  exit 1
fi
fge_pass TAPJ-SETUP-DEPS "web and web/react-reference dependencies are installed and properly linked"

SCHEMA_GEN_BIN="${FGIT_SCHEMA_GEN_BIN:-}"
if [[ -z "$SCHEMA_GEN_BIN" ]]; then
  for candidate in \
    "$(dirname "$FG_BIN")/fgit-schema-gen" \
    "${CARGO_TARGET_DIR:-}/debug/fgit-schema-gen" \
    "${CARGO_TARGET_DIR:-}/release/fgit-schema-gen"; do
    if [[ -n "$candidate" && -x "$candidate" ]]; then
      SCHEMA_GEN_BIN="$candidate"
      break
    fi
  done
fi

fge_phase action
if [[ -n "$SCHEMA_GEN_BIN" && -x "$SCHEMA_GEN_BIN" ]]; then
  fge_run_timeout 60 schema-ts-drift-gate \
    "$SCHEMA_GEN_BIN" check "$REPO_ROOT/crates/fgit-schema/generated" --workspace-root "$REPO_ROOT" || true
else
  fge_run_timeout "${TAPJ_SCHEMA_BUILD_TIMEOUT:-600}" schema-ts-drift-gate \
    cargo run --offline --locked -p fgit-schema --bin fgit-schema-gen -- check "$REPO_ROOT/crates/fgit-schema/generated" --workspace-root "$REPO_ROOT" || true
fi
fge_assert_exit TAPJ-SCHEMA-001 0 "$FGE_LAST_EXIT" \
  "fgit-schema-gen check confirms web/sdk/generated is byte-identical to canonical descriptors"

fge_run_timeout 60 sdk-tsc-and-unit \
  bash -c 'cd "$1" && tsc --noEmit && bun test' _ "$REPO_ROOT/web/sdk" || true
fge_assert_exit TAPJ-SDK-001 0 "$FGE_LAST_EXIT" \
  "web/sdk passes strict tsc --noEmit and bun unit tests"

fge_run_timeout 60 react-ref-tsc \
  bash -c 'cd "$1" && tsc --noEmit' _ "$REPO_ROOT/web/react-reference" || true
fge_assert_exit TAPJ-REACT-001 0 "$FGE_LAST_EXIT" \
  "web/react-reference passes strict tsc --noEmit"

fge_run_timeout 300 real-browser-e2e \
  python3 "$HELPER" \
    --fg "$FG_BIN" \
    --chrome "$CHROME" \
    --node "$NODE" \
    --repo-root "$REPO_ROOT" \
    --work-dir "$WORK_DIR/live" \
    --report-out "$REPORT_JSON" || true
fge_assert_exit TAPJ-BROWSER-001 0 "$FGE_LAST_EXIT" \
  "Real Chrome + React 19 reference app passes full SHA-1 & SHA-256 live fg serve-http suite"

fge_artifact "$REPORT_JSON" json

fge_phase assert
fge_assert_cmd TAPJ-ASSERT-001 "Structured report confirms SHA-1 & SHA-256 offline proof verification, tamper rejection, reload recovery, read-only fallback, zero page errors, zero orphans" \
  python3 -c '
import json, sys
r = json.load(open(sys.argv[1]))
assert r["passed"] is True
assert r["orphans"] == []
assert r["obligations_outstanding"] == 0
fmts = {f["format"] for f in r["formats"]}
assert fmts == {"sha1", "sha256"}, fmts
for f in r["formats"]:
    b = f["browser"]
    assert f["server_drained_exit"] == 0
    assert b["passed"] is True
    assert b["issueCountAfterReloadRetry"] == 1
    assert b["readOnlyFallbackActive"] is True
    assert b["pageErrors"] == []
    assert b["unhandledRejections"] == []
' "$REPORT_JSON"
