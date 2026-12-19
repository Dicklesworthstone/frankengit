#!/usr/bin/env bash
# e2e: automated live-forge pre-deploy / post-deploy qualification & dogfood
# health gate (`frankengit-znx5`).
#
# Drives the real prebuilt `fg` binary, real `bun` + `web/src/viewer/generate.ts`
# + `recovery_probe.ts`, real `fg doctor --installation --json` (7/7 checks),
# and the pinned, digest-verified upstream Git oracle (`git-2.54.0`) across BOTH
# SHA-1 and SHA-256 in hermetic scratch directories. Never mutates live host
# services, `/data/frankengit-forge`, or Cloudflare KV.
set -euo pipefail

E2E_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
REPO_ROOT="$(cd "$E2E_ROOT/../.." && pwd -P)"
# shellcheck source=../../lib.sh
. "${FGE_LIB:-$E2E_ROOT/lib.sh}"

fge_init operator-dogfood-health-gate
fge_kind e2e-binary
fge_context bead frankengit-znx5
fge_context helper_runtime python3
fge_context evidence_class e2e_binary_dogfood_health_gate
fge_context non_claim 'Hermetic loopback verification of scripts/dogfood_qualify.sh against real prebuilt fg, bun, web/src/viewer/{generate.ts,recovery_probe.ts}, fg doctor --installation (7/7), and verified pinned git-2.54.0 in SHA-1 and SHA-256. Never mutates live /data/frankengit-forge, host systemd units, or Cloudflare KV.'

fge_phase setup
FG_BIN="${FG_BIN:-}"
OLD_FG_BIN="${OLD_FG_BIN:-}"
fge_assert_cmd DOGFOOD-001 'FG_BIN names a prebuilt executable fg binary' test -x "$FG_BIN"
fge_assert_cmd DOGFOOD-002 'bun is available to run viewer generate.ts and recovery_probe.ts' command -v bun
fge_context fg_digest "$(fge_digest_file "$FG_BIN")"
if [ -n "$OLD_FG_BIN" ] && [ -x "$OLD_FG_BIN" ]; then
  fge_context old_fg_digest "$(fge_digest_file "$OLD_FG_BIN")"
fi

WORK="$(fge_tempdir operator-dogfood-health-gate)"
SHA1_RECEIPT="$FGE_ARTIFACT_DIR/dogfood_qualify_sha1.json"
SHA256_RECEIPT="$FGE_ARTIFACT_DIR/dogfood_qualify_sha256.json"
NEG_RECEIPT="$FGE_ARTIFACT_DIR/dogfood_qualify_negative.json"
LIVE_RECEIPT="$FGE_ARTIFACT_DIR/dogfood_check_live.json"

fge_phase action
# 1. Fail-closed unit & subprocess driver self-tests.
fge_run_timeout 60 dogfood-qualify-selftests \
  python3 -IB "$E2E_ROOT/helpers/test_dogfood_qualify.py" || true
fge_assert_exit DOGFOOD-003 0 "$FGE_LAST_EXIT" \
  'test_dogfood_qualify.py fail-closed self-tests passed'

# 2. Full live qualification in SHA-1.
fge_run_timeout 240 dogfood-qualify-sha1 \
  bash "$REPO_ROOT/scripts/dogfood_qualify.sh" \
    --fg "$FG_BIN" --web "$REPO_ROOT/web" --object-format sha1 \
    --work "$WORK/sha1" --receipt-out "$SHA1_RECEIPT" || true
fge_assert_exit DOGFOOD-004 0 "$FGE_LAST_EXIT" \
  'dogfood_qualify.sh passed all SHA-1 visibility, pages, clone/fsck, index, doctor, and drain checks'
if [ -f "$SHA1_RECEIPT" ]; then
  fge_artifact dogfood_qualify_sha1.json dogfood_qualify_sha1
fi

# 3. Full live qualification in SHA-256.
fge_run_timeout 240 dogfood-qualify-sha256 \
  bash "$REPO_ROOT/scripts/dogfood_qualify.sh" \
    --fg "$FG_BIN" --web "$REPO_ROOT/web" --object-format sha256 \
    --work "$WORK/sha256" --receipt-out "$SHA256_RECEIPT" || true
fge_assert_exit DOGFOOD-005 0 "$FGE_LAST_EXIT" \
  'dogfood_qualify.sh passed all SHA-256 visibility, pages, clone/fsck, index, doctor, and drain checks'
if [ -f "$SHA256_RECEIPT" ]; then
  fge_artifact dogfood_qualify_sha256.json dogfood_qualify_sha256
fi

# 4. Live planted negative control: real historical pre-visibility binary (HTTP 405)
#    when OLD_FG_BIN is available, or missing candidate digest otherwise.
NEG_BIN="$WORK/nonexistent-candidate-fg"
EXPECTED_NEG_CODE="candidate_digest_unavailable"
if [ -n "$OLD_FG_BIN" ] && [ -x "$OLD_FG_BIN" ]; then
  NEG_BIN="$OLD_FG_BIN"
  EXPECTED_NEG_CODE="visibility_http_405"
fi
fge_run_timeout 120 dogfood-qualify-negative \
  bash "$REPO_ROOT/scripts/dogfood_qualify.sh" \
    --fg "$NEG_BIN" --web "$REPO_ROOT/web" --object-format sha1 \
    --work "$WORK/neg" --receipt-out "$NEG_RECEIPT" || true
NEG_RC="$FGE_LAST_EXIT"
if [ -f "$NEG_RECEIPT" ]; then
  fge_artifact dogfood_qualify_negative.json dogfood_qualify_negative
fi

# 5. Strictly read-only --check-live probe (never mutates live host; records current host state).
bash "$REPO_ROOT/scripts/dogfood_qualify.sh" --check-live --receipt-out "$LIVE_RECEIPT" >/dev/null 2>&1 || true
if [ -f "$LIVE_RECEIPT" ]; then
  fge_artifact dogfood_check_live.json dogfood_check_live
fi

fge_phase assert
fge_assert_cmd DOGFOOD-006 \
  'planted incompatible candidate was refused non-zero with exact typed refusal code' \
  python3 -IB -c '
import json, sys
rc = int(sys.argv[1])
expected_code = sys.argv[2]
rec = json.load(open(sys.argv[3]))
assert rc != 0, f"expected non-zero refusal, got {rc}"
assert rec["ok"] is False, rec
assert rec["live_host_mutated"] is False, rec
assert rec["refusal_code"] == expected_code, (rec["refusal_code"], expected_code)
' "$NEG_RC" "$EXPECTED_NEG_CODE" "$NEG_RECEIPT"

fge_assert_cmd DOGFOOD-007 \
  'SHA-1 and SHA-256 receipts verified 7/7 doctor checks, zero secret leaks, byte-identical 404s, clean drains, and read-only check-live' \
  python3 -IB -c '
import json, sys
for p in (sys.argv[1], sys.argv[2]):
    d = json.load(open(p))
    assert d["ok"] is True and d["live_host_mutated"] is False, (p, d)
    assert d["visibility"]["status"] == 200, (p, d)
    assert d["existence_oracle"]["byte_identical"] is True, (p, d)
    assert d["pages"]["fresh_head_verified"] is True and d["pages"]["recovery_probe_ok"] is True, (p, d)
    assert d["clones"]["shallow_depth_1"]["fsck_strict_ok"] is True, (p, d)
    assert d["clones"]["full_history"]["fsck_strict_ok"] is True, (p, d)
    assert d["index"]["search_results"]["lexical"]["hits"] >= 1, (p, d)
    assert d["index"]["search_results"]["symbols"]["hits"] >= 1, (p, d)
    assert d["doctor_installation"]["operational_checks_passed"] == 7, (p, d)
    assert d["doctor_installation"]["secret_leakage_detected"] is False, (p, d)
    assert d["drain"]["inflight_accepted"] == d["drain"]["inflight_completed"] >= 4, (p, d)
    assert d["drain"]["in_flight_on_drain"] == 0 and d["orphans"] == [], (p, d)
live = json.load(open(sys.argv[3]))
assert live["mode"] == "check-live" and live["live_host_mutated"] is False, live
' "$SHA1_RECEIPT" "$SHA256_RECEIPT" "$LIVE_RECEIPT"

fge_phase teardown
