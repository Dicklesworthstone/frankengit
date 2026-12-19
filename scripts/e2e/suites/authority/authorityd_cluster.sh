#!/usr/bin/env bash
# Live multi-process E2E suite for frankengit-rs36 (Plan §47 D2 clustered
# AuthorityStore — `fgit-authorityd` vertical slice).
#
# Launches 3 real `fgit-authorityd` OS processes + 2 real `fg serve-http` nodes
# (SHA-1 and SHA-256), drives concurrent stock Git pushes + forge issue writes +
# linearizable clustered authority head CAS transitions, sends a real SIGKILL to
# the active `fgit-authorityd` leader mid-flight, and proves automatic failover,
# zero lost committed decisions, zero split-brain, WAL catchup on leader rejoin,
# `fg doctor` integrity parity, and clean drain.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../../.." && pwd)"
# shellcheck source=../../lib.sh
source "$REPO_ROOT/scripts/e2e/lib.sh"

fge_init suites-authority-authorityd_cluster
fge_cargo_target
fge_kind e2e-binary
fge_context bead "frankengit-rs36"
fge_context helper_runtime python3
fge_context profile "fgit-authorityd-clustered-d2-v1"
fge_context git_sha "$(fge__git_revision "$REPO_ROOT")"
fge_context non_claim "Loopback 3-node consensus cluster proving safety, term fencing, SIGKILL failover, WAL catchup, and RCR equivalence; does not establish WAN RTT SLOs or peer mTLS while TlsTransportNotAdmitted holds."

HELPER="$REPO_ROOT/scripts/e2e/helpers/authorityd_cluster_e2e.py"
WORK_DIR="$(fge_tempdir rs36-authorityd)"
REPORT_JSON="$WORK_DIR/authorityd_cluster_report.json"

fge_phase setup
fge_assert_cmd RS36-SETUP-001 "authorityd_cluster_e2e helper exists" \
  test -f "$HELPER"
fge_assert_cmd RS36-SETUP-002 "ADR-0019 clustered AuthorityStore decision record exists" \
  test -f "$REPO_ROOT/docs/ADR-0019-CLUSTERED-AUTHORITY-STORE.md"

FG_BIN="${FG_BIN:-}"
AUTHORITYD_BIN="${AUTHORITYD_BIN:-}"
if [[ -z "$FG_BIN" && -n "${CARGO_TARGET_DIR:-}" && -x "$CARGO_TARGET_DIR/debug/fg" ]]; then
  FG_BIN="$CARGO_TARGET_DIR/debug/fg"
fi
if [[ -z "$AUTHORITYD_BIN" && -n "${CARGO_TARGET_DIR:-}" && -x "$CARGO_TARGET_DIR/debug/fgit-authorityd" ]]; then
  AUTHORITYD_BIN="$CARGO_TARGET_DIR/debug/fgit-authorityd"
fi

if [[ -z "$FG_BIN" || ! -x "$FG_BIN" ]]; then
  fge_assert_cmd RS36-SETUP-003 "Build fg binary" \
    cargo build --offline --locked -p fgit-cli --bin fg
  FG_BIN="${FG_BIN:-$CARGO_TARGET_DIR/debug/fg}"
fi
if [[ -z "$AUTHORITYD_BIN" || ! -x "$AUTHORITYD_BIN" ]]; then
  fge_assert_cmd RS36-SETUP-004 "Build fgit-authorityd binary" \
    cargo build --offline --locked -p fgit-authorityd --bin fgit-authorityd
  AUTHORITYD_BIN="${AUTHORITYD_BIN:-$CARGO_TARGET_DIR/debug/fgit-authorityd}"
fi

fge_assert_cmd RS36-SETUP-005 "Prebuilt fg and fgit-authorityd binaries are executable" \
  bash -c 'test -x "$1" && test -x "$2"' _ "$FG_BIN" "$AUTHORITYD_BIN"

fge_phase action
fge_run_timeout 240 live-authorityd-cluster-e2e \
  python3 "$HELPER" \
    --fg "$FG_BIN" \
    --authorityd "$AUTHORITYD_BIN" \
    --work-dir "$WORK_DIR/live" \
    --report-out "$REPORT_JSON" || true
fge_assert_exit RS36-E2E-001 0 "$FGE_LAST_EXIT" \
  "Live 3-node fgit-authorityd + 2-node fg serve-http (SHA-1 & SHA-256) concurrent push/forge/CAS + mid-flight SIGKILL failover + WAL catchup + fg doctor parity"

fge_phase assert
fge_assert_cmd RS36-VERIFY-001 "Structured cluster E2E report proves failover, zero loss, rejoin catchup, and SHA-1/SHA-256 doctor parity" \
  python3 - "$REPORT_JSON" <<'PY'
import json, sys
r = json.load(open(sys.argv[1]))
assert r["status"] == "ok", r
assert r["failover_leader"] != r["initial_leader"], r
assert r["failover_term"] > r["initial_term"], r
assert r["sha1_commits"] == 6 and r["sha256_commits"] == 6, r
assert r["rejoin_snapshot"]["term"] == r["failover_term"], r
assert r["doctor_results"]["sha1"]["doctor_ok"] is True, r
assert r["doctor_results"]["sha256"]["doctor_ok"] is True, r
assert r["doctor_results"]["sha1"]["issues_count"] >= 6, r
assert r["doctor_results"]["sha256"]["issues_count"] >= 6, r
PY
