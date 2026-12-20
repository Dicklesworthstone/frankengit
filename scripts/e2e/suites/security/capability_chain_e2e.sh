#!/usr/bin/env bash
# =============================================================================
# frankengit-o9j7: Asymmetric Ephemeral Ed25519 Capability Chain &
#                  Sparse-Merkle Revocation Proof Security + KAT E2E Suite
# =============================================================================
# Companion security suite for frankengit-8259. Drives real prebuilt `fg`
# across BOTH SHA-1 and SHA-256 via stdlib-only scripts/e2e/helpers/capability_chain_e2e.py.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
REPOSITORY_ROOT="$(cd "$SCRIPT_DIR/../../../.." && pwd -P)"
# shellcheck source=../../lib.sh
. "$REPOSITORY_ROOT/scripts/e2e/lib.sh"

fge_init security-capability-chain-e2e
fge_cargo_target
fge_kind e2e-binary
fge_context helper_runtime python3
fge_context bead frankengit-o9j7
fge_context suite capability-chain-e2e
fge_context evidence_class local_exact
fge_context non_claim 'Proves local multi-hop offline Ed25519 caveat attenuation, zero-shared-secret offline discharge verification, Sparse-Merkle O(log N) cascade revocation, anti-rollback epoch enforcement, depth-33 refusal, mid-flight revocation race, KAT determinism, and zero private-seed leakage on real fg across SHA-1 and SHA-256; does not claim hardware HSM attestation.'

main() {
  fge_phase setup
  fge_step setup 'locating prebuilt fg binary and isolated private scratch root'
  local fg_bin="${FG_BIN:-${CARGO_TARGET_DIR}/debug/fg}"
  if [[ ! -x "$fg_bin" ]]; then
    fge_capture 'build-fg' cargo build --offline -p fgit-cli --bin fg
    fg_bin="${CARGO_TARGET_DIR}/debug/fg"
  fi
  fge_assert_eq 'O9J7-SETUP-001' "1" "$([[ -x "$fg_bin" ]] && echo 1 || echo 0)" \
    'prebuilt fg binary is executable'

  local work
  work="$(fge_tempdir fg-o9j7)"
  chmod 700 "$work"
  local report="$work/capability_chain_report.json"

  fge_phase action
  fge_step selftest 'running planted-bypass mutation-kill unit tests for security driver'
  local unit_rc=0
  python3 -B -m unittest "$REPOSITORY_ROOT/scripts/e2e/helpers/test_capability_chain_e2e.py" >/dev/null 2>&1 || unit_rc=$?
  fge_assert_eq 'O9J7-DRIVER-SELFTEST' "0" "$unit_rc" \
    'capability_chain_e2e driver unit & planted-bypass tests pass'

  fge_step execute 'running full SHA-1 and SHA-256 capability chain security + KAT matrix'
  local drv_rc=0
  python3 -B "$REPOSITORY_ROOT/scripts/e2e/helpers/capability_chain_e2e.py" "$fg_bin" "$work" "$report" >/dev/null || drv_rc=$?
  fge_assert_eq 'O9J7-MATRIX-EXIT' "0" "$drv_rc" \
    'full SHA-1 and SHA-256 capability chain security and KAT matrix exited 0'

  fge_phase assert
  for fmt in sha1 sha256; do
    local summary
    summary="$(python3 - "$report" "$fmt" <<'PY'
import json, sys
rep = json.load(open(sys.argv[1]))
f = rep["formats"][sys.argv[2]]
refusals_killed = sum(1 for v in f["refusals"].values() if v["exit_code"] != 0)
refusals_total = len(f["refusals"])
print(
    int(f["positive_offline_verified"]),
    int(f["positive_live_verified"]),
    int(f["kat_bit_identical"]),
    int(f["offline_env_secret_free"]),
    int(f["revocation_race_clean"]),
    refusals_killed,
    refusals_total,
    rep["secret_leaks_detected"],
)
PY
)"
    read -r pos_off pos_live kat_ok iso_ok race_ok killed total leaks <<<"$summary"
    fge_assert_eq "O9J7-${fmt^^}-POS-OFFLINE" "1" "$pos_off" \
      "zero-shared-secret offline discharge verification passes (${fmt})"
    fge_assert_eq "O9J7-${fmt^^}-POS-LIVE" "1" "$pos_live" \
      "live canonical node discharge verification passes (${fmt})"
    fge_assert_eq "O9J7-${fmt^^}-KAT" "1" "$kat_ok" \
      "deterministic KAT bytes are bit-identical across runs (${fmt})"
    fge_assert_eq "O9J7-${fmt^^}-ISOLATION" "1" "$iso_ok" \
      "offline verifier environment holds zero private keys (${fmt})"
    fge_assert_eq "O9J7-${fmt^^}-RACE" "1" "$race_ok" \
      "concurrent mid-flight revocation race is atomic with zero torn state (${fmt})"
    fge_assert_eq "O9J7-${fmt^^}-REFUSALS" "$total" "$killed" \
      "all ${total} adversarial refusal classes fail closed (${fmt})"
    fge_assert_eq "O9J7-${fmt^^}-ZERO-LEAKS" "0" "$leaks" \
      "zero private seed bytes leaked in stdout/stderr/report (${fmt})"
  done

  fge_phase teardown
  fge_note summary 'verified multi-hop offline Ed25519 capability attenuation, zero-secret offline discharge verification, Sparse-Merkle O(log N) cascade revocation, anti-rollback, 17 adversarial refusal classes, mid-flight race, KAT determinism, and zero secret leaks across SHA-1 and SHA-256'
}

main "$@"
