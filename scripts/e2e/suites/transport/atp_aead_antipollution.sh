#!/usr/bin/env bash
# e2e: real `fg` binary authenticated Noise_IK / XChaCha20-Poly1305 AEAD ATP-Git
# transport, explicit RFC 7748 static key pinning, active MITM ciphertext-flip
# refusal & multipath failover, per-symbol Ed25519+SHA-256 Merkle anti-pollution,
# non-loopback plaintext refusal, pure-Rust Git Smart HTTP v2 fallback when all
# ATP paths are polluted, and SIGINT cancellation containment across SHA-1 and
# SHA-256 against pinned git-2.54.0 `git fsck --strict`.
# Bead: frankengit-h12z.
# Not a cargo-test wrapper.
set -euo pipefail
E2E_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=scripts/e2e/lib.sh
. "${FGE_LIB:-$E2E_ROOT/lib.sh}"

fge_init atp-aead-antipollution
fge_context helper_runtime python3
fge_kind e2e-binary
fge_context bead frankengit-h12z
fge_context evidence_class e2e_binary_atp_aead_antipollution
fge_context non_claim 'Loopback Asupersync TCP transport with active Python MITM bit-flip and FGATPF01 fountain symbol-pollution proxies plus local fg serve-http fallback. No WAN or QUIC throughput claim.'

fge_phase setup
FG_BIN="${FG_BIN:-}"
if [ -z "$FG_BIN" ] && [ -n "${CARGO_TARGET_DIR:-}" ] && [ -x "${CARGO_TARGET_DIR}/debug/fg" ]; then
  FG_BIN="${CARGO_TARGET_DIR}/debug/fg"
fi
fge_assert_cmd ATP-AEAD-001 'FG_BIN names a prebuilt fg binary' test -n "$FG_BIN"
[ -x "$FG_BIN" ] || fge_die 'FG_BIN must name a prebuilt executable'

fge_phase action
WORK="$(fge_tempdir atp-aead-antipollution)"
SUMMARY="$WORK/summary.json"
NDJSON="$WORK/campaign.ndjson"
fge_run_timeout 300 campaign python3 "$E2E_ROOT/atp_aead_antipollution_campaign.py" \
  --fg "$FG_BIN" --summary "$SUMMARY" --ndjson "$NDJSON" || true
fge_assert_exit ATP-AEAD-002 0 "$FGE_LAST_EXIT" \
  'real fg binary Noise_IK AEAD + Merkle anti-pollution + Smart HTTP fallback campaign completed'
[[ "$FGE_LAST_EXIT" == 0 ]] || exit "$FGE_LAST_EXIT"
fge_artifact "$SUMMARY"
fge_artifact "$NDJSON"

field() {
  python3 -I -c 'import json, sys; d = json.load(open(sys.argv[1])); print(d[sys.argv[2]][sys.argv[3]])' \
    "$SUMMARY" "$1" "$2" || echo missing
}

fge_phase assert
idx=10
for fmt in sha1 sha256; do
  fge_context "${fmt}_git_pin" "$(field "$fmt" git_pin)"
  fge_assert_eq "$(printf 'ATP-AEAD-%03d' "$idx")" True "$(field "$fmt" non_loopback_plaintext_refused)" \
    "$fmt: non-loopback plaintext refused fail-closed on both serve-atp and fetch-atp"
  idx=$((idx + 1))
  fge_assert_eq "$(printf 'ATP-AEAD-%03d' "$idx")" True "$(field "$fmt" rogue_client_refused)" \
    "$fmt: unlisted client static key refused fail-closed with zero mutation"
  idx=$((idx + 1))
  fge_assert_eq "$(printf 'ATP-AEAD-%03d' "$idx")" True "$(field "$fmt" encrypted_parity)" \
    "$fmt: RFC 7748 pinned Noise_IK + XChaCha20-Poly1305 + Merkle fountain matches strict git fsck"
  idx=$((idx + 1))
  fge_assert_eq "$(printf 'ATP-AEAD-%03d' "$idx")" True "$(field "$fmt" mitm_single_refused)" \
    "$fmt: single-path MITM ciphertext bit-flip refused fail-closed with zero mutation"
  idx=$((idx + 1))
  fge_assert_eq "$(printf 'ATP-AEAD-%03d' "$idx")" True "$(field "$fmt" mitm_multipath_failover_ok)" \
    "$fmt: multipath MITM demotes tampered path-1 and commits cleanly via path-2"
  idx=$((idx + 1))
  fge_assert_eq "$(printf 'ATP-AEAD-%03d' "$idx")" True "$(field "$fmt" polluted_single_refused)" \
    "$fmt: single-path 100%-polluted fountain relay fails closed before decode with zero mutation"
  idx=$((idx + 1))
  fge_assert_eq "$(printf 'ATP-AEAD-%03d' "$idx")" True "$(field "$fmt" antipollution_multipath_ok)" \
    "$fmt: multipath Merkle anti-pollution rejects poisoned symbols, demotes path-1, and commits via path-2"
  idx=$((idx + 1))
  fge_assert_eq "$(printf 'ATP-AEAD-%03d' "$idx")" True "$(field "$fmt" smart_http_fallback_ok)" \
    "$fmt: all-polluted ATP paths automatically fall back via pure-Rust Git Smart HTTP v2 with strict fsck"
  idx=$((idx + 1))
  fge_assert_eq "$(printf 'ATP-AEAD-%03d' "$idx")" True "$(field "$fmt" sigint_cancel_ok)" \
    "$fmt: SIGINT cancellation drains cleanly with zero mutation"
  idx=$((idx + 1))
done

fge_assert_cmd ATP-AEAD-099 'NDJSON recorded all 6 steps for both sha1 and sha256 with pinned git-2.54.0' \
  python3 -I -c 'import json, sys
rows = [json.loads(line) for line in open(sys.argv[1]) if line.strip()]
steps = {
    "non_loopback_plaintext_refusal",
    "noise_ik_pinned_fountain",
    "mitm_multipath_failover",
    "merkle_antipollution_multipath",
    "all_polluted_git_smart_http_fallback",
    "sigint_cancellation_containment",
}
assert len(rows) == 2 * len(steps), f"expected {2 * len(steps)} rows, got {len(rows)}"
for fmt in ("sha1", "sha256"):
    group = [row for row in rows if row["format"] == fmt]
    assert {row["step"] for row in group} == steps
    assert all(row["git_pin"] == "git-2.54.0" for row in group)' "$NDJSON"

fge_phase teardown
