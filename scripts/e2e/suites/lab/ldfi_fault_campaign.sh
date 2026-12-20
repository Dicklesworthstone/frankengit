#!/usr/bin/env bash
# Companion E2E & Planted-Mutant Suite for Lineage-Driven Fault Injection
# (`frankengit-sreu`, `A4-T`).
#
# Layer-1 portable per B2: zero host `git`, zero `jq`/`awk`/`perl`, inherits
# build offload policy, drives real compiled `fg-lab-ldfi` (`OneNode` +
# `FsqliteAuthorityStore` + `fgit-admission`), the `fgit-lab` LDFI-vs-random
# efficiency & strict-minimality campaign, pinned `leanprover/lean4:v4.32.0`
# (`proofs/fg041/Refinement.lean` kernel `decide`), and live `SIGTERM`
# cancellation drain across BOTH SHA-1 and SHA-256.
set -euo pipefail

E2E_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
REPO_ROOT="$(cd "$E2E_ROOT/../.." && pwd -P)"
# shellcheck source=../../lib.sh
. "${FGE_LIB:-$E2E_ROOT/lib.sh}"

fge_init lab-ldfi-fault-campaign
fge_kind e2e-binary
fge_context bead frankengit-sreu
fge_context helper_runtime python3
fge_context evidence_class e2e_binary_ldfi_fault_campaign
fge_context non_claim 'Proves >=5x LDFI-vs-random-chaos bug-discovery efficiency across 4 planted invariant violations in SHA-1 & SHA-256, strict 1-minimal ddmin fault/step shrinking, 0 violations and deterministic replay on unmodified OneNode + FsqliteAuthorityStore, Lean v4.32.0 kernel decide acceptance of clean traces & rejection of all 4 planted traces, fgit-lab L2 layer discipline, and zero-orphan SIGTERM drain; does not prove exhaustive absence of bugs outside the tested fault universe.'

fge_phase setup
FG_LAB_LDFI_BIN="${FG_LAB_LDFI_BIN:-}"
if [ -z "$FG_LAB_LDFI_BIN" ] && [ -n "${CARGO_TARGET_DIR:-}" ] && [ -x "${CARGO_TARGET_DIR}/debug/fg-lab-ldfi" ]; then
  FG_LAB_LDFI_BIN="${CARGO_TARGET_DIR}/debug/fg-lab-ldfi"
fi

EFFICIENCY_BIN="${FGIT_LDFI_EFFICIENCY_BIN:-}"
if [ -z "$EFFICIENCY_BIN" ] && [ -n "${CARGO_TARGET_DIR:-}" ]; then
  for cand in \
    "${CARGO_TARGET_DIR}"/debug/build/fgit-lab/*/out/ldfi_efficiency_campaign-* \
    "${CARGO_TARGET_DIR}"/debug/deps/ldfi_efficiency_campaign-*; do
    if [ -f "$cand" ] && [ -x "$cand" ] && [[ "$cand" != *.d ]]; then
      if [ -z "$EFFICIENCY_BIN" ] || [ "$cand" -nt "$EFFICIENCY_BIN" ]; then
        EFFICIENCY_BIN="$cand"
      fi
    fi
  done
fi

fge_assert_cmd SREV-001 'FG_LAB_LDFI_BIN names a prebuilt executable fg-lab-ldfi binary' \
  test -n "$FG_LAB_LDFI_BIN" -a -x "$FG_LAB_LDFI_BIN"
fge_assert_cmd SREV-002 'FGIT_LDFI_EFFICIENCY_BIN names a prebuilt ldfi_efficiency_campaign test binary' \
  test -n "$EFFICIENCY_BIN" -a -x "$EFFICIENCY_BIN"
fge_assert_cmd SREV-003 'python3 and pinned elan Lean v4.32.0 are available' \
  bash -c 'command -v python3 >/dev/null && command -v elan >/dev/null && elan toolchain list | grep -Fxq "leanprover/lean4:v4.32.0"'
fge_assert_cmd SREV-004 'fgit-lab stays strictly L2 (zero fgit-node dependency) and all owned LDFI files forbid unsafe_code' \
  python3 -IB -c '
import pathlib, sys
repo = pathlib.Path(sys.argv[1])
cargo = (repo / "crates/fgit-lab/Cargo.toml").read_text(encoding="utf-8")
assert "fgit-node" not in cargo, "fgit-lab Cargo.toml must not depend on L4 fgit-node"
layers = (repo / "registries/crate_layers.tsv").read_text(encoding="utf-8")
assert any(line.startswith("fgit-lab\tL2\t") for line in layers.splitlines()), "fgit-lab must be L2"
assert any(line.startswith("fgit-node\tL4\t") for line in layers.splitlines()), "fgit-node must be L4"
for rel in (
    "crates/fgit-lab/src/lineage.rs",
    "crates/fgit-lab/src/ldfi.rs",
    "crates/fgit-lab/tests/ldfi_efficiency_campaign.rs",
    "crates/fgit-proof-bridge/src/ldfi_export.rs",
    "crates/fgit-node/src/bin/fg_lab_ldfi.rs",
):
    text = (repo / rel).read_text(encoding="utf-8")
    assert text.startswith("#![forbid(unsafe_code)]"), f"missing #![forbid(unsafe_code)] in {rel}"
' "$REPO_ROOT"

fge_context fg_lab_ldfi_digest "$(fge_digest_file "$FG_LAB_LDFI_BIN")"
fge_context efficiency_bin_digest "$(fge_digest_file "$EFFICIENCY_BIN")"

WORK="$(fge_tempdir lab-ldfi-fault-campaign)"
SUMMARY_REL="ldfi_fault_campaign_summary.json"
NDJSON_REL="ldfi_fault_campaign_receipts.ndjson"
SUMMARY_JSON="${FGE_ARTIFACT_DIR}/${SUMMARY_REL}"
NDJSON_LOG="${FGE_ARTIFACT_DIR}/${NDJSON_REL}"

fge_phase action
fge_run_timeout 300 ldfi-fault-campaign-driver \
  env PYTHONDONTWRITEBYTECODE=1 python3 -IB "$E2E_ROOT/helpers/ldfi_fault_campaign.py" \
    --repo-root "$REPO_ROOT" \
    --fg-lab-ldfi "$FG_LAB_LDFI_BIN" \
    --efficiency-bin "$EFFICIENCY_BIN" \
    --work "$WORK/run" \
    --summary "$SUMMARY_JSON" \
    --ndjson-out "$NDJSON_LOG" || true
fge_assert_exit SREV-005 0 "$FGE_LAST_EXIT" \
  'LDFI campaign verifies >=5x efficiency across 4 planted bugs (SHA-1 & SHA-256), strict ddmin minimality, clean OneNode positive twin, Lean v4.32.0 kernel decide rejection/acceptance, and zero-orphan SIGTERM drain'
if [ -f "$SUMMARY_JSON" ]; then
  fge_artifact "$SUMMARY_REL" ldfi_fault_campaign_summary
fi
if [ -f "$NDJSON_LOG" ]; then
  fge_artifact "$NDJSON_REL" ldfi_fault_campaign_receipts
fi

fge_phase assert
fge_assert_cmd SREV-006 \
  'summary JSON and frankengit.e2e.v1 NDJSON receipts prove >=5x efficiency, 4/4 Lean mutant rejections, clean Lean acceptance, deterministic replay, and 0 orphans' \
  python3 -IB -c '
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as fh:
    s = json.load(fh)
assert s["status"] == "pass", s
assert s["overall_efficiency_ratio_x100"] >= 500, s
assert s["orphans"] == [], s
assert s["obligations_outstanding"] == 0, s
assert s["clean_positive_twin"]["deterministic_replay_byte_identical"] is True, s
assert s["clean_positive_twin"]["lean_check"]["lean_verdict"] == "accepted_by_kernel_decide", s
for m in ("duplicate_decision", "split_ref_forge", "rollback_higher_root", "post_revocation_admit"):
    assert s["live_planted_mutants"][m]["lean_check"]["lean_verdict"] == "rejected_by_kernel_decide", s
assert s["sigterm_cancellation"]["exit_code"] == 143, s
assert s["sigterm_cancellation"]["orphans"] == [], s
with open(sys.argv[2], "r", encoding="utf-8") as fh:
    lines = [json.loads(line) for line in fh if line.strip()]
assert len(lines) >= 18, len(lines)
for rec in lines:
    assert rec["schema"] == "frankengit.e2e.v1", rec
    for req in ("ldfi_injections", "random_chaos_injections", "efficiency_ratio", "shrunk_cut_size", "replay_seed", "lean_verdict", "orphans", "obligations_outstanding"):
        assert req in rec, (req, rec)
' "$SUMMARY_JSON" "$NDJSON_LOG"

fge_note lab-ldfi-fault-campaign-complete 'Verified LDFI >=5x bug-discovery efficiency vs uniform random chaos across 4 planted invariant bugs (SHA-1 & SHA-256), strict 1-minimal ddmin cuts/steps, 0 violations & byte-identical deterministic replay on live OneNode + FsqliteAuthorityStore, pinned Lean v4.32.0 kernel decide acceptance/rejection, L2 layer constitution, and zero-orphan SIGTERM drain.'
