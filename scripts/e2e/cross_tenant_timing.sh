#!/usr/bin/env bash
# FG-071: Cross-tenant bounded statistical timing campaign
# (normative invariant 17; frankengit-fg071-cross-tenant-oracle-nrpg).
#
# Lives at scripts/e2e/cross_tenant_timing.sh (registered in run_all.sh
# RA_ROOT_CAMPAIGNS and manifests/cross_tenant.tsv). Runs a randomized,
# blinded statistical timing campaign over a live multi-tenant
# `fg serve-http --trusted-local --repositories-file` cluster:
#   - A/A calibration control (`aa_calibration`)
#   - Cross-tenant forbidden vs absent probe (`forbidden_vs_absent_http`)
#   - Warm vs cold cache cross-tenant probe (`warm_vs_cold_cache_probe`)
#   - Mandatory planted raw-content-key / early-existence leak control
#     (`planted_leak_detector`) that MUST be detected with power >= 0.90.
#
# Reports null results strictly as "not detected above threshold in this
# campaign" (never "zero measurable signal" or universal proof) and retains
# 0600 blinded sample & analysis artifacts.
#
# Usage:
#   FG_BIN=/abs/path/to/fg bash scripts/e2e/cross_tenant_timing.sh
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=lib.sh
source "$REPO_ROOT/scripts/e2e/lib.sh"

fge_init cross_tenant_timing
fge_kind e2e-binary
fge_context bead "frankengit-fg071-cross-tenant-oracle-nrpg"
fge_context invariant "INV-017"
fge_context proof_class "statistical"
fge_context git_sha "$(git -C "$REPO_ROOT" rev-parse HEAD)"
fge_context git_version "$(git --version)"
fge_context non_claim "Bounded single-host loopback statistical timing campaign for the recorded hardware, topology, load, sample window, estimator, thresholds, power, Holm-Bonferroni correction, and seed. A null result means only 'not detected above threshold in this campaign' and does not establish electromagnetic, global scheduler, co-resident microarchitectural, Internet-scale, or future-hardware timing noninterference."

fge_phase setup
FG_BIN="${FG_BIN:-}"
if [ -z "$FG_BIN" ]; then
  for cand in \
    "$REPO_ROOT/target/debug/fg" \
    "$REPO_ROOT/target/release/fg"; do
    if [ -x "$cand" ]; then
      FG_BIN="$cand"
      break
    fi
  done
fi

fge_assert_cmd FG071-T-001 "FG_BIN names an executable prebuilt fg binary" \
  test -n "$FG_BIN" -a -x "$FG_BIN"
fge_assert_cmd FG071-T-002 "python3 is available" command -v python3
fge_assert_cmd FG071-T-003 "stock git is available" command -v git

FG_DIGEST="$(fge_digest_file "$FG_BIN")"
fge_context fg_binary "$FG_BIN"
fge_context fg_binary_sha256 "$FG_DIGEST"

WORK="$(fge_tempdir cross-tenant-timing)"
OUT_DIR="$WORK/artifacts"
SUMMARY_JSON="$WORK/timing_stdout.json"
SEED="${FG071_SEED:-2026071}"
SAMPLES="${FG071_SAMPLES:-40}"
PLANTED_MS="${FG071_PLANTED_DELAY_MS:-4.0}"
fge_context seed "$SEED"
fge_context samples_per_arm "$SAMPLES"
fge_context planted_delay_ms "$PLANTED_MS"

fge_phase action
set +e
python3 -B "$REPO_ROOT/scripts/e2e/helpers/cross_tenant_oracle.py" timing \
  --repo-root "$REPO_ROOT" \
  --fg-bin "$FG_BIN" \
  --out-dir "$OUT_DIR" \
  --seed "$SEED" \
  --samples "$SAMPLES" \
  --planted-delay-ms "$PLANTED_MS" >"$SUMMARY_JSON"
TIMING_RC=$?
set -e

fge_phase assert
fge_assert_eq FG071-T-004 "0" "$TIMING_RC" "Bounded statistical timing campaign exited 0"

python3 -B - "$SUMMARY_JSON" <<'PY' >"$WORK/parsed_timing.env"
import json, pathlib, sys
p = pathlib.Path(sys.argv[1])
try:
    data = json.loads(p.read_text(encoding="utf-8"))
    totals = data["totals"]
    by_name = {c["name"]: c for c in data["contrasts"]}
    print(f"TIMING_OK={1 if data['ok'] else 0}")
    print(f"STRUCT_PASS={totals['structural_pass']}")
    print(f"STRUCT_FAIL={totals['structural_fail']}")
    print(f"STAT_DETECTED={totals['statistical_detected']}")
    print(f"STAT_NOT_DETECTED={totals['statistical_not_detected']}")
    print(f"STAT_INCONCLUSIVE={totals['statistical_inconclusive']}")
    print(f"UNSUPPORTED={totals['unsupported']}")
    print(f"SKIPPED={totals['skipped']}")
    print(f"PLANTED_CLASS={by_name['planted_leak_detector']['classification']}")
    print(f"AA_CLASS={by_name['aa_calibration']['classification']}")
    print(f"AA_PHRASE_OK={1 if by_name['aa_calibration']['verdict_phrase'] == 'not detected above threshold in this campaign' else 0}")
    print(f"FORB_CLASS={by_name['forbidden_vs_absent_http']['classification']}")
    print(f"FORB_PHRASE_OK={1 if by_name['forbidden_vs_absent_http']['verdict_phrase'] == 'not detected above threshold in this campaign' else 0}")
    print(f"WARM_CLASS={by_name['warm_vs_cold_cache_probe']['classification']}")
    print(f"WARM_PHRASE_OK={1 if by_name['warm_vs_cold_cache_probe']['verdict_phrase'] == 'not detected above threshold in this campaign' else 0}")
    print(f"POWER_OK={1 if data['protocol']['empirical_planted_power'] >= data['protocol']['target_power'] else 0}")
    print(f"EMPIRICAL_POWER={data['protocol']['empirical_planted_power']}")
    print(f"BLINDED_SHA256={data['blinded_samples_sha256']}")
except Exception as exc:
    print(f"failed to parse timing summary: {exc}", file=sys.stderr)
    print("TIMING_OK=0\nSTRUCT_PASS=0\nSTRUCT_FAIL=1\nSTAT_DETECTED=0\nSTAT_NOT_DETECTED=0\nSTAT_INCONCLUSIVE=1\nUNSUPPORTED=0\nSKIPPED=0\nPLANTED_CLASS=missing\nAA_CLASS=missing\nAA_PHRASE_OK=0\nFORB_CLASS=missing\nFORB_PHRASE_OK=0\nWARM_CLASS=missing\nWARM_PHRASE_OK=0\nPOWER_OK=0\nEMPIRICAL_POWER=0\nBLINDED_SHA256=missing")
PY
# shellcheck disable=SC1090
source "$WORK/parsed_timing.env"

fge_context structural_pass "$STRUCT_PASS"
fge_context structural_fail "$STRUCT_FAIL"
fge_context statistical_detected "$STAT_DETECTED"
fge_context statistical_not_detected "$STAT_NOT_DETECTED"
fge_context statistical_inconclusive "$STAT_INCONCLUSIVE"
fge_context empirical_planted_power "$EMPIRICAL_POWER"
fge_context blinded_samples_sha256 "$BLINDED_SHA256"

fge_assert_eq FG071-T-005 "detected" "$PLANTED_CLASS" "Planted early-existence leak positive control was detected"
fge_assert_eq FG071-T-006 "1" "$POWER_OK" "Empirical planted-leak detection power met declared target (>=0.90)"
fge_assert_eq FG071-T-007 "not_detected" "$AA_CLASS" "A/A calibration clean control: not detected above threshold in this campaign"
fge_assert_eq FG071-T-008 "1" "$AA_PHRASE_OK" "A/A calibration uses exact required null-result vocabulary"
fge_assert_eq FG071-T-009 "not_detected" "$FORB_CLASS" "Cross-tenant forbidden vs absent HTTP contrast: not detected above threshold in this campaign"
fge_assert_eq FG071-T-010 "not_detected" "$WARM_CLASS" "Cross-tenant warm vs cold cache probe: not detected above threshold in this campaign"
fge_assert_eq FG071-T-011 "0" "$((STRUCT_FAIL + STAT_INCONCLUSIVE + UNSUPPORTED + SKIPPED))" "Zero structural failures and zero inconclusive/unsupported/skipped outcomes"
fge_assert_cmd FG071-T-012 "Blinded sample and analysis artifacts retained with 0600 permissions" \
  bash -c 'test "$(stat -c %a "$1")" = "600" && test "$(stat -c %a "$2")" = "600"' _ \
    "$OUT_DIR/blinded_samples.ndjson" "$OUT_DIR/timing_analysis.json"
fge_assert_eq FG071-T-013 "1" "$TIMING_OK" "Overall timing campaign verdict is pass"

fge_phase cleanup
if [ -s "$OUT_DIR/timing_analysis.json" ]; then
  cp "$OUT_DIR/timing_analysis.json" "$FGE_ARTIFACT_DIR/timing_analysis.json"
  chmod 0600 "$FGE_ARTIFACT_DIR/timing_analysis.json"
  fge_artifact "$FGE_ARTIFACT_DIR/timing_analysis.json" json
fi
if [ -s "$OUT_DIR/blinded_samples.ndjson" ]; then
  cp "$OUT_DIR/blinded_samples.ndjson" "$FGE_ARTIFACT_DIR/blinded_samples.ndjson"
  chmod 0600 "$FGE_ARTIFACT_DIR/blinded_samples.ndjson"
  fge_artifact "$FGE_ARTIFACT_DIR/blinded_samples.ndjson" ndjson
fi
